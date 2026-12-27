// Copyright 2026 RustFS Team
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Enterprise #21 (`encrypted-lifecycle-transition`) models encrypted transition of
//! the current object version across two independent simulated disks (`hot` and `cold`).
//! Each read opens the durable placement and key envelope anew, while `ConsistencyOracle`
//! and `SimDiskIo::durable_state_hash` verify crash recovery and bit-exact determinism.

use crate::encrypted_objects::{EncryptedBundle, EncryptionError, SimKms};
use crate::oracle::ConsistencyOracle;
use crate::topology::TopologySpec;
use bytes::Bytes;
use rustfs_dst_faults::probe::{AssertionKind, ProbeRegistry};
use rustfs_dst_runtime::disk::{DiskError, DiskIo, SimDiskIo};
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde_json::json;

const OBJECT: &str = "ilm/archive/object";
const HOT: &[u8] = b"hot";
const COLD: &[u8] = b"cold";

pub const ENCRYPTED_ILM_ALWAYS_PROBES: [&str; 7] = [
    "encrypted_ilm.crash_preserves_readable_version",
    "encrypted_ilm.cold_copy_matches_envelope",
    "encrypted_ilm.rotation_during_transition_recovers",
    "encrypted_ilm.failed_archive_keeps_hot",
    "encrypted_ilm.stale_transition_preserves_current",
    "encrypted_ilm.kms_outage_and_recovery",
    "encrypted_ilm.versioned_reads_after_rotation",
];

pub const ENCRYPTED_ILM_REACHABLE_PROBES: [&str; 2] = [
    "encrypted_ilm.mid_move_rotation_outage_exercised",
    "encrypted_ilm.superseded_publish_fenced",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cut {
    ColdWritten,
    ColdFileSynced,
    ColdDirectorySynced,
    PointerRenamed,
    PointerDirectorySynced,
    HotUnlinked,
    Complete,
}

const CUTS: [Cut; 6] = [
    Cut::ColdWritten,
    Cut::ColdFileSynced,
    Cut::ColdDirectorySynced,
    Cut::PointerRenamed,
    Cut::PointerDirectorySynced,
    Cut::HotUnlinked,
];

#[derive(Debug, PartialEq, Eq)]
enum Transition {
    Interrupted,
    Superseded,
    Complete,
}

#[derive(Debug)]
enum ReadError {
    Disk(DiskError),
    Crypto(EncryptionError),
}

struct Tiers {
    hot: SimDiskIo,
    cold: SimDiskIo,
}

fn body(version: u64) -> String {
    format!("body-{version}")
}

fn pointer(version: u64) -> String {
    format!("placement-{version}")
}

async fn durable(disk: &SimDiskIo, name: &str, value: Bytes) -> Result<(), DiskError> {
    disk.write_file(name, value).await?;
    disk.fsync_file(name).await?;
    disk.fsync_dir("").await
}

impl Tiers {
    fn new(topology_name: &str, rng: &SimRng) -> Self {
        Self {
            hot: SimDiskIo::new(format!("{topology_name}-local"), rng.fork("local")),
            cold: SimDiskIo::new(format!("{topology_name}-archive"), rng.fork("archive")),
        }
    }

    fn restart(&self) {
        self.cold.crash_and_reboot();
        self.hot.crash_and_reboot();
    }

    async fn put(&mut self, kms: &mut SimKms, version: u64, input: &[u8]) -> Bytes {
        let envelope = EncryptedBundle::seal(kms, OBJECT, version, input)
            .expect("available KMS seals the input");
        let bytes = Bytes::from(envelope.to_bytes());
        durable(&self.hot, &body(version), bytes.clone())
            .await
            .unwrap();
        durable(&self.hot, &pointer(version), Bytes::from_static(HOT))
            .await
            .unwrap();
        durable(
            &self.hot,
            "current",
            Bytes::copy_from_slice(&version.to_le_bytes()),
        )
        .await
        .unwrap();
        bytes
    }

    async fn current(&self) -> Result<u64, DiskError> {
        let bytes = self.hot.read_file("current").await?;
        let version = bytes
            .as_ref()
            .try_into()
            .map_err(|_| DiskError::Io("invalid current version".into()))?;
        Ok(u64::from_le_bytes(version))
    }

    async fn fresh_read(&self, kms: &SimKms, version: u64) -> Result<(Bytes, Vec<u8>), ReadError> {
        let route = self
            .hot
            .read_file(&pointer(version))
            .await
            .map_err(ReadError::Disk)?;
        let disk = match route.as_ref() {
            HOT => &self.hot,
            COLD => &self.cold,
            _ => return Err(ReadError::Disk(DiskError::Io("invalid placement".into()))),
        };
        let raw = disk
            .read_file(&body(version))
            .await
            .map_err(ReadError::Disk)?;
        let bundle = EncryptedBundle::from_bytes(&raw).map_err(ReadError::Crypto)?;
        let plain = bundle
            .open(kms, OBJECT, version)
            .map_err(ReadError::Crypto)?;
        Ok((route, plain))
    }

    async fn reads_from(&self, kms: &SimKms, version: u64, route: &[u8], expected: &[u8]) -> bool {
        self.fresh_read(kms, version)
            .await
            .is_ok_and(|(actual_route, actual)| {
                actual_route.as_ref() == route && actual == expected
            })
    }

    /// Copy the opaque envelope, including the original wrapping-key generation.
    async fn migrate(&mut self, version: u64, cut: Cut) -> Result<Transition, DiskError> {
        let name = body(version);
        if self.hot.read_file(&pointer(version)).await?.as_ref() == HOT {
            let source = self.hot.read_file(&name).await?;
            self.cold.write_file(&name, source).await?;
            if cut == Cut::ColdWritten {
                return Ok(Transition::Interrupted);
            }
            self.cold.fsync_file(&name).await?;
            if cut == Cut::ColdFileSynced {
                return Ok(Transition::Interrupted);
            }
            self.cold.fsync_dir("").await?;
            if cut == Cut::ColdDirectorySynced {
                return Ok(Transition::Interrupted);
            }
        }
        self.publish(version, cut).await
    }

    /// One scheduled publication by the current-version mover. Readers of older
    /// versions use their own durable pointer even after the head has moved on.
    async fn publish(&mut self, version: u64, cut: Cut) -> Result<Transition, DiskError> {
        if self.current().await? != version {
            return Ok(Transition::Superseded);
        }
        let name = body(version);
        let archived = self.cold.read_file(&name).await?;
        let placement = pointer(version);
        let already_cold = self.hot.read_file(&placement).await?.as_ref() == COLD;
        match self.hot.read_file(&name).await {
            Ok(source) if source != archived => {
                return Err(DiskError::Io("cold envelope mismatch".into()));
            }
            Ok(_) => {}
            Err(DiskError::NotFound(_)) if already_cold => return Ok(Transition::Complete),
            Err(err) => return Err(err),
        }
        if !already_cold {
            let temp = format!("{placement}.tmp");
            self.hot.write_file(&temp, Bytes::from_static(COLD)).await?;
            self.hot.fsync_file(&temp).await?;
            self.hot.rename(&temp, &placement).await?;
            if cut == Cut::PointerRenamed {
                return Ok(Transition::Interrupted);
            }
            self.hot.fsync_dir("").await?;
        }
        if cut == Cut::PointerDirectorySynced {
            return Ok(Transition::Interrupted);
        }
        self.hot.remove_file(&name).await?;
        if cut == Cut::HotUnlinked {
            return Ok(Transition::Interrupted);
        }
        self.hot.fsync_dir("").await?;
        Ok(Transition::Complete)
    }
}

fn record_check(
    probes: &ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    id: &str,
    key: &str,
    holds: bool,
    details: serde_json::Value,
) {
    probes.always(id, holds, details.clone());
    if !holds {
        oracle.record_violation(id, key, details.to_string());
    }
}

pub(crate) async fn run(
    topology: TopologySpec,
    seed: u64,
    probes: &ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    for probe_id in ENCRYPTED_ILM_ALWAYS_PROBES {
        probes.register_must_hit(probe_id, AssertionKind::Always);
    }
    for probe_id in ENCRYPTED_ILM_REACHABLE_PROBES {
        probes.register_must_hit(probe_id, AssertionKind::Reachable);
    }

    let rng = SimRng::from_seed(seed).fork("encrypted-lifecycle");
    let mut original = vec![0; 4097 + rng.gen_range_usize(512)];
    let mut replacement = vec![0; 3073 + rng.gen_range_usize(512)];
    rng.fill_bytes(&mut original);
    rng.fill_bytes(&mut replacement);
    let mut ops = 0;

    for cut in CUTS {
        let key = format!("{OBJECT}/{}:{cut:?}", topology.name);
        let mut tiers = Tiers::new(topology.name, &rng);
        let mut kms = SimKms::new(seed);
        let orig_digest = oracle.record_submitted_payload(&key, &original);
        let source = tiers.put(&mut kms, 1, &original).await;
        oracle.record_acked_put(&key, 1, "1".into(), orig_digest);

        let mid_move = cut == Cut::PointerRenamed;
        let copied_before_rotation = if mid_move {
            tiers.migrate(1, Cut::ColdDirectorySynced).await == Ok(Transition::Interrupted)
                && tiers.cold.read_file(&body(1)).await.as_ref() == Ok(&source)
        } else {
            false
        };
        let active_key = kms.rotate();
        let interrupted = if mid_move {
            tiers.publish(1, cut).await
        } else {
            tiers.migrate(1, cut).await
        };
        tiers.restart();
        let crash_hot_hash = tiers.hot.durable_state_hash();
        let crash_cold_hash = tiers.cold.durable_state_hash();

        // This reader starts after pointer rename lost power and consults a KMS
        // which is now unavailable. Inspect routing and the envelope independently
        // of the failed decrypt, then retry the same version after KMS recovery.
        let retained_during_outage = if mid_move {
            kms.set_available(false);
            let denied = matches!(
                tiers.fresh_read(&kms, 1).await,
                Err(ReadError::Crypto(EncryptionError::KmsUnavailable))
            );
            let route = tiers.hot.read_file(&pointer(1)).await;
            let stored = tiers.hot.read_file(&body(1)).await;
            let old_key = stored
                .as_ref()
                .ok()
                .and_then(|bytes| EncryptedBundle::from_bytes(bytes).ok())
                .is_some_and(|bundle| {
                    bundle.key_generation() == 1 && bundle.key_generation() != active_key
                });
            kms.set_available(true);
            ops += 2; // archival staging before rotation and a denied cold-start GET
            denied
                && tiers.current().await == Ok(1)
                && route.as_deref() == Ok(HOT)
                && stored.as_ref() == Ok(&source)
                && old_key
        } else {
            false
        };
        let expected_route = match cut {
            Cut::PointerDirectorySynced | Cut::HotUnlinked => COLD,
            _ => HOT,
        };
        let crash_read = tiers.fresh_read(&kms, 1).await;
        if let Ok((_, ref plain)) = crash_read {
            oracle.check_read_present(&key, 1, plain);
        }
        let after_crash = matches!(interrupted, Ok(Transition::Interrupted))
            && crash_read.is_ok_and(|(actual_route, actual)| {
                actual_route.as_ref() == expected_route && actual == original
            });
        record_check(
            probes,
            oracle,
            "encrypted_ilm.crash_preserves_readable_version",
            &key,
            after_crash,
            json!({"cut": format!("{cut:?}"), "topology": topology.name}),
        );

        let retry = tiers.migrate(1, Cut::Complete).await;
        tiers.restart();
        let retry_hot_hash = tiers.hot.durable_state_hash();
        let retry_cold_hash = tiers.cold.durable_state_hash();

        let envelope_matches = tiers
            .cold
            .read_file(&body(1))
            .await
            .is_ok_and(|bytes| bytes == source);
        let hot_removed = matches!(
            tiers.hot.read_file(&body(1)).await,
            Err(DiskError::NotFound(_))
        );
        let retry_read = tiers.fresh_read(&kms, 1).await;
        if let Ok((_, ref plain)) = retry_read {
            oracle.check_read_present(&key, 1, plain);
        }
        let complete = matches!(retry, Ok(Transition::Complete))
            && envelope_matches
            && hot_removed
            && retry_read.is_ok_and(|(actual_route, actual)| {
                actual_route.as_ref() == COLD && actual == original
            });
        record_check(
            probes,
            oracle,
            "encrypted_ilm.cold_copy_matches_envelope",
            &key,
            complete,
            json!({
                "cut": format!("{cut:?}"),
                "topology": topology.name,
                "envelope_matches": envelope_matches,
                "hot_removed": hot_removed,
            }),
        );
        if mid_move {
            let rotation_recovered =
                copied_before_rotation && retained_during_outage && after_crash && complete;
            if rotation_recovered {
                probes.reachable(
                    "encrypted_ilm.mid_move_rotation_outage_exercised",
                    json!({"topology": topology.name, "active_key_generation": active_key}),
                );
            }
            record_check(
                probes,
                oracle,
                "encrypted_ilm.rotation_during_transition_recovers",
                &key,
                rotation_recovered,
                json!({
                    "staged_before_rotation": copied_before_rotation,
                    "retained_during_outage": retained_during_outage,
                    "active_key_generation": active_key,
                    "version": 1,
                }),
            );
            trace.push(format!(
                "encrypted_ilm:{}:rotation={active_key}:staged={copied_before_rotation}:retained={retained_during_outage}",
                topology.name
            ));
        }
        trace.push(format!(
            "encrypted_ilm:{}:cut={cut:?}:recovered={after_crash}:retry={complete}:bytes={}:crash_hot={crash_hot_hash:02x?}:crash_cold={crash_cold_hash:02x?}:hot={retry_hot_hash:02x?}:cold={retry_cold_hash:02x?}",
            topology.name,
            source.len(),
        ));
        ops += 5; // PUT, interrupted move, GET, retry, GET
    }

    let final_key = format!("{OBJECT}/{}:outage-rotation", topology.name);
    let mut tiers = Tiers::new(topology.name, &rng);
    let mut kms = SimKms::new(seed);
    let v1_digest = oracle.record_submitted_payload(&final_key, &original);
    tiers.put(&mut kms, 1, &original).await;
    oracle.record_acked_put(&final_key, 1, "1".into(), v1_digest);

    tiers.cold.set_offline(true);
    let archive_down = matches!(
        tiers.migrate(1, Cut::Complete).await,
        Err(DiskError::Offline)
    ) && tiers.reads_from(&kms, 1, HOT, &original).await;
    record_check(
        probes,
        oracle,
        "encrypted_ilm.failed_archive_keeps_hot",
        &final_key,
        archive_down,
        json!({"topology": topology.name}),
    );

    tiers.cold.set_offline(false);
    let staged = tiers.migrate(1, Cut::ColdDirectorySynced).await;
    kms.rotate();
    let v2_digest = oracle.record_submitted_payload(&final_key, &replacement);
    tiers.put(&mut kms, 2, &replacement).await;
    oracle.record_acked_put(&final_key, 2, "2".into(), v2_digest);

    let stale = tiers.publish(1, Cut::Complete).await;
    tiers.restart();
    let fenced_v2 = tiers.fresh_read(&kms, 2).await;
    if let Ok((_, ref plain)) = fenced_v2 {
        oracle.check_read_present(&final_key, 2, plain);
    }
    let fenced = matches!(staged, Ok(Transition::Interrupted))
        && matches!(stale, Ok(Transition::Superseded))
        && tiers.current().await == Ok(2)
        && tiers.reads_from(&kms, 1, HOT, &original).await
        && fenced_v2.is_ok_and(|(route, plain)| route.as_ref() == HOT && plain == replacement);
    if fenced {
        probes.reachable(
            "encrypted_ilm.superseded_publish_fenced",
            json!({"topology": topology.name, "current_version": 2}),
        );
    }
    record_check(
        probes,
        oracle,
        "encrypted_ilm.stale_transition_preserves_current",
        &final_key,
        fenced,
        json!({"topology": topology.name}),
    );

    let archived = tiers.migrate(2, Cut::Complete).await;
    tiers.restart();
    tiers.cold.set_offline(true);
    let cold_offline = matches!(
        tiers.fresh_read(&kms, 2).await,
        Err(ReadError::Disk(DiskError::Offline))
    );
    tiers.cold.set_offline(false);
    kms.set_available(false);
    let denied = matches!(
        tiers.fresh_read(&kms, 2).await,
        Err(ReadError::Crypto(EncryptionError::KmsUnavailable))
    );
    kms.set_available(true);
    let recovered_v2 = tiers.fresh_read(&kms, 2).await;
    if let Ok((_, ref plain)) = recovered_v2 {
        oracle.check_read_present(&final_key, 2, plain);
    }
    let recovered = matches!(archived, Ok(Transition::Complete))
        && cold_offline
        && denied
        && recovered_v2.is_ok_and(|(route, plain)| route.as_ref() == COLD && plain == replacement)
        && tiers.reads_from(&kms, 1, HOT, &original).await;
    record_check(
        probes,
        oracle,
        "encrypted_ilm.kms_outage_and_recovery",
        &final_key,
        recovered,
        json!({"denied": denied, "cold_offline": cold_offline, "topology": topology.name}),
    );

    kms.disable_generation(1);
    let scoped = matches!(
        tiers.fresh_read(&kms, 1).await,
        Err(ReadError::Crypto(EncryptionError::KeyDisabled))
    ) && tiers.reads_from(&kms, 2, COLD, &replacement).await;
    record_check(
        probes,
        oracle,
        "encrypted_ilm.versioned_reads_after_rotation",
        &final_key,
        scoped,
        json!({"topology": topology.name}),
    );
    trace.push(format!(
        "encrypted_ilm:{}:archive_down={archive_down}:stale={fenced}:kms_recovered={recovered}:old_key_disabled={scoped}:hot={:02x?}:cold={:02x?}",
        topology.name,
        tiers.hot.durable_state_hash(),
        tiers.cold.durable_state_hash(),
    ));
    ops + 15
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::topology::TopologyKind;

    #[tokio::test]
    async fn publishing_before_cold_data_is_durable_loses_the_readable_copy() {
        let mut tiers = Tiers::new("4x4", &SimRng::from_seed(14));
        let mut kms = SimKms::new(14);
        let payload = b"known source";
        tiers.put(&mut kms, 1, payload).await;
        assert_eq!(
            tiers.migrate(1, Cut::ColdWritten).await.unwrap(),
            Transition::Interrupted
        );
        // Negative control: the copy is visible but has not reached durable storage.
        assert_eq!(
            tiers.publish(1, Cut::Complete).await.unwrap(),
            Transition::Complete
        );
        tiers.restart();
        assert!(!tiers.reads_from(&kms, 1, COLD, payload).await);
        assert!(matches!(
            tiers.fresh_read(&kms, 1).await,
            Err(ReadError::Disk(DiskError::NotFound(_)))
        ));
        assert!(matches!(
            tiers.hot.read_file(&body(1)).await,
            Err(DiskError::NotFound(_))
        ));
    }

    #[tokio::test]
    async fn equal_length_ciphertext_divergence_changes_durable_trace_and_oracle_catches_failures()
    {
        // Adversarial proof for the determinism trace gap: two equal-length encrypted
        // bundles on standalone `hot` and `cold` SimDiskIo instances MUST produce
        // distinct durable_state_hash values, and `run` embeds both hashes in `trace`.
        let rng_a = SimRng::from_seed(77);
        let rng_b = SimRng::from_seed(77);
        let mut tiers_a = Tiers::new("4x4", &rng_a);
        let mut tiers_b = Tiers::new("4x4", &rng_b);
        let mut kms_a = SimKms::new(101);
        let payload = b"identical-length-plaintext-payload";
        let bytes_a = tiers_a.put(&mut kms_a, 1, payload).await;
        // Construct an equal-length diverging ciphertext record on tiers_b (which previously
        // yielded the exact same `bytes={source.len()}` trace string before durable_state_hash).
        let mut mutated = bytes_a.to_vec();
        mutated[8] ^= 0x5a;
        let bytes_b = Bytes::from(mutated);
        durable(&tiers_b.hot, &body(1), bytes_b.clone())
            .await
            .unwrap();
        durable(&tiers_b.hot, &pointer(1), Bytes::from_static(HOT))
            .await
            .unwrap();
        durable(
            &tiers_b.hot,
            "current",
            Bytes::copy_from_slice(&1u64.to_le_bytes()),
        )
        .await
        .unwrap();
        assert_eq!(bytes_a.len(), bytes_b.len());
        assert_ne!(bytes_a, bytes_b);
        assert_ne!(
            tiers_a.hot.durable_state_hash(),
            tiers_b.hot.durable_state_hash(),
            "equal-length encrypted bundles on hot tier must yield distinct durable hashes"
        );

        assert_eq!(
            tiers_a.migrate(1, Cut::Complete).await.unwrap(),
            Transition::Complete
        );
        assert_eq!(
            tiers_b.migrate(1, Cut::Complete).await.unwrap(),
            Transition::Complete
        );
        tiers_a.restart();
        tiers_b.restart();
        assert_ne!(
            tiers_a.cold.durable_state_hash(),
            tiers_b.cold.durable_state_hash(),
            "equal-length encrypted bundles on cold tier must yield distinct durable hashes"
        );

        let probes = ProbeRegistry::new();
        let mut oracle = ConsistencyOracle::new(probes.clone());
        let mut trace = Vec::new();
        let ops = run(
            TopologyKind::FourByFour.spec(),
            2026,
            &probes,
            &mut oracle,
            &mut trace,
        )
        .await;
        assert!(ops > 0);
        assert!(oracle.violations().is_empty());
        assert!(probes.unhit_must_hit().is_empty());
        let cut_traces: Vec<&String> = trace.iter().filter(|line| line.contains(":cut=")).collect();
        assert_eq!(cut_traces.len(), CUTS.len());
        for line in cut_traces {
            assert!(line.contains("crash_hot=[") && line.contains("crash_cold=["));
            assert!(line.contains(":hot=[") && line.contains(":cold=["));
        }
        assert!(
            trace
                .last()
                .is_some_and(|summary| summary.contains(":hot=[") && summary.contains(":cold=[")),
            "final summary trace must record both hot and cold durable_state_hash"
        );

        // Negative control: failed invariant check must record a ConsistencyOracle violation.
        record_check(
            &probes,
            &mut oracle,
            "encrypted_ilm.cold_copy_matches_envelope",
            "ilm/archive/object/negative",
            false,
            json!({"reason": "tampered cold envelope"}),
        );
        assert_eq!(oracle.violations().len(), 1);
        assert_eq!(
            oracle.violations()[0].invariant,
            "encrypted_ilm.cold_copy_matches_envelope"
        );
    }
}
