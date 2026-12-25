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

//! Deterministic model for `rustfs/rustfs#10949`:
//! one failed MRF checkpoint or legacy journal read at startup must retry with
//! bounded exponential backoff (`0.5s ..= 30s`) and drive-recovery wakeup
//! rather than latching `replay_readable = false` until process restart, while
//! permanent CRC corruption must remain failed-closed with on-disk evidence
//! untouched.

use crate::ecstore::{PutConditions, SimCluster, fsync_dir_chain};
use crate::oracle::ConsistencyOracle;
use crate::topology::{TopologyKind, TopologySpec};
use bytes::Bytes;
use rustfs_dst_faults::probe::ProbeRegistry;
use rustfs_dst_runtime::clock::Clock;
use rustfs_dst_runtime::disk::{DiskError, DiskIo, SimDiskIo};
use rustfs_dst_runtime::rng::SimRng;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::time::Duration;

const MRF_DIR: &str = ".rustfs.sys/mrf";
const COMMIT_MANIFEST_PATH: &str = ".rustfs.sys/mrf/.heal-mrf-commit.0.bin";
const SNAPSHOT_PAYLOAD_PATH: &str = ".rustfs.sys/mrf/.heal-mrf-snapshot.0.bin";
const LEGACY_SCOPED_PATH: &str = ".rustfs.sys/buckets/.heal/mrf/journal-scoped.bin";
const BASE_BACKOFF_MS: u64 = 500;
const MAX_BACKOFF_MS: u64 = 30_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExecutionMode {
    Fixed10949,
    MutantOneShotLatch10949,
    MutantLegacySwallowError,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct CommittedManifest {
    owner: u64,
    sequence: u64,
    payload_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct DurableObligation {
    bucket: String,
    object: String,
    version_id: String,
    incarnation_id: u64,
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn compute_retry_backoff_ms(attempts: u32) -> u64 {
    let factor = 1u64.checked_shl(attempts.min(16)).unwrap_or(u64::MAX);
    BASE_BACKOFF_MS.saturating_mul(factor).min(MAX_BACKOFF_MS)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AdmissionError {
    Persistence,
}

struct SimMrfStartupConsumer {
    mode: ExecutionMode,
    disk: SimDiskIo,
    owner: u64,
    next_sequence: u64,
    replay_readable: bool,
    retry_attempts: u32,
    next_retry_ms: u64,
    retry_recovered_total: u64,
    retry_failed_total: u64,
    durable_admission_failed_total: u64,
    obligations: Vec<DurableObligation>,
}

impl SimMrfStartupConsumer {
    async fn write_committed_checkpoint(
        disk: &SimDiskIo,
        owner: u64,
        sequence: u64,
        obligations: &[DurableObligation],
    ) {
        let payload = serde_json::to_vec(obligations).expect("encode MRF obligations");
        let manifest = CommittedManifest {
            owner,
            sequence,
            payload_sha256: sha256_hex(&payload),
        };
        let manifest_bytes = serde_json::to_vec(&manifest).expect("encode MRF manifest");
        disk.write_file(SNAPSHOT_PAYLOAD_PATH, Bytes::from(payload))
            .await
            .expect("write MRF snapshot payload");
        disk.fsync_file(SNAPSHOT_PAYLOAD_PATH)
            .await
            .expect("fsync MRF snapshot payload");
        disk.write_file(COMMIT_MANIFEST_PATH, Bytes::from(manifest_bytes))
            .await
            .expect("write MRF commit manifest");
        disk.fsync_file(COMMIT_MANIFEST_PATH)
            .await
            .expect("fsync MRF commit manifest");
        fsync_dir_chain(disk, MRF_DIR)
            .await
            .expect("fsync MRF dir chain");
    }

    async fn write_legacy_scoped_journal(disk: &SimDiskIo, obligations: &[DurableObligation]) {
        let payload = serde_json::to_vec(obligations).expect("encode legacy journal");
        disk.write_file(LEGACY_SCOPED_PATH, Bytes::from(payload))
            .await
            .expect("write legacy scoped journal");
        disk.fsync_file(LEGACY_SCOPED_PATH)
            .await
            .expect("fsync legacy scoped journal");
    }

    async fn read_replay_source(
        mode: ExecutionMode,
        disk: &SimDiskIo,
        inject_legacy_read_timeout: bool,
    ) -> Result<Option<(u64, Vec<DurableObligation>)>, String> {
        match disk.read_file(COMMIT_MANIFEST_PATH).await {
            Ok(raw_manifest) => {
                let manifest: CommittedManifest = serde_json::from_slice(&raw_manifest)
                    .map_err(|err| format!("corrupt MRF manifest: {err}"))?;
                let raw_payload = disk
                    .read_file(SNAPSHOT_PAYLOAD_PATH)
                    .await
                    .map_err(|err| format!("MRF checkpoint payload unavailable: {err}"))?;
                if sha256_hex(&raw_payload) != manifest.payload_sha256 {
                    return Err("corrupt MRF checkpoint payload digest".to_string());
                }
                let decoded: Vec<DurableObligation> = serde_json::from_slice(&raw_payload)
                    .map_err(|err| format!("corrupt MRF payload records: {err}"))?;
                return Ok(Some((manifest.sequence.saturating_add(1), decoded)));
            }
            Err(DiskError::NotFound(_)) => {}
            Err(err) => return Err(format!("MRF checkpoint storage is unavailable: {err}")),
        }

        // Legacy `.heal-mrf-scoped.journal` fallback after manifests confirmed absent.
        let legacy_read = if inject_legacy_read_timeout {
            Err(DiskError::Offline)
        } else {
            disk.read_file(LEGACY_SCOPED_PATH).await
        };
        match legacy_read {
            Ok(raw_legacy) => {
                let decoded: Vec<DurableObligation> = serde_json::from_slice(&raw_legacy)
                    .map_err(|err| format!("corrupt legacy MRF journal: {err}"))?;
                Ok(Some((1, decoded)))
            }
            Err(DiskError::NotFound(_)) => Ok(None),
            Err(err) => {
                if mode == ExecutionMode::MutantLegacySwallowError {
                    // Pre-fix `read_journal` defect: discards disk I/O errors as `None`.
                    Ok(None)
                } else {
                    Err(format!("MRF legacy journal storage is unavailable: {err}"))
                }
            }
        }
    }

    async fn start(
        mode: ExecutionMode,
        disk: SimDiskIo,
        owner: u64,
        now_ms: u64,
        inject_legacy_read_timeout: bool,
    ) -> Self {
        let mut consumer = Self {
            mode,
            disk,
            owner,
            next_sequence: 1,
            replay_readable: false,
            retry_attempts: 0,
            next_retry_ms: now_ms.saturating_add(compute_retry_backoff_ms(0)),
            retry_recovered_total: 0,
            retry_failed_total: 0,
            durable_admission_failed_total: 0,
            obligations: Vec::new(),
        };
        if let Ok(source) =
            Self::read_replay_source(mode, &consumer.disk, inject_legacy_read_timeout).await
        {
            consumer.adopt_source(source).await;
        }
        consumer
    }

    async fn adopt_source(&mut self, source: Option<(u64, Vec<DurableObligation>)>) {
        self.replay_readable = true;
        if let Some((next_seq, entries)) = source {
            self.next_sequence = next_seq;
            self.obligations = entries;
            if !self.obligations.is_empty() {
                Self::write_committed_checkpoint(
                    &self.disk,
                    self.owner,
                    self.next_sequence,
                    &self.obligations,
                )
                .await;
                self.next_sequence = self.next_sequence.saturating_add(1);
            }
        }
    }

    async fn on_tick_or_recovery(&mut self, now_ms: u64, force_recovery_probe: bool) {
        if self.replay_readable || self.mode == ExecutionMode::MutantOneShotLatch10949 {
            return;
        }
        if !force_recovery_probe && now_ms < self.next_retry_ms {
            return;
        }
        match Self::read_replay_source(self.mode, &self.disk, false).await {
            Ok(source) => {
                self.retry_recovered_total += 1;
                self.adopt_source(source).await;
            }
            Err(_) => {
                self.retry_attempts = self.retry_attempts.saturating_add(1);
                self.retry_failed_total += 1;
                self.next_retry_ms =
                    now_ms.saturating_add(compute_retry_backoff_ms(self.retry_attempts));
            }
        }
    }

    async fn admit_partial_write(
        &mut self,
        obligation: DurableObligation,
    ) -> Result<(), AdmissionError> {
        if !self.replay_readable {
            self.durable_admission_failed_total += 1;
            return Err(AdmissionError::Persistence);
        }
        self.obligations.push(obligation);
        Self::write_committed_checkpoint(
            &self.disk,
            self.owner,
            self.next_sequence,
            &self.obligations,
        )
        .await;
        self.next_sequence = self.next_sequence.saturating_add(1);
        Ok(())
    }

    async fn dispatch_repairs(&mut self, cluster: &SimCluster, coordinator: &str) -> usize {
        if !self.replay_readable {
            return 0;
        }
        let mut repaired = 0usize;
        let mut remaining = Vec::new();
        for item in self.obligations.drain(..) {
            if cluster
                .heal_object(coordinator, &item.bucket, &item.object)
                .await
                .is_ok()
            {
                repaired += 1;
            } else {
                remaining.push(item);
            }
        }
        self.obligations = remaining;
        Self::write_committed_checkpoint(
            &self.disk,
            self.owner,
            self.next_sequence,
            &self.obligations,
        )
        .await;
        self.next_sequence = self.next_sequence.saturating_add(1);
        repaired
    }
}

async fn count_physical_shards(
    cluster: &SimCluster,
    bucket: &str,
    key: &str,
    version_id: &str,
) -> usize {
    let path = format!("{bucket}/{key}/{version_id}/part.1");
    let mut present = 0usize;
    for (node, drive, _) in cluster.drive_slots() {
        if cluster.nodes[&node].disks[drive]
            .read_file(&path)
            .await
            .is_ok()
        {
            present += 1;
        }
    }
    present
}

struct RunVerdict {
    startup_failed_closed: bool,
    backoff_recovered_without_restart: bool,
    post_recovery_admission_succeeded: bool,
    physical_shards_full_parity: bool,
    legacy_journal_failed_closed_and_recovered: bool,
    corrupt_checkpoint_retained_untouched: bool,
    s3_get_quorum_passed: bool,
    ops: u64,
}

async fn execute_issue_10949_run(
    topology: TopologySpec,
    seed: u64,
    mode: ExecutionMode,
) -> RunVerdict {
    // Use an EC parity >= 1 cluster for physical partial-write shard verification
    // when the campaign topology is 1x1 / EC:0.
    let ec_spec = if topology.parity_shards >= 1 && topology.nodes >= 2 {
        topology
    } else {
        TopologyKind::ThreeByTwo.spec()
    };
    let cluster = SimCluster::new(ec_spec, seed);
    let nodes = ec_spec.node_ids();
    let coordinator = &nodes[0];
    let peer = &nodes[nodes.len() - 1];
    let bucket = "bkt-10949";
    let mut ops = 0u64;

    // 1. Crash one peer so quorum writes succeed with missing physical shards (`N - peer_drives`).
    cluster.crash_node(peer);
    let prior_payload = b"prior-partial-write-payload-10949";
    let prior_put = cluster
        .put_object(
            coordinator,
            bucket,
            "prior-partial",
            prior_payload,
            PutConditions::default(),
        )
        .await
        .expect("degraded quorum PUT succeeds");
    ops += 1;

    let pre_heal_shards =
        count_physical_shards(&cluster, bucket, "prior-partial", &prior_put.version_id).await;
    assert!(pre_heal_shards < ec_spec.total_drives);

    // Persist committed MRF checkpoint (seq=1) on coordinator's local disk 0.
    let coord_disk = (*cluster.nodes[coordinator].disks[0]).clone();
    SimMrfStartupConsumer::write_committed_checkpoint(
        &coord_disk,
        101,
        1,
        &[DurableObligation {
            bucket: bucket.to_string(),
            object: "prior-partial".to_string(),
            version_id: prior_put.version_id.clone(),
            incarnation_id: 1,
        }],
    )
    .await;

    // 2. Simulate coordinator restart while local disk 0 experiences a transient read error.
    coord_disk.set_offline(true);
    let mut now_ms = cluster.clock.now_instant().as_millis();
    let mut consumer =
        SimMrfStartupConsumer::start(mode, coord_disk.clone(), 102, now_ms, false).await;

    let rejected_while_unreadable = consumer
        .admit_partial_write(DurableObligation {
            bucket: bucket.to_string(),
            object: "rejected-during-boot-fault".to_string(),
            version_id: "v-rejected".to_string(),
            incarnation_id: 1,
        })
        .await
        .is_err();
    let startup_failed_closed = !consumer.replay_readable
        && rejected_while_unreadable
        && consumer.durable_admission_failed_total == 1;

    // Retry #1 at +500ms still hits transient read fault -> backoff doubles to 1000ms.
    cluster.clock.advance(Duration::from_millis(500));
    now_ms = cluster.clock.now_instant().as_millis();
    consumer.on_tick_or_recovery(now_ms, false).await;

    // 3. Clear transient local read fault WITHOUT restarting the consumer, advance virtual clock
    //    past the 1000ms exponential backoff window, and admit a second degraded partial write.
    coord_disk.set_offline(false);
    cluster.clock.advance(Duration::from_millis(1_000));
    now_ms = cluster.clock.now_instant().as_millis();
    consumer.on_tick_or_recovery(now_ms, false).await;

    let backoff_recovered_without_restart =
        consumer.replay_readable && consumer.retry_recovered_total == 1;

    let post_put = cluster
        .put_object(
            coordinator,
            bucket,
            "post-recovery-partial",
            b"post-recovery-degraded-write-10949",
            PutConditions::default(),
        )
        .await
        .expect("second degraded quorum PUT succeeds at S3 layer");
    ops += 1;

    let post_recovery_admission_succeeded = consumer
        .admit_partial_write(DurableObligation {
            bucket: bucket.to_string(),
            object: "post-recovery-partial".to_string(),
            version_id: post_put.version_id.clone(),
            incarnation_id: 1,
        })
        .await
        .is_ok();

    // S3 GET succeeds even before peer repair (demonstrating why S3-only oracles missed #10949).
    let got_prior = cluster
        .get_object(coordinator, bucket, "prior-partial")
        .await
        .expect("quorum GET prior");
    let got_post = cluster
        .get_object(coordinator, bucket, "post-recovery-partial")
        .await
        .expect("quorum GET post");
    ops += 2;
    let s3_get_quorum_passed = got_prior.payload.as_slice() == prior_payload
        && got_post.payload.as_slice() == b"post-recovery-degraded-write-10949";

    // Restart peer and dispatch MRF repairs: physical shard count must reach full N/N parity.
    cluster.restart_node(peer);
    consumer.dispatch_repairs(&cluster, coordinator).await;
    let prior_shards =
        count_physical_shards(&cluster, bucket, "prior-partial", &prior_put.version_id).await;
    let post_shards = count_physical_shards(
        &cluster,
        bucket,
        "post-recovery-partial",
        &post_put.version_id,
    )
    .await;
    let physical_shards_full_parity = prior_shards == ec_spec.total_drives
        && post_shards == ec_spec.total_drives
        && consumer.obligations.is_empty();

    // 4. Legacy `.heal-mrf-scoped.journal` transient read error (after manifests returned NotFound)
    //    must fail closed, then recover once the journal becomes readable.
    let legacy_disk = SimDiskIo::new("legacy-10949", SimRng::from_seed(seed ^ 0x0010_949A));
    SimMrfStartupConsumer::write_legacy_scoped_journal(
        &legacy_disk,
        &[DurableObligation {
            bucket: bucket.to_string(),
            object: "legacy-journal-key".to_string(),
            version_id: "v-legacy".to_string(),
            incarnation_id: 1,
        }],
    )
    .await;
    let mut legacy_consumer =
        SimMrfStartupConsumer::start(mode, legacy_disk.clone(), 202, 0, true).await;
    let legacy_failed_closed = !legacy_consumer.replay_readable;
    legacy_consumer.on_tick_or_recovery(500, true).await;
    let legacy_keys: BTreeSet<_> = legacy_consumer
        .obligations
        .iter()
        .map(|o| o.object.as_str())
        .collect();
    let legacy_journal_failed_closed_and_recovered = legacy_failed_closed
        && legacy_consumer.replay_readable
        && legacy_keys.contains("legacy-journal-key");

    // 5. Permanent CRC/digest corruption must remain failed-closed and byte-for-byte untouched.
    let corrupt_disk = SimDiskIo::new("corrupt-10949", SimRng::from_seed(seed ^ 0x0010_949B));
    SimMrfStartupConsumer::write_committed_checkpoint(
        &corrupt_disk,
        303,
        1,
        &[DurableObligation {
            bucket: bucket.to_string(),
            object: "corrupt-protected-key".to_string(),
            version_id: "v-corrupt".to_string(),
            incarnation_id: 1,
        }],
    )
    .await;
    let mut raw = corrupt_disk
        .read_file(SNAPSHOT_PAYLOAD_PATH)
        .await
        .expect("read snapshot")
        .to_vec();
    *raw.last_mut().expect("non-empty payload") ^= 0x01;
    corrupt_disk
        .write_file(SNAPSHOT_PAYLOAD_PATH, Bytes::from(raw.clone()))
        .await
        .expect("inject payload corruption");
    let manifest_before = corrupt_disk
        .read_file(COMMIT_MANIFEST_PATH)
        .await
        .expect("read manifest");

    let mut corrupt_consumer =
        SimMrfStartupConsumer::start(mode, corrupt_disk.clone(), 304, 0, false).await;
    for tick_ms in [500u64, 1_500, 3_500, 7_500, 40_000] {
        corrupt_consumer.on_tick_or_recovery(tick_ms, false).await;
    }
    let payload_after = corrupt_disk
        .read_file(SNAPSHOT_PAYLOAD_PATH)
        .await
        .expect("corrupt payload retained");
    let manifest_after = corrupt_disk
        .read_file(COMMIT_MANIFEST_PATH)
        .await
        .expect("corrupt manifest retained");
    let corrupt_checkpoint_retained_untouched = !corrupt_consumer.replay_readable
        && payload_after.as_ref() == raw.as_slice()
        && manifest_after == manifest_before;

    RunVerdict {
        startup_failed_closed,
        backoff_recovered_without_restart,
        post_recovery_admission_succeeded,
        physical_shards_full_parity,
        legacy_journal_failed_closed_and_recovered,
        corrupt_checkpoint_retained_untouched,
        s3_get_quorum_passed,
        ops,
    }
}

/// G30. Deterministic DST scenario modeling `rustfs/rustfs#10949`:
/// transient MRF checkpoint or legacy journal startup read failures fail closed
/// during the fault, automatically recover via bounded exponential backoff
/// without restarting the process, restore full physical shard parity (`N / N`),
/// and retain genuinely corrupt checkpoints untouched.
pub(crate) async fn run_mrf_startup_checkpoint_retry_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let fixed = execute_issue_10949_run(topology, seed, ExecutionMode::Fixed10949).await;
    let mutant_latch = execute_issue_10949_run(
        topology,
        seed ^ 0x10949,
        ExecutionMode::MutantOneShotLatch10949,
    )
    .await;
    let mutant_legacy = execute_issue_10949_run(
        topology,
        seed ^ 0x20949,
        ExecutionMode::MutantLegacySwallowError,
    )
    .await;

    let latch_mutant_caught = mutant_latch.s3_get_quorum_passed
        && !mutant_latch.backoff_recovered_without_restart
        && !mutant_latch.post_recovery_admission_succeeded
        && !mutant_latch.physical_shards_full_parity;
    let legacy_mutant_caught = !mutant_legacy.legacy_journal_failed_closed_and_recovered;
    let mutants_detected = latch_mutant_caught && legacy_mutant_caught;

    probes.always(
        "mrf_startup_checkpoint_retry.startup_fault_fails_closed",
        fixed.startup_failed_closed,
        json!({ "startup_failed_closed": fixed.startup_failed_closed }),
    );
    probes.always(
        "mrf_startup_checkpoint_retry.backoff_recovers_without_restart",
        fixed.backoff_recovered_without_restart && fixed.post_recovery_admission_succeeded,
        json!({
            "recovered": fixed.backoff_recovered_without_restart,
            "post_recovery_admitted": fixed.post_recovery_admission_succeeded,
        }),
    );
    probes.always(
        "mrf_startup_checkpoint_retry.physical_shards_converge_to_full_parity",
        fixed.physical_shards_full_parity && fixed.s3_get_quorum_passed,
        json!({
            "physical_full_parity": fixed.physical_shards_full_parity,
            "s3_get_quorum_passed": fixed.s3_get_quorum_passed,
        }),
    );
    probes.always(
        "mrf_startup_checkpoint_retry.legacy_journal_fails_closed_and_recovers",
        fixed.legacy_journal_failed_closed_and_recovered,
        json!({
            "legacy_recovered": fixed.legacy_journal_failed_closed_and_recovered,
        }),
    );
    probes.always(
        "mrf_startup_checkpoint_retry.permanent_corruption_retained_untouched",
        fixed.corrupt_checkpoint_retained_untouched,
        json!({
            "corrupt_retained": fixed.corrupt_checkpoint_retained_untouched,
        }),
    );
    probes.always(
        "mrf_startup_checkpoint_retry.mutants_10949_and_legacy_swallow_rejected",
        mutants_detected,
        json!({
            "latch_mutant_caught": latch_mutant_caught,
            "legacy_mutant_caught": legacy_mutant_caught,
        }),
    );

    if !fixed.startup_failed_closed
        || !fixed.backoff_recovered_without_restart
        || !fixed.post_recovery_admission_succeeded
        || !fixed.physical_shards_full_parity
        || !fixed.legacy_journal_failed_closed_and_recovered
        || !fixed.corrupt_checkpoint_retained_untouched
    {
        oracle.record_violation(
            "mrf_startup_checkpoint_retry_10949",
            "bkt-10949/prior-partial",
            format!(
                "issue #10949 invariant failed: closed={} recovered={} post_admit={} parity={} legacy={} corrupt={}",
                fixed.startup_failed_closed,
                fixed.backoff_recovered_without_restart,
                fixed.post_recovery_admission_succeeded,
                fixed.physical_shards_full_parity,
                fixed.legacy_journal_failed_closed_and_recovered,
                fixed.corrupt_checkpoint_retained_untouched,
            ),
        );
    }
    if !mutants_detected {
        oracle.record_violation(
            "mrf_startup_checkpoint_retry_mutant_sensitivity",
            "bkt-10949/prior-partial",
            format!(
                "mutant sensitivity failed: latch_caught={latch_mutant_caught}, legacy_caught={legacy_mutant_caught}"
            ),
        );
    }

    trace.push(format!(
        "mrf_startup_checkpoint_retry:topology={}:drives={}:closed={}:recovered={}:post_admit={}:parity={}:legacy={}:corrupt={}:mutants={mutants_detected}",
        topology.name,
        topology.total_drives,
        fixed.startup_failed_closed,
        fixed.backoff_recovered_without_restart,
        fixed.post_recovery_admission_succeeded,
        fixed.physical_shards_full_parity,
        fixed.legacy_journal_failed_closed_and_recovered,
        fixed.corrupt_checkpoint_retained_untouched,
    ));

    fixed.ops + mutant_latch.ops + mutant_legacy.ops
}
