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
//! one failed MRF committed-checkpoint or legacy journal
//! (`buckets/.heal/mrf/journal-scoped.bin` / `buckets/.heal/mrf/journal.bin`
//! under `.rustfs.sys/`) read at startup must fail closed during the outage and
//! retry with bounded exponential backoff (`0.5s ..= 30s`) and drive-recovery
//! wakeup rather than latching `replay_readable = false` until process restart,
//! while preserving buffered live best-effort hints, keeping
//! `guarded_publication_unknown` halted until restart, and leaving permanent
//! CRC/digest corruption failed-closed and byte-for-byte untouched.

use crate::ecstore::{ClusterSimConfig, PutConditions, SimCluster, fsync_dir_chain};
use crate::oracle::ConsistencyOracle;
use crate::topology::{TopologyKind, TopologySpec};
use bytes::Bytes;
use rustfs_dst_faults::probe::{AssertionKind, ProbeRegistry};
use rustfs_dst_runtime::clock::{Clock, SimClock, SimInstant};
use rustfs_dst_runtime::disk::{
    DiskError, DiskFaultConfig, DiskIo, DiskMediaClass, DiskPerfConfig, SimDiskIo,
};
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

const META_ROOT: &str = ".rustfs.sys";
const LEGACY_JOURNAL_DIR: &str = ".rustfs.sys/buckets/.heal/mrf";
const PAYLOAD_PATHS: [&str; 2] = [
    ".rustfs.sys/.heal-mrf-snapshot.0.bin",
    ".rustfs.sys/.heal-mrf-snapshot.1.bin",
];
const MANIFEST_PATHS: [&str; 2] = [
    ".rustfs.sys/.heal-mrf-commit.0.bin",
    ".rustfs.sys/.heal-mrf-commit.1.bin",
];
const LEGACY_SCOPED_JOURNAL_PATH: &str = ".rustfs.sys/buckets/.heal/mrf/journal-scoped.bin";
const LEGACY_MIRROR_JOURNAL_PATH: &str = ".rustfs.sys/buckets/.heal/mrf/journal.bin";

const BASE_BACKOFF: Duration = Duration::from_millis(500);
const MIN_BACKOFF_FLOOR: Duration = Duration::from_millis(50);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
const DISK_RECOVERY_READ_TIMEOUT: Duration = Duration::from_millis(5);
const GRAY_STALL_SLOWDOWN_FACTOR: u32 = 10_000;

const REQUIRED_PROBES: [&str; 6] = [
    "mrf_startup_checkpoint_retry.startup_fault_fails_closed",
    "mrf_startup_checkpoint_retry.backoff_recovers_without_restart",
    "mrf_startup_checkpoint_retry.physical_shards_converge_to_full_parity",
    "mrf_startup_checkpoint_retry.legacy_journal_fails_closed_and_recovers",
    "mrf_startup_checkpoint_retry.permanent_corruption_retained_untouched",
    "mrf_startup_checkpoint_retry.mutants_10949_and_legacy_swallow_rejected",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExecutionMode {
    Fixed10949,
    MutantOneShotLatch10949,
    MutantLegacySwallowError,
    MutantBypassBackoffGate,
    MutantAutoClearGuardedHalt,
    MutantDropBufferedBestEffort,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct CommittedManifest {
    owner: u64,
    sequence: u64,
    payload_len: usize,
    payload_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct DurableObligation {
    bucket: String,
    object: String,
    version_id: String,
    incarnation_id: u64,
    durable: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CommittedSnapshot {
    manifest: CommittedManifest,
    obligations: Vec<DurableObligation>,
    slot: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SnapshotPublication {
    owner: u64,
    sequence: u64,
    slot: usize,
    payload_replicas: usize,
    manifest_replicas: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ReplicaIoError {
    IncompleteTimeout,
    Disk(DiskError),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SnapshotScanError {
    Corrupt(String),
    Conflict,
    NoWritableReplica,
    ManifestOutcomeUnknown,
    IncompleteScan(String),
    DiskUnavailable(String),
}

impl SnapshotScanError {
    fn is_incomplete_scan(&self) -> bool {
        matches!(self, Self::IncompleteScan(_))
    }
}

#[derive(Clone, Debug)]
struct StartupReplayRetry {
    attempts: u32,
    next_retry: SimInstant,
    last_error: SnapshotScanError,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ReplaySource {
    Committed(CommittedSnapshot),
    Legacy(Vec<DurableObligation>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AdmissionError {
    Persistence,
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn compute_mrf_replay_retry_backoff(attempts: u32, base: Duration) -> Duration {
    let floor = base.max(MIN_BACKOFF_FLOOR);
    let factor = 1u32.checked_shl(attempts.min(16)).unwrap_or(u32::MAX);
    floor.saturating_mul(factor).min(MAX_BACKOFF)
}

fn cluster_perf_config() -> DiskPerfConfig {
    DiskPerfConfig {
        media: DiskMediaClass::Flash,
        base_read_latency_us: 2,
        base_write_latency_us: 2,
        base_fsync_latency_us: 2,
        base_list_latency_us: 2,
        max_iops: 1_000_000,
        max_bytes_per_sec: 10 * 1024 * 1024 * 1024,
        gray_slowdown_factor: 1,
        fg_priority_queue: true,
    }
}

async fn bounded_read_optional(
    disk: &SimDiskIo,
    clock: &SimClock,
    path: &str,
) -> Result<Option<Bytes>, ReplicaIoError> {
    let started = clock.now_instant();
    match disk.read_file(path).await {
        Ok(bytes) => {
            if clock.now_instant().saturating_duration_since(started) > DISK_RECOVERY_READ_TIMEOUT {
                Err(ReplicaIoError::IncompleteTimeout)
            } else {
                Ok(Some(bytes))
            }
        }
        Err(DiskError::NotFound(_)) => Ok(None),
        Err(err) => Err(ReplicaIoError::Disk(err)),
    }
}

async fn atomic_write_durable_file(
    disk: &SimDiskIo,
    parent_dir: &str,
    final_path: &str,
    owner: u64,
    sequence: u64,
    bytes: Bytes,
) -> Result<(), DiskError> {
    let tmp_path = format!("{final_path}.tmp.{owner}.{sequence}");
    disk.write_file(&tmp_path, bytes).await?;
    disk.fsync_file(&tmp_path).await?;
    disk.rename(&tmp_path, final_path).await?;
    fsync_dir_chain(disk, parent_dir).await
}

fn decode_manifest(raw: &[u8]) -> Result<CommittedManifest, SnapshotScanError> {
    let manifest: CommittedManifest = serde_json::from_slice(raw)
        .map_err(|err| SnapshotScanError::Corrupt(format!("corrupt MRF manifest: {err}")))?;
    if manifest.owner == 0 || manifest.sequence == 0 || manifest.sequence == u64::MAX {
        return Err(SnapshotScanError::Corrupt(
            "invalid MRF manifest identity".to_string(),
        ));
    }
    Ok(manifest)
}

fn validate_and_decode_payload(
    manifest: &CommittedManifest,
    raw_payload: &[u8],
) -> Result<Vec<DurableObligation>, SnapshotScanError> {
    if raw_payload.len() != manifest.payload_len
        || sha256_hex(raw_payload) != manifest.payload_sha256
    {
        return Err(SnapshotScanError::Corrupt(
            "corrupt MRF checkpoint payload digest".to_string(),
        ));
    }
    serde_json::from_slice(raw_payload)
        .map_err(|err| SnapshotScanError::Corrupt(format!("corrupt MRF payload records: {err}")))
}

fn select_snapshot(
    selected: &mut Option<CommittedSnapshot>,
    candidate: CommittedSnapshot,
) -> Result<(), SnapshotScanError> {
    if let Some(current) = selected {
        if current.manifest.sequence == candidate.manifest.sequence
            && (current.manifest != candidate.manifest
                || current.obligations != candidate.obligations)
        {
            return Err(SnapshotScanError::Conflict);
        }
        if current.manifest.sequence >= candidate.manifest.sequence {
            return Ok(());
        }
    }
    *selected = Some(candidate);
    Ok(())
}

/// Multi-disk, 2-slot committed checkpoint scanner modeling
/// `mrf_queue::snapshot::read_committed_with_stats`.
async fn read_committed_across_disks(
    disks: &[Arc<SimDiskIo>],
    clock: &SimClock,
) -> Result<Option<CommittedSnapshot>, SnapshotScanError> {
    let mut selected: Option<CommittedSnapshot> = None;
    let mut damaged: Option<SnapshotScanError> = None;
    let mut incomplete: Option<SnapshotScanError> = None;
    let mut unresolved_payloads: Vec<(CommittedManifest, SnapshotScanError)> = Vec::new();
    let mut identities: BTreeMap<u64, CommittedManifest> = BTreeMap::new();

    for disk in disks {
        let slot_manifests = [
            bounded_read_optional(disk, clock, MANIFEST_PATHS[0]).await,
            bounded_read_optional(disk, clock, MANIFEST_PATHS[1]).await,
        ];
        for (slot, manifest_res) in slot_manifests.into_iter().enumerate() {
            let raw_manifest = match manifest_res {
                Ok(Some(bytes)) => bytes,
                Ok(None) => continue,
                Err(ReplicaIoError::IncompleteTimeout) => {
                    incomplete.get_or_insert_with(|| {
                        SnapshotScanError::IncompleteScan(format!(
                            "MRF checkpoint manifest read timed out on {}",
                            disk.id()
                        ))
                    });
                    continue;
                }
                Err(ReplicaIoError::Disk(err)) => {
                    damaged = Some(SnapshotScanError::DiskUnavailable(err.to_string()));
                    continue;
                }
            };

            let header = match decode_manifest(&raw_manifest) {
                Ok(header) => header,
                Err(err) => {
                    damaged = Some(err);
                    continue;
                }
            };

            if identities.get(&header.sequence) == Some(&header) {
                continue;
            }

            let raw_payload = match bounded_read_optional(disk, clock, PAYLOAD_PATHS[slot]).await {
                Ok(Some(payload)) => payload,
                Ok(None) => {
                    damaged = Some(SnapshotScanError::Corrupt(
                        "missing MRF snapshot payload for committed manifest".to_string(),
                    ));
                    continue;
                }
                Err(ReplicaIoError::IncompleteTimeout) => {
                    unresolved_payloads.push((
                        header,
                        SnapshotScanError::IncompleteScan(format!(
                            "MRF checkpoint payload read timed out on {}",
                            disk.id()
                        )),
                    ));
                    continue;
                }
                Err(ReplicaIoError::Disk(err)) => {
                    unresolved_payloads
                        .push((header, SnapshotScanError::DiskUnavailable(err.to_string())));
                    continue;
                }
            };

            let obligations = match validate_and_decode_payload(&header, &raw_payload) {
                Ok(decoded) => decoded,
                Err(err) => {
                    damaged = Some(err);
                    continue;
                }
            };

            if identities
                .insert(header.sequence, header.clone())
                .is_some_and(|prev| prev != header)
            {
                return Err(SnapshotScanError::Conflict);
            }
            select_snapshot(
                &mut selected,
                CommittedSnapshot {
                    manifest: header,
                    obligations,
                    slot,
                },
            )?;
        }
    }

    if let Some(err) = incomplete {
        return Err(err);
    }
    if let Some((_, err)) = unresolved_payloads
        .into_iter()
        .find(|(header, _)| identities.get(&header.sequence) != Some(header))
    {
        return Err(err);
    }
    match (selected, damaged) {
        (Some(snapshot), _) => Ok(Some(snapshot)),
        (None, Some(err)) => Err(err),
        (None, None) => Ok(None),
    }
}

/// Publish a committed checkpoint into the inactive slot (`.0.bin` <-> `.1.bin`)
/// across all writable local drives via atomic temp + `fsync_file` + `rename` + `fsync_dir`.
async fn publish_committed_snapshot(
    disks: &[Arc<SimDiskIo>],
    clock: &SimClock,
    owner: u64,
    sequence: u64,
    obligations: &[DurableObligation],
) -> Result<SnapshotPublication, SnapshotScanError> {
    if disks.is_empty() {
        return Err(SnapshotScanError::NoWritableReplica);
    }
    if owner == 0 || sequence == 0 || sequence == u64::MAX {
        return Err(SnapshotScanError::Corrupt(
            "invalid publication identity".to_string(),
        ));
    }
    let current = read_committed_across_disks(disks, clock).await?;
    if current
        .as_ref()
        .is_some_and(|snap| snap.manifest.sequence >= sequence)
    {
        return Err(SnapshotScanError::Conflict);
    }
    let slot = current
        .as_ref()
        .map_or(0, |snap| 1usize.saturating_sub(snap.slot));

    let payload_vec = serde_json::to_vec(obligations)
        .map_err(|err| SnapshotScanError::Corrupt(format!("encode MRF payload: {err}")))?;
    let manifest = CommittedManifest {
        owner,
        sequence,
        payload_len: payload_vec.len(),
        payload_sha256: sha256_hex(&payload_vec),
    };
    let manifest_vec = serde_json::to_vec(&manifest)
        .map_err(|err| SnapshotScanError::Corrupt(format!("encode MRF manifest: {err}")))?;
    let payload_bytes = Bytes::from(payload_vec);
    let manifest_bytes = Bytes::from(manifest_vec);

    let mut payload_replicas = 0usize;
    let mut manifest_replicas = 0usize;
    let mut first_error: Option<SnapshotScanError> = None;

    for disk in disks {
        let step: Result<(), SnapshotScanError> = async {
            if let Some(existing_raw) = bounded_read_optional(disk, clock, MANIFEST_PATHS[slot])
                .await
                .map_err(|err| match err {
                    ReplicaIoError::IncompleteTimeout => {
                        SnapshotScanError::IncompleteScan("manifest pre-read timed out".to_string())
                    }
                    ReplicaIoError::Disk(e) => SnapshotScanError::DiskUnavailable(e.to_string()),
                })?
            {
                let existing = decode_manifest(&existing_raw)?;
                if existing.sequence >= sequence {
                    return Err(SnapshotScanError::Conflict);
                }
            }
            atomic_write_durable_file(
                disk,
                META_ROOT,
                PAYLOAD_PATHS[slot],
                owner,
                sequence,
                payload_bytes.clone(),
            )
            .await
            .map_err(|e| SnapshotScanError::DiskUnavailable(e.to_string()))?;
            payload_replicas += 1;

            atomic_write_durable_file(
                disk,
                META_ROOT,
                MANIFEST_PATHS[slot],
                owner,
                sequence,
                manifest_bytes.clone(),
            )
            .await
            .map_err(|e| SnapshotScanError::DiskUnavailable(e.to_string()))?;
            manifest_replicas += 1;
            Ok(())
        }
        .await;

        if let Err(err) = step
            && first_error.is_none()
        {
            first_error = Some(err);
        }
    }

    if manifest_replicas == 0 {
        return Err(first_error.unwrap_or(SnapshotScanError::NoWritableReplica));
    }
    Ok(SnapshotPublication {
        owner,
        sequence,
        slot,
        payload_replicas,
        manifest_replicas,
    })
}

/// Models `mrf_queue::select_legacy_journal`:
/// incomplete scan errors (`Timeout` / `SourceStalled` / `Io(TimedOut)`) fail closed
/// immediately in any disk order even when another disk returned `Ok(bytes)`,
/// whereas non-incomplete disk errors tolerate a surviving healthy replica.
fn select_legacy_journal(
    mode: ExecutionMode,
    results: impl IntoIterator<Item = Result<Option<Bytes>, ReplicaIoError>>,
) -> Result<Option<Bytes>, SnapshotScanError> {
    let mut selected: Option<Bytes> = None;
    let mut disk_error: Option<SnapshotScanError> = None;
    for result in results {
        match result {
            Ok(Some(bytes)) => {
                selected.get_or_insert(bytes);
            }
            Ok(None) => {}
            Err(ReplicaIoError::IncompleteTimeout) => {
                if mode == ExecutionMode::MutantLegacySwallowError {
                    continue;
                }
                let err = SnapshotScanError::IncompleteScan(
                    "legacy MRF journal scan timed out on slow replica".to_string(),
                );
                if err.is_incomplete_scan() {
                    return Err(err);
                }
            }
            Err(ReplicaIoError::Disk(err)) => {
                if mode == ExecutionMode::MutantLegacySwallowError {
                    continue;
                }
                disk_error
                    .get_or_insert_with(|| SnapshotScanError::DiskUnavailable(err.to_string()));
            }
        }
    }
    match (selected, disk_error) {
        (Some(bytes), _) => Ok(Some(bytes)),
        (None, Some(err)) => Err(err),
        (None, None) => Ok(None),
    }
}

async fn read_legacy_journal_for_replay(
    mode: ExecutionMode,
    disks: &[Arc<SimDiskIo>],
    clock: &SimClock,
    path: &str,
) -> Result<Option<Vec<DurableObligation>>, SnapshotScanError> {
    let mut results = Vec::with_capacity(disks.len());
    for disk in disks {
        results.push(bounded_read_optional(disk, clock, path).await);
    }
    let Some(raw) = select_legacy_journal(mode, results)? else {
        return Ok(None);
    };
    let decoded: Vec<DurableObligation> = serde_json::from_slice(&raw)
        .map_err(|err| SnapshotScanError::Corrupt(format!("corrupt legacy MRF journal: {err}")))?;
    Ok(Some(decoded))
}

async fn write_legacy_journal_to_disks(
    disks: &[Arc<SimDiskIo>],
    path: &str,
    owner: u64,
    sequence: u64,
    obligations: &[DurableObligation],
) -> usize {
    let payload = Bytes::from(serde_json::to_vec(obligations).expect("encode legacy MRF journal"));
    let mut persisted = 0usize;
    for disk in disks {
        if atomic_write_durable_file(
            disk,
            LEGACY_JOURNAL_DIR,
            path,
            owner,
            sequence,
            payload.clone(),
        )
        .await
        .is_ok()
        {
            persisted += 1;
        }
    }
    persisted
}

struct SimMrfStartupConsumer {
    mode: ExecutionMode,
    disks: Vec<Arc<SimDiskIo>>,
    owner: u64,
    next_sequence: u64,
    replay_readable: bool,
    startup_retry: Option<StartupReplayRetry>,
    guarded_publication_halted: bool,
    retry_recovered_total: u64,
    retry_failed_total: u64,
    durable_admission_failed_total: u64,
    last_published_slot: Option<usize>,
    obligations: Vec<DurableObligation>,
    best_effort_queue: Vec<DurableObligation>,
}

impl SimMrfStartupConsumer {
    async fn read_replay_source(
        mode: ExecutionMode,
        disks: &[Arc<SimDiskIo>],
        clock: &SimClock,
    ) -> Result<Option<ReplaySource>, SnapshotScanError> {
        if let Some(committed) = read_committed_across_disks(disks, clock).await? {
            return Ok(Some(ReplaySource::Committed(committed)));
        }
        // Authoritative legacy scoped journal (`buckets/.heal/mrf/journal-scoped.bin`
        // under `.rustfs.sys/`) takes precedence; fall back to `MRF_JOURNAL_PATH`
        // (`buckets/.heal/mrf/journal.bin`) only when `journal-scoped.bin` is absent
        // across all readable disks without merging distinct flush epochs.
        if let Some(scoped) =
            read_legacy_journal_for_replay(mode, disks, clock, LEGACY_SCOPED_JOURNAL_PATH).await?
        {
            return Ok(Some(ReplaySource::Legacy(scoped)));
        }
        if let Some(legacy_mirror) =
            read_legacy_journal_for_replay(mode, disks, clock, LEGACY_MIRROR_JOURNAL_PATH).await?
        {
            return Ok(Some(ReplaySource::Legacy(legacy_mirror)));
        }
        Ok(None)
    }

    async fn start(
        mode: ExecutionMode,
        disks: Vec<Arc<SimDiskIo>>,
        clock: &SimClock,
        owner: u64,
    ) -> Self {
        let mut consumer = Self {
            mode,
            disks,
            owner,
            next_sequence: 1,
            replay_readable: false,
            startup_retry: None,
            guarded_publication_halted: false,
            retry_recovered_total: 0,
            retry_failed_total: 0,
            durable_admission_failed_total: 0,
            last_published_slot: None,
            obligations: Vec::new(),
            best_effort_queue: Vec::new(),
        };
        match Self::read_replay_source(mode, &consumer.disks, clock).await {
            Ok(source) => {
                consumer.adopt_source(clock, source).await;
            }
            Err(err) => {
                if mode != ExecutionMode::MutantOneShotLatch10949 {
                    let next_retry = clock
                        .now_instant()
                        .saturating_add(compute_mrf_replay_retry_backoff(0, BASE_BACKOFF));
                    consumer.startup_retry = Some(StartupReplayRetry {
                        attempts: 0,
                        next_retry,
                        last_error: err,
                    });
                }
            }
        }
        consumer
    }

    fn retry_attempts(&self) -> u32 {
        self.startup_retry.as_ref().map_or(0, |r| r.attempts)
    }

    fn next_retry_instant(&self) -> Option<SimInstant> {
        self.startup_retry.as_ref().map(|r| r.next_retry)
    }

    fn combined_checkpoint_entries(&self) -> Vec<DurableObligation> {
        let mut all = self.obligations.clone();
        all.extend(self.best_effort_queue.iter().cloned());
        all
    }

    async fn flush_successor(&mut self, clock: &SimClock) -> Result<(), SnapshotScanError> {
        if !self.replay_readable {
            return Err(SnapshotScanError::ManifestOutcomeUnknown);
        }
        let combined = self.combined_checkpoint_entries();
        let pub_info = publish_committed_snapshot(
            &self.disks,
            clock,
            self.owner,
            self.next_sequence,
            &combined,
        )
        .await?;
        self.last_published_slot = Some(pub_info.slot);
        self.next_sequence = self.next_sequence.saturating_add(1);
        Ok(())
    }

    async fn adopt_source(&mut self, clock: &SimClock, source: Option<ReplaySource>) {
        let buffered_live = if self.mode == ExecutionMode::MutantDropBufferedBestEffort {
            self.best_effort_queue.clear();
            Vec::new()
        } else {
            std::mem::take(&mut self.best_effort_queue)
        };

        self.replay_readable = true;
        if let Some(src) = source {
            let (next_seq, entries) = match src {
                ReplaySource::Committed(snap) => {
                    (snap.manifest.sequence.saturating_add(1), snap.obligations)
                }
                ReplaySource::Legacy(entries) => (1, entries),
            };
            self.next_sequence = next_seq;
            for item in entries {
                if item.durable {
                    self.obligations.push(item);
                } else {
                    self.best_effort_queue.push(item);
                }
            }
        }
        for live_hint in buffered_live {
            self.admit_best_effort(live_hint);
        }
        if !self.obligations.is_empty() || !self.best_effort_queue.is_empty() {
            let _ = self.flush_successor(clock).await;
        }
    }

    async fn on_tick_or_recovery(&mut self, clock: &SimClock, force_recovery_probe: bool) {
        if self.replay_readable {
            return;
        }
        if self.startup_retry.is_none() {
            // `StartupReplayRetry` is only created after a failed initial startup read.
            // A guarded publication halt (`ManifestOutcomeUnknown`) leaves `startup_retry = None`
            // and MUST stay halted until restart even on timer ticks or peer recovery wakeups.
            if self.mode == ExecutionMode::MutantAutoClearGuardedHalt
                && self.guarded_publication_halted
                && let Ok(source) = Self::read_replay_source(self.mode, &self.disks, clock).await
            {
                self.guarded_publication_halted = false;
                self.obligations.clear();
                self.best_effort_queue.clear();
                self.adopt_source(clock, source).await;
            }
            return;
        }

        let now = clock.now_instant();
        if !force_recovery_probe
            && self.mode != ExecutionMode::MutantBypassBackoffGate
            && self
                .startup_retry
                .as_ref()
                .is_some_and(|retry| now < retry.next_retry)
        {
            return;
        }

        match Self::read_replay_source(self.mode, &self.disks, clock).await {
            Ok(source) => {
                self.startup_retry = None;
                self.retry_recovered_total += 1;
                self.adopt_source(clock, source).await;
            }
            Err(err) => {
                if let Some(retry) = self.startup_retry.as_mut() {
                    retry.attempts = retry.attempts.saturating_add(1);
                    self.retry_failed_total += 1;
                    retry.last_error = err;
                    retry.next_retry =
                        clock
                            .now_instant()
                            .saturating_add(compute_mrf_replay_retry_backoff(
                                retry.attempts,
                                BASE_BACKOFF,
                            ));
                }
            }
        }
    }

    fn admit_best_effort(&mut self, mut hint: DurableObligation) {
        hint.durable = false;
        self.best_effort_queue.push(hint);
    }

    async fn admit_partial_write(
        &mut self,
        clock: &SimClock,
        mut obligation: DurableObligation,
    ) -> Result<(), AdmissionError> {
        if !self.replay_readable || self.guarded_publication_halted {
            self.durable_admission_failed_total += 1;
            return Err(AdmissionError::Persistence);
        }
        obligation.durable = true;
        self.obligations.push(obligation);
        if self.flush_successor(clock).await.is_err() {
            self.obligations.pop();
            self.durable_admission_failed_total += 1;
            return Err(AdmissionError::Persistence);
        }
        Ok(())
    }

    /// Models `SnapshotError::ManifestOutcomeUnknown` during a guarded lifecycle
    /// publication (`mrf_queue.rs:2509-2525`): sets `replay_readable = false` without
    /// arming `StartupReplayRetry`, halting admissions and dispatch until restart.
    fn halt_on_guarded_publication_unknown(&mut self) {
        self.replay_readable = false;
        self.guarded_publication_halted = true;
    }

    async fn dispatch_repairs(
        &mut self,
        cluster: &SimCluster,
        coordinator: &str,
        clock: &SimClock,
    ) -> usize {
        if !self.replay_readable || self.guarded_publication_halted {
            return 0;
        }
        let mut repaired = 0usize;
        let mut remaining_durable = Vec::new();
        for item in self.obligations.drain(..) {
            if cluster
                .heal_object(coordinator, &item.bucket, &item.object)
                .await
                .is_ok()
            {
                repaired += 1;
            } else {
                remaining_durable.push(item);
            }
        }
        self.obligations = remaining_durable;

        let mut remaining_best_effort = Vec::new();
        for hint in self.best_effort_queue.drain(..) {
            if cluster
                .heal_object(coordinator, &hint.bucket, &hint.object)
                .await
                .is_ok()
            {
                repaired += 1;
            } else {
                remaining_best_effort.push(hint);
            }
        }
        self.best_effort_queue = remaining_best_effort;

        let _ = self.flush_successor(clock).await;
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

enum DegradedTarget {
    PeerNode(String),
    LocalDrive { node: String, drive: usize },
}

impl DegradedTarget {
    fn apply_degradation(&self, cluster: &SimCluster) {
        match self {
            Self::PeerNode(peer) => cluster.crash_node(peer),
            Self::LocalDrive { node, drive } => {
                cluster.nodes[node].disks[*drive].set_offline(true);
            }
        }
    }

    fn restore(&self, cluster: &SimCluster) {
        match self {
            Self::PeerNode(peer) => cluster.restart_node(peer),
            Self::LocalDrive { node, drive } => {
                cluster.nodes[node].disks[*drive].set_offline(false);
            }
        }
    }
}

async fn hold_path_with_dir_obstacle(disk: &SimDiskIo, path: &str, held_path: &str) {
    disk.rename(path, held_path)
        .await
        .expect("hold journal file aside");
    disk.create_dir_all(path)
        .await
        .expect("place directory obstacle at journal path");
}

async fn restore_path_from_dir_obstacle(disk: &SimDiskIo, path: &str, held_path: &str) {
    disk.remove_dir_all(path)
        .await
        .expect("remove directory obstacle");
    disk.rename(held_path, path)
        .await
        .expect("restore held journal file");
}

async fn reset_mrf_control_files(disks: &[Arc<SimDiskIo>]) {
    let paths = [
        PAYLOAD_PATHS[0],
        PAYLOAD_PATHS[1],
        MANIFEST_PATHS[0],
        MANIFEST_PATHS[1],
        LEGACY_SCOPED_JOURNAL_PATH,
        LEGACY_MIRROR_JOURNAL_PATH,
    ];
    for disk in disks {
        disk.set_offline(false);
        disk.set_faults(DiskFaultConfig::default());
        disk.set_gray_slowdown(1);
        for path in paths {
            match disk.remove_file(path).await {
                Ok(()) | Err(DiskError::NotFound(_)) => {}
                Err(DiskError::InvalidPath(_)) => {
                    let _ = disk.remove_dir_all(path).await;
                }
                Err(err) => panic!("unexpected remove_file error on {path}: {err}"),
            }
        }
        let _ = fsync_dir_chain(disk, LEGACY_JOURNAL_DIR).await;
        let _ = fsync_dir_chain(disk, META_ROOT).await;
    }
}

struct RunVerdict {
    startup_failed_closed: bool,
    premature_backoff_stayed_closed: bool,
    backoff_recovered_without_restart: bool,
    post_recovery_admission_succeeded: bool,
    two_slot_alternation_verified: bool,
    best_effort_buffered_across_outage: bool,
    physical_shards_full_parity: bool,
    incomplete_scan_precedence_both_orders: bool,
    legacy_journal_failed_closed_and_recovered: bool,
    legacy_v1_mirror_fallback_recovered: bool,
    corrupt_checkpoint_retained_untouched: bool,
    backoff_capped_at_30s: bool,
    guarded_publication_halt_preserved: bool,
    s3_get_quorum_passed: bool,
    ops: u64,
}

async fn execute_issue_10949_run(
    topology: TopologySpec,
    seed: u64,
    mode: ExecutionMode,
) -> RunVerdict {
    // Exercise every parity >= 1 topology natively (`4x4`, `3x2`, `4x2`, `3x1`, and `1x4` SNMD);
    // only EC:0 `1x1` (`parity_shards == 0`) uses `3x2` so degraded partial writes exist.
    let ec_spec = if topology.parity_shards >= 1 {
        topology
    } else {
        TopologyKind::ThreeByTwo.spec()
    };
    let rng = SimRng::from_seed(seed ^ 0x0001_0949);
    let cluster = SimCluster::new_with_config(
        ec_spec,
        seed,
        ClusterSimConfig {
            auto_advance_clock: true,
            disk_perf: Some(cluster_perf_config()),
            buggify_prob: 0.0,
        },
    );
    let nodes = ec_spec.node_ids();
    let coordinator = nodes[0].clone();

    let (degraded_target, journal_disks): (DegradedTarget, Vec<Arc<SimDiskIo>>) =
        if ec_spec.nodes >= 2 {
            let peer_idx = 1 + rng.gen_range_usize(ec_spec.nodes - 1);
            let crashed_peer = nodes[peer_idx].clone();
            let disks = if ec_spec.drives_per_node >= 2 {
                cluster.nodes[&coordinator].disks.clone()
            } else {
                // `3x1` has 1 local drive per node; attach the surviving online peer's
                // `SimDiskIo` alongside coordinator's drive so multi-replica journal
                // scanning is always exercised against real `SimCluster` drives.
                let surviving_peer = nodes
                    .iter()
                    .skip(1)
                    .find(|n| **n != crashed_peer)
                    .expect("3x1 has a surviving peer");
                vec![
                    cluster.nodes[&coordinator].disks[0].clone(),
                    cluster.nodes[surviving_peer].disks[0].clone(),
                ]
            };
            (DegradedTarget::PeerNode(crashed_peer), disks)
        } else {
            // `1x4` SNMD: degrade one seeded local drive (`3 >= W = 3` remain mounted/online in
            // `LOCAL_DISK_MAP`, matching `mrf_queue::journal_disks` `map.values().flatten()`).
            let degraded_drive = rng.gen_range_usize(ec_spec.drives_per_node);
            let mounted_disks = cluster.nodes[&coordinator]
                .disks
                .iter()
                .enumerate()
                .filter(|(idx, _)| *idx != degraded_drive)
                .map(|(_, d)| d.clone())
                .collect();
            (
                DegradedTarget::LocalDrive {
                    node: coordinator.clone(),
                    drive: degraded_drive,
                },
                mounted_disks,
            )
        };
    assert!(
        journal_disks.len() >= 2,
        "multi-replica MRF scan requires >= 2 SimCluster drives"
    );

    let bucket = "bkt-10949";
    let mut ops = 0u64;

    // =========================================================================
    // Phase A: Multi-disk 2-slot committed checkpoint, startup transient fault,
    // premature-backoff negative gate, live best-effort buffering, slot 0->1->0
    // alternation + single-replica asymmetry, and N/N physical shard heal.
    // =========================================================================
    degraded_target.apply_degradation(&cluster);

    let prior_payload = b"prior-partial-write-payload-10949";
    let prior_put = cluster
        .put_object(
            &coordinator,
            bucket,
            "prior-partial",
            prior_payload,
            PutConditions::default(),
        )
        .await
        .expect("degraded quorum PUT prior-partial");
    ops += 1;

    let pre_heal_shards =
        count_physical_shards(&cluster, bucket, "prior-partial", &prior_put.version_id).await;
    assert!(pre_heal_shards < ec_spec.total_drives);

    // Publish initial committed checkpoint (`seq = 1`, slot 0) across `journal_disks`.
    let initial_pub = publish_committed_snapshot(
        &journal_disks,
        &cluster.clock,
        101,
        1,
        &[DurableObligation {
            bucket: bucket.to_string(),
            object: "prior-partial".to_string(),
            version_id: prior_put.version_id.clone(),
            incarnation_id: 1,
            durable: true,
        }],
    )
    .await
    .expect("publish initial slot-0 committed checkpoint");
    assert_eq!(initial_pub.slot, 0);
    assert!(initial_pub.manifest_replicas >= 1);

    // Inject real transient startup faults across all `journal_disks` using a
    // seeded mix of `set_offline(true)`, `read_error_prob: 1.0`, and gray-stall timeout.
    for (idx, disk) in journal_disks.iter().enumerate() {
        match (idx + rng.gen_range_usize(3)) % 3 {
            0 => disk.set_offline(true),
            1 => disk.set_faults(DiskFaultConfig {
                read_error_prob: 1.0,
                ..Default::default()
            }),
            _ => disk.set_gray_slowdown(GRAY_STALL_SLOWDOWN_FACTOR),
        }
    }

    let mut consumer =
        SimMrfStartupConsumer::start(mode, journal_disks.clone(), &cluster.clock, 102).await;

    // Premature-backoff negative gate #1: advancing `< 500ms` (`499ms`) with
    // `force_recovery_probe = false` must NOT fire probe #1 while startup faults persist.
    let mut premature_gate_ok = true;
    if let Some(first_deadline) = consumer.next_retry_instant() {
        let now = cluster.clock.now_instant();
        let before_first = first_deadline
            .saturating_duration_since(now)
            .saturating_sub(Duration::from_millis(1));
        cluster.clock.advance(before_first);
        consumer.on_tick_or_recovery(&cluster.clock, false).await;
        if consumer.replay_readable || consumer.retry_attempts() != 0 {
            premature_gate_ok = false;
        }
        // Advance the remaining 1ms to `first_deadline` while disks are still faulted ->
        // probe #1 runs, fails, increments `attempts` to 1, and schedules `+1_000ms` backoff.
        cluster.clock.advance(Duration::from_millis(1));
        consumer.on_tick_or_recovery(&cluster.clock, false).await;
        if consumer.replay_readable || consumer.retry_attempts() != 1 {
            premature_gate_ok = false;
        }
    }

    // Clear the transient startup faults on `journal_disks` (keeping `degraded_target`
    // degraded so degraded quorum S3 writes succeed with `< total_drives` shards while
    // MRF remains failed-closed until its `1_000ms` backoff timer fires).
    for disk in &journal_disks {
        disk.set_offline(false);
        disk.set_faults(DiskFaultConfig::default());
        disk.set_gray_slowdown(1);
    }

    // A degraded write arriving before MRF replay recovers succeeds at the S3 quorum
    // layer, while MRF durable admission fails closed (`AdmissionError::Persistence`).
    let rejected_put = cluster
        .put_object(
            &coordinator,
            bucket,
            "rejected-during-boot-fault",
            b"untracked-degraded-put-during-startup-fault",
            PutConditions::default(),
        )
        .await
        .expect("S3 degraded PUT while MRF awaits backoff recovery");
    ops += 1;

    let rejected_while_unreadable = consumer
        .admit_partial_write(
            &cluster.clock,
            DurableObligation {
                bucket: bucket.to_string(),
                object: "rejected-during-boot-fault".to_string(),
                version_id: rejected_put.version_id.clone(),
                incarnation_id: 1,
                durable: true,
            },
        )
        .await
        == Err(AdmissionError::Persistence);

    let startup_failed_closed = !consumer.replay_readable
        && rejected_while_unreadable
        && consumer.durable_admission_failed_total == 1;

    // Enqueue a live best-effort read-repair hint during the startup outage window; it
    // must stay buffered in memory without writing slot 1 while `!replay_readable`.
    let best_effort_payload = b"best-effort-read-repair-during-outage-10949";
    let best_effort_put = cluster
        .put_object(
            &coordinator,
            bucket,
            "best-effort-during-outage",
            best_effort_payload,
            PutConditions::default(),
        )
        .await
        .expect("degraded PUT for best-effort hint object");
    ops += 1;
    consumer.admit_best_effort(DurableObligation {
        bucket: bucket.to_string(),
        object: "best-effort-during-outage".to_string(),
        version_id: best_effort_put.version_id.clone(),
        incarnation_id: 1,
        durable: false,
    });

    // Premature-backoff negative gate #2: even with disks now healthy, ticking `1ms`
    // BEFORE the `1_000ms` exponential backoff deadline (`force_recovery_probe = false`)
    // MUST keep `replay_readable == false`!
    if let Some(second_deadline) = consumer.next_retry_instant() {
        let now = cluster.clock.now_instant();
        let before_second = second_deadline
            .saturating_duration_since(now)
            .saturating_sub(Duration::from_millis(1));
        cluster.clock.advance(before_second);
        consumer.on_tick_or_recovery(&cluster.clock, false).await;
        if consumer.replay_readable {
            premature_gate_ok = false;
        }
        let premature_admit_rejected = consumer
            .admit_partial_write(
                &cluster.clock,
                DurableObligation {
                    bucket: bucket.to_string(),
                    object: "premature-before-backoff".to_string(),
                    version_id: "v-premature".to_string(),
                    incarnation_id: 1,
                    durable: true,
                },
            )
            .await
            == Err(AdmissionError::Persistence);
        if !premature_admit_rejected {
            premature_gate_ok = false;
        }

        // Advance the final 1ms to `second_deadline` (`force_recovery_probe = false`) -> recovers!
        cluster.clock.advance(Duration::from_millis(1));
        consumer.on_tick_or_recovery(&cluster.clock, false).await;
    } else {
        // `MutantOneShotLatch10949` has no `startup_retry`; advance 1_500ms anyway to prove it stays latched.
        cluster.clock.advance(Duration::from_millis(1_500));
        consumer.on_tick_or_recovery(&cluster.clock, false).await;
    }
    let premature_backoff_stayed_closed = premature_gate_ok;

    let backoff_recovered_without_restart =
        consumer.replay_readable && consumer.retry_recovered_total == 1;

    // On recovery, `adopt_source` must publish the successor (`seq = 2`) into slot 1
    // (`.1.bin`), preserving slot 0 (`.0.bin`, `seq = 1`) AND persisting the buffered
    // `"best-effort-during-outage"` hint alongside `"prior-partial"`.
    let slot1_after_recovery = read_committed_across_disks(&journal_disks, &cluster.clock)
        .await
        .ok()
        .flatten();
    let best_effort_buffered_across_outage = slot1_after_recovery.as_ref().is_some_and(|snap| {
        let names: BTreeSet<&str> = snap.obligations.iter().map(|o| o.object.as_str()).collect();
        snap.slot == 1
            && snap.manifest.sequence == 2
            && names.contains("prior-partial")
            && names.contains("best-effort-during-outage")
    });

    // Multi-replica 2-slot asymmetry verification (across `journal_disks.len() >= 2`
    // when recovery succeeded):
    // 1) Corrupting slot 1 on replica 0 while replica 1 retains healthy slot 1 (`seq = 2`)
    //    must still select `seq = 2` (never rolling back to slot 0 `seq = 1`).
    // 2) Stalling replica 1 (`IncompleteTimeout`) while replica 0 only has valid slot 0 (`seq = 1`)
    //    must fail closed (`Err(IncompleteScan)`) rather than returning stale `seq = 1`.
    let mut multi_replica_slot_checks_ok = backoff_recovered_without_restart;
    if backoff_recovered_without_restart && journal_disks.len() >= 2 {
        let rep0 = &journal_disks[0];
        let rep1 = &journal_disks[1];
        let saved_rep0_slot1 = rep0
            .read_file(PAYLOAD_PATHS[1])
            .await
            .expect("read rep0 slot1 payload");
        assert!(rep0.inject_bitrot(PAYLOAD_PATHS[1]));

        let survived_from_rep1 = read_committed_across_disks(&journal_disks, &cluster.clock).await;
        if !survived_from_rep1
            .as_ref()
            .is_ok_and(|s| s.as_ref().is_some_and(|snap| snap.manifest.sequence == 2))
        {
            multi_replica_slot_checks_ok = false;
        }

        // Stall all replicas except `rep0` (whose slot 1 is corrupt, leaving only stale slot 0 valid on rep0).
        for other in journal_disks.iter().skip(1) {
            other.set_gray_slowdown(GRAY_STALL_SLOWDOWN_FACTOR);
        }
        let stalled_newer = read_committed_across_disks(&journal_disks, &cluster.clock).await;
        if !matches!(stalled_newer, Err(SnapshotScanError::IncompleteScan(_))) {
            multi_replica_slot_checks_ok = false;
        }
        for other in journal_disks.iter().skip(1) {
            other.set_gray_slowdown(1);
        }
        // Restore rep0 slot 1 cleanly.
        atomic_write_durable_file(rep0, META_ROOT, PAYLOAD_PATHS[1], 102, 2, saved_rep0_slot1)
            .await
            .expect("restore rep0 slot1 payload");
        assert!(rep1.read_file(MANIFEST_PATHS[0]).await.is_ok());
    }

    // Admit a post-recovery degraded partial write: this must roll over from slot 1 (`seq = 2`)
    // back into slot 0 (`seq = 3`) via atomic temp+rename and survive `crash_and_reboot_alice()`.
    let post_payload = b"post-recovery-degraded-write-10949";
    let post_put = cluster
        .put_object(
            &coordinator,
            bucket,
            "post-recovery-partial",
            post_payload,
            PutConditions::default(),
        )
        .await
        .expect("second degraded quorum PUT succeeds at S3 layer");
    ops += 1;

    let post_recovery_admission_succeeded = consumer
        .admit_partial_write(
            &cluster.clock,
            DurableObligation {
                bucket: bucket.to_string(),
                object: "post-recovery-partial".to_string(),
                version_id: post_put.version_id.clone(),
                incarnation_id: 1,
                durable: true,
            },
        )
        .await
        .is_ok();

    if post_recovery_admission_succeeded {
        journal_disks[0].crash_and_reboot_alice();
    }
    let slot0_rollover_ok = post_recovery_admission_succeeded
        && consumer.last_published_slot == Some(0)
        && read_committed_across_disks(&journal_disks, &cluster.clock)
            .await
            .is_ok_and(|s| s.is_some_and(|snap| snap.slot == 0 && snap.manifest.sequence == 3));
    let two_slot_alternation_verified = multi_replica_slot_checks_ok && slot0_rollover_ok;

    // S3 quorum GET succeeds even before peer/drive repair (showing why S3-only checks miss #10949).
    let got_prior = cluster
        .get_object(&coordinator, bucket, "prior-partial")
        .await
        .expect("quorum GET prior");
    let got_post = cluster
        .get_object(&coordinator, bucket, "post-recovery-partial")
        .await
        .expect("quorum GET post");
    ops += 2;
    let s3_get_quorum_passed = got_prior.payload.as_slice() == prior_payload
        && got_post.payload.as_slice() == post_payload;

    // Restore peer/drive and dispatch MRF repairs: tracked obligations must heal to N/N shards,
    // while `"rejected-during-boot-fault"` (rejected while `!replay_readable`) remains degraded
    // until explicit scanner/manual heal runs.
    degraded_target.restore(&cluster);
    consumer
        .dispatch_repairs(&cluster, &coordinator, &cluster.clock)
        .await;

    let prior_shards =
        count_physical_shards(&cluster, bucket, "prior-partial", &prior_put.version_id).await;
    let post_shards = count_physical_shards(
        &cluster,
        bucket,
        "post-recovery-partial",
        &post_put.version_id,
    )
    .await;
    let best_effort_shards = count_physical_shards(
        &cluster,
        bucket,
        "best-effort-during-outage",
        &best_effort_put.version_id,
    )
    .await;
    let untracked_shards_before_manual_heal = count_physical_shards(
        &cluster,
        bucket,
        "rejected-during-boot-fault",
        &rejected_put.version_id,
    )
    .await;

    let physical_shards_full_parity = prior_shards == ec_spec.total_drives
        && post_shards == ec_spec.total_drives
        && (mode == ExecutionMode::MutantDropBufferedBestEffort
            || best_effort_shards == ec_spec.total_drives)
        && untracked_shards_before_manual_heal < ec_spec.total_drives
        && consumer.obligations.is_empty();

    // =========================================================================
    // Phase B: Multi-disk `select_legacy_journal` incomplete-scan precedence in
    // BOTH disk orders (vs non-incomplete disk error tolerance), transient read
    // failure backoff recovery on `buckets/.heal/mrf/journal-scoped.bin`, and
    // `MRF_JOURNAL_PATH` (`buckets/.heal/mrf/journal.bin`) fallback.
    // =========================================================================
    reset_mrf_control_files(&journal_disks).await;

    let stale_entry = [DurableObligation {
        bucket: bucket.to_string(),
        object: "stale-scoped-replica".to_string(),
        version_id: "v-stale".to_string(),
        incarnation_id: 1,
        durable: true,
    }];
    let fresh_entry = [DurableObligation {
        bucket: bucket.to_string(),
        object: "fresh-scoped-replica".to_string(),
        version_id: "v-fresh".to_string(),
        incarnation_id: 2,
        durable: true,
    }];
    assert_eq!(
        write_legacy_journal_to_disks(
            &journal_disks[..1],
            LEGACY_SCOPED_JOURNAL_PATH,
            201,
            1,
            &stale_entry,
        )
        .await,
        1
    );
    assert!(
        write_legacy_journal_to_disks(
            &journal_disks[1..],
            LEGACY_SCOPED_JOURNAL_PATH,
            202,
            2,
            &fresh_entry,
        )
        .await
            >= 1
    );

    // Order 1: `journal_disks[0]` returns stale `Ok`, `journal_disks[1]` stalls (`IncompleteTimeout`).
    journal_disks[1].set_gray_slowdown(GRAY_STALL_SLOWDOWN_FACTOR);
    let order1_consumer =
        SimMrfStartupConsumer::start(mode, journal_disks.clone(), &cluster.clock, 203).await;
    let order1_failed_closed =
        !order1_consumer.replay_readable && order1_consumer.obligations.is_empty();
    journal_disks[1].set_gray_slowdown(1);

    // Order 2: `journal_disks[0]` stalls (`IncompleteTimeout`), `journal_disks[1]` returns `Ok`.
    journal_disks[0].set_gray_slowdown(GRAY_STALL_SLOWDOWN_FACTOR);
    let order2_consumer =
        SimMrfStartupConsumer::start(mode, journal_disks.clone(), &cluster.clock, 204).await;
    let order2_failed_closed =
        !order2_consumer.replay_readable && order2_consumer.obligations.is_empty();
    journal_disks[0].set_gray_slowdown(1);

    // Non-incomplete disk error (directory obstacle -> `DiskError::InvalidPath` / EISDIR,
    // matching `owned_shutdown_tests.rs:550`) on `journal_disks[0]` while `journal_disks[1]`
    // is healthy MUST tolerate the faulty replica and adopt `journal_disks[1]`.
    let held_b1 = ".rustfs.sys/.held-scoped-b1";
    hold_path_with_dir_obstacle(&journal_disks[0], LEGACY_SCOPED_JOURNAL_PATH, held_b1).await;
    let non_incomplete_consumer =
        SimMrfStartupConsumer::start(mode, journal_disks.clone(), &cluster.clock, 205).await;
    let non_incomplete_tolerated = non_incomplete_consumer.replay_readable
        && non_incomplete_consumer
            .obligations
            .iter()
            .any(|o| o.object == "fresh-scoped-replica");
    restore_path_from_dir_obstacle(&journal_disks[0], LEGACY_SCOPED_JOURNAL_PATH, held_b1).await;

    let incomplete_scan_precedence_both_orders =
        order1_failed_closed && order2_failed_closed && non_incomplete_tolerated;

    // B2: `buckets/.heal/mrf/journal-scoped.bin` transient all-replica read error + virtual-clock
    // backoff recovery (`force_recovery_probe = false`) + non-merging precedence over `journal.bin`
    // + physical shard heal on `SimCluster`.
    reset_mrf_control_files(&journal_disks).await;
    degraded_target.apply_degradation(&cluster);

    let legacy_scoped_put = cluster
        .put_object(
            &coordinator,
            bucket,
            "legacy-scoped-partial",
            b"legacy-scoped-journal-degraded-payload",
            PutConditions::default(),
        )
        .await
        .expect("degraded PUT legacy-scoped-partial");
    ops += 1;

    assert!(
        write_legacy_journal_to_disks(
            &journal_disks,
            LEGACY_SCOPED_JOURNAL_PATH,
            210,
            1,
            &[DurableObligation {
                bucket: bucket.to_string(),
                object: "legacy-scoped-partial".to_string(),
                version_id: legacy_scoped_put.version_id.clone(),
                incarnation_id: 1,
                durable: true,
            }],
        )
        .await
            >= 1
    );
    // Also place an older v1 mirror (`buckets/.heal/mrf/journal.bin`) to prove `journal-scoped.bin`
    // is authoritative when present and never merges stale v1 records.
    assert!(
        write_legacy_journal_to_disks(
            &journal_disks,
            LEGACY_MIRROR_JOURNAL_PATH,
            209,
            1,
            &[DurableObligation {
                bucket: bucket.to_string(),
                object: "superseded-v1-mirror-key".to_string(),
                version_id: "v-superseded".to_string(),
                incarnation_id: 1,
                durable: true,
            }],
        )
        .await
            >= 1
    );

    let held_b2 = ".rustfs.sys/.held-scoped-b2";
    for disk in &journal_disks {
        hold_path_with_dir_obstacle(disk, LEGACY_SCOPED_JOURNAL_PATH, held_b2).await;
    }
    let mut legacy_consumer =
        SimMrfStartupConsumer::start(mode, journal_disks.clone(), &cluster.clock, 211).await;
    let legacy_failed_closed = !legacy_consumer.replay_readable;

    for disk in &journal_disks {
        restore_path_from_dir_obstacle(disk, LEGACY_SCOPED_JOURNAL_PATH, held_b2).await;
    }
    cluster.clock.advance(BASE_BACKOFF);
    legacy_consumer
        .on_tick_or_recovery(&cluster.clock, false)
        .await;

    let legacy_names: BTreeSet<String> = legacy_consumer
        .obligations
        .iter()
        .map(|o| o.object.clone())
        .collect();
    degraded_target.restore(&cluster);
    legacy_consumer
        .dispatch_repairs(&cluster, &coordinator, &cluster.clock)
        .await;
    let legacy_scoped_shards = count_physical_shards(
        &cluster,
        bucket,
        "legacy-scoped-partial",
        &legacy_scoped_put.version_id,
    )
    .await;

    let legacy_journal_failed_closed_and_recovered = legacy_failed_closed
        && legacy_consumer.replay_readable
        && legacy_names.contains("legacy-scoped-partial")
        && !legacy_names.contains("superseded-v1-mirror-key")
        && legacy_scoped_shards == ec_spec.total_drives;

    // B3: `MRF_JOURNAL_PATH` (`buckets/.heal/mrf/journal.bin`) fallback when both committed
    // manifests and `buckets/.heal/mrf/journal-scoped.bin` are absent (`NotFound`).
    reset_mrf_control_files(&journal_disks).await;
    degraded_target.apply_degradation(&cluster);

    let legacy_v1_put = cluster
        .put_object(
            &coordinator,
            bucket,
            "legacy-v1-mirror-partial",
            b"legacy-v1-mirror-fallback-payload",
            PutConditions::default(),
        )
        .await
        .expect("degraded PUT legacy-v1-mirror-partial");
    ops += 1;

    assert!(
        write_legacy_journal_to_disks(
            &journal_disks,
            LEGACY_MIRROR_JOURNAL_PATH,
            220,
            1,
            &[DurableObligation {
                bucket: bucket.to_string(),
                object: "legacy-v1-mirror-partial".to_string(),
                version_id: legacy_v1_put.version_id.clone(),
                incarnation_id: 1,
                durable: true,
            }],
        )
        .await
            >= 1
    );
    for disk in &journal_disks {
        disk.set_gray_slowdown(GRAY_STALL_SLOWDOWN_FACTOR);
    }
    let mut v1_consumer =
        SimMrfStartupConsumer::start(mode, journal_disks.clone(), &cluster.clock, 221).await;
    let v1_failed_closed = !v1_consumer.replay_readable;

    for disk in &journal_disks {
        disk.set_gray_slowdown(1);
    }
    cluster.clock.advance(BASE_BACKOFF);
    v1_consumer.on_tick_or_recovery(&cluster.clock, false).await;
    let v1_replayed = v1_consumer
        .obligations
        .iter()
        .any(|o| o.object == "legacy-v1-mirror-partial");

    degraded_target.restore(&cluster);
    v1_consumer
        .dispatch_repairs(&cluster, &coordinator, &cluster.clock)
        .await;
    let v1_shards = count_physical_shards(
        &cluster,
        bucket,
        "legacy-v1-mirror-partial",
        &legacy_v1_put.version_id,
    )
    .await;
    let legacy_v1_mirror_fallback_recovered = v1_failed_closed
        && v1_consumer.replay_readable
        && v1_replayed
        && v1_shards == ec_spec.total_drives;

    // =========================================================================
    // Phase C: Permanent CRC/digest corruption across all replicas stays failed-
    // closed, caps exponential backoff strictly at `30_000ms`, and leaves all
    // on-disk checkpoint bytes untouched across retries.
    // =========================================================================
    reset_mrf_control_files(&journal_disks).await;
    publish_committed_snapshot(
        &journal_disks,
        &cluster.clock,
        303,
        1,
        &[DurableObligation {
            bucket: bucket.to_string(),
            object: "corrupt-protected-key".to_string(),
            version_id: "v-corrupt".to_string(),
            incarnation_id: 1,
            durable: true,
        }],
    )
    .await
    .expect("publish committed checkpoint for corruption retention check");

    let mut expected_corrupt_files: Vec<(usize, &'static str, Bytes)> = Vec::new();
    for (idx, disk) in journal_disks.iter().enumerate() {
        let mut raw = disk
            .read_file(PAYLOAD_PATHS[0])
            .await
            .expect("read slot-0 payload")
            .to_vec();
        *raw.last_mut().expect("non-empty slot-0 payload") ^= 0x01;
        disk.write_file(PAYLOAD_PATHS[0], Bytes::from(raw))
            .await
            .expect("inject 1-bit payload corruption");
        disk.fsync_file(PAYLOAD_PATHS[0])
            .await
            .expect("fsync corrupted payload");

        expected_corrupt_files.push((
            idx,
            PAYLOAD_PATHS[0],
            disk.read_file(PAYLOAD_PATHS[0])
                .await
                .expect("snapshot corrupt payload"),
        ));
        expected_corrupt_files.push((
            idx,
            MANIFEST_PATHS[0],
            disk.read_file(MANIFEST_PATHS[0])
                .await
                .expect("snapshot corrupt manifest"),
        ));
    }

    let mut corrupt_consumer =
        SimMrfStartupConsumer::start(mode, journal_disks.clone(), &cluster.clock, 304).await;
    corrupt_consumer.admit_best_effort(DurableObligation {
        bucket: bucket.to_string(),
        object: "buffered-while-corrupt".to_string(),
        version_id: "v-buffered-corrupt".to_string(),
        incarnation_id: 1,
        durable: false,
    });

    // Walk `attempts = 0..6`: `500ms, 1000ms, 2000ms, 4000ms, 8000ms, 16000ms` -> after attempt 6
    // fails, `500 * 2^6 = 32_000ms` MUST cap at `30_000ms` (`MAX_BACKOFF`).
    for step_ms in [500u64, 1_000, 2_000, 4_000, 8_000, 16_000] {
        if let Some(deadline) = corrupt_consumer.next_retry_instant() {
            cluster.clock.advance_to(deadline);
        } else {
            cluster.clock.advance(Duration::from_millis(step_ms));
        }
        corrupt_consumer
            .on_tick_or_recovery(&cluster.clock, false)
            .await;
    }

    let mut backoff_capped_at_30s = false;
    if let Some(capped_deadline) = corrupt_consumer.next_retry_instant() {
        let attempts_at_cap = corrupt_consumer.retry_attempts();
        let remaining = capped_deadline.saturating_duration_since(cluster.clock.now_instant());
        // `remaining` at `attempts == 6` must be exactly `30s` (not `32s`).
        let exact_cap = attempts_at_cap == 6 && remaining == MAX_BACKOFF;
        cluster
            .clock
            .advance(MAX_BACKOFF.saturating_sub(Duration::from_millis(1)));
        corrupt_consumer
            .on_tick_or_recovery(&cluster.clock, false)
            .await;
        let gated_at_29999ms = corrupt_consumer.retry_attempts() == 6;
        cluster.clock.advance(Duration::from_millis(1));
        corrupt_consumer
            .on_tick_or_recovery(&cluster.clock, false)
            .await;
        let fired_at_30000ms = corrupt_consumer.retry_attempts() == 7;
        backoff_capped_at_30s = exact_cap && gated_at_29999ms && fired_at_30000ms;
    }

    let corrupt_admit_rejected = corrupt_consumer
        .admit_partial_write(
            &cluster.clock,
            DurableObligation {
                bucket: bucket.to_string(),
                object: "must-stay-rejected-on-corrupt".to_string(),
                version_id: "v-corrupt-reject".to_string(),
                incarnation_id: 1,
                durable: true,
            },
        )
        .await
        == Err(AdmissionError::Persistence);

    let mut files_untouched = true;
    for (idx, path, expected_bytes) in &expected_corrupt_files {
        let actual = journal_disks[*idx].read_file(path).await.ok();
        if actual.as_ref() != Some(expected_bytes) {
            files_untouched = false;
        }
    }
    for disk in &journal_disks {
        if disk.read_file(MANIFEST_PATHS[1]).await.is_ok()
            || disk.read_file(PAYLOAD_PATHS[1]).await.is_ok()
        {
            files_untouched = false;
        }
    }
    let corrupt_checkpoint_retained_untouched = !corrupt_consumer.replay_readable
        && corrupt_consumer.retry_recovered_total == 0
        && corrupt_admit_rejected
        && files_untouched;

    // =========================================================================
    // Phase D: `guarded_publication_unknown` halt invariance (must NOT auto-clear
    // via startup backoff retry or peer-recovery wakeup; recovers only on restart).
    // =========================================================================
    reset_mrf_control_files(&journal_disks).await;
    publish_committed_snapshot(
        &journal_disks,
        &cluster.clock,
        401,
        1,
        &[DurableObligation {
            bucket: bucket.to_string(),
            object: "guarded-baseline-key".to_string(),
            version_id: "v-guarded".to_string(),
            incarnation_id: 1,
            durable: true,
        }],
    )
    .await
    .expect("publish baseline checkpoint before guarded halt");

    let mut guarded_consumer =
        SimMrfStartupConsumer::start(mode, journal_disks.clone(), &cluster.clock, 402).await;
    assert!(guarded_consumer.replay_readable);
    guarded_consumer.halt_on_guarded_publication_unknown();

    for delta_ms in [500u64, 1_000, 30_000] {
        cluster.clock.advance(Duration::from_millis(delta_ms));
        guarded_consumer
            .on_tick_or_recovery(&cluster.clock, false)
            .await;
    }
    // Even an explicit peer/drive recovery wakeup (`force_recovery_probe = true`)
    // must NOT clear a `guarded_publication_unknown` halt without process restart.
    guarded_consumer
        .on_tick_or_recovery(&cluster.clock, true)
        .await;

    let stayed_halted = !guarded_consumer.replay_readable
        && guarded_consumer
            .admit_partial_write(
                &cluster.clock,
                DurableObligation {
                    bucket: bucket.to_string(),
                    object: "rejected-during-guarded-halt".to_string(),
                    version_id: "v-guarded-reject".to_string(),
                    incarnation_id: 1,
                    durable: true,
                },
            )
            .await
            == Err(AdmissionError::Persistence);

    let mut restarted_after_guarded =
        SimMrfStartupConsumer::start(mode, journal_disks.clone(), &cluster.clock, 403).await;
    let recovered_on_explicit_restart = restarted_after_guarded.replay_readable
        && restarted_after_guarded
            .admit_partial_write(
                &cluster.clock,
                DurableObligation {
                    bucket: bucket.to_string(),
                    object: "admitted-after-explicit-restart".to_string(),
                    version_id: "v-guarded-restart".to_string(),
                    incarnation_id: 1,
                    durable: true,
                },
            )
            .await
            .is_ok();
    let guarded_publication_halt_preserved = stayed_halted && recovered_on_explicit_restart;

    RunVerdict {
        startup_failed_closed,
        premature_backoff_stayed_closed,
        backoff_recovered_without_restart,
        post_recovery_admission_succeeded,
        two_slot_alternation_verified,
        best_effort_buffered_across_outage,
        physical_shards_full_parity,
        incomplete_scan_precedence_both_orders,
        legacy_journal_failed_closed_and_recovered,
        legacy_v1_mirror_fallback_recovered,
        corrupt_checkpoint_retained_untouched,
        backoff_capped_at_30s,
        guarded_publication_halt_preserved,
        s3_get_quorum_passed,
        ops,
    }
}

/// G31. Deterministic DST scenario modeling `rustfs/rustfs#10949`:
/// transient MRF committed-checkpoint or legacy journal
/// (`buckets/.heal/mrf/journal-scoped.bin` and `buckets/.heal/mrf/journal.bin`
/// under `.rustfs.sys/`) startup read failures fail closed during the fault,
/// honor bounded exponential backoff (`0.5s ..= 30s`) across multi-disk 2-slot
/// replicas without restarting the process, preserve buffered best-effort hints
/// and `guarded_publication_unknown` halt semantics, restore full physical shard
/// parity (`N / N`), and retain genuinely corrupt checkpoints untouched.
pub(crate) async fn run_mrf_startup_checkpoint_retry_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    for probe_id in REQUIRED_PROBES {
        probes.register_must_hit(probe_id, AssertionKind::Always);
    }

    let fixed = execute_issue_10949_run(topology, seed, ExecutionMode::Fixed10949).await;
    let mutant_latch = execute_issue_10949_run(
        topology,
        seed ^ 0x0001_0949,
        ExecutionMode::MutantOneShotLatch10949,
    )
    .await;
    let mutant_legacy = execute_issue_10949_run(
        topology,
        seed ^ 0x0002_0949,
        ExecutionMode::MutantLegacySwallowError,
    )
    .await;
    let mutant_backoff_gate = execute_issue_10949_run(
        topology,
        seed ^ 0x0003_0949,
        ExecutionMode::MutantBypassBackoffGate,
    )
    .await;
    let mutant_guarded_halt = execute_issue_10949_run(
        topology,
        seed ^ 0x0004_0949,
        ExecutionMode::MutantAutoClearGuardedHalt,
    )
    .await;
    let mutant_drop_buffered = execute_issue_10949_run(
        topology,
        seed ^ 0x0005_0949,
        ExecutionMode::MutantDropBufferedBestEffort,
    )
    .await;

    let latch_mutant_caught = mutant_latch.s3_get_quorum_passed
        && !mutant_latch.backoff_recovered_without_restart
        && !mutant_latch.post_recovery_admission_succeeded
        && !mutant_latch.physical_shards_full_parity;
    let legacy_mutant_caught = !mutant_legacy.incomplete_scan_precedence_both_orders
        && !mutant_legacy.legacy_journal_failed_closed_and_recovered;
    let backoff_gate_mutant_caught = !mutant_backoff_gate.premature_backoff_stayed_closed;
    let guarded_halt_mutant_caught = !mutant_guarded_halt.guarded_publication_halt_preserved;
    let buffered_hint_mutant_caught = !mutant_drop_buffered.best_effort_buffered_across_outage;

    let mutants_detected = latch_mutant_caught
        && legacy_mutant_caught
        && backoff_gate_mutant_caught
        && guarded_halt_mutant_caught
        && buffered_hint_mutant_caught;

    let startup_gate_ok = fixed.startup_failed_closed && fixed.premature_backoff_stayed_closed;
    let recovery_ok = fixed.backoff_recovered_without_restart
        && fixed.post_recovery_admission_succeeded
        && fixed.two_slot_alternation_verified
        && fixed.best_effort_buffered_across_outage
        && fixed.guarded_publication_halt_preserved;
    let parity_ok = fixed.physical_shards_full_parity && fixed.s3_get_quorum_passed;
    let legacy_ok = fixed.legacy_journal_failed_closed_and_recovered
        && fixed.incomplete_scan_precedence_both_orders
        && fixed.legacy_v1_mirror_fallback_recovered;
    let corrupt_ok = fixed.corrupt_checkpoint_retained_untouched && fixed.backoff_capped_at_30s;

    probes.always(
        "mrf_startup_checkpoint_retry.startup_fault_fails_closed",
        startup_gate_ok,
        json!({
            "startup_failed_closed": fixed.startup_failed_closed,
            "premature_backoff_stayed_closed": fixed.premature_backoff_stayed_closed,
        }),
    );
    probes.always(
        "mrf_startup_checkpoint_retry.backoff_recovers_without_restart",
        recovery_ok,
        json!({
            "recovered": fixed.backoff_recovered_without_restart,
            "post_recovery_admitted": fixed.post_recovery_admission_succeeded,
            "two_slot_alternation": fixed.two_slot_alternation_verified,
            "best_effort_buffered": fixed.best_effort_buffered_across_outage,
            "guarded_halt_preserved": fixed.guarded_publication_halt_preserved,
        }),
    );
    probes.always(
        "mrf_startup_checkpoint_retry.physical_shards_converge_to_full_parity",
        parity_ok,
        json!({
            "physical_full_parity": fixed.physical_shards_full_parity,
            "s3_get_quorum_passed": fixed.s3_get_quorum_passed,
        }),
    );
    probes.always(
        "mrf_startup_checkpoint_retry.legacy_journal_fails_closed_and_recovers",
        legacy_ok,
        json!({
            "legacy_scoped_recovered": fixed.legacy_journal_failed_closed_and_recovered,
            "incomplete_scan_precedence_both_orders": fixed.incomplete_scan_precedence_both_orders,
            "legacy_v1_mirror_fallback": fixed.legacy_v1_mirror_fallback_recovered,
        }),
    );
    probes.always(
        "mrf_startup_checkpoint_retry.permanent_corruption_retained_untouched",
        corrupt_ok,
        json!({
            "corrupt_retained": fixed.corrupt_checkpoint_retained_untouched,
            "backoff_capped_at_30s": fixed.backoff_capped_at_30s,
        }),
    );
    probes.always(
        "mrf_startup_checkpoint_retry.mutants_10949_and_legacy_swallow_rejected",
        mutants_detected,
        json!({
            "latch_mutant_caught": latch_mutant_caught,
            "legacy_mutant_caught": legacy_mutant_caught,
            "backoff_gate_mutant_caught": backoff_gate_mutant_caught,
            "guarded_halt_mutant_caught": guarded_halt_mutant_caught,
            "buffered_hint_mutant_caught": buffered_hint_mutant_caught,
        }),
    );

    if !startup_gate_ok || !recovery_ok || !parity_ok || !legacy_ok || !corrupt_ok {
        oracle.record_violation(
            "mrf_startup_checkpoint_retry_10949",
            "bkt-10949/prior-partial",
            format!(
                "issue #10949 invariant failed: startup_gate={startup_gate_ok} recovery={recovery_ok} parity={parity_ok} legacy={legacy_ok} corrupt={corrupt_ok}"
            ),
        );
    }
    if !mutants_detected {
        oracle.record_violation(
            "mrf_startup_checkpoint_retry_mutant_sensitivity",
            "bkt-10949/prior-partial",
            format!(
                "mutant sensitivity failed: latch={latch_mutant_caught} legacy={legacy_mutant_caught} gate={backoff_gate_mutant_caught} guarded={guarded_halt_mutant_caught} buffered={buffered_hint_mutant_caught}"
            ),
        );
    }

    trace.push(format!(
        "mrf_startup_checkpoint_retry:topology={}:drives={}:startup={startup_gate_ok}:recovery={recovery_ok}:parity={parity_ok}:legacy={legacy_ok}:corrupt={corrupt_ok}:mutants={mutants_detected}",
        topology.name, topology.total_drives,
    ));

    fixed.ops
        + mutant_latch.ops
        + mutant_legacy.ops
        + mutant_backoff_gate.ops
        + mutant_guarded_halt.ops
        + mutant_drop_buffered.ops
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_formula_matches_production_floor_and_30s_ceiling() {
        assert_eq!(
            compute_mrf_replay_retry_backoff(0, Duration::from_millis(10)),
            Duration::from_millis(50)
        );
        assert_eq!(
            compute_mrf_replay_retry_backoff(0, BASE_BACKOFF),
            Duration::from_millis(500)
        );
        assert_eq!(
            compute_mrf_replay_retry_backoff(1, BASE_BACKOFF),
            Duration::from_millis(1_000)
        );
        assert_eq!(
            compute_mrf_replay_retry_backoff(5, BASE_BACKOFF),
            Duration::from_millis(16_000)
        );
        assert_eq!(
            compute_mrf_replay_retry_backoff(6, BASE_BACKOFF),
            Duration::from_secs(30)
        );
        assert_eq!(
            compute_mrf_replay_retry_backoff(64, BASE_BACKOFF),
            Duration::from_secs(30)
        );
    }

    #[test]
    fn select_legacy_journal_incomplete_scan_overrides_ok_in_both_orders() {
        let stale = Bytes::from_static(b"stale-journal");
        for reverse in [false, true] {
            let mut results = [
                Ok(Some(stale.clone())),
                Err(ReplicaIoError::IncompleteTimeout),
            ];
            if reverse {
                results.reverse();
            }
            assert!(
                matches!(
                    select_legacy_journal(ExecutionMode::Fixed10949, results.clone()),
                    Err(SnapshotScanError::IncompleteScan(_))
                ),
                "Fixed10949 must reject incomplete scan in order reverse={reverse}"
            );
            assert_eq!(
                select_legacy_journal(ExecutionMode::MutantLegacySwallowError, results),
                Ok(Some(stale.clone())),
                "MutantLegacySwallowError negative control must expose stale acceptance"
            );
        }

        // Non-incomplete disk error tolerates a surviving healthy replica in both orders.
        for reverse in [false, true] {
            let mut results = [
                Ok(Some(stale.clone())),
                Err(ReplicaIoError::Disk(DiskError::Offline)),
            ];
            if reverse {
                results.reverse();
            }
            assert_eq!(
                select_legacy_journal(ExecutionMode::Fixed10949, results),
                Ok(Some(stale.clone()))
            );
        }
    }

    #[tokio::test]
    async fn single_node_1x4_and_3x1_topologies_exercise_all_invariants_and_catch_all_mutants() {
        for topo in [TopologyKind::OneByFour, TopologyKind::ThreeByOne] {
            let probes = ProbeRegistry::new();
            let mut oracle = ConsistencyOracle::new(probes.clone());
            let mut trace = Vec::new();
            let ops = run_mrf_startup_checkpoint_retry_scenario(
                topo.spec(),
                10_949,
                probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
            assert!(ops > 0);
            assert!(
                oracle.violations().is_empty(),
                "unexpected violations on {topo}: {:?}",
                oracle.violations()
            );
            assert!(probes.violations().is_empty());
        }
    }
}
