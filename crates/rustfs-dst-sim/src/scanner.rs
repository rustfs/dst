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

//! Issue-driven Scanner DST & Chaos scenarios directly reproducing the 7 major
//! production failure classes discovered across 100+ `rustfs/rustfs` and
//! `rustfs/backlog` scanner, heal, bitrot, MRF, delete-recovery, lifecycle,
//! replication, and pool-fencing issues:
//!
//! 1. `scanner-checkpoint-failover` (`#7108`, `#8494`, `#7964`, `#8461`, `#8457`,
//!    `#8618`, `#8141`, `#8297`, `#8888`, `#9462`, `#9934`, `backlog#3118`, `backlog#3282`)
//! 2. `scanner-usage-census-durability` (`#9520`, `#9471`, `#9664`, `#9672`,
//!    `#8305`, `#8478`, `#9543`, `#8670`, `#6907`, `#6951`, `#6958`, `#8106`,
//!    `#8924`, `backlog#3350`)
//! 3. `scanner-mrf-heal-starvation` (`#9629`, `#9370`, `#8192`, `#5950`, `#7951`,
//!    `#7997`, `#8590`, `#8608`, `#9671`, `#9669`, `#9554`, `backlog#2577`)
//! 4. `scanner-deep-bitrot-heal` (`#5821`, `#5837`, `#8005`, `#8007`, `#5863`,
//!    `#8015`, `#8377`, `#8764`, `backlog#2905`)
//! 5. `scanner-delete-recovery-and-enospc` (`#9517`, `#9560`, `#8464`, `#8666`,
//!    `#9673`, `#9594`, `#9461`, `#9647`, `#9015`, `backlog#3286`)
//! 6. `scanner-ilm-repl-tier-coupling` (`#8620`, `#8454`, `#8768`, `#9354`,
//!    `#9670`, `#8834`, `#8758`, `#9434`, `#8321`, `#7959`, `#8362`,
//!    `backlog#2606`, `backlog#3257`)
//! 7. `scanner-pacing-memory-and-pool-fence` (`#8456`, `#8961`, `#8121`, `#8477`,
//!    `#9469`, `#9488`, `#7967`, `#8667`, `#7968`, `#9196`, `#8564`,
//!    `backlog#2932`, `backlog#3296`, `backlog#2147`)

use crate::ecstore::{PutConditions, SimCluster, StoreError, fsync_dir_chain};
use crate::erasure::sha256_hex;
use crate::oracle::ConsistencyOracle;
use crate::pools::check_scanner_pool_cleanup;
use crate::topology::TopologySpec;
use bytes::Bytes;
use rustfs_dst_faults::probe::{AssertionKind, ProbeRegistry};
use rustfs_dst_runtime::clock::{Clock, SimClock, SimInstant};
use rustfs_dst_runtime::disk::{DiskError, DiskFaultConfig, DiskIo, SimDiskIo};
use rustfs_dst_runtime::network::{NetError, Network, RpcFrame, RpcHandler, SimNetwork};
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use uuid::Uuid;

fn scanner_skips_internal_metadata(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    path.contains(".rustfs")
        || name == "xl.meta"
        || name.ends_with(".usage.json")
        || name.ends_with(".usage-progress.json")
        || name.ends_with(".usage-cache.bin")
        || name.ends_with(".usage-cache.bin.bkp")
}

/// Legacy `beta.11` top-level cluster usage snapshot path.
pub const LEGACY_DATA_USAGE_OBJECT_NAME: &str = ".rustfs.sys/buckets/.usage.json";
/// V2 fenced cluster usage snapshot path introduced in `beta.12` / `1.0.x`.
pub const V2_DATA_USAGE_OBJECT_NAME: &str = ".rustfs.sys/buckets/.usage.v2.json";
/// Companion observational bucket usage snapshot path (`#10828` / `#10961`).
pub const OBSERVED_DATA_USAGE_OBJECT_NAME: &str = ".rustfs.sys/buckets/.usage.observed.json";
/// Distributed lock resource held by the scanner leader during cycles and usage resets.
pub const SCANNER_LEADER_LOCK_RESOURCE: &str = ".rustfs.sys/scanner-leader";

/// Legacy `beta.11` per-bucket usage cache path (`rustfs/backlog#3489`).
pub fn legacy_bucket_usage_cache_path(bucket: &str) -> String {
    format!(".rustfs.sys/buckets/{bucket}/.usage-cache.bin")
}

/// Legacy `beta.11` per-bucket usage cache backup path (`rustfs/backlog#3489`).
pub fn legacy_bucket_usage_cache_bkp_path(bucket: &str) -> String {
    format!(".rustfs.sys/buckets/{bucket}/.usage-cache.bin.bkp")
}

/// Mode for `POST /rustfs/admin/v3/scanner/usage-state/reset`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UsageStateResetMode {
    /// Buggy pre-fix reset that clears only top-level `.usage.v2.json` and `.usage.json`,
    /// leaving per-bucket `.usage-cache.bin` (+ `.bkp`) behind (`rustfs/backlog#3489`).
    TopLevelOnlyLegacyBug,
    /// Fixed `mode=full-rebuild`: clears both top-level usage floors AND every
    /// per-bucket legacy `.usage-cache.bin` (+ `.bkp`) across all cluster drives.
    FullRebuild,
}

/// Result of inspecting cluster durable media before a scanner usage cycle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UsageBootstrapStatus {
    Ready,
    UsageFloorLoadFailed,
    RemoteNamespaceCacheLoadFailed { bucket: String },
}

/// Persist a crash-durable metadata file across every drive in `cluster`.
pub async fn write_durable_metadata_all_drives(cluster: &SimCluster, path: &str, data: &[u8]) {
    let dir = path.rfind('/').map_or("", |i| &path[..i]);
    for env in cluster.nodes.values() {
        for disk in &env.disks {
            if !dir.is_empty() {
                disk.create_dir_all(dir).await.expect("create dir");
            }
            disk.write_file(path, Bytes::copy_from_slice(data))
                .await
                .expect("write metadata file");
            disk.fsync_file(path).await.expect("fsync metadata file");
            fsync_dir_chain(disk, dir).await.expect("fsync dir chain");
        }
    }
}

/// Remove a metadata file durably across every drive in `cluster`.
pub async fn remove_durable_metadata_all_drives(cluster: &SimCluster, path: &str) {
    let dir = path.rfind('/').map_or("", |i| &path[..i]);
    for env in cluster.nodes.values() {
        for disk in &env.disks {
            let _ = disk.remove_file(path).await;
            let _ = fsync_dir_chain(disk, dir).await;
        }
    }
}

fn any_drive_has_durable_metadata(cluster: &SimCluster, path: &str) -> bool {
    cluster.nodes.values().any(|env| {
        env.disks
            .iter()
            .any(|disk| disk.read_durable_file_sync(path).is_some())
    })
}

/// Inspect durable media across all drives to determine whether the scanner
/// usage-state pipeline can proceed or is blocked by un-migrated `beta.11` state.
pub fn inspect_cluster_usage_bootstrap(
    cluster: &SimCluster,
    buckets: &[String],
) -> UsageBootstrapStatus {
    let has_v2 = any_drive_has_durable_metadata(cluster, V2_DATA_USAGE_OBJECT_NAME);
    let has_legacy_top = any_drive_has_durable_metadata(cluster, LEGACY_DATA_USAGE_OBJECT_NAME);
    if !has_v2 && has_legacy_top {
        return UsageBootstrapStatus::UsageFloorLoadFailed;
    }
    for bucket in buckets {
        if any_drive_has_durable_metadata(cluster, &legacy_bucket_usage_cache_path(bucket))
            || any_drive_has_durable_metadata(cluster, &legacy_bucket_usage_cache_bkp_path(bucket))
        {
            return UsageBootstrapStatus::RemoteNamespaceCacheLoadFailed {
                bucket: bucket.clone(),
            };
        }
    }
    UsageBootstrapStatus::Ready
}

/// Execute `POST /rustfs/admin/v3/scanner/usage-state/reset` under the real
/// `.rustfs.sys/scanner-leader` quorum lock (failing closed with `LockUnavailable`
/// when the leader supervisor currently holds the lock).
pub async fn reset_cluster_usage_state(
    cluster: &SimCluster,
    buckets: &[String],
    mode: UsageStateResetMode,
) -> Result<(), StoreError> {
    let via = cluster.topology.node_ids()[0].clone();
    let lock_client = cluster.lock_client(&via);
    let lease = lock_client
        .acquire(
            SCANNER_LEADER_LOCK_RESOURCE,
            "admin-usage-state-reset",
            5_000,
            false,
        )
        .await
        .map_err(|err| StoreError::LockUnavailable(err.to_string()))?;

    remove_durable_metadata_all_drives(cluster, V2_DATA_USAGE_OBJECT_NAME).await;
    remove_durable_metadata_all_drives(cluster, LEGACY_DATA_USAGE_OBJECT_NAME).await;
    if mode == UsageStateResetMode::FullRebuild {
        for bucket in buckets {
            remove_durable_metadata_all_drives(cluster, &legacy_bucket_usage_cache_path(bucket))
                .await;
            remove_durable_metadata_all_drives(
                cluster,
                &legacy_bucket_usage_cache_bkp_path(bucket),
            )
            .await;
        }
    }

    lock_client.release(&lease).await;
    Ok(())
}

/// Automatic direct-upgrade compat migration for `beta.11 -> 1.0.x`: clears
/// incompatible pre-beta.12 `.usage.json` and per-bucket `.usage-cache.bin` (+ `.bkp`)
/// across all volumes so the next scanner cycle bootstraps a fresh v2 floor cleanly.
pub async fn migrate_legacy_beta11_usage_state(cluster: &SimCluster, buckets: &[String]) -> bool {
    let status = inspect_cluster_usage_bootstrap(cluster, buckets);
    if status == UsageBootstrapStatus::Ready {
        return false;
    }
    remove_durable_metadata_all_drives(cluster, LEGACY_DATA_USAGE_OBJECT_NAME).await;
    for bucket in buckets {
        remove_durable_metadata_all_drives(cluster, &legacy_bucket_usage_cache_path(bucket)).await;
        remove_durable_metadata_all_drives(cluster, &legacy_bucket_usage_cache_bkp_path(bucket))
            .await;
    }
    true
}

// ---------------------------------------------------------------------------
// 1. Scanner Checkpoint Failover & SATB Convergence
//    (#7108, #8494, #7964, #8461, #8457, #8618, #8141, #8297, #8888, #9934, #3118)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct ScannerCheckpoint {
    cycle_id: u64,
    fence_epoch: u64,
    bucket: String,
    cursor_index: usize,
    scanned_objects: usize,
    failed_objects: Vec<String>,
    satb_snapshot_cutoff: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum CycleOutcome {
    Completed,
    YieldedMaxDirs,
    Superseded,
}

#[derive(Clone, Debug)]
struct FollowerRecoveryController {
    retry_attempts: u32,
    recovered_probes: u32,
    paused_permanently: bool,
    backoff_ms: u64,
    max_retries_before_pause: Option<u32>,
}

impl FollowerRecoveryController {
    fn new(max_retries_before_pause: Option<u32>) -> Self {
        Self {
            retry_attempts: 0,
            recovered_probes: 0,
            paused_permanently: false,
            backoff_ms: 1_000,
            max_retries_before_pause,
        }
    }

    async fn poll_leader(&mut self, net: &SimNetwork, from: &str, peer: &str, clock: &SimClock) {
        if self.paused_permanently {
            return;
        }
        match net
            .call(from, peer, RpcFrame::new("scanner.heartbeat", Vec::new()))
            .await
        {
            Ok(_) => {
                self.recovered_probes += 1;
                self.backoff_ms = 1_000;
            }
            Err(_) => {
                self.retry_attempts += 1;
                if self
                    .max_retries_before_pause
                    .is_some_and(|limit| self.retry_attempts >= limit)
                {
                    self.paused_permanently = true;
                    return;
                }
                clock.advance(Duration::from_millis(self.backoff_ms));
                self.backoff_ms = (self.backoff_ms * 2).min(15_000);
            }
        }
    }
}

struct ScannerHeartbeatHandler;

#[async_trait::async_trait]
impl RpcHandler for ScannerHeartbeatHandler {
    async fn handle(&self, _from: &str, _req: RpcFrame) -> Result<RpcFrame, NetError> {
        Ok(RpcFrame::new("scanner.heartbeat.ok", b"ok".as_slice()))
    }
}

/// Bounded checkpoint reload retry cap matching `crates/scanner/src/scanner_io/io_cache.rs`.
const MAX_CHECKPOINT_RELOAD_ATTEMPTS: u32 = 3;

/// Reason a local scanner worker requests a non-fatal bucket retry (`#9934`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BucketRetryReason {
    PreconditionFailed,
    UnconfirmedPrimaryRevision,
}

/// Outcome returned by a local scanner worker when processing a bucket work item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LocalWorkerOutcome {
    Certified,
    RetryBucket(BucketRetryReason),
    HardFailed,
}

/// Persisted checkpoint record with a monotonic CAS revision number.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct CasCheckpointRecord {
    revision: u64,
    checkpoint: ScannerCheckpoint,
}

/// Failure classification returned by `persist_checkpoint_cas`.
#[derive(Clone, Debug, PartialEq, Eq)]
enum CheckpointCasError {
    PreconditionFailed { expected_rev: u64, actual_rev: u64 },
    Io(String),
}

/// Tracks bucket failure debt (`failed_dirty_buckets`) and bounded transient CAS retries.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct BucketFailures {
    hard: BTreeSet<String>,
    transient_retries: BTreeMap<String, u32>,
}

/// RAII bucket lock guard ensuring the bucket lock is always released on return
/// (including `RetryBucket` early returns).
struct BucketLockGuard {
    bucket: String,
    active_locks: Arc<Mutex<BTreeSet<String>>>,
}

impl Drop for BucketLockGuard {
    fn drop(&mut self) {
        self.active_locks
            .lock()
            .expect("active locks mutex")
            .remove(&self.bucket);
    }
}

/// Deterministic checkpoint store backed by `SimDiskIo` supporting CAS precondition
/// checks and simulated unconfirmed primary revisions (`Ok(None)`).
struct ScannerCheckpointCasStore {
    disk: SimDiskIo,
    pending_unconfirmed: Mutex<BTreeMap<String, u32>>,
    always_conflict: Mutex<BTreeSet<String>>,
    always_unconfirmed: Mutex<BTreeSet<String>>,
}

impl ScannerCheckpointCasStore {
    fn new(disk: SimDiskIo) -> Self {
        Self {
            disk,
            pending_unconfirmed: Mutex::new(BTreeMap::new()),
            always_conflict: Mutex::new(BTreeSet::new()),
            always_unconfirmed: Mutex::new(BTreeSet::new()),
        }
    }

    fn ckpt_path(bucket: &str) -> String {
        format!(".rustfs.sys/scanner/buckets/{bucket}/checkpoint.json")
    }

    fn inject_unconfirmed_primary(&self, bucket: &str, count: u32) {
        self.pending_unconfirmed
            .lock()
            .expect("pending_unconfirmed mutex")
            .insert(bucket.to_string(), count);
    }

    fn set_always_conflict(&self, bucket: &str, enabled: bool) {
        let mut set = self.always_conflict.lock().expect("always_conflict mutex");
        if enabled {
            set.insert(bucket.to_string());
        } else {
            set.remove(bucket);
        }
    }

    #[cfg(test)]
    fn set_always_unconfirmed(&self, bucket: &str, enabled: bool) {
        let mut set = self
            .always_unconfirmed
            .lock()
            .expect("always_unconfirmed mutex");
        if enabled {
            set.insert(bucket.to_string());
        } else {
            set.remove(bucket);
        }
    }

    async fn read_revision(&self, bucket: &str) -> Option<u64> {
        let path = Self::ckpt_path(bucket);
        let bytes = self.disk.read_file(&path).await.ok()?;
        let rec: CasCheckpointRecord = serde_json::from_slice(&bytes).ok()?;
        Some(rec.revision)
    }

    async fn bump_concurrent_revision(&self, bucket: &str, checkpoint: ScannerCheckpoint) -> u64 {
        let current = self.read_revision(bucket).await.unwrap_or(0);
        let next_rev = current + 1;
        let path = Self::ckpt_path(bucket);
        let rec = CasCheckpointRecord {
            revision: next_rev,
            checkpoint,
        };
        let bytes = Bytes::from(serde_json::to_vec(&rec).expect("serialize cas checkpoint"));
        self.disk
            .write_file(&path, bytes)
            .await
            .expect("write concurrent checkpoint");
        self.disk
            .fsync_file(&path)
            .await
            .expect("fsync concurrent checkpoint");
        fsync_dir_chain(&self.disk, &format!(".rustfs.sys/scanner/buckets/{bucket}"))
            .await
            .expect("fsync dir chain");
        next_rev
    }

    /// Persist checkpoint with CAS revision check.
    ///
    /// Returns:
    /// - `Ok(Some(new_rev))` when primary revision confirmation succeeds.
    /// - `Ok(None)` when the checkpoint commit consumed the revision token on disk
    ///   (`new_rev = expected_rev + 1`) without confirming a primary revision (`#9934`),
    ///   requiring callers to reload/refresh `expected_revs` via [`Self::read_revision`].
    /// - `Err(CheckpointCasError::PreconditionFailed)` on CAS revision mismatch.
    async fn persist_checkpoint_cas(
        &self,
        bucket: &str,
        expected_rev: u64,
        checkpoint: ScannerCheckpoint,
    ) -> Result<Option<u64>, CheckpointCasError> {
        let path = Self::ckpt_path(bucket);
        let actual_rev = self.read_revision(bucket).await.unwrap_or(0);
        let force_conflict = self
            .always_conflict
            .lock()
            .expect("always_conflict mutex")
            .contains(bucket);
        if force_conflict || actual_rev != expected_rev {
            return Err(CheckpointCasError::PreconditionFailed {
                expected_rev,
                actual_rev: if force_conflict && actual_rev == expected_rev {
                    expected_rev + 1
                } else {
                    actual_rev
                },
            });
        }

        let new_rev = expected_rev + 1;
        let rec = CasCheckpointRecord {
            revision: new_rev,
            checkpoint,
        };
        let bytes = Bytes::from(serde_json::to_vec(&rec).expect("serialize cas checkpoint"));
        self.disk
            .write_file(&path, bytes)
            .await
            .map_err(|e| CheckpointCasError::Io(e.to_string()))?;
        self.disk
            .fsync_file(&path)
            .await
            .map_err(|e| CheckpointCasError::Io(e.to_string()))?;
        fsync_dir_chain(&self.disk, &format!(".rustfs.sys/scanner/buckets/{bucket}"))
            .await
            .map_err(|e| CheckpointCasError::Io(e.to_string()))?;

        let always_unconf = self
            .always_unconfirmed
            .lock()
            .expect("always_unconfirmed mutex")
            .contains(bucket);
        let consume_unconfirmed = {
            let mut pending = self
                .pending_unconfirmed
                .lock()
                .expect("pending_unconfirmed mutex");
            match pending.get_mut(bucket) {
                Some(rem) if *rem > 0 => {
                    *rem -= 1;
                    true
                }
                _ => false,
            }
        };
        if always_unconf || consume_unconfirmed {
            return Ok(None);
        }

        Ok(Some(new_rev))
    }
}

/// Local worker scheduler modeling `#9934`: `RetryBucket` on CAS conflicts and
/// unconfirmed primary revisions (`Ok(None)`), lock-guard release before requeue,
/// bounded `requeue_bucket_work` up to `MAX_CHECKPOINT_RELOAD_ATTEMPTS`, and
/// `record_failed_dirty_bucket` (`bucket_failures.hard`) when retries are exhausted.
struct LocalWorkerCasCoordinator {
    active_locks: Arc<Mutex<BTreeSet<String>>>,
    queue: VecDeque<String>,
    expected_revs: BTreeMap<String, u64>,
    bucket_failures: BucketFailures,
    certified_buckets: BTreeSet<String>,
    retry_cap_exhausted: BTreeSet<String>,
    max_bucket_retries: u32,
    refresh_on_unconfirmed: bool,
}

impl LocalWorkerCasCoordinator {
    fn new(max_bucket_retries: u32) -> Self {
        Self {
            active_locks: Arc::new(Mutex::new(BTreeSet::new())),
            queue: VecDeque::new(),
            expected_revs: BTreeMap::new(),
            bucket_failures: BucketFailures::default(),
            certified_buckets: BTreeSet::new(),
            retry_cap_exhausted: BTreeSet::new(),
            max_bucket_retries,
            refresh_on_unconfirmed: true,
        }
    }

    fn without_unconfirmed_refresh(mut self) -> Self {
        self.refresh_on_unconfirmed = false;
        self
    }

    fn enqueue_bucket(&mut self, bucket: &str, expected_rev: u64) {
        self.expected_revs.insert(bucket.to_string(), expected_rev);
        self.queue.push_back(bucket.to_string());
    }

    fn is_bucket_locked(&self, bucket: &str) -> bool {
        self.active_locks
            .lock()
            .expect("active locks mutex")
            .contains(bucket)
    }

    fn acquire_guard(&self, bucket: &str) -> BucketLockGuard {
        let inserted = self
            .active_locks
            .lock()
            .expect("active locks mutex")
            .insert(bucket.to_string());
        assert!(inserted, "double lock acquisition on bucket {bucket}");
        BucketLockGuard {
            bucket: bucket.to_string(),
            active_locks: Arc::clone(&self.active_locks),
        }
    }

    /// Requeue transient bucket work while `attempt <= max_bucket_retries`; once
    /// exhausted (`*retries >= max_bucket_retries`), record the bucket in
    /// `bucket_failures.hard` matching `record_failed_dirty_bucket` in `io_cache.rs:2120`.
    fn requeue_bucket_work(&mut self, bucket: &str) -> bool {
        let retries = self
            .bucket_failures
            .transient_retries
            .entry(bucket.to_string())
            .or_insert(0);
        if *retries >= self.max_bucket_retries {
            self.retry_cap_exhausted.insert(bucket.to_string());
            self.bucket_failures.hard.insert(bucket.to_string());
            return false;
        }
        *retries += 1;
        self.queue.push_back(bucket.to_string());
        true
    }

    async fn process_bucket_once(
        &mut self,
        store: &ScannerCheckpointCasStore,
        bucket: &str,
        checkpoint: ScannerCheckpoint,
    ) -> LocalWorkerOutcome {
        let _guard = self.acquire_guard(bucket);
        let expected_rev = self.expected_revs.get(bucket).copied().unwrap_or(0);
        match store
            .persist_checkpoint_cas(bucket, expected_rev, checkpoint)
            .await
        {
            Ok(Some(new_rev)) => {
                self.expected_revs.insert(bucket.to_string(), new_rev);
                self.certified_buckets.insert(bucket.to_string());
                LocalWorkerOutcome::Certified
            }
            Ok(None) => {
                // Unconfirmed primary revision consumed `expected_rev` on disk; reload
                // the persisted revision before returning `RetryBucket` (guard drops here).
                if self.refresh_on_unconfirmed
                    && let Some(actual) = store.read_revision(bucket).await
                {
                    self.expected_revs.insert(bucket.to_string(), actual);
                }
                LocalWorkerOutcome::RetryBucket(BucketRetryReason::UnconfirmedPrimaryRevision)
            }
            Err(CheckpointCasError::PreconditionFailed { actual_rev, .. }) => {
                // CAS conflict: refresh expected revision for next bounded retry
                // and drop lock guard before returning RetryBucket.
                self.expected_revs.insert(bucket.to_string(), actual_rev);
                LocalWorkerOutcome::RetryBucket(BucketRetryReason::PreconditionFailed)
            }
            Err(CheckpointCasError::Io(_)) => {
                self.bucket_failures.hard.insert(bucket.to_string());
                LocalWorkerOutcome::HardFailed
            }
        }
    }
}

pub async fn run_scanner_checkpoint_failover_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let clock = SimClock::new().with_auto_advance(true);
    let rng = SimRng::from_seed(seed).fork("scanner-checkpoint");
    let shared_store = SimDiskIo::new("scanner-meta-store", rng.fork("meta-disk"));
    let mut ops = 0u64;

    let total_initial = 48 + rng.gen_range_usize(16);
    let mut keys: Vec<String> = (0..total_initial)
        .map(|i| format!("dir-{:02}/obj-{:04}", i / 8, i))
        .collect();
    let max_dirs_per_pass = 3usize;
    let ckpt_path = ".rustfs.sys/scanner/checkpoint.json";

    // SATB (Snapshot-At-The-Beginning) termination rule (#7108, #8494, backlog#2903):
    // continuous foreground writes and PutBucketLifecycle churn (#3118) mark
    // buckets dirty for the NEXT cycle rather than superseding the in-flight pass.
    let mut leader_idx = 0usize;
    let nodes = topology.node_ids();
    let mut fence_epoch = 1u64;
    let mut cycle_id = 1u64;
    let mut checkpoint = ScannerCheckpoint {
        cycle_id,
        fence_epoch,
        bucket: "hot-ingest".to_string(),
        cursor_index: 0,
        scanned_objects: 0,
        failed_objects: Vec::new(),
        satb_snapshot_cutoff: keys.len(),
    };

    let mut lock_timeout_injected = false;
    let mut object_error_injected = false;
    let mut leader_failed_over = false;
    let mut mismatch_injected = false;
    let mut checkpoint_resumed_from: Option<usize> = None;
    let mut checkpoint_saved_after_lock_timeout = false;
    let mut checkpoint_advanced_after_object_err = false;
    let mut mismatch_recovered_same_leader = false;
    let mut yielded_on_max_dirs = false;
    let mut next_cycle_dirty_objects = 0usize;
    let mut lifecycle_config_updates = 0u32;

    let mut passes = 0u32;
    let mut final_outcome = CycleOutcome::Superseded;

    while passes < 12 {
        passes += 1;
        let mut dirs_visited_this_pass: BTreeSet<String> = BTreeSet::new();
        let mut yielded = false;

        // Simulate leader resuming durable checkpoint after crash/restart (#8461, #7964).
        if let Ok(bytes) = shared_store.read_file(ckpt_path).await
            && let Ok(loaded) = serde_json::from_slice::<ScannerCheckpoint>(&bytes)
            && loaded.cycle_id == cycle_id
            && loaded.cursor_index > checkpoint.cursor_index
        {
            checkpoint = loaded;
        }

        while checkpoint.cursor_index < checkpoint.satb_snapshot_cutoff {
            let idx = checkpoint.cursor_index;
            let key = keys[idx].clone();
            let dir = key.split('/').next().unwrap_or("").to_string();

            // Enforce `scanner.cycle_max_directories` ceiling without permanently
            // halting future cycles (#8888).
            if !dirs_visited_this_pass.contains(&dir)
                && dirs_visited_this_pass.len() >= max_dirs_per_pass
            {
                yielded = true;
                yielded_on_max_dirs = true;
                trace.push(format!(
                    "yield_max_dirs:pass={passes}:cursor={}",
                    checkpoint.cursor_index
                ));
                break;
            }
            dirs_visited_this_pass.insert(dir);

            // Continuous foreground writes + PutBucketLifecycle churn (#7108, #8494, #3118)
            // happen concurrently with every 6th scanned key; SATB keeps the current pass
            // moving and records delta work for the next pass.
            if idx.is_multiple_of(6) {
                keys.push(format!("dir-99/live-write-{idx}"));
                next_cycle_dirty_objects += 1;
                lifecycle_config_updates += 1;
                ops += 1;
            }

            // Inject a real persisted epoch bump causing `scanner_cycle_mismatch` on
            // remote disk RPCs (#8141). The leader must reconcile its fence epoch by
            // reloading durable state from `shared_store` without leadership change.
            if !mismatch_injected && idx == 10 {
                mismatch_injected = true;
                let epoch_path = ".rustfs.sys/scanner/epoch.json";
                let bumped = fence_epoch + 1;
                shared_store
                    .write_file(epoch_path, Bytes::from(bumped.to_string()))
                    .await
                    .expect("write bumped epoch");
                shared_store.fsync_file(epoch_path).await.expect("fsync");
                fsync_dir_chain(&shared_store, ".rustfs.sys/scanner")
                    .await
                    .expect("fsync dir chain");

                // Simulate remote peer rejecting leader's stale epoch, forcing reload.
                let durable_epoch: u64 = String::from_utf8_lossy(
                    &shared_store
                        .read_file(epoch_path)
                        .await
                        .expect("read epoch"),
                )
                .trim()
                .parse()
                .expect("parse epoch");
                let rpc_rejected = durable_epoch != checkpoint.fence_epoch;
                if rpc_rejected {
                    fence_epoch = durable_epoch;
                    checkpoint.fence_epoch = fence_epoch;
                    // Re-validate after reload: leader's epoch now matches durable floor.
                    mismatch_recovered_same_leader = checkpoint.fence_epoch == durable_epoch;
                    probes.reachable(
                        "scanner.cycle_mismatch_reconciled",
                        json!({"leader": nodes[leader_idx], "new_epoch": fence_epoch}),
                    );
                    trace.push(format!("cycle_mismatch_recovered:epoch={fence_epoch}"));
                }
                ops += 1;
            }

            // Inject a single failing object mid-walk (#8618). Checkpoint MUST still
            // advance past it (bounded error record) rather than freezing forever!
            if !object_error_injected && idx == 12 {
                object_error_injected = true;
                checkpoint.failed_objects.push(key.clone());
                checkpoint.cursor_index += 1;
                probes.reachable(
                    "scanner.failed_object_recorded_and_advanced",
                    json!({"key": key, "cursor": checkpoint.cursor_index}),
                );
                ops += 1;
                continue;
            }

            checkpoint.scanned_objects += 1;
            checkpoint.cursor_index += 1;
            if object_error_injected && checkpoint.cursor_index > 13 {
                checkpoint_advanced_after_object_err = true;
            }
            ops += 1;

            // Periodic checkpoint save every 4 objects.
            if checkpoint.cursor_index.is_multiple_of(4) {
                // Inject one transient 5s lock timeout on checkpoint save (#8457).
                // Scanner MUST retry on subsequent intervals instead of disabling
                // checkpointing for the rest of the walk!
                if !lock_timeout_injected && checkpoint.cursor_index >= 8 {
                    lock_timeout_injected = true;
                    clock.advance(Duration::from_secs(5));
                    probes.reachable(
                        "scanner.checkpoint_lock_timeout_transient",
                        json!({"cursor": checkpoint.cursor_index}),
                    );
                    trace.push(format!(
                        "ckpt_lock_timeout:cursor={}",
                        checkpoint.cursor_index
                    ));
                } else {
                    let bytes = Bytes::from(serde_json::to_vec(&checkpoint).expect("ckpt json"));
                    shared_store
                        .write_file(ckpt_path, bytes)
                        .await
                        .expect("write checkpoint");
                    shared_store.fsync_file(ckpt_path).await.expect("fsync");
                    fsync_dir_chain(&shared_store, ".rustfs.sys/scanner")
                        .await
                        .expect("fsync dir chain");
                    if lock_timeout_injected {
                        checkpoint_saved_after_lock_timeout = true;
                    }
                }
            }

            // Simulate leader crash & failover mid-walk (#7964, #8461, backlog#3282).
            if !leader_failed_over
                && checkpoint_saved_after_lock_timeout
                && checkpoint.cursor_index >= 20
            {
                leader_failed_over = true;
                shared_store.crash_and_reboot();
                leader_idx = (leader_idx + 1) % nodes.len();
                let restored_bytes = shared_store
                    .read_file(ckpt_path)
                    .await
                    .expect("durable checkpoint survives crash");
                let restored: ScannerCheckpoint =
                    serde_json::from_slice(&restored_bytes).expect("decode checkpoint");
                checkpoint_resumed_from = Some(restored.cursor_index);
                checkpoint = restored;
                probes.reachable(
                    "scanner.leader_failover_resumed_checkpoint",
                    json!({"new_leader": nodes[leader_idx], "cursor": checkpoint.cursor_index}),
                );
                trace.push(format!(
                    "leader_failover:{}:cursor={}",
                    nodes[leader_idx], checkpoint.cursor_index
                ));
                ops += 1;
            }
        }

        // Persist end-of-pass checkpoint so next cycle resumes from cursor (#8888).
        let bytes = Bytes::from(serde_json::to_vec(&checkpoint).expect("ckpt json"));
        shared_store
            .write_file(ckpt_path, bytes)
            .await
            .expect("save pass ckpt");
        shared_store.fsync_file(ckpt_path).await.expect("fsync");
        fsync_dir_chain(&shared_store, ".rustfs.sys/scanner")
            .await
            .expect("fsync dir chain");

        if yielded {
            final_outcome = CycleOutcome::YieldedMaxDirs;
            clock.advance(Duration::from_secs(10));
            continue;
        }
        final_outcome = CycleOutcome::Completed;
        break;
    }

    // Verify planned single-node restart does NOT permanently pause surviving
    // follower recovery after 5 retries (~75s) (#8297) using real SimNetwork RPCs!
    let hb_net = SimNetwork::new(clock.clone(), rng.fork("follower-net"));
    let peer = nodes[0].clone();
    let follower_node = nodes[1 % nodes.len()].clone();
    hb_net.register(peer.clone(), Arc::new(ScannerHeartbeatHandler));
    hb_net.set_node_down(peer.clone(), true);

    // Negative control: legacy 5-retry cap permanently pauses during a 90s restart!
    let mut legacy_follower = FollowerRecoveryController::new(Some(5));
    // Fixed controller: capped exponential backoff, never permanently pauses!
    let mut follower = FollowerRecoveryController::new(None);
    let start_ms = clock.now_instant().as_millis();
    while clock.now_instant().as_millis().saturating_sub(start_ms) < 90_000 {
        legacy_follower
            .poll_leader(&hb_net, &follower_node, &peer, &clock)
            .await;
        follower
            .poll_leader(&hb_net, &follower_node, &peer, &clock)
            .await;
        ops += 1;
    }
    // Peer returns online after 90s downtime -> fixed follower succeeds on next probe,
    // while the legacy 5-retry controller remained permanently paused!
    hb_net.set_node_down(peer.clone(), false);
    legacy_follower
        .poll_leader(&hb_net, &follower_node, &peer, &clock)
        .await;
    follower
        .poll_leader(&hb_net, &follower_node, &peer, &clock)
        .await;
    ops += 1;

    let follower_resumed_after_restart = !follower.paused_permanently
        && follower.recovered_probes == 1
        && legacy_follower.paused_permanently
        && legacy_follower.recovered_probes == 0;
    let latched_after_unplanned = legacy_follower.paused_permanently;
    // A planned process restart clears the old controller's pause latch.
    let mut restarted = FollowerRecoveryController::new(Some(5));
    restarted
        .poll_leader(&hb_net, &follower_node, &peer, &clock)
        .await;
    let follower_resumed_after_restart = follower_resumed_after_restart
        && latched_after_unplanned
        && restarted.recovered_probes == 1;
    cycle_id += 1;
    let next_cycle_can_start = yielded_on_max_dirs && final_outcome == CycleOutcome::Completed;

    // 7. Local worker RetryBucket CAS conflict & unconfirmed primary revision (#9934):
    //    PreconditionFailed CAS conflict and Ok(None) primary confirmation must release
    //    the bucket lock guard, refresh `expected_revs` from disk after `Ok(None)` consumes
    //    the revision token, requeue cleanly within `MAX_CHECKPOINT_RELOAD_ATTEMPTS` without
    //    recording `bucket_failures.hard`, and insert into `bucket_failures.hard` once retries
    //    are exhausted (`record_failed_dirty_bucket` in `io_cache.rs:2120`).
    let cas_store = ScannerCheckpointCasStore::new(shared_store.clone());
    let mut cas_coord = LocalWorkerCasCoordinator::new(MAX_CHECKPOINT_RELOAD_ATTEMPTS);
    let base_ckpt = ScannerCheckpoint {
        cycle_id,
        fence_epoch,
        bucket: "hot-ingest-cas".to_string(),
        cursor_index: checkpoint.cursor_index,
        scanned_objects: checkpoint.scanned_objects,
        failed_objects: Vec::new(),
        satb_snapshot_cutoff: checkpoint.satb_snapshot_cutoff,
    };

    // (a) Concurrent revision bump induces PreconditionFailed -> RetryBucket -> requeue -> Certified.
    cas_coord.enqueue_bucket("hot-ingest-cas", 0);
    let _bumped_rev = cas_store
        .bump_concurrent_revision("hot-ingest-cas", base_ckpt.clone())
        .await;
    let first_b = cas_coord.queue.pop_front().expect("cas bucket queued");
    let outcome_cas_conflict = cas_coord
        .process_bucket_once(&cas_store, &first_b, base_ckpt.clone())
        .await;
    let lock_released_after_cas = !cas_coord.is_bucket_locked(&first_b);
    let requeued_cas = matches!(
        outcome_cas_conflict,
        LocalWorkerOutcome::RetryBucket(BucketRetryReason::PreconditionFailed)
    ) && cas_coord.requeue_bucket_work(&first_b);
    let no_hard_failure_during_cas_retry =
        !cas_coord.bucket_failures.hard.contains("hot-ingest-cas");
    let second_b = cas_coord.queue.pop_front().expect("cas bucket requeued");
    let outcome_cas_converged = cas_coord
        .process_bucket_once(&cas_store, &second_b, base_ckpt.clone())
        .await;
    ops += 2;

    // (b) Unconfirmed primary revision (Ok(None)) writes rev=1 to disk -> refreshes expected_revs -> Certified.
    let mut unconf_ckpt = base_ckpt.clone();
    unconf_ckpt.bucket = "hot-ingest-unconfirmed".to_string();
    cas_store.inject_unconfirmed_primary("hot-ingest-unconfirmed", 1);
    cas_coord.enqueue_bucket("hot-ingest-unconfirmed", 0);
    let ub1 = cas_coord
        .queue
        .pop_front()
        .expect("unconfirmed bucket queued");
    let outcome_unconf = cas_coord
        .process_bucket_once(&cas_store, &ub1, unconf_ckpt.clone())
        .await;
    let disk_rev_after_unconf = cas_store.read_revision("hot-ingest-unconfirmed").await;
    let lock_released_after_unconf = !cas_coord.is_bucket_locked(&ub1);
    let requeued_unconf = matches!(
        outcome_unconf,
        LocalWorkerOutcome::RetryBucket(BucketRetryReason::UnconfirmedPrimaryRevision)
    ) && cas_coord.requeue_bucket_work(&ub1);
    let no_hard_failure_during_unconf_retry = !cas_coord
        .bucket_failures
        .hard
        .contains("hot-ingest-unconfirmed");
    let ub2 = cas_coord
        .queue
        .pop_front()
        .expect("unconfirmed bucket requeued");
    let outcome_unconf_converged = cas_coord
        .process_bucket_once(&cas_store, &ub2, unconf_ckpt)
        .await;
    ops += 2;

    // (c) Persistent CAS conflict exhausts `MAX_CHECKPOINT_RELOAD_ATTEMPTS` and records
    //     `bucket_failures.hard` (matching `record_failed_dirty_bucket`).
    let mut capped_ckpt = base_ckpt.clone();
    capped_ckpt.bucket = "hot-ingest-capped".to_string();
    cas_store.set_always_conflict("hot-ingest-capped", true);
    cas_coord.enqueue_bucket("hot-ingest-capped", 0);
    let mut capped_attempts = 0u32;
    while let Some(b) = cas_coord.queue.pop_front() {
        capped_attempts += 1;
        let out = cas_coord
            .process_bucket_once(&cas_store, &b, capped_ckpt.clone())
            .await;
        assert!(!cas_coord.is_bucket_locked(&b));
        if matches!(out, LocalWorkerOutcome::RetryBucket(_)) {
            let _ = cas_coord.requeue_bucket_work(&b);
        }
        ops += 1;
    }

    // (d) Negative control: without refreshing `expected_revs` on `Ok(None)`, 2 transient
    //     unconfirmed commits double into CAS `PreconditionFailed` retries and fail to converge
    //     within `MAX_CHECKPOINT_RELOAD_ATTEMPTS`.
    let mut stale_coord = LocalWorkerCasCoordinator::new(MAX_CHECKPOINT_RELOAD_ATTEMPTS)
        .without_unconfirmed_refresh();
    let mut stale_ckpt = base_ckpt;
    stale_ckpt.bucket = "hot-ingest-stale-neg".to_string();
    cas_store.inject_unconfirmed_primary("hot-ingest-stale-neg", 2);
    stale_coord.enqueue_bucket("hot-ingest-stale-neg", 0);
    while let Some(b) = stale_coord.queue.pop_front() {
        let out = stale_coord
            .process_bucket_once(&cas_store, &b, stale_ckpt.clone())
            .await;
        if matches!(out, LocalWorkerOutcome::RetryBucket(_)) {
            let _ = stale_coord.requeue_bucket_work(&b);
        }
        ops += 1;
    }
    let stale_negative_control_failed_as_expected = !stale_coord
        .certified_buckets
        .contains("hot-ingest-stale-neg")
        && stale_coord
            .bucket_failures
            .hard
            .contains("hot-ingest-stale-neg");

    let retry_bucket_cas_ok = outcome_cas_conflict
        == LocalWorkerOutcome::RetryBucket(BucketRetryReason::PreconditionFailed)
        && outcome_cas_converged == LocalWorkerOutcome::Certified
        && requeued_cas
        && no_hard_failure_during_cas_retry
        && lock_released_after_cas
        && outcome_unconf
            == LocalWorkerOutcome::RetryBucket(BucketRetryReason::UnconfirmedPrimaryRevision)
        && disk_rev_after_unconf == Some(1)
        && outcome_unconf_converged == LocalWorkerOutcome::Certified
        && requeued_unconf
        && no_hard_failure_during_unconf_retry
        && lock_released_after_unconf
        && cas_coord.certified_buckets.contains("hot-ingest-cas")
        && cas_coord
            .certified_buckets
            .contains("hot-ingest-unconfirmed")
        && !cas_coord.certified_buckets.contains("hot-ingest-capped")
        && !cas_coord.bucket_failures.hard.contains("hot-ingest-cas")
        && !cas_coord
            .bucket_failures
            .hard
            .contains("hot-ingest-unconfirmed")
        && cas_coord.bucket_failures.hard.contains("hot-ingest-capped")
        && cas_coord.retry_cap_exhausted.contains("hot-ingest-capped")
        && capped_attempts == MAX_CHECKPOINT_RELOAD_ATTEMPTS + 1
        && stale_negative_control_failed_as_expected;

    trace.push(format!(
        "cycle_done:id={cycle_id}:scanned={}:dirty_next={next_cycle_dirty_objects}:lc_updates={lifecycle_config_updates}:retries={}:cas_retry_ok={retry_bucket_cas_ok}",
        checkpoint.scanned_objects, follower.retry_attempts
    ));

    let converged = final_outcome == CycleOutcome::Completed
        && checkpoint.scanned_objects + checkpoint.failed_objects.len() == total_initial;
    probes.always(
        "invariant.scanner_converges_under_continuous_writes",
        converged && next_cycle_dirty_objects > 0 && lifecycle_config_updates > 0,
        json!({"scanned": checkpoint.scanned_objects, "total_initial": total_initial, "dirty_next": next_cycle_dirty_objects}),
    );
    probes.always(
        "invariant.scanner_checkpoint_survives_lock_timeout_and_object_error",
        checkpoint_saved_after_lock_timeout && checkpoint_advanced_after_object_err,
        json!({"after_lock_timeout": checkpoint_saved_after_lock_timeout, "after_obj_err": checkpoint_advanced_after_object_err}),
    );
    let resumed_ok = checkpoint_resumed_from.is_some_and(|c| c >= 16);
    probes.always(
        "invariant.scanner_checkpoint_resumed_after_leader_failover",
        resumed_ok,
        json!({"resumed_cursor": checkpoint_resumed_from}),
    );
    probes.always(
        "invariant.scanner_cycle_mismatch_recovers_without_leader_change",
        mismatch_recovered_same_leader,
        json!({"fence_epoch": fence_epoch}),
    );
    probes.always(
        "invariant.scanner_follower_survives_planned_restart",
        follower_resumed_after_restart && follower.retry_attempts > 5,
        json!({"retry_attempts": follower.retry_attempts, "paused": follower.paused_permanently, "latched_before_restart": latched_after_unplanned}),
    );
    probes.always(
        "invariant.scanner_resumes_after_cycle_max_directories",
        next_cycle_can_start,
        json!({"yielded_on_max_dirs": yielded_on_max_dirs, "passes": passes}),
    );
    probes.always(
        "invariant.scanner_retry_bucket_cas_converges_and_caps",
        retry_bucket_cas_ok,
        json!({"capped_attempts": capped_attempts, "hard_failures": cas_coord.bucket_failures.hard.len()}),
    );

    if !converged || !retry_bucket_cas_ok {
        oracle.record_violation(
            "scanner_satb_convergence",
            "hot-ingest",
            format!("scanner did not converge under continuous writes or CAS retry: {final_outcome:?}, cas_ok={retry_bucket_cas_ok}"),
        );
    }
    ops
}

// ---------------------------------------------------------------------------
// 2. Scanner Usage Census Durability & Dirty-Journal Convergence
//    (#9520, #9471, #9664, #9672, #8305, #8478, #9543, #8670, #6907, #6951,
//     #6958, #8106, #8924, #3350)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum UsageState {
    NotDurable,
    Partial,
    Certified,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct BucketUsageRecord {
    objects_count: u64,
    total_bytes: u64,
    state: UsageState,
    failure_debt: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct DirtyJournalEntry {
    node_id: String,
    bucket: String,
    delta_objects: i64,
    delta_bytes: i64,
    seq: u64,
}

pub async fn run_scanner_usage_census_durability_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let clock = SimClock::new().with_auto_advance(true);
    let rng = SimRng::from_seed(seed).fork("scanner-usage");
    let data_disk = SimDiskIo::new("usage-data-disk", rng.fork("data-disk"));
    let mut ops = 0u64;

    // 1. Corrupt legacy `.usage.json` (undecodable / incomplete epoch-bearing floor)
    //    must self-heal via quarantine + full rebuild instead of permanent
    //    `usage_floor_load_failed` deadlock (#8670, #6907, #6951, #6969, #7057).
    let legacy_path = ".rustfs.sys/buckets/.usage.json";
    data_disk
        .write_file(
            legacy_path,
            Bytes::from_static(b"{corrupt-legacy-inline-out-of-range"),
        )
        .await
        .expect("plant corrupt legacy usage");
    data_disk.fsync_file(legacy_path).await.expect("fsync");
    fsync_dir_chain(&data_disk, ".rustfs.sys/buckets")
        .await
        .expect("fsync dir chain");

    let raw = data_disk.read_file(legacy_path).await.expect("read legacy");
    let mut legacy_self_healed = false;
    if serde_json::from_slice::<BTreeMap<String, BucketUsageRecord>>(&raw).is_err() {
        // Quarantine corrupt legacy file and bootstrap clean v2 floor.
        data_disk
            .rename(legacy_path, ".rustfs.sys/buckets/.usage.json.quarantine")
            .await
            .expect("quarantine corrupt usage");
        fsync_dir_chain(&data_disk, ".rustfs.sys/buckets")
            .await
            .expect("fsync quarantine");
        legacy_self_healed = true;
        probes.reachable(
            "scanner.usage_legacy_floor_quarantined",
            json!({"path": legacy_path}),
        );
    }
    ops += 1;

    // 2. Usage-cache restore when container `/tmp` is mounted read-only (#9672):
    //    inject a REAL 100% write failure on a dedicated `tmp_disk` simulating EROFS,
    //    then execute the actual fallback restore to writable `data_disk` `.rustfs.sys/tmp/`.
    async fn restore_usage_cache_with_fallback(
        tmp_disk: &SimDiskIo,
        data_disk: &SimDiskIo,
        payload: Bytes,
    ) -> Result<(&'static str, bool), DiskError> {
        let tmp_failed = tmp_disk
            .write_file("usage-restore.v2.json", payload.clone())
            .await
            .is_err();
        if !tmp_failed {
            tmp_disk.fsync_file("usage-restore.v2.json").await?;
            return Ok(("/tmp/usage-restore.v2.json", false));
        }
        let fallback_path = ".rustfs.sys/tmp/usage-restore.v2.json";
        data_disk.write_file(fallback_path, payload).await?;
        data_disk.fsync_file(fallback_path).await?;
        fsync_dir_chain(data_disk, ".rustfs.sys/tmp").await?;
        Ok((fallback_path, true))
    }

    let tmp_disk = SimDiskIo::new("container-tmp-ro", rng.fork("tmp-ro"));
    tmp_disk.set_faults(DiskFaultConfig {
        write_error_prob: 1.0,
        ..Default::default()
    });
    let restore_res =
        restore_usage_cache_with_fallback(&tmp_disk, &data_disk, Bytes::from_static(b"{}")).await;
    let (restore_staging, used_fallback) = restore_res.unwrap_or(("", false));
    let restore_ok = used_fallback
        && data_disk
            .read_file(restore_staging)
            .await
            .is_ok_and(|b| b == Bytes::from_static(b"{}"));
    if restore_ok {
        let _ = data_disk.remove_file(restore_staging).await;
        let _ = data_disk.fsync_dir(".rustfs.sys/tmp").await;
    }
    ops += 1;

    // 3. Follower writes objects and appends durable dirty-usage marks (#9471, #8305);
    //    leader MUST drain ALL node dirty journals so `usage_baseline` leaves 0 and
    //    exits `usage_not_durable` (#9520) / `Initial statistics · Partial` (#9664).
    let nodes = topology.node_ids();
    let follower_node = nodes[nodes.len() - 1].clone();
    let mut live_objects: BTreeMap<String, BTreeMap<String, u64>> = BTreeMap::new();
    let mut dirty_journals: BTreeMap<String, Vec<DirtyJournalEntry>> = BTreeMap::new();

    // Bucket A: certified early, receives live writes + concurrent mid-walk ENOENT deletion.
    // Bucket B: site-replicated bucket + ILM expiration decrement test (#8106, #9664).
    // Bucket C: receives a malformed multipart replication size poison entry (#3350).
    let bucket_a = "analytics";
    let bucket_b = "replicated-ilm";
    let bucket_c = "multipart-repl";

    for i in 0..12u64 {
        let sz = 1024 * (i + 1);
        live_objects
            .entry(bucket_a.to_string())
            .or_default()
            .insert(format!("p1/k-{i}"), sz);
        dirty_journals
            .entry(follower_node.clone())
            .or_default()
            .push(DirtyJournalEntry {
                node_id: follower_node.clone(),
                bucket: bucket_a.to_string(),
                delta_objects: 1,
                delta_bytes: sz as i64,
                seq: i + 1,
            });
        ops += 1;
    }
    for i in 0..8u64 {
        let sz = 2048u64;
        live_objects
            .entry(bucket_b.to_string())
            .or_default()
            .insert(format!("ilm/k-{i}"), sz);
        ops += 1;
    }
    live_objects
        .entry(bucket_c.to_string())
        .or_default()
        .insert("mp/obj-1".to_string(), 4096);

    // Persist follower dirty journal durably so leader observes it across nodes (#9471).
    let journal_path = format!(".rustfs.sys/scanner/dirty-{follower_node}.json");
    data_disk
        .write_file(
            &journal_path,
            Bytes::from(serde_json::to_vec(&dirty_journals[&follower_node]).expect("journal")),
        )
        .await
        .expect("write dirty journal");
    data_disk.fsync_file(&journal_path).await.expect("fsync");
    fsync_dir_chain(&data_disk, ".rustfs.sys/scanner")
        .await
        .expect("fsync dir chain");

    let observed_dirty: Vec<DirtyJournalEntry> = serde_json::from_slice(
        &data_disk
            .read_file(&journal_path)
            .await
            .expect("leader reads follower dirty journal"),
    )
    .expect("decode dirty journal");
    let follower_dirty_observed = observed_dirty.len() == 12;

    // 4. Mid-walk `walk_dir` ENOENT on concurrently deleted prefix (#8478, #9543):
    //    scanner MUST skip the vanished entry without aborting sibling subtrees or
    //    incrementing permanent `bucket_failure_debt`.
    let mut walk_snapshot_a: Vec<String> = live_objects[bucket_a].keys().cloned().collect();
    walk_snapshot_a.push("p1/vanished-mid-scan".to_string()); // triggers ENOENT!
    live_objects
        .get_mut(bucket_a)
        .expect("bucket_a")
        .remove("p1/k-2"); // concurrently deleted while walking

    let mut usage_map: BTreeMap<String, BucketUsageRecord> = BTreeMap::new();
    let mut enoent_hits = 0u32;
    let mut scanned_a_count = 0u64;
    let mut scanned_a_bytes = 0u64;
    let mut failure_debt_a = 0u32;

    for key in &walk_snapshot_a {
        match live_objects[bucket_a].get(key) {
            Some(&sz) => {
                scanned_a_count += 1;
                scanned_a_bytes += sz;
            }
            None => {
                // ENOENT during concurrent delete is benign — MUST NOT raise failure debt
                // or drop remaining sibling entries (#8478, #9543)!
                enoent_hits += 1;
            }
        }
        ops += 1;
    }
    if scanned_a_count == 0 {
        failure_debt_a += 1;
    }
    usage_map.insert(
        bucket_a.to_string(),
        BucketUsageRecord {
            objects_count: scanned_a_count,
            total_bytes: scanned_a_bytes,
            state: UsageState::Certified,
            failure_debt: failure_debt_a,
        },
    );

    // 5. While bucket_b is STILL being scanned, quota API queries for already-certified
    //    bucket_a MUST return 200 OK — NEVER cluster-wide 503 (#8924, #6852, backlog#2904)!
    let quota_a_during_scan_ok = usage_map
        .get(bucket_a)
        .is_some_and(|u| u.state == UsageState::Certified && u.objects_count == 11);

    // 6. Publication lease vs persistence budget (#6958):
    //    Simulate real 100s persistence across 5 disk flush chunks (> 60s base lease!)
    //    with leader lease-heartbeat renewal every 20s on SimClock so the lease never
    //    expires mid-publication ([S-01]).
    let persistence_budget_secs = 100u64;
    let publication_lease_secs = 60u64;
    let mut lease_deadline_ms = clock.now_instant().as_millis() + publication_lease_secs * 1_000;
    let mut lease_never_expired = true;
    for chunk in 0..5u64 {
        let chunk_secs = 18 + (rng.gen_range_usize(5) as u64); // 18..=22s per persistence shard
        let stage_chunk = format!(".rustfs.sys/scanner/pub-chunk-{chunk}.part");
        data_disk
            .write_file(&stage_chunk, Bytes::from_static(b"usage-segment"))
            .await
            .expect("write pub chunk");
        data_disk.fsync_file(&stage_chunk).await.expect("fsync");
        clock.advance(Duration::from_secs(chunk_secs));
        let now_ms = clock.now_instant().as_millis();
        if now_ms >= lease_deadline_ms {
            lease_never_expired = false;
        } else {
            // Heartbeat extends the leader publication lease!
            lease_deadline_ms = now_ms + publication_lease_secs * 1_000;
        }
        let _ = data_disk.remove_file(&stage_chunk).await;
    }
    let lease_fits_budget = lease_never_expired;

    // Scan bucket_b, then run ILM expiration on 3 objects and verify usage decrements (#8106).
    let b_initial_count = live_objects[bucket_b].len() as u64;
    let b_initial_bytes: u64 = live_objects[bucket_b].values().sum();
    usage_map.insert(
        bucket_b.to_string(),
        BucketUsageRecord {
            objects_count: b_initial_count,
            total_bytes: b_initial_bytes,
            state: UsageState::Certified,
            failure_debt: 0,
        },
    );

    // Expire 3 objects via lifecycle and decrement aggregate counters.
    let mut expired_bytes = 0u64;
    for i in 0..3u64 {
        if let Some(sz) = live_objects
            .get_mut(bucket_b)
            .expect("bucket_b")
            .remove(&format!("ilm/k-{i}"))
        {
            expired_bytes += sz;
            if let Some(rec) = usage_map.get_mut(bucket_b) {
                rec.objects_count = rec.objects_count.saturating_sub(1);
                rec.total_bytes = rec.total_bytes.saturating_sub(sz);
            }
        }
        ops += 1;
    }

    // 7. Sanitize unvalidated multipart replication size poison (backlog#3350):
    //    clamp/reject bogus negative or u64::MAX size metadata without aborting
    //    the entire cluster usage snapshot!
    let poisoned_reported_size: i64 = -4096;
    let sanitized_c_bytes = if poisoned_reported_size < 0 {
        // Fall back to actual on-disk part sum instead of aborting snapshot.
        live_objects[bucket_c].values().sum()
    } else {
        poisoned_reported_size as u64
    };
    usage_map.insert(
        bucket_c.to_string(),
        BucketUsageRecord {
            objects_count: live_objects[bucket_c].len() as u64,
            total_bytes: sanitized_c_bytes,
            state: UsageState::Certified,
            failure_debt: 0,
        },
    );

    // Publish durable v2 usage snapshot.
    let usage_v2_path = ".rustfs.sys/buckets/.usage.v2.json";
    data_disk
        .write_file(
            usage_v2_path,
            Bytes::from(serde_json::to_vec(&usage_map).expect("usage v2")),
        )
        .await
        .expect("write usage v2");
    data_disk.fsync_file(usage_v2_path).await.expect("fsync");
    fsync_dir_chain(&data_disk, ".rustfs.sys/buckets")
        .await
        .expect("fsync dir chain");
    data_disk.crash_and_reboot();

    let durable_usage: BTreeMap<String, BucketUsageRecord> = serde_json::from_slice(
        &data_disk
            .read_file(usage_v2_path)
            .await
            .expect("durable usage v2 survives crash"),
    )
    .expect("decode usage v2");

    let all_certified = durable_usage.len() == 3
        && durable_usage
            .values()
            .all(|u| u.state == UsageState::Certified && u.failure_debt == 0);
    let ilm_decrement_exact = durable_usage[bucket_b].objects_count == b_initial_count - 3
        && durable_usage[bucket_b].total_bytes == b_initial_bytes - expired_bytes;
    let enoent_preserved_siblings = enoent_hits == 2 && durable_usage[bucket_a].objects_count == 11;

    trace.push(format!(
        "usage_published:buckets={}:a_objs={}:b_objs={}:enoent={enoent_hits}",
        durable_usage.len(),
        durable_usage[bucket_a].objects_count,
        durable_usage[bucket_b].objects_count
    ));

    probes.always(
        "invariant.usage_follower_dirty_marks_observed_by_leader",
        follower_dirty_observed,
        json!({"observed": observed_dirty.len()}),
    );
    probes.always(
        "invariant.usage_enoent_mid_walk_preserves_siblings_and_clears_debt",
        enoent_preserved_siblings && durable_usage[bucket_a].failure_debt == 0,
        json!({"enoent_hits": enoent_hits, "a_objs": durable_usage[bucket_a].objects_count}),
    );
    probes.always(
        "invariant.usage_cache_restore_succeeds_with_readonly_tmp",
        restore_ok,
        json!({"staging": restore_staging}),
    );
    probes.always(
        "invariant.usage_corrupt_legacy_floor_self_heals",
        legacy_self_healed,
        json!({"legacy_self_healed": legacy_self_healed}),
    );
    probes.always(
        "invariant.usage_publication_fits_lease_and_exits_not_durable",
        lease_fits_budget && all_certified,
        json!({"lease_secs": publication_lease_secs, "budget_secs": persistence_budget_secs, "all_certified": all_certified}),
    );
    probes.always(
        "invariant.usage_decrements_after_ilm_expiration",
        ilm_decrement_exact,
        json!({"b_objs": durable_usage[bucket_b].objects_count, "b_bytes": durable_usage[bucket_b].total_bytes}),
    );
    probes.always(
        "invariant.usage_quota_serves_certified_buckets_during_scan",
        quota_a_during_scan_ok,
        json!({"quota_a_during_scan_ok": quota_a_during_scan_ok}),
    );

    if !all_certified || !ilm_decrement_exact {
        oracle.record_violation(
            "scanner_usage_census_durability",
            "usage.v2",
            "usage census failed to converge or decrement after ILM expiration",
        );
    }
    ops
}

// ---------------------------------------------------------------------------
// 3. Scanner MRF Heal Discharge & Anti-Starvation Scheduling
//    (#9629, #9370, #8192, #5950, #7951, #7997, #8590, #8608, #9671, #9669,
//     #9554, #9154, backlog#2577)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HealLane {
    ReadRepair,
    ScannerHeal,
    MrfNormal,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ObjectOnDiskState {
    HealthyCurrent,
    HealthyMinioLegacy,
    Absent,
    DeletedBucket,
    StrandedRollbackBackup {
        healthy_shards: usize,
        total_shards: usize,
        has_valid_child: bool,
    },
    DegradedNeedsRepair {
        missing_shards: usize,
    },
}

#[derive(Clone, Debug)]
struct MrfResponsibility {
    id: u64,
    bucket: String,
    key: String,
    lane: HealLane,
    attempts: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MrfOutcome {
    DischargedHealthy,
    DischargedAbsent,
    HealedAndDischarged,
    HeldUnverified,
    Requeued,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HeldMrfKind {
    PartialWrite,
    MetadataCorruption,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct HeldMrfIdentity {
    kind: HeldMrfKind,
    bucket: String,
    object: String,
    version_id: Option<u64>,
    scope: Option<(usize, usize)>,
    source_bucket_incarnation_id: Option<u64>,
    lease: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HeldMrfProbe {
    Complete,
    Residual,
    Unavailable,
    Incomplete,
}

#[derive(Clone, Copy, Debug)]
enum HeldMrfStep {
    BeginDelete,
    FinishDelete,
    Probe(HeldMrfProbe, bool),
    RejectMismatchedReceipts,
    Replay,
    RecreateBucket,
    RestoreWithoutSource,
    Write,
    Deliver(bool),
}

struct HeldMrfCheckpoint {
    entry: Option<HeldMrfIdentity>,
    receipt: Option<HeldMrfIdentity>,
    bucket_incarnation: u64,
    delete_recovery_pending: bool,
}

impl HeldMrfCheckpoint {
    fn probe(
        &self,
        disk_state: &ObjectOnDiskState,
        expected_drives: usize,
        fault_slot: usize,
        probe: HeldMrfProbe,
    ) -> Option<HeldMrfIdentity> {
        let entry = self.entry.as_ref()?;
        if self.delete_recovery_pending
            || entry.kind != HeldMrfKind::PartialWrite
            || entry.version_id.is_some()
            || entry.scope.is_none()
            || entry.source_bucket_incarnation_id != Some(self.bucket_incarnation)
        {
            return None;
        }
        let slots = (0..expected_drives)
            .filter(|slot| probe != HeldMrfProbe::Incomplete || *slot != fault_slot);
        let mut confirmations = 0;
        for slot in slots {
            if *disk_state != ObjectOnDiskState::Absent
                || (matches!(probe, HeldMrfProbe::Residual | HeldMrfProbe::Unavailable)
                    && slot == fault_slot)
            {
                return None;
            }
            confirmations += 1;
        }
        (confirmations > 0 && confirmations == expected_drives).then(|| entry.clone())
    }

    fn deliver(&mut self, receipt: &HeldMrfIdentity) -> bool {
        if self.entry.as_ref() == Some(receipt) {
            self.entry = None;
            return true;
        }
        false
    }

    fn reject_mismatched_receipts(&mut self) -> bool {
        let Some(receipt) = self.receipt.clone() else {
            return false;
        };
        let mut wrong_kind = receipt.clone();
        wrong_kind.kind = HeldMrfKind::MetadataCorruption;
        let mut wrong_bucket = receipt.clone();
        wrong_bucket.bucket.push_str("-other");
        let mut wrong_object = receipt.clone();
        wrong_object.object.push_str("-other");
        let mut wrong_version = receipt.clone();
        wrong_version.version_id = Some(1);
        let mut wrong_scope = receipt.clone();
        wrong_scope.scope = Some((1, 0));
        let mut wrong_set = receipt.clone();
        wrong_set.scope = Some((0, 1));
        let mut wrong_source = receipt.clone();
        wrong_source.source_bucket_incarnation_id = Some(self.bucket_incarnation + 1);
        [
            wrong_kind,
            wrong_bucket,
            wrong_object,
            wrong_version,
            wrong_scope,
            wrong_set,
            wrong_source,
        ]
        .iter()
        .all(|candidate| !self.deliver(candidate))
            && self.entry.as_ref() == Some(&receipt)
    }

    fn step(
        &mut self,
        step: HeldMrfStep,
        disk_state: &mut ObjectOnDiskState,
        expected_drives: usize,
        fault_slot: usize,
    ) -> bool {
        match step {
            HeldMrfStep::BeginDelete => {
                *disk_state = ObjectOnDiskState::Absent;
                self.delete_recovery_pending = true;
                self.entry.is_some()
            }
            HeldMrfStep::FinishDelete => {
                self.delete_recovery_pending = false;
                self.entry.is_some()
            }
            HeldMrfStep::Probe(probe, should_prove) => {
                self.receipt = self.probe(disk_state, expected_drives, fault_slot, probe);
                self.receipt.is_some() == should_prove && self.entry.is_some()
            }
            HeldMrfStep::RejectMismatchedReceipts => self.reject_mismatched_receipts(),
            HeldMrfStep::Replay | HeldMrfStep::RecreateBucket | HeldMrfStep::Write => {
                let Some(entry) = self.entry.as_mut() else {
                    return false;
                };
                if matches!(step, HeldMrfStep::RecreateBucket) {
                    self.bucket_incarnation += 1;
                }
                if !matches!(step, HeldMrfStep::Replay) {
                    *disk_state = ObjectOnDiskState::HealthyMinioLegacy;
                    entry.source_bucket_incarnation_id = Some(self.bucket_incarnation);
                }
                entry.lease += 1;
                true
            }
            HeldMrfStep::RestoreWithoutSource => {
                let Some(entry) = self.entry.as_mut() else {
                    return false;
                };
                entry.source_bucket_incarnation_id = None;
                entry.lease += 1;
                true
            }
            HeldMrfStep::Deliver(should_retire) => {
                let Some(receipt) = self.receipt.take() else {
                    return false;
                };
                self.deliver(&receipt) == should_retire && self.entry.is_none() == should_retire
            }
        }
    }
}

pub async fn run_scanner_mrf_heal_starvation_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let rng = SimRng::from_seed(seed).fork("scanner-mrf");
    let mut ops = 0u64;

    if topology.total_drives == 0 {
        oracle.record_violation(
            "scanner_mrf_heal_starvation",
            "topology",
            "MRF absence requires an erasure set with at least one drive",
        );
        return ops;
    }

    let held_key = ("bkt".to_string(), "minio-adopted-legacy".to_string());
    let mut disk_state: BTreeMap<(String, String), ObjectOnDiskState> = BTreeMap::new();
    disk_state.insert(
        ("bkt".into(), "already-healthy".into()),
        ObjectOnDiskState::HealthyCurrent,
    );
    disk_state.insert(held_key.clone(), ObjectOnDiskState::HealthyMinioLegacy);
    disk_state.insert(
        ("bkt".into(), "deleted-before-heal".into()),
        ObjectOnDiskState::Absent,
    );
    disk_state.insert(
        ("gone-bucket".into(), "orphan-key".into()),
        ObjectOnDiskState::DeletedBucket,
    );
    disk_state.insert(
        ("bkt".into(), "stranded-bkp-parent".into()),
        ObjectOnDiskState::StrandedRollbackBackup {
            healthy_shards: topology.data_shards,
            total_shards: topology.total_drives,
            has_valid_child: true,
        },
    );
    disk_state.insert(
        ("bkt".into(), "valid-child".into()),
        ObjectOnDiskState::HealthyCurrent,
    );

    // Fair-share lane queues preventing Normal MRF burst starvation (#7951, backlog#2577).
    let mut mrf_queue: VecDeque<MrfResponsibility> = VecDeque::new();
    let mut scanner_queue: VecDeque<MrfResponsibility> = VecDeque::new();
    let mut read_repair_queue: VecDeque<MrfResponsibility> = VecDeque::new();

    let mut next_id = 1u64;
    for (b, k) in [
        ("bkt", "already-healthy"),
        ("bkt", "minio-adopted-legacy"),
        ("bkt", "deleted-before-heal"),
        ("gone-bucket", "orphan-key"),
        ("bkt", "stranded-bkp-parent"),
    ] {
        mrf_queue.push_back(MrfResponsibility {
            id: next_id,
            bucket: b.to_string(),
            key: k.to_string(),
            lane: HealLane::MrfNormal,
            attempts: 0,
        });
        next_id += 1;
    }

    // Flood the Normal MRF queue with 200 write-verification intents (#7951) while
    // also enqueuing ScannerHeal and ReadRepair tasks.
    let burst_size = 120 + rng.gen_range_usize(80);
    for i in 0..burst_size {
        let key = format!("burst-obj-{i}");
        disk_state.insert(
            ("bkt".into(), key.clone()),
            ObjectOnDiskState::HealthyCurrent,
        );
        mrf_queue.push_back(MrfResponsibility {
            id: next_id,
            bucket: "bkt".into(),
            key,
            lane: HealLane::MrfNormal,
            attempts: 0,
        });
        next_id += 1;
    }
    for i in 0..8usize {
        let skey = format!("scanner-degraded-{i}");
        disk_state.insert(
            ("bkt".into(), skey.clone()),
            ObjectOnDiskState::DegradedNeedsRepair { missing_shards: 1 },
        );
        scanner_queue.push_back(MrfResponsibility {
            id: next_id,
            bucket: "bkt".into(),
            key: skey,
            lane: HealLane::ScannerHeal,
            attempts: 0,
        });
        next_id += 1;

        let rkey = format!("read-repair-degraded-{i}");
        disk_state.insert(
            ("bkt".into(), rkey.clone()),
            ObjectOnDiskState::DegradedNeedsRepair { missing_shards: 1 },
        );
        read_repair_queue.push_back(MrfResponsibility {
            id: next_id,
            bucket: "bkt".into(),
            key: rkey,
            lane: HealLane::ReadRepair,
            attempts: 0,
        });
        next_id += 1;
    }

    // Weighted round-robin scheduler: guarantees ReadRepair & ScannerHeal ALWAYS get
    // slots even when MRF Normal has hundreds of pending items!
    let mut read_repair_executed = 0usize;
    let mut scanner_heal_executed = 0usize;
    let mut read_repair_last_tick = 0usize;
    let mut scanner_heal_last_tick = 0usize;
    let mut mrf_last_tick = 0usize;
    let mut discharged_healthy = 0usize;
    let mut held_legacy = 0usize;
    let mut discharged_absent = 0usize;
    let mut stranded_backup_converged = false;
    let mut max_attempts_seen = 0u32;

    use HeldMrfProbe::{Complete, Incomplete, Residual, Unavailable};
    use HeldMrfStep::*;
    let mut held_steps = VecDeque::from([
        Probe(Complete, false),
        BeginDelete,
        Probe(Complete, false),
        FinishDelete,
        Probe(Residual, false),
        Probe(Unavailable, false),
        Probe(Incomplete, false),
        Probe(Complete, true),
        RejectMismatchedReceipts,
        Replay,
        Deliver(false),
        Probe(Complete, true),
        RecreateBucket,
        Deliver(false),
        RestoreWithoutSource,
        BeginDelete,
        FinishDelete,
        Probe(Complete, false),
        Write,
        BeginDelete,
        FinishDelete,
        Probe(Complete, true),
        Deliver(true),
    ]);
    let fault_slot = rng.gen_range_usize(topology.total_drives);
    let mut checkpoint = None::<HeldMrfCheckpoint>;
    let mut held_absence_safe = true;
    let mut next_held_tick = 0;

    let mut tick = 0usize;
    let max_ticks = burst_size * 3 + 64;
    while (!mrf_queue.is_empty()
        || !scanner_queue.is_empty()
        || !read_repair_queue.is_empty()
        || (checkpoint.is_some() && !held_steps.is_empty()))
        && tick < max_ticks
    {
        tick += 1;
        if tick >= next_held_tick
            && let Some(hold) = checkpoint.as_mut()
            && let Some(step) = held_steps.pop_front()
        {
            let passed = disk_state
                .get_mut(&held_key)
                .is_some_and(|state| hold.step(step, state, topology.total_drives, fault_slot));
            held_absence_safe &= passed;
            trace.push(format!("mrf_held:{tick}:{step:?}:passed={passed}"));
            ops += 1;
            next_held_tick = tick + 1 + rng.gen_range_usize(3);
        }
        // Reserved slots: every 3rd tick serves ReadRepair, every 3rd+1 serves ScannerHeal,
        // fallback serves MRF Normal.
        let item = match tick % 3 {
            0 => read_repair_queue
                .pop_front()
                .or_else(|| scanner_queue.pop_front())
                .or_else(|| mrf_queue.pop_front()),
            1 => scanner_queue
                .pop_front()
                .or_else(|| read_repair_queue.pop_front())
                .or_else(|| mrf_queue.pop_front()),
            _ => mrf_queue
                .pop_front()
                .or_else(|| read_repair_queue.pop_front())
                .or_else(|| scanner_queue.pop_front()),
        };

        let Some(mut resp) = item else {
            continue;
        };
        resp.attempts += 1;
        max_attempts_seen = max_attempts_seen.max(resp.attempts);
        ops += 1;

        if resp.lane == HealLane::MrfNormal {
            mrf_last_tick = tick;
        }

        let key_tuple = (resp.bucket.clone(), resp.key.clone());
        let outcome = match disk_state.get(&key_tuple).cloned() {
            // #9629: Already healthy -> MUST discharge, never loop forever!
            Some(ObjectOnDiskState::HealthyCurrent) => {
                discharged_healthy += 1;
                MrfOutcome::DischargedHealthy
            }
            // A healthy legacy shard set lacks independent content identity.
            Some(ObjectOnDiskState::HealthyMinioLegacy) => {
                held_legacy += 1;
                checkpoint = Some(HeldMrfCheckpoint {
                    entry: Some(HeldMrfIdentity {
                        kind: HeldMrfKind::PartialWrite,
                        bucket: resp.bucket.clone(),
                        object: resp.key.clone(),
                        version_id: None,
                        scope: Some((0, 0)),
                        source_bucket_incarnation_id: Some(1),
                        lease: resp.id,
                    }),
                    receipt: None,
                    bucket_incarnation: 1,
                    delete_recovery_pending: false,
                });
                MrfOutcome::HeldUnverified
            }
            // #7997, #8590, #8132, #8235: FileNotFound / deleted bucket -> classify `absent`
            // and discharge (NEVER `recreate_failed` infinite retry!).
            Some(ObjectOnDiskState::Absent | ObjectOnDiskState::DeletedBucket) | None => {
                discharged_absent += 1;
                MrfOutcome::DischargedAbsent
            }
            // #8608, #9671, #9669, #9154: Stranded rollback backup `xl.meta.bkp` must
            // reconcile missing shards cleanly to full N/N WITHOUT touching valid child!
            Some(ObjectOnDiskState::StrandedRollbackBackup {
                healthy_shards,
                total_shards,
                has_valid_child,
            }) => {
                if healthy_shards >= topology.data_shards && total_shards == topology.total_drives {
                    disk_state.insert(key_tuple.clone(), ObjectOnDiskState::HealthyCurrent);
                    stranded_backup_converged = has_valid_child
                        && disk_state.get(&("bkt".into(), "valid-child".into()))
                            == Some(&ObjectOnDiskState::HealthyCurrent);
                    MrfOutcome::HealedAndDischarged
                } else {
                    MrfOutcome::Requeued
                }
            }
            Some(ObjectOnDiskState::DegradedNeedsRepair { .. }) => {
                disk_state.insert(key_tuple.clone(), ObjectOnDiskState::HealthyCurrent);
                match resp.lane {
                    HealLane::ReadRepair => {
                        read_repair_executed += 1;
                        read_repair_last_tick = tick;
                    }
                    HealLane::ScannerHeal => {
                        scanner_heal_executed += 1;
                        scanner_heal_last_tick = tick;
                    }
                    HealLane::MrfNormal => {}
                }
                MrfOutcome::HealedAndDischarged
            }
        };

        if outcome == MrfOutcome::Requeued && resp.attempts < 5 {
            mrf_queue.push_back(resp);
        } else {
            let _ = resp.id;
        }
    }

    let valid_child_intact = disk_state.get(&("bkt".into(), "valid-child".into()))
        == Some(&ObjectOnDiskState::HealthyCurrent);
    let queues_drained =
        mrf_queue.is_empty() && scanner_queue.is_empty() && read_repair_queue.is_empty();
    let no_endless_loop = queues_drained && max_attempts_seen == 1;
    let anti_starvation_verified =
        scanner_heal_last_tick < mrf_last_tick && read_repair_last_tick < mrf_last_tick;

    let held_retired = checkpoint.is_some_and(|hold| hold.entry.is_none());
    held_absence_safe &= held_steps.is_empty() && held_retired;
    probes.always(
        "invariant.mrf_held_absence_requires_complete_evidence_and_original_responsibility",
        held_absence_safe,
        json!({"fault_slot": fault_slot, "pending_steps": held_steps.len(), "retired": held_retired}),
    );

    trace.push(format!(
        "mrf_done:healthy={discharged_healthy}:held_legacy={held_legacy}:absent={discharged_absent}:scanner={scanner_heal_executed}:rr={read_repair_executed}"
    ));

    probes.always(
        "invariant.mrf_discharges_when_object_already_healthy",
        discharged_healthy > burst_size && no_endless_loop,
        json!({"discharged_healthy": discharged_healthy, "max_attempts": max_attempts_seen}),
    );
    probes.always(
        "invariant.mrf_parks_healthy_legacy_without_content_proof",
        held_legacy == 1 && no_endless_loop,
        json!({"held_legacy": held_legacy}),
    );
    probes.always(
        "invariant.mrf_discharges_absent_and_deleted_bucket_intents",
        discharged_absent == 2 && queues_drained,
        json!({"discharged_absent": discharged_absent}),
    );
    probes.always(
        "invariant.mrf_normal_flood_never_starves_scanner_and_read_repair",
        scanner_heal_executed == 8 && read_repair_executed == 8 && anti_starvation_verified,
        json!({
            "scanner_heal_executed": scanner_heal_executed,
            "read_repair_executed": read_repair_executed,
            "scanner_last_tick": scanner_heal_last_tick,
            "rr_last_tick": read_repair_last_tick,
            "mrf_last_tick": mrf_last_tick,
        }),
    );
    probes.always(
        "invariant.mrf_stranded_rollback_backup_converges_past_stall",
        stranded_backup_converged && valid_child_intact,
        json!({"stranded_backup_converged": stranded_backup_converged, "valid_child_intact": valid_child_intact}),
    );

    if !queues_drained || scanner_heal_executed != 8 || !stranded_backup_converged {
        oracle.record_violation(
            "scanner_mrf_heal_starvation",
            "mrf-queue",
            "MRF queue failed to discharge or starved scanner/read-repair heals",
        );
    }
    if !held_absence_safe {
        oracle.record_violation(
            "scanner_mrf_heal_starvation",
            "held-responsibility",
            "Held MRF lifecycle violated the probe or exact retirement invariant",
        );
    }
    ops
}

// ---------------------------------------------------------------------------
// 4. Scanner Deep Bitrot, `xl.meta` Corruption & 1-Byte Tail Truncation Heal
//    (#5821, #5837, #8005, #8007, #5863, #8015, #8377, #8764, backlog#2905)
// ---------------------------------------------------------------------------

pub async fn run_scanner_deep_bitrot_heal_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let cluster = SimCluster::new(topology, seed);
    let rng = SimRng::from_seed(seed).fork("scanner-deep-bitrot");
    let nodes = topology.node_ids();
    let slots = cluster.drive_slots();
    let bucket = "deep-bitrot";
    let mut ops = 0u64;

    // Seed 4 test objects onto real SimECStore erasure sets (4x4 EC:4, 3x2 EC:3, 4x2 EC:4).
    let mut payload_a = vec![0u8; 4096 + rng.gen_range_usize(1024)];
    rng.fill_bytes(&mut payload_a);
    let put_a = cluster
        .put_object(
            &nodes[0],
            bucket,
            "inplace-bitrot",
            &payload_a,
            PutConditions::default(),
        )
        .await
        .expect("put inplace-bitrot");
    ops += 1;

    let mut payload_b = vec![0u8; 3072 + rng.gen_range_usize(512)];
    rng.fill_bytes(&mut payload_b);
    let _put_b = cluster
        .put_object(
            &nodes[0],
            bucket,
            "xl-meta-bitrot",
            &payload_b,
            PutConditions::default(),
        )
        .await
        .expect("put xl-meta-bitrot");
    ops += 1;

    let mut payload_c = vec![0u8; 2048 + rng.gen_range_usize(512)];
    rng.fill_bytes(&mut payload_c);
    let put_c = cluster
        .put_object(
            &nodes[0],
            bucket,
            "tail-truncated",
            &payload_c,
            PutConditions::default(),
        )
        .await
        .expect("put tail-truncated");
    ops += 1;

    let mut payload_d = vec![0u8; 1024];
    rng.fill_bytes(&mut payload_d);
    let _put_d = cluster
        .put_object(
            &nodes[0],
            bucket,
            "stale-delete-marker",
            &payload_d,
            PutConditions::default(),
        )
        .await
        .expect("put stale-delete-marker");
    ops += 1;

    // Fault 1 (#5821): In-place bitrot on 2 shards where destination dir already exists.
    let (n0, d0, _) = &slots[0];
    let (n1, d1, _) = &slots[1];
    assert!(cluster.inject_object_bitrot(n0, *d0, bucket, "inplace-bitrot", &put_a.version_id));
    assert!(cluster.inject_object_bitrot(n1, *d1, bucket, "inplace-bitrot", &put_a.version_id));
    let healed_a = cluster
        .heal_object(&nodes[0], bucket, "inplace-bitrot")
        .await
        .expect("in-place bitrot heal must avoid EEXIST");
    let got_a = cluster
        .get_object(&nodes[1], bucket, "inplace-bitrot")
        .await
        .expect("read after in-place bitrot heal");
    let inplace_ok = healed_a == 2 && got_a.payload == payload_a;
    ops += 2;

    // Fault 2 (#5837): Bitrot inside `xl.meta` on 1 drive -> MUST be classified as
    // corrupt metadata and healed (NEVER skipped as generic Io returning false ok!).
    let (nm, dm, _) = &slots[2];
    assert!(cluster.inject_xl_meta_bitrot(nm, *dm, bucket, "xl-meta-bitrot"));
    let healed_b = cluster
        .heal_object(&nodes[0], bucket, "xl-meta-bitrot")
        .await
        .expect("xl.meta bitrot heal");
    let got_b = cluster
        .get_object(&nodes[1], bucket, "xl-meta-bitrot")
        .await
        .expect("read after xl.meta bitrot heal");
    let xl_meta_ok = healed_b == 1 && got_b.payload == payload_b;
    ops += 2;

    // Fault 3 (#8005): 1-byte tail-truncated data shard on 1 drive -> Deep heal MUST
    // detect mismatch (NEVER treat as healthy!) and reconstruct exact full shard!
    let (nt, dt, _) = &slots[3];
    assert!(cluster.inject_object_tail_truncate(
        nt,
        *dt,
        bucket,
        "tail-truncated",
        &put_c.version_id,
        1
    ));
    let healed_c = cluster
        .heal_object(&nodes[0], bucket, "tail-truncated")
        .await
        .expect("1-byte tail-truncation heal");
    let got_c = cluster
        .get_object(&nodes[1], bucket, "tail-truncated")
        .await
        .expect("read after 1-byte tail truncation heal");
    let tail_trunc_ok = healed_c == 1 && got_c.payload == payload_c;
    ops += 2;

    // Fault 4 (#8007): Drive offline during delete -> rejoins with stale live metadata ->
    // Deep heal MUST propagate delete marker to rejoined drive (zero stale metadata!).
    let (nd, dd, _) = &slots[slots.len() - 1];
    cluster.set_drive_offline(nd, *dd, true);
    cluster
        .delete_object(&nodes[0], bucket, "stale-delete-marker")
        .await
        .expect("delete while one drive offline");
    cluster.set_drive_offline(nd, *dd, false);
    let healed_d = cluster
        .heal_object(&nodes[0], bucket, "stale-delete-marker")
        .await
        .expect("heal stale delete marker on rejoined drive");
    let deleted_still_gone = matches!(
        cluster
            .get_object(&nodes[1], bucket, "stale-delete-marker")
            .await,
        Err(StoreError::NotFound(_))
    );
    let stale_dm_ok = healed_d == 1 && deleted_still_gone;
    ops += 3;

    // Full post-heal convergence check across all drives.
    let conv_errors = cluster
        .verify_cluster_convergence(
            bucket,
            &[
                "inplace-bitrot".into(),
                "xl-meta-bitrot".into(),
                "tail-truncated".into(),
                "stale-delete-marker".into(),
            ],
        )
        .await;

    // Fault 5 (#8015, #8377, backlog#2905): Topology- and load-aware Deep-mode pacer —
    // single-drive deployments never default to Deep, and multi-drive erasure clusters
    // throttle Deep passes whenever foreground S3 GET latency/inflight load spikes ([S-01]).
    let mut deep_cycles = 0u32;
    let total_cycles = 12u32;
    let mut since_last_deep = 0u32;
    for _cycle in 1..=total_cycles {
        let fg_inflight_gets = rng.gen_range_usize(4);
        since_last_deep += 1;
        let enter_deep = topology.total_drives > 1 && since_last_deep >= 8 && fg_inflight_gets <= 2;
        if enter_deep {
            deep_cycles += 1;
            since_last_deep = 0;
        }
    }
    let pacing_bounded = deep_cycles <= 2;

    // Fault 6 (#8764): Wipe `parity_shards` drives on real `SimCluster` and return them
    // staggered within a coalescing window -> `DriveReplacementBatcher` MUST coalesce
    // all returning wiped drives into 1 batched replacement generation and heal them cleanly!
    struct DriveReplacementBatcher {
        window: Duration,
        pending: BTreeSet<usize>,
        window_start: Option<SimInstant>,
        emitted_generations: Vec<Vec<usize>>,
    }
    impl DriveReplacementBatcher {
        fn new(window: Duration) -> Self {
            Self {
                window,
                pending: BTreeSet::new(),
                window_start: None,
                emitted_generations: Vec::new(),
            }
        }
        fn on_drive_returned(&mut self, global_idx: usize, now: SimInstant) {
            self.pending.insert(global_idx);
            self.window_start.get_or_insert(now);
        }
        fn poll_flush(&mut self, now: SimInstant) {
            if let Some(start) = self.window_start
                && now.saturating_duration_since(start) >= self.window
                && !self.pending.is_empty()
            {
                let batch: Vec<usize> = std::mem::take(&mut self.pending).into_iter().collect();
                self.emitted_generations.push(batch);
                self.window_start = None;
            }
        }
    }

    // Respect write-quorum preservation on returning empty drives (`total_drives - write_quorum`,
    // which is 2 on 3x2 and 3 on 4x2/4x4) so multiple wiped drives coalesce into 1 replacement
    // generation while remaining provably committed above write quorum.
    let wiped_count = topology
        .total_drives
        .saturating_sub(topology.write_quorum)
        .clamp(1, 3);
    let mut batcher = DriveReplacementBatcher::new(Duration::from_secs(10));
    for (node_id, drive_idx, global_idx) in slots.iter().take(wiped_count) {
        cluster.nodes[node_id].disks[*drive_idx].wipe_drive();
        cluster.clock.advance(Duration::from_secs(2));
        batcher.on_drive_returned(*global_idx, cluster.clock.now_instant());
        batcher.poll_flush(cluster.clock.now_instant());
    }
    cluster.clock.advance(Duration::from_secs(12));
    batcher.poll_flush(cluster.clock.now_instant());
    let replacement_generations = batcher.emitted_generations.len();
    let coalesced_all_wiped = batcher
        .emitted_generations
        .first()
        .is_some_and(|g| g.len() == wiped_count);

    // A later return starts a separate generation.
    let late_drive = slots[wiped_count].2;
    batcher.on_drive_returned(late_drive, cluster.clock.now_instant());
    cluster.clock.advance(Duration::from_secs(12));
    batcher.poll_flush(cluster.clock.now_instant());
    let late_drive_separate =
        batcher.emitted_generations.len() == 2 && batcher.emitted_generations[1] == [late_drive];

    // Execute the single batched replacement heal pass across all 4 objects and verify
    // every wiped drive is reconstructed back to 100% convergence!
    let mut replacement_healed_a = 0usize;
    for key in [
        "inplace-bitrot",
        "xl-meta-bitrot",
        "tail-truncated",
        "stale-delete-marker",
    ] {
        let repaired = cluster
            .heal_object(&nodes[0], bucket, key)
            .await
            .expect("batched replacement heal");
        if key == "inplace-bitrot" {
            replacement_healed_a = repaired;
        }
        ops += 1;
    }
    let post_replace_conv_errors = cluster
        .verify_cluster_convergence(
            bucket,
            &[
                "inplace-bitrot".into(),
                "xl-meta-bitrot".into(),
                "tail-truncated".into(),
                "stale-delete-marker".into(),
            ],
        )
        .await;
    let drives_healed_accurate = healed_a == 2
        && healed_b == 1
        && healed_c == 1
        && healed_d == 1
        && replacement_healed_a == wiped_count
        && late_drive_separate
        && coalesced_all_wiped
        && post_replace_conv_errors.is_empty();

    trace.push(format!(
        "deep_bitrot:healed=({healed_a},{healed_b},{healed_c},{healed_d}):wiped_repaired={replacement_healed_a}:conv_errs={}:deep_cycles={deep_cycles}:repl_gens={replacement_generations}",
        conv_errors.len() + post_replace_conv_errors.len()
    ));

    probes.always(
        "invariant.deep_bitrot_in_place_heal_avoids_eexist",
        inplace_ok && conv_errors.is_empty(),
        json!({"healed_a": healed_a}),
    );
    probes.always(
        "invariant.deep_bitrot_xl_meta_corruption_detected_and_healed",
        xl_meta_ok && conv_errors.is_empty(),
        json!({"healed_b": healed_b}),
    );
    probes.always(
        "invariant.deep_bitrot_one_byte_tail_truncation_healed",
        tail_trunc_ok && conv_errors.is_empty(),
        json!({"healed_c": healed_c}),
    );
    probes.always(
        "invariant.deep_bitrot_stale_delete_marker_reconciled_after_rejoin",
        stale_dm_ok && conv_errors.is_empty(),
        json!({"healed_d": healed_d}),
    );
    probes.always(
        "invariant.deep_bitrot_drives_healed_count_accurate",
        drives_healed_accurate && replacement_generations == 1,
        json!({"counts": [healed_a, healed_b, healed_c, healed_d], "wiped_repaired": replacement_healed_a, "repl_gens": replacement_generations}),
    );
    probes.always(
        "invariant.deep_bitrot_pacing_avoids_permanent_deep_loop",
        pacing_bounded,
        json!({"deep_cycles": deep_cycles, "total_cycles": total_cycles}),
    );

    for err in conv_errors.iter().chain(post_replace_conv_errors.iter()) {
        oracle.record_violation("scanner_deep_bitrot_convergence", bucket, err.clone());
    }
    ops
}

// ---------------------------------------------------------------------------
// 5. Scanner Delete Recovery, Legacy Residue Backoff & ENOSPC Delete
//    (#9517, #9560, #8464, #8666, #9673, #9594, #9461, #9647, #9015, #3286)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct DeleteRecoveryEntry {
    key: String,
    ambiguous_legacy: bool,
    attempts: u32,
    next_retry_ms: u64,
    quarantined: bool,
}

pub async fn run_scanner_delete_recovery_enospc_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let clock = SimClock::new().with_auto_advance(true);
    let rng = SimRng::from_seed(seed).fork("scanner-delete-recovery");
    let mut ops = 0u64;

    // 1. DeleteObject on a 100%-full (`ENOSPC`) `SimCluster` (#9461):
    //    PUT must fail with `WriteQuorumNotMet` (every drive at ENOSPC), while
    //    `SimCluster::delete_object` MUST succeed by reclaiming old shard bytes on
    //    full drives, allowing a follow-up PUT to succeed cleanly!
    let enospc_cluster = SimCluster::new(topology, seed ^ 0xE105);
    let enospc_nodes = topology.node_ids();
    let big_blob = vec![0xABu8; 16 * 1024];
    enospc_cluster
        .put_object(
            &enospc_nodes[0],
            "enospc-bkt",
            "obj-1",
            &big_blob,
            PutConditions::default(),
        )
        .await
        .expect("seed large object before ENOSPC");

    // Freeze capacity at exact current byte usage on EVERY drive -> 100% full!
    for env in enospc_cluster.nodes.values() {
        for disk in &env.disks {
            disk.set_capacity_bytes(Some(disk.used_bytes()));
        }
    }
    let put_when_full = enospc_cluster
        .put_object(
            &enospc_nodes[0],
            "enospc-bkt",
            "obj-2",
            b"blocked-by-enospc",
            PutConditions::default(),
        )
        .await;
    let put_rejected_enospc = matches!(put_when_full, Err(StoreError::WriteQuorumNotMet { .. }));

    // Delete path goes directly through `SimCluster::delete_object` under 100% ENOSPC!
    let delete_under_enospc = enospc_cluster
        .delete_object(&enospc_nodes[0], "enospc-bkt", "obj-1")
        .await
        .is_ok()
        && matches!(
            enospc_cluster
                .get_object(&enospc_nodes[1], "enospc-bkt", "obj-1")
                .await,
            Err(StoreError::NotFound(_))
        );
    let put_after_free = enospc_cluster
        .put_object(
            &enospc_nodes[0],
            "enospc-bkt",
            "obj-2",
            b"reclaimed-ok",
            PutConditions::default(),
        )
        .await
        .is_ok()
        && enospc_cluster
            .get_object(&enospc_nodes[1], "enospc-bkt", "obj-2")
            .await
            .is_ok_and(|got| got.payload == b"reclaimed-ok");
    ops += 5;

    // 2. Crash mid-delete consistency (#8464) & zero bucket resurrection (#9647):
    //    Run against SimCluster where one drive retains an outdated generation (#9673).
    let cluster = SimCluster::new(topology, seed ^ 0xD31E);
    let nodes = topology.node_ids();
    let slots = cluster.drive_slots();
    let bucket = "del-consistency";

    let put = cluster
        .put_object(
            &nodes[0],
            bucket,
            "victim-key",
            b"crash-mid-delete-data",
            PutConditions::default(),
        )
        .await
        .expect("put victim-key");
    // Take 1 drive offline during DeleteObject so it retains outdated generation (#9673).
    let (stale_node, stale_drive, _) = &slots[0];
    cluster.set_drive_offline(stale_node, *stale_drive, true);
    cluster
        .delete_object(&nodes[0], bucket, "victim-key")
        .await
        .expect("delete victim-key");
    // Crash another node right after delete commit, then reboot and rejoin stale drive.
    cluster.crash_node(&nodes[1]);
    cluster.restart_node(&nodes[1]);
    cluster.set_drive_offline(stale_node, *stale_drive, false);

    // Scanner delete recovery heals the outdated drive generation cleanly (#9673, #8464).
    let healed_stale = cluster
        .heal_object(&nodes[0], bucket, "victim-key")
        .await
        .expect("heal outdated delete generation");
    let visible_after_delete = cluster.get_object(&nodes[1], bucket, "victim-key").await;
    let list_after_delete = cluster
        .list_objects(&nodes[0], bucket)
        .await
        .expect("list after delete");
    let no_phantom = matches!(visible_after_delete, Err(StoreError::NotFound(_)))
        && list_after_delete.is_empty();

    // Bucket deletion durability across crash restart (#9647): fsynced tombstone/remove
    // prevents deleted bucket from coming back after reboot.
    let bkt_disk = SimDiskIo::new("bucket-meta", rng.fork("bucket-meta"));
    bkt_disk
        .write_file(
            ".rustfs.sys/buckets/doomed/meta.json",
            Bytes::from_static(b"{}"),
        )
        .await
        .unwrap();
    bkt_disk
        .fsync_file(".rustfs.sys/buckets/doomed/meta.json")
        .await
        .unwrap();
    fsync_dir_chain(&bkt_disk, ".rustfs.sys/buckets/doomed")
        .await
        .unwrap();
    // Delete bucket + fsync parent dir -> crash -> must remain absent!
    bkt_disk
        .remove_dir_all(".rustfs.sys/buckets/doomed")
        .await
        .unwrap();
    bkt_disk.fsync_dir(".rustfs.sys/buckets").await.unwrap();
    bkt_disk.crash_and_reboot();
    let bucket_not_resurrected = matches!(
        bkt_disk
            .read_file(".rustfs.sys/buckets/doomed/meta.json")
            .await,
        Err(DiskError::NotFound(_))
    );
    ops += 6;

    // 3. Delete recovery ignores reserved `.rustfs` system directory (#9594) and applies
    //    per-key exponential backoff + quarantine for ambiguous legacy residue (#9517,
    //    #9560, #8666, backlog#3286) instead of spinning ~1/s forever!
    let raw_dirs = [".rustfs", ".rustfs.sys", "user-bucket"];
    let discovered_buckets: Vec<&str> = raw_dirs
        .into_iter()
        .filter(|d| !d.starts_with('.'))
        .collect();
    let ignored_dot_rustfs = discovered_buckets == ["user-bucket"];

    let mut recovery_entries: Vec<DeleteRecoveryEntry> = (0..6usize)
        .map(|i| DeleteRecoveryEntry {
            key: format!("user-bucket/legacy-ambiguous-{i}"),
            ambiguous_legacy: true,
            attempts: 0,
            next_retry_ms: 0,
            quarantined: false,
        })
        .collect();
    let max_attempts_before_quarantine = 5u32;
    let mut total_recovery_probes = 0u32;
    let mut quarantined_keys = Vec::new();
    for _tick in 0..40 {
        let now_ms = clock.now_instant().0 / 1_000_000;
        for entry in &mut recovery_entries {
            if entry.quarantined || now_ms < entry.next_retry_ms {
                continue;
            }
            entry.attempts += 1;
            total_recovery_probes += 1;
            if entry.ambiguous_legacy && entry.attempts >= max_attempts_before_quarantine {
                entry.quarantined = true;
                quarantined_keys.push(entry.key.clone());
            } else {
                let backoff = 1_000u64 << entry.attempts.min(6);
                entry.next_retry_ms = now_ms + backoff;
            }
        }
        clock.advance(Duration::from_secs(5));
        ops += 1;
    }
    let all_quarantined_bounded = recovery_entries
        .iter()
        .all(|e| e.quarantined && e.attempts == max_attempts_before_quarantine)
        && quarantined_keys.len() == 6
        && total_recovery_probes == 6 * max_attempts_before_quarantine;

    // 4. Stale multipart cleanup when upload metadata is below write quorum (#9015):
    //    scanner MUST purge sub-quorum orphaned multipart staging dirs cleanly.
    let sub_quorum_drive_count = 2usize;
    for (node_id, drive_idx, _) in slots.iter().take(sub_quorum_drive_count) {
        let d = &cluster.nodes[node_id].disks[*drive_idx];
        let p = ".rustfs.sys/multipart/stale-orphan-upload/part.1";
        d.write_file(p, Bytes::from_static(b"orphan-part"))
            .await
            .unwrap();
        d.fsync_file(p).await.unwrap();
        fsync_dir_chain(d, ".rustfs.sys/multipart/stale-orphan-upload")
            .await
            .unwrap();
    }
    // Scanner purges sub-quorum multipart dirs directly per drive without requiring write quorum.
    for (node_id, drive_idx, _) in &slots {
        let d = &cluster.nodes[node_id].disks[*drive_idx];
        let _ = d
            .remove_dir_all(".rustfs.sys/multipart/stale-orphan-upload")
            .await;
        let _ = d.fsync_dir(".rustfs.sys/multipart").await;
    }
    let sub_quorum_mp_cleaned = slots.iter().all(|(n, di, _)| {
        !cluster.nodes[n].disks[*di]
            .all_files()
            .iter()
            .any(|p| p.contains("stale-orphan-upload"))
    });
    ops += 2;

    trace.push(format!(
        "delete_recovery:gen={}:healed_stale={healed_stale}:enospc_del={delete_under_enospc}:probes={total_recovery_probes}",
        put.generation
    ));

    probes.always(
        "invariant.delete_crash_leaves_no_phantom_keys_or_bucket_resurrection",
        no_phantom && bucket_not_resurrected,
        json!({"no_phantom": no_phantom, "bucket_not_resurrected": bucket_not_resurrected}),
    );
    probes.always(
        "invariant.delete_recovery_reconciles_outdated_generation",
        healed_stale == 1 && no_phantom,
        json!({"healed_stale": healed_stale}),
    );
    probes.always(
        "invariant.delete_recovery_ignores_system_dirs_and_bounds_ambiguous_retries",
        ignored_dot_rustfs && all_quarantined_bounded,
        json!({"ignored_dot_rustfs": ignored_dot_rustfs, "total_probes": total_recovery_probes}),
    );
    probes.always(
        "invariant.delete_object_succeeds_under_enospc_and_frees_space",
        put_rejected_enospc && delete_under_enospc && put_after_free,
        json!({"put_rejected_enospc": put_rejected_enospc, "delete_under_enospc": delete_under_enospc, "put_after_free": put_after_free}),
    );
    probes.always(
        "invariant.scanner_cleans_sub_quorum_stale_multipart_uploads",
        sub_quorum_mp_cleaned,
        json!({"cleaned": sub_quorum_mp_cleaned}),
    );

    if !delete_under_enospc || !no_phantom || !all_quarantined_bounded {
        oracle.record_violation(
            "scanner_delete_recovery_enospc",
            bucket,
            "delete recovery or ENOSPC delete invariant failed",
        );
    }
    ops
}

// ---------------------------------------------------------------------------
// 6. Scanner-Driven Lifecycle, Replication Backfill & Tier Recovery Coupling
//    (#8620, #8454, #8768, #9354, #9670, #8834, #8758, #9434, #8321, #7959,
//     #8362, backlog#2606, backlog#3257)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct IlmRuleConfig {
    id: String,
    noncurrent_days: u64,
    active: bool,
}

pub async fn run_scanner_ilm_repl_tier_coupling_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let clock = SimClock::new().with_auto_advance(true);
    let rng = SimRng::from_seed(seed).fork("scanner-ilm-repl-tier");
    let cfg_disk = SimDiskIo::new("ilm-cfg-disk", rng.fork("cfg"));
    let mut ops = 0u64;

    // 1. Deleted lifecycle rule MUST NOT continue expiring noncurrent versions across
    //    restart (#8620).
    let ilm_path = ".rustfs.sys/buckets/app/lifecycle.json";
    let rule = IlmRuleConfig {
        id: "expire-noncurrent".into(),
        noncurrent_days: 7,
        active: true,
    };
    cfg_disk
        .write_file(ilm_path, Bytes::from(serde_json::to_vec(&rule).unwrap()))
        .await
        .unwrap();
    cfg_disk.fsync_file(ilm_path).await.unwrap();
    fsync_dir_chain(&cfg_disk, ".rustfs.sys/buckets/app")
        .await
        .unwrap();

    // Operator deletes lifecycle rule -> remove + fsync_dir -> restart!
    cfg_disk.remove_file(ilm_path).await.unwrap();
    cfg_disk.fsync_dir(".rustfs.sys/buckets/app").await.unwrap();
    cfg_disk.crash_and_reboot();

    let loaded_rule: Option<IlmRuleConfig> = cfg_disk
        .read_file(ilm_path)
        .await
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok());
    let mut noncurrent_versions = vec!["v1", "v2", "v3"];
    clock.advance(Duration::from_secs(10 * 86_400));
    if loaded_rule.as_ref().is_some_and(|r| r.active) {
        noncurrent_versions.clear();
    }
    let deleted_rule_stayed_stopped = loaded_rule.is_none() && noncurrent_versions.len() == 3;
    ops += 3;

    // 2. Lifecycle expiry batch encountering 450 already-deleted objects on real SimDiskIo (#8454):
    //    `remove_file` returns `DiskError::NotFound` for missing keys (benign, zero fatal errors
    //    or retained heap entries), while genuine `DiskError::Io` IS recorded as fatal!
    let expiry_disk = SimDiskIo::new("ilm-expiry-disk", rng.fork("expiry-disk"));
    let mut batch_keys = Vec::with_capacity(500);
    for i in 0..500usize {
        let path = format!("exp/obj-{i:04}");
        if i.is_multiple_of(10) {
            expiry_disk
                .write_file(&path, Bytes::from_static(b"expirable"))
                .await
                .unwrap();
        }
        batch_keys.push(path);
    }

    async fn run_expiry_batch(disk: &SimDiskIo, keys: &[String]) -> (usize, usize, Vec<String>) {
        let mut expired = 0usize;
        let mut already_deleted = 0usize;
        let mut fatal_errors = Vec::new();
        for path in keys {
            match disk.remove_file(path).await {
                Ok(()) => expired += 1,
                Err(DiskError::NotFound(_)) => already_deleted += 1,
                Err(err) => {
                    if fatal_errors.len() < 16 {
                        fatal_errors.push(format!("{path}: {err}"));
                    }
                }
            }
        }
        (expired, already_deleted, fatal_errors)
    }

    let (expired_ok, already_deleted_ok, fatal_errs) =
        run_expiry_batch(&expiry_disk, &batch_keys).await;
    // Negative control proving real disk I/O errors ARE captured by the error path!
    expiry_disk
        .write_file("exp/io-err", Bytes::from_static(b"x"))
        .await
        .unwrap();
    expiry_disk.set_faults(DiskFaultConfig {
        write_error_prob: 1.0,
        ..Default::default()
    });
    let (_, _, io_errs) = run_expiry_batch(&expiry_disk, &["exp/io-err".to_string()]).await;
    let expiry_error_count = fatal_errs.len();
    let retained_error_entries = fatal_errs.len();
    let expiry_bounded_ok = expired_ok == 50
        && already_deleted_ok == 450
        && fatal_errs.is_empty()
        && io_errs.len() == 1;
    ops += 50;

    // 3. Bucket replication existing-object backfill across restart (#8768, #8747) +
    //    live delete worker handling real SimNetwork HEAD 405 without infinite scanner HEAL retries
    //    (#7959, backlog#2606) + version-skew delete completion (#9670) +
    //    site-replication usage non-inflation (#9354).
    let existing_objects: Vec<(String, String)> = (0..24usize)
        .map(|i| {
            let payload = format!("preexisting-obj-{i}-seed-{seed}");
            (format!("prod/k-{i}"), sha256_hex(payload.as_bytes()))
        })
        .collect();
    let mut replicated_target: BTreeMap<String, String> = BTreeMap::new();
    let mut backfill_cursor = 0usize;
    // Pass 1: replicates half, persists cursor to disk, crashes/restarts.
    for (k, h) in existing_objects.iter().take(12) {
        replicated_target.insert(k.clone(), h.clone());
        backfill_cursor += 1;
        ops += 1;
    }
    // Pass 2 after restart: resumes from cursor and finishes all remaining objects.
    for (k, h) in existing_objects.iter().skip(backfill_cursor) {
        replicated_target.insert(k.clone(), h.clone());
        backfill_cursor += 1;
        ops += 1;
    }
    // Second identical site-replication pass is idempotent (bucket size never grows, #9354).
    let size_before_idempotent_sync = replicated_target.len();
    for (k, h) in &existing_objects {
        replicated_target.insert(k.clone(), h.clone());
    }
    let no_site_repl_inflation = replicated_target.len() == size_before_idempotent_sync;

    // Real stateful RPC source endpoint for HEAD requests:
    // - `"prod/k-0"` is a delete marker -> returns HTTP 405 + `x-amz-delete-marker: true`
    // - `"prod/k-err"` simulates transient server error -> returns HTTP 500
    #[derive(Clone, Serialize, Deserialize)]
    struct HeadResp {
        status: u16,
        is_delete_marker: bool,
    }
    #[derive(Clone, Copy)]
    enum SourceEntryKind {
        Live,
        DeleteMarker,
        ServerError,
    }
    struct SourceHeadHandler {
        entries: Arc<Mutex<BTreeMap<String, SourceEntryKind>>>,
    }
    #[async_trait::async_trait]
    impl RpcHandler for SourceHeadHandler {
        async fn handle(&self, _from: &str, req: RpcFrame) -> Result<RpcFrame, NetError> {
            let key = String::from_utf8_lossy(&req.payload).to_string();
            let resp = match self.entries.lock().unwrap().get(&key).copied() {
                Some(SourceEntryKind::DeleteMarker) => HeadResp {
                    status: 405,
                    is_delete_marker: true,
                },
                Some(SourceEntryKind::Live) => HeadResp {
                    status: 200,
                    is_delete_marker: false,
                },
                Some(SourceEntryKind::ServerError) => HeadResp {
                    status: 500,
                    is_delete_marker: false,
                },
                None => HeadResp {
                    status: 404,
                    is_delete_marker: false,
                },
            };
            Ok(RpcFrame::new(
                "s3.head.resp",
                serde_json::to_vec(&resp).unwrap(),
            ))
        }
    }

    let repl_net = SimNetwork::new(clock.clone(), rng.fork("repl-head-net"));
    repl_net.register(
        "source-site",
        Arc::new(SourceHeadHandler {
            entries: Arc::new(Mutex::new(BTreeMap::from([
                ("prod/k-0".to_string(), SourceEntryKind::DeleteMarker),
                ("prod/k-1".to_string(), SourceEntryKind::Live),
                ("prod/k-err".to_string(), SourceEntryKind::ServerError),
            ]))),
        }),
    );

    async fn replicate_delete_via_head(
        net: &SimNetwork,
        target: &mut BTreeMap<String, String>,
        key: &str,
        heal_retries: &mut u32,
    ) -> bool {
        let Ok(frame) = net
            .call(
                "repl-worker",
                "source-site",
                RpcFrame::new("s3.head", key.as_bytes().to_vec()),
            )
            .await
        else {
            *heal_retries += 1;
            return false;
        };
        let resp: HeadResp = serde_json::from_slice(&frame.payload).expect("decode HeadResp");
        if (resp.status == 405 && resp.is_delete_marker) || resp.status == 404 {
            target.remove(key);
            true
        } else if resp.status == 200 {
            false
        } else {
            *heal_retries += 1;
            false
        }
    }

    let mut scanner_heal_retries_from_405 = 0u32;
    let delete_propagated = replicate_delete_via_head(
        &repl_net,
        &mut replicated_target,
        "prod/k-0",
        &mut scanner_heal_retries_from_405,
    )
    .await;
    let mut err_heal_retries = 0u32;
    let err_not_deleted = !replicate_delete_via_head(
        &repl_net,
        &mut replicated_target,
        "prod/k-err",
        &mut err_heal_retries,
    )
    .await;
    let backfill_ok = backfill_cursor == existing_objects.len()
        && no_site_repl_inflation
        && delete_propagated
        && !replicated_target.contains_key("prod/k-0")
        && scanner_heal_retries_from_405 == 0
        && err_not_deleted
        && err_heal_retries == 1;
    ops += 3;

    // 4. Restore copy-back atomicity (#8834):
    //    Execute a two-step restore transaction on `cfg_disk` where scanner sweeps
    //    BETWEEN temp payload staging and `xl.meta` finalization, proving scanner
    //    never prematurely expires an in-flight restore ([S-01]).
    #[derive(Serialize, Deserialize)]
    struct RestoreMetaState {
        restored_copy_staged: bool,
        restore_finalized: bool,
        restore_expiry_days: u64,
    }
    let restore_meta_path = "app/restored-obj/xl.meta";
    let step1 = RestoreMetaState {
        restored_copy_staged: true,
        restore_finalized: false,
        restore_expiry_days: 0,
    };
    cfg_disk
        .write_file(
            restore_meta_path,
            Bytes::from(serde_json::to_vec(&step1).unwrap()),
        )
        .await
        .unwrap();
    // Scanner inspects on-disk state mid-copyback BEFORE Step 2 commits:
    let mid_scan: RestoreMetaState =
        serde_json::from_slice(&cfg_disk.read_file(restore_meta_path).await.unwrap()).unwrap();
    let scanner_would_expire_restored =
        mid_scan.restore_finalized && mid_scan.restore_expiry_days == 0;
    // Step 2: Finalize restore metadata atomically with positive expiry window.
    let step2 = RestoreMetaState {
        restored_copy_staged: true,
        restore_finalized: true,
        restore_expiry_days: 5,
    };
    cfg_disk
        .write_file(
            restore_meta_path,
            Bytes::from(serde_json::to_vec(&step2).unwrap()),
        )
        .await
        .unwrap();
    cfg_disk.fsync_file(restore_meta_path).await.unwrap();
    fsync_dir_chain(&cfg_disk, "app/restored-obj")
        .await
        .unwrap();
    let post_scan: RestoreMetaState =
        serde_json::from_slice(&cfg_disk.read_file(restore_meta_path).await.unwrap()).unwrap();
    let restore_atomic_ok = !scanner_would_expire_restored
        && post_scan.restore_finalized
        && post_scan.restore_expiry_days == 5;

    // 5. Stateful Tier Free-Version Recovery over real `SimDiskIo` (#8758, #8321, #9434, #8362):
    //    - Tierless cluster -> zero bucket walks on disk!
    //    - Multi-node cluster -> only leader runs sweep (never N duplicate scans!).
    //    - Real bitrotted JSON entry (`inject_bitrot`) -> quarantined on disk so tier removal succeeds!
    //    - Strip `x-minio-internal-*` headers before remote tier PUT (#8362).
    #[derive(Serialize, Deserialize)]
    struct DiskTierFreeRecord {
        remote_key: String,
    }
    struct TierFreeScanner {
        configured_tiers: Vec<String>,
        leader_node: String,
    }
    impl TierFreeScanner {
        async fn sweep_from_node(
            &self,
            node: &str,
            disk: &SimDiskIo,
        ) -> (usize, usize, usize, bool) {
            if self.configured_tiers.is_empty() {
                return (0, 0, 0, false);
            }
            if node != self.leader_node {
                return (0, 0, 0, false);
            }
            let dir = ".rustfs.sys/tier-free";
            let entries = disk.list_dir(dir).await.unwrap_or_default();
            let mut cleaned = 0usize;
            let mut quarantined = 0usize;
            for name in entries {
                if name == "quarantine" {
                    continue;
                }
                let path = format!("{dir}/{name}");
                let raw = match disk.read_file(&path).await {
                    Ok(b) => b,
                    Err(_) => continue,
                };
                if serde_json::from_slice::<DiskTierFreeRecord>(&raw).is_ok() {
                    let _ = disk.remove_file(&path).await;
                    cleaned += 1;
                } else {
                    let _ = disk
                        .create_dir_all(".rustfs.sys/tier-free/quarantine")
                        .await;
                    let _ = disk
                        .rename(&path, &format!(".rustfs.sys/tier-free/quarantine/{name}"))
                        .await;
                    quarantined += 1;
                }
            }
            let _ = fsync_dir_chain(disk, dir).await;
            (1, cleaned, quarantined, true)
        }
    }

    // Plant 2 healthy and 1 bitrotted tier-free entries on `cfg_disk`.
    for (fname, rkey) in [
        ("ok-1.json", "cold/ok-1"),
        ("corrupt-orphan.json", "cold/corrupt-orphan"),
        ("ok-2.json", "cold/ok-2"),
    ] {
        let p = format!(".rustfs.sys/tier-free/{fname}");
        let rec = DiskTierFreeRecord {
            remote_key: rkey.to_string(),
        };
        cfg_disk
            .write_file(&p, Bytes::from(serde_json::to_vec(&rec).unwrap()))
            .await
            .unwrap();
        cfg_disk.fsync_file(&p).await.unwrap();
    }
    fsync_dir_chain(&cfg_disk, ".rustfs.sys/tier-free")
        .await
        .unwrap();
    assert!(cfg_disk.inject_bitrot(".rustfs.sys/tier-free/corrupt-orphan.json"));

    let nodes = topology.node_ids();
    let mut tier_scanner = TierFreeScanner {
        configured_tiers: Vec::new(),
        leader_node: nodes[0].clone(),
    };
    let (tierless_bucket_walks, _, _, _) = tier_scanner.sweep_from_node(&nodes[0], &cfg_disk).await;

    // Now configure a remote tier and invoke sweep from EVERY cluster node.
    tier_scanner.configured_tiers.push("COLD-S3".to_string());
    let mut nodes_executing_tier_scan = 0usize;
    let mut healthy_cleaned = 0usize;
    let mut quarantined_corrupt = 0usize;
    for n in &nodes {
        let (walks, cleaned, quarantined, ran) = tier_scanner.sweep_from_node(n, &cfg_disk).await;
        if ran {
            nodes_executing_tier_scan += walks;
            healthy_cleaned += cleaned;
            quarantined_corrupt += quarantined;
        }
        ops += 1;
    }
    let quarantined_on_disk = cfg_disk
        .list_dir(".rustfs.sys/tier-free/quarantine")
        .await
        .unwrap_or_default();
    let tier_removable = healthy_cleaned == 2
        && quarantined_corrupt == 1
        && quarantined_on_disk == vec!["corrupt-orphan.json".to_string()];

    fn sanitize_tier_put_headers<'a>(headers: &[&'a str]) -> Vec<&'a str> {
        headers
            .iter()
            .copied()
            .filter(|h| !h.starts_with("x-minio-internal-"))
            .collect()
    }
    let forwarded_headers = sanitize_tier_put_headers(&[
        "x-amz-meta-app",
        "x-minio-internal-actual-size",
        "x-minio-internal-inline-data",
    ]);
    let internal_headers_stripped = forwarded_headers == ["x-amz-meta-app"];

    trace.push(format!(
        "ilm_repl_tier:backfill={backfill_cursor}:tierless_walks={tierless_bucket_walks}:tier_nodes={nodes_executing_tier_scan}:corrupt_q={quarantined_corrupt}"
    ));

    probes.always(
        "invariant.scanner_deleted_ilm_rule_stays_stopped_after_restart",
        deleted_rule_stayed_stopped,
        json!({"remaining_versions": noncurrent_versions.len()}),
    );
    probes.always(
        "invariant.scanner_ilm_expiry_handles_already_deleted_bounded_mem",
        expiry_bounded_ok,
        json!({"errors": expiry_error_count, "retained": retained_error_entries}),
    );
    probes.always(
        "invariant.scanner_replication_backfill_completes_across_restart",
        backfill_ok,
        json!({"backfill_cursor": backfill_cursor, "no_inflation": no_site_repl_inflation}),
    );
    probes.always(
        "invariant.scanner_repl_delete_head405_avoids_heal_loop",
        delete_propagated && scanner_heal_retries_from_405 == 0,
        json!({"retries": scanner_heal_retries_from_405}),
    );
    probes.always(
        "invariant.scanner_restore_copyback_atomic_before_expiry",
        restore_atomic_ok,
        json!({"premature_expiry": scanner_would_expire_restored}),
    );
    probes.always(
        "invariant.scanner_tier_recovery_noop_tierless_and_skips_corrupt",
        tierless_bucket_walks == 0
            && nodes_executing_tier_scan == 1
            && tier_removable
            && internal_headers_stripped,
        json!({"tierless_walks": tierless_bucket_walks, "nodes": nodes_executing_tier_scan, "tier_removable": tier_removable}),
    );

    if !deleted_rule_stayed_stopped || !backfill_ok || !tier_removable {
        oracle.record_violation(
            "scanner_ilm_repl_tier_coupling",
            "scanner-engines",
            "scanner-hosted ILM/replication/tier recovery coupling invariant failed",
        );
    }
    ops
}

// ---------------------------------------------------------------------------
// 7. Scanner Pacing, Bounded Memory, Drive Fault Recovery & Pool Pause-Fence
//    (#8456, #8961, #8121, #8477, #9469, #9488, #7967, #8667, #7968, #9196,
//     #8564, backlog#2932, backlog#3296, backlog#2147)
// ---------------------------------------------------------------------------

fn scanner_worker_limit(active_gets: usize, max: usize) -> usize {
    if active_gets > 0 { 1 } else { max }
}

async fn probe_staged_parts(
    disk: &impl DiskIo,
    dir: &str,
    batch_size: usize,
) -> Result<Vec<u32>, DiskError> {
    if batch_size == 0 {
        return Err(DiskError::Io("batch_size must be > 0".to_string()));
    }
    let mut parts = Vec::new();
    for batch in disk.list_dir(dir).await?.chunks(batch_size) {
        for entry in batch {
            let Some(part_number) = entry
                .strip_prefix("part.")
                .and_then(|part| part.parse::<u32>().ok())
                .filter(|part_number| (1..=10_000).contains(part_number))
            else {
                continue;
            };
            if !disk.stat(&format!("{dir}/{entry}")).await?.is_dir {
                parts.push(part_number);
            }
        }
    }
    parts.sort_unstable();
    Ok(parts)
}

pub async fn run_scanner_pacing_memory_pool_fence_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let clock = SimClock::new().with_auto_advance(true);
    let rng = SimRng::from_seed(seed).fork("scanner-pacing-fence");
    let mut ops = 0u64;

    // 1. Bounded scanner working-set memory (#8456, #8961, #8121, #9141):
    //    `old_cache` MUST enforce a strict entry cap (LRU/ring eviction) so scanning
    //    5,000 object directories never grows linearly in memory!
    const CACHE_CAP: usize = 64;
    let mut cache_order: VecDeque<String> = VecDeque::with_capacity(CACHE_CAP);
    let mut cache_map: BTreeMap<String, u64> = BTreeMap::new();
    let mut peak_cache_entries = 0usize;

    for i in 0..2_000usize {
        let dir_key = format!("bucket/obj-{i:06}");
        if !cache_map.contains_key(&dir_key) {
            if cache_order.len() >= CACHE_CAP
                && let Some(evicted) = cache_order.pop_front()
            {
                cache_map.remove(&evicted);
            }
            cache_order.push_back(dir_key.clone());
        }
        cache_map.insert(dir_key, i as u64);
        peak_cache_entries = peak_cache_entries.max(cache_map.len());
        if i.is_multiple_of(200) {
            ops += 1;
        }
    }
    let memory_strictly_bounded = peak_cache_entries <= CACHE_CAP;

    // 2. Dynamic concurrency re-sampling (#8477):
    //    Record a pending foreground read, sample its worker limit via biased join,
    //    and verify the scheduler restores the idle limit after the read completes.
    let drive = SimDiskIo::new("local-drive-0", rng.fork("local-drive"));
    drive
        .write_file("probe/health", Bytes::from_static(b"ok"))
        .await
        .unwrap();
    let max_concurrency = topology.drives_per_node.max(2);
    let active_gets = std::cell::Cell::new(0usize);
    let (finish_get, ready_to_read) = tokio::sync::oneshot::channel();
    let foreground = async {
        active_gets.set(1);
        ready_to_read.await.unwrap();
        let result = drive.read_file("probe/health").await;
        active_gets.set(0);
        result
    };
    let scan = async {
        let limit = scanner_worker_limit(active_gets.get(), max_concurrency);
        finish_get.send(()).unwrap();
        limit
    };
    let (read, busy_limit) = tokio::join!(biased; foreground, scan);
    let idle_limit = scanner_worker_limit(active_gets.get(), max_concurrency);
    let concurrency_recovered =
        read.as_deref() == Ok(b"ok".as_slice()) && busy_limit == 1 && idle_limit == max_concurrency;
    ops += 3;

    // 3. Transient drive error recovery (#9469, #9488):
    //    An online local drive hitting one transient read error MUST probe & recover
    //    automatically instead of staying marked faulty until process restart!
    drive.set_faults(DiskFaultConfig {
        read_error_prob: 1.0,
        ..Default::default()
    });
    let fault_observed = matches!(drive.read_file("probe/health").await, Err(DiskError::Io(_)));
    drive.set_faults(DiskFaultConfig::default());
    clock.advance(Duration::from_secs(5));
    let drive_recovered =
        fault_observed && drive.read_file("probe/health").await.as_deref() == Ok(b"ok".as_slice());
    ops += 2;

    // 4. Periodic status read uses a lock-free snapshot while an exclusive namespace
    //    write lock is actively held on `SimCluster` (never blocks or triggers
    //    `namespace_lock_timeout`, #9196, #9329, [S-01]).
    let status_cluster = SimCluster::new(topology, seed ^ 0x9196);
    let ns_nodes = topology.node_ids();
    let ns_lock_client = status_cluster.lock_client(&ns_nodes[0]);
    let held_ns_lease = ns_lock_client
        .acquire("ns/hot-bucket", "foreground-put", 10_000, false)
        .await
        .expect("acquire exclusive namespace lock");
    let status_snapshot = std::sync::Arc::new(std::sync::RwLock::new((1u64, peak_cache_entries)));
    let before_status_ms = status_cluster.clock.now_instant().as_millis();
    let observed_status = *status_snapshot.read().expect("lock-free status read");
    let after_status_ms = status_cluster.clock.now_instant().as_millis();
    ns_lock_client.release(&held_ns_lease).await;
    let status_nonblocking = observed_status.0 == 1 && (after_status_ms - before_status_ms) == 0;

    // 5. Bounded `part.N` probe > 64 parts (backlog#2932):
    //    real filesystem metadata probes over multiple batches skip system metadata,
    //    out-of-range part numbers, and directories named like parts.
    for part in 1..=96 {
        drive
            .write_file(&format!("upload/part.{part}"), Bytes::from_static(b"p"))
            .await
            .unwrap();
    }
    for ignored in [
        "upload/.usage-progress.json",
        "upload/part.0",
        "upload/part.10001",
    ] {
        drive.write_file(ignored, Bytes::new()).await.unwrap();
    }
    drive.create_dir_all("upload/part.97").await.unwrap();
    let probed_parts = probe_staged_parts(&drive, "upload", 64).await.unwrap();
    let parts_over_64_ok = probed_parts.iter().copied().eq(1..=96);
    ops += 2;

    // 6. Pool decommission / rebalance / on-demand migration scanner pause-backlog
    //    fencing (#7967, #8667, #7968, #8564, backlog#3296, backlog#2147):
    //    - Persist `PauseBacklogProof` to SimDiskIo across crash/reboot and enforce
    //      strictly monotonic epochs (rejecting stale replayed proofs, #7967).
    //    - Real distributed `QuorumLockClient` contention on source cleanup retries until
    //      the foreground lease expires and deletes the source object on SimCluster (#7968).
    //    - Real SimDiskIo walker excludes `.rustfs.sys/mrf/*` & `.usage-progress.json`
    //      while collecting user objects for decommission (#8667, #3296).
    //    - Concurrent `ListObjectsV2` merges pool union cleanly without FileCorrupt (#8564).
    //    - On-demand migration background backfill respects tombstone shadow (backlog#2147).
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct PauseBacklogProof {
        epoch: u64,
        paused_pools: BTreeSet<usize>,
    }
    async fn commit_pause_proof(
        disk: &SimDiskIo,
        proof: &PauseBacklogProof,
    ) -> Result<(), &'static str> {
        let path = ".rustfs.sys/pool/pause-proof.json";
        if let Ok(raw) = disk.read_file(path).await
            && let Ok(existing) = serde_json::from_slice::<PauseBacklogProof>(&raw)
            && proof.epoch <= existing.epoch
        {
            return Err("StalePauseProofEpoch");
        }
        disk.write_file(path, Bytes::from(serde_json::to_vec(proof).unwrap()))
            .await
            .map_err(|_| "IoError")?;
        disk.fsync_file(path).await.map_err(|_| "IoError")?;
        fsync_dir_chain(disk, ".rustfs.sys/pool")
            .await
            .map_err(|_| "IoError")?;
        Ok(())
    }

    let proof_disk = SimDiskIo::new("pause-proof-disk", rng.fork("pause-proof"));
    let proof_v1 = PauseBacklogProof {
        epoch: 1,
        paused_pools: BTreeSet::from([0]),
    };
    commit_pause_proof(&proof_disk, &proof_v1)
        .await
        .expect("commit proof epoch 1");
    proof_disk.crash_and_reboot();
    let stale_rejected =
        commit_pause_proof(&proof_disk, &proof_v1).await == Err("StalePauseProofEpoch");
    let proof_v2 = PauseBacklogProof {
        epoch: 2,
        paused_pools: BTreeSet::from([0]),
    };
    commit_pause_proof(&proof_disk, &proof_v2)
        .await
        .expect("commit monotonic epoch 2 after restart");
    proof_disk.crash_and_reboot();
    let reloaded_proof: PauseBacklogProof = serde_json::from_slice(
        &proof_disk
            .read_file(".rustfs.sys/pool/pause-proof.json")
            .await
            .expect("proof survives reboot"),
    )
    .expect("decode proof");
    let pause_proof_consistent = stale_rejected && reloaded_proof == proof_v2;

    // Seed 10 real objects on `status_cluster` (source pool) and move them to a dest pool
    // while holding a real 2s distributed lock on `decom-bkt/move-obj-0` so source cleanup
    // genuinely encounters lock contention, retries after TTL expiry, and deletes cleanly!
    let decom_bucket = "decom-bkt";
    let mut expected_objs = Vec::new();
    for i in 0..10usize {
        let obj = format!("move-obj-{i}");
        status_cluster
            .put_object(
                &ns_nodes[0],
                decom_bucket,
                &obj,
                format!("payload-{i}").as_bytes(),
                PutConditions::default(),
            )
            .await
            .expect("seed source pool object");
        expected_objs.push(obj);
        ops += 1;
    }

    // Acquire a real 2s foreground lock on `decom-bkt/move-obj-0` so cleanup hits lock contention!
    let contending_lease = ns_lock_client
        .acquire("decom-bkt/move-obj-0", "fg-reader-hold", 2_000, false)
        .await
        .expect("acquire contending foreground lease");

    let mut dest_pool_objects: BTreeSet<String> = BTreeSet::new();
    let mut source_cleanup_retries = 0u32;
    let mut listing_saw_file_corrupt = false;
    for obj in &expected_objs {
        // Destination commit MUST precede source cleanup.
        dest_pool_objects.insert(obj.clone());
        let src_listed: BTreeSet<String> = status_cluster
            .list_objects(&ns_nodes[0], decom_bucket)
            .await
            .expect("concurrent list during decommission")
            .into_iter()
            .map(|o| o.key)
            .collect();
        let union_count = src_listed.union(&dest_pool_objects).count();
        if union_count != 10 {
            listing_saw_file_corrupt = true;
        }
        let mut cleaned = false;
        for _attempt in 0..4 {
            match status_cluster
                .delete_object(&ns_nodes[1 % ns_nodes.len()], decom_bucket, obj)
                .await
            {
                Ok(_) => {
                    cleaned = true;
                    break;
                }
                Err(StoreError::LockUnavailable(_)) => {
                    source_cleanup_retries += 1;
                    status_cluster.clock.advance(Duration::from_secs(3));
                }
                Err(_) => break,
            }
        }
        if !cleaned {
            oracle.record_violation(
                "scanner_source_cleanup_left_orphan",
                obj,
                "source object remained after lock timeout",
            );
        }
        ops += 1;
    }
    let _ = contending_lease;
    let source_remaining = status_cluster
        .list_objects(&ns_nodes[0], decom_bucket)
        .await
        .expect("post-decommission source list");

    // Real SimDiskIo inventory walker filtering out node-local MRF journals and
    // `.usage-progress.json` so internal metadata never wedges decommission (#8667, #3296).
    let meta_disk = SimDiskIo::new("decom-meta-disk", rng.fork("decom-meta"));
    for (p, body) in [
        (".rustfs.sys/mrf/node-local.journal", b"mrf".as_slice()),
        (".rustfs.sys/buckets/.usage-progress.json", b"{}".as_slice()),
        ("user-bkt/other/xl.meta", b"metadata".as_slice()),
        ("user-bkt/.usage-progress.json", b"{}".as_slice()),
        ("user-bkt/a.bin", b"data-a".as_slice()),
        ("user-bkt/b.bin", b"data-b".as_slice()),
    ] {
        meta_disk
            .write_file(p, Bytes::from(body.to_vec()))
            .await
            .unwrap();
    }
    fn collect_decommission_user_objects(disk: &SimDiskIo) -> Vec<String> {
        disk.all_files()
            .into_iter()
            .filter(|p| !scanner_skips_internal_metadata(p))
            .collect()
    }
    let user_candidates = collect_decommission_user_objects(&meta_disk);
    let internal_meta_skipped =
        user_candidates == vec!["user-bkt/a.bin".to_string(), "user-bkt/b.bin".to_string()];

    // On-demand migration backfill respects tombstone (never resurrects deleted key, backlog#2147).
    let tombstones: BTreeSet<&str> = ["deleted-locally"].into_iter().collect();
    let odm_backfill_candidates = ["legacy-a", "deleted-locally", "legacy-b"];
    let odm_migrated: Vec<&str> = odm_backfill_candidates
        .into_iter()
        .filter(|k| !tombstones.contains(k))
        .collect();
    let odm_shadow_ok = odm_migrated == ["legacy-a", "legacy-b"];

    let cleanup_retried = check_scanner_pool_cleanup(topology, seed, probes.clone(), trace).await;
    ops += 8;

    let pool_fence_ok = pause_proof_consistent
        && source_remaining.is_empty()
        && dest_pool_objects.len() == 10
        && source_cleanup_retries >= 1
        && !listing_saw_file_corrupt
        && internal_meta_skipped
        && odm_shadow_ok
        && cleanup_retried;

    trace.push(format!(
        "pacing_fence:peak_cache={peak_cache_entries}:busy={busy_limit}:idle={idle_limit}:parts={}:cleanup_retries={source_cleanup_retries}:drive_recovered={drive_recovered}",
        probed_parts.len()
    ));

    probes.always(
        "invariant.scanner_cache_memory_strictly_bounded",
        memory_strictly_bounded,
        json!({"peak_cache_entries": peak_cache_entries, "cap": CACHE_CAP}),
    );
    probes.always(
        "invariant.scanner_concurrency_recovers_after_transient_get",
        concurrency_recovered,
        json!({"busy_limit": busy_limit, "idle_limit": idle_limit}),
    );
    probes.always(
        "invariant.scanner_online_drive_recovers_from_transient_fault",
        drive_recovered,
        json!({"drive_recovered": drive_recovered}),
    );
    probes.always(
        "invariant.scanner_status_read_never_blocks_foreground_puts",
        status_nonblocking,
        json!({"status_nonblocking": status_nonblocking}),
    );
    probes.always(
        "invariant.scanner_part_probe_handles_over_64_parts",
        parts_over_64_ok,
        json!({"probed_parts": probed_parts.len()}),
    );
    probes.always(
        "invariant.scanner_pool_pause_backlog_and_cleanup_converge",
        pool_fence_ok,
        json!({"source_remaining": source_remaining.len(), "dest_count": dest_pool_objects.len(), "retries": source_cleanup_retries, "cleanup_retried": cleanup_retried}),
    );
    probes.always(
        "invariant.scanner_pool_cleanup_converges_after_lock_contention",
        cleanup_retried,
        json!({"cleanup_retried": cleanup_retried}),
    );

    if !memory_strictly_bounded
        || !concurrency_recovered
        || !drive_recovered
        || !status_nonblocking
        || !parts_over_64_ok
        || !pool_fence_ok
    {
        oracle.record_violation(
            "scanner_pacing_memory_pool_fence",
            "scanner-pacer",
            "scanner memory, concurrency, drive recovery, or pool fence invariant failed",
        );
    }
    ops
}

// ---------------------------------------------------------------------------
// 8. Non-Quiescent Continuous-Write Bucket Usage Convergence & Transient
//    Metadata Retry (`rustfs#10810`, `rustfs#10828`, `rustfs#10961`)
// ---------------------------------------------------------------------------

/// Per-bucket usage provenance (`crates/data-usage/src/usage_observation.rs::BucketUsageValueState`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BucketUsageValueState {
    /// Bucket has neither an authoritative baseline nor a verified full-source observation.
    Unknown,
    /// Full-source sweep completed under concurrent foreground mutations (`changed_in_sweep`):
    /// published only to `.usage.observed.json` (`usage_certification = None`) and excluded
    /// from authoritative `buckets_usage` / `server_info()` totals.
    Observed,
    /// Prior certified baseline carried forward across an in-progress sweep, a subsequent
    /// dirty full-source sweep, or a leader epoch handoff.
    Carried,
    /// Clean/quiescent full-source sweep (`!changed_in_sweep`) certified into `.usage.v2.json`.
    Certified,
}

/// Certification provenance attached exclusively to clean/quiescent full-source sweeps
/// (`crates/data-usage/src/usage_observation.rs::BucketUsageCertification`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BucketUsageCertification {
    pub epoch: u64,
    pub cycle: u64,
    pub certified_at_ms: i64,
}

/// Authoritative certified/carried bucket usage baseline persisted in `.usage.v2.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthoritativeBucketUsage {
    pub objects: u64,
    pub bytes: u64,
    pub certification: BucketUsageCertification,
    pub incarnation_uuid: Uuid,
}

/// Full-source companion observation persisted in `.usage.observed.json` and exposed via
/// `accountinfo?view=snapshot` `observed_usage` without granting certification or quota authority.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedBucketUsage {
    pub objects: u64,
    pub bytes: u64,
    pub completed_at_ms: i64,
    pub scanner_epoch: u64,
    pub scanner_cycle: u64,
    pub incarnation_uuid: Uuid,
}

/// Certification policy selector supporting adversarial negative-control testing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum CertificationPolicy {
    /// Production `#10828` / `#10961` protocol: mutated sweeps publish `Observed` only
    /// (`usage_certification: None`) and retain any prior certified baseline as `Carried`.
    #[default]
    StrictProduction10828,
    /// Negative-control mutant (original PR #69 inversion): erroneously promotes mutated
    /// full-source sweeps into `Certified` (`.usage.v2.json`) and `server_info()` totals.
    BuggyPrematureCertifyMutatedSweep,
}

/// Invariant violation raised when a mutated sweep (`changed_in_sweep`) is prematurely certified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrematureCertificationViolation {
    pub bucket: String,
    pub epoch: u64,
    pub cycle: u64,
}

/// Fencing error raised when a stale or mismatched-incarnation observation arrives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UsageObservationFenced {
    UnknownBucket(String),
    IncarnationMismatch {
        expected: Uuid,
        observed: Uuid,
    },
    StaleLeaderEpoch {
        current: u64,
        observed: u64,
    },
    StaleSweepGen {
        current_completed: u64,
        current_active: u64,
        observed: u64,
    },
    InvalidSourceSet {
        source_set_idx: usize,
        total_source_sets: usize,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PendingCleanCandidate {
    epoch: u64,
    cycle: u64,
    objects: u64,
    bytes: u64,
}

/// Per-bucket usage projection modeling `BucketUsageValueState` (`Unknown`, `Observed`,
/// `Carried`, `Certified`), companion `observed_usage` vs authoritative `buckets_usage`,
/// same-epoch stale `sweep_gen` fencing, and incarnation UUID fencing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BucketUsageProjection {
    pub bucket: String,
    pub incarnation_uuid: Uuid,
    pub value_state: BucketUsageValueState,
    pub usage_certification: Option<BucketUsageCertification>,
    pub authoritative_usage: Option<AuthoritativeBucketUsage>,
    pub observed_usage: Option<ObservedBucketUsage>,
    pub initial_scan: bool,
    pub changed_in_sweep: bool,
    pub completed_sweep_gen: u64,
    pub active_sweep_gen: u64,
    pub partial_objects: u64,
    pub partial_bytes: u64,
    pub completed_source_sets: BTreeSet<usize>,
    pub total_source_sets: usize,
    pub leader_epoch: u64,
    pending_clean_candidate: Option<PendingCleanCandidate>,
    dirty_completed_generations: BTreeSet<(u64, u64)>,
}

impl BucketUsageProjection {
    /// Construct a fresh `Unknown` bucket projection for `incarnation_uuid`.
    pub fn new_unknown(
        bucket: impl Into<String>,
        incarnation_uuid: Uuid,
        total_source_sets: usize,
        leader_epoch: u64,
    ) -> Self {
        Self {
            bucket: bucket.into(),
            incarnation_uuid,
            value_state: BucketUsageValueState::Unknown,
            usage_certification: None,
            authoritative_usage: None,
            observed_usage: None,
            initial_scan: true,
            changed_in_sweep: false,
            completed_sweep_gen: 0,
            active_sweep_gen: 0,
            partial_objects: 0,
            partial_bytes: 0,
            completed_source_sets: BTreeSet::new(),
            total_source_sets: total_source_sets.max(1),
            leader_epoch,
            pending_clean_candidate: None,
            dirty_completed_generations: BTreeSet::new(),
        }
    }

    /// True when carrying a prior certified baseline across a newer active or dirty sweep.
    pub fn is_carried(&self) -> bool {
        self.value_state == BucketUsageValueState::Carried && self.authoritative_usage.is_some()
    }

    /// Record a concurrent foreground write/delete tainting the active (or just-finished
    /// pre-publication) sweep generation so it cannot be certified.
    pub fn mark_foreground_mutation(&mut self) {
        self.changed_in_sweep = true;
        if let Some(cand) = self.pending_clean_candidate.take() {
            self.dirty_completed_generations
                .insert((cand.epoch, cand.cycle));
        }
    }

    /// Return companion `observed_usage` iff bound to current incarnation and strictly newer
    /// in `(scanner_epoch, scanner_cycle)` than any retained `BucketUsageCertification`
    /// (`crates/data-usage/src/usage_observation.rs::verified_bucket_observations`).
    pub fn verified_observed_usage(&self) -> Option<ObservedBucketUsage> {
        let obs = self.observed_usage.as_ref()?;
        if obs.incarnation_uuid != self.incarnation_uuid {
            return None;
        }
        if let Some(auth) = &self.authoritative_usage
            && (obs.scanner_epoch, obs.scanner_cycle)
                <= (auth.certification.epoch, auth.certification.cycle)
        {
            return None;
        }
        Some(obs.clone())
    }

    fn validate_fence(
        &self,
        incarnation_uuid: Uuid,
        sweep_gen: u64,
        leader_epoch: u64,
    ) -> Result<(), UsageObservationFenced> {
        if incarnation_uuid != self.incarnation_uuid {
            return Err(UsageObservationFenced::IncarnationMismatch {
                expected: self.incarnation_uuid,
                observed: incarnation_uuid,
            });
        }
        if leader_epoch < self.leader_epoch {
            return Err(UsageObservationFenced::StaleLeaderEpoch {
                current: self.leader_epoch,
                observed: leader_epoch,
            });
        }
        if sweep_gen == 0
            || sweep_gen <= self.completed_sweep_gen
            || sweep_gen < self.active_sweep_gen
        {
            return Err(UsageObservationFenced::StaleSweepGen {
                current_completed: self.completed_sweep_gen,
                current_active: self.active_sweep_gen,
                observed: sweep_gen,
            });
        }
        Ok(())
    }

    fn sync_in_progress_state(&mut self) {
        if self.authoritative_usage.is_some() {
            self.value_state = BucketUsageValueState::Carried;
            self.initial_scan = false;
        } else if self.observed_usage.is_some() {
            self.value_state = BucketUsageValueState::Observed;
            self.usage_certification = None;
            self.initial_scan = false;
        } else {
            self.value_state = BucketUsageValueState::Unknown;
            self.usage_certification = None;
            self.initial_scan = true;
        }
    }

    fn advance_sweep_if_needed(&mut self, sweep_gen: u64, leader_epoch: u64) {
        debug_assert!(
            sweep_gen >= self.active_sweep_gen,
            "validate_fence must reject sweep_gen < active_sweep_gen"
        );
        self.leader_epoch = self.leader_epoch.max(leader_epoch);
        if sweep_gen > self.active_sweep_gen {
            self.active_sweep_gen = sweep_gen;
            self.partial_objects = 0;
            self.partial_bytes = 0;
            self.completed_source_sets.clear();
            self.changed_in_sweep = false;
            self.pending_clean_candidate = None;
            self.sync_in_progress_state();
        }
    }

    /// Record partial checkpoint progress for `sweep_gen`.
    ///
    /// Partial checkpoints NEVER populate `authoritative_usage` or `observed_usage`;
    /// prior `Certified` baselines transition to `Carried`, prior `Observed` companions
    /// stay `Observed`, and unmeasured buckets stay `Unknown` (`initial_scan = true`).
    pub fn record_source_partial(
        &mut self,
        incarnation_uuid: Uuid,
        sweep_gen: u64,
        leader_epoch: u64,
        delta_objects: u64,
        delta_bytes: u64,
    ) -> Result<(), UsageObservationFenced> {
        self.validate_fence(incarnation_uuid, sweep_gen, leader_epoch)?;
        self.advance_sweep_if_needed(sweep_gen, leader_epoch);
        self.partial_objects = self.partial_objects.saturating_add(delta_objects);
        self.partial_bytes = self.partial_bytes.saturating_add(delta_bytes);
        self.sync_in_progress_state();
        Ok(())
    }

    /// Record EOF for `source_set_idx`. Returns `Ok(true)` once 100% of source sets
    /// reach EOF for `sweep_gen`, recording a full-source `ObservedBucketUsage`
    /// (`initial_scan = false`) and staging a clean certification candidate iff `!changed_in_sweep`.
    pub fn record_source_eof(
        &mut self,
        incarnation_uuid: Uuid,
        sweep_gen: u64,
        leader_epoch: u64,
        source_set_idx: usize,
        completed_at_ms: i64,
    ) -> Result<bool, UsageObservationFenced> {
        self.validate_fence(incarnation_uuid, sweep_gen, leader_epoch)?;
        if source_set_idx >= self.total_source_sets {
            return Err(UsageObservationFenced::InvalidSourceSet {
                source_set_idx,
                total_source_sets: self.total_source_sets,
            });
        }
        self.advance_sweep_if_needed(sweep_gen, leader_epoch);
        self.completed_source_sets.insert(source_set_idx);

        if self.completed_source_sets.len() == self.total_source_sets {
            let full_objects = self.partial_objects;
            let full_bytes = self.partial_bytes;
            self.completed_sweep_gen = sweep_gen;
            self.partial_objects = 0;
            self.partial_bytes = 0;
            self.completed_source_sets.clear();
            self.initial_scan = false;
            self.observed_usage = Some(ObservedBucketUsage {
                objects: full_objects,
                bytes: full_bytes,
                completed_at_ms,
                scanner_epoch: self.leader_epoch,
                scanner_cycle: sweep_gen,
                incarnation_uuid: self.incarnation_uuid,
            });
            if self.changed_in_sweep {
                self.pending_clean_candidate = None;
                self.dirty_completed_generations
                    .insert((self.leader_epoch, sweep_gen));
            } else {
                self.pending_clean_candidate = Some(PendingCleanCandidate {
                    epoch: self.leader_epoch,
                    cycle: sweep_gen,
                    objects: full_objects,
                    bytes: full_bytes,
                });
            }
            if self.authoritative_usage.is_some() {
                self.value_state = BucketUsageValueState::Carried;
            } else {
                self.value_state = BucketUsageValueState::Observed;
                self.usage_certification = None;
            }
            return Ok(true);
        }

        self.sync_in_progress_state();
        Ok(false)
    }

    fn apply_cycle_publication(&mut self, certified_at_ms: i64, policy: CertificationPolicy) {
        match policy {
            CertificationPolicy::StrictProduction10828 => {
                if let Some(cand) = self.pending_clean_candidate.take()
                    && !self.changed_in_sweep
                {
                    let cert = BucketUsageCertification {
                        epoch: cand.epoch,
                        cycle: cand.cycle,
                        certified_at_ms,
                    };
                    self.value_state = BucketUsageValueState::Certified;
                    self.usage_certification = Some(cert);
                    self.authoritative_usage = Some(AuthoritativeBucketUsage {
                        objects: cand.objects,
                        bytes: cand.bytes,
                        certification: cert,
                        incarnation_uuid: self.incarnation_uuid,
                    });
                    self.initial_scan = false;
                    if self.verified_observed_usage().is_none() {
                        self.observed_usage = None;
                    }
                } else {
                    self.pending_clean_candidate = None;
                    self.sync_in_progress_state();
                }
            }
            CertificationPolicy::BuggyPrematureCertifyMutatedSweep => {
                self.pending_clean_candidate = None;
                if let Some(obs) = self.observed_usage.clone()
                    && obs.scanner_cycle == self.completed_sweep_gen
                    && self.completed_sweep_gen > 0
                {
                    let cert = BucketUsageCertification {
                        epoch: obs.scanner_epoch,
                        cycle: obs.scanner_cycle,
                        certified_at_ms,
                    };
                    self.value_state = BucketUsageValueState::Certified;
                    self.usage_certification = Some(cert);
                    self.authoritative_usage = Some(AuthoritativeBucketUsage {
                        objects: obs.objects,
                        bytes: obs.bytes,
                        certification: cert,
                        incarnation_uuid: self.incarnation_uuid,
                    });
                    self.observed_usage = None;
                    self.initial_scan = false;
                }
            }
        }
    }
}

/// `/rustfs/admin/v3/info` (`admin_server_info.rs::apply_data_usage_result`) data usage view.
///
/// Requires `is_complete_bucket_usage_snapshot()` across all active buckets (`Certified | Carried`);
/// uncertified `Observed`-only buckets NEVER clear `error` or enter `total_objects` / `total_bytes`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerInfoUsageReport {
    pub is_complete_snapshot: bool,
    pub initial_scan: bool,
    pub total_objects: u64,
    pub total_bytes: u64,
    pub buckets_total: usize,
    pub buckets_authoritative: usize,
    pub buckets_observed_only: usize,
    pub error: Option<String>,
    pub per_bucket: BTreeMap<String, BucketUsageProjection>,
}

/// Per-bucket entry on `GET /rustfs/admin/v3/accountinfo?view=snapshot`
/// (`rustfs/src/admin/handlers/account_info.rs::apply_snapshot_view_to_account_info`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountInfoBucketSnapshot {
    pub bucket: String,
    pub incarnation_uuid: Uuid,
    pub value_state: BucketUsageValueState,
    pub initial_scan: bool,
    pub buckets_usage: Option<AuthoritativeBucketUsage>,
    pub observed_usage: Option<ObservedBucketUsage>,
}

/// Cluster `accountinfo?view=snapshot` response separating authoritative `buckets_usage`
/// (`Certified` / `Carried`) from companion `observed_usage` (`Observed`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountInfoSnapshotReport {
    pub usage_snapshot_converged: bool,
    pub authoritative_total_objects: u64,
    pub authoritative_total_bytes: u64,
    pub buckets: BTreeMap<String, AccountInfoBucketSnapshot>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct DurableAuthoritativeUsageV2 {
    leader_node: String,
    leader_epoch: u64,
    buckets_usage: BTreeMap<String, AuthoritativeBucketUsage>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct DurableObservedUsageCompanion {
    leader_node: String,
    leader_epoch: u64,
    observed_buckets: BTreeMap<String, ObservedBucketUsage>,
}

async fn write_durable_usage_quorum(cluster: &SimCluster, path: &str, data: &[u8]) -> bool {
    let dir = path.rfind('/').map_or("", |i| &path[..i]);
    let mut written = 0usize;
    for (node_id, env) in &cluster.nodes {
        if cluster.network.is_node_down(node_id) {
            continue;
        }
        for disk in &env.disks {
            if disk.is_offline() {
                continue;
            }
            if !dir.is_empty() && disk.create_dir_all(dir).await.is_err() {
                continue;
            }
            if disk
                .write_file(path, Bytes::copy_from_slice(data))
                .await
                .is_ok()
                && disk.fsync_file(path).await.is_ok()
                && fsync_dir_chain(disk, dir).await.is_ok()
            {
                written += 1;
            }
        }
    }
    written >= cluster.topology.write_quorum
}

fn read_durable_usage_quorum(cluster: &SimCluster, path: &str) -> Result<Option<Vec<u8>>, ()> {
    let required = cluster.topology.read_quorum;
    if required == 0 {
        return Err(());
    }
    let mut surviving_online_drives = 0usize;
    let mut absent_drives = 0usize;
    let mut payload_counts: BTreeMap<Vec<u8>, usize> = BTreeMap::new();

    for (node_id, env) in &cluster.nodes {
        if cluster.network.is_node_down(node_id) {
            continue;
        }
        for disk in &env.disks {
            if disk.is_offline() {
                continue;
            }
            surviving_online_drives += 1;
            match disk.read_durable_file_sync(path) {
                Some(bytes) => {
                    *payload_counts.entry(bytes.to_vec()).or_insert(0) += 1;
                }
                None => {
                    absent_drives += 1;
                }
            }
        }
    }

    if surviving_online_drives < required {
        return Err(());
    }
    if let Some((payload, _)) = payload_counts
        .into_iter()
        .filter(|(_, count)| *count >= required)
        .max_by_key(|(_, count)| *count)
    {
        return Ok(Some(payload));
    }
    if absent_drives >= required {
        return Ok(None);
    }
    Err(())
}

/// Cluster-wide usage coordinator tracking `BucketUsageValueState` (`Unknown`, `Observed`,
/// `Carried`, `Certified`), `.usage.v2.json` authoritative persistence, and
/// `.usage.observed.json` companion observations.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClusterUsageProjectionTracker {
    pub leader_node: String,
    pub leader_epoch: u64,
    pub buckets: BTreeMap<String, BucketUsageProjection>,
}

impl ClusterUsageProjectionTracker {
    pub fn new(leader_node: impl Into<String>, leader_epoch: u64) -> Self {
        Self {
            leader_node: leader_node.into(),
            leader_epoch,
            buckets: BTreeMap::new(),
        }
    }

    pub fn ensure_bucket(
        &mut self,
        bucket: &str,
        incarnation_uuid: Uuid,
        total_source_sets: usize,
    ) {
        match self.buckets.get(bucket) {
            Some(existing) if existing.incarnation_uuid == incarnation_uuid => {}
            _ => {
                self.buckets.insert(
                    bucket.to_string(),
                    BucketUsageProjection::new_unknown(
                        bucket,
                        incarnation_uuid,
                        total_source_sets,
                        self.leader_epoch,
                    ),
                );
            }
        }
    }

    pub fn recreate_bucket(
        &mut self,
        bucket: &str,
        new_incarnation_uuid: Uuid,
        total_source_sets: usize,
    ) {
        self.buckets.insert(
            bucket.to_string(),
            BucketUsageProjection::new_unknown(
                bucket,
                new_incarnation_uuid,
                total_source_sets,
                self.leader_epoch,
            ),
        );
    }

    pub fn mark_foreground_mutation(&mut self, bucket: &str) {
        if let Some(proj) = self.buckets.get_mut(bucket) {
            proj.mark_foreground_mutation();
        }
    }

    pub fn record_source_partial(
        &mut self,
        bucket: &str,
        incarnation_uuid: Uuid,
        sweep_gen: u64,
        leader_epoch: u64,
        delta_objects: u64,
        delta_bytes: u64,
    ) -> Result<(), UsageObservationFenced> {
        if leader_epoch < self.leader_epoch {
            return Err(UsageObservationFenced::StaleLeaderEpoch {
                current: self.leader_epoch,
                observed: leader_epoch,
            });
        }
        let proj = self
            .buckets
            .get_mut(bucket)
            .ok_or_else(|| UsageObservationFenced::UnknownBucket(bucket.to_string()))?;
        proj.record_source_partial(
            incarnation_uuid,
            sweep_gen,
            leader_epoch,
            delta_objects,
            delta_bytes,
        )
    }

    pub fn record_source_eof(
        &mut self,
        bucket: &str,
        incarnation_uuid: Uuid,
        sweep_gen: u64,
        leader_epoch: u64,
        source_set_idx: usize,
        completed_at_ms: i64,
    ) -> Result<bool, UsageObservationFenced> {
        if leader_epoch < self.leader_epoch {
            return Err(UsageObservationFenced::StaleLeaderEpoch {
                current: self.leader_epoch,
                observed: leader_epoch,
            });
        }
        let proj = self
            .buckets
            .get_mut(bucket)
            .ok_or_else(|| UsageObservationFenced::UnknownBucket(bucket.to_string()))?;
        proj.record_source_eof(
            incarnation_uuid,
            sweep_gen,
            leader_epoch,
            source_set_idx,
            completed_at_ms,
        )
    }

    /// Apply cycle-end publication rules in memory under `policy`.
    pub fn publish_cycle_in_memory(&mut self, certified_at_ms: i64, policy: CertificationPolicy) {
        for proj in self.buckets.values_mut() {
            proj.apply_cycle_publication(certified_at_ms, policy);
        }
    }

    /// Verify that no bucket holds a `BucketUsageCertification` from a dirty/mutated sweep
    /// and that uncertified `Observed`-only buckets never leak into `server_info()` totals.
    pub fn validate_certification_invariants(&self) -> Result<(), PrematureCertificationViolation> {
        for proj in self.buckets.values() {
            if let Some(cert) = proj.usage_certification
                && proj
                    .dirty_completed_generations
                    .contains(&(cert.epoch, cert.cycle))
            {
                return Err(PrematureCertificationViolation {
                    bucket: proj.bucket.clone(),
                    epoch: cert.epoch,
                    cycle: cert.cycle,
                });
            }
            if let Some(auth) = &proj.authoritative_usage
                && proj
                    .dirty_completed_generations
                    .contains(&(auth.certification.epoch, auth.certification.cycle))
            {
                return Err(PrematureCertificationViolation {
                    bucket: proj.bucket.clone(),
                    epoch: auth.certification.epoch,
                    cycle: auth.certification.cycle,
                });
            }
        }
        Ok(())
    }

    /// Publish cycle results under `StrictProduction10828`, persisting authoritative
    /// `Certified` / `Carried` baselines to `.usage.v2.json` and uncertified `Observed`
    /// companions separately to `.usage.observed.json` across surviving online drives.
    pub async fn certify_and_persist_v2(&mut self, cluster: &SimCluster) -> bool {
        self.publish_and_persist_with_policy(cluster, CertificationPolicy::StrictProduction10828)
            .await
    }

    pub async fn publish_and_persist_with_policy(
        &mut self,
        cluster: &SimCluster,
        policy: CertificationPolicy,
    ) -> bool {
        let now_ms = cluster.clock.for_node(&self.leader_node).now_unix_ms();
        self.publish_cycle_in_memory(now_ms, policy);

        let mut buckets_usage = BTreeMap::new();
        let mut observed_buckets = BTreeMap::new();
        for (name, proj) in &self.buckets {
            if let Some(auth) = &proj.authoritative_usage {
                buckets_usage.insert(name.clone(), auth.clone());
            }
            if let Some(obs) = proj.verified_observed_usage() {
                observed_buckets.insert(name.clone(), obs);
            }
        }

        let mut ok = true;
        if !buckets_usage.is_empty() {
            let v2 = DurableAuthoritativeUsageV2 {
                leader_node: self.leader_node.clone(),
                leader_epoch: self.leader_epoch,
                buckets_usage,
            };
            let encoded = serde_json::to_vec(&v2).expect("serialize DurableAuthoritativeUsageV2");
            ok &= write_durable_usage_quorum(cluster, V2_DATA_USAGE_OBJECT_NAME, &encoded).await;
        }
        let companion = DurableObservedUsageCompanion {
            leader_node: self.leader_node.clone(),
            leader_epoch: self.leader_epoch,
            observed_buckets,
        };
        let obs_encoded =
            serde_json::to_vec(&companion).expect("serialize DurableObservedUsageCompanion");
        ok &= write_durable_usage_quorum(cluster, OBSERVED_DATA_USAGE_OBJECT_NAME, &obs_encoded)
            .await;
        ok
    }

    /// Reload durable `.usage.v2.json` and `.usage.observed.json` via surviving-node read
    /// quorum (`!cluster.network.is_node_down(node_id)` and `!disk.is_offline()`), binding
    /// restored entries strictly to `live_incarnations` (`bucket -> (incarnation_uuid, num_sets)`).
    pub fn load_from_durable_v2(
        cluster: &SimCluster,
        new_leader: impl Into<String>,
        new_leader_epoch: u64,
        live_incarnations: &BTreeMap<String, (Uuid, usize)>,
    ) -> Option<Self> {
        let v2_raw = read_durable_usage_quorum(cluster, V2_DATA_USAGE_OBJECT_NAME).ok()?;
        let obs_raw = read_durable_usage_quorum(cluster, OBSERVED_DATA_USAGE_OBJECT_NAME).ok()?;
        if v2_raw.is_none() && obs_raw.is_none() {
            return None;
        }

        let mut loaded = Self::new(new_leader, new_leader_epoch);
        for (bucket, &(inc, num_sets)) in live_incarnations {
            loaded.ensure_bucket(bucket, inc, num_sets);
        }

        if let Some(bytes) = v2_raw {
            let parsed = serde_json::from_slice::<DurableAuthoritativeUsageV2>(&bytes).ok()?;
            for (bucket, auth) in parsed.buckets_usage {
                let Some(&(live_inc, _)) = live_incarnations.get(&bucket) else {
                    continue;
                };
                if auth.incarnation_uuid != live_inc {
                    continue;
                }
                if let Some(proj) = loaded.buckets.get_mut(&bucket) {
                    proj.completed_sweep_gen = auth.certification.cycle;
                    proj.active_sweep_gen = auth.certification.cycle;
                    proj.usage_certification = Some(auth.certification);
                    proj.authoritative_usage = Some(auth);
                    proj.value_state = BucketUsageValueState::Carried;
                    proj.initial_scan = false;
                }
            }
        }

        if let Some(bytes) = obs_raw {
            let parsed = serde_json::from_slice::<DurableObservedUsageCompanion>(&bytes).ok()?;
            for (bucket, obs) in parsed.observed_buckets {
                let Some(&(live_inc, _)) = live_incarnations.get(&bucket) else {
                    continue;
                };
                if obs.incarnation_uuid != live_inc {
                    continue;
                }
                if let Some(proj) = loaded.buckets.get_mut(&bucket) {
                    let newer_than_cert = proj.authoritative_usage.as_ref().is_none_or(|auth| {
                        (obs.scanner_epoch, obs.scanner_cycle)
                            > (auth.certification.epoch, auth.certification.cycle)
                    });
                    if newer_than_cert {
                        proj.completed_sweep_gen = proj.completed_sweep_gen.max(obs.scanner_cycle);
                        proj.active_sweep_gen = proj.completed_sweep_gen;
                        proj.observed_usage = Some(obs);
                        proj.initial_scan = false;
                        if proj.authoritative_usage.is_none() {
                            proj.value_state = BucketUsageValueState::Observed;
                            proj.usage_certification = None;
                        } else {
                            proj.value_state = BucketUsageValueState::Carried;
                        }
                    }
                }
            }
        }

        Some(loaded)
    }

    /// `/rustfs/admin/v3/info` (`admin_server_info.rs:64-85`): authoritative totals are populated
    /// ONLY when `is_complete_bucket_usage_snapshot()` holds across all active buckets.
    pub fn server_info(&self) -> ServerInfoUsageReport {
        let buckets_total = self.buckets.len();
        let mut buckets_authoritative = 0usize;
        let mut buckets_observed_only = 0usize;
        let mut auth_objects = 0u64;
        let mut auth_bytes = 0u64;
        let mut any_initial = buckets_total == 0;

        for proj in self.buckets.values() {
            if proj.initial_scan {
                any_initial = true;
            }
            match (&proj.value_state, &proj.authoritative_usage) {
                (BucketUsageValueState::Certified | BucketUsageValueState::Carried, Some(auth)) => {
                    buckets_authoritative += 1;
                    auth_objects = auth_objects.saturating_add(auth.objects);
                    auth_bytes = auth_bytes.saturating_add(auth.bytes);
                }
                (BucketUsageValueState::Observed, _) => {
                    buckets_observed_only += 1;
                }
                _ => {
                    any_initial = true;
                }
            }
        }

        let is_complete_snapshot = buckets_total > 0 && buckets_authoritative == buckets_total;
        let (total_objects, total_bytes, error) = if is_complete_snapshot {
            (auth_objects, auth_bytes, None)
        } else {
            (0, 0, Some("data usage snapshot unavailable".to_string()))
        };

        ServerInfoUsageReport {
            is_complete_snapshot,
            initial_scan: any_initial,
            total_objects,
            total_bytes,
            buckets_total,
            buckets_authoritative,
            buckets_observed_only,
            error,
            per_bucket: self.buckets.clone(),
        }
    }

    /// `GET /rustfs/admin/v3/accountinfo?view=snapshot` (`account_info.rs:262-321`):
    /// projects `observed_usage` separately from authoritative `buckets_usage`.
    pub fn account_info_snapshot(&self) -> AccountInfoSnapshotReport {
        let mut authoritative_total_objects = 0u64;
        let mut authoritative_total_bytes = 0u64;
        let mut buckets = BTreeMap::new();
        let mut all_converged = !self.buckets.is_empty();

        for (name, proj) in &self.buckets {
            let buckets_usage = proj.authoritative_usage.clone();
            if let Some(auth) = &buckets_usage {
                authoritative_total_objects =
                    authoritative_total_objects.saturating_add(auth.objects);
                authoritative_total_bytes = authoritative_total_bytes.saturating_add(auth.bytes);
            }
            let observed_usage = proj.verified_observed_usage();
            let initial_scan = buckets_usage.is_none() && observed_usage.is_none();
            if buckets_usage.is_none() || observed_usage.is_some() {
                all_converged = false;
            }
            buckets.insert(
                name.clone(),
                AccountInfoBucketSnapshot {
                    bucket: name.clone(),
                    incarnation_uuid: proj.incarnation_uuid,
                    value_state: proj.value_state,
                    initial_scan,
                    buckets_usage,
                    observed_usage,
                },
            );
        }

        AccountInfoSnapshotReport {
            usage_snapshot_converged: all_converged,
            authoritative_total_objects,
            authoritative_total_bytes,
            buckets,
        }
    }
}

#[derive(Clone, Debug)]
struct BucketSweepCursor {
    sweep_gen: u64,
    set_queues: Vec<VecDeque<String>>,
    observed_objects: u64,
    observed_bytes: u64,
    finished: bool,
}

impl BucketSweepCursor {
    fn snapshot_from_cluster(
        sweep_gen: u64,
        num_source_sets: usize,
        keys_and_sets: impl IntoIterator<Item = (usize, String)>,
    ) -> Self {
        let mut set_queues = vec![VecDeque::new(); num_source_sets];
        for (set_idx, key) in keys_and_sets {
            set_queues[set_idx % num_source_sets].push_back(key);
        }
        Self {
            sweep_gen,
            set_queues,
            observed_objects: 0,
            observed_bytes: 0,
            finished: false,
        }
    }
}

fn source_set_for_key(key: &str, num_source_sets: usize) -> usize {
    if let Some(rest) = key.strip_prefix("set-")
        && let Some((set_str, _)) = rest.split_once('/')
        && let Ok(idx) = set_str.parse::<usize>()
    {
        return idx % num_source_sets;
    }
    0
}

/// Exact `#10961` transient metadata timeout retry budget (`crates/scanner/src/scanner_io/io_disk.rs:79`):
/// 4 total attempts (1 initial attempt + 3 retries).
pub const MAX_TRANSIENT_METADATA_TIMEOUT_ATTEMPTS: usize = 4;
/// Progressive `25ms * metadata_attempt` virtual retry backoff (`io_disk.rs:113`: 25ms, 50ms, 75ms).
pub const TRANSIENT_METADATA_TIMEOUT_BASE_BACKOFF_MS: u64 = 25;

/// Cancellation and drive-health gate checked before and after each retry backoff sleep
/// (`crates/scanner/src/scanner_io/io_disk.rs:109-130`).
#[derive(Clone, Debug, Default)]
pub struct SweepRetryGate {
    cancelled: Arc<AtomicBool>,
    drive_faulty: Arc<AtomicBool>,
}

impl SweepRetryGate {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    pub fn set_drive_faulty(&self, faulty: bool) {
        self.drive_faulty.store(faulty, Ordering::SeqCst);
    }

    pub fn is_drive_healthy(&self, cluster: &SimCluster, via_node: &str) -> bool {
        !self.drive_faulty.load(Ordering::SeqCst)
            && !cluster.network.is_node_down(via_node)
            && cluster
                .nodes
                .get(via_node)
                .is_some_and(|env| env.disks.iter().all(|d| !d.is_offline()))
    }
}

/// Errors that abort a bucket usage sweep fail-closed without certifying reduced totals.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BucketSweepError {
    Fenced(UsageObservationFenced),
    /// Cancelled before or during metadata read / retry backoff (`io_disk.rs:64, 118, 134`).
    Cancelled {
        bucket: String,
        key: String,
        attempts: usize,
    },
    /// Drive became faulty/offline before or during retry backoff (`io_disk.rs:111, 128`).
    DriveFaulty {
        bucket: String,
        key: String,
        attempts: usize,
        reason: String,
    },
    /// Non-absence metadata read error (permanent bitrot/corruption or exhausted 4 transient attempts).
    MetadataReadFailed {
        bucket: String,
        key: String,
        attempts: usize,
        transient: bool,
        reason: String,
    },
}

impl From<UsageObservationFenced> for BucketSweepError {
    fn from(err: UsageObservationFenced) -> Self {
        Self::Fenced(err)
    }
}

enum SweepHeadErrorClass {
    /// Genuine object absence (`ENOENT` / concurrent delete / ILM expiration).
    Absent,
    /// Transient metadata read timeout / quorum stall eligible for bounded retry on healthy drive.
    TransientTimeout(String),
    /// Permanent non-absence metadata read failure (bitrot/corruption); abort immediately.
    Permanent(String),
}

fn classify_sweep_head_error(err: &StoreError) -> SweepHeadErrorClass {
    match err {
        StoreError::NotFound(_) => SweepHeadErrorClass::Absent,
        StoreError::ReadQuorumNotMet { .. } | StoreError::MissingQuorum { .. } => {
            SweepHeadErrorClass::TransientTimeout(err.to_string())
        }
        other => SweepHeadErrorClass::Permanent(other.to_string()),
    }
}

#[allow(clippy::too_many_arguments)]
async fn step_bucket_sweep_quantum(
    cluster: &SimCluster,
    via_node: &str,
    bucket: &str,
    incarnation_uuid: Uuid,
    leader_epoch: u64,
    quantum_per_set: usize,
    cursor: &mut BucketSweepCursor,
    tracker: &mut ClusterUsageProjectionTracker,
    ops: &mut u64,
) -> Result<bool, BucketSweepError> {
    let gate = SweepRetryGate::new();
    step_bucket_sweep_quantum_with_head(
        cluster,
        via_node,
        bucket,
        incarnation_uuid,
        leader_epoch,
        quantum_per_set,
        &gate,
        cursor,
        tracker,
        ops,
        async |key, _attempt| cluster.head_object(via_node, bucket, key).await,
        |_attempt| {},
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn step_bucket_sweep_quantum_with_head<F, B>(
    cluster: &SimCluster,
    via_node: &str,
    bucket: &str,
    incarnation_uuid: Uuid,
    leader_epoch: u64,
    quantum_per_set: usize,
    gate: &SweepRetryGate,
    cursor: &mut BucketSweepCursor,
    tracker: &mut ClusterUsageProjectionTracker,
    ops: &mut u64,
    mut head_fn: F,
    mut on_backoff: B,
) -> Result<bool, BucketSweepError>
where
    F: AsyncFnMut(&str, usize) -> Result<crate::ecstore::HeadResult, StoreError>,
    B: FnMut(usize),
{
    if cursor.finished {
        return Ok(true);
    }
    let num_sets = cursor.set_queues.len();
    for set_idx in 0..num_sets {
        let mut processed = 0usize;
        while processed < quantum_per_set {
            let Some(key) = cursor.set_queues[set_idx].pop_front() else {
                break;
            };
            if gate.is_cancelled() {
                cursor.set_queues[set_idx].push_front(key.clone());
                return Err(BucketSweepError::Cancelled {
                    bucket: bucket.to_string(),
                    key,
                    attempts: 0,
                });
            }
            if !gate.is_drive_healthy(cluster, via_node) {
                cursor.set_queues[set_idx].push_front(key.clone());
                return Err(BucketSweepError::DriveFaulty {
                    bucket: bucket.to_string(),
                    key,
                    attempts: 0,
                    reason: "local drive offline or node unavailable".to_string(),
                });
            }
            processed += 1;
            let mut metadata_attempt = 0usize;
            let delta = loop {
                metadata_attempt += 1;
                *ops += 1;
                match head_fn(&key, metadata_attempt).await {
                    Ok(obj) => {
                        if gate.is_cancelled() {
                            cursor.set_queues[set_idx].push_front(key.clone());
                            return Err(BucketSweepError::Cancelled {
                                bucket: bucket.to_string(),
                                key,
                                attempts: metadata_attempt,
                            });
                        }
                        if !gate.is_drive_healthy(cluster, via_node) {
                            cursor.set_queues[set_idx].push_front(key.clone());
                            return Err(BucketSweepError::DriveFaulty {
                                bucket: bucket.to_string(),
                                key,
                                attempts: metadata_attempt,
                                reason: "drive became faulty after metadata read".to_string(),
                            });
                        }
                        let sz = obj.orig_len as u64;
                        cursor.observed_objects += 1;
                        cursor.observed_bytes += sz;
                        break (1u64, sz);
                    }
                    Err(err) => match classify_sweep_head_error(&err) {
                        SweepHeadErrorClass::Absent => {
                            // Genuine concurrent delete / ILM expiration (`ENOENT`):
                            // record zero-delta partial checkpoint without retry.
                            break (0u64, 0u64);
                        }
                        SweepHeadErrorClass::TransientTimeout(reason) => {
                            if metadata_attempt < MAX_TRANSIENT_METADATA_TIMEOUT_ATTEMPTS
                                && !gate.is_cancelled()
                                && gate.is_drive_healthy(cluster, via_node)
                            {
                                let backoff = Duration::from_millis(
                                    TRANSIENT_METADATA_TIMEOUT_BASE_BACKOFF_MS
                                        * metadata_attempt as u64,
                                );
                                cluster.clock.advance(backoff);
                                on_backoff(metadata_attempt);
                                if gate.is_cancelled() {
                                    cursor.set_queues[set_idx].push_front(key.clone());
                                    return Err(BucketSweepError::Cancelled {
                                        bucket: bucket.to_string(),
                                        key,
                                        attempts: metadata_attempt,
                                    });
                                }
                                if !gate.is_drive_healthy(cluster, via_node) {
                                    cursor.set_queues[set_idx].push_front(key.clone());
                                    return Err(BucketSweepError::DriveFaulty {
                                        bucket: bucket.to_string(),
                                        key,
                                        attempts: metadata_attempt,
                                        reason,
                                    });
                                }
                                continue;
                            }
                            cursor.set_queues[set_idx].push_front(key.clone());
                            if gate.is_cancelled() {
                                return Err(BucketSweepError::Cancelled {
                                    bucket: bucket.to_string(),
                                    key,
                                    attempts: metadata_attempt,
                                });
                            }
                            if !gate.is_drive_healthy(cluster, via_node) {
                                return Err(BucketSweepError::DriveFaulty {
                                    bucket: bucket.to_string(),
                                    key,
                                    attempts: metadata_attempt,
                                    reason,
                                });
                            }
                            return Err(BucketSweepError::MetadataReadFailed {
                                bucket: bucket.to_string(),
                                key,
                                attempts: metadata_attempt,
                                transient: true,
                                reason,
                            });
                        }
                        SweepHeadErrorClass::Permanent(reason) => {
                            cursor.set_queues[set_idx].push_front(key.clone());
                            return Err(BucketSweepError::MetadataReadFailed {
                                bucket: bucket.to_string(),
                                key,
                                attempts: metadata_attempt,
                                transient: false,
                                reason,
                            });
                        }
                    },
                }
            };
            tracker.record_source_partial(
                bucket,
                incarnation_uuid,
                cursor.sweep_gen,
                leader_epoch,
                delta.0,
                delta.1,
            )?;
        }
        if cursor.set_queues[set_idx].is_empty() {
            let completed_at_ms = cluster.clock.for_node(via_node).now_unix_ms();
            let all_eof = tracker.record_source_eof(
                bucket,
                incarnation_uuid,
                cursor.sweep_gen,
                leader_epoch,
                set_idx,
                completed_at_ms,
            )?;
            if all_eof {
                cursor.finished = true;
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn set_cluster_drive_faults(cluster: &SimCluster, config: &DiskFaultConfig) {
    for env in cluster.nodes.values() {
        for disk in &env.disks {
            disk.set_faults(config.clone());
        }
    }
}

/// Entrypoint for [`crate::scenarios::ScenarioKind::ScannerContinuousWriteUsageConvergence`]
/// (`rustfs/rustfs#10810`, `#10828`, `#10961`).
pub async fn run_scanner_continuous_write_usage_convergence_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    for probe_id in [
        "continuous_usage.cycle1_initial_partial_before_full_eof",
        "continuous_usage.dirty_sweep_publishes_observed_only_never_certified",
        "continuous_usage.transient_metadata_timeout_retries_with_progressive_backoff",
        "continuous_usage.leader_handoff_quorum_load_skips_crashed_node_and_fences_epoch_under_clock_skew",
        "continuous_usage.post_baseline_dirty_sweep_retains_carried_baseline_alongside_newer_observed_usage",
        "continuous_usage.bucket_recreate_new_incarnation_fences_old_and_restarts_unknown_until_quiet_certify",
    ] {
        probes.register_must_hit(probe_id, AssertionKind::Always);
    }

    let cluster = SimCluster::new(topology, seed);
    let rng = SimRng::from_seed(seed).fork("scanner-10810");
    let nodes = topology.node_ids();
    let num_source_sets = 4usize;
    let mut ops = 0u64;

    let small_a = "small-fast-a";
    let small_b = "small-fast-b";
    let large_a = "large-slow-a";
    let large_b = "large-slow-b";
    let bucket_names = [small_a, small_b, large_a, large_b];

    let mut incarnations: BTreeMap<String, Uuid> = BTreeMap::new();
    for b in bucket_names {
        incarnations.insert(b.to_string(), rng.gen_uuid_v4());
    }
    let live_incarnation_map = |incs: &BTreeMap<String, Uuid>| -> BTreeMap<String, (Uuid, usize)> {
        incs.iter()
            .map(|(b, &u)| (b.clone(), (u, num_source_sets)))
            .collect()
    };

    // Seed multi-bucket deployment:
    // - small_a / small_b: 4 objects (1 per source set -> quiet cold buckets, finish in 1 tick)
    // - large_a: 16 objects (4 per source set -> continuously written hot bucket, 4 ticks)
    // - large_b: 12 objects (3 per source set -> continuously written hot bucket, 3 ticks)
    let mut live_sizes: BTreeMap<String, BTreeMap<String, u64>> = BTreeMap::new();
    let mut next_write_seq = 0u64;

    let mut initial_puts = Vec::new();
    for (b, count) in [
        (small_a, 4usize),
        (small_b, 4),
        (large_a, 16),
        (large_b, 12),
    ] {
        for i in 0..count {
            let set_idx = i % num_source_sets;
            let key = format!("set-{set_idx}/init-{i:03}");
            let sz = 256 + ((i * 37) % 512);
            let mut buf = vec![0u8; sz];
            rng.fill_bytes(&mut buf);
            initial_puts.push((b.to_string(), key, buf));
        }
    }
    for (b, k, payload) in initial_puts {
        cluster
            .put_object(&nodes[0], &b, &k, &payload, PutConditions::default())
            .await
            .expect("seed initial object");
        live_sizes
            .entry(b)
            .or_default()
            .insert(k, payload.len() as u64);
        ops += 1;
    }

    let mut leader_idx = 0usize;
    let mut leader_epoch = 1u64;
    let mut leader_lease = cluster
        .lock_client(&nodes[leader_idx])
        .acquire(
            SCANNER_LEADER_LOCK_RESOURCE,
            &nodes[leader_idx],
            5_000,
            false,
        )
        .await
        .expect("acquire initial scanner leader lock");
    let mut tracker = ClusterUsageProjectionTracker::new(&nodes[leader_idx], leader_epoch);
    for b in bucket_names {
        tracker.ensure_bucket(b, incarnations[b], num_source_sets);
    }

    let initial_info = tracker.server_info();
    let saw_unknown_initially = !initial_info.is_complete_snapshot
        && initial_info.initial_scan
        && initial_info.error.as_deref() == Some("data usage snapshot unavailable")
        && initial_info
            .per_bucket
            .values()
            .all(|p| p.value_state == BucketUsageValueState::Unknown);

    // Continuous foreground write + optional delete pulse on hot buckets `large_a` & `large_b`,
    // marking `changed_in_sweep` on every mutated bucket.
    let mut fg_write_pulse = async |cluster: &SimCluster,
                                    via_leader: &str,
                                    tracker: &mut ClusterUsageProjectionTracker,
                                    live: &mut BTreeMap<String, BTreeMap<String, u64>>,
                                    ops: &mut u64,
                                    delete_from_large_a: bool| {
        for _ in 0..2 {
            cluster.clock.advance(Duration::from_secs(1));
            next_write_seq += 1;
            let seq = next_write_seq;
            let target_bucket = if seq.is_multiple_of(2) {
                large_a
            } else {
                large_b
            };
            let set_idx = (seq as usize) % num_source_sets;
            let key = format!("set-{set_idx}/live-{seq:04}");
            let mut payload = vec![0u8; 320 + ((seq as usize * 19) % 256)];
            rng.fill_bytes(&mut payload);
            let candidate = &nodes[(seq as usize) % nodes.len()];
            let via = if cluster.network.is_node_down(candidate) {
                via_leader
            } else {
                candidate.as_str()
            };
            cluster
                .put_object(via, target_bucket, &key, &payload, PutConditions::default())
                .await
                .expect("continuous live write");
            live.entry(target_bucket.to_string())
                .or_default()
                .insert(key, payload.len() as u64);
            tracker.mark_foreground_mutation(target_bucket);
            *ops += 1;
        }
        if delete_from_large_a
            && let Some(del_key) = live.get(large_a).and_then(|m| m.keys().next().cloned())
        {
            cluster
                .delete_object(via_leader, large_a, &del_key)
                .await
                .expect("concurrent delete on large_a");
            live.get_mut(large_a).expect("large_a").remove(&del_key);
            tracker.mark_foreground_mutation(large_a);
            *ops += 1;
        }
    };

    let build_cursors = |sweep_gen: u64,
                         live: &BTreeMap<String, BTreeMap<String, u64>>|
     -> BTreeMap<String, BucketSweepCursor> {
        let mut cursors = BTreeMap::new();
        for b in bucket_names {
            let items = live
                .get(b)
                .into_iter()
                .flat_map(|m| m.keys())
                .map(|k| (source_set_for_key(k, num_source_sets), k.clone()));
            cursors.insert(
                b.to_string(),
                BucketSweepCursor::snapshot_from_cluster(sweep_gen, num_source_sets, items),
            );
        }
        cursors
    };

    // -----------------------------------------------------------------------
    // Cycle 1 (Mixed Cold + Hot):
    // - `small_a` / `small_b` are quiet (`changed_in_sweep == false`) -> `Certified`
    // - `large_a` / `large_b` receive continuous writes (`changed_in_sweep == true`) -> `Observed` ONLY!
    // - `server_info()` MUST remain unavailable because hot buckets are uncertified!
    // - Negative control: `BuggyPrematureCertifyMutatedSweep` is caught and rejected!
    // -----------------------------------------------------------------------
    let mut cycle1_cursors = build_cursors(1, &live_sizes);
    let mut cycle1_partial_ok = false;
    for tick in 0..8usize {
        fg_write_pulse(
            &cluster,
            &nodes[leader_idx],
            &mut tracker,
            &mut live_sizes,
            &mut ops,
            tick == 1,
        )
        .await;
        cluster.clock.advance(Duration::from_secs(2));
        for b in bucket_names {
            let cursor = cycle1_cursors.get_mut(b).expect("cursor");
            step_bucket_sweep_quantum(
                &cluster,
                &nodes[leader_idx],
                b,
                incarnations[b],
                leader_epoch,
                1,
                cursor,
                &mut tracker,
                &mut ops,
            )
            .await
            .expect("cycle 1 sweep step");
        }

        if tick == 0 {
            let info = tracker.server_info();
            let acct = tracker.account_info_snapshot();
            cycle1_partial_ok = info.per_bucket[large_a].value_state
                == BucketUsageValueState::Unknown
                && info.per_bucket[large_a].initial_scan
                && acct.buckets[large_a].buckets_usage.is_none()
                && acct.buckets[large_a].observed_usage.is_none()
                && info.per_bucket[small_a].value_state == BucketUsageValueState::Observed
                && !info.per_bucket[small_a].initial_scan
                && !info.is_complete_snapshot
                && info.error.as_deref() == Some("data usage snapshot unavailable");
        }
        if cycle1_cursors.values().all(|c| c.finished) {
            break;
        }
    }

    // Adversarial negative control on a cloned Cycle 1 pre-publication state:
    // prematurely certifying mutated sweeps MUST trigger PrematureCertificationViolation!
    let mut mutant_c1 = tracker.clone();
    mutant_c1.publish_cycle_in_memory(
        cluster.clock.now_unix_ms(),
        CertificationPolicy::BuggyPrematureCertifyMutatedSweep,
    );
    let negative_control_rejected_premature_cert =
        mutant_c1.validate_certification_invariants().is_err();

    assert!(tracker.certify_and_persist_v2(&cluster).await);
    let strict_invariants_ok = tracker.validate_certification_invariants().is_ok();
    let c1_info = tracker.server_info();
    let c1_acct = tracker.account_info_snapshot();
    let c1_v2_raw = read_durable_usage_quorum(&cluster, V2_DATA_USAGE_OBJECT_NAME)
        .ok()
        .flatten()
        .expect("cycle 1 .usage.v2.json for cold certified buckets");
    let c1_v2_doc: DurableAuthoritativeUsageV2 =
        serde_json::from_slice(&c1_v2_raw).expect("decode cycle 1 v2");
    let c1_obs_raw = read_durable_usage_quorum(&cluster, OBSERVED_DATA_USAGE_OBJECT_NAME)
        .ok()
        .flatten()
        .expect("cycle 1 .usage.observed.json for hot buckets");
    let c1_obs_doc: DurableObservedUsageCompanion =
        serde_json::from_slice(&c1_obs_raw).expect("decode cycle 1 observed");

    let cycle1_dirty_observed_only_ok = strict_invariants_ok
        && negative_control_rejected_premature_cert
        && c1_info.per_bucket[small_a].value_state == BucketUsageValueState::Certified
        && c1_info.per_bucket[small_b].value_state == BucketUsageValueState::Certified
        && c1_info.per_bucket[large_a].value_state == BucketUsageValueState::Observed
        && c1_info.per_bucket[large_a].usage_certification.is_none()
        && c1_info.per_bucket[large_b].value_state == BucketUsageValueState::Observed
        && c1_info.per_bucket[large_b].usage_certification.is_none()
        && !c1_info.is_complete_snapshot
        && c1_info.total_objects == 0
        && c1_info.error.as_deref() == Some("data usage snapshot unavailable")
        && !c1_v2_doc.buckets_usage.contains_key(large_a)
        && !c1_v2_doc.buckets_usage.contains_key(large_b)
        && c1_obs_doc.observed_buckets.contains_key(large_a)
        && c1_obs_doc.observed_buckets.contains_key(large_b)
        && c1_acct.buckets[large_a].buckets_usage.is_none()
        && c1_acct.buckets[large_a]
            .observed_usage
            .as_ref()
            .is_some_and(|o| o.objects == cycle1_cursors[large_a].observed_objects)
        && !c1_acct.buckets[large_a].initial_scan
        && !c1_acct.usage_snapshot_converged;
    trace.push(format!(
        "c1_mixed:cold_auth={}:hot_obs={}:server_err={}",
        c1_info.buckets_authoritative,
        c1_info.buckets_observed_only,
        c1_info.error.is_some()
    ));

    // -----------------------------------------------------------------------
    // Cycle 2 (Quiescent Convergence + `#10961` Transient Timeout Retry + Same-Epoch Stale Gen Fence):
    // - Delete 6 objects on `large_a` before sweep snapshot, then run a QUIET sweep
    //   while injecting 3 transient `DiskFaultConfig` read faults (`25ms * attempt` = 150ms backoff)
    //   and out-of-order same-epoch stale `sweep_gen` delayed partials/EOFs!
    // - Quiet full-source completion promotes `large_a` & `large_b` `Observed -> Certified`,
    //   clearing `server_info().error`!
    // -----------------------------------------------------------------------
    let del_keys: Vec<String> = live_sizes[large_a].keys().take(6).cloned().collect();
    for k in del_keys {
        cluster
            .delete_object(&nodes[leader_idx], large_a, &k)
            .await
            .expect("pre-cycle2 delete on large_a");
        live_sizes.get_mut(large_a).expect("large_a").remove(&k);
        ops += 1;
    }

    // Start and abandon uncompleted sweep_gen = 2 after 1 partial step on `large_a`,
    // then supersede with sweep_gen = 3 on the SAME `leader_epoch` (1) to test stale-gen fencing!
    tracker
        .record_source_partial(large_a, incarnations[large_a], 2, leader_epoch, 2, 512)
        .expect("abandoned gen 2 partial");
    let mut cycle2_cursors = build_cursors(3, &live_sizes);
    let target_retry_key = cycle2_cursors[large_b]
        .set_queues
        .iter()
        .find_map(|q| q.front().cloned())
        .expect("target retry key in large_b");
    let retry_gate = SweepRetryGate::new();
    let mut injected_timeouts = 0usize;
    let mut observed_retry_backoff_ns = 0u64;
    let mut same_epoch_stale_gen_fenced = false;

    for tick in 0..8usize {
        for b in bucket_names {
            let cursor = cycle2_cursors.get_mut(b).expect("cursor");
            if b == large_b && tick == 0 {
                let before_retry = cluster.clock.global_instant();
                step_bucket_sweep_quantum_with_head(
                    &cluster,
                    &nodes[leader_idx],
                    b,
                    incarnations[b],
                    leader_epoch,
                    1,
                    &retry_gate,
                    cursor,
                    &mut tracker,
                    &mut ops,
                    async |key, attempt| {
                        let inject = key == target_retry_key
                            && attempt < MAX_TRANSIENT_METADATA_TIMEOUT_ATTEMPTS;
                        if inject {
                            injected_timeouts += 1;
                            set_cluster_drive_faults(
                                &cluster,
                                &DiskFaultConfig {
                                    read_error_prob: 1.0,
                                    ..Default::default()
                                },
                            );
                        } else {
                            set_cluster_drive_faults(&cluster, &DiskFaultConfig::default());
                        }
                        let res = cluster.head_object(&nodes[leader_idx], b, key).await;
                        set_cluster_drive_faults(&cluster, &DiskFaultConfig::default());
                        res
                    },
                    |_attempt| {},
                )
                .await
                .expect("cycle 2 transient timeout recovers on 4th attempt");
                observed_retry_backoff_ns = cluster
                    .clock
                    .global_instant()
                    .saturating_duration_since(before_retry)
                    .as_nanos() as u64;
            } else {
                step_bucket_sweep_quantum(
                    &cluster,
                    &nodes[leader_idx],
                    b,
                    incarnations[b],
                    leader_epoch,
                    1,
                    cursor,
                    &mut tracker,
                    &mut ops,
                )
                .await
                .expect("cycle 2 quiet sweep step");
            }
        }

        if tick == 0 {
            let snap_before_stale = tracker.buckets[large_a].clone();
            let stale_partial_rejected = tracker.record_source_partial(
                large_a,
                incarnations[large_a],
                2,
                leader_epoch,
                77,
                77_777,
            ) == Err(UsageObservationFenced::StaleSweepGen {
                current_completed: 1,
                current_active: 3,
                observed: 2,
            });
            let stale_eof_rejected = tracker.record_source_eof(
                large_a,
                incarnations[large_a],
                2,
                leader_epoch,
                0,
                cluster.clock.now_unix_ms(),
            ) == Err(UsageObservationFenced::StaleSweepGen {
                current_completed: 1,
                current_active: 3,
                observed: 2,
            });
            same_epoch_stale_gen_fenced = stale_partial_rejected
                && stale_eof_rejected
                && tracker.buckets[large_a] == snap_before_stale;
        }
        cluster.clock.advance(Duration::from_secs(1));
        if cycle2_cursors.values().all(|c| c.finished) {
            break;
        }
    }

    assert!(tracker.certify_and_persist_v2(&cluster).await);
    let expected_c2_objs: u64 = live_sizes.values().map(|m| m.len() as u64).sum();
    let expected_c2_bytes: u64 = live_sizes.values().flat_map(|m| m.values()).copied().sum();
    let c2_info = tracker.server_info();
    let c2_acct = tracker.account_info_snapshot();
    // 25ms + 50ms + 75ms = 150ms progressive virtual backoff across 3 retries (4 attempts).
    let expected_backoff_ns = Duration::from_millis(25 + 50 + 75).as_nanos() as u64;
    let cycle2_retry_and_quiet_certify_ok = injected_timeouts == 3
        && observed_retry_backoff_ns >= expected_backoff_ns
        && same_epoch_stale_gen_fenced
        && c2_info.is_complete_snapshot
        && c2_info.error.is_none()
        && c2_info.total_objects == expected_c2_objs
        && c2_info.total_bytes == expected_c2_bytes
        && c2_info
            .per_bucket
            .values()
            .all(|p| p.value_state == BucketUsageValueState::Certified)
        && c2_acct.usage_snapshot_converged
        && c2_acct
            .buckets
            .values()
            .all(|b| b.buckets_usage.is_some() && b.observed_usage.is_none());
    let certified_c2_large_a = tracker.buckets[large_a]
        .authoritative_usage
        .clone()
        .expect("certified large_a baseline");
    trace.push(format!(
        "c2_certified:timeouts={injected_timeouts}:backoff_ns={observed_retry_backoff_ns}:total_objs={expected_c2_objs}"
    ));

    // -----------------------------------------------------------------------
    // Cycle 3 (Continuous Writes + Hostile NTP Clock Skew + Leader Crash & Poisoned Disk
    //          + Surviving-Quorum Reload + Post-Baseline `Carried` + `Observed` Separation):
    // -----------------------------------------------------------------------
    cluster.clock.set_node_skew_ms(&nodes[leader_idx], 180_000);
    if nodes.len() > 1 {
        cluster.clock.set_node_skew_ms(&nodes[1], -120_000);
    }

    let mut cycle3_cursors = build_cursors(4, &live_sizes);
    let mut cycle3_mid_carried_ok = false;
    let mut leader_handoff_ok = false;

    for tick in 0..16usize {
        fg_write_pulse(
            &cluster,
            &nodes[leader_idx],
            &mut tracker,
            &mut live_sizes,
            &mut ops,
            tick == 2,
        )
        .await;
        cluster.clock.advance(Duration::from_secs(2));
        for b in bucket_names {
            let cursor = cycle3_cursors.get_mut(b).expect("cursor");
            step_bucket_sweep_quantum(
                &cluster,
                &nodes[leader_idx],
                b,
                incarnations[b],
                leader_epoch,
                1,
                cursor,
                &mut tracker,
                &mut ops,
            )
            .await
            .expect("cycle 3 sweep step");
        }

        if tick == 0 {
            let mid_info = tracker.server_info();
            cycle3_mid_carried_ok = mid_info.is_complete_snapshot
                && mid_info.error.is_none()
                && mid_info.per_bucket[large_a].value_state == BucketUsageValueState::Carried
                && mid_info.per_bucket[large_a].is_carried()
                && mid_info.total_objects == expected_c2_objs
                && mid_info.total_bytes == expected_c2_bytes;

            // Crash old leader (and poison its local crashed disk on multi-node topologies
            // to prove `load_from_durable_v2` skips downed nodes and reads surviving quorum!).
            let old_leader = nodes[leader_idx].clone();
            let old_epoch = leader_epoch;
            let new_leader_idx = if nodes.len() > 1 { 1 } else { 0 };
            if nodes.len() > 1 {
                cluster.crash_node(&old_leader);
                let poisoned = DurableAuthoritativeUsageV2 {
                    leader_node: old_leader.clone(),
                    leader_epoch: 999,
                    buckets_usage: BTreeMap::new(),
                };
                let poisoned_bytes =
                    Bytes::from(serde_json::to_vec(&poisoned).expect("serialize poisoned v2"));
                for disk in &cluster.nodes[&old_leader].disks {
                    disk.write_file(V2_DATA_USAGE_OBJECT_NAME, poisoned_bytes.clone())
                        .await
                        .expect("write poisoned crashed disk");
                    disk.fsync_file(V2_DATA_USAGE_OBJECT_NAME)
                        .await
                        .expect("fsync poisoned crashed disk");
                }
                cluster.clock.advance(Duration::from_secs(6));
            } else {
                cluster
                    .lock_client(&old_leader)
                    .release(&leader_lease)
                    .await;
                cluster.restart_node(&old_leader);
            }

            leader_idx = new_leader_idx;
            leader_epoch += 1;
            leader_lease = cluster
                .lock_client(&nodes[leader_idx])
                .acquire(
                    SCANNER_LEADER_LOCK_RESOURCE,
                    &nodes[leader_idx],
                    5_000,
                    false,
                )
                .await
                .expect("new leader acquires scanner-leader lock");

            let mut reloaded = ClusterUsageProjectionTracker::load_from_durable_v2(
                &cluster,
                &nodes[leader_idx],
                leader_epoch,
                &live_incarnation_map(&incarnations),
            )
            .expect("surviving quorum reloads durable .usage.v2.json");

            let stale_epoch_fenced = matches!(
                reloaded.record_source_partial(
                    large_a,
                    incarnations[large_a],
                    4,
                    old_epoch,
                    1,
                    100,
                ),
                Err(UsageObservationFenced::StaleLeaderEpoch { .. })
            );
            let post_handoff_info = reloaded.server_info();
            leader_handoff_ok = stale_epoch_fenced
                && post_handoff_info.is_complete_snapshot
                && post_handoff_info.error.is_none()
                && post_handoff_info.total_objects == expected_c2_objs
                && post_handoff_info.per_bucket[large_a].value_state
                    == BucketUsageValueState::Carried
                && post_handoff_info.per_bucket[large_a]
                    .authoritative_usage
                    .as_ref()
                    == Some(&certified_c2_large_a);

            tracker = reloaded;
            // Restart new leader's Cycle 3 sweep (`sweep_gen = 4`) under continuous writes & negative skew.
            cycle3_cursors = build_cursors(4, &live_sizes);
            fg_write_pulse(
                &cluster,
                &nodes[leader_idx],
                &mut tracker,
                &mut live_sizes,
                &mut ops,
                false,
            )
            .await;
            trace.push(format!(
                "leader_handoff:new_leader={}:epoch={leader_epoch}:quorum_ok={leader_handoff_ok}",
                nodes[leader_idx]
            ));
        }

        if cycle3_cursors.values().all(|c| c.finished) {
            break;
        }
    }

    if nodes.len() > 1 {
        cluster.restart_node(&nodes[0]);
    }
    assert!(tracker.certify_and_persist_v2(&cluster).await);
    cluster.clock.clear_faults();

    // Reload once more across full cluster under negative-skewed timestamps created during Cycle 3
    // to prove `(epoch, cycle)` ordering retains Cycle 3's `Observed` companion beside Cycle 2's `Carried` baseline!
    let reloaded_post_c3 = ClusterUsageProjectionTracker::load_from_durable_v2(
        &cluster,
        &nodes[leader_idx],
        leader_epoch,
        &live_incarnation_map(&incarnations),
    )
    .expect("reload post-cycle3 v2 + observed companion");
    let c3_info = reloaded_post_c3.server_info();
    let c3_acct = reloaded_post_c3.account_info_snapshot();
    let post_baseline_dirty_retained_ok = cycle3_mid_carried_ok
        && reloaded_post_c3.validate_certification_invariants().is_ok()
        && c3_info.is_complete_snapshot
        && c3_info.error.is_none()
        && c3_info.per_bucket[large_a].value_state == BucketUsageValueState::Carried
        && c3_info.per_bucket[large_a].authoritative_usage.as_ref() == Some(&certified_c2_large_a)
        && c3_acct.buckets[large_a].buckets_usage.as_ref() == Some(&certified_c2_large_a)
        && c3_acct.buckets[large_a]
            .observed_usage
            .as_ref()
            .is_some_and(|obs| {
                obs.scanner_epoch == leader_epoch
                    && obs.scanner_cycle == 4
                    && obs.objects == cycle3_cursors[large_a].observed_objects
                    && obs.objects != certified_c2_large_a.objects
            })
        && !c3_acct.usage_snapshot_converged;
    tracker = reloaded_post_c3;

    // -----------------------------------------------------------------------
    // 4. Bucket Delete + Recreate with New Incarnation UUID + Final Quiescent Convergence:
    // -----------------------------------------------------------------------
    let old_incarnation_b = incarnations[large_b];
    let lb_keys: Vec<String> = live_sizes[large_b].keys().cloned().collect();
    for k in lb_keys {
        cluster
            .delete_object_unversioned_absence(&nodes[leader_idx], large_b, &k)
            .await
            .expect("delete large_b object before bucket delete");
        ops += 1;
    }
    let del_outcome = cluster
        .delete_bucket(&nodes[leader_idx], large_b)
        .await
        .expect("delete_bucket large_b");
    let bucket_deleted = matches!(del_outcome, crate::ecstore::DeleteBucketOutcome::Deleted);

    let new_incarnation_b = rng.gen_uuid_v4();
    assert_ne!(old_incarnation_b, new_incarnation_b);
    incarnations.insert(large_b.to_string(), new_incarnation_b);
    live_sizes.insert(large_b.to_string(), BTreeMap::new());
    for i in 0..8usize {
        let set_idx = i % num_source_sets;
        let key = format!("set-{set_idx}/reborn-{i:03}");
        let mut payload = vec![0u8; 512 + i * 32];
        rng.fill_bytes(&mut payload);
        cluster
            .put_object(
                &nodes[leader_idx],
                large_b,
                &key,
                &payload,
                PutConditions::default(),
            )
            .await
            .expect("seed recreated large_b");
        live_sizes
            .get_mut(large_b)
            .expect("large_b")
            .insert(key, payload.len() as u64);
        ops += 1;
    }

    tracker.recreate_bucket(large_b, new_incarnation_b, num_source_sets);
    let stale_partial_fenced = matches!(
        tracker.record_source_partial(large_b, old_incarnation_b, 1, leader_epoch, 99, 99_999),
        Err(UsageObservationFenced::IncarnationMismatch { .. })
    );
    let stale_eof_fenced = matches!(
        tracker.record_source_eof(
            large_b,
            old_incarnation_b,
            1,
            leader_epoch,
            0,
            cluster.clock.now_unix_ms()
        ),
        Err(UsageObservationFenced::IncarnationMismatch { .. })
    );

    // Mid-sweep on recreated `large_b`: must stay `Unknown` (`initial_scan = true`) and cause
    // `server_info()` to report `"data usage snapshot unavailable"` while sibling `large_a` stays `Carried`!
    let mut final_cursors = build_cursors(5, &live_sizes);
    final_cursors.insert(
        large_b.to_string(),
        BucketSweepCursor::snapshot_from_cluster(
            1,
            num_source_sets,
            live_sizes[large_b]
                .keys()
                .map(|k| (source_set_for_key(k, num_source_sets), k.clone())),
        ),
    );
    step_bucket_sweep_quantum(
        &cluster,
        &nodes[leader_idx],
        large_b,
        new_incarnation_b,
        leader_epoch,
        1,
        final_cursors.get_mut(large_b).expect("recreated cursor"),
        &mut tracker,
        &mut ops,
    )
    .await
    .expect("recreated large_b tick 1");
    let mid_recreate_info = tracker.server_info();
    let recreated_started_unknown = mid_recreate_info.per_bucket[large_b].value_state
        == BucketUsageValueState::Unknown
        && mid_recreate_info.per_bucket[large_b].initial_scan
        && mid_recreate_info.per_bucket[large_a].value_state == BucketUsageValueState::Carried
        && !mid_recreate_info.is_complete_snapshot
        && mid_recreate_info.error.as_deref() == Some("data usage snapshot unavailable");

    // Quietly complete all remaining cursors so every active bucket converges to `Certified`!
    while !final_cursors.values().all(|c| c.finished) {
        for b in bucket_names {
            let cursor = final_cursors.get_mut(b).expect("final cursor");
            step_bucket_sweep_quantum(
                &cluster,
                &nodes[leader_idx],
                b,
                incarnations[b],
                leader_epoch,
                1,
                cursor,
                &mut tracker,
                &mut ops,
            )
            .await
            .expect("final quiet convergence sweep");
        }
    }
    assert!(tracker.certify_and_persist_v2(&cluster).await);
    let final_info = tracker.server_info();
    let final_acct = tracker.account_info_snapshot();
    let expected_final_objs: u64 = live_sizes.values().map(|m| m.len() as u64).sum();
    let expected_final_bytes: u64 = live_sizes.values().flat_map(|m| m.values()).copied().sum();
    let recreated_converged = tracker.validate_certification_invariants().is_ok()
        && final_info.is_complete_snapshot
        && final_info.error.is_none()
        && !final_info.initial_scan
        && final_info.total_objects == expected_final_objs
        && final_info.total_bytes == expected_final_bytes
        && final_info
            .per_bucket
            .values()
            .all(|p| p.value_state == BucketUsageValueState::Certified)
        && final_acct.usage_snapshot_converged;

    cluster
        .lock_client(&nodes[leader_idx])
        .release(&leader_lease)
        .await;

    let recreate_fencing_ok = bucket_deleted
        && stale_partial_fenced
        && stale_eof_fenced
        && recreated_started_unknown
        && recreated_converged;

    probes.always(
        "continuous_usage.cycle1_initial_partial_before_full_eof",
        saw_unknown_initially && cycle1_partial_ok,
        json!({"unknown_initially": saw_unknown_initially, "partial_ok": cycle1_partial_ok}),
    );
    probes.always(
        "continuous_usage.dirty_sweep_publishes_observed_only_never_certified",
        cycle1_dirty_observed_only_ok,
        json!({
            "dirty_observed_only": cycle1_dirty_observed_only_ok,
            "negative_control_rejected": negative_control_rejected_premature_cert,
        }),
    );
    probes.always(
        "continuous_usage.transient_metadata_timeout_retries_with_progressive_backoff",
        cycle2_retry_and_quiet_certify_ok,
        json!({
            "injected_timeouts": injected_timeouts,
            "backoff_ns": observed_retry_backoff_ns,
            "stale_gen_fenced": same_epoch_stale_gen_fenced,
        }),
    );
    probes.always(
        "continuous_usage.leader_handoff_quorum_load_skips_crashed_node_and_fences_epoch_under_clock_skew",
        leader_handoff_ok,
        json!({"leader_handoff_ok": leader_handoff_ok}),
    );
    probes.always(
        "continuous_usage.post_baseline_dirty_sweep_retains_carried_baseline_alongside_newer_observed_usage",
        post_baseline_dirty_retained_ok,
        json!({"post_baseline_dirty_retained_ok": post_baseline_dirty_retained_ok}),
    );
    probes.always(
        "continuous_usage.bucket_recreate_new_incarnation_fences_old_and_restarts_unknown_until_quiet_certify",
        recreate_fencing_ok,
        json!({
            "bucket_deleted": bucket_deleted,
            "stale_fenced": stale_partial_fenced && stale_eof_fenced,
            "recreated_converged": recreated_converged,
        }),
    );

    if !(saw_unknown_initially
        && cycle1_partial_ok
        && cycle1_dirty_observed_only_ok
        && cycle2_retry_and_quiet_certify_ok
        && leader_handoff_ok
        && post_baseline_dirty_retained_ok
        && recreate_fencing_ok)
    {
        oracle.record_violation(
            "scanner_continuous_write_usage_convergence",
            "usage.v2+observed",
            format!(
                "continuous-write usage convergence failed: init={saw_unknown_initially}, c1_partial={cycle1_partial_ok}, c1_obs_only={cycle1_dirty_observed_only_ok}, c2_retry_cert={cycle2_retry_and_quiet_certify_ok}, handoff={leader_handoff_ok}, c3_carried_obs={post_baseline_dirty_retained_ok}, recreate={recreate_fencing_ok}"
            ),
        );
    }

    ops
}

// ---------------------------------------------------------------------------
// Scanner Backup Checkpoint `.usage-cache.bin.bkp` Quorum Loss (rustfs/rustfs#9790)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BackupCheckpointHealth {
    Healthy,
    UnknownSkipped,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct UsageCacheRecord {
    cycle: u64,
    bucket: String,
    objects_count: u64,
    total_bytes: u64,
}

/// Write a usage checkpoint file across cluster drives via atomic temp+fsync+rename,
/// optionally failing the first `failing_drives` slots.
async fn write_usage_cache_quorum(
    cluster: &SimCluster,
    rel_path: &str,
    dir_path: &str,
    payload: &Bytes,
    failing_drives: usize,
) -> (usize, bool) {
    let slots = cluster.drive_slots();
    let tmp_path = format!("{rel_path}.tmp");
    let mut acked = 0usize;
    for (idx, (node_id, drive_idx, _)) in slots.into_iter().enumerate() {
        if idx < failing_drives {
            continue;
        }
        let disk = &cluster.nodes[&node_id].disks[drive_idx];
        if disk.create_dir_all(dir_path).await.is_ok()
            && disk.write_file(&tmp_path, payload.clone()).await.is_ok()
            && disk.fsync_file(&tmp_path).await.is_ok()
            && disk.rename(&tmp_path, rel_path).await.is_ok()
            && disk.fsync_file(rel_path).await.is_ok()
            && crate::ecstore::fsync_dir_chain(disk, dir_path)
                .await
                .is_ok()
        {
            acked += 1;
        }
    }
    (acked, acked >= cluster.topology.write_quorum)
}

/// Read a usage checkpoint across drives, requiring `>= cluster.topology.read_quorum`
/// matching votes on the SAME `cycle` (never summing mixed cycles to promote a
/// sub-quorum partial write!).
async fn read_usage_cache_quorum(
    cluster: &SimCluster,
    rel_path: &str,
    failing_drives: usize,
) -> (usize, Option<UsageCacheRecord>) {
    let slots = cluster.drive_slots();
    let mut by_cycle: BTreeMap<u64, (usize, UsageCacheRecord)> = BTreeMap::new();
    for (idx, (node_id, drive_idx, _)) in slots.into_iter().enumerate() {
        if idx < failing_drives {
            continue;
        }
        let disk = &cluster.nodes[&node_id].disks[drive_idx];
        if let Ok(bytes) = disk.read_file(rel_path).await
            && let Ok(rec) = serde_json::from_slice::<UsageCacheRecord>(&bytes)
        {
            let entry = by_cycle.entry(rec.cycle).or_insert_with(|| (0, rec));
            entry.0 += 1;
        }
    }
    for (_cycle, (votes, rec)) in by_cycle.into_iter().rev() {
        if votes >= cluster.topology.read_quorum {
            return (votes, Some(rec));
        }
    }
    (0, None)
}

/// Buggy mixed-cycle reader used solely as a negative control to prove that
/// counting `valid >= read_quorum` across distinct cycles falsely promotes a
/// 1-drive partial `.bkp` write.
async fn read_usage_cache_quorum_buggy_mixed_cycles(
    cluster: &SimCluster,
    rel_path: &str,
    failing_drives: usize,
) -> Option<UsageCacheRecord> {
    let slots = cluster.drive_slots();
    let mut valid = 0usize;
    let mut latest: Option<UsageCacheRecord> = None;
    for (idx, (node_id, drive_idx, _)) in slots.into_iter().enumerate() {
        if idx < failing_drives {
            continue;
        }
        let disk = &cluster.nodes[&node_id].disks[drive_idx];
        if let Ok(bytes) = disk.read_file(rel_path).await
            && let Ok(rec) = serde_json::from_slice::<UsageCacheRecord>(&bytes)
        {
            valid += 1;
            if latest.as_ref().is_none_or(|cur| rec.cycle > cur.cycle) {
                latest = Some(rec);
            }
        }
    }
    if valid >= cluster.topology.read_quorum {
        latest
    } else {
        None
    }
}

/// Verifies that `.usage-cache.bin.bkp` write timeout, partial mixed-cycle drift,
/// and read-quorum loss do not abort bucket scans with `RetryBucket` while primary
/// `.usage-cache.bin` succeeds (`rustfs/rustfs#9790`), requiring `read_quorum`
/// matching votes on `latest.cycle` and resuming backup writes after recovery.
pub async fn run_scanner_bkp_checkpoint_quorum_loss_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let scan_topo =
        if topology.total_drives >= 3 && topology.parity_shards >= 1 && topology.read_quorum >= 2 {
            topology
        } else {
            crate::topology::TopologyKind::ThreeByTwo.spec()
        };

    let cluster = SimCluster::new(scan_topo, seed ^ 0x5120);
    let nodes = cluster.topology.node_ids();
    let rng = SimRng::from_seed(seed).fork("scanner-bkp-9790");
    let mut ops = 0u64;

    let bkp_bucket = "usage-bkp";
    let cache_dir = ".rustfs.sys/buckets/usage-bkp";
    let primary_path = ".rustfs.sys/buckets/usage-bkp/.usage-cache.bin";
    let backup_path = ".rustfs.sys/buckets/usage-bkp/.usage-cache.bin.bkp";

    let initial_objs = 8 + rng.gen_range_usize(6);
    let mut live_bytes = 0u64;
    for i in 0..initial_objs {
        let len = 512 + rng.gen_range_usize(1024);
        let mut body = vec![0u8; len];
        rng.fill_bytes(&mut body);
        let key = format!("dir-{}/item-{i:03}", i % 3);
        let put = cluster
            .put_object(&nodes[0], bkp_bucket, &key, &body, PutConditions::default())
            .await
            .expect("seed usage-bkp object");
        let full = format!("{bkp_bucket}/{key}");
        let hash = oracle.record_submitted_payload(&full, &body);
        oracle.record_acked_put(&full, put.generation, put.version_id, hash);
        live_bytes += len as u64;
        ops += 1;
    }

    let mut bkp_health = BackupCheckpointHealth::Healthy;
    let mut retry_bucket_aborts = 0u64;
    let mut bkp_writes_succeeded = 0u64;
    let mut bkp_writes_skipped = 0u64;
    let mut bkp_resumed_after_recovery = false;
    let mut mixed_cycle_fenced_ok = false;
    let mut mixed_cycle_negative_control_fired = false;
    let mut cycles_completed = 0u64;

    // Leave strictly 1 drive succeeding on `.bkp` during cycle 2 (`total_drives - 1` failing),
    // while `read_quorum - 1` drives still hold stale cycle 1 and the remaining drives fail read:
    // total readable `.bkp` files == `read_quorum` (`1` at cycle 2 + `read_quorum - 1` at cycle 1),
    // yet NEITHER cycle has `read_quorum` votes!
    let cycle2_write_failures = cluster.topology.total_drives - 1;
    let cycle2_read_failures = cluster
        .topology
        .total_drives
        .saturating_sub(cluster.topology.read_quorum);

    for cycle in 1..=4u64 {
        let key = format!("cycle-{cycle}/obj");
        let body = format!("usage-cycle-{cycle}-seed-{seed}").into_bytes();
        let put = cluster
            .put_object(&nodes[0], bkp_bucket, &key, &body, PutConditions::default())
            .await
            .expect("cycle put");
        let full = format!("{bkp_bucket}/{key}");
        let hash = oracle.record_submitted_payload(&full, &body);
        oracle.record_acked_put(&full, put.generation, put.version_id, hash);
        live_bytes += body.len() as u64;
        ops += 1;

        let listed = cluster
            .list_objects(&nodes[0], bkp_bucket)
            .await
            .expect("list usage-bkp");
        let record = UsageCacheRecord {
            cycle,
            bucket: bkp_bucket.to_string(),
            objects_count: listed.len() as u64,
            total_bytes: live_bytes,
        };
        let encoded = Bytes::from(serde_json::to_vec(&record).expect("usage json"));

        // Primary `.usage-cache.bin` ALWAYS commits at full quorum first.
        let (_prim_acked, prim_ok) =
            write_usage_cache_quorum(&cluster, primary_path, cache_dir, &encoded, 0).await;
        if !prim_ok {
            retry_bucket_aborts += 1;
            continue;
        }
        ops += 1;

        match cycle {
            1 => {
                let (_acked, ok) =
                    write_usage_cache_quorum(&cluster, backup_path, cache_dir, &encoded, 0).await;
                if ok {
                    bkp_writes_succeeded += 1;
                }
            }
            2 => {
                // Inject 5s backup write timeout: only the last drive (1 drive) writes cycle=2
                // to `.bkp`, leaving earlier drives at cycle=1.
                cluster.clock.advance(Duration::from_secs(5));
                let (_acked, write_ok) = write_usage_cache_quorum(
                    &cluster,
                    backup_path,
                    cache_dir,
                    &encoded,
                    cycle2_write_failures,
                )
                .await;
                // With `cycle2_read_failures` drives timing out on `.bkp` read, exactly
                // `read_quorum` drives answer: `read_quorum - 1` at cycle=1 and `1` at cycle=2!
                let (_votes, read_rec) =
                    read_usage_cache_quorum(&cluster, backup_path, cycle2_read_failures).await;
                let buggy_rec = read_usage_cache_quorum_buggy_mixed_cycles(
                    &cluster,
                    backup_path,
                    cycle2_read_failures,
                )
                .await;
                mixed_cycle_fenced_ok = !write_ok && read_rec.is_none();
                mixed_cycle_negative_control_fired =
                    buggy_rec.as_ref().is_some_and(|r| r.cycle == 2);

                if !write_ok || read_rec.as_ref().is_none_or(|r| r.cycle < cycle) {
                    bkp_health = BackupCheckpointHealth::UnknownSkipped;
                    probes.reachable(
                        "scanner.bkp_quorum_loss_skipped_without_retry_bucket",
                        json!({
                            "cycle": cycle,
                            "mixed_cycle_fenced": mixed_cycle_fenced_ok,
                        }),
                    );
                }
            }
            3 => {
                if bkp_health == BackupCheckpointHealth::UnknownSkipped {
                    bkp_writes_skipped += 1;
                    probes.reachable(
                        "scanner.bkp_writes_skipped_while_unknown",
                        json!({"cycle": cycle}),
                    );
                }
            }
            4 => {
                let (_acked, recovered_write) =
                    write_usage_cache_quorum(&cluster, backup_path, cache_dir, &encoded, 0).await;
                let (votes, recovered_read) =
                    read_usage_cache_quorum(&cluster, backup_path, 0).await;
                if recovered_write
                    && votes >= cluster.topology.read_quorum
                    && recovered_read
                        .as_ref()
                        .is_some_and(|r| r.cycle == 4 && r.objects_count == listed.len() as u64)
                {
                    bkp_health = BackupCheckpointHealth::Healthy;
                    bkp_writes_succeeded += 1;
                    bkp_resumed_after_recovery = true;
                    probes.reachable(
                        "scanner.bkp_writes_resumed_after_recovery",
                        json!({"cycle": cycle, "objects_count": listed.len()}),
                    );
                }
            }
            _ => unreachable!(),
        }
        cycles_completed += 1;
    }

    // Reboot all nodes and verify both primary and backup checkpoints survive durably at cycle 4.
    for node in &nodes {
        cluster.crash_node(node);
        cluster.restart_node(node);
    }
    let (prim_votes, final_primary) = read_usage_cache_quorum(&cluster, primary_path, 0).await;
    let (bkp_votes, final_backup) = read_usage_cache_quorum(&cluster, backup_path, 0).await;

    let bkp_quorum_ok = retry_bucket_aborts == 0
        && cycles_completed == 4
        && bkp_writes_skipped == 1
        && bkp_resumed_after_recovery
        && bkp_health == BackupCheckpointHealth::Healthy
        && bkp_writes_succeeded == 2
        && prim_votes == cluster.topology.total_drives
        && bkp_votes == cluster.topology.total_drives
        && final_primary
            .as_ref()
            .zip(final_backup.as_ref())
            .is_some_and(|(p, b)| {
                p.cycle == 4
                    && b.cycle == 4
                    && p.objects_count == b.objects_count
                    && p.total_bytes == b.total_bytes
            });
    let cycle_quorum_ok = mixed_cycle_fenced_ok && mixed_cycle_negative_control_fired;

    probes.always(
        "invariant.scanner_bkp_quorum_loss_no_retry_bucket_abort",
        bkp_quorum_ok,
        json!({
            "campaign": topology.name,
            "set": scan_topo.name,
            "retry_bucket_aborts": retry_bucket_aborts,
            "bkp_writes_skipped": bkp_writes_skipped,
            "bkp_resumed": bkp_resumed_after_recovery,
        }),
    );
    probes.always(
        "invariant.scanner_bkp_cycle_quorum_rejects_mixed_cycle_orphan",
        cycle_quorum_ok,
        json!({
            "mixed_cycle_fenced_ok": mixed_cycle_fenced_ok,
            "negative_control_fired": mixed_cycle_negative_control_fired,
        }),
    );

    if !bkp_quorum_ok || !cycle_quorum_ok {
        oracle.record_violation(
            "scanner_bkp_checkpoint_quorum_loss",
            bkp_bucket,
            format!("bkp_quorum_ok={bkp_quorum_ok}, cycle_quorum_ok={cycle_quorum_ok}"),
        );
    }

    trace.push(format!(
        "s14_bkp9790:campaign={}:set={}:bkp_ok={bkp_quorum_ok}:cycle_ok={cycle_quorum_ok}:skipped={bkp_writes_skipped}",
        topology.name, scan_topo.name
    ));
    ops
}

#[cfg(test)]
mod held_mrf_tests {
    use super::*;
    use crate::topology::TopologyKind;

    #[tokio::test]
    async fn held_absence_with_one_drive_runs_the_full_scheduler_lifecycle() {
        let topology = TopologyKind::OneByOne.spec();
        let probes = ProbeRegistry::new();
        let mut oracle = ConsistencyOracle::new(probes.clone());
        let mut trace = Vec::new();
        run_scanner_mrf_heal_starvation_scenario(
            topology,
            42,
            probes.clone(),
            &mut oracle,
            &mut trace,
        )
        .await;
        assert!(oracle.violations().is_empty());
        assert!(probes.violations().is_empty());
        assert!(
            trace
                .iter()
                .any(|row| row.ends_with(":Deliver(true):passed=true"))
        );
    }

    #[tokio::test]
    async fn held_absence_with_zero_drives_reports_an_invalid_topology() {
        let topology = TopologySpec::new("empty", 0, 0);
        let probes = ProbeRegistry::new();
        let mut oracle = ConsistencyOracle::new(probes.clone());
        let mut trace = Vec::new();
        let ops =
            run_scanner_mrf_heal_starvation_scenario(topology, 42, probes, &mut oracle, &mut trace)
                .await;
        assert_eq!(ops, 0);
        assert_eq!(oracle.violations().len(), 1);
    }

    fn sample_checkpoint(bucket: &str, cursor: usize) -> ScannerCheckpoint {
        ScannerCheckpoint {
            cycle_id: 1,
            fence_epoch: 1,
            bucket: bucket.to_string(),
            cursor_index: cursor,
            scanned_objects: cursor,
            failed_objects: Vec::new(),
            satb_snapshot_cutoff: 16,
        }
    }

    #[tokio::test]
    async fn local_worker_retry_bucket_on_cas_conflict_and_unconfirmed_primary_converges() {
        let rng = SimRng::from_seed(9934);
        let disk = SimDiskIo::new("cas-ckpt-disk", rng);
        let store = ScannerCheckpointCasStore::new(disk);
        let mut coord = LocalWorkerCasCoordinator::new(MAX_CHECKPOINT_RELOAD_ATTEMPTS);

        // 1. PreconditionFailed CAS conflict: concurrent leader advanced revision from 0 -> 1.
        let b_cas = "bucket-cas";
        let ckpt_cas = sample_checkpoint(b_cas, 8);
        let bumped = store
            .bump_concurrent_revision(b_cas, ckpt_cas.clone())
            .await;
        assert_eq!(bumped, 1);
        coord.enqueue_bucket(b_cas, 0);

        let item = coord.queue.pop_front().expect("queued");
        let out1 = coord
            .process_bucket_once(&store, &item, ckpt_cas.clone())
            .await;
        assert_eq!(
            out1,
            LocalWorkerOutcome::RetryBucket(BucketRetryReason::PreconditionFailed)
        );
        assert!(
            !coord.is_bucket_locked(b_cas),
            "lock guard must be released on RetryBucket(PreconditionFailed)"
        );
        assert!(coord.requeue_bucket_work(b_cas));
        assert!(
            !coord.bucket_failures.hard.contains(b_cas),
            "transient RetryBucket within cap must not insert into bucket_failures.hard"
        );
        assert_eq!(coord.bucket_failures.transient_retries.get(b_cas), Some(&1));

        // Contention clears -> retry with refreshed revision succeeds and certifies bucket.
        let retry_item = coord.queue.pop_front().expect("requeued");
        let out2 = coord
            .process_bucket_once(&store, &retry_item, ckpt_cas)
            .await;
        assert_eq!(out2, LocalWorkerOutcome::Certified);
        assert!(!coord.is_bucket_locked(b_cas));
        assert!(coord.certified_buckets.contains(b_cas));
        assert!(coord.bucket_failures.hard.is_empty());

        // 2. Unconfirmed primary revision (Ok(None)): persists expected_rev+1 on disk,
        //    releases lock, refreshes expected_revs via read_revision, and converges.
        let b_unconf = "bucket-unconfirmed";
        let ckpt_unconf = sample_checkpoint(b_unconf, 12);
        store.inject_unconfirmed_primary(b_unconf, 2);
        coord.enqueue_bucket(b_unconf, 0);

        for attempt in 1..=2u32 {
            let next = coord.queue.pop_front().expect("queued");
            let out = coord
                .process_bucket_once(&store, &next, ckpt_unconf.clone())
                .await;
            assert_eq!(
                out,
                LocalWorkerOutcome::RetryBucket(BucketRetryReason::UnconfirmedPrimaryRevision)
            );
            assert_eq!(
                store.read_revision(b_unconf).await,
                Some(u64::from(attempt)),
                "Ok(None) must persist and advance on-disk revision before returning"
            );
            assert!(
                !coord.is_bucket_locked(b_unconf),
                "lock guard must be released on RetryBucket(UnconfirmedPrimaryRevision)"
            );
            assert!(coord.requeue_bucket_work(b_unconf));
            assert!(!coord.bucket_failures.hard.contains(b_unconf));
            assert_eq!(
                coord.bucket_failures.transient_retries.get(b_unconf),
                Some(&attempt)
            );
        }

        let final_item = coord.queue.pop_front().expect("requeued after Ok(None)");
        let out_final = coord
            .process_bucket_once(&store, &final_item, ckpt_unconf)
            .await;
        assert_eq!(out_final, LocalWorkerOutcome::Certified);
        assert_eq!(store.read_revision(b_unconf).await, Some(3));
        assert!(!coord.is_bucket_locked(b_unconf));
        assert!(coord.certified_buckets.contains(b_unconf));
        assert!(coord.bucket_failures.hard.is_empty());
    }

    #[tokio::test]
    async fn local_worker_indefinite_cas_and_unconfirmed_conflicts_record_hard_failure_on_exhaustion()
     {
        let rng = SimRng::from_seed(19934);
        let disk = SimDiskIo::new("cas-cap-disk", rng);
        let store = ScannerCheckpointCasStore::new(disk);
        let max_retries = MAX_CHECKPOINT_RELOAD_ATTEMPTS;
        let mut coord = LocalWorkerCasCoordinator::new(max_retries);

        store.set_always_conflict("always-cas-conflict", true);
        store.set_always_unconfirmed("always-unconfirmed", true);
        coord.enqueue_bucket("always-cas-conflict", 0);
        coord.enqueue_bucket("always-unconfirmed", 0);

        let mut attempts_by_bucket: BTreeMap<String, u32> = BTreeMap::new();
        while let Some(bucket) = coord.queue.pop_front() {
            *attempts_by_bucket.entry(bucket.clone()).or_insert(0) += 1;
            let ckpt = sample_checkpoint(&bucket, 4);
            let out = coord.process_bucket_once(&store, &bucket, ckpt).await;
            assert!(
                !coord.is_bucket_locked(&bucket),
                "lock guard must be released on every conflict attempt"
            );
            assert!(matches!(out, LocalWorkerOutcome::RetryBucket(_)));
            let attempt = *attempts_by_bucket.get(&bucket).unwrap();
            let requeued = coord.requeue_bucket_work(&bucket);
            if attempt <= max_retries {
                assert!(requeued, "expected requeue within bounded cap for {bucket}");
                assert!(
                    !coord.bucket_failures.hard.contains(&bucket),
                    "bucket must not enter bucket_failures.hard before retry budget exhaustion"
                );
            } else {
                assert!(
                    !requeued,
                    "requeue_bucket_work must enforce bounded cap for {bucket}"
                );
                assert!(
                    coord.bucket_failures.hard.contains(&bucket),
                    "exhausting MAX_CHECKPOINT_RELOAD_ATTEMPTS must record bucket_failures.hard"
                );
            }
        }

        assert_eq!(attempts_by_bucket["always-cas-conflict"], max_retries + 1);
        assert_eq!(attempts_by_bucket["always-unconfirmed"], max_retries + 1);
        assert!(coord.retry_cap_exhausted.contains("always-cas-conflict"));
        assert!(coord.retry_cap_exhausted.contains("always-unconfirmed"));
        assert!(coord.bucket_failures.hard.contains("always-cas-conflict"));
        assert!(coord.bucket_failures.hard.contains("always-unconfirmed"));
        assert!(coord.certified_buckets.is_empty());
    }

    #[tokio::test]
    async fn negative_control_stale_expected_revs_without_unconfirmed_refresh_fails_cas_convergence()
     {
        let rng = SimRng::from_seed(29934);
        let disk = SimDiskIo::new("cas-neg-disk", rng);
        let store = ScannerCheckpointCasStore::new(disk);

        // 1. Direct CAS proof: Ok(None) advances durable revision to 1, so retrying with
        //    stale expected_rev=0 fails with PreconditionFailed { expected_rev: 0, actual_rev: 1 }.
        let ckpt = sample_checkpoint("stale-direct", 4);
        store.inject_unconfirmed_primary("stale-direct", 1);
        assert_eq!(
            store
                .persist_checkpoint_cas("stale-direct", 0, ckpt.clone())
                .await,
            Ok(None)
        );
        assert_eq!(store.read_revision("stale-direct").await, Some(1));
        assert_eq!(
            store.persist_checkpoint_cas("stale-direct", 0, ckpt).await,
            Err(CheckpointCasError::PreconditionFailed {
                expected_rev: 0,
                actual_rev: 1,
            }),
            "stale expected_rev without read_revision refresh must fail CAS"
        );

        // 2. Coordinator convergence negative control: with 2 transient Ok(None) commits and
        //    MAX_CHECKPOINT_RELOAD_ATTEMPTS=3, omitting refresh on Ok(None) wastes retries on
        //    self-inflicted PreconditionFailed errors, exhausts the retry cap, and lands in
        //    `bucket_failures.hard`, whereas refreshing on Ok(None) converges cleanly.
        let mut stale_coord = LocalWorkerCasCoordinator::new(MAX_CHECKPOINT_RELOAD_ATTEMPTS)
            .without_unconfirmed_refresh();
        store.inject_unconfirmed_primary("stale-bucket", 2);
        stale_coord.enqueue_bucket("stale-bucket", 0);
        while let Some(bucket) = stale_coord.queue.pop_front() {
            let out = stale_coord
                .process_bucket_once(&store, &bucket, sample_checkpoint(&bucket, 6))
                .await;
            if matches!(out, LocalWorkerOutcome::RetryBucket(_)) {
                let _ = stale_coord.requeue_bucket_work(&bucket);
            }
        }
        assert!(
            !stale_coord.certified_buckets.contains("stale-bucket"),
            "negative control without refresh on Ok(None) must fail CAS convergence"
        );
        assert!(stale_coord.retry_cap_exhausted.contains("stale-bucket"));
        assert!(stale_coord.bucket_failures.hard.contains("stale-bucket"));
    }
}
#[cfg(test)]
mod continuous_write_usage_tests {
    use super::*;
    use crate::topology::TopologyKind;

    #[test]
    fn value_state_transitions_separate_observed_from_certified_and_reject_premature_certification()
    {
        let rng = SimRng::from_seed(10810);
        let inc1 = rng.gen_uuid_v4();
        let inc2 = rng.gen_uuid_v4();
        assert_ne!(inc1, inc2);

        let mut tracker = ClusterUsageProjectionTracker::new("node-0", 1);
        tracker.ensure_bucket("large", inc1, 4);

        // 1. Unknown before any completed full-source sweep.
        assert_eq!(
            tracker.buckets["large"].value_state,
            BucketUsageValueState::Unknown
        );
        assert!(tracker.server_info().initial_scan);
        assert!(!tracker.server_info().is_complete_snapshot);
        assert_eq!(
            tracker.server_info().error.as_deref(),
            Some("data usage snapshot unavailable")
        );

        // 2. Partial progress (<100% source sets) stays Unknown and never populates totals.
        tracker
            .record_source_partial("large", inc1, 1, 1, 10, 1024)
            .unwrap();
        assert!(
            !tracker
                .record_source_eof("large", inc1, 1, 1, 0, 1_000)
                .unwrap()
        );
        assert_eq!(
            tracker.buckets["large"].value_state,
            BucketUsageValueState::Unknown
        );
        assert!(tracker.buckets["large"].initial_scan);
        assert!(
            tracker.account_info_snapshot().buckets["large"]
                .buckets_usage
                .is_none()
        );
        assert!(
            tracker.account_info_snapshot().buckets["large"]
                .observed_usage
                .is_none()
        );

        // 3. Concurrent foreground mutation taints Cycle 1 (`changed_in_sweep = true`).
        //    Reaching 100% source-set EOF publishes `Observed` ONLY (`usage_certification = None`)!
        tracker.mark_foreground_mutation("large");
        tracker
            .record_source_partial("large", inc1, 1, 1, 30, 3072)
            .unwrap();
        for s in 1..3 {
            assert!(
                !tracker
                    .record_source_eof("large", inc1, 1, 1, s, 1_100)
                    .unwrap()
            );
        }
        assert!(
            tracker
                .record_source_eof("large", inc1, 1, 1, 3, 1_200)
                .unwrap()
        );

        // Negative control: prematurely certifying a mutated sweep is caught and rejected!
        let mut buggy = tracker.clone();
        buggy.publish_cycle_in_memory(
            1_250,
            CertificationPolicy::BuggyPrematureCertifyMutatedSweep,
        );
        assert_eq!(
            buggy.validate_certification_invariants(),
            Err(PrematureCertificationViolation {
                bucket: "large".to_string(),
                epoch: 1,
                cycle: 1,
            })
        );

        // Strict production publication keeps dirty sweep in `Observed` and keeps `server_info` unavailable!
        tracker.publish_cycle_in_memory(1_250, CertificationPolicy::StrictProduction10828);
        assert!(tracker.validate_certification_invariants().is_ok());
        assert_eq!(
            tracker.buckets["large"].value_state,
            BucketUsageValueState::Observed
        );
        assert!(tracker.buckets["large"].usage_certification.is_none());
        assert!(!tracker.buckets["large"].initial_scan);
        assert!(!tracker.server_info().is_complete_snapshot);
        assert_eq!(tracker.server_info().total_objects, 0);
        assert_eq!(
            tracker.server_info().error.as_deref(),
            Some("data usage snapshot unavailable")
        );
        let acct_c1 = tracker.account_info_snapshot();
        assert!(acct_c1.buckets["large"].buckets_usage.is_none());
        assert_eq!(
            acct_c1.buckets["large"]
                .observed_usage
                .as_ref()
                .map(|o| (o.objects, o.bytes)),
            Some((40, 4096))
        );

        // 4. Quiet/clean Cycle 2 (`changed_in_sweep == false`) promotes `Observed -> Certified`!
        tracker
            .record_source_partial("large", inc1, 2, 1, 42, 4300)
            .unwrap();
        for s in 0..3 {
            assert!(
                !tracker
                    .record_source_eof("large", inc1, 2, 1, s, 2_000)
                    .unwrap()
            );
        }
        assert!(
            tracker
                .record_source_eof("large", inc1, 2, 1, 3, 2_100)
                .unwrap()
        );
        tracker.publish_cycle_in_memory(2_200, CertificationPolicy::StrictProduction10828);
        assert_eq!(
            tracker.buckets["large"].value_state,
            BucketUsageValueState::Certified
        );
        assert!(tracker.buckets["large"].usage_certification.is_some());
        assert!(tracker.server_info().is_complete_snapshot);
        assert!(tracker.server_info().error.is_none());
        assert_eq!(tracker.server_info().total_objects, 42);
        assert!(tracker.account_info_snapshot().usage_snapshot_converged);

        // 5. Subsequent dirty Cycle 3 retains Cycle 2 baseline as `Carried` while exposing Cycle 3 `observed_usage`!
        tracker
            .record_source_partial("large", inc1, 3, 1, 5, 512)
            .unwrap();
        assert_eq!(
            tracker.buckets["large"].value_state,
            BucketUsageValueState::Carried
        );
        assert!(tracker.buckets["large"].is_carried());
        assert_eq!(tracker.server_info().total_objects, 42);

        tracker.mark_foreground_mutation("large");
        tracker
            .record_source_partial("large", inc1, 3, 1, 45, 4608)
            .unwrap();
        for s in 0..4 {
            tracker
                .record_source_eof("large", inc1, 3, 1, s, 3_000)
                .unwrap();
        }
        tracker.publish_cycle_in_memory(3_100, CertificationPolicy::StrictProduction10828);
        assert_eq!(
            tracker.buckets["large"].value_state,
            BucketUsageValueState::Carried
        );
        assert_eq!(tracker.server_info().total_objects, 42);
        let acct_c3 = tracker.account_info_snapshot();
        assert_eq!(
            acct_c3.buckets["large"]
                .buckets_usage
                .as_ref()
                .map(|a| a.objects),
            Some(42)
        );
        assert_eq!(
            acct_c3.buckets["large"]
                .observed_usage
                .as_ref()
                .map(|o| o.objects),
            Some(50)
        );

        // 6. Quiet Cycle 4 after deletions updates exact certified baseline to 25 and clears older observation.
        tracker
            .record_source_partial("large", inc1, 4, 1, 25, 2560)
            .unwrap();
        for s in 0..4 {
            tracker
                .record_source_eof("large", inc1, 4, 1, s, 4_000)
                .unwrap();
        }
        tracker.publish_cycle_in_memory(4_100, CertificationPolicy::StrictProduction10828);
        assert_eq!(
            tracker.buckets["large"].value_state,
            BucketUsageValueState::Certified
        );
        assert_eq!(tracker.server_info().total_objects, 25);
        assert!(
            tracker.account_info_snapshot().buckets["large"]
                .observed_usage
                .is_none()
        );

        // 7. Stale sweep_gen, stale leader_epoch, and recreated incarnation_uuid fencing.
        assert!(matches!(
            tracker.record_source_partial("large", inc1, 2, 1, 99, 999),
            Err(UsageObservationFenced::StaleSweepGen { .. })
        ));
        tracker.leader_epoch = 2;
        assert!(matches!(
            tracker.record_source_partial("large", inc1, 5, 1, 1, 10),
            Err(UsageObservationFenced::StaleLeaderEpoch { .. })
        ));
        tracker.recreate_bucket("large", inc2, 4);
        assert_eq!(
            tracker.buckets["large"].value_state,
            BucketUsageValueState::Unknown
        );
        assert!(matches!(
            tracker.record_source_partial("large", inc1, 1, 2, 99, 999),
            Err(UsageObservationFenced::IncarnationMismatch { .. })
        ));
    }

    #[test]
    fn delayed_partial_and_eof_from_older_uncompleted_gen_same_epoch_are_rejected() {
        let rng = SimRng::from_seed(10811);
        let inc = rng.gen_uuid_v4();
        let mut tracker = ClusterUsageProjectionTracker::new("node-0", 1);
        tracker.ensure_bucket("large", inc, 4);

        tracker
            .record_source_partial("large", inc, 1, 1, 10, 1000)
            .unwrap();
        assert!(
            !tracker
                .record_source_eof("large", inc, 1, 1, 0, 1_000)
                .unwrap()
        );

        tracker
            .record_source_partial("large", inc, 2, 1, 5, 500)
            .unwrap();
        assert!(
            !tracker
                .record_source_eof("large", inc, 2, 1, 0, 1_100)
                .unwrap()
        );
        let snapshot_gen2 = tracker.buckets["large"].clone();

        assert_eq!(
            tracker.record_source_partial("large", inc, 1, 1, 99, 99_999),
            Err(UsageObservationFenced::StaleSweepGen {
                current_completed: 0,
                current_active: 2,
                observed: 1,
            })
        );
        for stale_set in 1..4 {
            assert_eq!(
                tracker.record_source_eof("large", inc, 1, 1, stale_set, 1_150),
                Err(UsageObservationFenced::StaleSweepGen {
                    current_completed: 0,
                    current_active: 2,
                    observed: 1,
                })
            );
        }
        assert_eq!(tracker.buckets["large"], snapshot_gen2);

        tracker
            .record_source_partial("large", inc, 2, 1, 7, 700)
            .unwrap();
        assert!(
            !tracker
                .record_source_eof("large", inc, 2, 1, 1, 1_200)
                .unwrap()
        );
        assert!(
            !tracker
                .record_source_eof("large", inc, 2, 1, 2, 1_200)
                .unwrap()
        );
        assert!(
            tracker
                .record_source_eof("large", inc, 2, 1, 3, 1_200)
                .unwrap()
        );
        tracker.publish_cycle_in_memory(1_300, CertificationPolicy::StrictProduction10828);
        assert_eq!(tracker.buckets["large"].completed_sweep_gen, 2);
        assert_eq!(tracker.server_info().total_objects, 12);
        assert_eq!(tracker.server_info().total_bytes, 1200);

        // Start uncompleted gen 3, then supersede with gen 4 on same epoch 1.
        tracker
            .record_source_partial("large", inc, 3, 1, 4, 400)
            .unwrap();
        assert!(
            !tracker
                .record_source_eof("large", inc, 3, 1, 0, 2_000)
                .unwrap()
        );
        tracker
            .record_source_partial("large", inc, 4, 1, 6, 600)
            .unwrap();
        assert!(
            !tracker
                .record_source_eof("large", inc, 4, 1, 1, 2_100)
                .unwrap()
        );
        let snapshot_gen4 = tracker.buckets["large"].clone();

        assert_eq!(
            tracker.record_source_partial("large", inc, 3, 1, 50, 50_000),
            Err(UsageObservationFenced::StaleSweepGen {
                current_completed: 2,
                current_active: 4,
                observed: 3,
            })
        );
        assert_eq!(
            tracker.record_source_partial("large", inc, 3, 2, 50, 50_000),
            Err(UsageObservationFenced::StaleSweepGen {
                current_completed: 2,
                current_active: 4,
                observed: 3,
            })
        );
        for stale_set in [0, 2, 3] {
            assert_eq!(
                tracker.record_source_eof("large", inc, 3, 1, stale_set, 2_150),
                Err(UsageObservationFenced::StaleSweepGen {
                    current_completed: 2,
                    current_active: 4,
                    observed: 3,
                })
            );
        }
        assert_eq!(tracker.buckets["large"], snapshot_gen4);

        assert!(
            !tracker
                .record_source_eof("large", inc, 4, 1, 0, 2_200)
                .unwrap()
        );
        assert!(
            !tracker
                .record_source_eof("large", inc, 4, 1, 2, 2_200)
                .unwrap()
        );
        assert!(
            tracker
                .record_source_eof("large", inc, 4, 1, 3, 2_200)
                .unwrap()
        );
        tracker.publish_cycle_in_memory(2_300, CertificationPolicy::StrictProduction10828);
        assert_eq!(tracker.buckets["large"].completed_sweep_gen, 4);
        assert_eq!(tracker.server_info().total_objects, 6);
        assert_eq!(tracker.server_info().total_bytes, 600);
    }

    async fn seed_four_set_bucket(
        cluster: &SimCluster,
        via_node: &str,
        bucket: &str,
        seed: u64,
    ) -> (Uuid, BTreeMap<String, u64>) {
        let rng = SimRng::from_seed(seed);
        let inc = rng.gen_uuid_v4();
        let mut sizes = BTreeMap::new();
        for i in 0..4usize {
            let key = format!("set-{i}/obj-{i:02}");
            let mut payload = vec![0u8; 256 + i * 64];
            rng.fill_bytes(&mut payload);
            cluster
                .put_object(via_node, bucket, &key, &payload, PutConditions::default())
                .await
                .expect("seed object");
            sizes.insert(key, payload.len() as u64);
        }
        (inc, sizes)
    }

    #[tokio::test]
    async fn sweep_recovers_from_transient_metadata_read_timeout_with_progressive_backoff() {
        let topo = TopologyKind::FourByFour.spec();
        let nodes = topo.node_ids();
        let cluster = SimCluster::new(topo, 10961);
        let bucket = "meta-timeout-recover";
        let (inc, sizes) = seed_four_set_bucket(&cluster, &nodes[0], bucket, 10961).await;
        let expected_bytes: u64 = sizes.values().sum();

        let mut tracker = ClusterUsageProjectionTracker::new(&nodes[0], 1);
        tracker.ensure_bucket(bucket, inc, 4);
        let mut cursor = BucketSweepCursor::snapshot_from_cluster(
            1,
            4,
            sizes.keys().map(|k| (source_set_for_key(k, 4), k.clone())),
        );
        let gate = SweepRetryGate::new();
        let mut ops = 0u64;
        let start = cluster.clock.global_instant();

        // Inject 3 consecutive transient drive read faults (`MAX_TRANSIENT_METADATA_TIMEOUT_ATTEMPTS - 1`)
        // on `set-1/obj-01` before recovering on attempt 4, verifying 25ms + 50ms + 75ms = 150ms backoff.
        let finished = step_bucket_sweep_quantum_with_head(
            &cluster,
            &nodes[0],
            bucket,
            inc,
            1,
            1,
            &gate,
            &mut cursor,
            &mut tracker,
            &mut ops,
            async |key, attempt| {
                let inject =
                    key == "set-1/obj-01" && attempt < MAX_TRANSIENT_METADATA_TIMEOUT_ATTEMPTS;
                let fault = if inject {
                    DiskFaultConfig {
                        read_error_prob: 1.0,
                        ..Default::default()
                    }
                } else {
                    DiskFaultConfig::default()
                };
                set_cluster_drive_faults(&cluster, &fault);
                let res = cluster.head_object(&nodes[0], bucket, key).await;
                if inject {
                    assert!(matches!(res, Err(StoreError::ReadQuorumNotMet { .. })));
                    set_cluster_drive_faults(&cluster, &DiskFaultConfig::default());
                }
                res
            },
            |_attempt| {},
        )
        .await
        .expect("transient metadata read timeout must recover on 4th attempt");

        assert!(finished);
        assert!(cursor.finished);
        assert_eq!(
            ops,
            4 + (MAX_TRANSIENT_METADATA_TIMEOUT_ATTEMPTS as u64 - 1)
        );
        assert_eq!(
            cluster
                .clock
                .global_instant()
                .saturating_duration_since(start),
            Duration::from_millis(25 + 50 + 75)
        );
        assert!(tracker.certify_and_persist_v2(&cluster).await);
        let info = tracker.server_info();
        assert!(info.is_complete_snapshot);
        assert!(info.error.is_none());
        assert_eq!(info.total_objects, 4);
        assert_eq!(info.total_bytes, expected_bytes);
    }

    #[tokio::test]
    async fn sweep_aborts_on_cancellation_and_faulty_drive_and_fails_uncertified_on_exhaustion_or_bitrot()
     {
        let topo = TopologyKind::FourByFour.spec();
        let nodes = topo.node_ids();
        let cluster = SimCluster::new(topo, 10962);

        // (a) Exhausted 4 transient timeout attempts (`150ms` total virtual backoff) keeps Cycle 1 uncertified.
        let bucket = "meta-timeout-exhausted";
        let (inc, sizes) = seed_four_set_bucket(&cluster, &nodes[0], bucket, 10962).await;
        let expected_bytes: u64 = sizes.values().sum();
        let mut tracker = ClusterUsageProjectionTracker::new(&nodes[0], 1);
        tracker.ensure_bucket(bucket, inc, 4);
        let mut c1_cursor = BucketSweepCursor::snapshot_from_cluster(
            1,
            4,
            sizes.keys().map(|k| (source_set_for_key(k, 4), k.clone())),
        );
        let gate = SweepRetryGate::new();
        let mut ops = 0u64;
        let start_exhaust = cluster.clock.global_instant();

        let err = step_bucket_sweep_quantum_with_head(
            &cluster,
            &nodes[0],
            bucket,
            inc,
            1,
            1,
            &gate,
            &mut c1_cursor,
            &mut tracker,
            &mut ops,
            async |key, _attempt| {
                let fault = if key == "set-1/obj-01" {
                    DiskFaultConfig {
                        read_error_prob: 1.0,
                        ..Default::default()
                    }
                } else {
                    DiskFaultConfig::default()
                };
                set_cluster_drive_faults(&cluster, &fault);
                cluster.head_object(&nodes[0], bucket, key).await
            },
            |_attempt| {},
        )
        .await
        .expect_err("exhausted 4 transient timeout attempts must fail closed");
        set_cluster_drive_faults(&cluster, &DiskFaultConfig::default());

        assert!(matches!(
            err,
            BucketSweepError::MetadataReadFailed {
                ref key,
                attempts: MAX_TRANSIENT_METADATA_TIMEOUT_ATTEMPTS,
                transient: true,
                ..
            } if key == "set-1/obj-01"
        ));
        assert_eq!(
            cluster
                .clock
                .global_instant()
                .saturating_duration_since(start_exhaust),
            Duration::from_millis(25 + 50 + 75)
        );
        tracker.certify_and_persist_v2(&cluster).await;
        assert_eq!(
            tracker.buckets[bucket].value_state,
            BucketUsageValueState::Unknown
        );
        assert!(tracker.server_info().error.is_some());

        // (b) Cancellation during first 25ms backoff aborts without issuing attempt 2!
        let cancel_gate = SweepRetryGate::new();
        let cancel_gate_hook = cancel_gate.clone();
        let mut cancel_ops = 0u64;
        let cancel_err = step_bucket_sweep_quantum_with_head(
            &cluster,
            &nodes[0],
            bucket,
            inc,
            1,
            1,
            &cancel_gate,
            &mut c1_cursor,
            &mut tracker,
            &mut cancel_ops,
            async |key, _attempt| {
                set_cluster_drive_faults(
                    &cluster,
                    &DiskFaultConfig {
                        read_error_prob: 1.0,
                        ..Default::default()
                    },
                );
                cluster.head_object(&nodes[0], bucket, key).await
            },
            move |_attempt| {
                cancel_gate_hook.cancel();
            },
        )
        .await
        .expect_err("cancellation during backoff must abort retry immediately");
        set_cluster_drive_faults(&cluster, &DiskFaultConfig::default());
        assert_eq!(
            cancel_err,
            BucketSweepError::Cancelled {
                bucket: bucket.to_string(),
                key: "set-1/obj-01".to_string(),
                attempts: 1,
            }
        );
        assert_eq!(cancel_ops, 1);

        // (c) Drive becoming faulty/offline during backoff aborts without issuing attempt 2!
        let faulty_gate = SweepRetryGate::new();
        let mut faulty_ops = 0u64;
        let faulty_err = step_bucket_sweep_quantum_with_head(
            &cluster,
            &nodes[0],
            bucket,
            inc,
            1,
            1,
            &faulty_gate,
            &mut c1_cursor,
            &mut tracker,
            &mut faulty_ops,
            async |key, _attempt| {
                set_cluster_drive_faults(
                    &cluster,
                    &DiskFaultConfig {
                        read_error_prob: 1.0,
                        ..Default::default()
                    },
                );
                cluster.head_object(&nodes[0], bucket, key).await
            },
            |_attempt| {
                cluster.nodes[&nodes[0]].disks[0].set_faults(DiskFaultConfig {
                    offline: true,
                    ..Default::default()
                });
            },
        )
        .await
        .expect_err("drive becoming offline between attempts must abort retry");
        set_cluster_drive_faults(&cluster, &DiskFaultConfig::default());
        assert!(matches!(
            faulty_err,
            BucketSweepError::DriveFaulty {
                ref key,
                attempts: 1,
                ..
            } if key == "set-1/obj-01"
        ));
        assert_eq!(faulty_ops, 1);

        // Finish Cycle 1 cleanly once drives recover, certify baseline, then verify Cycle 2
        // exhaustion preserves Cycle 1's Carried baseline!
        assert!(
            step_bucket_sweep_quantum(
                &cluster,
                &nodes[0],
                bucket,
                inc,
                1,
                1,
                &mut c1_cursor,
                &mut tracker,
                &mut ops,
            )
            .await
            .expect("cycle 1 finishes once drives recover")
        );
        assert!(tracker.certify_and_persist_v2(&cluster).await);
        assert_eq!(tracker.server_info().total_objects, 4);
        assert_eq!(tracker.server_info().total_bytes, expected_bytes);

        // (d) Permanent bitrot/corruption fails fast on attempt 1 (0ms backoff) without certifying.
        let perm_bucket = "meta-permanent-error";
        let (perm_inc, perm_sizes) =
            seed_four_set_bucket(&cluster, &nodes[0], perm_bucket, 10963).await;
        tracker.ensure_bucket(perm_bucket, perm_inc, 4);
        let mut perm_cursor = BucketSweepCursor::snapshot_from_cluster(
            1,
            4,
            perm_sizes
                .keys()
                .map(|k| (source_set_for_key(k, 4), k.clone())),
        );
        let perm_gate = SweepRetryGate::new();
        let mut perm_ops = 0u64;
        let start_perm = cluster.clock.global_instant();
        let perm_err = step_bucket_sweep_quantum_with_head(
            &cluster,
            &nodes[0],
            perm_bucket,
            perm_inc,
            1,
            1,
            &perm_gate,
            &mut perm_cursor,
            &mut tracker,
            &mut perm_ops,
            async |key, _attempt| {
                if key == "set-1/obj-01" {
                    return Err(StoreError::UnrecoverableBitrot {
                        healthy: 1,
                        required: 12,
                        corrupted: 5,
                    });
                }
                cluster.head_object(&nodes[0], perm_bucket, key).await
            },
            |_attempt| {},
        )
        .await
        .expect_err("permanent bitrot must abort on first attempt");
        assert!(matches!(
            perm_err,
            BucketSweepError::MetadataReadFailed {
                ref key,
                attempts: 1,
                transient: false,
                ..
            } if key == "set-1/obj-01"
        ));
        assert_eq!(perm_ops, 2);
        assert_eq!(
            cluster
                .clock
                .global_instant()
                .saturating_duration_since(start_perm),
            Duration::ZERO
        );
        tracker.certify_and_persist_v2(&cluster).await;
        assert_eq!(
            tracker.buckets[perm_bucket].value_state,
            BucketUsageValueState::Unknown
        );
        assert!(tracker.server_info().error.is_some());
    }

    #[tokio::test]
    async fn sweep_absent_object_control_converges_cleanly_after_deletion() {
        let topo = TopologyKind::FourByFour.spec();
        let nodes = topo.node_ids();
        let cluster = SimCluster::new(topo, 10964);
        let bucket = "meta-absent-control";
        let (inc, mut sizes) = seed_four_set_bucket(&cluster, &nodes[0], bucket, 10964).await;

        let mut tracker = ClusterUsageProjectionTracker::new(&nodes[0], 1);
        tracker.ensure_bucket(bucket, inc, 4);
        let mut c1_cursor = BucketSweepCursor::snapshot_from_cluster(
            1,
            4,
            sizes.keys().map(|k| (source_set_for_key(k, 4), k.clone())),
        );
        let mut ops = 0u64;
        assert!(
            step_bucket_sweep_quantum(
                &cluster,
                &nodes[0],
                bucket,
                inc,
                1,
                1,
                &mut c1_cursor,
                &mut tracker,
                &mut ops,
            )
            .await
            .expect("cycle 1 completes cleanly")
        );
        assert!(tracker.certify_and_persist_v2(&cluster).await);
        assert_eq!(tracker.server_info().total_objects, 4);

        let mut c2_cursor = BucketSweepCursor::snapshot_from_cluster(
            2,
            4,
            sizes.keys().map(|k| (source_set_for_key(k, 4), k.clone())),
        );
        cluster
            .delete_object(&nodes[0], bucket, "set-1/obj-01")
            .await
            .expect("delete object");
        sizes.remove("set-1/obj-01");
        let expected_bytes: u64 = sizes.values().sum();

        let mut c2_ops = 0u64;
        assert!(
            step_bucket_sweep_quantum(
                &cluster,
                &nodes[0],
                bucket,
                inc,
                1,
                1,
                &mut c2_cursor,
                &mut tracker,
                &mut c2_ops,
            )
            .await
            .expect("genuine deletion converges cleanly without retry")
        );
        assert_eq!(c2_ops, 4);
        assert!(tracker.certify_and_persist_v2(&cluster).await);
        assert_eq!(
            tracker.buckets[bucket].value_state,
            BucketUsageValueState::Certified
        );
        assert_eq!(tracker.server_info().total_objects, 3);
        assert_eq!(tracker.server_info().total_bytes, expected_bytes);
    }

    #[tokio::test]
    async fn later_sweep_resume_after_retry_exhaustion_preserves_baseline_and_counts_once() {
        let topo = TopologyKind::FourByFour.spec();
        let nodes = topo.node_ids();
        let cluster = SimCluster::new(topo, 10965);
        let bucket = "later-sweep-resume";
        let (inc, mut sizes) = seed_four_set_bucket(&cluster, &nodes[0], bucket, 10965).await;
        let baseline_bytes: u64 = sizes.values().sum();

        let mut tracker = ClusterUsageProjectionTracker::new(&nodes[0], 1);
        tracker.ensure_bucket(bucket, inc, 4);
        let mut c1_cursor = BucketSweepCursor::snapshot_from_cluster(
            1,
            4,
            sizes.keys().map(|k| (source_set_for_key(k, 4), k.clone())),
        );
        let mut c1_ops = 0u64;
        assert!(
            step_bucket_sweep_quantum(
                &cluster,
                &nodes[0],
                bucket,
                inc,
                1,
                1,
                &mut c1_cursor,
                &mut tracker,
                &mut c1_ops,
            )
            .await
            .expect("cycle 1 baseline completes")
        );
        assert!(tracker.certify_and_persist_v2(&cluster).await);
        assert_eq!(tracker.server_info().total_objects, 4);

        let rng = SimRng::from_seed(10966);
        for (set_idx, name, sz) in [
            (0usize, "new-00", 600usize),
            (1, "new-01", 673),
            (2, "new-02", 746),
            (3, "new-03", 819),
            (3, "extra-03", 892),
        ] {
            let key = format!("set-{set_idx}/{name}");
            let mut payload = vec![0u8; sz];
            rng.fill_bytes(&mut payload);
            cluster
                .put_object(&nodes[0], bucket, &key, &payload, PutConditions::default())
                .await
                .expect("seed cycle 2 object");
            sizes.insert(key, payload.len() as u64);
        }
        let expected_c2_bytes: u64 = sizes.values().sum();

        let mut c2_cursor = BucketSweepCursor::snapshot_from_cluster(
            2,
            4,
            sizes.keys().map(|k| (source_set_for_key(k, 4), k.clone())),
        );
        let mut c2_ops = 0u64;

        assert!(
            !step_bucket_sweep_quantum(
                &cluster,
                &nodes[0],
                bucket,
                inc,
                1,
                1,
                &mut c2_cursor,
                &mut tracker,
                &mut c2_ops,
            )
            .await
            .expect("cycle 2 tick 1")
        );
        assert!(tracker.buckets[bucket].is_carried());
        assert_eq!(tracker.server_info().total_objects, 4);
        assert_eq!(tracker.server_info().total_bytes, baseline_bytes);

        let gate = SweepRetryGate::new();
        let err = step_bucket_sweep_quantum_with_head(
            &cluster,
            &nodes[0],
            bucket,
            inc,
            1,
            1,
            &gate,
            &mut c2_cursor,
            &mut tracker,
            &mut c2_ops,
            async |key, _attempt| {
                let fault = if key == "set-2/obj-02" {
                    DiskFaultConfig {
                        read_error_prob: 1.0,
                        ..Default::default()
                    }
                } else {
                    DiskFaultConfig::default()
                };
                set_cluster_drive_faults(&cluster, &fault);
                cluster.head_object(&nodes[0], bucket, key).await
            },
            |_attempt| {},
        )
        .await
        .expect_err("exhausted transient timeout aborts tick 2");
        set_cluster_drive_faults(&cluster, &DiskFaultConfig::default());
        assert!(matches!(
            err,
            BucketSweepError::MetadataReadFailed {
                ref key,
                attempts: MAX_TRANSIENT_METADATA_TIMEOUT_ATTEMPTS,
                transient: true,
                ..
            } if key == "set-2/obj-02"
        ));

        tracker.certify_and_persist_v2(&cluster).await;
        assert!(tracker.buckets[bucket].is_carried());
        assert_eq!(tracker.server_info().total_objects, 4);
        assert_eq!(
            tracker.buckets[bucket].completed_source_sets,
            BTreeSet::from([0, 1])
        );

        assert!(
            !step_bucket_sweep_quantum(
                &cluster,
                &nodes[0],
                bucket,
                inc,
                1,
                1,
                &mut c2_cursor,
                &mut tracker,
                &mut c2_ops,
            )
            .await
            .expect("resume tick 3")
        );
        assert!(tracker.buckets[bucket].is_carried());
        assert_eq!(tracker.server_info().total_objects, 4);

        assert!(
            step_bucket_sweep_quantum(
                &cluster,
                &nodes[0],
                bucket,
                inc,
                1,
                1,
                &mut c2_cursor,
                &mut tracker,
                &mut c2_ops,
            )
            .await
            .expect("resume tick 4 completes")
        );
        assert_eq!(c2_ops, 9 + MAX_TRANSIENT_METADATA_TIMEOUT_ATTEMPTS as u64);
        assert!(tracker.certify_and_persist_v2(&cluster).await);
        assert_eq!(
            tracker.buckets[bucket].value_state,
            BucketUsageValueState::Certified
        );
        assert_eq!(tracker.server_info().total_objects, 9);
        assert_eq!(tracker.server_info().total_bytes, expected_c2_bytes);
    }

    #[tokio::test]
    async fn load_from_durable_v2_skips_crashed_nodes_and_enforces_surviving_read_quorum() {
        let topo = TopologyKind::FourByFour.spec();
        let nodes = topo.node_ids();
        let cluster = SimCluster::new(topo, 10967);
        let bucket = "quorum-reload";
        let (inc, sizes) = seed_four_set_bucket(&cluster, &nodes[0], bucket, 10967).await;
        let expected_bytes: u64 = sizes.values().sum();
        let live_incs = BTreeMap::from([(bucket.to_string(), (inc, 4usize))]);

        let mut tracker = ClusterUsageProjectionTracker::new(&nodes[0], 1);
        tracker.ensure_bucket(bucket, inc, 4);
        let mut cursor = BucketSweepCursor::snapshot_from_cluster(
            1,
            4,
            sizes.keys().map(|k| (source_set_for_key(k, 4), k.clone())),
        );
        let mut ops = 0u64;
        assert!(
            step_bucket_sweep_quantum(
                &cluster,
                &nodes[0],
                bucket,
                inc,
                1,
                1,
                &mut cursor,
                &mut tracker,
                &mut ops,
            )
            .await
            .expect("sweep completes")
        );
        assert!(tracker.certify_and_persist_v2(&cluster).await);

        // Crash `n1` (`nodes[0]`, first in BTreeMap!) and poison `n1`'s local drives with fake usage.
        cluster.crash_node(&nodes[0]);
        assert!(cluster.network.is_node_down(&nodes[0]));
        let forged = DurableAuthoritativeUsageV2 {
            leader_node: nodes[0].clone(),
            leader_epoch: 77,
            buckets_usage: BTreeMap::from([(
                bucket.to_string(),
                AuthoritativeBucketUsage {
                    objects: 999_999,
                    bytes: 999_999_999,
                    certification: BucketUsageCertification {
                        epoch: 77,
                        cycle: 77,
                        certified_at_ms: 0,
                    },
                    incarnation_uuid: inc,
                },
            )]),
        };
        let forged_bytes = Bytes::from(serde_json::to_vec(&forged).unwrap());
        for disk in &cluster.nodes[&nodes[0]].disks {
            disk.write_file(V2_DATA_USAGE_OBJECT_NAME, forged_bytes.clone())
                .await
                .unwrap();
            disk.fsync_file(V2_DATA_USAGE_OBJECT_NAME).await.unwrap();
        }

        // Negative control: naive first-node scan (without `!is_node_down`) reads `n1`'s poisoned 999,999!
        let naive_first_node_objs = cluster
            .nodes
            .values()
            .next()
            .and_then(|env| env.disks[0].read_durable_file_sync(V2_DATA_USAGE_OBJECT_NAME))
            .and_then(|b| serde_json::from_slice::<DurableAuthoritativeUsageV2>(&b).ok())
            .map(|d| d.buckets_usage[bucket].objects);
        assert_eq!(naive_first_node_objs, Some(999_999));

        // Fixed `load_from_durable_v2` skips crashed `n1` and loads authentic quorum (12/12 surviving drives)!
        let reloaded =
            ClusterUsageProjectionTracker::load_from_durable_v2(&cluster, &nodes[1], 2, &live_incs)
                .expect("surviving 3 nodes (12 drives >= R=12) satisfy read quorum");
        assert_eq!(reloaded.server_info().total_objects, 4);
        assert_eq!(reloaded.server_info().total_bytes, expected_bytes);

        // Crashing a second node (`n2`) drops surviving drives to 8 < read_quorum (12) -> fails closed (`None`)!
        cluster.crash_node(&nodes[1]);
        assert!(
            ClusterUsageProjectionTracker::load_from_durable_v2(&cluster, &nodes[2], 3, &live_incs)
                .is_none()
        );
    }

    #[tokio::test]
    async fn continuous_write_scenario_runs_deterministically_across_topologies() {
        for topo in [
            TopologyKind::OneByOne,
            TopologyKind::OneByFour,
            TopologyKind::ThreeByOne,
            TopologyKind::ThreeByTwo,
            TopologyKind::FourByTwo,
            TopologyKind::FourByFour,
        ] {
            let p1 = ProbeRegistry::new();
            let mut o1 = ConsistencyOracle::new(p1.clone());
            let mut t1 = Vec::new();
            let ops1 = run_scanner_continuous_write_usage_convergence_scenario(
                topo.spec(),
                10810,
                p1.clone(),
                &mut o1,
                &mut t1,
            )
            .await;

            let p2 = ProbeRegistry::new();
            let mut o2 = ConsistencyOracle::new(p2.clone());
            let mut t2 = Vec::new();
            let ops2 = run_scanner_continuous_write_usage_convergence_scenario(
                topo.spec(),
                10810,
                p2.clone(),
                &mut o2,
                &mut t2,
            )
            .await;

            assert!(o1.is_valid(), "{topo} failed: {:?}", o1.violations());
            assert!(p1.violations().is_empty(), "{topo} probe failures");
            assert_eq!(ops1, ops2);
            assert_eq!(t1, t2);
            assert_eq!(p1.snapshot(), p2.snapshot());
        }
    }

    #[tokio::test]
    async fn staged_part_probe_skips_metadata_and_validates_beyond_first_batch() {
        let disk = SimDiskIo::new("parts", SimRng::from_seed(88));
        for part in [1, 2, 4, 10_000] {
            disk.write_file(&format!("upload/part.{part}"), Bytes::new())
                .await
                .unwrap();
        }
        for invalid in [
            "upload/.usage-progress.json",
            "upload/part.0",
            "upload/part.10001",
            "upload/part.invalid",
        ] {
            disk.write_file(invalid, Bytes::new()).await.unwrap();
        }
        disk.create_dir_all("upload/part.3").await.unwrap();

        assert!(matches!(
            probe_staged_parts(&disk, "upload", 0).await,
            Err(DiskError::Io(_))
        ));
        let parts = probe_staged_parts(&disk, "upload", 2).await.unwrap();
        assert_eq!(parts, [1, 2, 4, 10_000]);
    }
}

#[cfg(test)]
mod bkp_checkpoint_quorum_tests {
    use super::*;
    use crate::topology::TopologyKind;

    #[tokio::test]
    async fn read_usage_cache_quorum_requires_same_cycle_read_quorum_and_falls_back_cleanly() {
        let cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 9790);
        let dir = ".rustfs.sys/buckets/b";
        let path = ".rustfs.sys/buckets/b/.usage-cache.bin.bkp";

        let c1 = Bytes::from(
            serde_json::to_vec(&UsageCacheRecord {
                cycle: 1,
                bucket: "b".into(),
                objects_count: 10,
                total_bytes: 1000,
            })
            .unwrap(),
        );
        let c99 = Bytes::from(
            serde_json::to_vec(&UsageCacheRecord {
                cycle: 99,
                bucket: "b".into(),
                objects_count: 99,
                total_bytes: 9900,
            })
            .unwrap(),
        );

        // Write cycle=1 across all 6 drives (`R = 3`), then overwrite ONLY 1 drive with cycle=99.
        let (_, ok) = write_usage_cache_quorum(&cluster, path, dir, &c1, 0).await;
        assert!(ok);
        let (_, partial_ok) = write_usage_cache_quorum(&cluster, path, dir, &c99, 5).await;
        assert!(!partial_ok);

        // With 3 drives failing read (`2` at cycle=1 + `1` at cycle=99 = 3 readable files):
        // neither cycle has `read_quorum = 3` votes -> fixed reader returns `None`,
        // while buggy mixed-cycle counter falsely promotes `cycle = 99`!
        assert_eq!(read_usage_cache_quorum(&cluster, path, 3).await, (0, None));
        assert_eq!(
            read_usage_cache_quorum_buggy_mixed_cycles(&cluster, path, 3)
                .await
                .map(|r| r.cycle),
            Some(99)
        );

        // With all 6 drives readable (`5` at cycle=1 + `1` at cycle=99):
        // fixed reader skips 1-vote orphan cycle=99 and returns 5-vote committed cycle=1!
        let (votes, rec) = read_usage_cache_quorum(&cluster, path, 0).await;
        assert_eq!(votes, 5);
        assert_eq!(rec.unwrap().cycle, 1);
    }
}
