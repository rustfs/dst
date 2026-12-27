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

//! Deterministic simulation scenario covering windowed bulk-delete lock
//! ownership, platform path independence & `__XLDIR__` encoding, hot-key and
//! alias marker coalescing with deduplicated per-spelling cache invalidation,
//! per-row preconditions and degraded WORM `AccessDenied` preservation, shared
//! per-set bulk-delete I/O budgets (`16` source reads / `32` journal
//! publications), S3C-1307 deadline + Suspended older-null replacement +
//! post-restart inventory reconciliation, per-disk `DiskBlockingQueue`
//! `LeasedMutation` worker isolation + `NamespaceMutationLease` cancellation
//! retention, and Round-4 healthy multi-pool marker windowing, proportional
//! distributed window caps (`32`..`96` keys), parallel suspended-bucket
//! null-version lock checks propagating `ReadQuorumNotMet`, and quorum-tolerant
//! bounded-budget batched prepared-delete RPCs with legacy fallback
//! (`rustfs/rustfs#9707`, `#9893`, `#9892`, `#9991`, `#10775`, `#10809`).

use crate::ecstore::fsync_dir_chain;
use crate::erasure::sha256_hex;
use crate::oracle::ConsistencyOracle;
use crate::topology::{TopologyKind, TopologySpec};
use async_trait::async_trait;
use bytes::Bytes;
use rustfs_dst_faults::probe::{AssertionKind, ProbeRegistry};
use rustfs_dst_runtime::clock::{Clock, SimClock};
use rustfs_dst_runtime::disk::{CrashSemantics, DiskError, DiskIo, SimDiskIo};
use rustfs_dst_runtime::network::{NetError, Network, RpcFrame, RpcHandler, SimNetwork};
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{Notify, Semaphore};
use uuid::Uuid;

/// Minimum physical keys per local/distributed bulk-delete lock window (`#9707`).
pub const BULK_DELETE_MIN_WINDOW_KEYS: usize = 8;
/// Maximum physical keys per distributed bulk-delete lock window on a single pool (`#9991`).
pub const BULK_DELETE_DISTRIBUTED_MAX_WINDOW_KEYS: usize = 32;
/// Maximum proportional distributed window cap across 3+ pools (`#9991`).
pub const BULK_DELETE_DISTRIBUTED_MULTI_POOL_MAX_WINDOW_KEYS: usize = 96;
/// Maximum concurrent lock windows dispatched for a local bulk-delete request (`#9707`).
pub const BULK_DELETE_MAX_WINDOWS: usize = 4;
/// Maximum concurrent lock windows dispatched for a distributed bulk-delete request (`#9991`).
pub const BULK_DELETE_DISTRIBUTED_WINDOW_CONCURRENCY: usize = 2;
/// Per-(pool, set) source metadata read concurrency limit shared across windows (`#9893`).
pub const BULK_DELETE_SOURCE_READS: usize = 16;
/// Per-(pool, set) journal publication concurrency limit shared across windows (`#9893`).
pub const BULK_DELETE_JOURNAL_PUBLICATIONS: usize = 32;
/// Bounded entry count per batched prepared-delete RPC frame (`#9991`).
pub const BULK_DELETE_PREPARED_BATCH_CHUNK: usize = 16;
/// Per-disk unleased foreground blocking worker limit (`crates/ecstore/src/disk/os.rs`).
pub const FOREGROUND_WORKERS_PER_DISK: usize = 1;
/// Per-disk concurrent leased namespace worker limit (`crates/ecstore/src/disk/os.rs`, `#10809`).
pub const MAX_NAMESPACE_WORKERS_PER_DISK: usize = 4;
/// Directory-object on-disk encoding suffix (`rustfs_utils::path::GLOBAL_DIR_SUFFIX`).
pub const GLOBAL_DIR_SUFFIX: &str = "__XLDIR__";

pub const METHOD_TRY_PUBLISH_PREPARED_BATCH: &str = "rustfs.node.TryPublishPreparedBatch";
pub const METHOD_TRY_FINISH_AND_FINALIZE_PREPARED_BATCH: &str =
    "rustfs.node.TryFinishAndFinalizePreparedBatch";
pub const METHOD_TRY_PUBLISH_PREPARED_LEGACY: &str = "rustfs.node.TryPublishPrepared";
pub const METHOD_TRY_FINISH_AND_FINALIZE_PREPARED_LEGACY: &str =
    "rustfs.node.TryFinishAndFinalizePrepared";

/// Compute proportional distributed lock-window upper cap: `32` keys on 1 pool,
/// scaling linearly by pool count (`64` on 2 pools, capped at `96` on 3+ pools).
pub fn distributed_max_window_keys(pool_count: usize) -> usize {
    BULK_DELETE_DISTRIBUTED_MAX_WINDOW_KEYS
        .saturating_mul(pool_count.clamp(1, 3))
        .min(BULK_DELETE_DISTRIBUTED_MULTI_POOL_MAX_WINDOW_KEYS)
}

/// Encode a trailing-slash directory object (`dir/`) to `dir__XLDIR__`.
pub fn encode_dir_object(object: &str) -> String {
    if let Some(trimmed) = object.strip_suffix('/') {
        let trimmed = trimmed.trim_end_matches('/');
        format!("{trimmed}{GLOBAL_DIR_SUFFIX}")
    } else {
        object.to_string()
    }
}

/// Decode `dir__XLDIR__` back to `dir/`.
pub fn decode_dir_object(object: &str) -> String {
    if let Some(trimmed) = object.strip_suffix(GLOBAL_DIR_SUFFIX) {
        format!("{trimmed}/")
    } else {
        object.to_string()
    }
}

/// Canonical physical disk identity for an object name (`fold_object_name_path_separators`).
///
/// On Windows (`backslash_is_separator == true`), `\` is treated as a path
/// separator and empty segments are dropped so `a\b`, `a\\b`, and `a/b` map to
/// the same `xl.meta` identity. Elsewhere `\` is a literal key byte.
pub fn object_name_disk_identity(object: &str, backslash_is_separator: bool) -> Cow<'_, str> {
    if !backslash_is_separator || !object.contains('\\') {
        return Cow::Borrowed(object);
    }
    let segments: Vec<&str> = object
        .split(['/', '\\'])
        .filter(|segment| !segment.is_empty())
        .collect();
    Cow::Owned(segments.join("/"))
}

fn is_windows_reserved_device_name(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let stem = match name.find('.') {
        Some(idx) => &name[..idx],
        None => name,
    }
    .trim_end();

    if ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"]
        .iter()
        .any(|reserved| stem.eq_ignore_ascii_case(reserved))
    {
        return true;
    }
    let (Some(base), Some(suffix)) = (stem.get(..3), stem.get(3..)) else {
        return false;
    };
    if !base.eq_ignore_ascii_case("COM") && !base.eq_ignore_ascii_case("LPT") {
        return false;
    }
    let mut chars = suffix.chars();
    matches!(
        (chars.next(), chars.next()),
        (Some('1'..='9' | '\u{b9}' | '\u{b2}' | '\u{b3}'), None)
    )
}

/// Validate a single path segment against Windows filename rules (`check_windows_file_name`).
pub fn check_windows_file_name(segment: &str) -> bool {
    if segment.is_empty() {
        return false;
    }
    if segment.len() > 255 && segment.encode_utf16().count() > 255 {
        return false;
    }
    let bytes = segment.as_bytes();
    if bytes.iter().any(|&b| {
        b <= 31
            || matches!(
                b,
                b'<' | b'>' | b':' | b'"' | b'/' | b'\\' | b'|' | b'?' | b'*'
            )
    }) {
        return false;
    }
    if matches!(bytes.last(), Some(b' ' | b'.')) {
        return false;
    }
    !is_windows_reserved_device_name(segment)
}

/// Verify whether a set of disk-identity object names is path-independent
/// enough to split across multiple bulk-delete lock windows (`#9707`).
pub fn delete_paths_are_independent<'a>(
    names: impl Iterator<Item = &'a str>,
    fold_case: bool,
) -> bool {
    let mut paths: BTreeSet<Cow<'a, str>> = BTreeSet::new();
    for name in names {
        if name.split('/').any(|segment| {
            matches!(segment, "" | "." | "..")
                || (fold_case
                    && (!segment.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
                    }) || !check_windows_file_name(segment)))
        }) {
            return false;
        }
        let path = if fold_case {
            Cow::Owned(name.to_ascii_lowercase())
        } else {
            Cow::Borrowed(name)
        };
        if !paths.insert(path) {
            return false;
        }
    }
    paths.iter().all(|path| {
        path.match_indices('/')
            .all(|(end, _)| !paths.contains(&path[..end]))
    })
}

/// Expected generation identity attached to an individual bulk-delete row (`#9892`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectedDeleteIdentity {
    pub data_dir: Option<Uuid>,
    pub mod_time_secs: i64,
    pub is_delete_marker: bool,
}

/// Preflight conditional generation snapshot (`#9707`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CurrentDeleteGeneration {
    Absent,
    Present {
        version_id: Option<Uuid>,
        data_dir: Option<Uuid>,
        mod_time_secs: i64,
        delete_marker: bool,
        etag: String,
    },
}

/// One requested entry inside a `DeleteObjects` batch.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SimObjectToDelete {
    pub object_name: String,
    pub version_id: Option<Uuid>,
    pub synthetic_version_id: bool,
    pub expected_identity: Option<ExpectedDeleteIdentity>,
    pub delete_condition: Option<String>,
    pub has_replication_fields: bool,
}

/// Storage error classes surfaced per row in bulk delete.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BulkDeleteError {
    AccessDenied,
    PreconditionFailed,
    ErasureWriteQuorum,
    ReadQuorumNotMet,
    LockUnavailable,
    BucketIncarnationMismatch,
}

/// Per-row response returned by `DeleteObjects`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SimDeletedObject {
    pub object_name: String,
    pub version_id: Option<Uuid>,
    pub delete_marker: bool,
    pub delete_marker_version_id: Option<Uuid>,
    pub delete_marker_mtime_secs: Option<i64>,
    pub coalesced_delete_marker_key: Option<String>,
    pub found: bool,
}

/// Per-row accounting receipt emitted only once per committed physical mutation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SimDeleteAccounting {
    pub version_id: Option<Uuid>,
    pub removed_current_object: bool,
}

/// Request options controlling bulk-delete windowing, I/O budgets, and fencing.
#[derive(Clone, Default)]
pub struct BulkDeleteOptions {
    pub no_lock: bool,
    pub single_pool: bool,
    pub pool_count: usize,
    pub has_active_decommission_or_rebalance: bool,
    pub distributed: bool,
    pub fold_case: bool,
    pub backslash_is_separator: bool,
    pub replication_request: bool,
    pub data_movement: bool,
    pub has_http_preconditions: bool,
    pub expected_bucket_incarnation_id: Option<Uuid>,
    pub current_generations: Option<BTreeMap<String, CurrentDeleteGeneration>>,
    pub bulk_delete_io_budget: Option<Arc<BulkDeleteIoBudget>>,
    pub pool_index: usize,
    pub set_index: usize,
}

impl BulkDeleteOptions {
    pub fn effective_pool_count(&self) -> usize {
        self.pool_count.max(1)
    }
}

/// Plan lock windows for a `DeleteObjects` batch with proportional distributed
/// upper window cap across `pool_count` pools (`#9707`, `#9991`).
pub fn delete_lock_windows_for_pools(
    objects: Vec<SimObjectToDelete>,
    distributed: bool,
    pool_count: usize,
    fold_case: bool,
    backslash_is_separator: bool,
) -> Vec<Vec<(usize, SimObjectToDelete)>> {
    let max_window_keys = distributed_max_window_keys(pool_count).max(BULK_DELETE_MIN_WINDOW_KEYS);
    let mut identities: BTreeMap<String, usize> = BTreeMap::new();
    let mut key_slots: Vec<usize> = Vec::new();
    let mut ordinals: Vec<usize> = Vec::with_capacity(objects.len());

    for object in &objects {
        let identity =
            object_name_disk_identity(&object.object_name, backslash_is_separator).into_owned();
        let ordinal = *identities.entry(identity).or_insert_with(|| {
            key_slots.push(0);
            key_slots.len() - 1
        });
        key_slots[ordinal] += 1;
        ordinals.push(ordinal);
    }

    if !delete_paths_are_independent(identities.keys().map(String::as_str), fold_case) {
        return vec![objects.into_iter().enumerate().collect()];
    }

    let key_count = key_slots.len();
    let repeated = key_slots.iter().filter(|&&slots| slots > 1).count();
    let mut assignments = Vec::with_capacity(key_count);

    if distributed && repeated > 0 && repeated < key_count {
        let repeated_lanes = (repeated * BULK_DELETE_MAX_WINDOWS)
            .div_ceil(key_count)
            .min(BULK_DELETE_MAX_WINDOWS - 1);
        let repeated_width = repeated.div_ceil(repeated_lanes).clamp(1, max_window_keys);
        let repeated_windows = repeated.div_ceil(repeated_width);
        let single_lanes = BULK_DELETE_MAX_WINDOWS
            .saturating_sub(repeated_windows)
            .max(1);
        let single_width = (key_count - repeated)
            .div_ceil(single_lanes)
            .clamp(BULK_DELETE_MIN_WINDOW_KEYS, max_window_keys);
        let (mut next_repeated, mut next_single) = (0usize, 0usize);
        for slots in key_slots {
            let window = if slots > 1 {
                let index = next_repeated / repeated_width;
                next_repeated += 1;
                index
            } else {
                let index = repeated_windows + next_single / single_width;
                next_single += 1;
                index
            };
            assignments.push(window);
        }
    } else {
        let width = if distributed {
            key_count
                .div_ceil(BULK_DELETE_MAX_WINDOWS)
                .clamp(BULK_DELETE_MIN_WINDOW_KEYS, max_window_keys)
        } else {
            BULK_DELETE_MIN_WINDOW_KEYS
        };
        assignments.extend((0..key_count).map(|i| i / width));
    }

    let window_count = assignments.iter().copied().max().map_or(0, |n| n + 1);
    let mut windows: Vec<Vec<(usize, SimObjectToDelete)>> =
        (0..window_count).map(|_| Vec::new()).collect();
    for (index, (object, ordinal)) in objects.into_iter().zip(ordinals).enumerate() {
        windows[assignments[ordinal]].push((index, object));
    }
    windows
}

/// Plan lock windows for a `DeleteObjects` batch (`#9707`, single-pool distributed cap `32`).
pub fn delete_lock_windows(
    objects: Vec<SimObjectToDelete>,
    distributed: bool,
    fold_case: bool,
    backslash_is_separator: bool,
) -> Vec<Vec<(usize, SimObjectToDelete)>> {
    delete_lock_windows_for_pools(objects, distributed, 1, fold_case, backslash_is_separator)
}

/// Shared per-`(pool, set)` bulk-delete I/O permit table (`#9893`).
#[derive(Default)]
pub struct BulkDeleteIoBudget {
    sets: Mutex<BTreeMap<(usize, usize), Arc<BulkDeleteSetIo>>>,
}

impl BulkDeleteIoBudget {
    pub fn for_set(&self, pool: usize, set: usize) -> Arc<BulkDeleteSetIo> {
        Arc::clone(
            self.sets
                .lock()
                .expect("BulkDeleteIoBudget lock")
                .entry((pool, set))
                .or_default(),
        )
    }
}

/// Per-erasure-set concurrency semaphores and peak-occupancy telemetry (`#9893`).
pub struct BulkDeleteSetIo {
    pub source_reads: Semaphore,
    pub journal_publications: Semaphore,
    active_reads: AtomicUsize,
    peak_reads: AtomicUsize,
    total_reads: AtomicUsize,
    active_journals: AtomicUsize,
    peak_journals: AtomicUsize,
    total_journals: AtomicUsize,
}

impl Default for BulkDeleteSetIo {
    fn default() -> Self {
        Self {
            source_reads: Semaphore::new(BULK_DELETE_SOURCE_READS),
            journal_publications: Semaphore::new(BULK_DELETE_JOURNAL_PUBLICATIONS),
            active_reads: AtomicUsize::new(0),
            peak_reads: AtomicUsize::new(0),
            total_reads: AtomicUsize::new(0),
            active_journals: AtomicUsize::new(0),
            peak_journals: AtomicUsize::new(0),
            total_journals: AtomicUsize::new(0),
        }
    }
}

impl BulkDeleteSetIo {
    fn record_read_enter(&self) {
        self.total_reads.fetch_add(1, Ordering::Relaxed);
        let active = self.active_reads.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak_reads.fetch_max(active, Ordering::SeqCst);
    }

    fn record_read_exit(&self) {
        self.active_reads.fetch_sub(1, Ordering::SeqCst);
    }

    fn record_journal_enter(&self) {
        self.total_journals.fetch_add(1, Ordering::Relaxed);
        let active = self.active_journals.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak_journals.fetch_max(active, Ordering::SeqCst);
    }

    fn record_journal_exit(&self) {
        self.active_journals.fetch_sub(1, Ordering::SeqCst);
    }

    pub fn peak_reads(&self) -> usize {
        self.peak_reads.load(Ordering::SeqCst)
    }

    pub fn peak_journals(&self) -> usize {
        self.peak_journals.load(Ordering::SeqCst)
    }
}

/// Deduplication identity for replication, audit, and metrics side effects (`#9707`).
pub fn delete_objects_action_identity(
    deleted: &SimDeletedObject,
    requested_version_id: Option<Uuid>,
) -> (String, Option<Uuid>, bool) {
    let creates_delete_marker = deleted.delete_marker && requested_version_id.is_none();
    let (action_key, target_version) = if creates_delete_marker {
        (
            deleted
                .coalesced_delete_marker_key
                .as_ref()
                .unwrap_or(&deleted.object_name),
            deleted.delete_marker_version_id,
        )
    } else {
        (
            &deleted.object_name,
            deleted.version_id.or(requested_version_id),
        )
    };
    (
        action_key.clone(),
        target_version.filter(|version| !version.is_nil()),
        creates_delete_marker,
    )
}

fn project_coalesced_marker_results(
    deleted: &mut [SimDeletedObject],
    errors: &mut [Option<BulkDeleteError>],
    accounting: &mut [Option<SimDeleteAccounting>],
    coalesced_slots: &[(usize, usize)],
) {
    for &(slot, representative) in coalesced_slots {
        if errors[slot].is_some() {
            continue;
        }
        if let Some(error) = errors[representative] {
            errors[slot] = Some(error);
            continue;
        }
        let mut committed = deleted[representative].clone();
        if committed.coalesced_delete_marker_key.is_none() {
            committed.coalesced_delete_marker_key = Some(decode_dir_object(&committed.object_name));
        }
        committed.object_name = std::mem::take(&mut deleted[slot].object_name);
        deleted[slot] = committed;
        accounting[slot] = None;
    }
}

fn batch_delete_group_generation<'a>(
    group_indices: &[usize],
    objects: &[SimObjectToDelete],
    generations: &'a BTreeMap<String, CurrentDeleteGeneration>,
) -> Result<Option<&'a CurrentDeleteGeneration>, BulkDeleteError> {
    let mut observed = group_indices
        .iter()
        .filter_map(|&idx| generations.get(&objects[idx].object_name));
    let expected = observed.next();
    if let Some(expected) = expected
        && observed.any(|generation| generation != expected)
    {
        return Err(BulkDeleteError::PreconditionFailed);
    }
    Ok(expected)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum BucketVersioningMode {
    Unversioned,
    Enabled,
    Suspended,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct StoredVersion {
    /// `None` represents the `"null"` version ID (used in Unversioned or Suspended mode).
    version_id: Option<Uuid>,
    seq: u64,
    mod_time_secs: i64,
    data_dir: Option<Uuid>,
    is_delete_marker: bool,
    worm_locked: bool,
    etag: String,
    payload: Vec<u8>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct ObjectVersionHistory {
    logical_name: String,
    next_seq: u64,
    versions: Vec<StoredVersion>,
}

impl ObjectVersionHistory {
    fn latest(&self) -> Option<&StoredVersion> {
        self.versions.iter().max_by_key(|v| v.seq)
    }

    fn has_older_null_version(&self) -> bool {
        let Some(latest) = self.latest() else {
            return false;
        };
        self.versions
            .iter()
            .any(|v| v.version_id.is_none_or(|id| id.is_nil()) && v.seq <= latest.seq)
    }

    fn find_version(&self, version_id: Option<Uuid>) -> Option<&StoredVersion> {
        let want_null = version_id.is_none_or(|id| id.is_nil());
        self.versions.iter().find(|v| {
            if want_null {
                v.version_id.is_none_or(|id| id.is_nil())
            } else {
                v.version_id == version_id
            }
        })
    }
}

/// Abort a spawned child async task if its awaiting parent future is cancelled.
struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl<T> std::future::Future for AbortOnDrop<T> {
    type Output = Result<T, tokio::task::JoinError>;

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        std::pin::Pin::new(&mut self.0).poll(cx)
    }
}

fn poll_once_ready<F: std::future::Future>(fut: std::pin::Pin<&mut F>) -> Option<F::Output> {
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match fut.poll(&mut cx) {
        std::task::Poll::Ready(out) => Some(out),
        std::task::Poll::Pending => None,
    }
}

/// Simulated per-disk `DiskBlockingQueue` lane (`crates/ecstore/src/disk/os.rs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SimDiskBlockingLane {
    /// Raw unleased foreground / isolated operations: strictly 1 worker per disk.
    Foreground,
    /// Path-leased namespace mutations (`#10809`): `leased_mutation_workers_per_disk`
    /// workers per disk (`MAX_NAMESPACE_WORKERS_PER_DISK = 4` by default; `1` pre-`#10809`).
    LeasedMutation,
}

type DiskPathLockMap = BTreeMap<(String, String), Arc<tokio::sync::Mutex<()>>>;

/// Per-disk blocking worker queue identified by `(node_id, local_disk_idx)`.
struct SimDiskBlockingQueue {
    node_id: String,
    local_disk_idx: usize,
    foreground: Arc<Semaphore>,
    leased_mutation: Arc<Semaphore>,
    leased_mutation_workers_per_disk: usize,
    /// Per-disk `(bucket, physical_key)` path serialization locks (`lookup_namespace_mutation_lock`).
    path_locks: Mutex<DiskPathLockMap>,
    queued_foreground_waiters: AtomicUsize,
    active_foreground_workers: AtomicUsize,
    peak_foreground_workers: AtomicUsize,
    queued_leased_waiters: AtomicUsize,
    active_leased_workers: AtomicUsize,
    peak_leased_workers: AtomicUsize,
}

impl SimDiskBlockingQueue {
    fn new(
        node_id: String,
        local_disk_idx: usize,
        leased_mutation_workers_per_disk: usize,
    ) -> Arc<Self> {
        assert!(
            leased_mutation_workers_per_disk >= 1,
            "leased_mutation_workers_per_disk must be >= 1"
        );
        Arc::new(Self {
            node_id,
            local_disk_idx,
            foreground: Arc::new(Semaphore::new(FOREGROUND_WORKERS_PER_DISK)),
            leased_mutation: Arc::new(Semaphore::new(leased_mutation_workers_per_disk)),
            leased_mutation_workers_per_disk,
            path_locks: Mutex::new(BTreeMap::new()),
            queued_foreground_waiters: AtomicUsize::new(0),
            active_foreground_workers: AtomicUsize::new(0),
            peak_foreground_workers: AtomicUsize::new(0),
            queued_leased_waiters: AtomicUsize::new(0),
            active_leased_workers: AtomicUsize::new(0),
            peak_leased_workers: AtomicUsize::new(0),
        })
    }

    fn identity(&self) -> (&str, usize) {
        (&self.node_id, self.local_disk_idx)
    }

    fn max_workers(&self, lane: SimDiskBlockingLane) -> usize {
        match lane {
            SimDiskBlockingLane::Foreground => FOREGROUND_WORKERS_PER_DISK,
            SimDiskBlockingLane::LeasedMutation => self.leased_mutation_workers_per_disk,
        }
    }

    fn lookup_path_lock(&self, bucket: &str, physical_key: &str) -> Arc<tokio::sync::Mutex<()>> {
        Arc::clone(
            self.path_locks
                .lock()
                .expect("SimDiskBlockingQueue path_locks")
                .entry((bucket.to_string(), physical_key.to_string()))
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }

    fn is_path_locked(&self, bucket: &str, physical_key: &str) -> bool {
        let lock = self
            .path_locks
            .lock()
            .expect("SimDiskBlockingQueue path_locks")
            .get(&(bucket.to_string(), physical_key.to_string()))
            .cloned();
        lock.is_some_and(|mutex| mutex.try_lock().is_err())
    }

    fn inc_queued(&self, lane: SimDiskBlockingLane) {
        match lane {
            SimDiskBlockingLane::Foreground => {
                self.queued_foreground_waiters
                    .fetch_add(1, Ordering::SeqCst);
            }
            SimDiskBlockingLane::LeasedMutation => {
                self.queued_leased_waiters.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    fn enter_worker(&self, lane: SimDiskBlockingLane) {
        match lane {
            SimDiskBlockingLane::Foreground => {
                self.queued_foreground_waiters
                    .fetch_sub(1, Ordering::SeqCst);
                let active = self
                    .active_foreground_workers
                    .fetch_add(1, Ordering::SeqCst)
                    + 1;
                self.peak_foreground_workers
                    .fetch_max(active, Ordering::SeqCst);
            }
            SimDiskBlockingLane::LeasedMutation => {
                self.queued_leased_waiters.fetch_sub(1, Ordering::SeqCst);
                let active = self.active_leased_workers.fetch_add(1, Ordering::SeqCst) + 1;
                self.peak_leased_workers.fetch_max(active, Ordering::SeqCst);
            }
        }
    }

    fn exit_worker(&self, lane: SimDiskBlockingLane) {
        match lane {
            SimDiskBlockingLane::Foreground => {
                self.active_foreground_workers
                    .fetch_sub(1, Ordering::SeqCst);
            }
            SimDiskBlockingLane::LeasedMutation => {
                self.active_leased_workers.fetch_sub(1, Ordering::SeqCst);
            }
        }
    }

    fn enqueue_on_lane<T, F, Fut>(
        self: &Arc<Self>,
        lane: SimDiskBlockingLane,
        lease: Option<Arc<SimNamespaceMutationLease>>,
        op: F,
    ) -> tokio::sync::oneshot::Receiver<T>
    where
        T: Send + 'static,
        F: FnOnce() -> Fut + Send + 'static,
        Fut: std::future::Future<Output = T> + Send + 'static,
    {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let queue = Arc::clone(self);
        queue.inc_queued(lane);
        // Spawn a non-aborted blocking worker job matching `os.rs:6305-6325`:
        // cancelling/aborting the async caller drops `rx`, while `_lease` and
        // the per-disk worker permit remain held until `op()` completes.
        tokio::spawn(async move {
            let _lease = lease;
            let sem = match lane {
                SimDiskBlockingLane::Foreground => Arc::clone(&queue.foreground),
                SimDiskBlockingLane::LeasedMutation => Arc::clone(&queue.leased_mutation),
            };
            let permit = sem
                .acquire_owned()
                .await
                .expect("SimDiskBlockingQueue lane semaphore closed");
            queue.enter_worker(lane);
            let out = op().await;
            queue.exit_worker(lane);
            drop(permit);
            drop(_lease);
            let _ = tx.send(out);
        });
        rx
    }
}

/// Set-wide `(bucket, physical_key)` namespace lock guard (`_namespace_owner` in `os.rs`).
///
/// Released only when both the outer bulk-delete window and every in-flight
/// per-disk blocking worker holding a clone of this lease have finished.
struct SimNamespaceKeyLease {
    store: Arc<SimBulkDeleteStore>,
    bucket: String,
    physical_key: String,
}

impl Drop for SimNamespaceKeyLease {
    fn drop(&mut self) {
        self.store
            .release_locks(&self.bucket, std::slice::from_ref(&self.physical_key));
    }
}

/// Per-disk path mutation lease (`NamespaceMutationLease` in `crates/ecstore/src/disk/os.rs:3819`).
struct SimNamespaceMutationLease {
    _path_guard: tokio::sync::OwnedMutexGuard<()>,
    _namespace_owner: Option<Arc<SimNamespaceKeyLease>>,
    blocking_queue: Arc<SimDiskBlockingQueue>,
}

fn enqueue_cancellable_blocking_namespace_operation<T, F, Fut>(
    lease: Arc<SimNamespaceMutationLease>,
    op: F,
) -> tokio::sync::oneshot::Receiver<T>
where
    T: Send + 'static,
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = T> + Send + 'static,
{
    let queue = Arc::clone(&lease.blocking_queue);
    queue.enqueue_on_lane(SimDiskBlockingLane::LeasedMutation, Some(lease), op)
}

/// Deterministic slow-unlink pause hook for testing early window lock release
/// and per-disk `DiskBlockingQueue` worker contention (`#9707`, `#10775`, `#10809`).
struct SlowUnlinkHook {
    target_bucket: Option<String>,
    target_physical_key: String,
    target_disk_idx: Option<usize>,
    entered: Arc<Notify>,
    release: Arc<Notify>,
    armed: Mutex<bool>,
}

/// Simulated distributed erasure store modeling PR `#9707`, `#9893`, `#9892-B4`, `#9991`, and `#10809`.
struct SimBulkDeleteStore {
    topology: TopologySpec,
    clock: SimClock,
    rng: SimRng,
    disks: Vec<SimDiskIo>,
    disk_queues: Vec<Arc<SimDiskBlockingQueue>>,
    online_mask: Mutex<Vec<bool>>,
    bucket_versioning: Mutex<BTreeMap<String, BucketVersioningMode>>,
    bucket_incarnations: Mutex<BTreeMap<String, Uuid>>,
    /// Active physical key locks held per `(bucket, physical_identity)`.
    active_locks: Mutex<BTreeSet<(String, String)>>,
    peak_held_locks: AtomicUsize,
    /// Per-spelling metadata cache invalidation counts per `(bucket, wire_spelling)`.
    cache_invalidations: Mutex<BTreeMap<(String, String), usize>>,
    slow_unlinks: Mutex<Vec<Arc<SlowUnlinkHook>>>,
    /// Concurrency telemetry for parallel suspended-bucket null-version lock checks (`#9991`).
    active_null_lock_checks: AtomicUsize,
    peak_null_lock_checks: AtomicUsize,
    total_null_lock_checks: AtomicUsize,
    /// Window execution telemetry (`#9991`).
    active_windows: AtomicUsize,
    peak_active_windows: AtomicUsize,
    last_planned_window_count: AtomicUsize,
    /// Fault hook forcing `ReadQuorumNotMet` during Step 4b null-version lock checks.
    fail_null_lock_read_quorum: AtomicBool,
    /// Deterministic per-op virtual I/O latencies in milliseconds.
    read_latency_ms: u64,
    journal_latency_ms: u64,
}

async fn write_history_durable(
    disk: &SimDiskIo,
    bucket: &str,
    physical_key: &str,
    history: &ObjectVersionHistory,
) -> Result<(), DiskError> {
    let path = format!("{bucket}/{physical_key}/xl.meta");
    let parent = path.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
    if !parent.is_empty() {
        disk.create_dir_all(parent).await?;
    }
    let tmp = format!("{path}.tmp");
    let bytes = serde_json::to_vec(history).expect("serialize ObjectVersionHistory");
    disk.write_file(&tmp, Bytes::from(bytes)).await?;
    disk.fsync_file(&tmp).await?;
    disk.rename(&tmp, &path).await?;
    disk.fsync_file(&path).await?;
    if !parent.is_empty() {
        fsync_dir_chain(disk, parent).await?;
    }
    Ok(())
}

async fn read_history_from_disk(
    disk: &SimDiskIo,
    bucket: &str,
    physical_key: &str,
) -> Option<ObjectVersionHistory> {
    let path = format!("{bucket}/{physical_key}/xl.meta");
    let bytes = disk.read_file(&path).await.ok()?;
    serde_json::from_slice(&bytes).ok()
}

impl SimBulkDeleteStore {
    fn new(
        topology: TopologySpec,
        clock: SimClock,
        rng: SimRng,
        read_latency_ms: u64,
        journal_latency_ms: u64,
    ) -> Arc<Self> {
        Self::new_with_leased_workers(
            topology,
            clock,
            rng,
            read_latency_ms,
            journal_latency_ms,
            MAX_NAMESPACE_WORKERS_PER_DISK,
        )
    }

    fn new_with_leased_workers(
        topology: TopologySpec,
        clock: SimClock,
        rng: SimRng,
        read_latency_ms: u64,
        journal_latency_ms: u64,
        leased_mutation_workers_per_disk: usize,
    ) -> Arc<Self> {
        let drives_per_node = topology.drives_per_node.max(1);
        let disks: Vec<SimDiskIo> = (0..topology.total_drives)
            .map(|i| {
                SimDiskIo::new(
                    format!("bd-{}-d{i}", topology.name),
                    rng.fork(&format!("disk-{i}")),
                )
            })
            .collect();
        let disk_queues: Vec<Arc<SimDiskBlockingQueue>> = (0..topology.total_drives)
            .map(|i| {
                let node_id = format!("n{}", i / drives_per_node + 1);
                let local_disk_idx = i % drives_per_node;
                SimDiskBlockingQueue::new(node_id, local_disk_idx, leased_mutation_workers_per_disk)
            })
            .collect();
        let online_mask = vec![true; topology.total_drives];
        Arc::new(Self {
            topology,
            clock,
            rng,
            disks,
            disk_queues,
            online_mask: Mutex::new(online_mask),
            bucket_versioning: Mutex::new(BTreeMap::new()),
            bucket_incarnations: Mutex::new(BTreeMap::new()),
            active_locks: Mutex::new(BTreeSet::new()),
            peak_held_locks: AtomicUsize::new(0),
            cache_invalidations: Mutex::new(BTreeMap::new()),
            slow_unlinks: Mutex::new(Vec::new()),
            active_null_lock_checks: AtomicUsize::new(0),
            peak_null_lock_checks: AtomicUsize::new(0),
            total_null_lock_checks: AtomicUsize::new(0),
            active_windows: AtomicUsize::new(0),
            peak_active_windows: AtomicUsize::new(0),
            last_planned_window_count: AtomicUsize::new(0),
            fail_null_lock_read_quorum: AtomicBool::new(false),
            read_latency_ms,
            journal_latency_ms,
        })
    }

    fn create_bucket(&self, bucket: &str, mode: BucketVersioningMode) -> Uuid {
        let incarnation = self.rng.gen_uuid_v4();
        self.bucket_versioning
            .lock()
            .expect("versioning")
            .insert(bucket.to_string(), mode);
        self.bucket_incarnations
            .lock()
            .expect("incarnations")
            .insert(bucket.to_string(), incarnation);
        incarnation
    }

    fn set_bucket_versioning(&self, bucket: &str, mode: BucketVersioningMode) {
        self.bucket_versioning
            .lock()
            .expect("versioning")
            .insert(bucket.to_string(), mode);
    }

    fn set_online_drive_count(&self, online: usize) {
        let mut mask = self.online_mask.lock().expect("online mask");
        for (idx, flag) in mask.iter_mut().enumerate() {
            *flag = idx < online;
        }
    }

    fn online_indices(&self) -> Vec<usize> {
        self.online_mask
            .lock()
            .expect("online mask")
            .iter()
            .enumerate()
            .filter_map(|(i, &up)| up.then_some(i))
            .collect()
    }

    fn try_acquire_lock(&self, bucket: &str, physical_key: &str) -> bool {
        let mut locks = self.active_locks.lock().expect("active locks");
        let acquired = locks.insert((bucket.to_string(), physical_key.to_string()));
        if acquired {
            self.peak_held_locks
                .fetch_max(locks.len(), Ordering::SeqCst);
        }
        acquired
    }

    fn release_locks(&self, bucket: &str, keys: &[String]) {
        let mut locks = self.active_locks.lock().expect("active locks");
        for k in keys {
            locks.remove(&(bucket.to_string(), k.clone()));
        }
    }

    fn try_acquire_key_lease(
        self: &Arc<Self>,
        bucket: &str,
        physical_key: &str,
    ) -> Option<Arc<SimNamespaceKeyLease>> {
        self.try_acquire_lock(bucket, physical_key).then(|| {
            Arc::new(SimNamespaceKeyLease {
                store: Arc::clone(self),
                bucket: bucket.to_string(),
                physical_key: physical_key.to_string(),
            })
        })
    }

    async fn acquire_disk_namespace_mutation_lease(
        &self,
        disk_idx: usize,
        bucket: &str,
        physical_key: &str,
        namespace_owner: Option<Arc<SimNamespaceKeyLease>>,
    ) -> Arc<SimNamespaceMutationLease> {
        let queue = Arc::clone(&self.disk_queues[disk_idx]);
        let path_mutex = queue.lookup_path_lock(bucket, physical_key);
        let path_guard = path_mutex.lock_owned().await;
        Arc::new(SimNamespaceMutationLease {
            _path_guard: path_guard,
            _namespace_owner: namespace_owner,
            blocking_queue: queue,
        })
    }

    fn is_disk_path_locked(&self, disk_idx: usize, bucket: &str, physical_key: &str) -> bool {
        self.disk_queues[disk_idx].is_path_locked(bucket, physical_key)
    }

    fn active_lock_count(&self) -> usize {
        self.active_locks.lock().expect("active locks").len()
    }

    fn active_leased_workers(&self, disk_idx: usize) -> usize {
        self.disk_queues[disk_idx]
            .active_leased_workers
            .load(Ordering::SeqCst)
    }

    fn peak_leased_workers(&self, disk_idx: usize) -> usize {
        self.disk_queues[disk_idx]
            .peak_leased_workers
            .load(Ordering::SeqCst)
    }

    fn queued_leased_waiters(&self, disk_idx: usize) -> usize {
        self.disk_queues[disk_idx]
            .queued_leased_waiters
            .load(Ordering::SeqCst)
    }

    fn active_foreground_workers(&self, disk_idx: usize) -> usize {
        self.disk_queues[disk_idx]
            .active_foreground_workers
            .load(Ordering::SeqCst)
    }

    fn peak_foreground_workers(&self, disk_idx: usize) -> usize {
        self.disk_queues[disk_idx]
            .peak_foreground_workers
            .load(Ordering::SeqCst)
    }

    fn queued_foreground_waiters(&self, disk_idx: usize) -> usize {
        self.disk_queues[disk_idx]
            .queued_foreground_waiters
            .load(Ordering::SeqCst)
    }

    fn is_locked(&self, bucket: &str, physical_key: &str) -> bool {
        self.active_locks
            .lock()
            .expect("active locks")
            .contains(&(bucket.to_string(), physical_key.to_string()))
    }

    fn invalidate_cache_spelling(&self, bucket: &str, wire_spelling: &str) {
        let mut inv = self
            .cache_invalidations
            .lock()
            .expect("cache invalidations");
        *inv.entry((bucket.to_string(), wire_spelling.to_string()))
            .or_insert(0) += 1;
    }

    fn cache_invalidation_count(&self, bucket: &str, wire_spelling: &str) -> usize {
        self.cache_invalidations
            .lock()
            .expect("cache invalidations")
            .get(&(bucket.to_string(), wire_spelling.to_string()))
            .copied()
            .unwrap_or(0)
    }

    fn reset_cache_invalidations(&self) {
        self.cache_invalidations
            .lock()
            .expect("cache invalidations")
            .clear();
    }

    fn install_slow_unlink(&self, physical_key: &str) -> (Arc<Notify>, Arc<Notify>) {
        self.install_slow_unlink_scoped(None, physical_key, None)
    }

    fn install_slow_unlink_for_bucket_on_disk(
        &self,
        bucket: &str,
        physical_key: &str,
        disk_idx: usize,
    ) -> (Arc<Notify>, Arc<Notify>) {
        self.install_slow_unlink_scoped(Some(bucket.to_string()), physical_key, Some(disk_idx))
    }

    fn install_slow_unlink_scoped(
        &self,
        target_bucket: Option<String>,
        physical_key: &str,
        target_disk_idx: Option<usize>,
    ) -> (Arc<Notify>, Arc<Notify>) {
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        self.slow_unlinks
            .lock()
            .expect("slow unlinks")
            .push(Arc::new(SlowUnlinkHook {
                target_bucket,
                target_physical_key: physical_key.to_string(),
                target_disk_idx,
                entered: Arc::clone(&entered),
                release: Arc::clone(&release),
                armed: Mutex::new(true),
            }));
        (entered, release)
    }

    fn take_matching_slow_unlink(
        &self,
        bucket: &str,
        physical_key: &str,
        disk_idx: usize,
    ) -> Option<Arc<SlowUnlinkHook>> {
        let hooks = self.slow_unlinks.lock().expect("slow unlinks").clone();
        for hook in hooks {
            let bucket_ok = hook.target_bucket.as_deref().is_none_or(|b| b == bucket);
            let disk_ok = hook.target_disk_idx.is_none_or(|d| d == disk_idx);
            if bucket_ok && disk_ok && hook.target_physical_key == physical_key {
                let mut armed = hook.armed.lock().expect("slow unlink armed");
                if *armed {
                    *armed = false;
                    return Some(Arc::clone(&hook));
                }
            }
        }
        None
    }

    async fn read_quorum_history(
        &self,
        bucket: &str,
        physical_key: &str,
    ) -> Result<Option<ObjectVersionHistory>, BulkDeleteError> {
        let online = self.online_indices();
        if online.len() < self.topology.read_quorum {
            return Err(BulkDeleteError::ReadQuorumNotMet);
        }
        let mut best: Option<ObjectVersionHistory> = None;
        for idx in online {
            if let Some(hist) = read_history_from_disk(&self.disks[idx], bucket, physical_key).await
                && best.as_ref().is_none_or(|cur| hist.next_seq > cur.next_seq)
            {
                best = Some(hist);
            }
        }
        Ok(best)
    }

    async fn put_object(
        &self,
        bucket: &str,
        wire_key: &str,
        payload: &[u8],
        worm_locked: bool,
        backslash_is_separator: bool,
    ) -> Result<StoredVersion, BulkDeleteError> {
        let encoded = encode_dir_object(wire_key);
        let physical_key = object_name_disk_identity(&encoded, backslash_is_separator).into_owned();
        if !self.try_acquire_lock(bucket, &physical_key) {
            return Err(BulkDeleteError::LockUnavailable);
        }
        let result = self
            .put_object_locked(bucket, &physical_key, wire_key, payload, worm_locked)
            .await;
        self.release_locks(bucket, &[physical_key]);
        result
    }

    async fn put_object_locked(
        &self,
        bucket: &str,
        physical_key: &str,
        logical_name: &str,
        payload: &[u8],
        worm_locked: bool,
    ) -> Result<StoredVersion, BulkDeleteError> {
        let online = self.online_indices();
        if online.len() < self.topology.write_quorum {
            return Err(BulkDeleteError::ErasureWriteQuorum);
        }
        let mode = self
            .bucket_versioning
            .lock()
            .expect("versioning")
            .get(bucket)
            .copied()
            .unwrap_or(BucketVersioningMode::Unversioned);

        let mut history = self
            .read_quorum_history(bucket, physical_key)
            .await?
            .unwrap_or_else(|| ObjectVersionHistory {
                logical_name: logical_name.to_string(),
                next_seq: 0,
                versions: Vec::new(),
            });
        history.next_seq += 1;
        let seq = history.next_seq;
        let key_rng = self.rng.fork(&format!("put:{bucket}:{physical_key}:{seq}"));
        let version_id = match mode {
            BucketVersioningMode::Enabled => Some(key_rng.gen_uuid_v4()),
            BucketVersioningMode::Unversioned | BucketVersioningMode::Suspended => None,
        };
        let entry = StoredVersion {
            version_id,
            seq,
            mod_time_secs: self.clock.now_unix_ms() / 1_000 + seq as i64,
            data_dir: Some(key_rng.gen_uuid_v4()),
            is_delete_marker: false,
            worm_locked,
            etag: sha256_hex(payload),
            payload: payload.to_vec(),
        };

        match mode {
            BucketVersioningMode::Unversioned => {
                history.versions.clear();
                history.versions.push(entry.clone());
            }
            BucketVersioningMode::Suspended => {
                history
                    .versions
                    .retain(|v| !v.version_id.is_none_or(|id| id.is_nil()));
                history.versions.push(entry.clone());
            }
            BucketVersioningMode::Enabled => {
                history.versions.push(entry.clone());
            }
        }

        for idx in online {
            write_history_durable(&self.disks[idx], bucket, physical_key, &history)
                .await
                .map_err(|_| BulkDeleteError::ErasureWriteQuorum)?;
        }
        Ok(entry)
    }

    async fn list_all_versions_from_disk(
        &self,
        disk_index: usize,
        bucket: &str,
    ) -> BTreeMap<String, Vec<StoredVersion>> {
        let prefix = format!("{bucket}/");
        let files: Vec<String> = self.disks[disk_index]
            .all_files()
            .into_iter()
            .filter(|path| path.starts_with(&prefix))
            .collect();
        let mut out = BTreeMap::new();
        for file in files {
            if !file.ends_with("/xl.meta") {
                continue;
            }
            if let Ok(raw) = self.disks[disk_index].read_file(&file).await
                && let Ok(hist) = serde_json::from_slice::<ObjectVersionHistory>(&raw)
                && !hist.versions.is_empty()
            {
                out.insert(hist.logical_name, hist.versions);
            }
        }
        out
    }

    fn crash_and_reboot_all(&self) {
        for disk in &self.disks {
            disk.crash_and_reboot();
        }
    }

    fn enable_alice_crash_semantics(&self) {
        for disk in &self.disks {
            disk.set_crash_semantics(CrashSemantics::DirtySubsetAndSectorTear);
        }
    }

    fn record_null_lock_enter(&self) {
        self.total_null_lock_checks.fetch_add(1, Ordering::Relaxed);
        let active = self.active_null_lock_checks.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak_null_lock_checks
            .fetch_max(active, Ordering::SeqCst);
    }

    fn record_null_lock_exit(&self) {
        self.active_null_lock_checks.fetch_sub(1, Ordering::SeqCst);
    }

    fn peak_null_lock_checks(&self) -> usize {
        self.peak_null_lock_checks.load(Ordering::SeqCst)
    }

    fn total_null_lock_checks(&self) -> usize {
        self.total_null_lock_checks.load(Ordering::SeqCst)
    }

    fn last_planned_window_count(&self) -> usize {
        self.last_planned_window_count.load(Ordering::SeqCst)
    }

    fn peak_active_windows(&self) -> usize {
        self.peak_active_windows.load(Ordering::SeqCst)
    }

    fn reset_window_telemetry(&self) {
        self.active_windows.store(0, Ordering::SeqCst);
        self.peak_active_windows.store(0, Ordering::SeqCst);
        self.last_planned_window_count.store(0, Ordering::SeqCst);
    }

    fn set_fail_null_lock_read_quorum(&self, fail: bool) {
        self.fail_null_lock_read_quorum
            .store(fail, Ordering::SeqCst);
    }

    /// Execute `DeleteObjects` with bounded lock windows (`#9707`, `#9991`),
    /// shared per-set I/O budget (`#9893`), per-row preconditions and degraded
    /// WORM preservation (`#9892-B4`), and per-spelling cache invalidation dedup.
    async fn delete_objects(
        self: &Arc<Self>,
        bucket: &str,
        objects: Vec<SimObjectToDelete>,
        mut opts: BulkDeleteOptions,
    ) -> (
        Vec<SimDeletedObject>,
        Vec<Option<BulkDeleteError>>,
        Vec<Option<SimDeleteAccounting>>,
    ) {
        let mode = self
            .bucket_versioning
            .lock()
            .expect("versioning")
            .get(bucket)
            .copied()
            .unwrap_or(BucketVersioningMode::Unversioned);

        let creates_latest_marker = |object: &SimObjectToDelete| {
            object.version_id.is_none()
                && matches!(
                    mode,
                    BucketVersioningMode::Enabled | BucketVersioningMode::Suspended
                )
        };

        // `#9991` Round-4: Windowing remains active whenever `objects.len() > BULK_DELETE_MIN_WINDOW_KEYS`
        // (`8`), and healthy multi-pool marker windowing is gated only when
        // `!opts.single_pool && opts.has_active_decommission_or_rebalance`.
        if objects.len() <= BULK_DELETE_MIN_WINDOW_KEYS
            || opts.no_lock
            || objects.iter().any(|o| o.delete_condition.is_some())
            || (!opts.single_pool
                && opts.has_active_decommission_or_rebalance
                && objects.iter().any(creates_latest_marker))
        {
            self.last_planned_window_count.store(1, Ordering::SeqCst);
            return self.delete_window_inner(bucket, objects, opts, 0).await;
        }

        let len = objects.len();
        let windows = delete_lock_windows_for_pools(
            objects,
            opts.distributed,
            opts.effective_pool_count(),
            opts.fold_case,
            opts.backslash_is_separator,
        );
        self.last_planned_window_count
            .store(windows.len(), Ordering::SeqCst);
        if windows.len() > 1 && opts.bulk_delete_io_budget.is_none() {
            opts.bulk_delete_io_budget = Some(Arc::default());
        }

        let mut deleted = vec![SimDeletedObject::default(); len];
        let mut errors = vec![None; len];
        let mut accounting = vec![None; len];

        // `#9991`: Distributed bulk delete bounds concurrent active windows to `2`
        // (`BULK_DELETE_DISTRIBUTED_WINDOW_CONCURRENCY`), while local uses `4`
        // (`BULK_DELETE_MAX_WINDOWS`). Inactive windows hold zero physical locks.
        let window_concurrency = if opts.distributed {
            BULK_DELETE_DISTRIBUTED_WINDOW_CONCURRENCY
        } else {
            BULK_DELETE_MAX_WINDOWS
        };
        let active_limit = Arc::new(Semaphore::new(window_concurrency));
        let mut join_handles = Vec::with_capacity(windows.len());

        for (win_idx, window) in windows.into_iter().enumerate() {
            let permit = active_limit
                .clone()
                .acquire_owned()
                .await
                .expect("window limit semaphore");
            let store = Arc::clone(self);
            let bucket_owned = bucket.to_string();
            let win_opts = opts.clone();
            join_handles.push(AbortOnDrop(tokio::spawn(async move {
                let _permit = permit;
                let cur = store.active_windows.fetch_add(1, Ordering::SeqCst) + 1;
                store.peak_active_windows.fetch_max(cur, Ordering::SeqCst);
                let (indices, entries): (Vec<usize>, Vec<SimObjectToDelete>) =
                    window.into_iter().unzip();
                let res = store
                    .delete_window_inner(&bucket_owned, entries, win_opts, win_idx)
                    .await;
                store.active_windows.fetch_sub(1, Ordering::SeqCst);
                (indices, res)
            })));
        }

        for handle in join_handles {
            let (indices, (w_deleted, w_errors, w_accounting)) =
                handle.await.expect("bulk delete window join");
            for (slot, ((d, e), a)) in indices
                .into_iter()
                .zip(w_deleted.into_iter().zip(w_errors).zip(w_accounting))
            {
                deleted[slot] = d;
                errors[slot] = e;
                accounting[slot] = a;
            }
        }

        (deleted, errors, accounting)
    }

    async fn delete_window_inner(
        self: &Arc<Self>,
        bucket: &str,
        objects: Vec<SimObjectToDelete>,
        opts: BulkDeleteOptions,
        window_index: usize,
    ) -> (
        Vec<SimDeletedObject>,
        Vec<Option<BulkDeleteError>>,
        Vec<Option<SimDeleteAccounting>>,
    ) {
        let len = objects.len();
        let mut del_objects: Vec<SimDeletedObject> = objects
            .iter()
            .map(|o| SimDeletedObject {
                object_name: o.object_name.clone(),
                version_id: o.version_id,
                ..Default::default()
            })
            .collect();
        let mut del_errs: Vec<Option<BulkDeleteError>> = vec![None; len];
        let mut accounting: Vec<Option<SimDeleteAccounting>> = vec![None; len];

        // Bucket incarnation fence check.
        if let Some(expected_inc) = opts.expected_bucket_incarnation_id {
            let current_inc = self
                .bucket_incarnations
                .lock()
                .expect("incarnations")
                .get(bucket)
                .copied();
            if current_inc != Some(expected_inc) {
                del_errs.fill(Some(BulkDeleteError::BucketIncarnationMismatch));
                return (del_objects, del_errs, accounting);
            }
        }

        // Compute physical disk identities (`lock_names`) using `__XLDIR__` + separator folding.
        let lock_names: Vec<String> = objects
            .iter()
            .map(|o| {
                let encoded = encode_dir_object(&o.object_name);
                object_name_disk_identity(&encoded, opts.backslash_is_separator).into_owned()
            })
            .collect();

        // 1. Acquire deduplicated physical write locks (sorted order, no deadlock).
        //    Each acquired lock is wrapped in an RAII `Arc<SimNamespaceKeyLease>` so
        //    normal completion releases at window exit while an aborted caller leaves
        //    any in-flight physical unlink's lease retained in its blocking worker.
        let mut window_leases: BTreeMap<String, Arc<SimNamespaceKeyLease>> = BTreeMap::new();
        let mut failed_locks: BTreeSet<String> = BTreeSet::new();
        if !opts.no_lock {
            let unique_locks: BTreeSet<String> = lock_names.iter().cloned().collect();
            for key in unique_locks {
                if let Some(lease) = self.try_acquire_key_lease(bucket, &key) {
                    window_leases.insert(key, lease);
                } else {
                    failed_locks.insert(key);
                }
            }
            for (idx, lock_key) in lock_names.iter().enumerate() {
                if failed_locks.contains(lock_key) {
                    del_errs[idx] = Some(BulkDeleteError::LockUnavailable);
                    del_objects[idx].object_name.clear();
                }
            }
        }

        // 2. Pre-delete metadata cache invalidation deduplicated per wire spelling (`HashSet<&str>`).
        let mut invalidated_names: HashSet<&str> = HashSet::new();
        for object in &objects {
            if invalidated_names.insert(object.object_name.as_str()) {
                self.invalidate_cache_spelling(bucket, &object.object_name);
            }
        }
        invalidated_names.clear();

        let mode = self
            .bucket_versioning
            .lock()
            .expect("versioning")
            .get(bucket)
            .copied()
            .unwrap_or(BucketVersioningMode::Unversioned);

        let can_share_result = |object: &SimObjectToDelete| {
            object.expected_identity.is_none()
                && !object.synthetic_version_id
                && !object.has_replication_fields
                && !opts.replication_request
                && !opts.data_movement
                && !opts.has_http_preconditions
        };

        // 3. Coalesce identical unguarded versionless delete-marker rows before source read.
        let mut marker_representatives: HashMap<&str, usize> = HashMap::new();
        let mut duplicate_markers: Vec<(usize, usize)> = Vec::new();
        let mut admitted_for_read: Vec<bool> = vec![false; len];

        for (idx, object) in objects.iter().enumerate() {
            if del_errs[idx].is_some() {
                continue;
            }
            let guarded = opts
                .current_generations
                .as_ref()
                .is_some_and(|g| g.contains_key(&object.object_name));
            let creates_dm = object.version_id.is_none()
                && matches!(
                    mode,
                    BucketVersioningMode::Enabled | BucketVersioningMode::Suspended
                );
            if creates_dm && !guarded && can_share_result(object) {
                let rep = *marker_representatives
                    .entry(object.object_name.as_str())
                    .or_insert(idx);
                if rep != idx {
                    duplicate_markers.push((idx, rep));
                    continue;
                }
            }
            admitted_for_read[idx] = true;
        }

        // 4. Source metadata read phase bounded by shared per-set `BULK_DELETE_SOURCE_READS` (16).
        let set_io = opts
            .bulk_delete_io_budget
            .as_ref()
            .map(|budget| budget.for_set(opts.pool_index, opts.set_index));

        let mut source_histories: BTreeMap<
            usize,
            Result<Option<ObjectVersionHistory>, BulkDeleteError>,
        > = BTreeMap::new();
        let read_indices: Vec<usize> = (0..len).filter(|&i| admitted_for_read[i]).collect();

        for chunk in read_indices.chunks(BULK_DELETE_SOURCE_READS) {
            let mut handles = Vec::with_capacity(chunk.len());
            for &idx in chunk {
                let store = Arc::clone(self);
                let bucket_owned = bucket.to_string();
                let phys_key = lock_names[idx].clone();
                let set_io_ref = set_io.clone();
                handles.push(AbortOnDrop(tokio::spawn(async move {
                    let _permit = match &set_io_ref {
                        Some(io) => {
                            let p = io.source_reads.acquire().await.expect("source_reads sem");
                            io.record_read_enter();
                            Some(p)
                        }
                        None => None,
                    };
                    if store.read_latency_ms > 0 {
                        store
                            .clock
                            .advance(Duration::from_millis(store.read_latency_ms));
                    }
                    tokio::task::yield_now().await;
                    let res = store.read_quorum_history(&bucket_owned, &phys_key).await;
                    if let Some(io) = &set_io_ref {
                        io.record_read_exit();
                    }
                    (idx, res)
                })));
            }
            for h in handles {
                let (idx, res) = h.await.expect("source read join");
                source_histories.insert(idx, res);
            }
        }

        // 4b. Parallel suspended-bucket null-version lock checks (`#9991` Round-4):
        //     Matching `check_null_version_object_lock_delete_inner` + `prefetch_batch_delete_source_read`:
        //     trigger the `"null"` version lock lookup ONLY when `mode == Suspended`,
        //     `object.version_id.is_none()`, AND the latest version is non-null (`!v.is_nil()`).
        //     Any quorum error (`ReadQuorumNotMet`) MUST be propagated into `del_errs[idx]`.
        let mut suspended_null_checks: BTreeMap<usize, Result<bool, BulkDeleteError>> =
            BTreeMap::new();
        if mode == BucketVersioningMode::Suspended {
            let null_check_indices: Vec<usize> = read_indices
                .iter()
                .copied()
                .filter(|&idx| {
                    objects[idx].version_id.is_none()
                        && matches!(
                            source_histories.get(&idx),
                            Some(Ok(Some(hist)))
                                if hist
                                    .latest()
                                    .and_then(|v| v.version_id)
                                    .is_some_and(|v| !v.is_nil())
                        )
                })
                .collect();
            for chunk in null_check_indices.chunks(BULK_DELETE_SOURCE_READS) {
                let mut handles = Vec::with_capacity(chunk.len());
                for &idx in chunk {
                    let store = Arc::clone(self);
                    let bucket_owned = bucket.to_string();
                    let phys_key = lock_names[idx].clone();
                    let set_io_ref = set_io.clone();
                    handles.push(AbortOnDrop(tokio::spawn(async move {
                        let _permit = match &set_io_ref {
                            Some(io) => {
                                let p = io.source_reads.acquire().await.expect("source_reads sem");
                                io.record_read_enter();
                                Some(p)
                            }
                            None => None,
                        };
                        store.record_null_lock_enter();
                        tokio::task::yield_now().await;
                        let check_res = if store.fail_null_lock_read_quorum.load(Ordering::SeqCst) {
                            Err(BulkDeleteError::ReadQuorumNotMet)
                        } else {
                            store
                                .read_quorum_history(&bucket_owned, &phys_key)
                                .await
                                .map(|opt| {
                                    opt.and_then(|h| h.find_version(None).cloned())
                                        .is_some_and(|v| !v.is_delete_marker && v.worm_locked)
                                })
                        };
                        store.record_null_lock_exit();
                        if let Some(io) = &set_io_ref {
                            io.record_read_exit();
                        }
                        (idx, check_res)
                    })));
                }
                for h in handles {
                    let (idx, check_res) = h.await.expect("suspended null lock check join");
                    suspended_null_checks.insert(idx, check_res);
                }
                if self.read_latency_ms > 0 {
                    self.clock
                        .advance(Duration::from_millis(self.read_latency_ms));
                }
            }
        }

        // 5. Admission: WORM lock check, expected_identity guard, and grouping by physical key.
        #[derive(Clone, Debug)]
        struct PlannedMutation {
            idx: usize,
            is_delete_marker: bool,
            explicit_version_id: Option<Uuid>,
            replace_older_null: bool,
        }

        let mut vers_map: BTreeMap<String, Vec<PlannedMutation>> = BTreeMap::new();
        for (idx, object) in objects.iter().enumerate() {
            if !admitted_for_read[idx] || del_errs[idx].is_some() {
                continue;
            }
            let hist_opt = match source_histories.get(&idx) {
                Some(Ok(h)) => h.as_ref(),
                Some(Err(err)) => {
                    del_errs[idx] = Some(*err);
                    continue;
                }
                None => continue,
            };

            // Verify `expected_identity` precondition per row.
            if let Some(expected) = &object.expected_identity {
                let matches = hist_opt
                    .and_then(ObjectVersionHistory::latest)
                    .is_some_and(|cur| {
                        cur.data_dir == expected.data_dir
                            && cur.mod_time_secs == expected.mod_time_secs
                            && cur.is_delete_marker == expected.is_delete_marker
                    });
                if !matches {
                    del_errs[idx] = Some(BulkDeleteError::PreconditionFailed);
                    continue;
                }
            }

            // Check WORM lock (COMPLIANCE/LegalHold) on explicit version deletes, unversioned
            // deletes, or Suspended versionless deletes replacing an existing `"null"` version.
            let is_dm = object.version_id.is_none()
                && matches!(
                    mode,
                    BucketVersioningMode::Enabled | BucketVersioningMode::Suspended
                );
            if mode == BucketVersioningMode::Suspended && is_dm {
                // Direct latest `"null"` version lock check from Step 4 (zero extra read).
                if hist_opt
                    .and_then(ObjectVersionHistory::latest)
                    .is_some_and(|cur| {
                        cur.version_id.is_none_or(|id| id.is_nil())
                            && !cur.is_delete_marker
                            && cur.worm_locked
                    })
                {
                    del_errs[idx] = Some(BulkDeleteError::AccessDenied);
                    continue;
                }
                // Step 4b prefetched `"null"` version lock check when latest was non-null (`!is_nil`).
                match suspended_null_checks.get(&idx) {
                    Some(Err(err)) => {
                        del_errs[idx] = Some(*err);
                        continue;
                    }
                    Some(Ok(true)) => {
                        del_errs[idx] = Some(BulkDeleteError::AccessDenied);
                        continue;
                    }
                    Some(Ok(false)) | None => {}
                }
            }
            if !is_dm && let Some(hist) = hist_opt {
                let target_locked = match object.version_id {
                    Some(vid) => hist.find_version(Some(vid)).is_some_and(|v| v.worm_locked),
                    None => hist.latest().is_some_and(|v| v.worm_locked),
                };
                if target_locked {
                    del_errs[idx] = Some(BulkDeleteError::AccessDenied);
                    continue;
                }
            }

            let replace_older_null = mode == BucketVersioningMode::Suspended
                && object.version_id.is_none()
                && is_dm
                && !opts.data_movement
                && hist_opt.is_some_and(ObjectVersionHistory::has_older_null_version);

            vers_map
                .entry(lock_names[idx].clone())
                .or_default()
                .push(PlannedMutation {
                    idx,
                    is_delete_marker: is_dm,
                    explicit_version_id: object.version_id,
                    replace_older_null,
                });
        }

        // 6. Group conditional-generation conflict check + alias delete-marker coalescing.
        let mut groups: Vec<(String, Vec<PlannedMutation>)> = Vec::with_capacity(vers_map.len());
        let mut coalesced_markers: Vec<(usize, usize)> = Vec::new();
        for (phys_key, mut mutations) in vers_map {
            if let Some(gens) = &opts.current_generations {
                let indices: Vec<usize> = mutations.iter().map(|m| m.idx).collect();
                if let Err(err) = batch_delete_group_generation(&indices, &objects, gens) {
                    for m in mutations {
                        del_errs[m.idx] = Some(err);
                    }
                    continue;
                }
            }
            // Place non-marker (explicit version / unversioned) removals before marker creations.
            mutations.sort_by_key(|m| m.is_delete_marker);
            if let Some(first_dm_pos) = mutations.iter().position(|m| m.is_delete_marker) {
                let rep = mutations[first_dm_pos].idx;
                for extra in &mutations[first_dm_pos + 1..] {
                    coalesced_markers.push((extra.idx, rep));
                }
                mutations.truncate(first_dm_pos + 1);
            }
            groups.push((phys_key, mutations));
        }

        // 7. Journal publication phase bounded by shared per-set `BULK_DELETE_JOURNAL_PUBLICATIONS` (32).
        let online = self.online_indices();
        let missing_group_error = (online.len() < self.topology.write_quorum)
            .then_some(BulkDeleteError::ErasureWriteQuorum);

        let mut group_by_object: Vec<Option<usize>> = vec![None; len];
        let mut group_results: Vec<Option<BulkDeleteError>> = vec![None; groups.len()];

        for (g_idx, (_, mutations)) in groups.iter().enumerate() {
            for m in mutations {
                group_by_object[m.idx] = Some(g_idx);
            }
        }

        let mut pub_handles = Vec::with_capacity(groups.len());
        let opts_no_lock = opts.no_lock;
        for (g_idx, (phys_key, mutations)) in groups.into_iter().enumerate() {
            let store = Arc::clone(self);
            let bucket_owned = bucket.to_string();
            let set_io_ref = set_io.clone();
            let online_snapshot = online.clone();
            let first_wire_name = objects[mutations[0].idx].object_name.clone();
            let key_owner = window_leases.get(&phys_key).cloned();
            pub_handles.push(AbortOnDrop(tokio::spawn(async move {
                let _permit = match &set_io_ref {
                    Some(io) => {
                        let p = io
                            .journal_publications
                            .acquire()
                            .await
                            .expect("journal_publications sem");
                        io.record_journal_enter();
                        Some(p)
                    }
                    None => None,
                };
                if store.journal_latency_ms > 0 {
                    store
                        .clock
                        .advance(Duration::from_millis(store.journal_latency_ms));
                }
                tokio::task::yield_now().await;

                let mut slot_outcomes: Vec<(usize, SimDeletedObject, Option<SimDeleteAccounting>)> =
                    Vec::new();
                let group_err = if let Some(err) = missing_group_error {
                    Some(err)
                } else {
                    let mut hist = store
                        .read_quorum_history(&bucket_owned, &phys_key)
                        .await
                        .ok()
                        .flatten()
                        .unwrap_or_else(|| ObjectVersionHistory {
                            logical_name: decode_dir_object(&first_wire_name),
                            next_seq: 0,
                            versions: Vec::new(),
                        });

                    for m in &mutations {
                        if m.is_delete_marker {
                            if m.replace_older_null {
                                // Prepend plain `null` removal so the fresh null marker is strictly `isLatest`.
                                hist.versions
                                    .retain(|v| !v.version_id.is_none_or(|id| id.is_nil()));
                            }
                            hist.next_seq += 1;
                            let seq = hist.next_seq;
                            let dm_rng = store.rng.fork(&format!(
                                "dm:{bucket_owned}:{phys_key}:{window_index}:{seq}"
                            ));
                            let dm_vid = match mode {
                                BucketVersioningMode::Enabled => Some(dm_rng.gen_uuid_v4()),
                                BucketVersioningMode::Suspended
                                | BucketVersioningMode::Unversioned => Some(Uuid::nil()),
                            };
                            let mtime = store.clock.now_unix_ms() / 1_000 + seq as i64;
                            hist.versions.push(StoredVersion {
                                version_id: dm_vid.filter(|id| !id.is_nil()),
                                seq,
                                mod_time_secs: mtime,
                                data_dir: None,
                                is_delete_marker: true,
                                worm_locked: false,
                                etag: String::new(),
                                payload: Vec::new(),
                            });
                            slot_outcomes.push((
                                m.idx,
                                SimDeletedObject {
                                    object_name: first_wire_name.clone(),
                                    version_id: None,
                                    delete_marker: true,
                                    delete_marker_version_id: dm_vid,
                                    delete_marker_mtime_secs: Some(mtime),
                                    coalesced_delete_marker_key: None,
                                    found: true,
                                },
                                None,
                            ));
                        } else if let Some(vid) = m.explicit_version_id {
                            let want_null = vid.is_nil();
                            let before = hist.versions.len();
                            hist.versions.retain(|v| {
                                if want_null {
                                    !v.version_id.is_none_or(|id| id.is_nil())
                                } else {
                                    v.version_id != Some(vid)
                                }
                            });
                            let removed = hist.versions.len() < before;
                            slot_outcomes.push((
                                m.idx,
                                SimDeletedObject {
                                    object_name: first_wire_name.clone(),
                                    version_id: Some(vid),
                                    delete_marker: false,
                                    delete_marker_version_id: None,
                                    delete_marker_mtime_secs: None,
                                    coalesced_delete_marker_key: None,
                                    found: removed,
                                },
                                removed.then_some(SimDeleteAccounting {
                                    version_id: Some(vid),
                                    removed_current_object: false,
                                }),
                            ));
                        } else {
                            // Unversioned current object delete.
                            let removed = !hist.versions.is_empty();
                            hist.versions.clear();
                            slot_outcomes.push((
                                m.idx,
                                SimDeletedObject {
                                    object_name: first_wire_name.clone(),
                                    version_id: None,
                                    delete_marker: false,
                                    delete_marker_version_id: None,
                                    delete_marker_mtime_secs: None,
                                    coalesced_delete_marker_key: None,
                                    found: true,
                                },
                                removed.then_some(SimDeleteAccounting {
                                    version_id: None,
                                    removed_current_object: true,
                                }),
                            ));
                        }
                    }

                    // Dispatch physical per-disk unlink/journal mutation through each online
                    // drive's `SimDiskBlockingQueue`:
                    // - Leased mutations (`!opts_no_lock`) acquire a per-disk `SimNamespaceMutationLease`
                    //   owning `key_owner` and run on `SimDiskBlockingLane::LeasedMutation`
                    //   (`leased_mutation_workers_per_disk`, default `4`).
                    // - Unleased operations (`opts_no_lock`) run on `SimDiskBlockingLane::Foreground`
                    //   (`1` worker per disk).
                    let hist = Arc::new(hist);
                    let mut disk_receivers = Vec::with_capacity(online_snapshot.len());
                    for idx in online_snapshot {
                        let store_for_disk = Arc::clone(&store);
                        let bucket_for_disk = bucket_owned.clone();
                        let key_for_disk = phys_key.clone();
                        let hist_for_disk = Arc::clone(&hist);
                        let disk_op = move || async move {
                            if let Some(hook) = store_for_disk.take_matching_slow_unlink(
                                &bucket_for_disk,
                                &key_for_disk,
                                idx,
                            ) {
                                hook.entered.notify_one();
                                hook.release.notified().await;
                            }
                            write_history_durable(
                                &store_for_disk.disks[idx],
                                &bucket_for_disk,
                                &key_for_disk,
                                &hist_for_disk,
                            )
                            .await
                        };
                        let rx = if opts_no_lock {
                            store.disk_queues[idx].enqueue_on_lane(
                                SimDiskBlockingLane::Foreground,
                                None,
                                disk_op,
                            )
                        } else {
                            let lease = store
                                .acquire_disk_namespace_mutation_lease(
                                    idx,
                                    &bucket_owned,
                                    &phys_key,
                                    key_owner.clone(),
                                )
                                .await;
                            enqueue_cancellable_blocking_namespace_operation(lease, disk_op)
                        };
                        disk_receivers.push(rx);
                    }
                    // Drop our local `key_owner` clone before awaiting `disk_receivers` so that
                    // if this outer task is aborted, ONLY the in-flight `SimDiskBlockingQueue`
                    // worker jobs retain `SimNamespaceKeyLease`.
                    drop(key_owner);

                    let mut write_failed = false;
                    for rx in disk_receivers {
                        if rx.await.map_or(true, |res| res.is_err()) {
                            write_failed = true;
                        }
                    }
                    write_failed.then_some(BulkDeleteError::ErasureWriteQuorum)
                };

                if let Some(io) = &set_io_ref {
                    io.record_journal_exit();
                }
                (g_idx, group_err, slot_outcomes)
            })));
        }

        for h in pub_handles {
            let (g_idx, group_err, slot_outcomes) = h.await.expect("journal publish join");
            group_results[g_idx] = group_err;
            if group_err.is_none() {
                for (slot_idx, mut outcome, acct) in slot_outcomes {
                    outcome.object_name = objects[slot_idx].object_name.clone();
                    del_objects[slot_idx] = outcome;
                    accounting[slot_idx] = acct;
                }
            }
        }

        // 8. Final per-row result loop (`#9892-B4` fix):
        //    NEVER overwrite an existing admission error (such as WORM AccessDenied
        //    or PreconditionFailed) with `missing_group_error` (`ErasureWriteQuorum`).
        for obj_idx in 0..len {
            if del_errs[obj_idx].is_some() {
                continue;
            }
            let has_err = match group_by_object[obj_idx] {
                Some(group_index) => group_results[group_index],
                None => missing_group_error,
            };
            if let Some(err) = has_err {
                del_errs[obj_idx] = Some(err);
            }
        }

        // 9. Project coalesced alias markers, then admission-skipped duplicate markers.
        project_coalesced_marker_results(
            &mut del_objects,
            &mut del_errs,
            &mut accounting,
            &coalesced_markers,
        );
        project_coalesced_marker_results(
            &mut del_objects,
            &mut del_errs,
            &mut accounting,
            &duplicate_markers,
        );

        // 10. Post-delete cache invalidation deduplicated per wire spelling (`HashSet<&str>`).
        //     Failed rows MUST receive 0 post-invalidations.
        for (object, err) in objects.iter().zip(del_errs.iter()) {
            if err.is_none() && invalidated_names.insert(object.object_name.as_str()) {
                self.invalidate_cache_spelling(bucket, &object.object_name);
            }
        }

        // 11. Drop THIS window's physical lock leases immediately so concurrent PUTs
        //     on completed windows can proceed without waiting for sibling windows.
        drop(window_leases);

        (del_objects, del_errs, accounting)
    }
}

/// RPC error codes returned by prepared-delete batch endpoints (`remote_disk.rs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum PreparedBatchRpcErrorCode {
    UnsupportedDisk,
    MethodNotAllowed,
    Unimplemented,
    InvalidArgument,
    InternalIo,
}

impl PreparedBatchRpcErrorCode {
    fn is_prepared_delete_batch_fallback_error(self) -> bool {
        matches!(
            self,
            Self::UnsupportedDisk
                | Self::MethodNotAllowed
                | Self::Unimplemented
                | Self::InvalidArgument
        )
    }
}

/// Batched prepared-delete RPC wire types (`rustfs/rustfs#9991` Round-4).
#[derive(Clone, Debug, Serialize, Deserialize)]
struct PreparedPublishEntry {
    entry_id: usize,
    physical_key: String,
    new_history: ObjectVersionHistory,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PreparedPublishBatchRequest {
    bucket: String,
    tx_id: Uuid,
    entries: Vec<PreparedPublishEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PreparedPublishLegacyRequest {
    bucket: String,
    tx_id: Uuid,
    entry: PreparedPublishEntry,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PreparedEntryStatus {
    entry_id: usize,
    acked_drives: usize,
    drive_errors: Vec<BulkDeleteError>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PreparedBatchResponse {
    rpc_error: Option<PreparedBatchRpcErrorCode>,
    results: Vec<PreparedEntryStatus>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PreparedFinalizeEntry {
    entry_id: usize,
    physical_key: String,
    commit: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PreparedFinalizeBatchRequest {
    bucket: String,
    tx_id: Uuid,
    entries: Vec<PreparedFinalizeEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PreparedFinalizeLegacyRequest {
    bucket: String,
    tx_id: Uuid,
    entry: PreparedFinalizeEntry,
}

fn prepared_tx_dir(bucket: &str, physical_key: &str, tx_id: Uuid) -> String {
    format!("{bucket}/{physical_key}/{tx_id}")
}

async fn write_durable_stage_file(
    disk: &SimDiskIo,
    path: &str,
    data: &[u8],
) -> Result<(), DiskError> {
    let parent = path.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
    if !parent.is_empty() {
        disk.create_dir_all(parent).await?;
    }
    let tmp = format!("{path}.tmp");
    disk.write_file(&tmp, Bytes::copy_from_slice(data)).await?;
    disk.fsync_file(&tmp).await?;
    disk.rename(&tmp, path).await?;
    disk.fsync_file(path).await?;
    if !parent.is_empty() {
        fsync_dir_chain(disk, parent).await?;
    }
    Ok(())
}

/// Stage on-disk delete-recovery state (`delete-prepared`, `delete-target`, and
/// `xl.meta.bkp` when live `xl.meta` exists) across all reachable drives prior to
/// `TryPublishPreparedBatch`.
async fn stage_prepared_delete_on_disks(
    disks: &[SimDiskIo],
    bucket: &str,
    tx_id: Uuid,
    entries: &[PreparedPublishEntry],
) {
    for entry in entries {
        let tx_dir = prepared_tx_dir(bucket, &entry.physical_key, tx_id);
        let prepared_bytes =
            serde_json::to_vec(&entry.new_history).expect("serialize prepared journal");
        for disk in disks {
            if disk.is_offline() {
                continue;
            }
            let live_path = format!("{bucket}/{}/xl.meta", entry.physical_key);
            if let Ok(live_raw) = disk.read_file(&live_path).await {
                let _ = write_durable_stage_file(disk, &format!("{tx_dir}/xl.meta.bkp"), &live_raw)
                    .await;
            }
            let _ = write_durable_stage_file(
                disk,
                &format!("{tx_dir}/delete-prepared"),
                &prepared_bytes,
            )
            .await;
            let _ = write_durable_stage_file(
                disk,
                &format!("{tx_dir}/delete-target"),
                entry.physical_key.as_bytes(),
            )
            .await;
        }
    }
}

/// Check whether `new_history` removes or mutates any WORM-locked version present
/// in on-disk `existing_history`.
fn removes_on_disk_worm_locked_version(
    existing_history: &ObjectVersionHistory,
    new_history: &ObjectVersionHistory,
) -> bool {
    existing_history
        .versions
        .iter()
        .filter(|v| !v.is_delete_marker && v.worm_locked)
        .any(|locked| {
            !new_history.versions.iter().any(|cand| {
                cand.seq == locked.seq
                    && cand.version_id == locked.version_id
                    && cand.worm_locked
                    && !cand.is_delete_marker
            })
        })
}

async fn apply_prepared_publish_entry(
    disks: &[SimDiskIo],
    bucket: &str,
    tx_id: Uuid,
    entry: &PreparedPublishEntry,
) -> PreparedEntryStatus {
    let tx_dir = prepared_tx_dir(bucket, &entry.physical_key, tx_id);
    let prepared_path = format!("{tx_dir}/delete-prepared");
    let target_path = format!("{tx_dir}/delete-target");
    let bkp_path = format!("{tx_dir}/xl.meta.bkp");
    let committed_path = format!("{tx_dir}/delete-quorum-committed");
    let mut acked_drives = 0usize;
    let mut drive_errors = Vec::new();

    for disk in disks {
        // Evaluate every drive independently: a single faulted drive on a multi-drive
        // peer MUST NOT abort sibling drives on the same peer (`delete_recovery.rs:7131`).
        let Ok(prep_raw) = disk.read_file(&prepared_path).await else {
            drive_errors.push(BulkDeleteError::ErasureWriteQuorum);
            continue;
        };
        if disk.read_file(&target_path).await.is_err() {
            drive_errors.push(BulkDeleteError::ErasureWriteQuorum);
            continue;
        }
        let Ok(staged_history) = serde_json::from_slice::<ObjectVersionHistory>(&prep_raw) else {
            drive_errors.push(BulkDeleteError::ErasureWriteQuorum);
            continue;
        };

        // Inspect actual on-disk state (`xl.meta` and `xl.meta.bkp`) for WORM retention.
        let on_disk_existing = match read_history_from_disk(disk, bucket, &entry.physical_key).await
        {
            Some(h) => Some(h),
            None => disk
                .read_file(&bkp_path)
                .await
                .ok()
                .and_then(|raw| serde_json::from_slice::<ObjectVersionHistory>(&raw).ok()),
        };
        if let Some(existing) = &on_disk_existing
            && removes_on_disk_worm_locked_version(existing, &staged_history)
        {
            drive_errors.push(BulkDeleteError::AccessDenied);
            continue;
        }

        if write_durable_stage_file(disk, &committed_path, b"committed")
            .await
            .is_err()
        {
            drive_errors.push(BulkDeleteError::ErasureWriteQuorum);
            continue;
        }
        acked_drives += 1;
    }

    PreparedEntryStatus {
        entry_id: entry.entry_id,
        acked_drives,
        drive_errors,
    }
}

async fn apply_prepared_finalize_entry(
    disks: &[SimDiskIo],
    bucket: &str,
    tx_id: Uuid,
    entry: &PreparedFinalizeEntry,
) -> PreparedEntryStatus {
    let tx_dir = prepared_tx_dir(bucket, &entry.physical_key, tx_id);
    let prepared_path = format!("{tx_dir}/delete-prepared");
    let target_path = format!("{tx_dir}/delete-target");
    let bkp_path = format!("{tx_dir}/xl.meta.bkp");
    let committed_path = format!("{tx_dir}/delete-quorum-committed");
    let mut acked_drives = 0usize;
    let mut drive_errors = Vec::new();

    for disk in disks {
        if entry.commit {
            let Ok(prep_raw) = disk.read_file(&prepared_path).await else {
                drive_errors.push(BulkDeleteError::ErasureWriteQuorum);
                continue;
            };
            if disk.read_file(&committed_path).await.is_err() {
                drive_errors.push(BulkDeleteError::ErasureWriteQuorum);
                continue;
            }
            let Ok(history) = serde_json::from_slice::<ObjectVersionHistory>(&prep_raw) else {
                drive_errors.push(BulkDeleteError::ErasureWriteQuorum);
                continue;
            };
            if write_history_durable(disk, bucket, &entry.physical_key, &history)
                .await
                .is_err()
            {
                drive_errors.push(BulkDeleteError::ErasureWriteQuorum);
                continue;
            }
        }
        let _ = disk.remove_file(&prepared_path).await;
        let _ = disk.remove_file(&target_path).await;
        let _ = disk.remove_file(&bkp_path).await;
        let _ = disk.remove_file(&committed_path).await;
        let _ = fsync_dir_chain(disk, &tx_dir).await;
        acked_drives += 1;
    }

    PreparedEntryStatus {
        entry_id: entry.entry_id,
        acked_drives,
        drive_errors,
    }
}

struct PreparedDeletePeer {
    disks: Vec<SimDiskIo>,
    batch_fallback_code: Option<PreparedBatchRpcErrorCode>,
    corrupt_reply: bool,
    method_counts: Arc<Mutex<BTreeMap<String, usize>>>,
}

#[async_trait]
impl RpcHandler for PreparedDeletePeer {
    async fn handle(&self, _from: &str, request: RpcFrame) -> Result<RpcFrame, NetError> {
        {
            let mut counts = self.method_counts.lock().expect("method counts");
            *counts.entry(request.method.clone()).or_insert(0) += 1;
        }
        if self.corrupt_reply {
            return Ok(RpcFrame::new(
                request.method,
                b"\xff{corrupt-not-json".to_vec(),
            ));
        }
        let resp = match request.method.as_str() {
            METHOD_TRY_PUBLISH_PREPARED_BATCH => {
                if let Some(code) = self.batch_fallback_code {
                    PreparedBatchResponse {
                        rpc_error: Some(code),
                        results: Vec::new(),
                    }
                } else {
                    let req: PreparedPublishBatchRequest = serde_json::from_slice(&request.payload)
                        .map_err(|e| NetError::Io(e.to_string()))?;
                    let mut results = Vec::with_capacity(req.entries.len());
                    for entry in &req.entries {
                        results.push(
                            apply_prepared_publish_entry(
                                &self.disks,
                                &req.bucket,
                                req.tx_id,
                                entry,
                            )
                            .await,
                        );
                    }
                    PreparedBatchResponse {
                        rpc_error: None,
                        results,
                    }
                }
            }
            METHOD_TRY_FINISH_AND_FINALIZE_PREPARED_BATCH => {
                if let Some(code) = self.batch_fallback_code {
                    PreparedBatchResponse {
                        rpc_error: Some(code),
                        results: Vec::new(),
                    }
                } else {
                    let req: PreparedFinalizeBatchRequest =
                        serde_json::from_slice(&request.payload)
                            .map_err(|e| NetError::Io(e.to_string()))?;
                    let mut results = Vec::with_capacity(req.entries.len());
                    for entry in &req.entries {
                        results.push(
                            apply_prepared_finalize_entry(
                                &self.disks,
                                &req.bucket,
                                req.tx_id,
                                entry,
                            )
                            .await,
                        );
                    }
                    PreparedBatchResponse {
                        rpc_error: None,
                        results,
                    }
                }
            }
            METHOD_TRY_PUBLISH_PREPARED_LEGACY => {
                let req: PreparedPublishLegacyRequest = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                let status =
                    apply_prepared_publish_entry(&self.disks, &req.bucket, req.tx_id, &req.entry)
                        .await;
                PreparedBatchResponse {
                    rpc_error: None,
                    results: vec![status],
                }
            }
            METHOD_TRY_FINISH_AND_FINALIZE_PREPARED_LEGACY => {
                let req: PreparedFinalizeLegacyRequest =
                    serde_json::from_slice(&request.payload)
                        .map_err(|e| NetError::Io(e.to_string()))?;
                let status =
                    apply_prepared_finalize_entry(&self.disks, &req.bucket, req.tx_id, &req.entry)
                        .await;
                PreparedBatchResponse {
                    rpc_error: None,
                    results: vec![status],
                }
            }
            _ => PreparedBatchResponse {
                rpc_error: Some(PreparedBatchRpcErrorCode::MethodNotAllowed),
                results: Vec::new(),
            },
        };
        let encoded = serde_json::to_vec(&resp).map_err(|e| NetError::Io(e.to_string()))?;
        Ok(RpcFrame::new(request.method, encoded))
    }
}

struct PreparedBatchDispatchTarget<'a> {
    peers: &'a [String],
    write_quorum: usize,
    io_budget: &'a Arc<BulkDeleteIoBudget>,
    pool_index: usize,
    set_index: usize,
    allow_legacy_fallback: bool,
}

async fn dispatch_prepared_delete_batch(
    net: &SimNetwork,
    target: &PreparedBatchDispatchTarget<'_>,
    bucket: &str,
    tx_id: Uuid,
    entries: &[PreparedPublishEntry],
) -> Vec<Option<BulkDeleteError>> {
    let set_io = target
        .io_budget
        .for_set(target.pool_index, target.set_index);
    let mut publish_acks: BTreeMap<usize, usize> = BTreeMap::new();
    let mut access_denied_votes: BTreeMap<usize, usize> = BTreeMap::new();
    let mut peer_legacy: BTreeMap<String, bool> =
        target.peers.iter().map(|p| (p.clone(), false)).collect();
    let allow_legacy_fallback = target.allow_legacy_fallback;

    // 1. Bounded-budget batched `TryPublishPreparedBatch` with automatic legacy fallback.
    for chunk in entries.chunks(BULK_DELETE_PREPARED_BATCH_CHUNK) {
        let mut handles = Vec::with_capacity(target.peers.len());
        for peer in target.peers {
            let net = net.clone();
            let peer = peer.clone();
            let bucket = bucket.to_string();
            let chunk_vec = chunk.to_vec();
            let set_io = Arc::clone(&set_io);
            let use_legacy = peer_legacy.get(&peer).copied().unwrap_or(false);
            handles.push(tokio::spawn(async move {
                let _permit = set_io
                    .journal_publications
                    .acquire()
                    .await
                    .expect("journal_publications permit");
                set_io.record_journal_enter();
                let mut fell_back = use_legacy;
                let statuses = if !use_legacy {
                    let req = PreparedPublishBatchRequest {
                        bucket: bucket.clone(),
                        tx_id,
                        entries: chunk_vec.clone(),
                    };
                    match serde_json::to_vec(&req) {
                        Ok(payload) => match net
                            .call(
                                "coordinator",
                                &peer,
                                RpcFrame::new(METHOD_TRY_PUBLISH_PREPARED_BATCH, payload),
                            )
                            .await
                        {
                            Ok(frame) => match serde_json::from_slice::<PreparedBatchResponse>(
                                &frame.payload,
                            ) {
                                Ok(resp) => match resp.rpc_error {
                                    Some(code)
                                        if allow_legacy_fallback
                                            && code.is_prepared_delete_batch_fallback_error() =>
                                    {
                                        fell_back = true;
                                        Vec::new()
                                    }
                                    Some(_) => Vec::new(),
                                    None => resp.results,
                                },
                                Err(_) => Vec::new(),
                            },
                            Err(_) => Vec::new(),
                        },
                        Err(_) => Vec::new(),
                    }
                } else {
                    Vec::new()
                };

                let final_statuses = if fell_back {
                    let mut legacy_out = Vec::with_capacity(chunk_vec.len());
                    for entry in chunk_vec {
                        let req = PreparedPublishLegacyRequest {
                            bucket: bucket.clone(),
                            tx_id,
                            entry,
                        };
                        if let Ok(payload) = serde_json::to_vec(&req)
                            && let Ok(frame) = net
                                .call(
                                    "coordinator",
                                    &peer,
                                    RpcFrame::new(METHOD_TRY_PUBLISH_PREPARED_LEGACY, payload),
                                )
                                .await
                            && let Ok(resp) =
                                serde_json::from_slice::<PreparedBatchResponse>(&frame.payload)
                            && resp.rpc_error.is_none()
                        {
                            legacy_out.extend(resp.results);
                        }
                    }
                    legacy_out
                } else {
                    statuses
                };

                set_io.record_journal_exit();
                (peer, fell_back, final_statuses)
            }));
        }
        for h in handles {
            let (peer, fell_back, statuses) = h.await.expect("publish batch join");
            if fell_back {
                peer_legacy.insert(peer, true);
            }
            for st in statuses {
                *publish_acks.entry(st.entry_id).or_insert(0) += st.acked_drives;
                let denied = st
                    .drive_errors
                    .iter()
                    .filter(|&&e| e == BulkDeleteError::AccessDenied)
                    .count();
                if denied > 0 {
                    *access_denied_votes.entry(st.entry_id).or_insert(0) += denied;
                }
            }
        }
    }

    // 2. Bounded-budget batched `TryFinishAndFinalizePreparedBatch` with legacy fallback.
    //    Commit decision per entry depends SOLELY on `published_drives >= write_quorum`
    //    (`has_receipt_quorum`), tolerating minority drive/peer errors!
    let finalize_entries: Vec<PreparedFinalizeEntry> = entries
        .iter()
        .map(|e| {
            let acks = publish_acks.get(&e.entry_id).copied().unwrap_or(0);
            PreparedFinalizeEntry {
                entry_id: e.entry_id,
                physical_key: e.physical_key.clone(),
                commit: acks >= target.write_quorum,
            }
        })
        .collect();

    let mut finalize_acks: BTreeMap<usize, usize> = BTreeMap::new();
    for chunk in finalize_entries.chunks(BULK_DELETE_PREPARED_BATCH_CHUNK) {
        let mut handles = Vec::with_capacity(target.peers.len());
        for peer in target.peers {
            let net = net.clone();
            let peer = peer.clone();
            let bucket = bucket.to_string();
            let chunk_vec = chunk.to_vec();
            let set_io = Arc::clone(&set_io);
            let use_legacy = peer_legacy.get(&peer).copied().unwrap_or(false);
            handles.push(tokio::spawn(async move {
                let _permit = set_io
                    .journal_publications
                    .acquire()
                    .await
                    .expect("journal_publications permit");
                set_io.record_journal_enter();
                let mut fell_back = use_legacy;
                let statuses = if !use_legacy {
                    let req = PreparedFinalizeBatchRequest {
                        bucket: bucket.clone(),
                        tx_id,
                        entries: chunk_vec.clone(),
                    };
                    match serde_json::to_vec(&req) {
                        Ok(payload) => match net
                            .call(
                                "coordinator",
                                &peer,
                                RpcFrame::new(
                                    METHOD_TRY_FINISH_AND_FINALIZE_PREPARED_BATCH,
                                    payload,
                                ),
                            )
                            .await
                        {
                            Ok(frame) => match serde_json::from_slice::<PreparedBatchResponse>(
                                &frame.payload,
                            ) {
                                Ok(resp) => match resp.rpc_error {
                                    Some(code)
                                        if allow_legacy_fallback
                                            && code.is_prepared_delete_batch_fallback_error() =>
                                    {
                                        fell_back = true;
                                        Vec::new()
                                    }
                                    Some(_) => Vec::new(),
                                    None => resp.results,
                                },
                                Err(_) => Vec::new(),
                            },
                            Err(_) => Vec::new(),
                        },
                        Err(_) => Vec::new(),
                    }
                } else {
                    Vec::new()
                };

                let final_statuses = if fell_back {
                    let mut legacy_out = Vec::with_capacity(chunk_vec.len());
                    for entry in chunk_vec {
                        let req = PreparedFinalizeLegacyRequest {
                            bucket: bucket.clone(),
                            tx_id,
                            entry,
                        };
                        if let Ok(payload) = serde_json::to_vec(&req)
                            && let Ok(frame) = net
                                .call(
                                    "coordinator",
                                    &peer,
                                    RpcFrame::new(
                                        METHOD_TRY_FINISH_AND_FINALIZE_PREPARED_LEGACY,
                                        payload,
                                    ),
                                )
                                .await
                            && let Ok(resp) =
                                serde_json::from_slice::<PreparedBatchResponse>(&frame.payload)
                            && resp.rpc_error.is_none()
                        {
                            legacy_out.extend(resp.results);
                        }
                    }
                    legacy_out
                } else {
                    statuses
                };

                set_io.record_journal_exit();
                (peer, fell_back, final_statuses)
            }));
        }
        for h in handles {
            let (peer, fell_back, statuses) = h.await.expect("finalize batch join");
            if fell_back {
                peer_legacy.insert(peer, true);
            }
            for st in statuses {
                *finalize_acks.entry(st.entry_id).or_insert(0) += st.acked_drives;
            }
        }
    }

    entries
        .iter()
        .map(|e| {
            let pub_acks = publish_acks.get(&e.entry_id).copied().unwrap_or(0);
            let fin_acks = finalize_acks.get(&e.entry_id).copied().unwrap_or(0);
            if pub_acks >= target.write_quorum && fin_acks >= target.write_quorum {
                None
            } else if access_denied_votes.get(&e.entry_id).copied().unwrap_or(0) > 0 {
                Some(BulkDeleteError::AccessDenied)
            } else {
                Some(BulkDeleteError::ErasureWriteQuorum)
            }
        })
        .collect()
}

/// Comprehensive PR `#9707` + `#9893` + `#9892-B4` + `#9991` + `#10775/#10809` regression scenario.
pub async fn run_bulk_delete_windowed_io_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    probes.register_must_hit(
        "bulk_delete.early_release_unblocked_overlapping_put",
        AssertionKind::Reachable,
    );
    probes.register_must_hit(
        "bulk_delete.degraded_worm_access_denied_preserved",
        AssertionKind::Reachable,
    );
    probes.register_must_hit(
        "bulk_delete.io_budget_backpressure_observed",
        AssertionKind::Sometimes,
    );
    probes.register_must_hit(
        "bulk_delete.s3c1307_post_restart_reconciled",
        AssertionKind::Reachable,
    );
    probes.register_must_hit(
        "bulk_delete.disjoint_leased_delete_progresses_during_stalled_unlink",
        AssertionKind::Always,
    );
    probes.register_must_hit(
        "bulk_delete.multipool_marker_windowing_enabled",
        AssertionKind::Reachable,
    );
    probes.register_must_hit(
        "bulk_delete.suspended_null_lock_blocked_worm",
        AssertionKind::Reachable,
    );
    probes.register_must_hit(
        "bulk_delete.prepared_batch_legacy_fallback_succeeded",
        AssertionKind::Reachable,
    );

    let root_rng = SimRng::from_seed(seed).fork("bulk-delete-windowed-io");
    let clock = SimClock::new();
    let mut ops = 0u64;

    trace.push(format!("bulk_delete:topo={}:seed={seed}", topology.name));

    // =========================================================================
    // Phase 1: Lazy windows (MIN=8, MAX=4), distributed 4-wave & hot-key lane
    //          separation, and early lock release unblocking overlapping PUTs
    //          while an unrelated window is paused in slow physical unlink.
    // =========================================================================
    {
        let rng = root_rng.fork("phase1-lazy-windows");
        // 1a. 128-key single-pool distributed -> 4 windows x 32;
        //     1,000-key single-pool distributed -> 32 windows of <= 32 keys (`#9991`);
        //     1,000-key local -> 125 windows x 8.
        let batch_128: Vec<SimObjectToDelete> = (0..128)
            .map(|i| SimObjectToDelete {
                object_name: format!("key-{i}"),
                ..Default::default()
            })
            .collect();
        let dist_128 = delete_lock_windows(batch_128, true, false, false);
        let dist_128_ok = dist_128.len() == BULK_DELETE_MAX_WINDOWS
            && dist_128
                .iter()
                .all(|w| w.len() == BULK_DELETE_DISTRIBUTED_MAX_WINDOW_KEYS);

        let thousand: Vec<SimObjectToDelete> = (0..1000)
            .map(|i| SimObjectToDelete {
                object_name: format!("key-{i}"),
                ..Default::default()
            })
            .collect();
        let dist_windows = delete_lock_windows(thousand.clone(), true, false, false);
        let dist_wave_ok = dist_128_ok
            && dist_windows.len() == 1000_usize.div_ceil(BULK_DELETE_DISTRIBUTED_MAX_WINDOW_KEYS)
            && dist_windows
                .iter()
                .all(|w| !w.is_empty() && w.len() <= BULK_DELETE_DISTRIBUTED_MAX_WINDOW_KEYS);

        let local_windows = delete_lock_windows(thousand, false, false, false);
        let local_wave_ok = local_windows.len() == 1000_usize.div_ceil(BULK_DELETE_MIN_WINDOW_KEYS)
            && local_windows
                .iter()
                .all(|w| w.len() <= BULK_DELETE_MIN_WINDOW_KEYS);

        // 1b. Mixed distributed repeated hot-key lane isolation (985 distinct + 15 repeats of key-800):
        //     repeated key-800 gets window 0 (16 entries), and remaining 984 keys are capped at <= 32!
        let mut hot_batch: Vec<SimObjectToDelete> = (0..985)
            .map(|i| SimObjectToDelete {
                object_name: format!("key-{i}"),
                ..Default::default()
            })
            .collect();
        for _ in 0..15 {
            hot_batch.push(hot_batch[800].clone());
        }
        let hot_windows = delete_lock_windows(hot_batch, true, false, false);
        let hot_lane_ok = hot_windows.len()
            == 1 + 984_usize.div_ceil(BULK_DELETE_DISTRIBUTED_MAX_WINDOW_KEYS)
            && hot_windows[0].len() == 16
            && hot_windows[0]
                .iter()
                .all(|(_, o)| o.object_name == "key-800")
            && hot_windows[1..]
                .iter()
                .all(|w| !w.is_empty() && w.len() <= BULK_DELETE_DISTRIBUTED_MAX_WINDOW_KEYS);

        // 1c. Live early-release test: window 0 (completed-0..7) finishes and releases
        //     its locks while window 1 (`stalled-key`) is paused mid-unlink.
        let store = SimBulkDeleteStore::new(topology, clock.clone(), rng.fork("early-store"), 0, 0);
        let bucket = "early-release-bucket";
        store.create_bucket(bucket, BucketVersioningMode::Unversioned);
        for i in 0..BULK_DELETE_MIN_WINDOW_KEYS {
            store
                .put_object(
                    bucket,
                    &format!("completed-{i}"),
                    format!("initial-{i}-s{seed}").as_bytes(),
                    false,
                    false,
                )
                .await
                .expect("seed completed key");
        }
        store
            .put_object(bucket, "stalled-key", b"stalled-body", false, false)
            .await
            .expect("seed stalled key");

        let (entered, release) = store.install_slow_unlink("stalled-key");
        let mut entries: Vec<SimObjectToDelete> = (0..BULK_DELETE_MIN_WINDOW_KEYS)
            .map(|i| SimObjectToDelete {
                object_name: format!("completed-{i}"),
                ..Default::default()
            })
            .collect();
        entries.push(SimObjectToDelete {
            object_name: "stalled-key".to_string(),
            ..Default::default()
        });

        let deleting_store = Arc::clone(&store);
        let delete_task = tokio::spawn(async move {
            deleting_store
                .delete_objects(
                    bucket,
                    entries,
                    BulkDeleteOptions {
                        single_pool: true,
                        distributed: false,
                        ..Default::default()
                    },
                )
                .await
        });

        entered.notified().await;
        // Wait deterministically for window 0 (`completed-0..7`) to finish its
        // physical delete and release its key locks while window 1 stays paused.
        for _ in 0..512 {
            let completed_deleted = !store.is_locked(bucket, "completed-0")
                && store
                    .read_quorum_history(bucket, "completed-0")
                    .await
                    .ok()
                    .flatten()
                    .is_none_or(|h| h.versions.is_empty());
            if completed_deleted {
                break;
            }
            tokio::task::yield_now().await;
        }

        // While window 1 is still stalled, window 0 MUST have released `completed-0`
        // so an overlapping PUT succeeds immediately, while `stalled-key` stays locked!
        let delete_still_pending = !delete_task.is_finished();
        let stalled_still_locked = store.is_locked(bucket, "stalled-key");
        let completed_unlocked = !store.is_locked(bucket, "completed-0");
        let overlapping_payload = format!("overlapping-put-s{seed}").into_bytes();
        let overlapping_put_ok = store
            .put_object(bucket, "completed-0", &overlapping_payload, false, false)
            .await
            .is_ok();
        let stalled_put_blocked = store
            .put_object(bucket, "stalled-key", b"must-not-race", false, false)
            .await
            == Err(BulkDeleteError::LockUnavailable);

        release.notify_one();
        let (deleted, errors, _) = delete_task.await.expect("join delete task");
        let delete_settled_ok =
            deleted.len() == BULK_DELETE_MIN_WINDOW_KEYS + 1 && errors.iter().all(Option::is_none);
        let post_overlapping_intact = store
            .read_quorum_history(bucket, "completed-0")
            .await
            .ok()
            .flatten()
            .and_then(|h| h.latest().cloned())
            .is_some_and(|v| v.payload == overlapping_payload);
        let stalled_released_after = !store.is_locked(bucket, "stalled-key");

        let ok = dist_wave_ok
            && local_wave_ok
            && hot_lane_ok
            && delete_still_pending
            && stalled_still_locked
            && completed_unlocked
            && overlapping_put_ok
            && stalled_put_blocked
            && delete_settled_ok
            && post_overlapping_intact
            && stalled_released_after;

        probes.always(
            "bulk_delete.lazy_windows_release_early_for_overlapping_puts",
            ok,
            json!({
                "dist_wave_ok": dist_wave_ok,
                "local_wave_ok": local_wave_ok,
                "hot_lane_ok": hot_lane_ok,
                "overlapping_put_ok": overlapping_put_ok,
                "stalled_still_locked": stalled_still_locked,
            }),
        );
        if ok {
            probes.reachable(
                "bulk_delete.early_release_unblocked_overlapping_put",
                json!({"seed": seed}),
            );
        } else {
            oracle.record_violation(
                "bulk_delete_lazy_windows",
                bucket,
                "lazy lock windows failed to release completed keys early for overlapping PUTs",
            );
        }
        trace.push(format!("bd_p1:ok={ok}"));
        ops += 12;
    }

    // =========================================================================
    // Phase 2: Linux Unicode / uppercase / `__XLDIR__` split across windows,
    //          case-fold / Windows reserved & short names grouped, and
    //          structural path overlaps always grouped into one batch.
    // =========================================================================
    {
        // 2a. Linux (`fold_case = false`): uppercase, Unicode, and encoded `__XLDIR__` split!
        let linux_independent = delete_paths_are_independent(
            ["Object", "object", "café", "αβγ/item"].into_iter(),
            false,
        );
        let mut xldir_batch: Vec<SimObjectToDelete> = (0..BULK_DELETE_MIN_WINDOW_KEYS)
            .map(|i| SimObjectToDelete {
                object_name: format!("prefix/item-{i}.txt"),
                ..Default::default()
            })
            .collect();
        xldir_batch.push(SimObjectToDelete {
            object_name: encode_dir_object("prefix/"),
            ..Default::default()
        });
        let xldir_local = delete_lock_windows(xldir_batch.clone(), false, false, false);
        let xldir_dist = delete_lock_windows(xldir_batch, true, false, false);
        let xldir_split_ok = xldir_local.len() == 2
            && xldir_dist.len() == 2
            && xldir_local[1][0].1.object_name == "prefix__XLDIR__"
            && xldir_dist[1][0].1.object_name == "prefix__XLDIR__";

        let mut linux_unicode_upper: Vec<SimObjectToDelete> = (0..BULK_DELETE_MIN_WINDOW_KEYS)
            .map(|i| SimObjectToDelete {
                object_name: format!("Object-{i}/café"),
                ..Default::default()
            })
            .collect();
        linux_unicode_upper.push(SimObjectToDelete {
            object_name: "object-0/café".to_string(),
            ..Default::default()
        });
        let linux_unicode_splits =
            delete_lock_windows(linux_unicode_upper, false, false, false).len() == 2;

        // 2b. Case-folding (`fold_case = true`): case conflicts, reserved DOS names,
        //     trailing dot, 8.3 tilde, and non-ASCII are NOT independent.
        let mut fold_case_guards_ok = true;
        for pair in [
            ["Object", "object"],
            ["PARENT", "parent/child"],
            ["object", "NUL"],
            ["object", "CON.txt"],
            ["object", "name."],
            ["object", "longna~1"],
            ["object", "café"],
        ] {
            if delete_paths_are_independent(pair.into_iter(), true) {
                fold_case_guards_ok = false;
            }
        }
        // Distinct ASCII keys under different-cased prefixes stay independent under fold_case=true.
        let fold_distinct_ok =
            delete_paths_are_independent(["prefix/first.txt", "PREFIX/second"].into_iter(), true);

        // 2c. Structural path overlaps stay in 1 window across both local and distributed modes.
        let mut overlaps_grouped_ok = true;
        for (first, last) in [
            ("parent", "parent/child"),
            ("parent/child", "parent"),
            ("name/child", "name//child"),
            ("name/child", "name/./child"),
            ("child", "name/../child"),
        ] {
            let batch: Vec<SimObjectToDelete> = std::iter::once(first.to_string())
                .chain((0..BULK_DELETE_MIN_WINDOW_KEYS).map(|i| format!("separate/{i}")))
                .chain([last.to_string(), first.to_string()])
                .map(|object_name| SimObjectToDelete {
                    object_name,
                    ..Default::default()
                })
                .collect();
            for distributed in [false, true] {
                let windows = delete_lock_windows(batch.clone(), distributed, false, false);
                if windows.len() != 1
                    || !windows[0].iter().enumerate().all(|(i, (orig, obj))| {
                        i == *orig && obj.object_name == batch[i].object_name
                    })
                {
                    overlaps_grouped_ok = false;
                }
            }
        }

        // 2d. Windows `\` separator folding merges `key/0` and `key\0` into one window,
        //     whereas Linux treats `key\0` as a distinct literal key.
        let mut win_batch: Vec<SimObjectToDelete> = (0..=BULK_DELETE_MIN_WINDOW_KEYS)
            .map(|i| SimObjectToDelete {
                object_name: format!("key/{i}"),
                ..Default::default()
            })
            .collect();
        win_batch.push(SimObjectToDelete {
            object_name: r"key\0".to_string(),
            ..Default::default()
        });
        let win_alias_idx = win_batch.len() - 1;
        let win_windows = delete_lock_windows(win_batch.clone(), true, true, true);
        let linux_windows = delete_lock_windows(win_batch, true, false, false);
        let win_grouped_alias = win_windows.len() > 1
            && win_windows
                .iter()
                .find(|w| w.iter().any(|(idx, _)| *idx == 0))
                .is_some_and(|w| w.iter().any(|(idx, _)| *idx == win_alias_idx));
        let linux_distinct_backslash = linux_windows.len() > 1
            && !linux_windows
                .iter()
                .find(|w| w.iter().any(|(idx, _)| *idx == 0))
                .is_some_and(|w| w.iter().any(|(idx, _)| *idx == win_alias_idx));

        let ok = linux_independent
            && xldir_split_ok
            && linux_unicode_splits
            && fold_case_guards_ok
            && fold_distinct_ok
            && overlaps_grouped_ok
            && win_grouped_alias
            && linux_distinct_backslash;

        probes.always(
            "bulk_delete.linux_unicode_upper_xldir_split_and_overlaps_grouped",
            ok,
            json!({
                "xldir_split_ok": xldir_split_ok,
                "linux_unicode_splits": linux_unicode_splits,
                "fold_case_guards_ok": fold_case_guards_ok,
                "overlaps_grouped_ok": overlaps_grouped_ok,
                "win_grouped_alias": win_grouped_alias,
                "linux_distinct_backslash": linux_distinct_backslash,
            }),
        );
        if !ok {
            oracle.record_violation(
                "bulk_delete_path_independence",
                "paths",
                "path independence or window grouping diverged from #9707 rules",
            );
        }
        trace.push(format!("bd_p2:ok={ok}"));
        ops += 8;
    }

    // =========================================================================
    // Phase 3: Hot-key (16 identical + 1 explicit version) and Windows alias
    //          coalescing + per-spelling HashSet<&str> cache-invalidation count
    //          (2 per successful spelling; 1 pre + 0 post on failed row) +
    //          single-counted action identity.
    // =========================================================================
    {
        let rng = root_rng.fork("phase3-hotkey-alias-coalescing");
        let store = SimBulkDeleteStore::new(topology, clock.clone(), rng.fork("store"), 0, 0);
        let bucket = "coalesce-bucket";
        store.create_bucket(bucket, BucketVersioningMode::Enabled);

        // 3a. 16 identical versionless rows + 1 explicit historical version row ->
        //     1 persisted marker echoed across all 16 slots, 2 cache invalidations total!
        let key = "target/key";
        let v1 = store
            .put_object(bucket, key, b"remove-this-version", false, false)
            .await
            .expect("seed v1");
        let v2 = store
            .put_object(bucket, key, b"retain-this-version", false, false)
            .await
            .expect("seed v2");
        let v1_id = v1.version_id.expect("v1 id");
        let v2_id = v2.version_id.expect("v2 id");

        let mut requested = vec![
            SimObjectToDelete {
                object_name: key.to_string(),
                ..Default::default()
            };
            16
        ];
        requested.insert(
            1,
            SimObjectToDelete {
                object_name: key.to_string(),
                version_id: Some(v1_id),
                ..Default::default()
            },
        );
        store.reset_cache_invalidations();
        let (deleted, errors, _) = store
            .delete_objects(
                bucket,
                requested,
                BulkDeleteOptions {
                    single_pool: true,
                    distributed: true,
                    ..Default::default()
                },
            )
            .await;

        let hotkey_inv_is_2 = store.cache_invalidation_count(bucket, key) == 2;
        let hotkey_marker_id = deleted[0].delete_marker_version_id;
        let hotkey_slots_ok = errors.iter().all(Option::is_none)
            && deleted.len() == 17
            && deleted[1].version_id == Some(v1_id)
            && !deleted[1].delete_marker
            && hotkey_marker_id.is_some_and(|id| !id.is_nil())
            && deleted
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != 1)
                .all(|(i, d)| {
                    d.object_name == key
                        && d.delete_marker
                        && d.found
                        && d.delete_marker_version_id == hotkey_marker_id
                        && d.coalesced_delete_marker_key.as_deref() == (i != 0).then_some(key)
                });
        let stored_versions = store
            .read_quorum_history(bucket, key)
            .await
            .expect("read hist")
            .expect("exists")
            .versions;
        let hotkey_persisted_once = stored_versions.len() == 2
            && stored_versions
                .iter()
                .any(|v| v.is_delete_marker && v.version_id == hotkey_marker_id)
            && stored_versions
                .iter()
                .any(|v| !v.is_delete_marker && v.version_id == Some(v2_id));

        // 3b. Windows mixed marker aliases (`nested/object`, `nested\object`, `nested/object`) ->
        //     1 physical lock, 1 persisted marker, 2 invalidations per distinct spelling,
        //     original wire spellings preserved, single-counted action identity.
        let canonical = "nested/object";
        let alias = r"nested\object";
        let _nested_v1 = store
            .put_object(bucket, canonical, b"retained-alias-body", false, true)
            .await
            .expect("seed nested");
        store.reset_cache_invalidations();
        let alias_reqs = [canonical, alias, canonical]
            .into_iter()
            .map(|name| SimObjectToDelete {
                object_name: name.to_string(),
                ..Default::default()
            })
            .collect();
        let (a_del, a_err, a_acct) = store
            .delete_objects(
                bucket,
                alias_reqs,
                BulkDeleteOptions {
                    single_pool: true,
                    distributed: true,
                    fold_case: true,
                    backslash_is_separator: true,
                    ..Default::default()
                },
            )
            .await;
        let alias_marker = a_del[0].delete_marker_version_id;
        let alias_slots_ok = a_err.iter().all(Option::is_none)
            && a_acct.iter().all(Option::is_none)
            && alias_marker.is_some_and(|id| !id.is_nil())
            && a_del[0].object_name == canonical
            && a_del[1].object_name == alias
            && a_del[2].object_name == canonical
            && a_del[0].coalesced_delete_marker_key.is_none()
            && a_del[1].coalesced_delete_marker_key.as_deref() == Some(canonical)
            && a_del[2].coalesced_delete_marker_key.as_deref() == Some(canonical)
            && a_del
                .iter()
                .all(|d| d.delete_marker && d.found && d.delete_marker_version_id == alias_marker);
        let alias_inv_per_spelling_ok = store.cache_invalidation_count(bucket, canonical) == 2
            && store.cache_invalidation_count(bucket, alias) == 2;

        // Verify `delete_objects_action_identity` counts coalesced alias & nil/null markers ONCE.
        let mut actions = BTreeSet::new();
        let first_action_new = actions.insert(delete_objects_action_identity(&a_del[0], None));
        let alias_action_deduped = !actions.insert(delete_objects_action_identity(&a_del[1], None));
        let null_marker = SimDeletedObject {
            object_name: canonical.to_string(),
            delete_marker: true,
            delete_marker_version_id: None,
            ..Default::default()
        };
        let null_alias = SimDeletedObject {
            object_name: alias.to_string(),
            delete_marker: true,
            delete_marker_version_id: Some(Uuid::nil()),
            coalesced_delete_marker_key: Some(canonical.to_string()),
            ..Default::default()
        };
        let null_first_new = actions.insert(delete_objects_action_identity(&null_marker, None));
        let null_alias_deduped = !actions.insert(delete_objects_action_identity(&null_alias, None));
        let action_identity_ok =
            first_action_new && alias_action_deduped && null_first_new && null_alias_deduped;

        // 3c. Failed row gets ONLY 1 pre-invalidation and 0 post-invalidations!
        let locked_key = "worm/failed-row";
        let locked_v = store
            .put_object(bucket, locked_key, b"worm-protected", true, false)
            .await
            .expect("seed worm");
        store.reset_cache_invalidations();
        let (_, failed_errs, _) = store
            .delete_objects(
                bucket,
                vec![SimObjectToDelete {
                    object_name: locked_key.to_string(),
                    version_id: locked_v.version_id,
                    ..Default::default()
                }],
                BulkDeleteOptions {
                    single_pool: true,
                    ..Default::default()
                },
            )
            .await;
        let failed_row_zero_post_inv = failed_errs == vec![Some(BulkDeleteError::AccessDenied)]
            && store.cache_invalidation_count(bucket, locked_key) == 1;

        let ok = hotkey_inv_is_2
            && hotkey_slots_ok
            && hotkey_persisted_once
            && alias_slots_ok
            && alias_inv_per_spelling_ok
            && action_identity_ok
            && failed_row_zero_post_inv;

        probes.always(
            "bulk_delete.hotkey_and_alias_coalescing_dedup_cache_inv",
            ok,
            json!({
                "hotkey_inv": store.cache_invalidation_count(bucket, key),
                "hotkey_persisted_once": hotkey_persisted_once,
                "alias_slots_ok": alias_slots_ok,
                "alias_inv_per_spelling_ok": alias_inv_per_spelling_ok,
                "action_identity_ok": action_identity_ok,
                "failed_row_zero_post_inv": failed_row_zero_post_inv,
            }),
        );
        if !ok {
            oracle.record_violation(
                "bulk_delete_coalescing_and_cache_inv",
                bucket,
                "hot-key/alias coalescing or per-spelling cache invalidation dedup violated",
            );
        }
        trace.push(format!("bd_p3:ok={ok}"));
        ops += 10;
    }

    // =========================================================================
    // Phase 4: Per-row preconditions (`dir/` + `dir/?versionId=null`,
    //          `[valid, stale]` in BOTH orders, conflicting alias generations)
    //          AND degraded WORM `AccessDenied` preservation when R <= online < W.
    // =========================================================================
    {
        let rng = root_rng.fork("phase4-preconditions-and-degraded-worm");
        // 4a. `dir/` + `dir/?versionId=null` in one batch stay distinct (no coalescing
        //     of explicit null-version delete into versionless delete marker).
        let store = SimBulkDeleteStore::new(topology, clock.clone(), rng.fork("precond"), 0, 0);
        let dir_bucket = "dir-precond-bucket";
        store.create_bucket(dir_bucket, BucketVersioningMode::Suspended);
        store
            .put_object(dir_bucket, "dir/", b"", false, false)
            .await
            .expect("seed dir/");
        let (dir_del, dir_err, _) = store
            .delete_objects(
                dir_bucket,
                vec![
                    SimObjectToDelete {
                        object_name: "dir/".to_string(),
                        version_id: None,
                        ..Default::default()
                    },
                    SimObjectToDelete {
                        object_name: "dir/".to_string(),
                        version_id: Some(Uuid::nil()),
                        ..Default::default()
                    },
                ],
                BulkDeleteOptions {
                    single_pool: true,
                    ..Default::default()
                },
            )
            .await;
        let dir_null_distinct_ok = dir_err == vec![None, None]
            && dir_del[0].delete_marker
            && dir_del[0].version_id.is_none()
            && !dir_del[1].delete_marker
            && dir_del[1].version_id == Some(Uuid::nil())
            && dir_del[1].found;

        // 4b. `[valid, stale]` AND `[stale, valid]` (both orders!) with `expected_identity`
        //     under a bucket incarnation fence keep independent admission & receipts.
        let guard_bucket = "dup-guarded-bucket";
        let inc = store.create_bucket(guard_bucket, BucketVersioningMode::Unversioned);
        let mut both_orders_ok = true;
        for (key, valid_first) in [("a-object", true), ("b-object", false)] {
            let current = store
                .put_object(
                    guard_bucket,
                    key,
                    format!("body-{key}").as_bytes(),
                    false,
                    false,
                )
                .await
                .expect("seed guarded object");
            let valid = SimObjectToDelete {
                object_name: key.to_string(),
                expected_identity: Some(ExpectedDeleteIdentity {
                    data_dir: current.data_dir,
                    mod_time_secs: current.mod_time_secs,
                    is_delete_marker: false,
                }),
                ..Default::default()
            };
            let stale = SimObjectToDelete {
                object_name: key.to_string(),
                expected_identity: Some(ExpectedDeleteIdentity {
                    data_dir: Some(rng.gen_uuid_v4()),
                    mod_time_secs: current.mod_time_secs,
                    is_delete_marker: false,
                }),
                ..Default::default()
            };
            let rows = if valid_first {
                vec![valid, stale]
            } else {
                vec![stale, valid]
            };
            let (_, errs, receipts) = store
                .delete_objects(
                    guard_bucket,
                    rows,
                    BulkDeleteOptions {
                        single_pool: true,
                        expected_bucket_incarnation_id: Some(inc),
                        ..Default::default()
                    },
                )
                .await;
            let valid_idx = usize::from(!valid_first);
            let stale_idx = 1 - valid_idx;
            let valid_passed = errs[valid_idx].is_none()
                && receipts[valid_idx]
                    .as_ref()
                    .is_some_and(|r| r.removed_current_object);
            let stale_failed = errs[stale_idx] == Some(BulkDeleteError::PreconditionFailed)
                && receipts[stale_idx].is_none();
            if !valid_passed || !stale_failed {
                both_orders_ok = false;
            }
        }

        // 4c. Conflicting conditional generations across Windows aliases -> PreconditionFailed.
        let present = CurrentDeleteGeneration::Present {
            version_id: Some(rng.gen_uuid_v4()),
            data_dir: Some(rng.gen_uuid_v4()),
            mod_time_secs: 100,
            delete_marker: false,
            etag: "historical-object".to_string(),
        };
        let conflict_objs = [
            SimObjectToDelete {
                object_name: "nested/object".to_string(),
                ..Default::default()
            },
            SimObjectToDelete {
                object_name: r"nested\object".to_string(),
                ..Default::default()
            },
        ];
        let mut gens = BTreeMap::from([
            ("nested/object".to_string(), CurrentDeleteGeneration::Absent),
            (r"nested\object".to_string(), present.clone()),
        ]);
        let alias_conflict_rejected = batch_delete_group_generation(&[0, 1], &conflict_objs, &gens)
            == Err(BulkDeleteError::PreconditionFailed);
        gens.insert("nested/object".to_string(), present.clone());
        let alias_agree_ok =
            batch_delete_group_generation(&[0, 1], &conflict_objs, &gens) == Ok(Some(&present));

        // 4d. Degraded WORM `AccessDenied` preservation when `R <= online < W`.
        //     Use a 3x2 erasure set (R=3, W=4) with exactly 3 drives online so
        //     source reads succeed (3 >= R) while journal writes fail (3 < W).
        let degraded_topo = if topology.read_quorum < topology.write_quorum {
            topology
        } else {
            TopologyKind::ThreeByTwo.spec()
        };
        let worm_store = SimBulkDeleteStore::new(
            degraded_topo,
            clock.clone(),
            rng.fork("degraded-worm"),
            0,
            0,
        );
        let worm_bucket = "degraded-worm-bucket";
        worm_store.create_bucket(worm_bucket, BucketVersioningMode::Enabled);
        let locked_ver = worm_store
            .put_object(worm_bucket, "locked.bin", b"compliance-locked", true, false)
            .await
            .expect("seed locked");
        let unlocked_ver = worm_store
            .put_object(worm_bucket, "unlocked.bin", b"normal-object", false, false)
            .await
            .expect("seed unlocked");

        // Degrade to R <= online < W!
        worm_store.set_online_drive_count(degraded_topo.read_quorum);
        let (_, degraded_errs, _) = worm_store
            .delete_objects(
                worm_bucket,
                vec![
                    SimObjectToDelete {
                        object_name: "locked.bin".to_string(),
                        version_id: locked_ver.version_id,
                        ..Default::default()
                    },
                    SimObjectToDelete {
                        object_name: "unlocked.bin".to_string(),
                        version_id: unlocked_ver.version_id,
                        ..Default::default()
                    },
                ],
                BulkDeleteOptions {
                    single_pool: true,
                    ..Default::default()
                },
            )
            .await;

        let worm_preserved = degraded_errs[0] == Some(BulkDeleteError::AccessDenied)
            && degraded_errs[1] == Some(BulkDeleteError::ErasureWriteQuorum);

        let ok = dir_null_distinct_ok
            && both_orders_ok
            && alias_conflict_rejected
            && alias_agree_ok
            && worm_preserved;

        probes.always(
            "bulk_delete.per_row_preconditions_and_degraded_worm_access_denied",
            ok,
            json!({
                "dir_null_distinct_ok": dir_null_distinct_ok,
                "both_orders_ok": both_orders_ok,
                "alias_conflict_rejected": alias_conflict_rejected,
                "worm_preserved": worm_preserved,
                "degraded_online": degraded_topo.read_quorum,
                "degraded_write_quorum": degraded_topo.write_quorum,
            }),
        );
        if worm_preserved {
            probes.reachable(
                "bulk_delete.degraded_worm_access_denied_preserved",
                json!({
                    "topology": degraded_topo.name,
                    "online": degraded_topo.read_quorum,
                    "write_quorum": degraded_topo.write_quorum,
                }),
            );
        }
        if !ok {
            oracle.record_violation(
                "bulk_delete_preconditions_and_worm",
                worm_bucket,
                "per-row preconditions or degraded WORM AccessDenied preservation failed",
            );
        }
        trace.push(format!("bd_p4:ok={ok}:worm={worm_preserved}"));
        ops += 10;
    }

    // =========================================================================
    // Phase 5: Shared per-`(pool, set)` I/O budget (`16` source reads / `32`
    //          journal publications) across 4 active windows + isolation across
    //          distinct sets/pools/requests (`#9893`).
    // =========================================================================
    {
        let rng = root_rng.fork("phase5-shared-io-budget");
        let budget = Arc::new(BulkDeleteIoBudget::default());

        // 5a. Direct permit isolation test matching `#9893` unit test.
        let set_0_1_a = budget.for_set(0, 1);
        let set_0_1_b = budget.for_set(0, 1);
        let held_reads = set_0_1_a
            .source_reads
            .try_acquire_many(BULK_DELETE_SOURCE_READS as u32)
            .expect("reserve 16 reads");
        let held_journals = set_0_1_a
            .journal_publications
            .try_acquire_many(BULK_DELETE_JOURNAL_PUBLICATIONS as u32)
            .expect("reserve 32 journals");
        let same_set_blocked = set_0_1_b.source_reads.try_acquire().is_err()
            && set_0_1_b.journal_publications.try_acquire().is_err();
        let other_sets_unblocked = [
            budget.for_set(0, 2),
            budget.for_set(1, 1),
            BulkDeleteIoBudget::default().for_set(0, 1),
        ]
        .into_iter()
        .all(|independent| {
            independent.source_reads.try_acquire().is_ok()
                && independent.journal_publications.try_acquire().is_ok()
        });
        drop(held_reads);
        drop(held_journals);

        // 5b. Live 4-window saturation test against `(pool=0, set=0)` with 128 keys:
        //     4 active windows would schedule 64 reads / 128 journals without the
        //     shared budget; with `BulkDeleteIoBudget`, peak stays <= 16 / <= 32!
        let store =
            SimBulkDeleteStore::new(topology, clock.clone(), rng.fork("budget-store"), 0, 0);
        let bucket = "budget-saturation";
        store.create_bucket(bucket, BucketVersioningMode::Enabled);
        let mut batch = Vec::with_capacity(128);
        for i in 0..128 {
            let key = format!("obj-{i:03}");
            store
                .put_object(bucket, &key, b"budget-body", false, false)
                .await
                .expect("seed budget key");
            batch.push(SimObjectToDelete {
                object_name: key,
                ..Default::default()
            });
        }
        let req_budget = Arc::new(BulkDeleteIoBudget::default());
        let (deleted, errors, _) = store
            .delete_objects(
                bucket,
                batch,
                BulkDeleteOptions {
                    single_pool: true,
                    distributed: true,
                    bulk_delete_io_budget: Some(Arc::clone(&req_budget)),
                    pool_index: 0,
                    set_index: 0,
                    ..Default::default()
                },
            )
            .await;

        let set_stats = req_budget.for_set(0, 0);
        let peak_reads = set_stats.peak_reads();
        let peak_journals = set_stats.peak_journals();
        let reads_bounded = peak_reads > 0 && peak_reads <= BULK_DELETE_SOURCE_READS;
        let journals_bounded =
            peak_journals > 0 && peak_journals <= BULK_DELETE_JOURNAL_PUBLICATIONS;
        let backpressure_observed = peak_reads == BULK_DELETE_SOURCE_READS
            && peak_journals == BULK_DELETE_JOURNAL_PUBLICATIONS;
        let all_deleted_ok = deleted.len() == 128 && errors.iter().all(Option::is_none);

        let ok = same_set_blocked
            && other_sets_unblocked
            && reads_bounded
            && journals_bounded
            && backpressure_observed
            && all_deleted_ok;

        probes.always(
            "bulk_delete.shared_per_set_io_budget_16_reads_32_journals",
            ok,
            json!({
                "same_set_blocked": same_set_blocked,
                "other_sets_unblocked": other_sets_unblocked,
                "peak_reads": peak_reads,
                "peak_journals": peak_journals,
            }),
        );
        probes.sometimes(
            "bulk_delete.io_budget_backpressure_observed",
            backpressure_observed,
            json!({"peak_reads": peak_reads, "peak_journals": peak_journals}),
        );
        if !ok {
            oracle.record_violation(
                "bulk_delete_shared_io_budget",
                bucket,
                "shared per-set I/O budget exceeded 16 reads / 32 journals or broke set isolation",
            );
        }
        trace.push(format!(
            "bd_p5:ok={ok}:peak_r={peak_reads}:peak_j={peak_journals}"
        ));
        ops += 128;
    }

    // =========================================================================
    // Phase 6: S3C-1307 10-second deadline (32-key control + 128-key + hot-key
    //          duplicates + overlapping PUTs), multi-version Suspended
    //          older-null replacement, full crash + restart inventory
    //          reconciliation across all drives, and clean final purge.
    // =========================================================================
    {
        let rng = root_rng.fork("phase6-s3c1307-suspended-restart");
        // Deterministic per-op virtual latency: 1ms read + 2ms journal.
        // 128 keys across 4 windows under shared 16/32 caps completes well inside 10,000ms.
        let store =
            SimBulkDeleteStore::new(topology, clock.clone(), rng.fork("s3c1307-store"), 1, 2);

        // 6a. 32-key control run inside 10,000ms virtual deadline.
        let ctrl_bucket = "s3c1307-ctrl-32";
        store.create_bucket(ctrl_bucket, BucketVersioningMode::Enabled);
        let mut ctrl_batch = Vec::with_capacity(32);
        for i in 0..32 {
            let k = format!("ctrl-{i:02}");
            store
                .put_object(ctrl_bucket, &k, b"ctrl", false, false)
                .await
                .expect("seed ctrl");
            ctrl_batch.push(SimObjectToDelete {
                object_name: k,
                ..Default::default()
            });
        }
        let ctrl_start = clock.now_instant().as_millis();
        let (_, ctrl_errs, _) = store
            .delete_objects(
                ctrl_bucket,
                ctrl_batch,
                BulkDeleteOptions {
                    single_pool: true,
                    distributed: true,
                    ..Default::default()
                },
            )
            .await;
        let ctrl_elapsed_ms = clock.now_instant().as_millis().saturating_sub(ctrl_start);
        let ctrl_ok = ctrl_errs.iter().all(Option::is_none) && ctrl_elapsed_ms < 10_000;

        // 6b. 128 physical keys + 16 duplicate hot-key rows + overlapping PUTs inside 10s deadline.
        let main_bucket = "s3c1307-main-128";
        store.create_bucket(main_bucket, BucketVersioningMode::Enabled);
        let mut seeded_versions: BTreeMap<String, Uuid> = BTreeMap::new();
        let mut main_batch = Vec::with_capacity(144);
        for i in 0..128 {
            let k = format!("s3c1307/obj-{i:03}");
            let v = store
                .put_object(
                    main_bucket,
                    &k,
                    format!("payload-{i}-s{seed}").as_bytes(),
                    false,
                    false,
                )
                .await
                .expect("seed 128");
            seeded_versions.insert(k.clone(), v.version_id.expect("vid"));
            main_batch.push(SimObjectToDelete {
                object_name: k,
                ..Default::default()
            });
        }
        // Add 16 duplicate hot-key entries targeting `s3c1307/obj-064`.
        for _ in 0..16 {
            main_batch.push(SimObjectToDelete {
                object_name: "s3c1307/obj-064".to_string(),
                ..Default::default()
            });
        }

        let main_start = clock.now_instant().as_millis();
        let (main_del, main_errs, _) = store
            .delete_objects(
                main_bucket,
                main_batch,
                BulkDeleteOptions {
                    single_pool: true,
                    distributed: true,
                    ..Default::default()
                },
            )
            .await;
        let main_elapsed_ms = clock.now_instant().as_millis().saturating_sub(main_start);
        let main_within_deadline =
            main_errs.iter().all(Option::is_none) && main_elapsed_ms < 10_000;

        // Overlapping post-window PUTs on 4 keys (simulating concurrent client writes).
        let mut overlapping_puts: BTreeMap<String, Uuid> = BTreeMap::new();
        for idx in [0usize, 32, 64, 127] {
            let k = format!("s3c1307/obj-{idx:03}");
            let v = store
                .put_object(
                    main_bucket,
                    &k,
                    format!("overlap-new-{idx}-s{seed}").as_bytes(),
                    false,
                    false,
                )
                .await
                .expect("overlapping put");
            overlapping_puts.insert(k, v.version_id.expect("overlap vid"));
        }

        // 6c. Multi-version Suspended bucket with older `null` delete marker below
        //     newer versioned objects V1 and V2 -> versionless DELETE must replace
        //     the older null marker so the fresh `null` marker is strictly `isLatest`!
        let susp_bucket = "s3c1307-suspended";
        store.create_bucket(susp_bucket, BucketVersioningMode::Suspended);
        // Step 1: initial null delete marker (seq=1).
        let (_, init_dm_err, _) = store
            .delete_objects(
                susp_bucket,
                vec![SimObjectToDelete {
                    object_name: "doc".to_string(),
                    ..Default::default()
                }],
                BulkDeleteOptions {
                    single_pool: true,
                    ..Default::default()
                },
            )
            .await;
        // Step 2: switch to Enabled and PUT V1 (seq=2) and V2 (seq=3).
        store.set_bucket_versioning(susp_bucket, BucketVersioningMode::Enabled);
        let sv1 = store
            .put_object(susp_bucket, "doc", b"susp-v1", false, false)
            .await
            .expect("susp v1");
        let sv2 = store
            .put_object(susp_bucket, "doc", b"susp-v2", false, false)
            .await
            .expect("susp v2");
        // Step 3: switch back to Suspended and issue versionless bulk delete.
        store.set_bucket_versioning(susp_bucket, BucketVersioningMode::Suspended);
        let (susp_del, susp_err, _) = store
            .delete_objects(
                susp_bucket,
                vec![SimObjectToDelete {
                    object_name: "doc".to_string(),
                    ..Default::default()
                }],
                BulkDeleteOptions {
                    single_pool: true,
                    ..Default::default()
                },
            )
            .await;

        // 6d. Crash & reboot ALL drives, then reconcile inventory from EVERY drive!
        store.crash_and_reboot_all();

        let mut returned_markers: BTreeMap<String, Uuid> = BTreeMap::new();
        for d in &main_del {
            let vid = d.delete_marker_version_id.expect("dm vid");
            if let Some(prev) = returned_markers.insert(d.object_name.clone(), vid) {
                // Every duplicate slot for `s3c1307/obj-064` MUST echo the identical marker ID!
                assert_eq!(prev, vid);
            }
        }

        let mut all_drives_reconciled = true;
        for drive_idx in 0..topology.total_drives {
            let inv = store
                .list_all_versions_from_disk(drive_idx, main_bucket)
                .await;
            if inv.len() != 128 {
                all_drives_reconciled = false;
            }
            for (k, dm_id) in &returned_markers {
                let Some(versions) = inv.get(k) else {
                    all_drives_reconciled = false;
                    continue;
                };
                let has_seed = versions.iter().any(|v| {
                    !v.is_delete_marker && v.version_id == seeded_versions.get(k).copied()
                });
                let has_dm = versions
                    .iter()
                    .any(|v| v.is_delete_marker && v.version_id == Some(*dm_id));
                let has_overlap = match overlapping_puts.get(k) {
                    Some(ovid) => {
                        versions.len() == 3
                            && versions.iter().max_by_key(|v| v.seq).is_some_and(|latest| {
                                !latest.is_delete_marker && latest.version_id == Some(*ovid)
                            })
                    }
                    None => {
                        versions.len() == 2
                            && versions.iter().max_by_key(|v| v.seq).is_some_and(|latest| {
                                latest.is_delete_marker && latest.version_id == Some(*dm_id)
                            })
                    }
                };
                if !has_seed || !has_dm || !has_overlap {
                    all_drives_reconciled = false;
                }
            }

            // Reconcile Suspended older-null replacement across restart on EVERY drive.
            let susp_inv = store
                .list_all_versions_from_disk(drive_idx, susp_bucket)
                .await;
            let susp_ok_drive = susp_inv.get("doc").is_some_and(|versions| {
                let null_count = versions
                    .iter()
                    .filter(|v| v.version_id.is_none_or(|id| id.is_nil()))
                    .count();
                let latest_is_null_dm =
                    versions.iter().max_by_key(|v| v.seq).is_some_and(|latest| {
                        latest.is_delete_marker && latest.version_id.is_none_or(|id| id.is_nil())
                    });
                let retains_v1_v2 = versions.iter().any(|v| v.version_id == sv1.version_id)
                    && versions.iter().any(|v| v.version_id == sv2.version_id);
                versions.len() == 3 && null_count == 1 && latest_is_null_dm && retains_v1_v2
            });
            if !susp_ok_drive {
                all_drives_reconciled = false;
            }
        }

        // 6e. Final cleanup: delete every remaining version & marker in `main_bucket` and verify empty inventory!
        let current_inv = store.list_all_versions_from_disk(0, main_bucket).await;
        let mut cleanup_rows = Vec::new();
        for (k, versions) in current_inv {
            for v in versions {
                cleanup_rows.push(SimObjectToDelete {
                    object_name: k.clone(),
                    version_id: Some(v.version_id.unwrap_or_default()),
                    ..Default::default()
                });
            }
        }
        let (_, cleanup_errs, _) = store
            .delete_objects(
                main_bucket,
                cleanup_rows,
                BulkDeleteOptions {
                    single_pool: true,
                    distributed: true,
                    ..Default::default()
                },
            )
            .await;
        let cleanup_empty = cleanup_errs.iter().all(Option::is_none)
            && store
                .list_all_versions_from_disk(0, main_bucket)
                .await
                .is_empty();

        let susp_delete_ok = init_dm_err == vec![None]
            && susp_err == vec![None]
            && susp_del[0].delete_marker
            && susp_del[0].delete_marker_version_id == Some(Uuid::nil());

        let ok = ctrl_ok
            && main_within_deadline
            && susp_delete_ok
            && all_drives_reconciled
            && cleanup_empty;

        probes.always(
            "bulk_delete.s3c1307_deadline_suspended_null_and_post_restart_inventory",
            ok,
            json!({
                "topology": topology.name,
                "ctrl_elapsed_ms": ctrl_elapsed_ms,
                "main_elapsed_ms": main_elapsed_ms,
                "susp_delete_ok": susp_delete_ok,
                "all_drives_reconciled": all_drives_reconciled,
                "cleanup_empty": cleanup_empty,
            }),
        );
        if ok {
            probes.reachable(
                "bulk_delete.s3c1307_post_restart_reconciled",
                json!({
                    "topology": topology.name,
                    "main_elapsed_ms": main_elapsed_ms,
                    "drives": topology.total_drives,
                }),
            );
        } else {
            oracle.record_violation(
                "bulk_delete_s3c1307_inventory",
                main_bucket,
                "S3C-1307 deadline, suspended null-marker replacement, or post-restart inventory failed",
            );
        }
        trace.push(format!(
            "bd_p6:ok={ok}:ctrl_ms={ctrl_elapsed_ms}:main_ms={main_elapsed_ms}:fp={}",
            sha256_hex(&store.disks[0].durable_state_hash())
        ));
        ops += 180;
    }

    // =========================================================================
    // Phase 7: Per-disk `DiskBlockingQueue` lanes (`Foreground` = 1 worker vs
    //          `LeasedMutation` = 4 workers) + `NamespaceMutationLease`
    //          retention across async waiter cancellation (`#10775` / `#10809`).
    // =========================================================================
    {
        let rng = root_rng.fork("phase7-disjoint-leased-namespace-workers");
        let opts = BulkDeleteOptions {
            single_pool: true,
            bulk_delete_io_budget: Some(Arc::default()),
            ..Default::default()
        };

        // 7a. Negative control (`leased_mutation_workers_per_disk = 1`, pre-#10809):
        //     a single stalled unlink on drive 0 blocks disjoint `DeleteObjects` on `"peer"`.
        let neg_store = SimBulkDeleteStore::new_with_leased_workers(
            topology,
            clock.clone(),
            rng.fork("neg-1-worker"),
            0,
            0,
            1,
        );
        let neg_queue_meta_ok = neg_store.disk_queues[0].identity() == ("n1", 0)
            && neg_store.disk_queues[0].max_workers(SimDiskBlockingLane::Foreground) == 1
            && neg_store.disk_queues[0].max_workers(SimDiskBlockingLane::LeasedMutation) == 1;
        for bucket in ["slow", "peer"] {
            neg_store.create_bucket(bucket, BucketVersioningMode::Unversioned);
            for key in ["first", "second"] {
                neg_store
                    .put_object(bucket, key, b"neg-value", false, false)
                    .await
                    .expect("seed neg object");
            }
        }
        let (neg_entered, neg_release) =
            neg_store.install_slow_unlink_for_bucket_on_disk("slow", "first", 0);
        let neg_slow = tokio::spawn({
            let store = Arc::clone(&neg_store);
            let opts = opts.clone();
            async move {
                store
                    .delete_objects(
                        "slow",
                        vec![SimObjectToDelete {
                            object_name: "first".to_string(),
                            ..Default::default()
                        }],
                        opts,
                    )
                    .await
            }
        });
        neg_entered.notified().await;
        let neg_peer = tokio::spawn({
            let store = Arc::clone(&neg_store);
            let opts = opts.clone();
            async move {
                store
                    .delete_objects(
                        "peer",
                        vec![
                            SimObjectToDelete {
                                object_name: "first".to_string(),
                                ..Default::default()
                            },
                            SimObjectToDelete {
                                object_name: "second".to_string(),
                                ..Default::default()
                            },
                        ],
                        opts,
                    )
                    .await
            }
        });
        let max_enqueue_yields = topology.total_drives * 8 + 64;
        for _ in 0..max_enqueue_yields {
            if neg_store.queued_leased_waiters(0) >= 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        let neg_peer_stalled = !neg_peer.is_finished()
            && neg_store.active_leased_workers(0) == 1
            && neg_store.queued_leased_waiters(0) >= 1;
        neg_release.notify_one();
        let (_, neg_slow_errs, _) = neg_slow.await.expect("join neg_slow");
        let (_, neg_peer_errs, _) = neg_peer.await.expect("join neg_peer");
        let neg_settled_ok = neg_slow_errs == vec![None]
            && neg_peer_errs == vec![None, None]
            && neg_store.peak_leased_workers(0) == 1
            && neg_store.active_lock_count() == 0;

        // 7b. Patched `LeasedMutation` (`MAX_NAMESPACE_WORKERS_PER_DISK = 4`):
        //     - abort `"slow"`'s caller while `"first"` is stalled in unlink;
        //     - verify `("slow", "first")` lease & 1 worker remain held;
        //     - verify `"peer"`'s disjoint `DeleteObjects` (`["first", "second"]`) completes;
        //     - verify saturating all 4 workers stalls a 5th mutation until release;
        //     - verify unleased `Foreground` (`no_lock: true`) retains 1-worker serialization;
        //     - release all + `crash_and_reboot_all()` and reconcile exact surviving inventory.
        let store = SimBulkDeleteStore::new(topology, clock.clone(), rng.fork("patched-4"), 0, 0);
        let queue_meta_ok = store.disk_queues[0].identity() == ("n1", 0)
            && store.disk_queues[0].max_workers(SimDiskBlockingLane::Foreground)
                == FOREGROUND_WORKERS_PER_DISK
            && store.disk_queues[0].max_workers(SimDiskBlockingLane::LeasedMutation)
                == MAX_NAMESPACE_WORKERS_PER_DISK;

        for bucket in ["slow", "peer"] {
            store.create_bucket(bucket, BucketVersioningMode::Unversioned);
            for key in ["first", "second", "survivor"] {
                store
                    .put_object(
                        bucket,
                        key,
                        format!("{bucket}:{key}:s{seed}").as_bytes(),
                        false,
                        false,
                    )
                    .await
                    .expect("seed slow/peer");
            }
        }
        for sat_idx in 1..=3 {
            let bucket = format!("sat-{sat_idx}");
            store.create_bucket(&bucket, BucketVersioningMode::Unversioned);
            store
                .put_object(&bucket, "hold", b"sat-hold", false, false)
                .await
                .expect("seed sat");
        }
        store.create_bucket("fifth", BucketVersioningMode::Unversioned);
        for key in ["target", "survivor"] {
            store
                .put_object(
                    "fifth",
                    key,
                    format!("fifth:{key}:s{seed}").as_bytes(),
                    false,
                    false,
                )
                .await
                .expect("seed fifth");
        }
        store.create_bucket("fg-raw", BucketVersioningMode::Unversioned);
        for key in ["fg-1", "fg-2"] {
            store
                .put_object("fg-raw", key, b"fg-body", false, false)
                .await
                .expect("seed fg");
        }

        let (entered, release) = store.install_slow_unlink_for_bucket_on_disk("slow", "first", 0);
        let slow_task = tokio::spawn({
            let store = Arc::clone(&store);
            let opts = opts.clone();
            async move {
                store
                    .delete_objects(
                        "slow",
                        vec![SimObjectToDelete {
                            object_name: "first".to_string(),
                            ..Default::default()
                        }],
                        opts,
                    )
                    .await
            }
        });
        entered.notified().await;

        // Abort the async waiter while physical unlink is stalled in the worker.
        slow_task.abort();
        let slow_cancelled = slow_task.await.is_err_and(|e| e.is_cancelled());
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }

        let lease_retained_after_abort = store.is_locked("slow", "first")
            && store.is_disk_path_locked(0, "slow", "first")
            && store.active_leased_workers(0) == 1;

        let retry_put_blocked = store
            .put_object("slow", "first", b"must-not-race", false, false)
            .await
            == Err(BulkDeleteError::LockUnavailable);
        let (_, retry_del_errs, _) = store
            .delete_objects(
                "slow",
                vec![SimObjectToDelete {
                    object_name: "first".to_string(),
                    ..Default::default()
                }],
                opts.clone(),
            )
            .await;
        let retry_del_blocked = retry_del_errs == vec![Some(BulkDeleteError::LockUnavailable)];
        let mut retry_path_lease =
            std::pin::pin!(store.acquire_disk_namespace_mutation_lease(0, "slow", "first", None));
        let retry_path_pending = poll_once_ready(retry_path_lease.as_mut()).is_none();

        // Disjoint `"peer"` DeleteObjects(["first", "second"]) must finish promptly on the remaining 3 workers.
        let (peer_del, peer_errs, _) = store
            .delete_objects(
                "peer",
                vec![
                    SimObjectToDelete {
                        object_name: "first".to_string(),
                        ..Default::default()
                    },
                    SimObjectToDelete {
                        object_name: "second".to_string(),
                        ..Default::default()
                    },
                ],
                opts.clone(),
            )
            .await;
        let peer_progressed_ok = peer_errs == vec![None, None]
            && peer_del.len() == 2
            && peer_del.iter().all(|row| row.found)
            && store.is_locked("slow", "first")
            && poll_once_ready(retry_path_lease.as_mut()).is_none();

        // Saturate the remaining 3 `LeasedMutation` workers on drive 0 (total 4/4 active)
        // and verify a 5th concurrent leased mutation stalls until a worker frees up.
        let mut sat_releases = Vec::with_capacity(3);
        let mut sat_tasks = Vec::with_capacity(3);
        for sat_idx in 1..=3 {
            let bucket = format!("sat-{sat_idx}");
            let (sat_ent, sat_rel) =
                store.install_slow_unlink_for_bucket_on_disk(&bucket, "hold", 0);
            let st = Arc::clone(&store);
            let op = opts.clone();
            sat_tasks.push(tokio::spawn(async move {
                st.delete_objects(
                    &bucket,
                    vec![SimObjectToDelete {
                        object_name: "hold".to_string(),
                        ..Default::default()
                    }],
                    op,
                )
                .await
            }));
            sat_ent.notified().await;
            sat_releases.push(sat_rel);
        }
        let four_workers_saturated =
            store.active_leased_workers(0) == MAX_NAMESPACE_WORKERS_PER_DISK;

        let fifth_task = tokio::spawn({
            let store = Arc::clone(&store);
            let opts = opts.clone();
            async move {
                store
                    .delete_objects(
                        "fifth",
                        vec![SimObjectToDelete {
                            object_name: "target".to_string(),
                            ..Default::default()
                        }],
                        opts,
                    )
                    .await
            }
        });
        for _ in 0..max_enqueue_yields {
            if store.queued_leased_waiters(0) == 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        let fifth_stalled_at_cap = !fifth_task.is_finished()
            && store.active_leased_workers(0) == MAX_NAMESPACE_WORKERS_PER_DISK
            && store.queued_leased_waiters(0) == 1;

        // Release 1 saturation worker -> 5th mutation unblocks immediately.
        sat_releases[0].notify_one();
        let (_, fifth_errs, _) = fifth_task.await.expect("join fifth_task");
        let fifth_resumed_ok = fifth_errs == vec![None];
        for rel in &sat_releases[1..] {
            rel.notify_one();
        }
        for task in sat_tasks {
            let (_, sat_errs, _) = task.await.expect("join sat task");
            assert_eq!(sat_errs, vec![None]);
        }

        // Verify unleased `Foreground` (`no_lock: true`) retains 1-worker serialization per disk.
        let (fg_ent, fg_rel) = store.install_slow_unlink_for_bucket_on_disk("fg-raw", "fg-1", 0);
        let fg_opts = BulkDeleteOptions {
            no_lock: true,
            single_pool: true,
            ..Default::default()
        };
        let fg_first = tokio::spawn({
            let store = Arc::clone(&store);
            let fg_opts = fg_opts.clone();
            async move {
                store
                    .delete_objects(
                        "fg-raw",
                        vec![SimObjectToDelete {
                            object_name: "fg-1".to_string(),
                            ..Default::default()
                        }],
                        fg_opts,
                    )
                    .await
            }
        });
        fg_ent.notified().await;
        let fg_second = tokio::spawn({
            let store = Arc::clone(&store);
            async move {
                store
                    .delete_objects(
                        "fg-raw",
                        vec![SimObjectToDelete {
                            object_name: "fg-2".to_string(),
                            ..Default::default()
                        }],
                        fg_opts,
                    )
                    .await
            }
        });
        for _ in 0..max_enqueue_yields {
            if store.queued_foreground_waiters(0) == 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        let fg_single_worker_ok = !fg_second.is_finished()
            && store.active_foreground_workers(0) == 1
            && store.queued_foreground_waiters(0) == 1;
        fg_rel.notify_one();
        let (_, fg1_errs, _) = fg_first.await.expect("join fg_first");
        let (_, fg2_errs, _) = fg_second.await.expect("join fg_second");
        let fg_settled_ok = fg1_errs == vec![None]
            && fg2_errs == vec![None]
            && store.peak_foreground_workers(0) == FOREGROUND_WORKERS_PER_DISK;

        // Release `("slow", "first")`'s stalled unlink and confirm same-path lease releases.
        release.notify_one();
        let acquired_after_release = retry_path_lease.await;
        drop(acquired_after_release);
        for _ in 0..32 {
            if store.active_lock_count() == 0 && store.active_leased_workers(0) == 0 {
                break;
            }
            tokio::task::yield_now().await;
        }

        // Crash & reboot all drives and reconcile durable surviving objects across every drive.
        store.crash_and_reboot_all();

        let locks_clean = store.active_lock_count() == 0
            && store.peak_leased_workers(0) == MAX_NAMESPACE_WORKERS_PER_DISK
            && (0..topology.total_drives).all(|d| {
                store.active_leased_workers(d) == 0
                    && store.queued_leased_waiters(d) == 0
                    && store.active_foreground_workers(d) == 0
                    && !store.is_disk_path_locked(d, "slow", "first")
            });

        let mut durable_survivors_ok = true;
        for drive_idx in 0..topology.total_drives {
            let slow_inv = store.list_all_versions_from_disk(drive_idx, "slow").await;
            let peer_inv = store.list_all_versions_from_disk(drive_idx, "peer").await;
            let fifth_inv = store.list_all_versions_from_disk(drive_idx, "fifth").await;
            let slow_keys: Vec<&str> = slow_inv.keys().map(String::as_str).collect();
            let peer_keys: Vec<&str> = peer_inv.keys().map(String::as_str).collect();
            let fifth_keys: Vec<&str> = fifth_inv.keys().map(String::as_str).collect();
            if slow_keys != ["second", "survivor"]
                || peer_keys != ["survivor"]
                || fifth_keys != ["survivor"]
            {
                durable_survivors_ok = false;
            }
        }

        let ok = neg_queue_meta_ok
            && neg_peer_stalled
            && neg_settled_ok
            && queue_meta_ok
            && slow_cancelled
            && lease_retained_after_abort
            && retry_put_blocked
            && retry_del_blocked
            && retry_path_pending
            && peer_progressed_ok
            && four_workers_saturated
            && fifth_stalled_at_cap
            && fifth_resumed_ok
            && fg_single_worker_ok
            && fg_settled_ok
            && locks_clean
            && durable_survivors_ok;

        probes.always(
            "bulk_delete.disjoint_leased_delete_progresses_during_stalled_unlink",
            ok,
            json!({
                "topology": topology.name,
                "neg_peer_stalled": neg_peer_stalled,
                "neg_settled_ok": neg_settled_ok,
                "lease_retained_after_abort": lease_retained_after_abort,
                "retry_put_blocked": retry_put_blocked,
                "retry_del_blocked": retry_del_blocked,
                "retry_path_pending": retry_path_pending,
                "peer_progressed_ok": peer_progressed_ok,
                "fifth_stalled_at_cap": fifth_stalled_at_cap,
                "fifth_resumed_ok": fifth_resumed_ok,
                "fg_single_worker_ok": fg_single_worker_ok,
                "locks_clean": locks_clean,
                "durable_survivors_ok": durable_survivors_ok,
            }),
        );
        if !ok {
            oracle.record_violation(
                "bulk_delete_disjoint_leased_workers",
                "slow/peer",
                "per-disk LeasedMutation worker isolation or NamespaceMutationLease cancellation retention failed (#10775/#10809)",
            );
        }
        trace.push(format!(
            "bd_p7:ok={ok}:neg_stall={neg_peer_stalled}:fifth_stall={fifth_stalled_at_cap}:fp={}",
            sha256_hex(&store.disks[0].durable_state_hash())
        ));
        ops += 24;
    }

    // =========================================================================
    // Phase 8 (`#9991` Round-4): Healthy multi-pool marker windowing gated by
    //          `!has_active_decommission_or_rebalance`, proportional distributed
    //          window upper caps (`32` -> `64` -> `96` keys), distributed window
    //          concurrency `2` vs local `4`, and parallel non-null-latest
    //          suspended-bucket null-version lock checks propagating `ReadQuorumNotMet`.
    // =========================================================================
    {
        let rng = root_rng.fork("phase8-multipool-windowing-and-parallel-null-lock");

        // 8a. Proportional distributed upper window caps (`32` on 1 pool, `64` on 2 pools, `96` on 3+ pools).
        let sizing_ok = distributed_max_window_keys(1) == 32
            && distributed_max_window_keys(2) == 64
            && distributed_max_window_keys(3) == 96
            && distributed_max_window_keys(5) == 96;

        // 12 keys (> 8, <= 32) on 1 pool MUST remain windowed (`8 + 4` = 2 windows), NOT collapsed to 1!
        let batch_12: Vec<SimObjectToDelete> = (0..12)
            .map(|i| SimObjectToDelete {
                object_name: format!("small/k-{i:02}"),
                ..Default::default()
            })
            .collect();
        let w_12 = delete_lock_windows_for_pools(batch_12, true, 1, false, false);
        let small_batch_stays_windowed =
            w_12.len() == 2 && w_12[0].len() == 8 && w_12[1].len() == 4;

        // 192 keys on 1 pool -> 6 windows of 32 keys (capped at 32!);
        // 384 keys across 1/2/3/4 pools -> 12x32, 6x64, 4x96, 4x96;
        // 1,000 keys on 1/2/3 pools -> 32 windows (<=32), 16 windows (<=64), 11 windows (<=96).
        let batch_192: Vec<SimObjectToDelete> = (0..192)
            .map(|i| SimObjectToDelete {
                object_name: format!("scale192/k-{i:03}"),
                ..Default::default()
            })
            .collect();
        let w192_1pool = delete_lock_windows_for_pools(batch_192.clone(), true, 1, false, false);
        let w192_2pool = delete_lock_windows_for_pools(batch_192.clone(), true, 2, false, false);
        let w192_3pool = delete_lock_windows_for_pools(batch_192, true, 3, false, false);

        let batch_384: Vec<SimObjectToDelete> = (0..384)
            .map(|i| SimObjectToDelete {
                object_name: format!("scale384/k-{i:03}"),
                ..Default::default()
            })
            .collect();
        let w384_1pool = delete_lock_windows_for_pools(batch_384.clone(), true, 1, false, false);
        let w384_2pool = delete_lock_windows_for_pools(batch_384.clone(), true, 2, false, false);
        let w384_3pool = delete_lock_windows_for_pools(batch_384.clone(), true, 3, false, false);
        let w384_4pool = delete_lock_windows_for_pools(batch_384, true, 4, false, false);

        let batch_1000: Vec<SimObjectToDelete> = (0..1000)
            .map(|i| SimObjectToDelete {
                object_name: format!("scale1000/k-{i:04}"),
                ..Default::default()
            })
            .collect();
        let w1000_1pool = delete_lock_windows_for_pools(batch_1000.clone(), true, 1, false, false);
        let w1000_2pool = delete_lock_windows_for_pools(batch_1000.clone(), true, 2, false, false);
        let w1000_3pool = delete_lock_windows_for_pools(batch_1000, true, 3, false, false);

        // Negative control 8-NC1: treating `32` as a `.max(32)` floor instead of `.clamp(8, 32)` cap
        // overflows the 32-key cap (`48 > 32` on 192 keys, `250 > 32` on 1,000 keys).
        let buggy_floor_width_192 = 192_usize.div_ceil(BULK_DELETE_MAX_WINDOWS).max(32);
        let buggy_floor_width_1000 = 1000_usize.div_ceil(BULK_DELETE_MAX_WINDOWS).max(32);
        let neg_floor_overflows_cap = buggy_floor_width_192 == 48
            && buggy_floor_width_192 > BULK_DELETE_DISTRIBUTED_MAX_WINDOW_KEYS
            && buggy_floor_width_1000 == 250
            && buggy_floor_width_1000 > BULK_DELETE_DISTRIBUTED_MAX_WINDOW_KEYS;

        let proportional_windows_ok = small_batch_stays_windowed
            && neg_floor_overflows_cap
            && w192_1pool.len() == 6
            && w192_1pool.iter().all(|w| w.len() == 32)
            && w192_2pool.len() == 4
            && w192_2pool.iter().all(|w| w.len() == 48)
            && w192_3pool.len() == 4
            && w192_3pool.iter().all(|w| w.len() == 48)
            && w384_1pool.len() == 12
            && w384_1pool.iter().all(|w| w.len() == 32)
            && w384_2pool.len() == 6
            && w384_2pool.iter().all(|w| w.len() == 64)
            && w384_3pool.len() == 4
            && w384_3pool.iter().all(|w| w.len() == 96)
            && w384_4pool.len() == 4
            && w384_4pool.iter().all(|w| w.len() == 96)
            && w1000_1pool.len() == 32
            && w1000_1pool.iter().all(|w| !w.is_empty() && w.len() <= 32)
            && w1000_2pool.len() == 16
            && w1000_2pool.iter().all(|w| !w.is_empty() && w.len() <= 64)
            && w1000_3pool.len() == 11
            && w1000_3pool.iter().all(|w| !w.is_empty() && w.len() <= 96);

        // 8b. Healthy multi-pool marker windowing (`single_pool: false, pool_count: 2`,
        //     `has_active_decommission_or_rebalance: false`) enables multiple windows with
        //     distributed concurrency capped at `2` (vs local concurrency `4`), whereas
        //     active decommission/rebalance gates multi-pool marker windowing to `1` window.
        let store =
            SimBulkDeleteStore::new(topology, clock.clone(), rng.fork("multipool-store"), 0, 0);
        store.enable_alice_crash_semantics();
        let mp_bucket = "multipool-marker-windowing";
        store.create_bucket(mp_bucket, BucketVersioningMode::Enabled);
        let mut mp_healthy_batch = Vec::with_capacity(192);
        for i in 0..192 {
            let k = format!("mp-healthy-{i:03}");
            store
                .put_object(mp_bucket, &k, b"mp-body", false, false)
                .await
                .expect("seed healthy multipool");
            mp_healthy_batch.push(SimObjectToDelete {
                object_name: k,
                ..Default::default()
            });
        }
        store.reset_window_telemetry();
        let (_, mp_healthy_errs, _) = store
            .delete_objects(
                mp_bucket,
                mp_healthy_batch,
                BulkDeleteOptions {
                    single_pool: false,
                    pool_count: 2,
                    has_active_decommission_or_rebalance: false,
                    distributed: true,
                    ..Default::default()
                },
            )
            .await;
        let healthy_multipool_windowed = mp_healthy_errs.iter().all(Option::is_none)
            && store.last_planned_window_count() == 4
            && store.peak_active_windows() > 0
            && store.peak_active_windows() <= BULK_DELETE_DISTRIBUTED_WINDOW_CONCURRENCY;

        let mut local_conc_batch = Vec::with_capacity(32);
        for i in 0..32 {
            let k = format!("mp-local-{i:02}");
            store
                .put_object(mp_bucket, &k, b"local-body", false, false)
                .await
                .expect("seed local");
            local_conc_batch.push(SimObjectToDelete {
                object_name: k,
                ..Default::default()
            });
        }
        store.reset_window_telemetry();
        let (_, local_conc_errs, _) = store
            .delete_objects(
                mp_bucket,
                local_conc_batch,
                BulkDeleteOptions {
                    single_pool: true,
                    distributed: false,
                    ..Default::default()
                },
            )
            .await;
        let local_concurrency_ok = local_conc_errs.iter().all(Option::is_none)
            && store.last_planned_window_count() == 4
            && store.peak_active_windows() == BULK_DELETE_MAX_WINDOWS;

        let mut mp_decomm_batch = Vec::with_capacity(128);
        for i in 0..128 {
            let k = format!("mp-decomm-{i:03}");
            store
                .put_object(mp_bucket, &k, b"mp-decomm", false, false)
                .await
                .expect("seed decomm multipool");
            mp_decomm_batch.push(SimObjectToDelete {
                object_name: k,
                ..Default::default()
            });
        }
        store.reset_window_telemetry();
        let (_, mp_decomm_errs, _) = store
            .delete_objects(
                mp_bucket,
                mp_decomm_batch,
                BulkDeleteOptions {
                    single_pool: false,
                    pool_count: 2,
                    has_active_decommission_or_rebalance: true,
                    distributed: true,
                    ..Default::default()
                },
            )
            .await;
        let active_decomm_gated_to_single_window =
            mp_decomm_errs.iter().all(Option::is_none) && store.last_planned_window_count() == 1;
        store.crash_and_reboot_all();
        let mp_post_crash_ok =
            store.list_all_versions_from_disk(0, mp_bucket).await.len() == 192 + 32 + 128;

        // 8c. Parallel suspended-bucket null-version lock checks ONLY on non-null-latest keys
        //     (`!is_nil`), + WORM compliance protection + `ReadQuorumNotMet` propagation!
        let susp_store = SimBulkDeleteStore::new(
            topology,
            clock.clone(),
            rng.fork("susp-parallel-store"),
            10,
            0,
        );
        susp_store.enable_alice_crash_semantics();
        let susp_bucket = "susp-parallel-null-lock";
        susp_store.create_bucket(susp_bucket, BucketVersioningMode::Suspended);
        let locked_key = "susp-obj-000";
        let unlocked_with_v1 = "susp-obj-001";
        let locked_null_v = susp_store
            .put_object(susp_bucket, locked_key, b"locked-null-body", true, false)
            .await
            .expect("seed locked null");
        assert!(locked_null_v.version_id.is_none());
        let unlocked_null_v = susp_store
            .put_object(
                susp_bucket,
                unlocked_with_v1,
                b"unlocked-null-body",
                false,
                false,
            )
            .await
            .expect("seed unlocked null");
        assert!(unlocked_null_v.version_id.is_none());

        // Put non-null `v1` versions on keys `0..32` in Enabled mode so all 32 have `!is_nil` latest!
        susp_store.set_bucket_versioning(susp_bucket, BucketVersioningMode::Enabled);
        let top_v1_locked = susp_store
            .put_object(
                susp_bucket,
                locked_key,
                b"newer-v1-over-locked",
                false,
                false,
            )
            .await
            .expect("seed newer v1 over locked null");
        let top_v1_unlocked = susp_store
            .put_object(
                susp_bucket,
                unlocked_with_v1,
                b"newer-v1-over-unlocked",
                false,
                false,
            )
            .await
            .expect("seed newer v1 over unlocked null");
        for i in 2..64 {
            let k = format!("susp-obj-{i:03}");
            susp_store
                .put_object(susp_bucket, &k, b"non-null-v1-body", false, false)
                .await
                .expect("seed non-null v1");
        }
        // Switch back to Suspended and add 4 keys (`64..68`) whose latest IS ALREADY `"null"`
        // (`64` is WORM-locked top `"null"`, `65..68` unlocked top `"null"`). These 4 MUST NOT
        // trigger Step 4b second-pass reads!
        susp_store.set_bucket_versioning(susp_bucket, BucketVersioningMode::Suspended);
        for i in 64..68 {
            let k = format!("susp-obj-{i:03}");
            susp_store
                .put_object(susp_bucket, &k, b"top-null-body", i == 64, false)
                .await
                .expect("seed top null");
        }

        let susp_batch: Vec<SimObjectToDelete> = (0..68)
            .map(|i| SimObjectToDelete {
                object_name: format!("susp-obj-{i:03}"),
                ..Default::default()
            })
            .collect();

        let budget = Arc::new(BulkDeleteIoBudget::default());
        let t0 = clock.now_instant().as_millis();
        let (susp_del, susp_errs, _) = susp_store
            .delete_objects(
                susp_bucket,
                susp_batch,
                BulkDeleteOptions {
                    single_pool: false,
                    pool_count: 2,
                    has_active_decommission_or_rebalance: false,
                    distributed: true,
                    bulk_delete_io_budget: Some(Arc::clone(&budget)),
                    ..Default::default()
                },
            )
            .await;
        let susp_elapsed_ms = clock.now_instant().as_millis().saturating_sub(t0);
        // 68 keys across 4 windows of 17 keys (`68.div_ceil(4).clamp(8, 64) == 17`):
        // Step 4b ran ONLY for the 64 non-null-latest keys (`total_null_lock_checks == 64`, NOT 68),
        // saturating the 16-read permit cap (`peak_null_lock_checks == 16`) inside window waves
        // and finishing well below sequential `680 + 640 = 1,320ms`.
        let parallel_checks_ok = susp_store.peak_null_lock_checks() == BULK_DELETE_SOURCE_READS
            && susp_store.total_null_lock_checks() == 64
            && susp_elapsed_ms <= 820;

        let locked_null_blocked = susp_errs[0] == Some(BulkDeleteError::AccessDenied)
            && susp_errs[64] == Some(BulkDeleteError::AccessDenied)
            && susp_errs
                .iter()
                .enumerate()
                .filter(|&(i, _)| i != 0 && i != 64)
                .all(|(_, e)| e.is_none())
            && susp_del[1].delete_marker
            && susp_del[1].delete_marker_version_id == Some(Uuid::nil());

        // Inject Step 4b `ReadQuorumNotMet` fault on `locked_key` and verify it is propagated
        // into `del_errs[0]` instead of swallowed by `.ok().flatten()`!
        susp_store.set_fail_null_lock_read_quorum(true);
        let (_, quorum_drop_errs, _) = susp_store
            .delete_objects(
                susp_bucket,
                vec![SimObjectToDelete {
                    object_name: locked_key.to_string(),
                    ..Default::default()
                }],
                BulkDeleteOptions {
                    single_pool: true,
                    distributed: true,
                    ..Default::default()
                },
            )
            .await;
        susp_store.set_fail_null_lock_read_quorum(false);
        let read_quorum_propagated =
            quorum_drop_errs == vec![Some(BulkDeleteError::ReadQuorumNotMet)];
        // Negative control 8-NC2: `.ok().flatten()` on `Err(ReadQuorumNotMet)` silently evaluates to `false` (unlocked!).
        let swallowed_err_would_unlock =
            Err::<Option<ObjectVersionHistory>, BulkDeleteError>(BulkDeleteError::ReadQuorumNotMet)
                .ok()
                .flatten()
                .is_some_and(|h| h.find_version(None).is_some_and(|v| v.worm_locked));
        let neg_swallowed_quorum_caught = !swallowed_err_would_unlock && read_quorum_propagated;

        susp_store.crash_and_reboot_all();

        let locked_hist = susp_store
            .read_quorum_history(susp_bucket, locked_key)
            .await
            .expect("read locked")
            .expect("exists");
        let locked_preserved = locked_hist.versions.len() == 2
            && locked_hist
                .find_version(None)
                .is_some_and(|v| v.worm_locked && !v.is_delete_marker)
            && locked_hist.latest().and_then(|v| v.version_id) == top_v1_locked.version_id;

        let unlocked_hist = susp_store
            .read_quorum_history(susp_bucket, unlocked_with_v1)
            .await
            .expect("read unlocked")
            .expect("exists");
        let unlocked_replaced_with_null_dm = unlocked_hist.versions.len() == 2
            && unlocked_hist
                .versions
                .iter()
                .any(|v| v.version_id == top_v1_unlocked.version_id)
            && unlocked_hist
                .latest()
                .is_some_and(|v| v.is_delete_marker && v.version_id.is_none_or(|id| id.is_nil()));

        let ok = sizing_ok
            && proportional_windows_ok
            && healthy_multipool_windowed
            && local_concurrency_ok
            && active_decomm_gated_to_single_window
            && mp_post_crash_ok
            && parallel_checks_ok
            && locked_null_blocked
            && neg_swallowed_quorum_caught
            && locked_preserved
            && unlocked_replaced_with_null_dm;

        probes.always(
            "bulk_delete.healthy_multipool_windowing_and_proportional_sizing",
            sizing_ok
                && proportional_windows_ok
                && healthy_multipool_windowed
                && local_concurrency_ok
                && active_decomm_gated_to_single_window
                && mp_post_crash_ok,
            json!({
                "sizing_ok": sizing_ok,
                "proportional_windows_ok": proportional_windows_ok,
                "healthy_multipool_windowed": healthy_multipool_windowed,
                "local_concurrency_ok": local_concurrency_ok,
                "active_decomm_gated_to_single_window": active_decomm_gated_to_single_window,
                "mp_post_crash_ok": mp_post_crash_ok,
            }),
        );
        probes.always(
            "bulk_delete.parallel_suspended_null_lock_checks",
            parallel_checks_ok
                && locked_null_blocked
                && neg_swallowed_quorum_caught
                && locked_preserved
                && unlocked_replaced_with_null_dm,
            json!({
                "peak_null_lock_checks": susp_store.peak_null_lock_checks(),
                "total_null_lock_checks": susp_store.total_null_lock_checks(),
                "susp_elapsed_ms": susp_elapsed_ms,
                "locked_null_blocked": locked_null_blocked,
                "read_quorum_propagated": read_quorum_propagated,
                "locked_preserved": locked_preserved,
                "unlocked_replaced_with_null_dm": unlocked_replaced_with_null_dm,
            }),
        );
        if ok {
            probes.reachable(
                "bulk_delete.multipool_marker_windowing_enabled",
                json!({"w192_1pool": 6, "w384_2pool": 6, "w384_3pool": 4}),
            );
            probes.reachable(
                "bulk_delete.suspended_null_lock_blocked_worm",
                json!({
                    "peak_null_lock_checks": susp_store.peak_null_lock_checks(),
                    "total_null_lock_checks": susp_store.total_null_lock_checks(),
                }),
            );
        } else {
            oracle.record_violation(
                "bulk_delete_multipool_and_parallel_null_lock",
                mp_bucket,
                "multi-pool windowing, proportional window caps, or parallel suspended null lock checks failed",
            );
        }
        trace.push(format!(
            "bd_p8:ok={ok}:peak_null={}:total_null={}:elapsed_ms={susp_elapsed_ms}",
            susp_store.peak_null_lock_checks(),
            susp_store.total_null_lock_checks()
        ));
        ops += 388;
    }

    // =========================================================================
    // Phase 9 (`#9991` Round-4): Bounded-budget batched prepared-delete RPCs
    //          (`TryPublishPreparedBatch` / `TryFinishAndFinalizePreparedBatch`)
    //          with on-disk delete-recovery/WORM inspection, quorum fault
    //          tolerance (`SimNetwork` partitions, corrupt replies, 1-drive fault),
    //          and automatic legacy fallback on mixed-version peers.
    // =========================================================================
    {
        let rng = root_rng.fork("phase9-batched-prepared-delete-rpcs");
        let rpc_topo = TopologyKind::ThreeByTwo.spec(); // 3 nodes x 2 drives = 6 drives, W = 4
        let net = SimNetwork::new(clock.clone(), rng.fork("net"));

        let make_entries_and_seed =
            |count: usize, tag: &str| -> Vec<(ObjectVersionHistory, PreparedPublishEntry)> {
                (0..count)
                    .map(|i| {
                        let phys = format!("prep-{tag}-{i:03}");
                        let pre_hist = ObjectVersionHistory {
                            logical_name: phys.clone(),
                            next_seq: 1,
                            versions: vec![StoredVersion {
                                version_id: None,
                                seq: 1,
                                mod_time_secs: 100 + i as i64,
                                data_dir: Some(rng.gen_uuid_v4()),
                                is_delete_marker: false,
                                worm_locked: false,
                                etag: sha256_hex(phys.as_bytes()),
                                payload: phys.as_bytes().to_vec(),
                            }],
                        };
                        let new_hist = ObjectVersionHistory {
                            logical_name: phys.clone(),
                            next_seq: 2,
                            versions: vec![StoredVersion {
                                version_id: None,
                                seq: 2,
                                mod_time_secs: 200 + i as i64,
                                data_dir: None,
                                is_delete_marker: true,
                                worm_locked: false,
                                etag: String::new(),
                                payload: Vec::new(),
                            }],
                        };
                        (
                            pre_hist,
                            PreparedPublishEntry {
                                entry_id: i,
                                physical_key: phys,
                                new_history: new_hist,
                            },
                        )
                    })
                    .collect()
            };

        // 9a. All-modern 3x2 cluster with 48 entries across 3 bounded chunks of 16.
        let mut modern_peers = Vec::new();
        let mut modern_counts = Vec::new();
        let mut modern_disks = Vec::new();
        for node_idx in 0..rpc_topo.nodes {
            let peer_id = format!("bd-modern-n{node_idx}");
            let disks: Vec<SimDiskIo> = (0..rpc_topo.drives_per_node)
                .map(|d| {
                    let disk = SimDiskIo::new(
                        format!("{peer_id}-d{d}"),
                        rng.fork(&format!("mod-{node_idx}-{d}")),
                    );
                    disk.set_crash_semantics(CrashSemantics::DirtySubsetAndSectorTear);
                    disk
                })
                .collect();
            let counts = Arc::new(Mutex::new(BTreeMap::new()));
            net.register(
                peer_id.clone(),
                Arc::new(PreparedDeletePeer {
                    disks: disks.clone(),
                    batch_fallback_code: None,
                    corrupt_reply: false,
                    method_counts: Arc::clone(&counts),
                }),
            );
            modern_peers.push(peer_id);
            modern_counts.push(counts);
            modern_disks.extend(disks);
        }

        let modern_pairs = make_entries_and_seed(48, "mod");
        for (pre, entry) in &modern_pairs {
            for disk in &modern_disks {
                write_history_durable(disk, "prep-modern-bucket", &entry.physical_key, pre)
                    .await
                    .expect("seed pre-delete xl.meta");
            }
        }
        let modern_entries: Vec<PreparedPublishEntry> =
            modern_pairs.into_iter().map(|(_, e)| e).collect();
        let modern_tx = rng.gen_uuid_v4();
        stage_prepared_delete_on_disks(
            &modern_disks,
            "prep-modern-bucket",
            modern_tx,
            &modern_entries,
        )
        .await;

        let modern_budget = Arc::new(BulkDeleteIoBudget::default());
        let modern_errs = dispatch_prepared_delete_batch(
            &net,
            &PreparedBatchDispatchTarget {
                peers: &modern_peers,
                write_quorum: rpc_topo.write_quorum,
                io_budget: &modern_budget,
                pool_index: 0,
                set_index: 0,
                allow_legacy_fallback: true,
            },
            "prep-modern-bucket",
            modern_tx,
            &modern_entries,
        )
        .await;

        let modern_set_io = modern_budget.for_set(0, 0);
        let modern_batch_rpcs_ok = modern_errs.iter().all(Option::is_none)
            && modern_set_io.peak_journals() > 0
            && modern_set_io.peak_journals() <= BULK_DELETE_JOURNAL_PUBLICATIONS
            && modern_counts.iter().all(|c| {
                let m = c.lock().expect("counts");
                m.get(METHOD_TRY_PUBLISH_PREPARED_BATCH)
                    .copied()
                    .unwrap_or(0)
                    == 3
                    && m.get(METHOD_TRY_FINISH_AND_FINALIZE_PREPARED_BATCH)
                        .copied()
                        .unwrap_or(0)
                        == 3
                    && m.get(METHOD_TRY_PUBLISH_PREPARED_LEGACY)
                        .copied()
                        .unwrap_or(0)
                        == 0
                    && m.get(METHOD_TRY_FINISH_AND_FINALIZE_PREPARED_LEGACY)
                        .copied()
                        .unwrap_or(0)
                        == 0
            });
        for disk in &modern_disks {
            disk.crash_and_reboot();
        }
        let mut modern_durable_ok = true;
        for disk in &modern_disks {
            for e in &modern_entries {
                if !read_history_from_disk(disk, "prep-modern-bucket", &e.physical_key)
                    .await
                    .and_then(|h| h.latest().cloned())
                    .is_some_and(|v| v.is_delete_marker && v.seq == 2)
                {
                    modern_durable_ok = false;
                }
            }
        }

        // 9b. Mixed-version 3x2 cluster (`n0, n1` modern; `n2` legacy returning `Unimplemented`),
        //     PLUS 1 drive faulted offline on `n1` (`n1-d0` offline, `n1-d1` online -> 3 modern
        //     drives < W=4, so `n2` legacy fallback's 2 drives are REQUIRED to reach `5 >= W=4`!),
        //     AND entry 5 WORM-locked ON DISK (verified from on-disk `xl.meta`, NOT caller bool!).
        let mut mixed_peers = Vec::new();
        let mut mixed_counts = Vec::new();
        let mut mixed_disks = Vec::new();
        for node_idx in 0..rpc_topo.nodes {
            let peer_id = format!("bd-mixed-n{node_idx}");
            let disks: Vec<SimDiskIo> = (0..rpc_topo.drives_per_node)
                .map(|d| {
                    let disk = SimDiskIo::new(
                        format!("{peer_id}-d{d}"),
                        rng.fork(&format!("mix-{node_idx}-{d}")),
                    );
                    disk.set_crash_semantics(CrashSemantics::DirtySubsetAndSectorTear);
                    disk
                })
                .collect();
            let counts = Arc::new(Mutex::new(BTreeMap::new()));
            net.register(
                peer_id.clone(),
                Arc::new(PreparedDeletePeer {
                    disks: disks.clone(),
                    batch_fallback_code: (node_idx == 2)
                        .then_some(PreparedBatchRpcErrorCode::Unimplemented),
                    corrupt_reply: false,
                    method_counts: Arc::clone(&counts),
                }),
            );
            mixed_peers.push(peer_id);
            mixed_counts.push(counts);
            mixed_disks.extend(disks);
        }

        let mut mixed_pairs = make_entries_and_seed(32, "mix");
        // Mark entry 5 WORM-locked ONLY in on-disk `pre_hist` (`xl.meta`)!
        mixed_pairs[5].0.versions[0].worm_locked = true;
        for (pre, entry) in &mixed_pairs {
            for disk in &mixed_disks {
                write_history_durable(disk, "prep-mixed-bucket", &entry.physical_key, pre)
                    .await
                    .expect("seed mixed pre-delete");
            }
        }
        let mixed_entries: Vec<PreparedPublishEntry> =
            mixed_pairs.into_iter().map(|(_, e)| e).collect();

        // Fault 1 drive on `n1` (`mixed_disks[2]`, leaving `n0`: 2 + `n1`: 1 = 3 modern drives < W=4).
        mixed_disks[2].set_offline(true);

        // Negative control 9-NC1: without legacy fallback on `n2`, modern-only acks = 3 < W=4 -> fails!
        let neg_tx = rng.gen_uuid_v4();
        stage_prepared_delete_on_disks(&mixed_disks, "prep-mixed-bucket", neg_tx, &mixed_entries)
            .await;
        let neg_budget = Arc::new(BulkDeleteIoBudget::default());
        let neg_no_fallback_errs = dispatch_prepared_delete_batch(
            &net,
            &PreparedBatchDispatchTarget {
                peers: &mixed_peers,
                write_quorum: rpc_topo.write_quorum,
                io_budget: &neg_budget,
                pool_index: 0,
                set_index: 1,
                allow_legacy_fallback: false,
            },
            "prep-mixed-bucket",
            neg_tx,
            &mixed_entries,
        )
        .await;
        let neg_fallback_required_ok = neg_no_fallback_errs[0]
            == Some(BulkDeleteError::ErasureWriteQuorum)
            && neg_no_fallback_errs[5] == Some(BulkDeleteError::AccessDenied);

        for c in &mixed_counts {
            c.lock().expect("reset counts").clear();
        }

        // Now run with legacy fallback enabled: `n0` (2) + `n1-d1` (1) + `n2` legacy (2) = 5 >= W=4!
        let mixed_tx = rng.gen_uuid_v4();
        stage_prepared_delete_on_disks(&mixed_disks, "prep-mixed-bucket", mixed_tx, &mixed_entries)
            .await;
        let mixed_budget = Arc::new(BulkDeleteIoBudget::default());
        let mixed_errs = dispatch_prepared_delete_batch(
            &net,
            &PreparedBatchDispatchTarget {
                peers: &mixed_peers,
                write_quorum: rpc_topo.write_quorum,
                io_budget: &mixed_budget,
                pool_index: 0,
                set_index: 1,
                allow_legacy_fallback: true,
            },
            "prep-mixed-bucket",
            mixed_tx,
            &mixed_entries,
        )
        .await;

        let mixed_errs_ok = mixed_errs.iter().enumerate().all(|(i, err)| {
            if i == 5 {
                *err == Some(BulkDeleteError::AccessDenied)
            } else {
                err.is_none()
            }
        });

        let n0_batch_only = {
            let m = mixed_counts[0].lock().expect("n0 counts");
            m.get(METHOD_TRY_PUBLISH_PREPARED_BATCH)
                .copied()
                .unwrap_or(0)
                == 2
                && m.get(METHOD_TRY_FINISH_AND_FINALIZE_PREPARED_BATCH)
                    .copied()
                    .unwrap_or(0)
                    == 2
                && m.get(METHOD_TRY_PUBLISH_PREPARED_LEGACY)
                    .copied()
                    .unwrap_or(0)
                    == 0
        };
        let n2_legacy_fallback_ok = {
            let m = mixed_counts[2].lock().expect("n2 counts");
            // Only the first chunk probes `TryPublishPreparedBatch`; after `Unimplemented`,
            // chunk 2 and finalize go straight to legacy RPCs!
            m.get(METHOD_TRY_PUBLISH_PREPARED_BATCH)
                .copied()
                .unwrap_or(0)
                == 1
                && m.get(METHOD_TRY_FINISH_AND_FINALIZE_PREPARED_BATCH)
                    .copied()
                    .unwrap_or(0)
                    == 0
                && m.get(METHOD_TRY_PUBLISH_PREPARED_LEGACY)
                    .copied()
                    .unwrap_or(0)
                    == 32
                && m.get(METHOD_TRY_FINISH_AND_FINALIZE_PREPARED_LEGACY)
                    .copied()
                    .unwrap_or(0)
                    == 32
        };

        for disk in &mixed_disks {
            disk.crash_and_reboot();
        }
        let mut mixed_durable_ok = true;
        for (d_idx, disk) in mixed_disks.iter().enumerate() {
            if d_idx == 2 {
                // Offline drive `n1-d0` retained pre-delete history (`seq == 1`).
                continue;
            }
            for (i, e) in mixed_entries.iter().enumerate() {
                let latest = read_history_from_disk(disk, "prep-mixed-bucket", &e.physical_key)
                    .await
                    .and_then(|h| h.latest().cloned());
                if i == 5 {
                    if !latest.is_some_and(|v| v.seq == 1 && v.worm_locked && !v.is_delete_marker) {
                        mixed_durable_ok = false;
                    }
                } else if !latest.is_some_and(|v| v.seq == 2 && v.is_delete_marker) {
                    mixed_durable_ok = false;
                }
            }
        }

        // 9c. `SimNetwork` partition & corrupt-frame resilience on `3x2` (`W = 4`):
        //     - Isolate 1 peer (`n2` partitioned) OR corrupt non-JSON replies from `n2`:
        //       `n0 + n1` = 4 >= W=4 drives still commit with ZERO panic and ZERO bogus legacy fallback!
        //     - Partition 2 peers (`n1 + n2` isolated -> 2 < W=4 drives): fails closed with
        //       `ErasureWriteQuorum` and preserves pre-delete `xl.meta` across `crash_and_reboot()`.
        let mut fault_peers = Vec::new();
        let mut fault_disks = Vec::new();
        let mut fault_counts = Vec::new();
        for node_idx in 0..rpc_topo.nodes {
            let peer_id = format!("bd-fault-n{node_idx}");
            let disks: Vec<SimDiskIo> = (0..rpc_topo.drives_per_node)
                .map(|d| {
                    let disk = SimDiskIo::new(
                        format!("{peer_id}-d{d}"),
                        rng.fork(&format!("flt-{node_idx}-{d}")),
                    );
                    disk.set_crash_semantics(CrashSemantics::DirtySubsetAndSectorTear);
                    disk
                })
                .collect();
            let counts = Arc::new(Mutex::new(BTreeMap::new()));
            net.register(
                peer_id.clone(),
                Arc::new(PreparedDeletePeer {
                    disks: disks.clone(),
                    batch_fallback_code: None,
                    corrupt_reply: node_idx == 2,
                    method_counts: Arc::clone(&counts),
                }),
            );
            fault_peers.push(peer_id);
            fault_counts.push(counts);
            fault_disks.extend(disks);
        }

        let corrupt_pairs = make_entries_and_seed(8, "corrupt");
        for (pre, entry) in &corrupt_pairs {
            for disk in &fault_disks {
                write_history_durable(disk, "prep-fault-bucket", &entry.physical_key, pre)
                    .await
                    .expect("seed corrupt test");
            }
        }
        let corrupt_entries: Vec<PreparedPublishEntry> =
            corrupt_pairs.into_iter().map(|(_, e)| e).collect();
        let corrupt_tx = rng.gen_uuid_v4();
        stage_prepared_delete_on_disks(
            &fault_disks,
            "prep-fault-bucket",
            corrupt_tx,
            &corrupt_entries,
        )
        .await;
        let corrupt_budget = Arc::new(BulkDeleteIoBudget::default());
        let corrupt_errs = dispatch_prepared_delete_batch(
            &net,
            &PreparedBatchDispatchTarget {
                peers: &fault_peers,
                write_quorum: rpc_topo.write_quorum,
                io_budget: &corrupt_budget,
                pool_index: 0,
                set_index: 2,
                allow_legacy_fallback: true,
            },
            "prep-fault-bucket",
            corrupt_tx,
            &corrupt_entries,
        )
        .await;
        let corrupt_peer_no_fallback = fault_counts[2]
            .lock()
            .expect("n2 corrupt counts")
            .get(METHOD_TRY_PUBLISH_PREPARED_LEGACY)
            .copied()
            .unwrap_or(0)
            == 0;
        let corrupt_quorum_ok =
            corrupt_errs.iter().all(Option::is_none) && corrupt_peer_no_fallback;

        // Isolate BOTH `n1` and `n2` via `SimNetwork` (`2 < W=4` surviving drives on `n0`).
        net.partition_groups(
            &["coordinator".to_string()],
            &[fault_peers[1].clone(), fault_peers[2].clone()],
        );
        let part_pairs = make_entries_and_seed(8, "subquorum");
        for (pre, entry) in &part_pairs {
            for disk in &fault_disks {
                write_history_durable(disk, "prep-fault-bucket", &entry.physical_key, pre)
                    .await
                    .expect("seed subquorum test");
            }
        }
        let part_entries: Vec<PreparedPublishEntry> =
            part_pairs.into_iter().map(|(_, e)| e).collect();
        let part_tx = rng.gen_uuid_v4();
        stage_prepared_delete_on_disks(&fault_disks, "prep-fault-bucket", part_tx, &part_entries)
            .await;
        let part_errs = dispatch_prepared_delete_batch(
            &net,
            &PreparedBatchDispatchTarget {
                peers: &fault_peers,
                write_quorum: rpc_topo.write_quorum,
                io_budget: &corrupt_budget,
                pool_index: 0,
                set_index: 2,
                allow_legacy_fallback: true,
            },
            "prep-fault-bucket",
            part_tx,
            &part_entries,
        )
        .await;
        net.heal_all();
        for disk in &fault_disks {
            disk.crash_and_reboot();
        }
        let mut subquorum_intact = part_errs
            .iter()
            .all(|e| *e == Some(BulkDeleteError::ErasureWriteQuorum));
        for disk in &fault_disks {
            for e in &part_entries {
                if !read_history_from_disk(disk, "prep-fault-bucket", &e.physical_key)
                    .await
                    .and_then(|h| h.latest().cloned())
                    .is_some_and(|v| v.seq == 1 && !v.is_delete_marker)
                {
                    subquorum_intact = false;
                }
            }
        }

        let ok = modern_batch_rpcs_ok
            && modern_durable_ok
            && neg_fallback_required_ok
            && mixed_errs_ok
            && n0_batch_only
            && n2_legacy_fallback_ok
            && mixed_durable_ok
            && corrupt_quorum_ok
            && subquorum_intact;

        probes.always(
            "bulk_delete.batched_prepared_delete_rpcs_with_legacy_fallback",
            ok,
            json!({
                "modern_batch_rpcs_ok": modern_batch_rpcs_ok,
                "modern_durable_ok": modern_durable_ok,
                "neg_fallback_required_ok": neg_fallback_required_ok,
                "mixed_errs_ok": mixed_errs_ok,
                "n0_batch_only": n0_batch_only,
                "n2_legacy_fallback_ok": n2_legacy_fallback_ok,
                "mixed_durable_ok": mixed_durable_ok,
                "corrupt_quorum_ok": corrupt_quorum_ok,
                "subquorum_intact": subquorum_intact,
            }),
        );
        if ok {
            probes.reachable(
                "bulk_delete.prepared_batch_legacy_fallback_succeeded",
                json!({"modern_entries": 48, "mixed_entries": 32}),
            );
        } else {
            oracle.record_violation(
                "bulk_delete_batched_prepared_rpcs",
                "prep-mixed-bucket",
                "batched prepared-delete RPCs, quorum fault tolerance, or legacy fallback violated durability/isolation",
            );
        }
        trace.push(format!(
            "bd_p9:ok={ok}:net_ev={}",
            net.trace_snapshot().len()
        ));
        ops += 96;
    }

    ops
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn single_worker_foreground_queue_stalls_disjoint_delete_issue_10775_negative_control() {
        // Negative control reproducing pre-#10809 (`leased_mutation_workers_per_disk = 1`)
        // on 1x1: when `"slow"` stalls inside physical unlink on `"first"`, the single
        // per-disk worker is occupied (even after aborting `"slow"`'s caller task), causing
        // `"peer"`'s disjoint `DeleteObjects` (`["first", "second"]`) to time out!
        let store = SimBulkDeleteStore::new_with_leased_workers(
            TopologyKind::OneByOne.spec(),
            SimClock::new(),
            SimRng::from_seed(10775),
            0,
            0,
            1,
        );
        let opts = BulkDeleteOptions {
            single_pool: true,
            bulk_delete_io_budget: Some(Arc::default()),
            ..Default::default()
        };
        let batch = ["first", "second"].map(|key| SimObjectToDelete {
            object_name: key.into(),
            ..Default::default()
        });
        for bucket in ["slow", "peer"] {
            store.create_bucket(bucket, BucketVersioningMode::Unversioned);
            for object in &batch {
                store
                    .put_object(bucket, &object.object_name, b"value", false, false)
                    .await
                    .expect("seed object");
            }
        }

        let (entered, release) = store.install_slow_unlink_for_bucket_on_disk("slow", "first", 0);
        let slow = tokio::spawn({
            let store = Arc::clone(&store);
            let opts = opts.clone();
            async move {
                store
                    .delete_objects(
                        "slow",
                        vec![SimObjectToDelete {
                            object_name: "first".into(),
                            ..Default::default()
                        }],
                        opts,
                    )
                    .await
            }
        });
        let deadline = Duration::from_secs(1);
        tokio::time::timeout(deadline, entered.notified())
            .await
            .expect("slow unlink never started");
        assert_eq!(store.active_leased_workers(0), 1);

        let mut peer_task = tokio::spawn({
            let store = Arc::clone(&store);
            let objects = batch.to_vec();
            async move { store.delete_objects("peer", objects, opts).await }
        });
        assert!(
            tokio::time::timeout(deadline, &mut peer_task)
                .await
                .is_err(),
            "1-worker pre-#10809 queue must stall disjoint DeleteObjects behind slow unlink"
        );
        assert!(!peer_task.is_finished());
        assert!(store.queued_leased_waiters(0) >= 1);

        // Even after aborting `"slow"`'s caller task, the retained worker permit keeps `"peer"` stalled.
        slow.abort();
        assert!(slow.await.expect_err("slow cancelled").is_cancelled());
        assert!(store.is_locked("slow", "first"));
        assert!(
            tokio::time::timeout(deadline, &mut peer_task)
                .await
                .is_err(),
            "disjoint DeleteObjects must remain stalled until the physical unlink releases the 1 worker"
        );

        release.notify_one();
        let (peer_deleted, peer_errors, _) = tokio::time::timeout(deadline, peer_task)
            .await
            .expect("peer delete unblocks once stalled unlink finishes")
            .expect("join peer delete");
        assert_eq!(peer_errors, [None, None]);
        assert_eq!(peer_deleted.len(), batch.len());
        for _ in 0..32 {
            if store.active_lock_count() == 0 && store.active_leased_workers(0) == 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(store.active_lock_count(), 0);
        assert!(!store.is_locked("slow", "first"));
    }

    #[tokio::test(start_paused = true)]
    async fn single_drive_disjoint_delete_finishes_while_an_unlink_is_stalled() {
        for topo_kind in [TopologyKind::OneByOne, TopologyKind::OneByFour] {
            let topology = topo_kind.spec();
            let store =
                SimBulkDeleteStore::new(topology, SimClock::new(), SimRng::from_seed(10775), 0, 0);
            let opts = BulkDeleteOptions {
                single_pool: true,
                bulk_delete_io_budget: Some(Arc::default()),
                ..Default::default()
            };
            let batch = ["first", "second"].map(|key| SimObjectToDelete {
                object_name: key.into(),
                ..Default::default()
            });
            for bucket in ["slow", "peer"] {
                store.create_bucket(bucket, BucketVersioningMode::Unversioned);
                for key in ["first", "second", "survivor"] {
                    store
                        .put_object(
                            bucket,
                            key,
                            format!("{bucket}:{key}").as_bytes(),
                            false,
                            false,
                        )
                        .await
                        .expect("seed object");
                }
            }
            for sat_idx in 1..=3 {
                let bucket = format!("sat-{sat_idx}");
                store.create_bucket(&bucket, BucketVersioningMode::Unversioned);
                store
                    .put_object(&bucket, "hold", b"sat-hold", false, false)
                    .await
                    .expect("seed saturation object");
            }
            store.create_bucket("fifth", BucketVersioningMode::Unversioned);
            for key in ["target", "survivor"] {
                store
                    .put_object(
                        "fifth",
                        key,
                        format!("fifth:{key}").as_bytes(),
                        false,
                        false,
                    )
                    .await
                    .expect("seed fifth object");
            }

            let (entered, release) =
                store.install_slow_unlink_for_bucket_on_disk("slow", "first", 0);
            let slow = tokio::spawn({
                let store = Arc::clone(&store);
                let opts = opts.clone();
                async move {
                    store
                        .delete_objects(
                            "slow",
                            vec![SimObjectToDelete {
                                object_name: "first".into(),
                                ..Default::default()
                            }],
                            opts,
                        )
                        .await
                }
            });
            let deadline = Duration::from_secs(1);
            tokio::time::timeout(deadline, entered.notified())
                .await
                .expect("slow unlink never started");

            // Abort `"slow"`'s caller task while `"first"` is stalled in physical unlink:
            // both the `("slow", "first")` namespace key lease and 1 per-disk worker permit
            // MUST remain held (`os.rs:6305-6325`).
            slow.abort();
            assert!(slow.await.expect_err("slow cancelled").is_cancelled());
            assert!(store.is_locked("slow", "first"));
            assert!(store.is_disk_path_locked(0, "slow", "first"));
            assert_eq!(store.active_leased_workers(0), 1);

            // Concurrent retries on `("slow", "first")` must stay blocked on the retained key lease.
            assert_eq!(
                store
                    .put_object("slow", "first", b"retry", false, false)
                    .await,
                Err(BulkDeleteError::LockUnavailable)
            );
            let (_, retry_errs, _) = store
                .delete_objects(
                    "slow",
                    vec![SimObjectToDelete {
                        object_name: "first".into(),
                        ..Default::default()
                    }],
                    opts.clone(),
                )
                .await;
            assert_eq!(retry_errs, [Some(BulkDeleteError::LockUnavailable)]);
            let mut retry_lease = std::pin::pin!(
                store.acquire_disk_namespace_mutation_lease(0, "slow", "first", None)
            );
            assert!(poll_once_ready(retry_lease.as_mut()).is_none());

            // Disjoint `"peer"` DeleteObjects(["first", "second"]) must finish promptly
            // on the remaining `LeasedMutation` workers (`MAX_NAMESPACE_WORKERS_PER_DISK = 4`).
            let (peer_deleted, peer_errors, _) = tokio::time::timeout(
                deadline,
                store.delete_objects("peer", batch.to_vec(), opts.clone()),
            )
            .await
            .expect("unrelated bucket queued behind stalled unlink");
            assert_eq!(peer_errors, [None, None]);
            assert_eq!(peer_deleted.len(), batch.len());
            for (row, object) in peer_deleted.iter().zip(&batch) {
                assert!(row.found);
                assert_eq!(row.object_name, object.object_name);
                assert!(!store.is_locked("peer", &row.object_name));
            }
            assert!(store.is_locked("slow", "first"));
            assert!(poll_once_ready(retry_lease.as_mut()).is_none());

            // Saturating all 4 `LeasedMutation` workers on drive 0 (1 retained + 3 active)
            // must stall a 5th concurrent mutation until a worker slot is released.
            let mut sat_releases = Vec::with_capacity(3);
            let mut sat_tasks = Vec::with_capacity(3);
            for sat_idx in 1..=3 {
                let bucket = format!("sat-{sat_idx}");
                let (sat_ent, sat_rel) =
                    store.install_slow_unlink_for_bucket_on_disk(&bucket, "hold", 0);
                let st = Arc::clone(&store);
                let op = opts.clone();
                sat_tasks.push(tokio::spawn(async move {
                    st.delete_objects(
                        &bucket,
                        vec![SimObjectToDelete {
                            object_name: "hold".into(),
                            ..Default::default()
                        }],
                        op,
                    )
                    .await
                }));
                tokio::time::timeout(deadline, sat_ent.notified())
                    .await
                    .expect("saturation unlink entered");
                sat_releases.push(sat_rel);
            }
            assert_eq!(
                store.active_leased_workers(0),
                MAX_NAMESPACE_WORKERS_PER_DISK
            );

            let mut fifth_task = tokio::spawn({
                let store = Arc::clone(&store);
                let opts = opts.clone();
                async move {
                    store
                        .delete_objects(
                            "fifth",
                            vec![SimObjectToDelete {
                                object_name: "target".into(),
                                ..Default::default()
                            }],
                            opts,
                        )
                        .await
                }
            });
            assert!(
                tokio::time::timeout(deadline, &mut fifth_task)
                    .await
                    .is_err(),
                "5th concurrent leased mutation must stall when all 4 workers on drive 0 are busy"
            );
            assert!(!fifth_task.is_finished());
            assert_eq!(store.queued_leased_waiters(0), 1);

            // Freeing 1 worker slot immediately unblocks the 5th mutation.
            sat_releases[0].notify_one();
            let (_, fifth_errors, _) = tokio::time::timeout(deadline, fifth_task)
                .await
                .expect("5th mutation unblocks after worker slot released")
                .expect("join fifth");
            assert_eq!(fifth_errors, [None]);

            for rel in &sat_releases[1..] {
                rel.notify_one();
            }
            for task in sat_tasks {
                let (_, sat_errs, _) = tokio::time::timeout(deadline, task)
                    .await
                    .expect("saturation task finishes")
                    .expect("join saturation task");
                assert_eq!(sat_errs, [None]);
            }

            // Release `("slow", "first")`'s stalled unlink, confirm lease release,
            // crash & reboot all drives, and verify exact surviving durable inventory.
            release.notify_one();
            let acquired_retry = tokio::time::timeout(deadline, retry_lease)
                .await
                .expect("retained path lease released after physical unlink finished");
            drop(acquired_retry);
            for _ in 0..32 {
                if store.active_lock_count() == 0 && store.active_leased_workers(0) == 0 {
                    break;
                }
                tokio::task::yield_now().await;
            }

            store.crash_and_reboot_all();

            assert_eq!(store.active_lock_count(), 0);
            assert!(!store.is_locked("slow", "first"));
            for drive_idx in 0..topology.total_drives {
                assert_eq!(store.active_leased_workers(drive_idx), 0);
                assert_eq!(store.queued_leased_waiters(drive_idx), 0);
                assert!(!store.is_disk_path_locked(drive_idx, "slow", "first"));

                let slow_inv = store.list_all_versions_from_disk(drive_idx, "slow").await;
                assert_eq!(
                    slow_inv.keys().map(String::as_str).collect::<Vec<_>>(),
                    vec!["second", "survivor"],
                    "topology {topo_kind} drive {drive_idx}"
                );
                assert_eq!(slow_inv["second"][0].payload, b"slow:second");
                assert_eq!(slow_inv["survivor"][0].payload, b"slow:survivor");

                let peer_inv = store.list_all_versions_from_disk(drive_idx, "peer").await;
                assert_eq!(
                    peer_inv.keys().map(String::as_str).collect::<Vec<_>>(),
                    vec!["survivor"],
                    "topology {topo_kind} drive {drive_idx}"
                );
                assert_eq!(peer_inv["survivor"][0].payload, b"peer:survivor");

                let fifth_inv = store.list_all_versions_from_disk(drive_idx, "fifth").await;
                assert_eq!(
                    fifth_inv.keys().map(String::as_str).collect::<Vec<_>>(),
                    vec!["survivor"],
                    "topology {topo_kind} drive {drive_idx}"
                );
                assert_eq!(fifth_inv["survivor"][0].payload, b"fifth:survivor");
            }
        }
    }

    #[test]
    fn windows_object_name_identity_and_dir_encoding_match_rustfs() {
        assert_eq!(encode_dir_object("dir/"), "dir__XLDIR__");
        assert_eq!(decode_dir_object("dir__XLDIR__"), "dir/");
        assert_eq!(object_name_disk_identity(r"a\b\\c", true), "a/b/c");
        assert_eq!(object_name_disk_identity(r"a\b", false), r"a\b");
    }

    #[test]
    fn delete_paths_independence_handles_linux_unicode_and_windows_reserved_names() {
        assert!(delete_paths_are_independent(
            [
                "Object",
                "object",
                "café",
                "prefix__XLDIR__",
                "prefix/item.txt"
            ]
            .into_iter(),
            false
        ));
        for bad in [
            ["Object", "object"],
            ["PARENT", "parent/child"],
            ["object", "NUL"],
            ["object", "COM1.txt"],
            ["object", "name."],
            ["object", "longna~1"],
            ["object", "café"],
        ] {
            assert!(
                !delete_paths_are_independent(bad.into_iter(), true),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn distributed_window_cap_scales_proportionally_without_inverting_into_floor() {
        assert_eq!(distributed_max_window_keys(1), 32);
        assert_eq!(distributed_max_window_keys(2), 64);
        assert_eq!(distributed_max_window_keys(3), 96);
        assert_eq!(distributed_max_window_keys(6), 96);

        // 192 keys on 1 pool MUST cap at 32 keys/window -> 6 windows of 32 (NOT 4 windows of 48).
        let batch_192: Vec<SimObjectToDelete> = (0..192)
            .map(|i| SimObjectToDelete {
                object_name: format!("obj-{i:03}"),
                ..Default::default()
            })
            .collect();
        let w1 = delete_lock_windows_for_pools(batch_192.clone(), true, 1, false, false);
        assert_eq!(w1.len(), 6);
        assert!(w1.iter().all(|w| w.len() == 32));
        let w2 = delete_lock_windows_for_pools(batch_192.clone(), true, 2, false, false);
        assert_eq!(w2.len(), 4);
        assert!(w2.iter().all(|w| w.len() == 48));
        let w3 = delete_lock_windows_for_pools(batch_192, true, 3, false, false);
        assert_eq!(w3.len(), 4);
        assert!(w3.iter().all(|w| w.len() == 48));

        // 1,000 keys on 1 pool -> 32 windows of <= 32 keys; on 2 pools -> 16 (<=64); on 3 pools -> 11 (<=96).
        let batch_1000: Vec<SimObjectToDelete> = (0..1000)
            .map(|i| SimObjectToDelete {
                object_name: format!("k-{i:04}"),
                ..Default::default()
            })
            .collect();
        let k1 = delete_lock_windows_for_pools(batch_1000.clone(), true, 1, false, false);
        assert_eq!(k1.len(), 32);
        assert!(k1.iter().all(|w| !w.is_empty() && w.len() <= 32));
        let k2 = delete_lock_windows_for_pools(batch_1000.clone(), true, 2, false, false);
        assert_eq!(k2.len(), 16);
        assert!(k2.iter().all(|w| !w.is_empty() && w.len() <= 64));
        let k3 = delete_lock_windows_for_pools(batch_1000, true, 3, false, false);
        assert_eq!(k3.len(), 11);
        assert!(k3.iter().all(|w| !w.is_empty() && w.len() <= 96));
    }

    #[tokio::test]
    async fn suspended_null_lock_propagates_read_quorum_error_and_skips_null_latest() {
        let clock = SimClock::new();
        let rng = SimRng::from_seed(9991);
        let store = SimBulkDeleteStore::new(TopologyKind::OneByFour.spec(), clock, rng, 0, 0);
        let bucket = "susp-unit";
        store.create_bucket(bucket, BucketVersioningMode::Suspended);
        store
            .put_object(bucket, "locked-under-v1", b"locked-null", true, false)
            .await
            .expect("put locked null");
        store
            .put_object(bucket, "top-null-only", b"top-null", false, false)
            .await
            .expect("put top null");
        store.set_bucket_versioning(bucket, BucketVersioningMode::Enabled);
        store
            .put_object(bucket, "locked-under-v1", b"v1", false, false)
            .await
            .expect("put v1");
        store.set_bucket_versioning(bucket, BucketVersioningMode::Suspended);

        // Force Step 4b `ReadQuorumNotMet`: `locked-under-v1` must return `ReadQuorumNotMet`
        // (never swallowed into unlocked!), while `top-null-only` needs 0 Step 4b checks!
        store.set_fail_null_lock_read_quorum(true);
        let (_, errs, _) = store
            .delete_objects(
                bucket,
                vec![
                    SimObjectToDelete {
                        object_name: "locked-under-v1".to_string(),
                        ..Default::default()
                    },
                    SimObjectToDelete {
                        object_name: "top-null-only".to_string(),
                        ..Default::default()
                    },
                ],
                BulkDeleteOptions {
                    single_pool: true,
                    distributed: true,
                    ..Default::default()
                },
            )
            .await;
        assert_eq!(errs[0], Some(BulkDeleteError::ReadQuorumNotMet));
        assert_eq!(errs[1], None);
        assert_eq!(store.total_null_lock_checks(), 1);
    }

    #[test]
    fn round4_bulk_delete_probes_pass_deterministically_across_topologies() {
        use crate::scenarios::{ScenarioKind, run_scenario};

        let required = [
            "bulk_delete.healthy_multipool_windowing_and_proportional_sizing",
            "bulk_delete.parallel_suspended_null_lock_checks",
            "bulk_delete.batched_prepared_delete_rpcs_with_legacy_fallback",
            "bulk_delete.multipool_marker_windowing_enabled",
            "bulk_delete.suspended_null_lock_blocked_worm",
            "bulk_delete.prepared_batch_legacy_fallback_succeeded",
            "bulk_delete.disjoint_leased_delete_progresses_during_stalled_unlink",
        ];
        for topo in [
            TopologyKind::OneByFour,
            TopologyKind::ThreeByTwo,
            TopologyKind::FourByFour,
        ] {
            for seed in [2026u64] {
                let first =
                    run_scenario(ScenarioKind::BulkDeleteWindowedIoAndCoalescing, topo, seed);
                let second =
                    run_scenario(ScenarioKind::BulkDeleteWindowedIoAndCoalescing, topo, seed);
                assert!(
                    first.passed,
                    "BulkDeleteWindowedIoAndCoalescing failed on {topo} seed={seed}: {:?}",
                    first.violations
                );
                assert_eq!(first, second);
                for probe_id in required {
                    let stats = first
                        .probes
                        .get(probe_id)
                        .unwrap_or_else(|| panic!("missing probe {probe_id}"));
                    assert!(stats.pass_count > 0, "{probe_id} was not hit");
                    assert_eq!(stats.fail_count, 0, "{probe_id} had failures");
                }
            }
        }
    }
}
