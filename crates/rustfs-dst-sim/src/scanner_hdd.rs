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

//! Deterministic Simulation Testing (DST) scenarios for RustFS GitHub Issues
//! `#10746` and `#10816` ("Scanner fails to complete on Docker running on
//! traditional HDD"):
//!
//! 1. [`run_scanner_paged_cache_slow_hdd_backup_scenario`] (`scanner-paged-cache-slow-hdd-backup`):
//!    Models `DataUsageCache` paged `.usage-cache.bin` + `.usage-cache.bin.bkp`
//!    persistence (`crates/scanner/src/data_usage_define/persistence.rs` and
//!    `persistence/pages/save.rs`):
//!    - Primary `.usage-cache.bin` commits FIRST, followed by best-effort `.bkp`
//!      under `backup_cache_save_timeout` (`5s` base up to `14s` cap).
//!    - Mid-walk `.bkp` timeout leaves primary durable, clears `revisions.backup`,
//!      and arms a `60s` `backup_retry_not_before` cooldown honored by mid-walk
//!      saves/refreshes and bypassed by `save_final_checkpoint_for_epoch` (with
//!      primary surviving even when `.bkp` revision probing stalls at shutdown).
//!    - Walk-scoped `VerifiedBackupPages` skips unchanged `.bkp.pages/` leaf reads
//!      during an active walk while cold reloads (`load_with_revisions`) re-verify
//!      and repair corrupted leaves (and rotate bundles on unreadable leaf metadata)
//!      despite warm process-global `Staging` receipts.
//!    - Foreground S3 `PUT`/`GET` and scanner checkpoint I/O share overlapping
//!      rotational HDD queues (`nodes[0].disks[0]` with gray slowdown), comparing
//!      baseline, patched walk-verified delta, and unpatched full-reread negative
//!      control on the exact same concurrent harness.
//!
//! 2. [`run_scanner_orphan_payload_missing_xlmeta_scenario`] (`scanner-orphan-payload-missing-xlmeta`):
//!    Models per-disk `FolderScanner::classify_missing_erasure_metadata` and
//!    `record_unhealable_orphan_erasure_data` (`crates/scanner/src/scanner_folder.rs`):
//!    - Preserves on-disk `<bucket>/<key>/<uuid>/part.1` directories untouched
//!      (never deleting data) while recording `orphan_erasure_objects` and clearing
//!      `failed_objects`, `failed_by_age`, and `pending_heals` across all member
//!      disk roots.
//!    - Enforces `set_drive_count` fail-closed classification when any erasure
//!      drive is offline (`online_disks < expected`) or `set_drive_count == None`
//!      in erasure mode, while supporting `Some(1)` for `1x1` / `1x1+1x1`, and
//!      preserving `< read_quorum` (`1/N`) surviving `xl.meta` as `RepairableDebt`.
//!    - Enforces `ORPHAN_INFLIGHT_RENAME_GRACE` (`30s`) and multi-quantum
//!      `resume_frontier` + cross-disk (`Disk 0` -> `Disk 1`) debt clearing without
//!      24h `failed_objects` certification deadlock.

use crate::ecstore::{ClusterSimConfig, PutConditions, SimCluster, fsync_dir_chain};
use crate::erasure::sha256_hex;
use crate::oracle::ConsistencyOracle;
use crate::scanner::{legacy_bucket_usage_cache_bkp_path, legacy_bucket_usage_cache_path};
use crate::scanner_engine::{
    SimDiskIoBudget, SimPacingController, SimScannerSpeed, SimWorkloadAdmission,
};
use crate::scanner_perf::percentile_u64;
use crate::topology::{TopologyKind, TopologySpec};
use bytes::Bytes;
use rustfs_dst_faults::probe::{AssertionKind, ProbeRegistry};
use rustfs_dst_runtime::clock::{Clock, SimClock};
use rustfs_dst_runtime::disk::{
    DiskError, DiskIo, DiskMediaClass, DiskPerfConfig, IoClass, SimDiskIo, with_io_class,
};
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const TOTAL_CACHE_PAGES: usize = 128;
const CACHE_PAGE_SIZE: usize = 512;
const CACHE_SAVE_TIMEOUT_MS: u64 = 14_000;
const BACKUP_SAVE_TIMEOUT_BASE_MS: u64 = 5_000;
const BACKUP_RETRY_COOLDOWN_MS: u64 = 60_000;
const LAG_DRIVE_GRAY_SLOWDOWN: u32 = 4;

const ORPHAN_INFLIGHT_RENAME_GRACE_SECS: u64 = 30;
const FAILED_OBJECT_TTL_SECS: u64 = 24 * 60 * 60;

/// Mirrors `DataUsageCache::backup_cache_save_timeout(cap, primary_cost)`
/// (`crates/scanner/src/data_usage_define/persistence.rs`).
pub(crate) fn backup_cache_save_timeout(cap: Duration, primary_cost: Duration) -> Duration {
    primary_cost
        .saturating_mul(2)
        .max(Duration::from_millis(BACKUP_SAVE_TIMEOUT_BASE_MS))
        .min(cap)
}

fn make_cache_page_bytes(rng: &SimRng, page_idx: usize, generation: u64) -> Vec<u8> {
    let mut buf = vec![0u8; CACHE_PAGE_SIZE];
    rng.fill_bytes(&mut buf);
    let header = format!("p={page_idx:04}:g={generation:04}:");
    let hdr_bytes = header.as_bytes();
    let copy_len = hdr_bytes.len().min(buf.len());
    buf[..copy_len].copy_from_slice(&hdr_bytes[..copy_len]);
    buf
}

fn make_object_payload(rng: &SimRng, size: usize) -> Vec<u8> {
    let mut buf = vec![0u8; size];
    rng.fill_bytes(&mut buf);
    buf
}

async fn atomic_write_and_fsync_path(
    disk: &SimDiskIo,
    final_path: &str,
    tmp_suffix: &str,
    data: &[u8],
) -> Result<(), String> {
    let parent = final_path
        .rfind('/')
        .map(|idx| &final_path[..idx])
        .unwrap_or("");
    if !parent.is_empty() {
        disk.create_dir_all(parent)
            .await
            .map_err(|e| format!("create_dir_all({parent}): {e}"))?;
    }
    let tmp_path = format!("{final_path}.{tmp_suffix}");
    disk.write_file(&tmp_path, Bytes::copy_from_slice(data))
        .await
        .map_err(|e| format!("write_file({tmp_path}): {e}"))?;
    disk.fsync_file(&tmp_path)
        .await
        .map_err(|e| format!("fsync_file({tmp_path}): {e}"))?;
    disk.rename(&tmp_path, final_path)
        .await
        .map_err(|e| format!("rename({tmp_path} -> {final_path}): {e}"))?;
    if !parent.is_empty() {
        fsync_dir_chain(disk, parent)
            .await
            .map_err(|e| format!("fsync_dir_chain({parent}): {e}"))?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 1. Paged `.usage-cache.bin` + `.bkp` Primary-First Cooldown & Walk-Scoped
//    `VerifiedBackupPages` Engine (`rustfs/rustfs#10746`, `#10816`)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum CacheRevision {
    Missing,
    Etag(String),
}

type VerifiedBundleSet = Option<(String, BTreeSet<String>)>;

#[derive(Clone, Debug, Default)]
struct VerifiedBackupPages(Arc<Mutex<VerifiedBundleSet>>);

impl VerifiedBackupPages {
    fn contains(&self, bundle: &str, key: &str) -> bool {
        self.0
            .lock()
            .expect("VerifiedBackupPages lock poisoned")
            .as_ref()
            .is_some_and(|(active_bundle, keys)| active_bundle == bundle && keys.contains(key))
    }

    fn record(&self, bundle: &str, key: String) {
        let mut guard = self.0.lock().expect("VerifiedBackupPages lock poisoned");
        match guard.as_mut() {
            Some((active_bundle, keys)) if active_bundle == bundle => {
                keys.insert(key);
            }
            _ => {
                let mut set = BTreeSet::new();
                set.insert(key);
                *guard = Some((bundle.to_string(), set));
            }
        }
    }
}

#[derive(Clone, Debug)]
struct SimCacheRevisions {
    main: CacheRevision,
    backup: Option<CacheRevision>,
    damaged_main: bool,
    damaged_backup: bool,
    verified_backup_pages: VerifiedBackupPages,
    backup_retry_not_before_ms: Option<u64>,
}

impl SimCacheRevisions {
    fn has_backup(&self) -> bool {
        self.backup.is_some()
    }

    /// Mirrors `DataUsageCacheRevisions::refresh_unknown_backup`: honors the 60s
    /// `backup_retry_not_before` cooldown before probing `.bkp` revision again.
    async fn refresh_unknown_backup(&mut self, store: &PagedCheckpointStore, now_ms: u64) {
        if self.backup.is_none() {
            if self
                .backup_retry_not_before_ms
                .is_some_and(|not_before| now_ms < not_before)
            {
                return;
            }
            self.backup_retry_not_before_ms = None;
            self.backup = store.probe_backup_revision_raw().await;
        }
    }
}

#[derive(Clone, Debug)]
struct StagingAttempt {
    object_path: String,
    bundle: String,
    epoch: u64,
    revision: CacheRevision,
    seen: Arc<Mutex<BTreeSet<String>>>,
}

/// Mirrors process-global `persistence/pages/staging.rs` (`Staging`), retaining
/// staged page receipts across `load_with_revisions` calls for the same store,
/// `(object_path, bundle, epoch, revision)` tuple.
#[derive(Clone, Debug, Default)]
struct ProcessStagingCache {
    attempts: Arc<Mutex<Vec<StagingAttempt>>>,
}

#[derive(Clone, Debug)]
struct StagingHandle(Arc<Mutex<BTreeSet<String>>>);

impl StagingHandle {
    fn contains(&self, key: &str) -> bool {
        self.0
            .lock()
            .expect("StagingHandle lock poisoned")
            .contains(key)
    }

    fn record(&self, key: String) {
        self.0
            .lock()
            .expect("StagingHandle lock poisoned")
            .insert(key);
    }
}

impl ProcessStagingCache {
    fn open(
        &self,
        object_path: &str,
        bundle: &str,
        epoch: u64,
        revision: &CacheRevision,
    ) -> StagingHandle {
        let mut attempts = self
            .attempts
            .lock()
            .expect("ProcessStagingCache lock poisoned");
        if let Some(found) = attempts.iter().find(|a| {
            a.object_path == object_path
                && a.bundle == bundle
                && a.epoch == epoch
                && &a.revision == revision
        }) {
            return StagingHandle(Arc::clone(&found.seen));
        }
        attempts.retain(|a| a.object_path != object_path);
        let seen = Arc::new(Mutex::new(BTreeSet::new()));
        attempts.push(StagingAttempt {
            object_path: object_path.to_string(),
            bundle: bundle.to_string(),
            epoch,
            revision: revision.clone(),
            seen: Arc::clone(&seen),
        });
        StagingHandle(seen)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PagedCacheManifest {
    bundle_id: String,
    epoch: u64,
    generation: u64,
    total_pages: usize,
    bundle_commits: u16,
    bundle_bytes: u64,
    retired_bundle: Option<String>,
    page_digests: Vec<String>,
    etag: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BackupVerifyMode {
    /// Patched `#10816`: `verified_in_walk && (known.contains(key) || staged)`.
    PatchedWalkScopedVerify,
    /// Pre-`#10816` legacy behavior: re-reads every `.bkp.pages/` leaf on every save.
    LegacyAlwaysRereadBackupLeaves,
    /// Mutant negative control: skips `.bkp` verification via `known || staged` without
    /// checking walk-scoped `VerifiedBackupPages`, allowing stale `ProcessStagingCache`
    /// receipts to hide post-staging `.bkp` leaf corruption on cold reload.
    MutantTrustStaleProcessStagingWithoutWalkVerify,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SaveOrderMode {
    /// Patched `#10816`: commit primary `.usage-cache.bin` first, then best-effort `.bkp`.
    PrimaryFirst,
    /// PR #66 buggy inversion: write `.bkp` before committing primary `.usage-cache.bin`.
    MutantBackupFirst,
}

#[derive(Clone, Debug, Default)]
struct CheckpointSaveMetrics {
    primary_committed_seq: u64,
    backup_committed_seq: Option<u64>,
    primary_page_writes: usize,
    bkp_page_reads: usize,
    bkp_unchanged_leaf_rereads: usize,
    bkp_page_writes: usize,
    bkp_corrupt_leaves_repaired: usize,
    bkp_bundle_rotated: bool,
    bkp_attempted: bool,
    bkp_timed_out: bool,
    primary_elapsed_ms: u64,
    backup_budget_ms: u64,
    bkp_elapsed_ms: u64,
    total_elapsed_ms: u64,
}

enum StageBackupError {
    UnreadablePage(String),
    Storage(String),
}

#[derive(Clone)]
struct PagedCheckpointStore {
    disk: SimDiskIo,
    primary_path: String,
    backup_path: String,
    staging: ProcessStagingCache,
    next_bundle_seq: Arc<AtomicU64>,
    commit_seq: Arc<AtomicU64>,
    unreadable_leaf_paths: Arc<Mutex<BTreeSet<String>>>,
    delayed_backup_probe_ms: Arc<AtomicU64>,
}

impl PagedCheckpointStore {
    fn new(disk: SimDiskIo, bucket: &str, staging: ProcessStagingCache) -> Self {
        Self {
            disk,
            primary_path: legacy_bucket_usage_cache_path(bucket),
            backup_path: legacy_bucket_usage_cache_bkp_path(bucket),
            staging,
            next_bundle_seq: Arc::new(AtomicU64::new(1)),
            commit_seq: Arc::new(AtomicU64::new(0)),
            unreadable_leaf_paths: Arc::new(Mutex::new(BTreeSet::new())),
            delayed_backup_probe_ms: Arc::new(AtomicU64::new(0)),
        }
    }

    fn alloc_bundle_id(&self, tag: &str) -> String {
        let seq = self.next_bundle_seq.fetch_add(1, Ordering::SeqCst);
        format!("{tag}-bundle-{seq:04}")
    }

    fn bundle_dir(root_path: &str, bundle_id: &str) -> String {
        format!("{root_path}.pages/{bundle_id}")
    }

    fn page_path(root_path: &str, bundle_id: &str, digest: &str) -> String {
        format!("{}/{digest}", Self::bundle_dir(root_path, bundle_id))
    }

    fn inject_unreadable_leaf(&self, path: String) {
        self.unreadable_leaf_paths
            .lock()
            .expect("unreadable_leaf_paths lock")
            .insert(path);
    }

    fn is_unreadable_leaf(&self, path: &str) -> bool {
        self.unreadable_leaf_paths
            .lock()
            .expect("unreadable_leaf_paths lock")
            .contains(path)
    }

    async fn read_manifest_raw(
        &self,
        root_path: &str,
    ) -> Result<Option<PagedCacheManifest>, String> {
        match self.disk.read_file(root_path).await {
            Ok(bytes) => {
                let manifest: PagedCacheManifest = serde_json::from_slice(&bytes)
                    .map_err(|e| format!("corrupt manifest {root_path}: {e}"))?;
                Ok(Some(manifest))
            }
            Err(DiskError::NotFound(_)) => Ok(None),
            Err(e) => Err(format!("read manifest {root_path}: {e}")),
        }
    }

    async fn read_revision_raw(&self, root_path: &str) -> Result<CacheRevision, String> {
        match self.disk.read_file(root_path).await {
            Ok(bytes) => match serde_json::from_slice::<PagedCacheManifest>(&bytes) {
                Ok(m) => Ok(CacheRevision::Etag(m.etag)),
                Err(_) => Ok(CacheRevision::Etag(sha256_hex(&bytes))),
            },
            Err(DiskError::NotFound(_)) => Ok(CacheRevision::Missing),
            Err(e) => Err(format!("read revision {root_path}: {e}")),
        }
    }

    async fn probe_backup_revision_raw(&self) -> Option<CacheRevision> {
        self.read_revision_raw(&self.backup_path).await.ok()
    }

    async fn probe_backup_revision_with_delay(&self, clock: &SimClock) -> Option<CacheRevision> {
        let delay_ms = self.delayed_backup_probe_ms.load(Ordering::SeqCst);
        if delay_ms > 0 {
            clock.sleep(Duration::from_millis(delay_ms)).await;
        }
        self.probe_backup_revision_raw().await
    }

    async fn read_initial_revisions(&self) -> Result<SimCacheRevisions, String> {
        let main = self.read_revision_raw(&self.primary_path).await?;
        let backup = self.probe_backup_revision_raw().await;
        Ok(SimCacheRevisions {
            main,
            backup,
            damaged_main: false,
            damaged_backup: false,
            verified_backup_pages: VerifiedBackupPages::default(),
            backup_retry_not_before_ms: None,
        })
    }

    async fn decode_bundle(
        &self,
        root_path: &str,
    ) -> Result<Option<(PagedCacheManifest, Vec<Vec<u8>>)>, String> {
        let Some(manifest) = self.read_manifest_raw(root_path).await? else {
            return Ok(None);
        };
        if manifest.page_digests.len() != manifest.total_pages {
            return Err(format!(
                "manifest {root_path} digest count {} != total_pages {}",
                manifest.page_digests.len(),
                manifest.total_pages
            ));
        }
        let mut pages = Vec::with_capacity(manifest.total_pages);
        for digest in &manifest.page_digests {
            let leaf = Self::page_path(root_path, &manifest.bundle_id, digest);
            if self.is_unreadable_leaf(&leaf) {
                return Err(format!("unreadable page metadata at {leaf}"));
            }
            let bytes = self
                .disk
                .read_file(&leaf)
                .await
                .map_err(|e| format!("missing/unreadable page {leaf}: {e}"))?;
            if sha256_hex(&bytes) != *digest {
                return Err(format!("checksum mismatch on page {leaf}"));
            }
            pages.push(bytes.to_vec());
        }
        Ok(Some((manifest, pages)))
    }

    /// Mirrors `DataUsageCache::load_with_baseline_revisions`: loads primary when
    /// healthy (without reading `.bkp.pages/` leaves, leaving `VerifiedBackupPages`
    /// empty so the next cold save verifies reused `.bkp` leaves once), or falls
    /// back to `.bkp` when primary is missing or corrupt.
    async fn load_with_revisions(
        &self,
    ) -> Result<(PagedCacheManifest, Vec<Vec<u8>>, SimCacheRevisions, bool), String> {
        let main_rev = self.read_revision_raw(&self.primary_path).await?;
        let mut damaged_main = false;
        match self.decode_bundle(&self.primary_path).await {
            Ok(Some((manifest, pages))) => {
                let backup = self.probe_backup_revision_raw().await;
                let revs = SimCacheRevisions {
                    main: CacheRevision::Etag(manifest.etag.clone()),
                    backup,
                    damaged_main: false,
                    damaged_backup: false,
                    verified_backup_pages: VerifiedBackupPages::default(),
                    backup_retry_not_before_ms: None,
                };
                return Ok((manifest, pages, revs, true));
            }
            Ok(None) => {}
            Err(_) => {
                damaged_main = true;
            }
        }

        match self.decode_bundle(&self.backup_path).await? {
            Some((bkp_manifest, pages)) => {
                let revs = SimCacheRevisions {
                    main: main_rev,
                    backup: Some(CacheRevision::Etag(bkp_manifest.etag.clone())),
                    damaged_main,
                    damaged_backup: false,
                    verified_backup_pages: VerifiedBackupPages::default(),
                    backup_retry_not_before_ms: None,
                };
                Ok((bkp_manifest, pages, revs, false))
            }
            None => Err("neither primary nor backup usage cache could be loaded".to_string()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn commit_primary_side(
        &self,
        pages: &[Vec<u8>],
        page_digests: &[String],
        unique_blocks: &BTreeMap<String, Vec<u8>>,
        revisions: &SimCacheRevisions,
        epoch: u64,
        generation: u64,
        pacing: Option<&SimPacingController>,
        clock: &SimClock,
    ) -> Result<(String, usize, u64), String> {
        let prev = if !revisions.damaged_main && matches!(revisions.main, CacheRevision::Etag(_)) {
            self.read_manifest_raw(&self.primary_path)
                .await
                .ok()
                .flatten()
        } else {
            None
        };
        let (bundle_id, known, bundle_commits, retired_bundle) = match prev {
            Some(head) if head.bundle_commits > 0 && head.bundle_commits < 256 => {
                let known: BTreeSet<String> = head.page_digests.into_iter().collect();
                (head.bundle_id, known, head.bundle_commits + 1, None)
            }
            Some(head) => (
                self.alloc_bundle_id("main"),
                BTreeSet::new(),
                1,
                Some(head.bundle_id),
            ),
            None => (self.alloc_bundle_id("main"), BTreeSet::new(), 1, None),
        };

        let staging = self
            .staging
            .open(&self.primary_path, &bundle_id, epoch, &revisions.main);
        let mut writes = 0usize;
        for (digest, data) in unique_blocks {
            if known.contains(digest) || staging.contains(digest) {
                continue;
            }
            let leaf_path = Self::page_path(&self.primary_path, &bundle_id, digest);
            let step_start = clock.now_instant();
            if let Some(p) = pacing {
                p.admit_before_io(2, data.len() as u64).await;
            }
            atomic_write_and_fsync_path(&self.disk, &leaf_path, "tmp", data).await?;
            if let Some(p) = pacing {
                let elapsed = clock.now_instant().saturating_duration_since(step_start);
                p.pace_op(elapsed, 2, data.len() as u64).await;
            }
            staging.record(digest.clone());
            writes += 1;
        }

        let bundle_bytes = (pages.len() * CACHE_PAGE_SIZE) as u64;
        let etag = sha256_hex(
            format!(
                "main:{bundle_id}:{epoch}:{generation}:{bundle_commits}:{}",
                page_digests.join(",")
            )
            .as_bytes(),
        );
        let manifest = PagedCacheManifest {
            bundle_id,
            epoch,
            generation,
            total_pages: pages.len(),
            bundle_commits,
            bundle_bytes,
            retired_bundle: retired_bundle.clone(),
            page_digests: page_digests.to_vec(),
            etag: etag.clone(),
        };
        let raw = serde_json::to_vec(&manifest).expect("serialize primary manifest");
        if let Some(p) = pacing {
            p.admit_before_io(2, raw.len() as u64).await;
        }
        atomic_write_and_fsync_path(&self.disk, &self.primary_path, "tmp", &raw).await?;
        let seq = self.commit_seq.fetch_add(1, Ordering::SeqCst) + 1;

        if let Some(retired) = retired_bundle {
            let retired_dir = Self::bundle_dir(&self.primary_path, &retired);
            let _ = self.disk.remove_dir_all(&retired_dir).await;
        }
        Ok((etag, writes, seq))
    }

    #[allow(clippy::too_many_arguments)]
    async fn stage_backup_bundle(
        &self,
        bundle_id: &str,
        bundle_commits: u16,
        bkp_rev: &CacheRevision,
        epoch: u64,
        known: &BTreeSet<String>,
        unique_blocks: &BTreeMap<String, Vec<u8>>,
        verified_backup: &VerifiedBackupPages,
        verify_mode: BackupVerifyMode,
        pacing: Option<&SimPacingController>,
        clock: &SimClock,
        reads_out: &mut usize,
        unchanged_rereads_out: &mut usize,
        writes_out: &mut usize,
        repaired_out: &mut usize,
    ) -> Result<(), StageBackupError> {
        let staging = self
            .staging
            .open(&self.backup_path, bundle_id, epoch, bkp_rev);
        for (digest, expected_bytes) in unique_blocks {
            let is_known = known.contains(digest);
            let staged = staging.contains(digest);
            let verified_in_walk = verified_backup.contains(bundle_id, digest);
            let skip = match verify_mode {
                BackupVerifyMode::PatchedWalkScopedVerify => {
                    verified_in_walk && (is_known || staged)
                }
                BackupVerifyMode::LegacyAlwaysRereadBackupLeaves => false,
                BackupVerifyMode::MutantTrustStaleProcessStagingWithoutWalkVerify => {
                    is_known || staged
                }
            };
            if skip {
                continue;
            }

            let leaf_path = Self::page_path(&self.backup_path, bundle_id, digest);
            if bundle_commits > 1 || staged {
                if self.is_unreadable_leaf(&leaf_path) {
                    return Err(StageBackupError::UnreadablePage(leaf_path));
                }
                let rd_start = clock.now_instant();
                if let Some(p) = pacing {
                    p.admit_before_io(1, expected_bytes.len() as u64).await;
                }
                let read_res = self.disk.read_file(&leaf_path).await;
                *reads_out += 1;
                if is_known || staged {
                    *unchanged_rereads_out += 1;
                }
                if let Some(p) = pacing {
                    let elapsed = clock.now_instant().saturating_duration_since(rd_start);
                    p.pace_op(elapsed, 1, expected_bytes.len() as u64).await;
                }
                match read_res {
                    Ok(existing) if existing.as_ref() == expected_bytes.as_slice() => {
                        staging.record(digest.clone());
                        verified_backup.record(bundle_id, digest.clone());
                        continue;
                    }
                    Ok(_) => {
                        *repaired_out += 1;
                    }
                    Err(DiskError::NotFound(_)) => {}
                    Err(e) => {
                        return Err(StageBackupError::Storage(format!(
                            "read backup leaf {leaf_path}: {e}"
                        )));
                    }
                }
            }

            let wr_start = clock.now_instant();
            if let Some(p) = pacing {
                p.admit_before_io(2, expected_bytes.len() as u64).await;
            }
            atomic_write_and_fsync_path(&self.disk, &leaf_path, "tmp", expected_bytes)
                .await
                .map_err(StageBackupError::Storage)?;
            if let Some(p) = pacing {
                let elapsed = clock.now_instant().saturating_duration_since(wr_start);
                p.pace_op(elapsed, 2, expected_bytes.len() as u64).await;
            }
            *writes_out += 1;
            staging.record(digest.clone());
            verified_backup.record(bundle_id, digest.clone());
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn commit_backup_side(
        &self,
        pages: &[Vec<u8>],
        page_digests: &[String],
        unique_blocks: &BTreeMap<String, Vec<u8>>,
        bkp_rev: CacheRevision,
        damaged_backup: bool,
        verified_backup: &VerifiedBackupPages,
        verify_mode: BackupVerifyMode,
        epoch: u64,
        generation: u64,
        pacing: Option<&SimPacingController>,
        clock: &SimClock,
        reads_out: &mut usize,
        unchanged_rereads_out: &mut usize,
        writes_out: &mut usize,
        repaired_out: &mut usize,
        rotated_out: &mut bool,
    ) -> Result<(String, u64), String> {
        let prev = if !damaged_backup && matches!(bkp_rev, CacheRevision::Etag(_)) {
            self.read_manifest_raw(&self.backup_path)
                .await
                .ok()
                .flatten()
        } else {
            None
        };
        let (mut bundle_id, known, mut bundle_commits, mut retired_bundle) = match prev {
            Some(head) if head.bundle_commits > 0 && head.bundle_commits < 256 => {
                let known: BTreeSet<String> = head.page_digests.into_iter().collect();
                (head.bundle_id, known, head.bundle_commits + 1, None)
            }
            Some(head) => (
                self.alloc_bundle_id("bkp"),
                BTreeSet::new(),
                1,
                Some(head.bundle_id),
            ),
            None => (self.alloc_bundle_id("bkp"), BTreeSet::new(), 1, None),
        };

        if let Err(err) = self
            .stage_backup_bundle(
                &bundle_id,
                bundle_commits,
                &bkp_rev,
                epoch,
                &known,
                unique_blocks,
                verified_backup,
                verify_mode,
                pacing,
                clock,
                reads_out,
                unchanged_rereads_out,
                writes_out,
                repaired_out,
            )
            .await
        {
            match err {
                StageBackupError::UnreadablePage(_) if bundle_commits > 1 => {
                    // Mirrors `pages.rs:630-657`: rotate `.bkp` into a fresh bundle
                    // namespace when an existing leaf's metadata is unreadable, keeping
                    // the old root visible until the new manifest commits.
                    retired_bundle = Some(bundle_id);
                    bundle_id = self.alloc_bundle_id("bkp");
                    bundle_commits = 1;
                    *rotated_out = true;
                    self.stage_backup_bundle(
                        &bundle_id,
                        bundle_commits,
                        &bkp_rev,
                        epoch,
                        &BTreeSet::new(),
                        unique_blocks,
                        verified_backup,
                        verify_mode,
                        pacing,
                        clock,
                        reads_out,
                        unchanged_rereads_out,
                        writes_out,
                        repaired_out,
                    )
                    .await
                    .map_err(|e| match e {
                        StageBackupError::UnreadablePage(p) => {
                            format!("rotated backup bundle hit unreadable page {p}")
                        }
                        StageBackupError::Storage(s) => s,
                    })?;
                }
                StageBackupError::UnreadablePage(p) => {
                    return Err(format!("unreadable backup page {p}"));
                }
                StageBackupError::Storage(s) => return Err(s),
            }
        }

        let bundle_bytes = (pages.len() * CACHE_PAGE_SIZE) as u64;
        let etag = sha256_hex(
            format!(
                "bkp:{bundle_id}:{epoch}:{generation}:{bundle_commits}:{}",
                page_digests.join(",")
            )
            .as_bytes(),
        );
        let manifest = PagedCacheManifest {
            bundle_id,
            epoch,
            generation,
            total_pages: pages.len(),
            bundle_commits,
            bundle_bytes,
            retired_bundle: retired_bundle.clone(),
            page_digests: page_digests.to_vec(),
            etag: etag.clone(),
        };
        let raw = serde_json::to_vec(&manifest).expect("serialize backup manifest");
        if let Some(p) = pacing {
            p.admit_before_io(2, raw.len() as u64).await;
        }
        atomic_write_and_fsync_path(&self.disk, &self.backup_path, "tmp", &raw).await?;
        let seq = self.commit_seq.fetch_add(1, Ordering::SeqCst) + 1;

        if let Some(retired) = retired_bundle {
            let retired_dir = Self::bundle_dir(&self.backup_path, &retired);
            let _ = self.disk.remove_dir_all(&retired_dir).await;
        }
        Ok((etag, seq))
    }

    /// Mirrors `DataUsageCache::save_checkpoint_for_epoch_inner` (`probe_unknown_backup = false`
    /// for periodic mid-walk saves; `probe_unknown_backup = true` for `save_final_checkpoint_for_epoch`).
    #[allow(clippy::too_many_arguments)]
    async fn save_checkpoint_for_epoch(
        &self,
        pages: &[Vec<u8>],
        revisions: &SimCacheRevisions,
        epoch: u64,
        generation: u64,
        probe_unknown_backup: bool,
        verify_mode: BackupVerifyMode,
        order_mode: SaveOrderMode,
        pacing: Option<&SimPacingController>,
        clock: &SimClock,
    ) -> Result<(SimCacheRevisions, CheckpointSaveMetrics), String> {
        let total_started_ms = clock.global_instant().as_millis();
        let page_digests: Vec<String> = pages.iter().map(|p| sha256_hex(p)).collect();
        let mut unique_blocks = BTreeMap::new();
        for (idx, digest) in page_digests.iter().enumerate() {
            unique_blocks
                .entry(digest.clone())
                .or_insert_with(|| pages[idx].clone());
        }

        let mut metrics = CheckpointSaveMetrics::default();

        if order_mode == SaveOrderMode::MutantBackupFirst {
            // Buggy inverted order (used ONLY as an adversarial mutant negative control
            // proving why `.bkp`-first loses primary durability when `.bkp` stalls at shutdown).
            metrics.bkp_attempted = true;
            let bkp_rev = match &revisions.backup {
                Some(rev) => rev.clone(),
                None => match self.probe_backup_revision_with_delay(clock).await {
                    Some(rev) => rev,
                    None => CacheRevision::Missing,
                },
            };
            let (bkp_etag, bkp_seq) = self
                .commit_backup_side(
                    pages,
                    &page_digests,
                    &unique_blocks,
                    bkp_rev,
                    revisions.damaged_backup,
                    &revisions.verified_backup_pages,
                    verify_mode,
                    epoch,
                    generation,
                    pacing,
                    clock,
                    &mut metrics.bkp_page_reads,
                    &mut metrics.bkp_unchanged_leaf_rereads,
                    &mut metrics.bkp_page_writes,
                    &mut metrics.bkp_corrupt_leaves_repaired,
                    &mut metrics.bkp_bundle_rotated,
                )
                .await?;
            metrics.backup_committed_seq = Some(bkp_seq);
            let (main_etag, main_writes, main_seq) = self
                .commit_primary_side(
                    pages,
                    &page_digests,
                    &unique_blocks,
                    revisions,
                    epoch,
                    generation,
                    pacing,
                    clock,
                )
                .await?;
            metrics.primary_page_writes = main_writes;
            metrics.primary_committed_seq = main_seq;
            metrics.total_elapsed_ms = clock
                .global_instant()
                .as_millis()
                .saturating_sub(total_started_ms);
            return Ok((
                SimCacheRevisions {
                    main: CacheRevision::Etag(main_etag),
                    backup: Some(CacheRevision::Etag(bkp_etag)),
                    damaged_main: false,
                    damaged_backup: false,
                    verified_backup_pages: revisions.verified_backup_pages.clone(),
                    backup_retry_not_before_ms: None,
                },
                metrics,
            ));
        }

        // 1. Commit PRIMARY `.usage-cache.bin` FIRST (`persistence.rs:990-1025`).
        let primary_started_ms = clock.global_instant().as_millis();
        let (main_etag, main_writes, main_seq) = self
            .commit_primary_side(
                pages,
                &page_digests,
                &unique_blocks,
                revisions,
                epoch,
                generation,
                pacing,
                clock,
            )
            .await?;
        let primary_elapsed_ms = clock
            .global_instant()
            .as_millis()
            .saturating_sub(primary_started_ms);
        metrics.primary_page_writes = main_writes;
        metrics.primary_committed_seq = main_seq;
        metrics.primary_elapsed_ms = primary_elapsed_ms;

        let verified_backup_pages = revisions.verified_backup_pages.clone();
        let mut committed = SimCacheRevisions {
            main: CacheRevision::Etag(main_etag),
            backup: None,
            damaged_main: false,
            damaged_backup: false,
            verified_backup_pages: verified_backup_pages.clone(),
            backup_retry_not_before_ms: revisions.backup_retry_not_before_ms,
        };

        // 2. Skip mid-walk `.bkp` when backup revision is unknown (e.g. during 60s cooldown)
        // unless `probe_unknown_backup` is true (`save_final_checkpoint_for_epoch`).
        if revisions.backup.is_none() && !probe_unknown_backup {
            metrics.total_elapsed_ms = clock
                .global_instant()
                .as_millis()
                .saturating_sub(total_started_ms);
            return Ok((committed, metrics));
        }

        // 3. Best-effort `.bkp` inside `backup_cache_save_timeout` (`persistence.rs:1026-1095`).
        metrics.bkp_attempted = true;
        let backup_budget = backup_cache_save_timeout(
            Duration::from_millis(CACHE_SAVE_TIMEOUT_MS),
            Duration::from_millis(primary_elapsed_ms),
        );
        metrics.backup_budget_ms = u64::try_from(backup_budget.as_millis()).unwrap_or(u64::MAX);

        let bkp_started_ms = clock.global_instant().as_millis();
        let mut bkp_reads = 0usize;
        let mut bkp_unchanged_rereads = 0usize;
        let mut bkp_writes = 0usize;
        let mut bkp_repaired = 0usize;
        let mut bkp_rotated = false;
        let initial_bkp_rev = revisions.backup.clone();
        let damaged_bkp = revisions.damaged_backup;

        let use_virtual_timeout =
            pacing.is_some() || self.delayed_backup_probe_ms.load(Ordering::SeqCst) > 0;
        let backup_outcome = if use_virtual_timeout {
            let save_backup = async {
                let resolved_rev = match initial_bkp_rev {
                    Some(rev) => rev,
                    None => match self.probe_backup_revision_with_delay(clock).await {
                        Some(rev) => rev,
                        None => return Ok(None),
                    },
                };
                self.commit_backup_side(
                    pages,
                    &page_digests,
                    &unique_blocks,
                    resolved_rev,
                    damaged_bkp,
                    &verified_backup_pages,
                    verify_mode,
                    epoch,
                    generation,
                    pacing,
                    clock,
                    &mut bkp_reads,
                    &mut bkp_unchanged_rereads,
                    &mut bkp_writes,
                    &mut bkp_repaired,
                    &mut bkp_rotated,
                )
                .await
                .map(Some)
            };

            tokio::select! {
                biased;
                res = save_backup => Ok(res),
                _ = clock.sleep(backup_budget) => Err(()),
            }
        } else {
            let resolved_rev = match initial_bkp_rev {
                Some(rev) => Some(rev),
                None => self.probe_backup_revision_raw().await,
            };
            match resolved_rev {
                Some(rev) => Ok(self
                    .commit_backup_side(
                        pages,
                        &page_digests,
                        &unique_blocks,
                        rev,
                        damaged_bkp,
                        &verified_backup_pages,
                        verify_mode,
                        epoch,
                        generation,
                        None,
                        clock,
                        &mut bkp_reads,
                        &mut bkp_unchanged_rereads,
                        &mut bkp_writes,
                        &mut bkp_repaired,
                        &mut bkp_rotated,
                    )
                    .await
                    .map(Some)),
                None => Ok(Ok(None)),
            }
        };

        metrics.bkp_elapsed_ms = clock
            .global_instant()
            .as_millis()
            .saturating_sub(bkp_started_ms);
        metrics.bkp_page_reads = bkp_reads;
        metrics.bkp_unchanged_leaf_rereads = bkp_unchanged_rereads;
        metrics.bkp_page_writes = bkp_writes;
        metrics.bkp_corrupt_leaves_repaired = bkp_repaired;
        metrics.bkp_bundle_rotated = bkp_rotated;

        match backup_outcome {
            Ok(Ok(Some((bkp_etag, bkp_seq)))) => {
                committed.backup = Some(CacheRevision::Etag(bkp_etag));
                committed.backup_retry_not_before_ms = None;
                metrics.backup_committed_seq = Some(bkp_seq);
            }
            Ok(Ok(None)) => {
                committed.backup = None;
            }
            Ok(Err(_storage_err)) => {
                // Best-effort backup failure leaves primary intact.
            }
            Err(()) => {
                metrics.bkp_timed_out = true;
                committed.backup = None;
                committed.backup_retry_not_before_ms = Some(
                    clock
                        .global_instant()
                        .as_millis()
                        .saturating_add(BACKUP_RETRY_COOLDOWN_MS),
                );
            }
        }

        metrics.total_elapsed_ms = clock
            .global_instant()
            .as_millis()
            .saturating_sub(total_started_ms);
        Ok((committed, metrics))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HddHarnessMode {
    ForegroundBaselineOnly,
    PatchedWalkVerifiedDelta,
    LegacyUnpatchedFullBackupReread,
}

struct HddCheckpointRunOutput {
    fg_p95_ns: u64,
    fg_p99_ns: u64,
    fg_ops: u64,
    ckpt_fg_ops_on_shared_disk: u64,
    ckpt_bg_ops_on_shared_disk: u64,
    ckpt_result: Option<(SimCacheRevisions, CheckpointSaveMetrics)>,
    cluster: Arc<SimCluster>,
    clock: SimClock,
    store: PagedCheckpointStore,
    fg_keys: Vec<(String, String)>,
    cache_pages: Vec<Vec<u8>>,
    shared_node: String,
}

/// Unified concurrent slow-HDD harness placing foreground S3 `PUT`/`GET` AND
/// scanner `.usage-cache.bin` + `.bkp` checkpointing on the EXACT same drive
/// (`nodes[0].disks[0]` with `gray_slowdown = 4`) across all topologies (`1x1`..`4x4`),
/// used identically for baseline, patched delta, and unpatched negative control.
async fn execute_hdd_fg_and_checkpoint(
    topology: TopologySpec,
    seed: u64,
    mode: HddHarnessMode,
) -> Result<HddCheckpointRunOutput, String> {
    let clock = SimClock::new().with_auto_advance(false);
    let seed_rng = SimRng::from_seed(seed).fork("hdd-10746-shared-seed");
    let mut perf = DiskPerfConfig::hdd_default();
    perf.fg_priority_queue = true;

    let cluster = Arc::new(SimCluster::new_with_shared_clock(
        topology,
        seed.wrapping_add(101),
        clock.clone(),
        ClusterSimConfig {
            auto_advance_clock: false,
            disk_perf: Some(perf.clone()),
            buggify_prob: 0.0,
        },
    ));

    let nodes = cluster.topology.node_ids();
    // Place foreground coordinator AND gray-slowdown checkpoint drive on `nodes[0].disks[0]`
    // so every foreground S3 `GET` and `PUT` shares the physical disk queue with checkpoint I/O
    // on all topologies (`1x1`, `1x4`, `3x1`, `3x2`, `4x2`, `4x4`).
    let shared_node = nodes[0].clone();
    let ckpt_disk = cluster.nodes[&shared_node].disks[0].clone();

    for env in cluster.nodes.values() {
        for disk in &env.disks {
            disk.set_perf_config(None);
        }
    }

    let fg_bucket = "paged-hdd";
    let mut fg_keys = Vec::new();
    for i in 0..4usize {
        let key = format!("fg-seed-{i}");
        let payload = make_object_payload(&seed_rng, 2048 + i * 256);
        let sha = sha256_hex(&payload);
        cluster
            .put_object(
                &shared_node,
                fg_bucket,
                &key,
                &payload,
                PutConditions::default(),
            )
            .await
            .map_err(|e| format!("seed fg object {key}: {e}"))?;
        fg_keys.push((key, sha));
    }

    let mut pages: Vec<Vec<u8>> = (0..TOTAL_CACHE_PAGES)
        .map(|i| make_cache_page_bytes(&seed_rng, i, 1))
        .collect();
    let process_staging = ProcessStagingCache::default();
    let store = PagedCheckpointStore::new((*ckpt_disk).clone(), fg_bucket, process_staging);
    let initial_revs = store.read_initial_revisions().await?;

    // Initial walk seed save populates primary + `.bkp` bundles, process-global `Staging`,
    // and walk-scoped `VerifiedBackupPages` for all 128 pages.
    let (seeded_revs, _) = with_io_class(
        IoClass::ScannerUsage,
        store.save_checkpoint_for_epoch(
            &pages,
            &initial_revs,
            1,
            1,
            false,
            BackupVerifyMode::PatchedWalkScopedVerify,
            SaveOrderMode::PrimaryFirst,
            None,
            &clock,
        ),
    )
    .await?;

    for env in cluster.nodes.values() {
        for disk in &env.disks {
            disk.set_perf_config(Some(perf.clone()));
            disk.reset_metrics();
        }
    }
    ckpt_disk.set_gray_slowdown(LAG_DRIVE_GRAY_SLOWDOWN);

    let admission = SimWorkloadAdmission::default();
    let budget = SimDiskIoBudget::new(
        clock.clone(),
        DiskMediaClass::Rotational,
        Some(20),
        Some(4 * 1024 * 1024),
    );
    let pacing = SimPacingController::new(
        clock.clone(),
        SimScannerSpeed::Default,
        true,
        Some(budget),
        admission.clone(),
    );

    let fg_latencies = Arc::new(Mutex::new(Vec::<u64>::new()));
    let fg_cluster = Arc::clone(&cluster);
    let fg_clock = clock.clone();
    let fg_rng = SimRng::from_seed(seed).fork("fg-traffic-shared");
    let fg_adm = admission.clone();
    let fg_lat_out = Arc::clone(&fg_latencies);
    let fg_keys_read = fg_keys.clone();
    let fg_node_task = shared_node.clone();

    let fg_task = tokio::spawn(async move {
        let mut ops = 0u64;
        for step in 0..32usize {
            fg_clock.sleep(Duration::from_millis(25)).await;
            let t0 = fg_clock.global_instant();
            if step % 2 == 0 {
                let _g = fg_adm.enter_fg_read();
                let (ref k, ref expected_sha) = fg_keys_read[step % fg_keys_read.len()];
                let got = with_io_class(
                    IoClass::ForegroundRead,
                    fg_cluster.get_object(&fg_node_task, fg_bucket, k),
                )
                .await
                .map_err(|e| format!("fg get {k}: {e}"))?;
                if &got.payload_sha256 != expected_sha {
                    return Err(format!("fg get sha mismatch for {k}"));
                }
            } else {
                let _g = fg_adm.enter_fg_write();
                let payload = make_object_payload(&fg_rng, 2048);
                let wkey = format!("fg-live-{}", step % 4);
                with_io_class(
                    IoClass::ForegroundWrite,
                    fg_cluster.put_object(
                        &fg_node_task,
                        fg_bucket,
                        &wkey,
                        &payload,
                        PutConditions::default(),
                    ),
                )
                .await
                .map_err(|e| format!("fg put {wkey}: {e}"))?;
            }
            let elapsed_ns = fg_clock
                .global_instant()
                .saturating_duration_since(t0)
                .as_nanos() as u64;
            fg_lat_out.lock().expect("fg lat").push(elapsed_ns);
            ops += 1;
        }
        Ok::<u64, String>(ops)
    });

    let dirty_rng = SimRng::from_seed(seed).fork("delta-dirty-pages");
    let dirty_round_1 = [3usize, 41, 77, 119];
    let mut updated_pages = pages.clone();
    for &idx in &dirty_round_1 {
        updated_pages[idx] = make_cache_page_bytes(&dirty_rng, idx, 2);
    }

    let bg_task = match mode {
        HddHarnessMode::ForegroundBaselineOnly => None,
        HddHarnessMode::PatchedWalkVerifiedDelta
        | HddHarnessMode::LegacyUnpatchedFullBackupReread => {
            let verify_mode = if mode == HddHarnessMode::PatchedWalkVerifiedDelta {
                BackupVerifyMode::PatchedWalkScopedVerify
            } else {
                BackupVerifyMode::LegacyAlwaysRereadBackupLeaves
            };
            let bg_store = store.clone();
            let bg_pacing = pacing.clone();
            let bg_clock = clock.clone();
            let bg_pages = updated_pages.clone();
            Some(tokio::spawn(with_io_class(
                IoClass::ScannerUsage,
                async move {
                    bg_store
                        .save_checkpoint_for_epoch(
                            &bg_pages,
                            &seeded_revs,
                            1,
                            2,
                            false,
                            verify_mode,
                            SaveOrderMode::PrimaryFirst,
                            Some(&bg_pacing),
                            &bg_clock,
                        )
                        .await
                },
            )))
        }
    };

    let finished = clock
        .drive_until(Duration::from_secs(180), || {
            fg_task.is_finished() && bg_task.as_ref().is_none_or(|t| t.is_finished())
        })
        .await;
    if !finished {
        return Err(format!(
            "hdd checkpoint harness ({mode:?}) did not converge within 180s (fg={}, bg={})",
            fg_task.is_finished(),
            bg_task.as_ref().is_none_or(|t| t.is_finished())
        ));
    }

    let fg_ops = fg_task
        .await
        .map_err(|e| format!("fg task join error: {e}"))??;
    let ckpt_result = if let Some(handle) = bg_task {
        let res = handle
            .await
            .map_err(|e| format!("bg task join error: {e}"))??;
        pages = updated_pages;
        Some(res)
    } else {
        None
    };

    let disk_metrics = ckpt_disk.metrics_snapshot();
    let lats = fg_latencies.lock().expect("fg lat").clone();
    Ok(HddCheckpointRunOutput {
        fg_p95_ns: percentile_u64(&lats, 0.95),
        fg_p99_ns: percentile_u64(&lats, 0.99),
        fg_ops,
        ckpt_fg_ops_on_shared_disk: disk_metrics.fg_ops_total,
        ckpt_bg_ops_on_shared_disk: disk_metrics.bg_ops_total,
        ckpt_result,
        cluster,
        clock,
        store,
        fg_keys,
        cache_pages: pages,
        shared_node,
    })
}

/// Drive a single async checkpoint operation to completion on `SimClock` (`auto_advance = false`).
async fn run_on_sim_clock<T: Send + 'static>(
    clock: &SimClock,
    max_virtual: Duration,
    fut: impl std::future::Future<Output = T> + Send + 'static,
) -> Result<T, String> {
    let handle = tokio::spawn(fut);
    let ok = clock
        .drive_until(max_virtual, || handle.is_finished())
        .await;
    if !ok {
        return Err(format!(
            "virtual clock driver exceeded {max_virtual:?} budget"
        ));
    }
    handle
        .await
        .map_err(|e| format!("virtual clock task join error: {e}"))
}

pub const SCENARIO_1_ALWAYS_PROBES: [&str; 7] = [
    "scanner_10746.primary_commits_before_bkp_and_survives_bkp_timeout",
    "scanner_10746.legacy_full_bkp_hits_hdd_timeout",
    "scanner_10746.delta_bkp_converges_without_full_page_reads",
    "scanner_10746.fg_s3_put_get_unstarved_under_slow_hdd",
    "scanner_10746.cooldown_60s_honored_midwalk_and_bypassed_on_final_save",
    "scanner_10746.cold_reload_verifies_and_repairs_corrupted_bkp_despite_warm_staging",
    "scanner_10746.bkp_recovers_intact_on_primary_loss_and_crash",
];

pub const SCENARIO_1_REACHABLE_PROBES: [&str; 2] = [
    "scanner_10746.bkp_timeout_cooldown_armed",
    "scanner_10746.cold_reload_bkp_bundle_rotated_on_unreadable_leaf",
];

/// Entrypoint for `ScenarioKind::ScannerPagedCacheSlowHddBackup` (`rustfs/rustfs#10746`, `#10816`).
pub async fn run_scanner_paged_cache_slow_hdd_backup_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    for probe_id in SCENARIO_1_ALWAYS_PROBES {
        probes.register_must_hit(probe_id, AssertionKind::Always);
    }
    for probe_id in SCENARIO_1_REACHABLE_PROBES {
        probes.register_must_hit(probe_id, AssertionKind::Reachable);
    }

    let mut ops = 0u64;

    // 1. Run baseline, unpatched full-reread negative control, and patched walk-verified
    //    delta checkpoint on the EXACT SAME concurrent slow-HDD harness (`nodes[0].disks[0]`).
    let baseline =
        match execute_hdd_fg_and_checkpoint(topology, seed, HddHarnessMode::ForegroundBaselineOnly)
            .await
        {
            Ok(v) => v,
            Err(err) => {
                oracle.record_violation("scanner_10746_hdd_baseline", "fg", err);
                return ops;
            }
        };
    let legacy_run = match execute_hdd_fg_and_checkpoint(
        topology,
        seed,
        HddHarnessMode::LegacyUnpatchedFullBackupReread,
    )
    .await
    {
        Ok(v) => v,
        Err(err) => {
            oracle.record_violation("scanner_10746_legacy_bkp_control", "hdd", err);
            return ops;
        }
    };
    let patched_run = match execute_hdd_fg_and_checkpoint(
        topology,
        seed,
        HddHarnessMode::PatchedWalkVerifiedDelta,
    )
    .await
    {
        Ok(v) => v,
        Err(err) => {
            oracle.record_violation("scanner_10746_hdd_delta", "checkpoint", err);
            return ops;
        }
    };
    ops += baseline.fg_ops + legacy_run.fg_ops + patched_run.fg_ops;

    let (mut legacy_revs, legacy_metrics) = legacy_run
        .ckpt_result
        .expect("legacy run produces checkpoint metrics");
    let (patched_revs, patched_metrics) = patched_run
        .ckpt_result
        .expect("patched run produces checkpoint metrics");
    ops += (legacy_metrics.bkp_page_reads + patched_metrics.bkp_page_writes) as u64;

    // Verify primary committed FIRST on both patched and timed-out legacy runs, and that
    // primary generation 2 remained readable on disk even when legacy `.bkp` timed out!
    for env in legacy_run.cluster.nodes.values() {
        for disk in &env.disks {
            disk.set_perf_config(None);
        }
    }
    let legacy_primary_decoded = legacy_run
        .store
        .decode_bundle(&legacy_run.store.primary_path)
        .await;
    let legacy_primary_survived = matches!(
        &legacy_primary_decoded,
        Ok(Some((m, loaded_pages))) if m.generation == 2 && loaded_pages == &legacy_run.cache_pages
    );
    let patched_order_ok = patched_metrics.primary_committed_seq > 0
        && patched_metrics
            .backup_committed_seq
            .is_some_and(|bkp_seq| patched_metrics.primary_committed_seq < bkp_seq);
    let primary_first_ok =
        patched_order_ok && legacy_metrics.primary_committed_seq > 0 && legacy_primary_survived;
    probes.always(
        "scanner_10746.primary_commits_before_bkp_and_survives_bkp_timeout",
        primary_first_ok,
        json!({
            "patched_primary_seq": patched_metrics.primary_committed_seq,
            "patched_backup_seq": patched_metrics.backup_committed_seq,
            "legacy_primary_survived_bkp_timeout": legacy_primary_survived,
        }),
    );
    if !primary_first_ok {
        oracle.record_violation(
            "scanner_10746_primary_before_bkp",
            "persistence_order",
            format!(
                "primary-before-bkp invariant failed: patched={patched_metrics:?}, legacy_primary_survived={legacy_primary_survived}"
            ),
        );
    }

    // Verify negative control: unpatched full `.bkp` leaf reread hits the 5s backup budget
    // on the shared slow HDD, leaves backup revision `None`, and arms the 60s retry cooldown.
    let shared_queue_exercised = legacy_run.ckpt_fg_ops_on_shared_disk > 0
        && legacy_run.ckpt_bg_ops_on_shared_disk > 0
        && patched_run.ckpt_fg_ops_on_shared_disk > 0
        && patched_run.ckpt_bg_ops_on_shared_disk > 0;
    let legacy_timeout_ok = shared_queue_exercised
        && legacy_metrics.bkp_timed_out
        && !legacy_revs.has_backup()
        && legacy_revs.backup_retry_not_before_ms.is_some()
        && legacy_metrics.bkp_page_reads > 4
        && legacy_metrics.bkp_page_reads < TOTAL_CACHE_PAGES;
    if legacy_metrics.bkp_timed_out && legacy_revs.backup_retry_not_before_ms.is_some() {
        probes.reachable(
            "scanner_10746.bkp_timeout_cooldown_armed",
            json!({
                "bkp_page_reads": legacy_metrics.bkp_page_reads,
                "backup_budget_ms": legacy_metrics.backup_budget_ms,
                "cooldown_ms": BACKUP_RETRY_COOLDOWN_MS,
            }),
        );
    }
    probes.always(
        "scanner_10746.legacy_full_bkp_hits_hdd_timeout",
        legacy_timeout_ok,
        json!({
            "shared_queue_exercised": shared_queue_exercised,
            "bkp_timed_out": legacy_metrics.bkp_timed_out,
            "bkp_page_reads": legacy_metrics.bkp_page_reads,
            "backup_budget_ms": legacy_metrics.backup_budget_ms,
            "has_cooldown": legacy_revs.backup_retry_not_before_ms.is_some(),
        }),
    );
    if !legacy_timeout_ok {
        oracle.record_violation(
            "scanner_10746_legacy_timeout_expected",
            "hdd",
            format!(
                "unpatched full backup reread did not trigger expected 5s timeout + 60s cooldown on shared HDD: shared={shared_queue_exercised}, metrics={legacy_metrics:?}, has_bkp={}",
                legacy_revs.has_backup()
            ),
        );
    }

    // Verify patched walk-verified delta checkpoint performs 0 unchanged `.bkp` leaf re-reads,
    // stages only the 4 dirty pages, and commits both primary and `.bkp` within budget.
    let delta_converged = shared_queue_exercised
        && !patched_metrics.bkp_timed_out
        && patched_revs.has_backup()
        && patched_metrics.bkp_unchanged_leaf_rereads == 0
        && patched_metrics.primary_page_writes == 4
        && patched_metrics.bkp_page_writes == 4
        && patched_metrics.bkp_elapsed_ms <= patched_metrics.backup_budget_ms;
    probes.always(
        "scanner_10746.delta_bkp_converges_without_full_page_reads",
        delta_converged,
        json!({
            "bkp_unchanged_leaf_rereads": patched_metrics.bkp_unchanged_leaf_rereads,
            "bkp_page_writes": patched_metrics.bkp_page_writes,
            "primary_page_writes": patched_metrics.primary_page_writes,
            "bkp_elapsed_ms": patched_metrics.bkp_elapsed_ms,
            "backup_budget_ms": patched_metrics.backup_budget_ms,
            "ckpt_fg_ops": patched_run.ckpt_fg_ops_on_shared_disk,
            "ckpt_bg_ops": patched_run.ckpt_bg_ops_on_shared_disk,
        }),
    );
    if !delta_converged {
        oracle.record_violation(
            "scanner_10746_delta_convergence",
            "checkpoint",
            format!("walk-verified delta .bkp failed convergence invariants: {patched_metrics:?}"),
        );
    }

    let p95_ratio = (patched_run.fg_p95_ns as f64) / (baseline.fg_p95_ns.max(1) as f64);
    let p99_ratio = (patched_run.fg_p99_ns as f64) / (baseline.fg_p99_ns.max(1) as f64);
    let fg_unstarved = p95_ratio <= 1.30 && p99_ratio <= 1.35;
    probes.always(
        "scanner_10746.fg_s3_put_get_unstarved_under_slow_hdd",
        fg_unstarved,
        json!({
            "baseline_p95_ns": baseline.fg_p95_ns,
            "concurrent_p95_ns": patched_run.fg_p95_ns,
            "p95_ratio": p95_ratio,
            "baseline_p99_ns": baseline.fg_p99_ns,
            "concurrent_p99_ns": patched_run.fg_p99_ns,
            "p99_ratio": p99_ratio,
        }),
    );
    if !fg_unstarved {
        oracle.record_violation(
            "scanner_10746_fg_starvation",
            "fg",
            format!(
                "foreground S3 tail latency exceeded slow-HDD SLA on shared drive: p95_ratio={p95_ratio:.3}, p99_ratio={p99_ratio:.3}"
            ),
        );
    }

    // 2. Verify 60s `backup_retry_not_before` cooldown state machine + `save_final_checkpoint_for_epoch`
    //    cooldown bypass + stalled `.bkp` shutdown probe leaving primary generation intact!
    let cooldown_deadline_ms = legacy_revs.backup_retry_not_before_ms.unwrap_or(u64::MAX);
    let mid_cooldown_ms = cooldown_deadline_ms.saturating_sub(45_000); // +15s (< 60s cooldown)
    legacy_run
        .clock
        .advance_to(rustfs_dst_runtime::clock::SimInstant::from_millis(
            mid_cooldown_ms,
        ));
    legacy_revs
        .refresh_unknown_backup(&legacy_run.store, mid_cooldown_ms)
        .await;
    let honored_at_15s = !legacy_revs.has_backup();

    // Mid-walk checkpoint during cooldown commits primary gen=3 while skipping `.bkp` completely.
    let cooldown_rng = SimRng::from_seed(seed).fork("cooldown-verify");
    let mut cooldown_pages = legacy_run.cache_pages.clone();
    cooldown_pages[12] = make_cache_page_bytes(&cooldown_rng, 12, 3);
    let (midwalk_revs, midwalk_metrics) = match legacy_run
        .store
        .save_checkpoint_for_epoch(
            &cooldown_pages,
            &legacy_revs,
            1,
            3,
            false,
            BackupVerifyMode::PatchedWalkScopedVerify,
            SaveOrderMode::PrimaryFirst,
            None,
            &legacy_run.clock,
        )
        .await
    {
        Ok(v) => v,
        Err(e) => {
            oracle.record_violation("scanner_10746_cooldown_midwalk", "cooldown", e);
            return ops;
        }
    };
    let midwalk_skipped_bkp = !midwalk_metrics.bkp_attempted && !midwalk_revs.has_backup();

    // Still inside 60s cooldown (+25s < 60s), `save_final_checkpoint_for_epoch` (`probe_unknown_backup = true`)
    // MUST bypass the cooldown after committing primary gen=4 and update `.bkp` to gen=4!
    legacy_run.clock.advance(Duration::from_secs(10));
    cooldown_pages[19] = make_cache_page_bytes(&cooldown_rng, 19, 4);
    let (final_revs, final_metrics) = match legacy_run
        .store
        .save_checkpoint_for_epoch(
            &cooldown_pages,
            &midwalk_revs,
            1,
            4,
            true,
            BackupVerifyMode::PatchedWalkScopedVerify,
            SaveOrderMode::PrimaryFirst,
            None,
            &legacy_run.clock,
        )
        .await
    {
        Ok(v) => v,
        Err(e) => {
            oracle.record_violation("scanner_10746_final_save_bypass", "cooldown", e);
            return ops;
        }
    };
    let final_bypassed_cooldown = final_metrics.bkp_attempted
        && final_revs.has_backup()
        && final_revs.backup_retry_not_before_ms.is_none();

    // Also verify post-60s `refresh_unknown_backup` re-acquires `.bkp` once `now >= not_before`.
    let mut post_60s_probe = midwalk_revs.clone();
    post_60s_probe
        .refresh_unknown_backup(&legacy_run.store, cooldown_deadline_ms + 1)
        .await;
    let refreshed_after_60s = post_60s_probe.has_backup();

    // Stalled `.bkp` revision probe on shutdown (`1s` deadline vs `60s` `.bkp` stat stall):
    // PrimaryFirst commits gen=5 to primary BEFORE probing `.bkp`, whereas MutantBackupFirst loses gen=5!
    let mut unknown_bkp_revs = final_revs.clone();
    unknown_bkp_revs.backup = None;
    unknown_bkp_revs.backup_retry_not_before_ms =
        Some(legacy_run.clock.global_instant().as_millis() + BACKUP_RETRY_COOLDOWN_MS);
    legacy_run
        .store
        .delayed_backup_probe_ms
        .store(60_000, Ordering::SeqCst);

    let mut shutdown_mutant_pages = cooldown_pages.clone();
    shutdown_mutant_pages[23] = make_cache_page_bytes(&cooldown_rng, 23, 5);
    let mutant_shutdown_timed_out = run_on_sim_clock(&legacy_run.clock, Duration::from_secs(5), {
        let store = legacy_run.store.clone();
        let pages = shutdown_mutant_pages.clone();
        let revs = unknown_bkp_revs.clone();
        let clock = legacy_run.clock.clone();
        async move {
            tokio::select! {
                biased;
                res = store.save_checkpoint_for_epoch(
                    &pages,
                    &revs,
                    1,
                    5,
                    true,
                    BackupVerifyMode::PatchedWalkScopedVerify,
                    SaveOrderMode::MutantBackupFirst,
                    None,
                    &clock,
                ) => Ok(res),
                _ = clock.sleep(Duration::from_secs(1)) => Err("shutdown_deadline"),
            }
        }
    })
    .await
    .is_ok_and(|r| r.is_err());
    let mutant_primary_stayed_at_4 = legacy_run
        .store
        .read_manifest_raw(&legacy_run.store.primary_path)
        .await
        .ok()
        .flatten()
        .is_some_and(|m| m.generation == 4);

    let patched_shutdown_timed_out = run_on_sim_clock(&legacy_run.clock, Duration::from_secs(5), {
        let store = legacy_run.store.clone();
        let pages = shutdown_mutant_pages.clone();
        let revs = unknown_bkp_revs;
        let clock = legacy_run.clock.clone();
        async move {
            tokio::select! {
                biased;
                res = store.save_checkpoint_for_epoch(
                    &pages,
                    &revs,
                    1,
                    5,
                    true,
                    BackupVerifyMode::PatchedWalkScopedVerify,
                    SaveOrderMode::PrimaryFirst,
                    None,
                    &clock,
                ) => Ok(res),
                _ = clock.sleep(Duration::from_secs(1)) => Err("shutdown_deadline"),
            }
        }
    })
    .await
    .is_ok_and(|r| r.is_err());
    legacy_run
        .store
        .delayed_backup_probe_ms
        .store(0, Ordering::SeqCst);
    let patched_primary_committed_5 = legacy_run
        .store
        .decode_bundle(&legacy_run.store.primary_path)
        .await
        .ok()
        .flatten()
        .is_some_and(|(m, p)| m.generation == 5 && p == shutdown_mutant_pages);

    let cooldown_and_shutdown_ok = honored_at_15s
        && midwalk_skipped_bkp
        && final_bypassed_cooldown
        && refreshed_after_60s
        && mutant_shutdown_timed_out
        && mutant_primary_stayed_at_4
        && patched_shutdown_timed_out
        && patched_primary_committed_5;
    probes.always(
        "scanner_10746.cooldown_60s_honored_midwalk_and_bypassed_on_final_save",
        cooldown_and_shutdown_ok,
        json!({
            "honored_at_15s": honored_at_15s,
            "midwalk_skipped_bkp": midwalk_skipped_bkp,
            "final_bypassed_cooldown": final_bypassed_cooldown,
            "refreshed_after_60s": refreshed_after_60s,
            "mutant_lost_gen5_on_shutdown": mutant_primary_stayed_at_4,
            "patched_saved_gen5_on_shutdown": patched_primary_committed_5,
        }),
    );
    if !cooldown_and_shutdown_ok {
        oracle.record_violation(
            "scanner_10746_cooldown_and_shutdown",
            "cooldown",
            format!(
                "60s cooldown / final-save bypass / shutdown primary survival failed: 15s={honored_at_15s}, skip={midwalk_skipped_bkp}, bypass={final_bypassed_cooldown}, post60={refreshed_after_60s}, mut4={mutant_primary_stayed_at_4}, pat5={patched_primary_committed_5}"
            ),
        );
    }
    ops += 4;

    // 3. `VerifiedBackupPages` vs warm `ProcessStagingCache` on cold reload + `.bkp` bundle rotation:
    //    Disable perf delays on `patched_run` cluster for deterministic corruption/crash recovery checks.
    for env in patched_run.cluster.nodes.values() {
        for disk in &env.disks {
            disk.set_perf_config(None);
        }
    }
    let ckpt_disk = patched_run.cluster.nodes[&patched_run.shared_node].disks[0].clone();
    let bkp_manifest_before = match patched_run
        .store
        .read_manifest_raw(&patched_run.store.backup_path)
        .await
    {
        Ok(Some(m)) => m,
        other => {
            oracle.record_violation(
                "scanner_10746_read_bkp_manifest",
                "bkp",
                format!("missing backup manifest before cold reload test: {other:?}"),
            );
            return ops;
        }
    };

    // Corrupt 3 unchanged `.bkp.pages/{bundle}/{digest}` leaf files on disk AFTER warm
    // `ProcessStagingCache` recorded their digests!
    let corrupt_slots = [10usize, 55, 90];
    let mut victim_leaf_paths = Vec::new();
    for &slot in &corrupt_slots {
        let digest = &bkp_manifest_before.page_digests[slot];
        let leaf_path = PagedCheckpointStore::page_path(
            &patched_run.store.backup_path,
            &bkp_manifest_before.bundle_id,
            digest,
        );
        if let Err(e) = atomic_write_and_fsync_path(
            &ckpt_disk,
            &leaf_path,
            "corrupt",
            b"corrupted-bkp-leaf-after-warm-staging",
        )
        .await
        {
            oracle.record_violation("scanner_10746_inject_bkp_corrupt", "bkp", e);
            return ops;
        }
        victim_leaf_paths.push(leaf_path);
    }

    // 3a. Mutant negative control: if `.bkp` trusted warm `ProcessStagingCache` without
    //     walk-scoped `VerifiedBackupPages`, cold reload skips all 3 corrupted leaves!
    let (_, cold_loaded_pages, cold_revs_mutant, loaded_from_main) =
        match patched_run.store.load_with_revisions().await {
            Ok(v) => v,
            Err(e) => {
                oracle.record_violation("scanner_10746_cold_reload", "main", e);
                return ops;
            }
        };
    let cold_rng = SimRng::from_seed(seed).fork("cold-reload-delta");
    let mut gen3_pages = cold_loaded_pages;
    gen3_pages[6] = make_cache_page_bytes(&cold_rng, 6, 3);
    let (_, mutant_cold_metrics) = match patched_run
        .store
        .save_checkpoint_for_epoch(
            &gen3_pages,
            &cold_revs_mutant,
            1,
            3,
            false,
            BackupVerifyMode::MutantTrustStaleProcessStagingWithoutWalkVerify,
            SaveOrderMode::PrimaryFirst,
            None,
            &patched_run.clock,
        )
        .await
    {
        Ok(v) => v,
        Err(e) => {
            oracle.record_violation("scanner_10746_mutant_cold_save", "bkp", e);
            return ops;
        }
    };
    // Because the mutant trusted warm `ProcessStagingCache`, `.bkp` is still corrupted on disk!
    let mutant_left_bkp_corrupt = mutant_cold_metrics.bkp_corrupt_leaves_repaired == 0
        && patched_run
            .store
            .decode_bundle(&patched_run.store.backup_path)
            .await
            .is_err();

    // 3b. Patched `#10816` cold `load_with_revisions` starts with empty `VerifiedBackupPages`:
    //     detects & repairs all 3 corrupted `.bkp` leaves despite warm `ProcessStagingCache`,
    //     and populates `VerifiedBackupPages` so the NEXT save in the same walk does 0 leaf reads!
    let (_, cold_pages_2, cold_revs_patched, _) =
        match patched_run.store.load_with_revisions().await {
            Ok(v) => v,
            Err(e) => {
                oracle.record_violation("scanner_10746_cold_reload_2", "main", e);
                return ops;
            }
        };
    let mut gen4_pages = cold_pages_2;
    gen4_pages[7] = make_cache_page_bytes(&cold_rng, 7, 4);
    let (repaired_revs, repaired_metrics) = match patched_run
        .store
        .save_checkpoint_for_epoch(
            &gen4_pages,
            &cold_revs_patched,
            1,
            4,
            false,
            BackupVerifyMode::PatchedWalkScopedVerify,
            SaveOrderMode::PrimaryFirst,
            None,
            &patched_run.clock,
        )
        .await
    {
        Ok(v) => v,
        Err(e) => {
            oracle.record_violation("scanner_10746_patched_cold_save", "bkp", e);
            return ops;
        }
    };
    let all_victims_repaired = victim_leaf_paths.iter().all(|path| {
        ckpt_disk
            .read_durable_file_sync(path)
            .is_some_and(|b| b.as_ref() != b"corrupted-bkp-leaf-after-warm-staging")
    });

    // Follow-up delta save in the SAME walk (`repaired_revs` carries `VerifiedBackupPages`)
    // must perform 0 `.bkp` leaf reads!
    let mut gen5_pages = gen4_pages;
    gen5_pages[8] = make_cache_page_bytes(&cold_rng, 8, 5);
    let (_, followup_metrics) = match patched_run
        .store
        .save_checkpoint_for_epoch(
            &gen5_pages,
            &repaired_revs,
            1,
            5,
            false,
            BackupVerifyMode::PatchedWalkScopedVerify,
            SaveOrderMode::PrimaryFirst,
            None,
            &patched_run.clock,
        )
        .await
    {
        Ok(v) => v,
        Err(e) => {
            oracle.record_violation("scanner_10746_followup_walk_save", "bkp", e);
            return ops;
        }
    };

    // 3c. Inject unreadable page metadata on an unchanged `.bkp` leaf, then cold-reload and save:
    //     `.bkp` MUST rotate to a fresh `bundle_id` and reclaim the old `.bkp` bundle directory!
    let bkp_before_rotate = patched_run
        .store
        .read_manifest_raw(&patched_run.store.backup_path)
        .await
        .ok()
        .flatten()
        .expect("bkp manifest before rotation");
    let unreadable_leaf = PagedCheckpointStore::page_path(
        &patched_run.store.backup_path,
        &bkp_before_rotate.bundle_id,
        &bkp_before_rotate.page_digests[30],
    );
    patched_run.store.inject_unreadable_leaf(unreadable_leaf);

    let (_, cold_pages_3, cold_revs_rotate, _) = match patched_run.store.load_with_revisions().await
    {
        Ok(v) => v,
        Err(e) => {
            oracle.record_violation("scanner_10746_cold_reload_rotate", "main", e);
            return ops;
        }
    };
    let mut final_expected_pages = cold_pages_3;
    final_expected_pages[9] = make_cache_page_bytes(&cold_rng, 9, 6);
    let (_, rotate_metrics) = match patched_run
        .store
        .save_checkpoint_for_epoch(
            &final_expected_pages,
            &cold_revs_rotate,
            1,
            6,
            false,
            BackupVerifyMode::PatchedWalkScopedVerify,
            SaveOrderMode::PrimaryFirst,
            None,
            &patched_run.clock,
        )
        .await
    {
        Ok(v) => v,
        Err(e) => {
            oracle.record_violation("scanner_10746_rotate_save", "bkp", e);
            return ops;
        }
    };
    let bkp_after_rotate = patched_run
        .store
        .read_manifest_raw(&patched_run.store.backup_path)
        .await
        .ok()
        .flatten();
    let old_bkp_dir = PagedCheckpointStore::bundle_dir(
        &patched_run.store.backup_path,
        &bkp_before_rotate.bundle_id,
    );
    let old_bundle_reclaimed = ckpt_disk.list_dir(&old_bkp_dir).await.is_err();
    let rotated_cleanly = rotate_metrics.bkp_bundle_rotated
        && old_bundle_reclaimed
        && bkp_after_rotate
            .as_ref()
            .is_some_and(|m| m.bundle_id != bkp_before_rotate.bundle_id && m.generation == 6);
    if rotated_cleanly {
        probes.reachable(
            "scanner_10746.cold_reload_bkp_bundle_rotated_on_unreadable_leaf",
            json!({
                "old_bundle": bkp_before_rotate.bundle_id,
                "new_bundle": bkp_after_rotate.as_ref().map(|m| &m.bundle_id),
            }),
        );
    }

    let cold_repair_ok = loaded_from_main
        && mutant_left_bkp_corrupt
        && repaired_metrics.bkp_corrupt_leaves_repaired == 3
        && all_victims_repaired
        && followup_metrics.bkp_unchanged_leaf_rereads == 0
        && rotated_cleanly;
    probes.always(
        "scanner_10746.cold_reload_verifies_and_repairs_corrupted_bkp_despite_warm_staging",
        cold_repair_ok,
        json!({
            "mutant_left_bkp_corrupt": mutant_left_bkp_corrupt,
            "repaired_leaves": repaired_metrics.bkp_corrupt_leaves_repaired,
            "followup_same_walk_unchanged_rereads": followup_metrics.bkp_unchanged_leaf_rereads,
            "rotated_on_unreadable_leaf": rotated_cleanly,
        }),
    );
    if !cold_repair_ok {
        oracle.record_violation(
            "scanner_10746_cold_reload_bkp_repair",
            "verified_backup_pages",
            format!(
                "cold reload backup verification failed: mutant_corrupt={mutant_left_bkp_corrupt}, repaired={}, followup_rereads={}, rotated={rotated_cleanly}",
                repaired_metrics.bkp_corrupt_leaves_repaired, followup_metrics.bkp_unchanged_leaf_rereads
            ),
        );
    }

    // 4. Torn un-fsynced primary write + crash/reboot + complete primary deletion ->
    //    cold fallback recovery from `.usage-cache.bin.bkp`.
    if let Err(e) = ckpt_disk
        .write_file(
            &patched_run.store.primary_path,
            Bytes::from_static(b"{torn-primary-manifest"),
        )
        .await
    {
        oracle.record_violation("scanner_10746_tear_primary", "primary", e.to_string());
        return ops;
    }
    ckpt_disk.crash_and_reboot();

    match ckpt_disk.remove_file(&patched_run.store.primary_path).await {
        Ok(()) | Err(DiskError::NotFound(_)) => {}
        Err(e) => {
            oracle.record_violation("scanner_10746_remove_primary", "primary", e.to_string());
            return ops;
        }
    }
    if let Err(e) = fsync_dir_chain(&ckpt_disk, ".rustfs.sys/buckets/paged-hdd").await {
        oracle.record_violation("scanner_10746_fsync_bucket_meta", "primary", e.to_string());
        return ops;
    }
    ckpt_disk.crash_and_reboot();

    let recovered = patched_run.store.load_with_revisions().await;
    let recovery_exact = matches!(
        &recovered,
        Ok((manifest, restored_pages, _, from_main))
            if !from_main
                && manifest.generation == 6
                && manifest.total_pages == TOTAL_CACHE_PAGES
                && restored_pages == &final_expected_pages
    );

    let nodes = patched_run.cluster.topology.node_ids();
    let mut fg_survives_reboot = true;
    for (k, expected_sha) in &patched_run.fg_keys {
        match patched_run
            .cluster
            .get_object(&nodes[0], "paged-hdd", k)
            .await
        {
            Ok(obj) if &obj.payload_sha256 == expected_sha => {}
            _ => fg_survives_reboot = false,
        }
        ops += 1;
    }

    let bkp_recovery_ok = recovery_exact && fg_survives_reboot;
    probes.always(
        "scanner_10746.bkp_recovers_intact_on_primary_loss_and_crash",
        bkp_recovery_ok,
        json!({
            "recovery_exact": recovery_exact,
            "fg_survives_reboot": fg_survives_reboot,
        }),
    );
    if !bkp_recovery_ok {
        oracle.record_violation(
            "scanner_10746_bkp_recovery",
            "primary_loss",
            format!(
                "failed primary-loss/crash recovery from .bkp: recovery_exact={recovery_exact}, fg_survives_reboot={fg_survives_reboot}"
            ),
        );
    }

    trace.push(format!(
        "10746_paged_hdd:topo={}:legacy_to={}:legacy_reads={}:delta_writes={}:p99_ratio={p99_ratio:.3}:repaired={}:rotated={rotated_cleanly}:recovered={bkp_recovery_ok}",
        topology.name,
        legacy_metrics.bkp_timed_out,
        legacy_metrics.bkp_page_reads,
        patched_metrics.bkp_page_writes,
        repaired_metrics.bkp_corrupt_leaves_repaired,
    ));
    ops
}

// ---------------------------------------------------------------------------
// 2. Per-Disk `FolderScanner` Orphan Erasure Payload Classification &
//    Cross-Disk Resumed Debt Clearing (`rustfs/rustfs#10746`, `#10816`)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MissingErasureMetadataDisposition {
    RepairableDebt,
    ProvenUnhealableOrphan,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OrphanScanProtocolMode {
    /// Patched `#10816` (`scanner_folder.rs:2236-2405`).
    Patched10816,
    /// Pre-`#10816`: no orphan classification; missing `xl.meta` always stays 24h `failed_objects` debt.
    Pre10816NoOrphanClassification,
    /// Mutant negative control: clears only `local_disk`'s path on `ProvenUnhealableOrphan`,
    /// leaving peer `<disk0>/.../xl.meta` stranded in `failed_objects` when a cross-disk
    /// resumed scan returns early from `reconcile_failed_objects_after_full_scan`.
    MutantLocalRootOnlyDebtClearOnCrossDiskResume,
    /// Mutant negative control: skips `online_disks.len() != expected` set-width guard,
    /// falsely classifying live data whose `xl.meta` sits on an offline drive as an orphan.
    MutantSkipSetDriveCountOfflineGuard,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SimPendingScannerHeal {
    bucket: String,
    object: String,
    first_seen: u64,
    attempts: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct PrefixUsageSummary {
    objects: u64,
    bytes: u64,
    failed_objects: u64,
}

#[derive(Clone, Debug, Default)]
struct SimBucketUsageCache {
    bucket: String,
    next_cycle: u64,
    snapshot_complete: bool,
    resume_frontier: Option<String>,
    prefix_summaries: BTreeMap<String, PrefixUsageSummary>,
    failed_objects: BTreeMap<String, u64>,
    orphan_erasure_objects: BTreeMap<String, u64>,
    pending_heals: Vec<SimPendingScannerHeal>,
}

impl SimBucketUsageCache {
    fn for_bucket(bucket: &str) -> Self {
        Self {
            bucket: bucket.to_string(),
            ..Default::default()
        }
    }

    fn live_totals(&self) -> (u64, u64) {
        self.prefix_summaries
            .values()
            .fold((0u64, 0u64), |(objs, bytes), s| {
                (objs + s.objects, bytes + s.bytes)
            })
    }
}

#[derive(Clone)]
struct MountedSetDisk {
    mount_root: String,
    disk: SimDiskIo,
}

fn collect_mounted_set_disks(cluster: &SimCluster, include_offline: bool) -> Vec<MountedSetDisk> {
    let mut out = Vec::new();
    for (node_id, env) in &cluster.nodes {
        for (slot, disk) in env.disks.iter().enumerate() {
            if !include_offline && disk.is_offline() {
                continue;
            }
            out.push(MountedSetDisk {
                mount_root: format!("/mnt/{node_id}/disk-{slot}"),
                disk: (**disk).clone(),
            });
        }
    }
    out
}

fn erasure_metadata_paths_for_object(
    local_root: &str,
    online_disks: &[MountedSetDisk],
    bucket: &str,
    object: &str,
) -> Vec<String> {
    let mut paths = Vec::with_capacity(online_disks.len().saturating_add(1));
    paths.push(format!("{local_root}/{bucket}/{object}/xl.meta"));
    for mounted in online_disks {
        let candidate = format!("{}/{bucket}/{object}/xl.meta", mounted.mount_root);
        if !paths.contains(&candidate) {
            paths.push(candidate);
        }
    }
    paths
}

fn orphan_observed_past_grace_across_roots(
    old_cache: &SimBucketUsageCache,
    candidate_paths: &[String],
    now_secs: u64,
    grace_secs: u64,
) -> bool {
    candidate_paths.iter().any(|path| {
        old_cache.orphan_erasure_objects.contains_key(path)
            || old_cache
                .failed_objects
                .get(path)
                .is_some_and(|&first_seen| now_secs.saturating_sub(first_seen) >= grace_secs)
    })
}

/// Mirrors `FolderScanner::classify_missing_erasure_metadata`
/// (`crates/scanner/src/scanner_folder.rs:2236-2351`).
#[allow(clippy::too_many_arguments)]
async fn classify_missing_erasure_metadata(
    local: &MountedSetDisk,
    local_is_local_fs: bool,
    online_disks: &[MountedSetDisk],
    set_drive_count: Option<usize>,
    is_erasure_mode: bool,
    old_cache: &SimBucketUsageCache,
    object_mtimes_secs: &BTreeMap<String, u64>,
    bucket: &str,
    object: &str,
    now_secs: u64,
    mode: OrphanScanProtocolMode,
) -> Result<MissingErasureMetadataDisposition, String> {
    if mode == OrphanScanProtocolMode::Pre10816NoOrphanClassification {
        return Ok(MissingErasureMetadataDisposition::RepairableDebt);
    }
    if bucket.is_empty() || object.is_empty() {
        return Ok(MissingErasureMetadataDisposition::RepairableDebt);
    }

    let candidate_paths =
        erasure_metadata_paths_for_object(&local.mount_root, online_disks, bucket, object);

    // 1. Verify full configured set membership (`scanner_folder.rs:2257-2290`).
    let peers: Vec<MountedSetDisk> = match set_drive_count {
        Some(1) => Vec::new(),
        Some(expected) if expected > 1 => {
            if mode != OrphanScanProtocolMode::MutantSkipSetDriveCountOfflineGuard
                && online_disks.len() != expected
            {
                return Ok(MissingErasureMetadataDisposition::RepairableDebt);
            }
            let peers: Vec<MountedSetDisk> = online_disks
                .iter()
                .filter(|d| d.mount_root != local.mount_root)
                .cloned()
                .collect();
            if mode != OrphanScanProtocolMode::MutantSkipSetDriveCountOfflineGuard
                && peers.len().saturating_add(1) != expected
            {
                return Ok(MissingErasureMetadataDisposition::RepairableDebt);
            }
            peers
        }
        Some(_) => return Ok(MissingErasureMetadataDisposition::RepairableDebt),
        None => {
            if !is_erasure_mode
                && (online_disks.is_empty()
                    || (online_disks.len() == 1 && online_disks[0].mount_root == local.mount_root))
            {
                Vec::new()
            } else {
                return Ok(MissingErasureMetadataDisposition::RepairableDebt);
            }
        }
    };

    // 2. Guard against transient in-flight `rename_data_inner` windows (`< 30s`).
    let obj_key = format!("{bucket}/{object}");
    let past_inflight_grace = if local_is_local_fs {
        object_mtimes_secs.get(&obj_key).is_some_and(|&mtime| {
            now_secs.saturating_sub(mtime) >= ORPHAN_INFLIGHT_RENAME_GRACE_SECS
        })
    } else {
        orphan_observed_past_grace_across_roots(
            old_cache,
            &candidate_paths,
            now_secs,
            ORPHAN_INFLIGHT_RENAME_GRACE_SECS,
        )
    };
    if !past_inflight_grace {
        return Ok(MissingErasureMetadataDisposition::RepairableDebt);
    }

    // 3. Unanimously verify EVERY peer drive in the set also reports `NotFound` for `xl.meta`.
    //    If even ONE peer (`1/N < read_quorum`) holds `xl.meta` or fails I/O, fail closed to `RepairableDebt`!
    let meta_path = format!("{bucket}/{object}/xl.meta");
    for peer in &peers {
        match peer.disk.read_file(&meta_path).await {
            Err(DiskError::NotFound(_)) => continue,
            Ok(_) | Err(_) => return Ok(MissingErasureMetadataDisposition::RepairableDebt),
        }
    }

    // 4. Re-check local `xl.meta` after grace window and peer probes (TOCTOU guard).
    match local.disk.read_file(&meta_path).await {
        Err(DiskError::NotFound(_)) => {
            Ok(MissingErasureMetadataDisposition::ProvenUnhealableOrphan)
        }
        Ok(_) | Err(_) => Ok(MissingErasureMetadataDisposition::RepairableDebt),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum LocalDiskObjectEntry {
    HasXlMeta,
    PartWithoutXlMeta,
}

/// Enumerate object folders strictly on `local_disk` (mirroring per-disk `FolderScanner`,
/// never an omniscient cluster-wide union).
fn enumerate_local_disk_bucket_objects(
    local_disk: &SimDiskIo,
    bucket: &str,
) -> BTreeMap<String, LocalDiskObjectEntry> {
    let prefix_with_slash = format!("{bucket}/");
    let mut entries: BTreeMap<String, LocalDiskObjectEntry> = BTreeMap::new();
    for path in local_disk.all_files() {
        let Some(rest) = path.strip_prefix(&prefix_with_slash) else {
            continue;
        };
        if let Some(key) = rest.strip_suffix("/xl.meta")
            && !key.is_empty()
        {
            entries.insert(key.to_string(), LocalDiskObjectEntry::HasXlMeta);
        } else if let Some(before_part) = rest.strip_suffix("/part.1")
            && let Some((key, ver_uuid)) = before_part.rsplit_once('/')
            && !key.is_empty()
            && !ver_uuid.is_empty()
        {
            entries
                .entry(key.to_string())
                .or_insert(LocalDiskObjectEntry::PartWithoutXlMeta);
        }
    }
    entries
}

fn top_prefix_of(key: &str) -> String {
    key.split_once('/')
        .map(|(p, _)| p.to_string())
        .unwrap_or_else(|| key.to_string())
}

#[derive(Clone, Debug)]
struct FolderScanOutcome {
    cache: SimBucketUsageCache,
    healed_drives_total: usize,
    paused_at_budget: bool,
}

/// Execute one per-disk `FolderScanner` quantum on `local` with real `failed_objects`,
/// `failed_by_age`, `pending_heals`, `orphan_erasure_objects`, and `resume_frontier`
/// reconciliation (`scanner_folder.rs:1413-1438, 2236-2405`).
#[allow(clippy::too_many_arguments)]
async fn run_per_disk_folder_scan_quantum(
    cluster: &SimCluster,
    coord_node: &str,
    local: &MountedSetDisk,
    online_disks: &[MountedSetDisk],
    set_drive_count: Option<usize>,
    is_erasure_mode: bool,
    old_cache: SimBucketUsageCache,
    object_mtimes_secs: &BTreeMap<String, u64>,
    now_secs: u64,
    max_objects_budget: Option<usize>,
    mode: OrphanScanProtocolMode,
) -> Result<FolderScanOutcome, String> {
    let bucket = old_cache.bucket.clone();
    let resume_frontier_on_entry = old_cache.resume_frontier.clone();

    let mut new_cache = old_cache.clone();
    new_cache.next_cycle = old_cache.next_cycle + 1;
    new_cache.snapshot_complete = false;

    // Prune `failed_objects` entries older than 24h (`FAILED_OBJECT_TTL_SECS`) via `failed_by_age`.
    let mut failed_by_age: BTreeSet<(u64, String)> = new_cache
        .failed_objects
        .iter()
        .map(|(p, &ts)| (ts, p.clone()))
        .collect();
    let mut failed_object_paths_seen = BTreeSet::new();
    let mut resolved_failed_object_paths = BTreeSet::new();
    let mut orphan_erasure_paths_seen = BTreeSet::new();

    while failed_by_age
        .first()
        .is_some_and(|(ts, _)| now_secs.saturating_sub(*ts) >= FAILED_OBJECT_TTL_SECS)
    {
        if let Some((_, expired_path)) = failed_by_age.pop_first() {
            new_cache.failed_objects.remove(&expired_path);
        }
    }

    if resume_frontier_on_entry.is_none() {
        new_cache.prefix_summaries.clear();
    }

    let local_objects = enumerate_local_disk_bucket_objects(&local.disk, &bucket);
    let mut by_prefix: BTreeMap<String, Vec<(String, LocalDiskObjectEntry)>> = BTreeMap::new();
    for (key, entry) in local_objects {
        by_prefix
            .entry(top_prefix_of(&key))
            .or_default()
            .push((key, entry));
    }

    let mut objects_visited_this_turn = 0usize;
    let mut healed_drives_total = 0usize;
    let mut paused_at_budget = false;
    let mut last_completed_prefix: Option<String> = None;

    for (prefix, items) in by_prefix {
        if resume_frontier_on_entry
            .as_deref()
            .is_some_and(|frontier| prefix.as_str() <= frontier)
        {
            let prefix_tag = format!("/{bucket}/{prefix}/");
            let subtree_has_failure = new_cache
                .failed_objects
                .keys()
                .any(|p| p.contains(&prefix_tag));
            if !subtree_has_failure && new_cache.prefix_summaries.contains_key(&prefix) {
                continue;
            }
        }

        if max_objects_budget.is_some_and(|limit| objects_visited_this_turn >= limit) {
            paused_at_budget = true;
            break;
        }

        let mut summary = PrefixUsageSummary::default();
        for (key, kind) in items {
            objects_visited_this_turn += 1;
            let local_meta_path = format!("{}/{bucket}/{key}/xl.meta", local.mount_root);

            match kind {
                LocalDiskObjectEntry::HasXlMeta => {
                    if new_cache.failed_objects.contains_key(&local_meta_path) {
                        resolved_failed_object_paths.insert(local_meta_path.clone());
                    }
                    failed_object_paths_seen.remove(&local_meta_path);

                    if is_erasure_mode
                        && online_disks.len() >= cluster.topology.read_quorum
                        && let Ok(healed) = cluster
                            .scrub_and_heal_object(coord_node, &bucket, &key)
                            .await
                    {
                        healed_drives_total += healed;
                    }

                    match cluster
                        .inspect_object_state(coord_node, &bucket, &key)
                        .await
                    {
                        Ok(Some(meta)) => {
                            if !meta.is_delete_marker {
                                summary.objects += 1;
                                summary.bytes += meta.orig_len as u64;
                            }
                        }
                        Ok(None) | Err(_) => {
                            summary.failed_objects += 1;
                            new_cache
                                .failed_objects
                                .insert(local_meta_path.clone(), now_secs);
                            failed_by_age.insert((now_secs, local_meta_path.clone()));
                            failed_object_paths_seen.insert(local_meta_path);
                        }
                    }
                }
                LocalDiskObjectEntry::PartWithoutXlMeta => {
                    let disposition = classify_missing_erasure_metadata(
                        local,
                        true,
                        online_disks,
                        set_drive_count,
                        is_erasure_mode,
                        &old_cache,
                        object_mtimes_secs,
                        &bucket,
                        &key,
                        now_secs,
                        mode,
                    )
                    .await?;

                    match disposition {
                        MissingErasureMetadataDisposition::ProvenUnhealableOrphan => {
                            // Mirrors `record_unhealable_orphan_erasure_data` (`scanner_folder.rs:2353-2405`):
                            // NEVER deletes `<bucket>/<key>/<uuid>/part.1` from disk!
                            let metadata_paths = if mode
                                == OrphanScanProtocolMode::MutantLocalRootOnlyDebtClearOnCrossDiskResume
                            {
                                vec![local_meta_path.clone()]
                            } else {
                                erasure_metadata_paths_for_object(
                                    &local.mount_root,
                                    online_disks,
                                    &bucket,
                                    &key,
                                )
                            };
                            for path in &metadata_paths {
                                if let Some(prev_ts) = new_cache.failed_objects.remove(path) {
                                    failed_by_age.remove(&(prev_ts, path.clone()));
                                }
                                failed_object_paths_seen.remove(path);
                                resolved_failed_object_paths.insert(path.clone());
                            }
                            new_cache
                                .pending_heals
                                .retain(|h| !(h.bucket == bucket && h.object == key));
                            for path in &metadata_paths {
                                if path != &local_meta_path {
                                    new_cache.orphan_erasure_objects.remove(path);
                                }
                            }
                            new_cache
                                .orphan_erasure_objects
                                .insert(local_meta_path.clone(), now_secs);
                            orphan_erasure_paths_seen.insert(local_meta_path);
                        }
                        MissingErasureMetadataDisposition::RepairableDebt => {
                            let mut healed_into_live = false;
                            if (is_erasure_mode || online_disks.len() > 1)
                                && online_disks.len() >= cluster.topology.read_quorum
                                && let Ok(healed) = cluster
                                    .scrub_and_heal_object(coord_node, &bucket, &key)
                                    .await
                                && healed > 0
                                && local
                                    .disk
                                    .read_file(&format!("{bucket}/{key}/xl.meta"))
                                    .await
                                    .is_ok()
                                && let Ok(Some(meta)) = cluster
                                    .inspect_object_state(coord_node, &bucket, &key)
                                    .await
                            {
                                healed_drives_total += healed;
                                if !meta.is_delete_marker {
                                    summary.objects += 1;
                                    summary.bytes += meta.orig_len as u64;
                                }
                                if new_cache.failed_objects.contains_key(&local_meta_path) {
                                    resolved_failed_object_paths.insert(local_meta_path.clone());
                                }
                                healed_into_live = true;
                            }

                            if !healed_into_live {
                                summary.failed_objects += 1;
                                new_cache
                                    .failed_objects
                                    .insert(local_meta_path.clone(), now_secs);
                                failed_by_age.insert((now_secs, local_meta_path.clone()));
                                failed_object_paths_seen.insert(local_meta_path);
                                if !new_cache
                                    .pending_heals
                                    .iter()
                                    .any(|h| h.bucket == bucket && h.object == key)
                                {
                                    new_cache.pending_heals.push(SimPendingScannerHeal {
                                        bucket: bucket.clone(),
                                        object: key.clone(),
                                        first_seen: now_secs,
                                        attempts: 1,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }

        new_cache.prefix_summaries.insert(prefix.clone(), summary);
        last_completed_prefix = Some(prefix);
    }

    if paused_at_budget {
        new_cache.resume_frontier = last_completed_prefix.or(resume_frontier_on_entry);
        new_cache.snapshot_complete = false;
        return Ok(FolderScanOutcome {
            cache: new_cache,
            healed_drives_total,
            paused_at_budget: true,
        });
    }

    // Reached EOF: run `reconcile_failed_objects_after_full_scan` (`scanner_folder.rs:1413-1438`).
    new_cache
        .failed_objects
        .retain(|path, _| !resolved_failed_object_paths.contains(path));
    if resume_frontier_on_entry.is_none() {
        new_cache
            .failed_objects
            .retain(|path, _| failed_object_paths_seen.contains(path));
        new_cache
            .orphan_erasure_objects
            .retain(|path, _| orphan_erasure_paths_seen.contains(path));
    }
    new_cache.resume_frontier = None;

    let has_unresolved = new_cache
        .prefix_summaries
        .values()
        .any(|s| s.failed_objects > 0)
        || !new_cache.failed_objects.is_empty();
    new_cache.snapshot_complete = !has_unresolved;

    Ok(FolderScanOutcome {
        cache: new_cache,
        healed_drives_total,
        paused_at_budget: false,
    })
}

async fn plant_orphan_part1_all_drives(
    cluster: &SimCluster,
    object_mtimes_secs: &mut BTreeMap<String, u64>,
    bucket: &str,
    key: &str,
    orphan_uuid: &str,
    payload: &[u8],
    mtime_secs: u64,
) -> Result<(), String> {
    let ver_dir = format!("{bucket}/{key}/{orphan_uuid}");
    let part_path = format!("{ver_dir}/part.1");
    for env in cluster.nodes.values() {
        for disk in &env.disks {
            disk.create_dir_all(&ver_dir)
                .await
                .map_err(|e| format!("create orphan dir {ver_dir}: {e}"))?;
            disk.write_file(&part_path, Bytes::copy_from_slice(payload))
                .await
                .map_err(|e| format!("write orphan part {part_path}: {e}"))?;
            disk.fsync_file(&part_path)
                .await
                .map_err(|e| format!("fsync orphan part {part_path}: {e}"))?;
            fsync_dir_chain(disk, &ver_dir)
                .await
                .map_err(|e| format!("fsync orphan dir {ver_dir}: {e}"))?;
        }
    }
    object_mtimes_secs.insert(format!("{bucket}/{key}"), mtime_secs);
    Ok(())
}

fn count_surviving_orphan_part1_files(
    cluster: &SimCluster,
    bucket: &str,
    orphan_entries: &[(String, String)],
) -> usize {
    let mut count = 0usize;
    for env in cluster.nodes.values() {
        for disk in &env.disks {
            for (key, uuid) in orphan_entries {
                let path = format!("{bucket}/{key}/{uuid}/part.1");
                if disk.read_durable_file_sync(&path).is_some() {
                    count += 1;
                }
            }
        }
    }
    count
}

struct OrphanSubcaseReport {
    cycle1_fresh_debt: usize,
    pre10816_aged_debt: usize,
    cross_disk_mutant_deadlocked: bool,
    offline_drive_fail_closed: bool,
    none_set_width_fail_closed: bool,
    offline_mutant_misclassified: bool,
    subquorum_xlmeta_fail_closed_and_intact: bool,
    remote_cross_root_grace_ok: bool,
    certified_cache: SimBucketUsageCache,
    healed_drives_total: usize,
    orphan_part1_preserved_count: usize,
    expected_orphan_part1_count: usize,
    post_reboot_live_reads_ok: bool,
    expected_bytes: u64,
    ops: u64,
}

async fn run_wide_orphan_subcase(
    topology: TopologySpec,
    seed: u64,
    label: &str,
) -> Result<OrphanSubcaseReport, String> {
    let clock = SimClock::new().with_auto_advance(true);
    let hdd_perf = DiskPerfConfig::hdd_default();
    let cluster = SimCluster::new_with_shared_clock(
        topology,
        seed,
        clock.clone(),
        ClusterSimConfig {
            auto_advance_clock: true,
            disk_perf: Some(hdd_perf),
            buggify_prob: 0.0,
        },
    );
    let rng = SimRng::from_seed(seed).fork(&format!("orphan-{label}"));
    let nodes = cluster.topology.node_ids();
    let coord = &nodes[0];
    let bucket = "wide-ns";

    let mut expected_manifest: BTreeMap<String, (String, usize)> = BTreeMap::new();
    let mut object_mtimes_secs: BTreeMap<String, u64> = BTreeMap::new();
    let mut ops = 0u64;
    let t0_secs = 10_000u64;

    // 1. Seed a wide multi-prefix namespace (6 top prefixes x 4 sub-keys = 24 objects).
    for p_idx in 0..6usize {
        for o_idx in 0..4usize {
            let key = format!("p{p_idx}/sub-{o_idx}/obj-{p_idx}-{o_idx}");
            let payload = make_object_payload(&rng, 768 + p_idx * 97 + o_idx * 31);
            let sha = sha256_hex(&payload);
            cluster
                .put_object(coord, bucket, &key, &payload, PutConditions::default())
                .await
                .map_err(|e| format!("put {key}: {e}"))?;
            expected_manifest.insert(key.clone(), (sha, payload.len()));
            object_mtimes_secs.insert(format!("{bucket}/{key}"), t0_secs);
            ops += 1;
        }
    }

    // 2. Plant 6 unhealable orphan UUID `part.1` directories lacking `xl.meta` on ALL drives,
    //    with fresh mtime (`t0_secs + 5`), inside the 30s `ORPHAN_INFLIGHT_RENAME_GRACE` window.
    let mut orphan_entries = Vec::new();
    for p_idx in 0..6usize {
        let orphan_key = format!("p{p_idx}/orphan-dir/orph-{p_idx}");
        let orphan_uuid = format!("00000000-0000-4000-8000-0000000000{p_idx:02}");
        plant_orphan_part1_all_drives(
            &cluster,
            &mut object_mtimes_secs,
            bucket,
            &orphan_key,
            &orphan_uuid,
            b"uncommitted-orphan-part-1-residue",
            t0_secs + 5,
        )
        .await?;
        orphan_entries.push((orphan_key, orphan_uuid));
        ops += 1;
    }

    // 3. On multi-drive erasure topologies, remove `xl.meta` on ONLY a single drive for two keys
    //    so repairable missing `xl.meta` triggers heal.
    let is_multi_drive_ec = topology.total_drives > 1 && topology.parity_shards >= 1;
    let repair_targets = [("p2/sub-1/obj-2-1", false), ("p4/sub-2/obj-4-2", true)];
    let last_node = nodes[nodes.len() - 1].clone();
    if is_multi_drive_ec {
        let peer_victim = &cluster.nodes[&last_node].disks[topology.drives_per_node - 1];
        for (target_key, also_remove_part) in repair_targets {
            let meta_path = format!("{bucket}/{target_key}/xl.meta");
            peer_victim
                .remove_file(&meta_path)
                .await
                .map_err(|e| format!("remove {meta_path}: {e}"))?;
            if also_remove_part {
                let head = cluster
                    .head_object(coord, bucket, target_key)
                    .await
                    .map_err(|e| format!("head {target_key}: {e}"))?;
                let part_path = format!("{bucket}/{target_key}/{}/part.1", head.version_id);
                peer_victim
                    .remove_file(&part_path)
                    .await
                    .map_err(|e| format!("remove {part_path}: {e}"))?;
            }
            fsync_dir_chain(peer_victim, &format!("{bucket}/{target_key}"))
                .await
                .map_err(|e| format!("fsync damaged dir {target_key}: {e}"))?;
        }
    }

    let all_mounted = collect_mounted_set_disks(&cluster, true);
    let disk0 = all_mounted[0].clone();
    let disk1 = if all_mounted.len() > 1 {
        all_mounted[1].clone()
    } else {
        all_mounted[0].clone()
    };
    let expected_set_width = Some(topology.total_drives);

    // 4. Cycle 1 at `t = t0 + 15s` (`age = 10s < 30s` grace) on Disk 0:
    //    All 6 fresh orphans MUST remain `RepairableDebt` (`failed_objects` populated with
    //    Disk 0 mount-root keys + `pending_heals` populated; `snapshot_complete == false`),
    //    while single-drive missing `xl.meta` on live objects heals cleanly!
    let t_cycle1 = t0_secs + 15;
    let online_disks = collect_mounted_set_disks(&cluster, false);
    let cycle1 = run_per_disk_folder_scan_quantum(
        &cluster,
        coord,
        &disk0,
        &online_disks,
        expected_set_width,
        true,
        SimBucketUsageCache::for_bucket(bucket),
        &object_mtimes_secs,
        t_cycle1,
        None,
        OrphanScanProtocolMode::Patched10816,
    )
    .await?;
    let cycle1_fresh_debt = cycle1.cache.failed_objects.len();
    let mut healed_drives_total = cycle1.healed_drives_total;

    // 5. Advance virtual time past the 30s in-flight rename grace window (`t_aged = t0 + 90s`).
    let t_aged = t0_secs + 90;

    // 5a. Check remote/cross-root grace helper (`orphan_observed_past_grace_across_roots`):
    //     Disk 1 checking `p0/orphan-dir/orph-0` against Cycle 1's Disk 0 `failed_objects` timestamp.
    let candidate_paths_orph0 = erasure_metadata_paths_for_object(
        &disk1.mount_root,
        &online_disks,
        bucket,
        "p0/orphan-dir/orph-0",
    );
    let remote_before_30s = orphan_observed_past_grace_across_roots(
        &cycle1.cache,
        &candidate_paths_orph0,
        t_cycle1 + 10,
        ORPHAN_INFLIGHT_RENAME_GRACE_SECS,
    );
    let remote_after_30s = orphan_observed_past_grace_across_roots(
        &cycle1.cache,
        &candidate_paths_orph0,
        t_cycle1 + 35,
        ORPHAN_INFLIGHT_RENAME_GRACE_SECS,
    );
    let remote_cross_root_grace_ok = !remote_before_30s && remote_after_30s;

    // 5b. Fail-closed `set_drive_count` guards & `< read_quorum` (`1/N` `xl.meta`) safety check:
    let mut offline_drive_fail_closed = true;
    let mut none_set_width_fail_closed = true;
    let mut offline_mutant_misclassified = true;
    let mut subquorum_xlmeta_fail_closed_and_intact = true;

    // `set_drive_count == None` in erasure mode MUST fail closed even on `1x1` and multi-drive!
    let none_width_disp = classify_missing_erasure_metadata(
        &disk0,
        true,
        &online_disks,
        None,
        true,
        &cycle1.cache,
        &object_mtimes_secs,
        bucket,
        "p0/orphan-dir/orph-0",
        t_aged,
        OrphanScanProtocolMode::Patched10816,
    )
    .await?;
    if none_width_disp != MissingErasureMetadataDisposition::RepairableDebt {
        none_set_width_fail_closed = false;
    }

    if is_multi_drive_ec {
        // Take the last peer drive offline (`online_disks.len() == total_drives - 1 < expected`):
        let last_mounted = &all_mounted[all_mounted.len() - 1];
        last_mounted.disk.set_offline(true);
        let degraded_online = collect_mounted_set_disks(&cluster, false);

        let degraded_patched = classify_missing_erasure_metadata(
            &disk0,
            true,
            &degraded_online,
            expected_set_width,
            true,
            &cycle1.cache,
            &object_mtimes_secs,
            bucket,
            "p0/orphan-dir/orph-0",
            t_aged,
            OrphanScanProtocolMode::Patched10816,
        )
        .await?;
        let degraded_mutant = classify_missing_erasure_metadata(
            &disk0,
            true,
            &degraded_online,
            expected_set_width,
            true,
            &cycle1.cache,
            &object_mtimes_secs,
            bucket,
            "p0/orphan-dir/orph-0",
            t_aged,
            OrphanScanProtocolMode::MutantSkipSetDriveCountOfflineGuard,
        )
        .await?;
        offline_drive_fail_closed =
            degraded_patched == MissingErasureMetadataDisposition::RepairableDebt;
        offline_mutant_misclassified =
            degraded_mutant == MissingErasureMetadataDisposition::ProvenUnhealableOrphan;
        last_mounted.disk.set_offline(false);

        // Plant a sub-quorum (`1/N < read_quorum`) object where ALL drives hold `part.1`
        // and ONLY 1 peer drive (`last_mounted`) holds `xl.meta`!
        let subq_key = "p5/subquorum/only-one-xlmeta";
        let subq_uuid = "00000000-0000-4000-8000-000000000099";
        plant_orphan_part1_all_drives(
            &cluster,
            &mut object_mtimes_secs,
            bucket,
            subq_key,
            subq_uuid,
            b"subquorum-surviving-payload",
            t0_secs,
        )
        .await?;
        let sample_meta = disk0
            .disk
            .read_file(&format!("{bucket}/p0/sub-0/obj-0-0/xl.meta"))
            .await
            .map_err(|e| format!("read sample xl.meta: {e}"))?;
        let subq_meta_path = format!("{bucket}/{subq_key}/xl.meta");
        last_mounted
            .disk
            .write_file(&subq_meta_path, sample_meta)
            .await
            .map_err(|e| format!("write 1/N subquorum xl.meta: {e}"))?;
        last_mounted
            .disk
            .fsync_file(&subq_meta_path)
            .await
            .map_err(|e| format!("fsync 1/N subquorum xl.meta: {e}"))?;
        fsync_dir_chain(&last_mounted.disk, &format!("{bucket}/{subq_key}"))
            .await
            .map_err(|e| format!("fsync subquorum dir: {e}"))?;

        let subq_scan = run_per_disk_folder_scan_quantum(
            &cluster,
            coord,
            &disk0,
            &online_disks,
            expected_set_width,
            true,
            SimBucketUsageCache::for_bucket(bucket),
            &object_mtimes_secs,
            t_aged,
            None,
            OrphanScanProtocolMode::Patched10816,
        )
        .await?;
        let subq_marked_orphan = subq_scan
            .cache
            .orphan_erasure_objects
            .keys()
            .any(|p| p.contains(subq_key));
        let subq_marked_debt = subq_scan
            .cache
            .failed_objects
            .keys()
            .any(|p| p.contains(subq_key));
        let subq_part1_count = count_surviving_orphan_part1_files(
            &cluster,
            bucket,
            &[(subq_key.to_string(), subq_uuid.to_string())],
        );
        let subq_meta_intact = last_mounted
            .disk
            .read_durable_file_sync(&subq_meta_path)
            .is_some();
        subquorum_xlmeta_fail_closed_and_intact = !subq_marked_orphan
            && subq_marked_debt
            && !subq_scan.cache.snapshot_complete
            && subq_part1_count == topology.total_drives
            && subq_meta_intact;

        // Clean up the dedicated sub-quorum probe fixture before running the wide-namespace
        // cross-disk resumed certification pass.
        for mounted in &all_mounted {
            mounted
                .disk
                .remove_dir_all(&format!("{bucket}/p5/subquorum"))
                .await
                .map_err(|e| format!("cleanup subquorum probe dir: {e}"))?;
            fsync_dir_chain(&mounted.disk, &format!("{bucket}/p5"))
                .await
                .map_err(|e| format!("fsync cleanup subquorum dir: {e}"))?;
        }
    }

    // 6. Negative Control 1 (`Pre10816NoOrphanClassification`): even after aging past 30s,
    //    pre-#10816 leaves all 6 orphans stuck in `failed_objects` (`snapshot_complete == false`).
    let pre10816_aged = run_per_disk_folder_scan_quantum(
        &cluster,
        coord,
        &disk1,
        &online_disks,
        expected_set_width,
        true,
        cycle1.cache.clone(),
        &object_mtimes_secs,
        t_aged,
        None,
        OrphanScanProtocolMode::Pre10816NoOrphanClassification,
    )
    .await?;
    let pre10816_aged_debt = if !pre10816_aged.cache.snapshot_complete {
        pre10816_aged.cache.failed_objects.len()
    } else {
        0
    };

    // 7. Cycle 2 Turn A switches from Disk 0 -> Disk 1 (on multi-drive; or resumes on Disk 0 on 1x1)
    //    and stops at `max_objects_budget = Some(10)` (after `p0` and `p1`), persisting a real
    //    `resume_frontier` while `p2..p5`'s Disk 0 keys remain in `failed_objects`!
    let turn_2a = run_per_disk_folder_scan_quantum(
        &cluster,
        coord,
        &disk1,
        &online_disks,
        expected_set_width,
        true,
        cycle1.cache.clone(),
        &object_mtimes_secs,
        t_aged,
        Some(10),
        OrphanScanProtocolMode::Patched10816,
    )
    .await?;
    if !turn_2a.paused_at_budget || turn_2a.cache.resume_frontier.is_none() {
        return Err("Turn 2A failed to establish a mid-bucket resume_frontier".to_string());
    }
    healed_drives_total += turn_2a.healed_drives_total;

    // 7a. Negative Control 2 (`MutantLocalRootOnlyDebtClearOnCrossDiskResume`): on multi-drive
    //     sets where `disk1.mount_root != disk0.mount_root`, resuming Turn 2B from `resume_frontier`
    //     causes `reconcile_failed_objects_after_full_scan` to return early; clearing only `disk1`'s
    //     path leaves `disk0`'s `p2..p5` keys stranded in `failed_objects` (24h deadlock)!
    let cross_disk_mutant_deadlocked = if all_mounted.len() > 1 {
        let mut turn_2a_mutant = run_per_disk_folder_scan_quantum(
            &cluster,
            coord,
            &disk1,
            &online_disks,
            expected_set_width,
            true,
            cycle1.cache.clone(),
            &object_mtimes_secs,
            t_aged,
            Some(10),
            OrphanScanProtocolMode::MutantLocalRootOnlyDebtClearOnCrossDiskResume,
        )
        .await?;
        let turn_2b_mutant = run_per_disk_folder_scan_quantum(
            &cluster,
            coord,
            &disk1,
            &online_disks,
            expected_set_width,
            true,
            std::mem::take(&mut turn_2a_mutant.cache),
            &object_mtimes_secs,
            t_aged + 5,
            None,
            OrphanScanProtocolMode::MutantLocalRootOnlyDebtClearOnCrossDiskResume,
        )
        .await?;
        !turn_2b_mutant.cache.snapshot_complete && turn_2b_mutant.cache.failed_objects.len() == 6
    } else {
        true
    };

    // 7b. Patched `#10816` Turn 2B resumes from `turn_2a.cache.resume_frontier` on Disk 1,
    //     clears ALL member disk roots (`Disk 0` + `Disk 1`) from `failed_objects` and
    //     `pending_heals`, records all 6 in `orphan_erasure_objects`, and certifies cleanly!
    let turn_2b = run_per_disk_folder_scan_quantum(
        &cluster,
        coord,
        &disk1,
        &online_disks,
        expected_set_width,
        true,
        turn_2a.cache,
        &object_mtimes_secs,
        t_aged + 5,
        None,
        OrphanScanProtocolMode::Patched10816,
    )
    .await?;
    healed_drives_total += turn_2b.healed_drives_total;

    // 8. Crash and reboot every drive, then verify:
    //    - all 24 live objects read back with exact SHA-256,
    //    - repaired single-drive missing `xl.meta` victims have durable `xl.meta` restored on disk,
    //    - ALL `6 * total_drives` orphan `part.1` files remain 100% PRESERVED on disk (zero deletion!).
    for env in cluster.nodes.values() {
        for disk in &env.disks {
            disk.crash_and_reboot();
        }
    }

    let mut post_reboot_live_reads_ok = true;
    for (k, (expected_sha, _)) in &expected_manifest {
        match cluster.get_object(coord, bucket, k).await {
            Ok(got) if &got.payload_sha256 == expected_sha => {}
            _ => post_reboot_live_reads_ok = false,
        }
        ops += 1;
    }

    if is_multi_drive_ec {
        let peer_victim = &cluster.nodes[&last_node].disks[topology.drives_per_node - 1];
        for (target_key, _) in repair_targets {
            if peer_victim
                .read_durable_file_sync(&format!("{bucket}/{target_key}/xl.meta"))
                .is_none()
            {
                post_reboot_live_reads_ok = false;
            }
        }
    }

    let expected_orphan_part1_count = orphan_entries.len() * topology.total_drives;
    let orphan_part1_preserved_count =
        count_surviving_orphan_part1_files(&cluster, bucket, &orphan_entries);
    let expected_bytes: u64 = expected_manifest.values().map(|(_, len)| *len as u64).sum();

    Ok(OrphanSubcaseReport {
        cycle1_fresh_debt,
        pre10816_aged_debt,
        cross_disk_mutant_deadlocked,
        offline_drive_fail_closed,
        none_set_width_fail_closed,
        offline_mutant_misclassified,
        subquorum_xlmeta_fail_closed_and_intact,
        remote_cross_root_grace_ok,
        certified_cache: turn_2b.cache,
        healed_drives_total,
        orphan_part1_preserved_count,
        expected_orphan_part1_count,
        post_reboot_live_reads_ok,
        expected_bytes,
        ops,
    })
}

pub const SCENARIO_2_ALWAYS_PROBES: [&str; 6] = [
    "scanner_10746.1x1_orphan_part1_certifies_zero_debt_preserving_payload",
    "scanner_10746.multidrive_all_replica_orphan_part1_zero_debt_preserving_payload",
    "scanner_10746.set_drive_count_offline_and_subquorum_xlmeta_fail_closed",
    "scanner_10746.inflight_rename_grace_30s_and_cross_disk_resumed_debt_clear",
    "scanner_10746.single_drive_missing_xlmeta_triggers_heal",
    "scanner_10746.wide_namespace_certified_exact_counts",
];

pub const SCENARIO_2_REACHABLE_PROBES: [&str; 2] = [
    "scanner_10746.cross_disk_resumed_peer_debt_cleared",
    "scanner_10746.subquorum_xlmeta_preserved_without_part1_deletion",
];

/// Entrypoint for `ScenarioKind::ScannerOrphanPayloadMissingXlmeta` (`rustfs/rustfs#10746`, `#10816`).
pub async fn run_scanner_orphan_payload_missing_xlmeta_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    for probe_id in SCENARIO_2_ALWAYS_PROBES {
        probes.register_must_hit(probe_id, AssertionKind::Always);
    }
    for probe_id in SCENARIO_2_REACHABLE_PROBES {
        probes.register_must_hit(probe_id, AssertionKind::Reachable);
    }

    let mut total_ops = 0u64;

    // 1. Always verify `1x1` (`set_drive_count = Some(1)`) wide namespace + unhealable orphan `part.1`.
    let single_topo = if topology.total_drives == 1 {
        topology
    } else {
        TopologyKind::OneByOne.spec()
    };
    let rep_1x1 = match run_wide_orphan_subcase(single_topo, seed ^ 0x1074_6001, "1x1").await {
        Ok(v) => v,
        Err(err) => {
            oracle.record_violation("scanner_10746_1x1_orphan", "1x1", err);
            return total_ops;
        }
    };
    total_ops += rep_1x1.ops;

    let one_by_one_ok = rep_1x1.cycle1_fresh_debt == 6
        && rep_1x1.pre10816_aged_debt == 6
        && rep_1x1.certified_cache.snapshot_complete
        && rep_1x1.certified_cache.failed_objects.is_empty()
        && rep_1x1.certified_cache.pending_heals.is_empty()
        && rep_1x1.certified_cache.orphan_erasure_objects.len() == 6
        && rep_1x1.orphan_part1_preserved_count == rep_1x1.expected_orphan_part1_count
        && rep_1x1.post_reboot_live_reads_ok;
    probes.always(
        "scanner_10746.1x1_orphan_part1_certifies_zero_debt_preserving_payload",
        one_by_one_ok,
        json!({
            "cycle1_fresh_debt": rep_1x1.cycle1_fresh_debt,
            "pre10816_aged_debt": rep_1x1.pre10816_aged_debt,
            "certified_failed_objects": rep_1x1.certified_cache.failed_objects.len(),
            "orphan_erasure_objects": rep_1x1.certified_cache.orphan_erasure_objects.len(),
            "orphan_part1_preserved": rep_1x1.orphan_part1_preserved_count,
        }),
    );
    if !one_by_one_ok {
        oracle.record_violation(
            "scanner_10746_1x1_certification",
            "1x1",
            format!(
                "1x1 orphan part.1 certification or non-destructive preservation failed: fresh_debt={}, pre10816={}, complete={}, failed={}, orphans={}, preserved={}/{}",
                rep_1x1.cycle1_fresh_debt,
                rep_1x1.pre10816_aged_debt,
                rep_1x1.certified_cache.snapshot_complete,
                rep_1x1.certified_cache.failed_objects.len(),
                rep_1x1.certified_cache.orphan_erasure_objects.len(),
                rep_1x1.orphan_part1_preserved_count,
                rep_1x1.expected_orphan_part1_count,
            ),
        );
    }

    // 2. Always verify multi-drive erasure topology (passed topology when multi-drive, or `3x2` fallback on `1x1`).
    let multi_topo = if topology.total_drives > 1 && topology.parity_shards >= 1 {
        topology
    } else {
        TopologyKind::ThreeByTwo.spec()
    };
    let rep_ec =
        match run_wide_orphan_subcase(multi_topo, seed ^ 0x1074_6002, multi_topo.name).await {
            Ok(v) => v,
            Err(err) => {
                oracle.record_violation("scanner_10746_ec_orphan", multi_topo.name, err);
                return total_ops;
            }
        };
    total_ops += rep_ec.ops;

    if rep_ec.certified_cache.snapshot_complete
        && rep_ec.certified_cache.failed_objects.is_empty()
        && rep_ec.cross_disk_mutant_deadlocked
    {
        probes.reachable(
            "scanner_10746.cross_disk_resumed_peer_debt_cleared",
            json!({
                "topology": multi_topo.name,
                "orphan_erasure_objects": rep_ec.certified_cache.orphan_erasure_objects.len(),
            }),
        );
    }
    if rep_ec.subquorum_xlmeta_fail_closed_and_intact {
        probes.reachable(
            "scanner_10746.subquorum_xlmeta_preserved_without_part1_deletion",
            json!({
                "topology": multi_topo.name,
                "total_drives": multi_topo.total_drives,
            }),
        );
    }

    let multi_orphan_ok = rep_ec.pre10816_aged_debt >= 6
        && rep_ec.certified_cache.snapshot_complete
        && rep_ec.certified_cache.failed_objects.is_empty()
        && rep_ec.certified_cache.pending_heals.is_empty()
        && rep_ec.certified_cache.orphan_erasure_objects.len() == 6
        && rep_ec.orphan_part1_preserved_count == rep_ec.expected_orphan_part1_count
        && rep_ec.post_reboot_live_reads_ok;
    probes.always(
        "scanner_10746.multidrive_all_replica_orphan_part1_zero_debt_preserving_payload",
        multi_orphan_ok,
        json!({
            "topology": multi_topo.name,
            "pre10816_aged_debt": rep_ec.pre10816_aged_debt,
            "certified_failed_objects": rep_ec.certified_cache.failed_objects.len(),
            "orphan_erasure_objects": rep_ec.certified_cache.orphan_erasure_objects.len(),
            "orphan_part1_preserved": rep_ec.orphan_part1_preserved_count,
            "expected_orphan_part1": rep_ec.expected_orphan_part1_count,
        }),
    );
    if !multi_orphan_ok {
        oracle.record_violation(
            "scanner_10746_multidrive_orphan",
            multi_topo.name,
            format!(
                "multi-drive orphan part.1 zero-debt or preservation invariant failed: complete={}, failed={}, orphans={}, preserved={}/{}",
                rep_ec.certified_cache.snapshot_complete,
                rep_ec.certified_cache.failed_objects.len(),
                rep_ec.certified_cache.orphan_erasure_objects.len(),
                rep_ec.orphan_part1_preserved_count,
                rep_ec.expected_orphan_part1_count,
            ),
        );
    }

    let fail_closed_guards_ok = rep_1x1.none_set_width_fail_closed
        && rep_ec.none_set_width_fail_closed
        && rep_ec.offline_drive_fail_closed
        && rep_ec.offline_mutant_misclassified
        && rep_ec.subquorum_xlmeta_fail_closed_and_intact;
    probes.always(
        "scanner_10746.set_drive_count_offline_and_subquorum_xlmeta_fail_closed",
        fail_closed_guards_ok,
        json!({
            "none_width_1x1": rep_1x1.none_set_width_fail_closed,
            "none_width_ec": rep_ec.none_set_width_fail_closed,
            "offline_drive_fail_closed": rep_ec.offline_drive_fail_closed,
            "offline_mutant_misclassified": rep_ec.offline_mutant_misclassified,
            "subquorum_xlmeta_intact": rep_ec.subquorum_xlmeta_fail_closed_and_intact,
        }),
    );
    if !fail_closed_guards_ok {
        oracle.record_violation(
            "scanner_10746_fail_closed_guards",
            multi_topo.name,
            format!(
                "fail-closed set_drive_count / sub-quorum xl.meta guards failed: none1={}, none_ec={}, offline={}, mut_off={}, subq={}",
                rep_1x1.none_set_width_fail_closed,
                rep_ec.none_set_width_fail_closed,
                rep_ec.offline_drive_fail_closed,
                rep_ec.offline_mutant_misclassified,
                rep_ec.subquorum_xlmeta_fail_closed_and_intact,
            ),
        );
    }

    let grace_and_resumed_ok = rep_1x1.cycle1_fresh_debt == 6
        && rep_ec.cycle1_fresh_debt == 6
        && rep_ec.remote_cross_root_grace_ok
        && rep_ec.cross_disk_mutant_deadlocked
        && rep_ec.certified_cache.snapshot_complete
        && rep_ec.certified_cache.failed_objects.is_empty()
        && rep_ec.certified_cache.pending_heals.is_empty();
    probes.always(
        "scanner_10746.inflight_rename_grace_30s_and_cross_disk_resumed_debt_clear",
        grace_and_resumed_ok,
        json!({
            "fresh_debt_1x1": rep_1x1.cycle1_fresh_debt,
            "fresh_debt_ec": rep_ec.cycle1_fresh_debt,
            "remote_cross_root_grace_ok": rep_ec.remote_cross_root_grace_ok,
            "cross_disk_mutant_deadlocked": rep_ec.cross_disk_mutant_deadlocked,
        }),
    );
    if !grace_and_resumed_ok {
        oracle.record_violation(
            "scanner_10746_grace_and_cross_disk_resume",
            multi_topo.name,
            format!(
                "30s grace or cross-disk resumed debt clearing failed: fresh_ec={}, remote_grace={}, mutant_deadlocked={}",
                rep_ec.cycle1_fresh_debt,
                rep_ec.remote_cross_root_grace_ok,
                rep_ec.cross_disk_mutant_deadlocked,
            ),
        );
    }

    let heal_triggered_ok = rep_ec.healed_drives_total >= 2 && rep_ec.post_reboot_live_reads_ok;
    probes.always(
        "scanner_10746.single_drive_missing_xlmeta_triggers_heal",
        heal_triggered_ok,
        json!({
            "topology": multi_topo.name,
            "healed_drives_total": rep_ec.healed_drives_total,
        }),
    );
    if !heal_triggered_ok {
        oracle.record_violation(
            "scanner_10746_single_drive_heal",
            multi_topo.name,
            format!(
                "single-drive missing xl.meta did not trigger repair: healed={}",
                rep_ec.healed_drives_total
            ),
        );
    }

    let (live_objs_1x1, live_bytes_1x1) = rep_1x1.certified_cache.live_totals();
    let (live_objs_ec, live_bytes_ec) = rep_ec.certified_cache.live_totals();
    let certified_counts_ok = rep_1x1.certified_cache.snapshot_complete
        && rep_ec.certified_cache.snapshot_complete
        && live_objs_1x1 == 24
        && live_objs_ec == 24
        && live_bytes_1x1 == rep_1x1.expected_bytes
        && live_bytes_ec == rep_ec.expected_bytes
        && live_bytes_1x1 == live_bytes_ec;
    probes.always(
        "scanner_10746.wide_namespace_certified_exact_counts",
        certified_counts_ok,
        json!({
            "live_1x1": live_objs_1x1,
            "live_ec": live_objs_ec,
            "bytes": live_bytes_ec,
        }),
    );
    if !certified_counts_ok {
        oracle.record_violation(
            "scanner_10746_wide_namespace_counts",
            "wide-ns",
            format!(
                "certified counts diverged: 1x1=({live_objs_1x1}, {live_bytes_1x1}), ec=({live_objs_ec}, {live_bytes_ec})"
            ),
        );
    }

    trace.push(format!(
        "10746_orphan_xlmeta:1x1_objs={live_objs_1x1}:ec_topo={}:ec_objs={live_objs_ec}:healed={}:preserved_orphans={}",
        multi_topo.name,
        rep_ec.healed_drives_total,
        rep_ec.orphan_part1_preserved_count,
    ));
    total_ops
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_budget_tracks_cost_within_configured_cap() {
        for (cap, cost, expected) in [
            (Duration::ZERO, Duration::ZERO, Duration::ZERO),
            (
                Duration::from_secs(14),
                Duration::ZERO,
                Duration::from_secs(5),
            ),
            (
                Duration::from_secs(14),
                Duration::from_millis(2499),
                Duration::from_secs(5),
            ),
            (
                Duration::from_secs(14),
                Duration::from_millis(2500),
                Duration::from_secs(5),
            ),
            (
                Duration::from_secs(14),
                Duration::from_millis(2501),
                Duration::from_millis(5002),
            ),
            (
                Duration::from_secs(14),
                Duration::from_secs(6),
                Duration::from_secs(12),
            ),
            (
                Duration::from_secs(14),
                Duration::from_secs(7),
                Duration::from_secs(14),
            ),
            (
                Duration::from_secs(14),
                Duration::from_secs(60),
                Duration::from_secs(14),
            ),
            (
                Duration::from_secs(2),
                Duration::from_secs(6),
                Duration::from_secs(2),
            ),
            (Duration::MAX, Duration::MAX, Duration::MAX),
        ] {
            assert_eq!(
                backup_cache_save_timeout(cap, cost),
                expected,
                "cap={cap:?}, cost={cost:?}"
            );
        }
    }

    #[tokio::test]
    async fn classify_missing_erasure_metadata_enforces_grace_set_width_subquorum_and_toctou() {
        let rng = SimRng::from_seed(10_816);
        let d0 = MountedSetDisk {
            mount_root: "/mnt/n1/disk-0".to_string(),
            disk: SimDiskIo::new("d0", rng.fork("d0")),
        };
        let d1 = MountedSetDisk {
            mount_root: "/mnt/n1/disk-1".to_string(),
            disk: SimDiskIo::new("d1", rng.fork("d1")),
        };
        let d2 = MountedSetDisk {
            mount_root: "/mnt/n2/disk-0".to_string(),
            disk: SimDiskIo::new("d2", rng.fork("d2")),
        };
        let d3 = MountedSetDisk {
            mount_root: "/mnt/n2/disk-1".to_string(),
            disk: SimDiskIo::new("d3", rng.fork("d3")),
        };

        let bucket = "bkt";
        let key = "orph";
        for d in [&d0, &d1, &d2, &d3] {
            d.disk
                .create_dir_all("bkt/orph/u1")
                .await
                .expect("create dir");
            d.disk
                .write_file("bkt/orph/u1/part.1", Bytes::from_static(b"orphan"))
                .await
                .expect("write part.1");
        }
        let mut mtimes = BTreeMap::new();
        mtimes.insert("bkt/orph".to_string(), 1_000);
        let cache = SimBucketUsageCache::for_bucket(bucket);

        // 1. Fresh (<30s) 1-drive DistErasure (`set_drive_count = Some(1)`, empty peers) -> RepairableDebt.
        assert_eq!(
            classify_missing_erasure_metadata(
                &d0,
                true,
                &[],
                Some(1),
                true,
                &cache,
                &mtimes,
                bucket,
                key,
                1_029,
                OrphanScanProtocolMode::Patched10816,
            )
            .await
            .expect("fresh 1x1"),
            MissingErasureMetadataDisposition::RepairableDebt
        );

        // 2. Aged (>=30s) 1-drive DistErasure (`set_drive_count = Some(1)`, empty peers) -> ProvenUnhealableOrphan.
        assert_eq!(
            classify_missing_erasure_metadata(
                &d0,
                true,
                &[],
                Some(1),
                true,
                &cache,
                &mtimes,
                bucket,
                key,
                1_030,
                OrphanScanProtocolMode::Patched10816,
            )
            .await
            .expect("aged 1x1"),
            MissingErasureMetadataDisposition::ProvenUnhealableOrphan
        );

        // 3. `set_drive_count = None` in erasure mode -> RepairableDebt for both 1 and 3 online drives.
        for online in [vec![d0.clone()], vec![d0.clone(), d1.clone(), d2.clone()]] {
            assert_eq!(
                classify_missing_erasure_metadata(
                    &d0,
                    true,
                    &online,
                    None,
                    true,
                    &cache,
                    &mtimes,
                    bucket,
                    key,
                    1_120,
                    OrphanScanProtocolMode::Patched10816,
                )
                .await
                .expect("none width"),
                MissingErasureMetadataDisposition::RepairableDebt
            );
        }

        // 4. Offline peer drive (`3 < expected 4`) -> RepairableDebt.
        assert_eq!(
            classify_missing_erasure_metadata(
                &d0,
                true,
                &[d0.clone(), d1.clone(), d2.clone()],
                Some(4),
                true,
                &cache,
                &mtimes,
                bucket,
                key,
                1_120,
                OrphanScanProtocolMode::Patched10816,
            )
            .await
            .expect("degraded 3 of 4"),
            MissingErasureMetadataDisposition::RepairableDebt
        );

        // 5. All 4 online and unanimous `NotFound` -> ProvenUnhealableOrphan.
        let all4 = vec![d0.clone(), d1.clone(), d2.clone(), d3.clone()];
        assert_eq!(
            classify_missing_erasure_metadata(
                &d0,
                true,
                &all4,
                Some(4),
                true,
                &cache,
                &mtimes,
                bucket,
                key,
                1_120,
                OrphanScanProtocolMode::Patched10816,
            )
            .await
            .expect("unanimous 4 of 4"),
            MissingErasureMetadataDisposition::ProvenUnhealableOrphan
        );

        // 6. Sub-quorum 1/4 surviving `xl.meta` on `d3` -> RepairableDebt (never ProvenUnhealableOrphan!).
        d3.disk
            .write_file("bkt/orph/xl.meta", Bytes::from_static(b"meta"))
            .await
            .expect("write 1/4 xl.meta");
        assert_eq!(
            classify_missing_erasure_metadata(
                &d0,
                true,
                &all4,
                Some(4),
                true,
                &cache,
                &mtimes,
                bucket,
                key,
                1_120,
                OrphanScanProtocolMode::Patched10816,
            )
            .await
            .expect("1/4 sub-quorum xl.meta"),
            MissingErasureMetadataDisposition::RepairableDebt
        );
        d3.disk
            .remove_file("bkt/orph/xl.meta")
            .await
            .expect("remove d3 xl.meta");

        // 7. Local TOCTOU `xl.meta` committed before local recheck -> RepairableDebt.
        d0.disk
            .write_file("bkt/orph/xl.meta", Bytes::from_static(b"meta"))
            .await
            .expect("write local xl.meta");
        assert_eq!(
            classify_missing_erasure_metadata(
                &d0,
                true,
                &all4,
                Some(4),
                true,
                &cache,
                &mtimes,
                bucket,
                key,
                1_120,
                OrphanScanProtocolMode::Patched10816,
            )
            .await
            .expect("local toctou xl.meta"),
            MissingErasureMetadataDisposition::RepairableDebt
        );
    }

    #[tokio::test]
    async fn both_10746_scenarios_pre_register_all_must_hit_probes_for_gate1() {
        for (tag, expected_pre, is_backup) in [
            (
                "backup",
                SCENARIO_1_ALWAYS_PROBES.len() + SCENARIO_1_REACHABLE_PROBES.len(),
                true,
            ),
            (
                "orphan",
                SCENARIO_2_ALWAYS_PROBES.len() + SCENARIO_2_REACHABLE_PROBES.len(),
                false,
            ),
        ] {
            let tmp = std::env::temp_dir().join(format!(
                "rustfs-dst-pr66-{tag}-probes-{}.jsonl",
                std::process::id()
            ));
            let _ = std::fs::remove_file(&tmp);
            let probes = ProbeRegistry::with_antithesis_file(tmp.clone());
            let mut oracle = ConsistencyOracle::new(probes.clone());
            let mut trace = Vec::new();
            let ops = if is_backup {
                run_scanner_paged_cache_slow_hdd_backup_scenario(
                    TopologyKind::OneByOne.spec(),
                    2026,
                    probes.clone(),
                    &mut oracle,
                    &mut trace,
                )
                .await
            } else {
                run_scanner_orphan_payload_missing_xlmeta_scenario(
                    TopologyKind::OneByOne.spec(),
                    2026,
                    probes.clone(),
                    &mut oracle,
                    &mut trace,
                )
                .await
            };
            assert!(ops > 0);
            assert!(
                oracle.violations().is_empty(),
                "{tag} violations: {:?}",
                oracle.violations()
            );
            assert!(
                probes.unhit_must_hit().is_empty(),
                "{tag} unhit must-hit probes: {:?}",
                probes.unhit_must_hit()
            );

            let raw = std::fs::read_to_string(&tmp).expect("read antithesis probe log");
            let _ = std::fs::remove_file(&tmp);
            let lines: Vec<serde_json::Value> = raw
                .lines()
                .map(|l| serde_json::from_str(l).expect("parse jsonl"))
                .collect();
            assert!(
                lines.len() >= expected_pre * 2,
                "expected at least {} jsonl events for {tag}, got {}",
                expected_pre * 2,
                lines.len()
            );
            for pre in &lines[..expected_pre] {
                assert_eq!(pre["antithesis_assert"]["must_hit"], true);
                assert_eq!(pre["antithesis_assert"]["hit"], false);
            }
        }
    }
}
