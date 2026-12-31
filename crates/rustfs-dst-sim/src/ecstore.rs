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

//! Simulated RustFS Erasure-Coded Storage Engine (`SimECStore`) built purely
//! over [`rustfs_dst_runtime`] traits (`Clock`, `RngSource`, `Network`, `DiskIo`).
//!
//! Faithfully models:
//! - RustFS `xl.meta` atomic two-phase commit (`tmp` -> `part` rename ->
//!   `xl.meta.bkp` -> atomic `xl.meta` rename -> `fsync_dir`)
//! - Strict quorum intersection (`W + R > N`, never serving stale generations)
//! - GF(2^8) Reed-Solomon encoding, bitrot detection via SHA-256, and online healing
//! - Distributed quorum locking via [`QuorumLockClient`]
//! - Multipart upload staging, atomic commit, and abort cleanup
//! - Commit crash points ([`CrashPoint`]) and two-stage [`Buggify`] injection

use crate::erasure::{
    RangeError, RangeSpec, encode, reconstruct, sha256_hex, verify_and_localize_corrupt_shards,
};
use crate::lock::{
    DEFAULT_MAX_LEASE_TTL_MS, METHOD_LOCK_ACQUIRE, METHOD_LOCK_CONFIRM, METHOD_LOCK_RELEASE,
    NodeLockService, QuorumLockClient,
};
use crate::topology::TopologySpec;
use async_trait::async_trait;
use bytes::Bytes;
use rustfs_dst_faults::buggify::Buggify;
use rustfs_dst_faults::crash::{CrashPoint, CrashRegistry};
use rustfs_dst_faults::probe::ProbeRegistry;
use rustfs_dst_runtime::SimNodeEnv;
use rustfs_dst_runtime::clock::{Clock, SimClock};
use rustfs_dst_runtime::disk::{
    DiskError, DiskFaultConfig, DiskIo, DiskIoMetrics, DiskPerfConfig, SimDiskIo, current_io_class,
    with_io_class,
};
use rustfs_dst_runtime::network::{NetError, Network, RpcFrame, RpcHandler, SimNetwork};
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use thiserror::Error;

const METHOD_DISK_STAGE: &str = "rustfs.disk.StageShard";
const METHOD_DISK_COMMIT: &str = "rustfs.disk.CommitShard";
const METHOD_DISK_ROLLBACK: &str = "rustfs.disk.RollbackMeta";
const METHOD_DISK_CLEANUP_BKP: &str = "rustfs.disk.CleanupBackup";
const METHOD_DISK_CLEANUP_TX: &str = "rustfs.disk.CleanupTx";
const METHOD_DISK_RECLAIM_DELETED: &str = "rustfs.disk.ReclaimDeleted";
const METHOD_DISK_READ: &str = "rustfs.disk.ReadShard";
const METHOD_DISK_READ_VERSIONS: &str = "rustfs.disk.ReadVersions";
const METHOD_DISK_READ_VERSION_SHARD: &str = "rustfs.disk.ReadVersionShard";
const METHOD_DISK_LIST_BUCKET: &str = "rustfs.disk.ListBucket";
const METHOD_DISK_HEAL_WRITE: &str = "rustfs.disk.HealWrite";
const METHOD_DISK_STAGE_PART: &str = "rustfs.disk.StagePart";
const METHOD_DISK_READ_PART: &str = "rustfs.disk.ReadPart";
const METHOD_DISK_CREATE_MP: &str = "rustfs.disk.CreateMultipart";
const METHOD_DISK_READ_MP_META: &str = "rustfs.disk.ReadMultipartMeta";
const METHOD_DISK_LIST_PARTS: &str = "rustfs.disk.ListParts";
const METHOD_DISK_CLEANUP_MP: &str = "rustfs.disk.CleanupMultipart";
const METHOD_DISK_CLEANUP_PART: &str = "rustfs.disk.CleanupPart";
const METHOD_DISK_SWEEP_TMP: &str = "rustfs.disk.SweepTmp";
const METHOD_DISK_ABSENCE_DELETE: &str = "rustfs.disk.AbsenceDelete";
const METHOD_DISK_PREPARE_ABSENCE_DELETE: &str = "rustfs.disk.PrepareAbsenceDelete";
const METHOD_DISK_COMMIT_ABSENCE_DELETE: &str = "rustfs.disk.CommitAbsenceDelete";
const METHOD_DISK_ROLLBACK_ABSENCE_DELETE: &str = "rustfs.disk.RollbackAbsenceDelete";
const METHOD_DISK_INSPECT_KEY_DIR: &str = "rustfs.disk.InspectKeyDir";
const METHOD_DISK_SETTLE_ABSENCE: &str = "rustfs.disk.SettleAbsence";
const METHOD_DISK_RECLAIM_ROLLBACK: &str = "rustfs.disk.ReclaimRollback";
const METHOD_DISK_DELETE_BUCKET: &str = "rustfs.disk.DeleteBucket";
const METHOD_DISK_DISCOVER_BUCKET_ENTRIES: &str = "rustfs.disk.DiscoverBucketEntries";
const METHOD_DISK_BUCKET_EXISTS: &str = "rustfs.disk.BucketExists";
const METHOD_DISK_ADOPT_COMMIT: &str = "rustfs.disk.AdoptCommit";
const DELETE_RECEIPT_PREFIX: &str = ".delete-receipt-";
const DELETE_WATERMARKS_ROOT: &str = ".rustfs.sys/delete-watermarks";

pub const DELETE_RECOVERY_LOCAL_INVENTORY_REFRESH_MS: u64 = 30_000;
pub const DELETE_RECOVERY_INITIAL_BACKOFF_MS: u64 = 1_000;
pub const DELETE_RECOVERY_MAX_BACKOFF_MS: u64 = 30_000;

/// Explicitly fsync `dir` and every ancestor directory up to the drive root `""`
/// so newly created directory hierarchies survive abrupt power loss under strict
/// POSIX directory durability semantics.
pub(crate) async fn fsync_dir_chain(disk: &SimDiskIo, dir: &str) -> Result<(), DiskError> {
    let mut current = dir.trim_matches('/');
    loop {
        disk.fsync_dir(current).await?;
        if current.is_empty() {
            break;
        }
        current = match current.rfind('/') {
            Some(idx) => &current[..idx],
            None => "",
        };
    }
    Ok(())
}

fn delete_watermark_dir(bucket: &str) -> String {
    format!("{DELETE_WATERMARKS_ROOT}/{bucket}")
}

fn delete_watermark_path(bucket: &str, key: &str) -> String {
    format!(
        "{}/{}.json",
        delete_watermark_dir(bucket),
        sha256_hex(key.as_bytes())
    )
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct DeleteWatermark {
    bucket: String,
    key: String,
    delete_generation: u64,
    #[serde(default)]
    previous_generation: Option<u64>,
    #[serde(default)]
    pending_tx_id: Option<String>,
}

impl DeleteWatermark {
    /// Return the committed/finalized delete generation represented by this record.
    ///
    /// A tentative `PrepareAbsenceDelete` watermark (`pending_tx_id.is_some()`)
    /// MUST never leak its tentative `delete_generation`; it only exposes
    /// `previous_generation`, which by invariant is itself always a previously
    /// finalized watermark generation (or `None`).
    fn finalized_generation(&self) -> Option<u64> {
        if self.pending_tx_id.is_none() {
            Some(self.delete_generation)
        } else {
            self.previous_generation
        }
    }
}

async fn read_file_optional(disk: &SimDiskIo, path: &str) -> Result<Option<Bytes>, NetError> {
    match disk.read_file(path).await {
        Ok(bytes) => Ok(Some(bytes)),
        Err(DiskError::NotFound(_)) => Ok(None),
        Err(e) => Err(NetError::Io(e.to_string())),
    }
}

async fn read_versions_file(
    disk: &SimDiskIo,
    versions_path: &str,
) -> Result<Vec<ObjectVersionRecord>, NetError> {
    match read_file_optional(disk, versions_path).await? {
        Some(raw) => serde_json::from_slice(&raw)
            .map_err(|e| NetError::Io(format!("corrupt {versions_path}: {e}"))),
        None => Ok(Vec::new()),
    }
}

async fn read_deleted_versions_file(
    disk: &SimDiskIo,
    deleted_path: &str,
) -> Result<Vec<String>, NetError> {
    match read_file_optional(disk, deleted_path).await? {
        Some(raw) => serde_json::from_slice(&raw)
            .map_err(|e| NetError::Io(format!("corrupt {deleted_path}: {e}"))),
        None => Ok(Vec::new()),
    }
}

async fn remove_file_idempotent(disk: &SimDiskIo, path: &str) -> Result<(), NetError> {
    match disk.remove_file(path).await {
        Ok(()) | Err(DiskError::NotFound(_)) => Ok(()),
        Err(e) => Err(NetError::Io(e.to_string())),
    }
}

async fn remove_dir_all_idempotent(disk: &SimDiskIo, path: &str) -> Result<(), NetError> {
    match disk.remove_dir_all(path).await {
        Ok(()) | Err(DiskError::NotFound(_)) => Ok(()),
        Err(e) => Err(NetError::Io(e.to_string())),
    }
}

async fn list_dir_optional(disk: &SimDiskIo, path: &str) -> Result<Option<Vec<String>>, NetError> {
    match disk.list_dir(path).await {
        Ok(entries) => Ok(Some(entries)),
        Err(DiskError::NotFound(_)) => Ok(None),
        Err(e) => Err(NetError::Io(e.to_string())),
    }
}

/// Remove `bucket/key` if empty, prune any empty nested prefix directories strictly
/// below `bucket`, and durably `fsync_dir` the surviving parent directory (or `obj_dir`
/// if non-empty). Also fsyncs the nearest existing ancestor when `obj_dir` was already
/// unlinked in volatile state so retried removals become crash-durable.
async fn prune_empty_obj_dir_and_fsync(
    disk: &SimDiskIo,
    bucket: &str,
    key: &str,
) -> Result<(), NetError> {
    let bucket = bucket.trim_matches('/');
    let key = key.trim_matches('/');
    let obj_dir = format!("{bucket}/{key}");
    if let Some(entries) = list_dir_optional(disk, &obj_dir).await? {
        if !entries.is_empty() {
            disk.fsync_dir(&obj_dir)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
            return Ok(());
        }
        remove_dir_all_idempotent(disk, &obj_dir).await?;
    }

    let bucket_prefix = format!("{bucket}/");
    let mut cur = match obj_dir.rfind('/') {
        Some(idx) => obj_dir[..idx].to_string(),
        None => bucket.to_string(),
    };
    while cur.starts_with(&bucket_prefix) {
        match list_dir_optional(disk, &cur).await? {
            Some(rem) if rem.is_empty() => {
                remove_dir_all_idempotent(disk, &cur).await?;
                cur = match cur.rfind('/') {
                    Some(idx) => cur[..idx].to_string(),
                    None => bucket.to_string(),
                };
            }
            Some(_) => {
                disk.fsync_dir(&cur)
                    .await
                    .map_err(|e| NetError::Io(e.to_string()))?;
                return Ok(());
            }
            None => {
                cur = match cur.rfind('/') {
                    Some(idx) => cur[..idx].to_string(),
                    None => bucket.to_string(),
                };
            }
        }
    }

    match disk.fsync_dir(bucket).await {
        Ok(()) | Err(DiskError::NotFound(_)) => Ok(()),
        Err(e) => Err(NetError::Io(e.to_string())),
    }
}

/// Durably `fsync_dir` `bucket/key` (if present), or walk up to the nearest
/// existing parent directory up to `bucket` when `bucket/key` was already
/// removed in volatile state so retried unlinks become crash-durable.
async fn fsync_dir_or_parent_bucket(
    disk: &SimDiskIo,
    bucket: &str,
    key: &str,
) -> Result<(), NetError> {
    let bucket = bucket.trim_matches('/');
    let key = key.trim_matches('/');
    let obj_dir = format!("{bucket}/{key}");
    match disk.fsync_dir(&obj_dir).await {
        Ok(()) => return Ok(()),
        Err(DiskError::NotFound(_)) => {}
        Err(e) => return Err(NetError::Io(e.to_string())),
    }
    let bucket_prefix = format!("{bucket}/");
    let mut cur = match obj_dir.rfind('/') {
        Some(idx) => obj_dir[..idx].to_string(),
        None => bucket.to_string(),
    };
    while cur.starts_with(&bucket_prefix) {
        match disk.fsync_dir(&cur).await {
            Ok(()) => return Ok(()),
            Err(DiskError::NotFound(_)) => {
                cur = match cur.rfind('/') {
                    Some(idx) => cur[..idx].to_string(),
                    None => bucket.to_string(),
                };
            }
            Err(e) => return Err(NetError::Io(e.to_string())),
        }
    }
    match disk.fsync_dir(bucket).await {
        Ok(()) | Err(DiskError::NotFound(_)) => Ok(()),
        Err(e) => Err(NetError::Io(e.to_string())),
    }
}

async fn read_delete_watermark(
    disk: &SimDiskIo,
    bucket: &str,
    key: &str,
) -> Result<Option<DeleteWatermark>, NetError> {
    if disk.is_offline() {
        return Err(NetError::Io(DiskError::Offline.to_string()));
    }
    let wm_path = delete_watermark_path(bucket, key);
    match read_file_optional(disk, &wm_path).await? {
        None => Ok(None),
        Some(raw) => {
            let wm: DeleteWatermark = serde_json::from_slice(&raw)
                .map_err(|e| NetError::Io(format!("corrupt delete watermark: {e}")))?;
            Ok(Some(wm))
        }
    }
}

/// Read ONLY the committed/finalized delete watermark generation for `(bucket, key)`.
///
/// Short-circuits without disk I/O when no durable watermark exists on disk so
/// hot PUT/GET/HEAL paths incur zero extra RNG/latency drift when absence-delete
/// has never touched the key, and NEVER exposes tentative `pending_tx_id.is_some()`
/// delete generations.
async fn read_finalized_delete_watermark(
    disk: &SimDiskIo,
    bucket: &str,
    key: &str,
) -> Result<Option<u64>, NetError> {
    if disk.is_offline() {
        return Err(NetError::Io(DiskError::Offline.to_string()));
    }
    let wm_path = delete_watermark_path(bucket, key);
    if disk.read_durable_file_sync(&wm_path).is_none() {
        return Ok(None);
    }
    Ok(read_delete_watermark(disk, bucket, key)
        .await?
        .and_then(|wm| wm.finalized_generation()))
}

/// Read all committed/finalized delete watermark generations for `bucket` on `disk`.
async fn read_bucket_finalized_delete_watermarks(
    disk: &SimDiskIo,
    bucket: &str,
) -> Result<BTreeMap<String, u64>, NetError> {
    let wm_dir = delete_watermark_dir(bucket);
    let Some(entries) = list_dir_optional(disk, &wm_dir).await? else {
        return Ok(BTreeMap::new());
    };
    let mut out = BTreeMap::new();
    for entry in entries {
        if !entry.ends_with(".json") {
            continue;
        }
        let wm_path = format!("{wm_dir}/{entry}");
        if disk.read_durable_file_sync(&wm_path).is_none() {
            continue;
        }
        if let Some(raw) = read_file_optional(disk, &wm_path).await? {
            let wm: DeleteWatermark = serde_json::from_slice(&raw)
                .map_err(|e| NetError::Io(format!("corrupt delete watermark: {e}")))?;
            if let Some(finalized_gen) = wm.finalized_generation() {
                let slot = out.entry(wm.key).or_insert(0);
                *slot = (*slot).max(finalized_gen);
            }
        }
    }
    Ok(out)
}

async fn write_delete_watermark_atomic(
    disk: &SimDiskIo,
    wm: &DeleteWatermark,
) -> Result<(), NetError> {
    let dir = delete_watermark_dir(&wm.bucket);
    let path = delete_watermark_path(&wm.bucket, &wm.key);
    let tmp = format!("{path}.tmp");
    let bytes = Bytes::from(serde_json::to_vec(wm).map_err(|e| NetError::Io(e.to_string()))?);
    disk.create_dir_all(&dir)
        .await
        .map_err(|e| NetError::Io(e.to_string()))?;
    disk.write_file(&tmp, bytes)
        .await
        .map_err(|e| NetError::Io(e.to_string()))?;
    disk.fsync_file(&tmp)
        .await
        .map_err(|e| NetError::Io(e.to_string()))?;
    disk.rename(&tmp, &path)
        .await
        .map_err(|e| NetError::Io(e.to_string()))?;
    disk.fsync_file(&path)
        .await
        .map_err(|e| NetError::Io(e.to_string()))?;
    fsync_dir_chain(disk, &dir)
        .await
        .map_err(|e| NetError::Io(e.to_string()))?;
    Ok(())
}

async fn persist_finalized_delete_watermark(
    disk: &SimDiskIo,
    bucket: &str,
    key: &str,
    delete_generation: u64,
) -> Result<(), NetError> {
    let existing = read_delete_watermark(disk, bucket, key).await?;
    // Only compare against an already-finalized generation so we NEVER promote
    // a higher aborted tentative watermark into a finalized tombstone.
    let existing_finalized = existing
        .as_ref()
        .and_then(DeleteWatermark::finalized_generation);
    let effective_gen = existing_finalized.map_or(delete_generation, |g| g.max(delete_generation));
    if existing.as_ref().is_some_and(|w| {
        w.delete_generation == effective_gen
            && w.pending_tx_id.is_none()
            && w.previous_generation.is_none()
    }) {
        let path = delete_watermark_path(bucket, key);
        disk.fsync_file(&path)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        fsync_dir_chain(disk, &delete_watermark_dir(bucket))
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        return Ok(());
    }
    let wm = DeleteWatermark {
        bucket: bucket.to_string(),
        key: key.to_string(),
        delete_generation: effective_gen,
        previous_generation: None,
        pending_tx_id: None,
    };
    write_delete_watermark_atomic(disk, &wm).await
}

type ShardReadEntry = (usize, XlMeta, Option<Vec<u8>>);

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum StoreError {
    #[error("object not found: {0}")]
    NotFound(String),
    #[error("write quorum not met: acked {acked}, need {required}")]
    WriteQuorumNotMet { acked: usize, required: usize },
    #[error("read quorum not met: healthy {healthy}, need {required}")]
    ReadQuorumNotMet { healthy: usize, required: usize },
    #[error("unrecoverable bitrot: healthy {healthy}, need {required}, corrupted {corrupted}")]
    UnrecoverableBitrot {
        healthy: usize,
        required: usize,
        corrupted: usize,
    },
    #[error("write outcome indeterminate (reply dropped after remote apply) at gen {generation}")]
    Indeterminate { generation: u64, version_id: String },
    #[error("precondition failed (If-Match / If-None-Match mismatch)")]
    PreconditionFailed,
    #[error("invalid range start={start} end={end} len={len}")]
    InvalidRange {
        start: usize,
        end: usize,
        len: usize,
    },
    #[error("distributed lock unavailable: {0}")]
    LockUnavailable(String),
    #[error("multipart upload not found: {0}")]
    UploadNotFound(String),
    #[error("multipart completion requires at least one part")]
    EmptyMultipartManifest,
    #[error("multipart part {0} is missing, invalid, or has the wrong ETag")]
    InvalidMultipartPart(u32),
    #[error("multipart parts must be listed in strictly ascending part number order")]
    InvalidMultipartPartOrder,
    #[error("the multipart upload requires a SHA256 part checksum")]
    PartChecksumRequired,
    #[error("the SHA256 part checksum does not match the payload")]
    PartChecksumMismatch,
    #[error("object is protected by retention or legal hold")]
    RetentionProtected,
    #[error("bucket quota exceeded")]
    QuotaExceeded,
    #[error("bucket not found: {0}")]
    BucketNotFound(String),
    #[error("delete recovery missing quorum: reachable {reachable}, required {required}")]
    MissingQuorum { reachable: usize, required: usize },
    #[error(
        "outdated xl.meta on drive slot {drive_slot}: local_gen={local_generation}, receipt_delete_gen={receipt_delete_generation}, kind={receipt_kind:?}"
    )]
    OutdatedXLMeta {
        drive_slot: usize,
        local_generation: u64,
        receipt_delete_generation: u64,
        receipt_kind: DeleteReceiptKind,
    },
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    #[error("SSE-C validation failed: {0}")]
    SsecInvalid(String),
    #[error("requested range is not satisfiable")]
    RangeNotSatisfiable,
    #[error("stale fencing token rejected: {0}")]
    StaleFence(String),
    #[error("internal storage error: {0}")]
    Internal(String),
}

impl StoreError {
    /// Map storage error to the corresponding S3 HTTP status code.
    pub fn http_status(&self) -> u16 {
        match self {
            Self::NotFound(_) | Self::BucketNotFound(_) | Self::UploadNotFound(_) => 404,
            Self::InvalidRange { .. } | Self::RangeNotSatisfiable => 416,
            Self::InvalidRequest(_)
            | Self::SsecInvalid(_)
            | Self::PartChecksumRequired
            | Self::PartChecksumMismatch
            | Self::EmptyMultipartManifest
            | Self::InvalidMultipartPart(_)
            | Self::InvalidMultipartPartOrder
            | Self::QuotaExceeded => 400,
            Self::RetentionProtected => 403,
            Self::StaleFence(_) => 409,
            Self::PreconditionFailed => 412,
            Self::LockUnavailable(_)
            | Self::ReadQuorumNotMet { .. }
            | Self::WriteQuorumNotMet { .. }
            | Self::MissingQuorum { .. } => 503,
            _ => 500,
        }
    }
}

/// On-disk `xl.meta` descriptor modeled after RustFS's `rustfs-filemeta::FileInfo`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct XlMeta {
    pub bucket: String,
    pub key: String,
    pub version_id: String,
    pub generation: u64,
    #[serde(default)]
    pub fence_token: u64,
    pub is_delete_marker: bool,
    pub orig_len: usize,
    pub payload_sha256: String,
    pub shard_index: usize,
    pub shard_sha256: String,
    /// Per-object erasure data shard count (`0` falls back to cluster topology default).
    #[serde(default)]
    pub data_shards: usize,
    /// Per-object erasure parity shard count (paired with `data_shards`).
    #[serde(default)]
    pub parity_shards: usize,
}

impl XlMeta {
    pub fn effective_data_shards(&self, topo: &TopologySpec) -> usize {
        if self.data_shards > 0 {
            self.data_shards
        } else {
            topo.data_shards
        }
    }

    pub fn effective_parity_shards(&self, topo: &TopologySpec) -> usize {
        if self.data_shards > 0 {
            self.parity_shards
        } else {
            topo.parity_shards
        }
    }

    /// Post-commit `FileInfo::write_quorum` for an already-committed object layout
    /// (`if d == p { d + 1 } else { d }`), used strictly for post-commit `XlMeta`
    /// read/list/heal quorum evaluation (never lowering the baseline PUT commit floor).
    pub fn effective_write_quorum(&self, topo: &TopologySpec) -> usize {
        if self.data_shards == 0 {
            topo.write_quorum
        } else {
            let d = self.data_shards;
            let p = self.parity_shards;
            if d == p { d + 1 } else { d }
        }
    }
}

/// Deterministic barrier pausing `NodeRpcServer::handle_commit` strictly *after*
/// `commit_precheck` and immediately *before* Step 4 (`SimDiskIo::rename_conditional`),
/// enabling non-tautological TOCTOU race tests for disk-side generation fencing.
#[derive(Debug)]
pub struct CommitPreRenameBarrier {
    bucket: String,
    key: String,
    target_generation: u64,
    target_drives: usize,
    latched_tx_id: Mutex<Option<String>>,
    arrived: AtomicUsize,
    rejected_at_rename: AtomicUsize,
    paused_notify: tokio::sync::Notify,
    resume_open: AtomicBool,
    resume_notify: tokio::sync::Notify,
}

impl CommitPreRenameBarrier {
    pub fn new(bucket: &str, key: &str, target_generation: u64, target_drives: usize) -> Arc<Self> {
        Arc::new(Self {
            bucket: bucket.to_string(),
            key: key.to_string(),
            target_generation,
            target_drives,
            latched_tx_id: Mutex::new(None),
            arrived: AtomicUsize::new(0),
            rejected_at_rename: AtomicUsize::new(0),
            paused_notify: tokio::sync::Notify::new(),
            resume_open: AtomicBool::new(false),
            resume_notify: tokio::sync::Notify::new(),
        })
    }

    fn matches_or_latch(&self, bucket: &str, key: &str, generation: u64, tx_id: &str) -> bool {
        if self.bucket != bucket || self.key != key || self.target_generation != generation {
            return false;
        }
        let mut guard = self.latched_tx_id.lock().expect("latched_tx_id poisoned");
        match guard.as_deref() {
            Some(existing) => existing == tx_id,
            None => {
                *guard = Some(tx_id.to_string());
                true
            }
        }
    }

    pub async fn wait_until_paused(&self) {
        loop {
            let mut notified = std::pin::pin!(self.paused_notify.notified());
            notified.as_mut().enable();
            if self.arrived.load(Ordering::SeqCst) >= self.target_drives {
                return;
            }
            notified.await;
        }
    }

    pub fn release(&self) {
        self.resume_open.store(true, Ordering::SeqCst);
        self.resume_notify.notify_waiters();
    }

    pub fn arrived_count(&self) -> usize {
        self.arrived.load(Ordering::SeqCst)
    }

    pub fn rejected_at_rename_count(&self) -> usize {
        self.rejected_at_rename.load(Ordering::SeqCst)
    }

    async fn pause_before_rename(&self) {
        let count = self.arrived.fetch_add(1, Ordering::SeqCst) + 1;
        if count >= self.target_drives {
            self.paused_notify.notify_waiters();
        }
        loop {
            let mut notified = std::pin::pin!(self.resume_notify.notified());
            notified.as_mut().enable();
            if self.resume_open.load(Ordering::SeqCst) {
                return;
            }
            notified.await;
        }
    }
}

/// Outcome of RS cross-shard syndrome verification and healing on an object.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeepHealReport {
    pub verified_healthy: bool,
    pub localized_swapped_shards: usize,
    pub bitrot_mismatches: usize,
    pub healed_shards: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PutResult {
    pub generation: u64,
    pub version_id: String,
    pub payload_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetResult {
    pub generation: u64,
    pub version_id: String,
    pub payload: Vec<u8>,
    pub payload_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeadResult {
    pub generation: u64,
    pub version_id: String,
    pub payload_sha256: String,
    pub orig_len: usize,
}

/// Range GET that exists only after a successful reconstruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RangeGet {
    pub status: u16,
    pub body: Vec<u8>,
    pub total_len: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListedObject {
    pub key: String,
    pub generation: u64,
    pub version_id: String,
    pub payload_sha256: String,
}

/// Client receipt for a staged part, used in the completion manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompletedPart {
    pub part_number: u32,
    pub etag: String,
}

/// Absence verification policy for [`SimCluster::list_parts_with_policy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListPartsAbsencePolicy {
    /// Client `ListParts`: confirms empty parts when zero non-ignored errors
    /// occurred and either every drive answered online without reaching
    /// `read_quorum` (`all_online_reduced`) or `confirmed_absent >= read_quorum`
    /// with `total_disks - confirmed_absent < read_quorum`.
    QuorumAbsence,
    /// Strict inspection (`strict_size`): requires every drive in the erasure
    /// set to answer online with zero errors, zero minority part observations,
    /// and (when empty) zero part/txn directory artifacts.
    RequireAllDisks,
}

/// Summary of a committed multipart part returned by [`SimCluster::list_parts`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListedPartInfo {
    pub part_number: u32,
    pub etag: String,
    pub size: usize,
}

/// Structured write rollback backup persisted at `<bucket>/<key>/<rollback_dir>/xl.meta.bkp`
/// during an overwrite so crash/partition recovery can distinguish pure write rollback backups
/// from unknown legacy residue.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackBackupMeta {
    pub bucket: String,
    pub key: String,
    pub old_data_dir: String,
    pub old_generation: u64,
    pub new_data_dir: String,
    pub new_generation: u64,
    pub is_pure_write_rollback: bool,
}

/// Authority class of a persisted delete-recovery receipt (Bug #22D).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DeleteReceiptKind {
    /// Quorum-committed absence-delete receipt authorizing `AdoptCommit` on lagging drives.
    CommitAuthority,
    /// Witness-only receipt recording absence without commit authority to adopt live null copies.
    WitnessOnly,
}

/// Durable delete-recovery receipt persisted under `<bucket>/<key>/.delete-receipt-<id>.json`
/// on quorum drives during a partitioned unversioned delete (Bugs #22C & #22D).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DeleteReceipt {
    pub receipt_id: String,
    pub authority_peer: String,
    pub bucket: String,
    pub key: String,
    pub delete_generation: u64,
    pub target_version_id: Option<String>,
    pub kind: DeleteReceiptKind,
}

/// Receipt selection policy used by `AdoptCommit` (Bug #22D).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdoptCommitSelectionMode {
    /// Bug #22D fixed policy: select a per-copy matching `CommitAuthority` receipt for each
    /// lagging drive and cleanly classify witness-only / unadoptable null conflicts without
    /// looping on `OutdatedXLMeta`.
    PerCopyMatchingAuthority,
    /// Pre-`04a97e686` legacy policy (negative control): pick the first receipt globally for
    /// all lagging copies without per-copy matching or witness-only conflict pre-classification.
    LegacySingleReceipt,
}

/// Outcome of a quorum unversioned absence-delete that persists pending delete-recovery receipts
/// whenever any drive in the erasure set was unreachable (Bug #22B/22C).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartitionedDeleteReceiptResult {
    pub receipt: DeleteReceipt,
    pub acked_drives: usize,
    pub missing_drives: usize,
    pub pending_recovery: bool,
}

/// Classification produced by unversioned delete recovery.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeleteRecoveryOutcome {
    /// Strictly older superseded lagging null generations and/or pure write rollback backups
    /// were adopted and settled cleanly across all drives.
    AdoptedAndSettled {
        superseded_drives_adopted: usize,
        rollback_backups_settled: usize,
    },
    /// Multi-receipt `AdoptCommit` selected a per-copy matching receipt authority for every
    /// lagging drive, settled rollback backups, and cleaned delete receipts cleanly (Bug #22D).
    MultiReceiptAdoptedAndSettled {
        superseded_drives_adopted: usize,
        rollback_backups_settled: usize,
        receipts_cleaned: usize,
        /// `(drive_slot, authority_peer, receipt_id)` selected for each adopted lagging copy.
        selected_authorities: Vec<(usize, String, String)>,
    },
    /// A drive holds a strictly newer (or unproven concurrent) live generation that cannot be
    /// removed by an older delete.
    BlockedDeleteGenerationConflict {
        conflicting_generation: u64,
        delete_generation: u64,
    },
    /// Witness-only receipts cannot authorize adopting a live null copy; classified cleanly
    /// without looping on `OutdatedXLMeta` while keeping the live copy intact (Bug #22D).
    UnadoptableNullConflict {
        drive_slot: usize,
        copy_generation: u64,
        copy_version_id: String,
        witness_only_receipts: usize,
        outdated_xl_meta_retries: u32,
    },
    /// Unknown non-rollback legacy residue remains on a drive when quorum is absent; fail closed.
    DeleteRecoveryLegacyAmbiguous {
        drive_slot: usize,
        residue_entry: String,
    },
}

/// Result of `SimCluster::delete_bucket`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeleteBucketOutcome {
    Deleted,
    BucketNotEmpty {
        drive_slot: usize,
        remaining: Vec<String>,
    },
}

/// Result of ordinary `DeleteBucket` with Bug #22C non-destructive pending recovery settlement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeleteBucketRecoveryResult {
    pub http_status: u16,
    pub outcome: DeleteBucketOutcome,
    pub settled_keys: usize,
    pub settled_stale_copies: usize,
    pub cleaned_receipts: usize,
    pub preserved_raw_residue: Vec<String>,
}

/// Erasure set identifier used by `DeleteRecoveryRuntime` to scope remote peer wakeups (Bug #22B).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ErasureSetId {
    pub pool_idx: usize,
    pub set_idx: usize,
}

/// Execution mode for `DeleteRecoveryRuntime` (Bug #22A/22B/22D).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeleteRecoveryRuntimeMode {
    /// Bug #22 (`rustfs/rustfs#9942` commit `04a97e686`) fixed runtime behavior.
    Fixed,
    /// Pre-`04a97e686` legacy runtime behavior for non-tautological negative controls.
    LegacyPreBug22,
}

/// Pending delete-recovery hint queued in `DeleteRecoveryRuntime`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeleteRecoveryHint {
    pub set_id: ErasureSetId,
    pub bucket: String,
    pub key: String,
    pub delete_generation: u64,
    pub attempts: u32,
    pub next_retry_at_ms: u64,
    pub waiting_missing_quorum: bool,
}

/// Deterministic counters tracked by `DeleteRecoveryRuntime`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeleteRecoveryRuntimeMetrics {
    pub pending_keys: usize,
    pub settled_keys: u64,
    pub dropped_bucket_not_found: u64,
    pub failed_spins: u64,
    pub missing_quorum_parks: u64,
    pub remote_peer_wakeups: u64,
    pub unadoptable_conflicts_parked: u64,
    pub outdated_xl_meta_errors: u64,
}

/// Single-hint execution outcome returned by `DeleteRecoveryRuntime::poll_due`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeleteRecoveryStepResult {
    Settled {
        bucket: String,
        key: String,
    },
    DroppedBucketNotFound {
        bucket: String,
        key: String,
    },
    ParkedMissingQuorum {
        bucket: String,
        key: String,
        next_retry_at_ms: u64,
    },
    ParkedUnadoptableConflict {
        bucket: String,
        key: String,
        outcome: DeleteRecoveryOutcome,
    },
    FailedRequeued {
        bucket: String,
        key: String,
        reason: String,
        next_retry_at_ms: u64,
    },
}

#[derive(Clone, Debug, Default)]
pub struct PutConditions {
    pub if_match_sha256: Option<String>,
    pub if_none_match_any: bool,
    /// Specific `If-None-Match` etag. Quotes are ignored. `"*"` matches any live object.
    pub if_none_match_etag: Option<String>,
}

/// Strip whitespace and optional S3 double quotes from an ETag.
pub fn etag_bare(raw: &str) -> &str {
    raw.trim().trim_matches('"')
}

/// User metadata carried beside an object. Conditional GET must return it for
/// both inline and non-inline objects (rustfs/rustfs#9136).
#[derive(Clone, Debug, Default)]
pub struct InlineObjectMeta {
    pub user_metadata: BTreeMap<String, String>,
    pub inline: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConditionalRead {
    Ok { metadata: BTreeMap<String, String> },
    NotModified { metadata: BTreeMap<String, String> },
    Failed,
}

/// Evaluate conditional GET headers. A 304 keeps user metadata, including inline objects.
pub fn conditional_read(
    etag: &str,
    meta: &InlineObjectMeta,
    if_none_match: Option<&str>,
    if_match: Option<&str>,
) -> ConditionalRead {
    if let Some(expected) = if_match
        && etag_bare(expected) != etag
    {
        return ConditionalRead::Failed;
    }
    if let Some(presented) = if_none_match {
        let bare = etag_bare(presented);
        if bare == "*" || bare == etag {
            return ConditionalRead::NotModified {
                metadata: meta.user_metadata.clone(),
            };
        }
    }
    // `inline` does not change the metadata that a 200 or 304 returns.
    let _ = meta.inline;
    ConditionalRead::Ok {
        metadata: meta.user_metadata.clone(),
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CommitShardReq {
    drive_idx: usize,
    tx_id: String,
    #[serde(default)]
    fence_token: u64,
    meta: XlMeta,
    shard_bytes: Vec<u8>,
    is_multipart_commit: bool,
    #[serde(default)]
    preserve_versions: bool,
    #[serde(default)]
    reset_versions: bool,
    #[serde(default)]
    shard_sha256s: Vec<String>,
    #[serde(default)]
    skip_shard_write: bool,
    #[serde(default)]
    deleted_version_id: Option<String>,
}

/// Version history entry persisted under `<bucket>/<key>/versions.json` for versioned buckets (`#10106`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ObjectVersionRecord {
    pub generation: u64,
    pub version_id: String,
    pub is_delete_marker: bool,
    pub orig_len: usize,
    pub payload_sha256: String,
    #[serde(default)]
    pub shard_sha256s: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ReadVersionsReq {
    drive_idx: usize,
    bucket: String,
    key: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ReadVersionsResp {
    versions: Vec<ObjectVersionRecord>,
    #[serde(default)]
    deleted_version_ids: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ReadVersionShardReq {
    drive_idx: usize,
    bucket: String,
    key: String,
    version_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ReadVersionShardResp {
    shard_bytes: Option<Vec<u8>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RollbackMetaReq {
    drive_idx: usize,
    bucket: String,
    key: String,
    failed_generation: u64,
    #[serde(default)]
    expected_version_id: Option<String>,
    #[serde(default)]
    preserve_version_data: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CleanupTxReq {
    drive_idx: usize,
    tx_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CleanupBkpReq {
    drive_idx: usize,
    bucket: String,
    key: String,
    committed_generation: u64,
    committed_version_id: String,
    #[serde(default)]
    removed_version_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ReclaimDeletedReq {
    drive_idx: usize,
    bucket: String,
    key: String,
    delete_generation: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ReadShardReq {
    drive_idx: usize,
    bucket: String,
    key: String,
    include_data: bool,
    #[serde(default)]
    include_watermark: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
enum ReadShardResp {
    NotFound {
        #[serde(default)]
        delete_watermark: u64,
    },
    /// `xl.meta` exists on an online drive but failed CRC/JSON decode (`rustfs#5837`).
    CorruptMeta {
        #[serde(default)]
        empty: bool,
        #[serde(default)]
        delete_watermark: u64,
    },
    Found {
        meta: XlMeta,
        shard_bytes: Option<Vec<u8>>,
        #[serde(default)]
        delete_watermark: u64,
    },
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct ListBucketReq {
    drive_idx: usize,
    bucket: String,
    #[serde(default)]
    prefix: String,
    #[serde(default)]
    delimiter: String,
    #[serde(default)]
    marker: Option<String>,
    #[serde(default)]
    key_after: Option<String>,
    #[serde(default)]
    max_entries: Option<usize>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ListBucketResp {
    metas: Vec<XlMeta>,
    #[serde(default)]
    corrupt_keys: Vec<String>,
    #[serde(default)]
    delete_watermarks: BTreeMap<String, u64>,
    #[serde(default)]
    truncated: bool,
    #[serde(default)]
    last_key: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct HistoricalShardWrite {
    version_id: String,
    shard_bytes: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct HealWriteReq {
    drive_idx: usize,
    meta: XlMeta,
    shard_bytes: Vec<u8>,
    /// True when the cluster verified all drives and proved any higher local
    /// generation is an unrecoverable uncommitted orphan (< data_shards).
    force_overwrite_orphan: bool,
    #[serde(default)]
    version_history: Vec<ObjectVersionRecord>,
    #[serde(default)]
    deleted_version_ids: Vec<String>,
    #[serde(default)]
    historical_shards: Vec<HistoricalShardWrite>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StagePartReq {
    drive_idx: usize,
    upload_id: String,
    data_dir: String,
    part_number: u32,
    attempt_id: String,
    part_etag: String,
    shard_sha256: String,
    shard_bytes: Vec<u8>,
    #[serde(default)]
    original_len: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PartOnDiskMeta {
    part_etag: String,
    shard_sha256: String,
    #[serde(default)]
    original_len: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct MultipartUploadMeta {
    bucket: String,
    key: String,
    upload_id: String,
    data_dir: String,
    data_shards: usize,
    parity_shards: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CreateMultipartReq {
    drive_idx: usize,
    meta: MultipartUploadMeta,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ReadMpMetaReq {
    drive_idx: usize,
    upload_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
enum DiskMpMetaStatus {
    Offline,
    Absent,
    Present(MultipartUploadMeta),
    Error(String),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ListPartsReq {
    drive_idx: usize,
    upload_id: String,
    data_dir: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct DiskListedPart {
    part_number: u32,
    attempt_id: String,
    etag: String,
    size: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
enum DiskListPartsStatus {
    Offline,
    Absent,
    Present {
        has_part_or_txn_artifact: bool,
        parts: Vec<DiskListedPart>,
    },
    Error(String),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ReadPartResp {
    part_etag: String,
    shard_sha256: String,
    shard_bytes: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ReadPartReq {
    drive_idx: usize,
    upload_id: String,
    data_dir: String,
    part_number: u32,
    attempt_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CleanupMultipartReq {
    drive_idx: usize,
    upload_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CleanupPartReq {
    drive_idx: usize,
    upload_id: String,
    data_dir: String,
    part_number: u32,
    attempt_id: String,
}

fn multipart_upload_dir(upload_id: &str) -> String {
    format!(".rustfs.sys/multipart/{upload_id}")
}

fn multipart_data_dir(upload_id: &str, data_dir: &str) -> String {
    format!(".rustfs.sys/multipart/{upload_id}/{data_dir}")
}

fn multipart_part_path(
    upload_id: &str,
    data_dir: &str,
    part_number: u32,
    attempt_id: &str,
) -> String {
    format!(".rustfs.sys/multipart/{upload_id}/{data_dir}/part.{part_number}.{attempt_id}")
}

/// Return `true` when `<upload_dir>/<data_dir>/` contains any non-empty entry
/// (such as `part.*`, `.part.<N>.rustfs-txn/`, or `.part-txn-<uuid>/`),
/// matching `rustfs#10683` `has_part_directory_artifact`.
fn has_part_directory_artifact(entries: &[String]) -> bool {
    entries
        .iter()
        .any(|entry| !entry.trim_end_matches('/').is_empty())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SweepTmpReq {
    drive_idx: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PrepareAbsenceDeleteReq {
    drive_idx: usize,
    bucket: String,
    key: String,
    delete_generation: u64,
    tx_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CommitAbsenceDeleteReq {
    drive_idx: usize,
    bucket: String,
    key: String,
    delete_generation: u64,
    tx_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RollbackAbsenceDeleteReq {
    drive_idx: usize,
    bucket: String,
    key: String,
    tx_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct AbsenceDeleteReq {
    drive_idx: usize,
    bucket: String,
    key: String,
    delete_generation: u64,
    #[serde(default)]
    receipt: Option<DeleteReceipt>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct InspectKeyDirReq {
    drive_idx: usize,
    bucket: String,
    key: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct InspectKeyDirResp {
    dir_exists: bool,
    #[serde(default)]
    is_raw_file: bool,
    meta: Option<XlMeta>,
    corrupt_meta: bool,
    flat_bkp_meta: Option<XlMeta>,
    rollback_backups: Vec<(String, RollbackBackupMeta)>,
    #[serde(default)]
    receipts: Vec<DeleteReceipt>,
    other_entries: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BucketExistsReq {
    drive_idx: usize,
    bucket: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BucketExistsResp {
    exists: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct AdoptCommitReq {
    drive_idx: usize,
    bucket: String,
    key: String,
    receipt: DeleteReceipt,
    cleanup_max_delete_generation: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
enum AdoptCommitStatus {
    Adopted {
        adopted_superseded_meta: bool,
        settled_rollback_backups: usize,
        removed_receipts: usize,
    },
    OutdatedXLMeta {
        local_generation: u64,
        local_version_id: String,
        receipt_delete_generation: u64,
        receipt_kind: DeleteReceiptKind,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SettleAbsenceReq {
    drive_idx: usize,
    bucket: String,
    key: String,
    delete_generation: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SettleAbsenceResp {
    adopted_superseded_meta: bool,
    settled_rollback_backups: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ReclaimRollbackReq {
    drive_idx: usize,
    bucket: String,
    key: String,
    quorum_generation: u64,
    quorum_data_dir: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ReclaimRollbackResp {
    reclaimed_backups: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct DeleteBucketReq {
    drive_idx: usize,
    bucket: String,
    dry_run: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct DeleteBucketResp {
    remaining: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct DiscoverBucketEntriesReq {
    drive_idx: usize,
    bucket: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct DiscoverBucketEntriesResp {
    object_keys: Vec<String>,
    raw_entries: Vec<String>,
}

/// Combined per-node RPC router hosting local drives and local lock table.
struct NodeRpcServer {
    node_id: String,
    disks: Vec<Arc<SimDiskIo>>,
    locks: NodeLockService,
    crashes: CrashRegistry,
    buggify: Buggify,
    probes: ProbeRegistry,
    pre_rename_barrier: Arc<Mutex<Option<Arc<CommitPreRenameBarrier>>>>,
    disable_conditional_rename_fence: Arc<AtomicBool>,
}

impl NodeRpcServer {
    fn disk(&self, idx: usize) -> Result<&Arc<SimDiskIo>, NetError> {
        self.disks
            .get(idx)
            .ok_or_else(|| NetError::Io(format!("invalid drive_idx {idx}")))
    }

    fn check_fence_and_gen(
        &self,
        full_key: &str,
        drive_idx: usize,
        req_fence: u64,
        req_gen: u64,
        existing_meta: &XlMeta,
    ) -> Result<(), NetError> {
        if existing_meta.fence_token > 0 && req_fence <= existing_meta.fence_token {
            self.probes.reachable(
                "ecstore.stale_fence_rejected",
                json!({
                    "key": full_key,
                    "node": self.node_id,
                    "drive": drive_idx,
                    "req_fence": req_fence,
                    "existing_fence": existing_meta.fence_token,
                }),
            );
            return Err(NetError::Io(format!(
                "stale fence_token {} <= existing {}",
                req_fence, existing_meta.fence_token
            )));
        }
        if existing_meta.generation >= req_gen {
            return Err(NetError::Io(format!(
                "stale generation {} <= existing {}",
                req_gen, existing_meta.generation
            )));
        }
        Ok(())
    }

    async fn handle_stage(&self, req: CommitShardReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let full_key = format!("{}/{}", req.meta.bucket, req.meta.key);
        let tmp_dir = format!(".rustfs.sys/tmp/{}", req.tx_id);
        let tmp_part = format!("{tmp_dir}/part.1");
        let tmp_meta = format!("{tmp_dir}/xl.meta");
        let obj_dir = format!("{}/{}", req.meta.bucket, req.meta.key);
        let dst_meta = format!("{obj_dir}/xl.meta");

        let existing_meta = disk
            .read_file(&dst_meta)
            .await
            .ok()
            .and_then(|bytes| serde_json::from_slice::<XlMeta>(&bytes).ok());

        // Reject stale fence tokens and stale generations upfront on storage nodes.
        if let Some(ref existing) = existing_meta {
            self.check_fence_and_gen(
                &full_key,
                req.drive_idx,
                req.fence_token,
                req.meta.generation,
                existing,
            )?;
        }
        if let Some(wm_gen) =
            read_finalized_delete_watermark(disk, &req.meta.bucket, &req.meta.key).await?
            && wm_gen >= req.meta.generation
        {
            return Err(NetError::Io(format!(
                "stale generation {} <= delete watermark {}",
                req.meta.generation, wm_gen
            )));
        }

        let meta_bytes =
            Bytes::from(serde_json::to_vec(&req.meta).map_err(|e| NetError::Io(e.to_string()))?);

        // Phase 1: Stage shard + xl.meta in `.rustfs.sys/tmp/<tx_id>` and fsync.
        disk.create_dir_all(&tmp_dir)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        if !req.meta.is_delete_marker && !req.skip_shard_write {
            disk.write_file(&tmp_part, Bytes::from(req.shard_bytes))
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
            disk.fsync_file(&tmp_part)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
        }

        // ENOSPC-safe delete marker staging (#9461): when deleting on a 100%-full
        // drive, reclaim orphaned tmp space and (if still full) unlink the target
        // object's old data shard before writing the tiny delete-marker metadata.
        match disk.write_file(&tmp_meta, meta_bytes.clone()).await {
            Ok(()) => {}
            Err(DiskError::NoSpace) if req.meta.is_delete_marker => {
                if let Ok(entries) = disk.list_dir(".rustfs.sys/tmp").await {
                    for entry in entries {
                        if entry != req.tx_id {
                            let _ = disk
                                .remove_dir_all(&format!(".rustfs.sys/tmp/{entry}"))
                                .await;
                        }
                    }
                    let _ = disk.fsync_dir(".rustfs.sys/tmp").await;
                }
                if matches!(
                    disk.write_file(&tmp_meta, meta_bytes.clone()).await,
                    Err(DiskError::NoSpace)
                ) {
                    if let Some(ref existing) = existing_meta
                        && !existing.is_delete_marker
                    {
                        let _ = disk
                            .remove_dir_all(&format!("{obj_dir}/{}", existing.version_id))
                            .await;
                        let _ = disk.fsync_dir(&obj_dir).await;
                    }
                    disk.write_file(&tmp_meta, meta_bytes)
                        .await
                        .map_err(|e| NetError::Io(e.to_string()))?;
                }
            }
            Err(e) => return Err(NetError::Io(e.to_string())),
        }

        disk.fsync_file(&tmp_meta)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        let _ = fsync_dir_chain(disk, &tmp_dir).await;

        // Crash window: MetaWriteAfterTmpBeforeRename (pre-commit).
        if self.crashes.take_if_armed_on_drive(
            CrashPoint::MetaWriteAfterTmpBeforeRename,
            &full_key,
            &self.node_id,
            req.drive_idx,
        ) {
            disk.crash_and_reboot();
            return Err(NetError::Io(
                "crash at MetaWriteAfterTmpBeforeRename".to_string(),
            ));
        }

        if req.is_multipart_commit
            && self.crashes.take_if_armed_on_drive(
                CrashPoint::MultipartBeforeCommitRename,
                &full_key,
                &self.node_id,
                req.drive_idx,
            )
        {
            disk.crash_and_reboot();
            return Err(NetError::Io(
                "crash at MultipartBeforeCommitRename".to_string(),
            ));
        }

        Ok(RpcFrame::new(METHOD_DISK_STAGE, Vec::new()))
    }

    async fn handle_commit(&self, req: CommitShardReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let full_key = format!("{}/{}", req.meta.bucket, req.meta.key);
        let tmp_dir = format!(".rustfs.sys/tmp/{}", req.tx_id);
        let tmp_part = format!("{tmp_dir}/part.1");
        let tmp_meta = format!("{tmp_dir}/xl.meta");
        let obj_dir = format!("{}/{}", req.meta.bucket, req.meta.key);
        let ver_dir = format!("{obj_dir}/{}", req.meta.version_id);
        let dst_part = format!("{ver_dir}/part.1");
        let dst_meta = format!("{obj_dir}/xl.meta");
        let bkp_meta = format!("{obj_dir}/xl.meta.bkp");

        // Reject stale fence tokens and stale generation writes on disk.
        if let Ok(existing_bytes) = disk.read_file(&dst_meta).await
            && let Ok(existing_meta) = serde_json::from_slice::<XlMeta>(&existing_bytes)
            && let Err(err) = self.check_fence_and_gen(
                &full_key,
                req.drive_idx,
                req.fence_token,
                req.meta.generation,
                &existing_meta,
            )
        {
            let _ = disk.remove_dir_all(&tmp_dir).await;
            return Err(err);
        }
        if let Some(wm_gen) =
            read_finalized_delete_watermark(disk, &req.meta.bucket, &req.meta.key).await?
            && wm_gen >= req.meta.generation
        {
            let _ = disk.remove_dir_all(&tmp_dir).await;
            return Err(NetError::Io(format!(
                "stale generation {} <= delete watermark {}",
                req.meta.generation, wm_gen
            )));
        }

        // Step 2: Publish staged data shard into versioned directory.
        disk.create_dir_all(&obj_dir)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        if !req.meta.is_delete_marker && !req.skip_shard_write {
            disk.create_dir_all(&ver_dir)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
            disk.rename(&tmp_part, &dst_part)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
            disk.fsync_file(&dst_part)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
            disk.fsync_dir(&ver_dir)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
        }

        // Crash window: RenameAfterDataRename (pre-commit).
        if self.crashes.take_if_armed_on_drive(
            CrashPoint::RenameAfterDataRename,
            &full_key,
            &self.node_id,
            req.drive_idx,
        ) {
            disk.crash_and_reboot();
            return Err(NetError::Io("crash at RenameAfterDataRename".to_string()));
        }

        // Step 3: Write rollback backup `xl.meta.bkp` if an old version exists.
        if let Ok(old_meta) = disk.read_file(&dst_meta).await {
            match disk.write_file(&bkp_meta, old_meta).await {
                Ok(()) => {
                    disk.fsync_file(&bkp_meta)
                        .await
                        .map_err(|e| NetError::Io(e.to_string()))?;
                }
                Err(DiskError::NoSpace) if req.meta.is_delete_marker => {
                    // On a 100%-full drive, delete-marker commit proceeds without
                    // allocating an extra backup copy.
                }
                Err(e) => return Err(NetError::Io(e.to_string())),
            }
        }

        // Crash window: RenameAfterBackupBeforeMetaCommit (pre-commit).
        if self.crashes.take_if_armed_on_drive(
            CrashPoint::RenameAfterBackupBeforeMetaCommit,
            &full_key,
            &self.node_id,
            req.drive_idx,
        ) {
            disk.crash_and_reboot();
            return Err(NetError::Io(
                "crash at RenameAfterBackupBeforeMetaCommit".to_string(),
            ));
        }

        let active_barrier = self
            .pre_rename_barrier
            .lock()
            .expect("pre_rename_barrier lock poisoned")
            .clone()
            .filter(|b| {
                b.matches_or_latch(
                    &req.meta.bucket,
                    &req.meta.key,
                    req.meta.generation,
                    &req.tx_id,
                )
            });
        if let Some(ref barrier) = active_barrier {
            barrier.pause_before_rename().await;
        }

        // Step 4: Atomic generation-fenced commit rename `tmp/xl.meta` -> `obj/xl.meta`.
        if self.disable_conditional_rename_fence.load(Ordering::SeqCst) {
            disk.rename(&tmp_meta, &dst_meta)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
        } else {
            let incoming_gen = req.meta.generation;
            let req_fence = req.fence_token;
            if let Err(err) = disk
                .rename_conditional(&tmp_meta, &dst_meta, move |existing_bytes| {
                    match serde_json::from_slice::<XlMeta>(existing_bytes) {
                        Ok(existing_meta) => {
                            let stale_fence = existing_meta.fence_token > 0
                                && req_fence <= existing_meta.fence_token;
                            let stale_gen = existing_meta.generation >= incoming_gen;
                            !(stale_fence || stale_gen)
                        }
                        Err(_) => true,
                    }
                })
                .await
            {
                let _ = disk.remove_dir_all(&tmp_dir).await;
                if !req.meta.is_delete_marker {
                    let _ = disk.remove_dir_all(&ver_dir).await;
                }
                if matches!(err, DiskError::StaleGeneration(_)) {
                    if let Some(ref barrier) = active_barrier {
                        barrier.rejected_at_rename.fetch_add(1, Ordering::SeqCst);
                    }
                    self.probes.reachable(
                        "ecstore.stale_commit_fenced_at_rename_conditional",
                        json!({
                            "key": full_key,
                            "node": self.node_id,
                            "drive": req.drive_idx,
                            "incoming_gen": incoming_gen,
                        }),
                    );
                    return Err(NetError::Io(format!(
                        "stale generation {incoming_gen} fenced at atomic rename"
                    )));
                }
                return Err(NetError::Io(err.to_string()));
            }
        }

        // Crash window: RenameAfterMetaCommit (after volatile rename, before fsync_dir).
        if self.crashes.take_if_armed_on_drive(
            CrashPoint::RenameAfterMetaCommit,
            &full_key,
            &self.node_id,
            req.drive_idx,
        ) {
            disk.crash_and_reboot();
            return Err(NetError::Io("crash at RenameAfterMetaCommit".to_string()));
        }

        // Step 5: Seal commit durability with `fsync_file` + explicit parent `fsync_dir` chain.
        disk.fsync_file(&dst_meta)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        if req.preserve_versions {
            let versions_path = format!("{obj_dir}/versions.json");
            let deleted_path = format!("{obj_dir}/versions.deleted.json");
            if let Some(ref del_vid) = req.deleted_version_id {
                if let Some(old_v) = read_file_optional(disk, &versions_path).await? {
                    let v_bkp = format!("{obj_dir}/versions.json.bkp");
                    disk.write_file(&v_bkp, old_v)
                        .await
                        .map_err(|e| NetError::Io(e.to_string()))?;
                    disk.fsync_file(&v_bkp)
                        .await
                        .map_err(|e| NetError::Io(e.to_string()))?;
                }
                if let Some(old_d) = read_file_optional(disk, &deleted_path).await? {
                    let d_bkp = format!("{obj_dir}/versions.deleted.json.bkp");
                    disk.write_file(&d_bkp, old_d)
                        .await
                        .map_err(|e| NetError::Io(e.to_string()))?;
                    disk.fsync_file(&d_bkp)
                        .await
                        .map_err(|e| NetError::Io(e.to_string()))?;
                }
                let mut versions = read_versions_file(disk, &versions_path).await?;
                versions.retain(|v| &v.version_id != del_vid);
                let vbytes = Bytes::from(
                    serde_json::to_vec(&versions).map_err(|e| NetError::Io(e.to_string()))?,
                );
                disk.write_file(&versions_path, vbytes)
                    .await
                    .map_err(|e| NetError::Io(e.to_string()))?;
                disk.fsync_file(&versions_path)
                    .await
                    .map_err(|e| NetError::Io(e.to_string()))?;

                let mut deleted = read_deleted_versions_file(disk, &deleted_path).await?;
                if !deleted.contains(del_vid) {
                    deleted.push(del_vid.clone());
                    deleted.sort();
                    let dbytes = Bytes::from(
                        serde_json::to_vec(&deleted).map_err(|e| NetError::Io(e.to_string()))?,
                    );
                    disk.write_file(&deleted_path, dbytes)
                        .await
                        .map_err(|e| NetError::Io(e.to_string()))?;
                    disk.fsync_file(&deleted_path)
                        .await
                        .map_err(|e| NetError::Io(e.to_string()))?;
                }
            } else {
                if req.reset_versions {
                    remove_file_idempotent(disk, &deleted_path).await?;
                }
                let rec = ObjectVersionRecord {
                    generation: req.meta.generation,
                    version_id: req.meta.version_id.clone(),
                    is_delete_marker: req.meta.is_delete_marker,
                    orig_len: req.meta.orig_len,
                    payload_sha256: req.meta.payload_sha256.clone(),
                    shard_sha256s: req.shard_sha256s.clone(),
                };
                let mut versions = if req.reset_versions {
                    Vec::new()
                } else {
                    read_versions_file(disk, &versions_path).await?
                };
                if req.reset_versions
                    || !versions
                        .iter()
                        .any(|v| v.generation == rec.generation && v.version_id == rec.version_id)
                {
                    versions.push(rec);
                    versions.sort();
                    let vbytes = Bytes::from(
                        serde_json::to_vec(&versions).map_err(|e| NetError::Io(e.to_string()))?,
                    );
                    disk.write_file(&versions_path, vbytes)
                        .await
                        .map_err(|e| NetError::Io(e.to_string()))?;
                    disk.fsync_file(&versions_path)
                        .await
                        .map_err(|e| NetError::Io(e.to_string()))?;
                }
            }
        }
        fsync_dir_chain(disk, &obj_dir)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;

        if req.is_multipart_commit
            && self.crashes.take_if_armed_on_drive(
                CrashPoint::MultipartAfterCommitBeforeCleanup,
                &full_key,
                &self.node_id,
                req.drive_idx,
            )
        {
            disk.crash_and_reboot();
            return Err(NetError::Io(
                "crash at MultipartAfterCommitBeforeCleanup".to_string(),
            ));
        }

        // Step 6: Clean up temp dir (unless buggify leaves an orphan for GC).
        let skip_tmp_cleanup = self
            .buggify
            .should_fire_with_prob("ecstore.skip_tmp_cleanup", 0.15);
        self.probes.sometimes(
            "ecstore.buggify_fired",
            skip_tmp_cleanup,
            json!({"site": "ecstore.skip_tmp_cleanup"}),
        );
        if !skip_tmp_cleanup {
            let _ = disk.remove_dir_all(&tmp_dir).await;
            let _ = disk.fsync_dir(".rustfs.sys/tmp").await;
        }
        let _ = disk.fsync_dir(&obj_dir).await;

        Ok(RpcFrame::new(METHOD_DISK_COMMIT, Vec::new()))
    }

    async fn handle_rollback(&self, req: RollbackMetaReq) -> Result<RpcFrame, NetError> {
        let delay_rollback = self
            .buggify
            .should_fire_with_prob("ecstore.delay_rollback_cleanup", 0.20);
        self.probes.sometimes(
            "ecstore.buggify_fired",
            delay_rollback,
            json!({"site": "ecstore.delay_rollback_cleanup"}),
        );
        if delay_rollback {
            tokio::task::yield_now().await;
        }

        let disk = self.disk(req.drive_idx)?;
        let obj_dir = format!("{}/{}", req.bucket, req.key);
        let dst_meta = format!("{obj_dir}/xl.meta");
        let bkp_meta = format!("{obj_dir}/xl.meta.bkp");
        let versions_path = format!("{obj_dir}/versions.json");
        let versions_bkp = format!("{obj_dir}/versions.json.bkp");
        let deleted_path = format!("{obj_dir}/versions.deleted.json");
        let deleted_bkp = format!("{obj_dir}/versions.deleted.json.bkp");

        match read_file_optional(disk, &dst_meta).await? {
            Some(cur_bytes) => {
                if let Ok(cur_meta) = serde_json::from_slice::<XlMeta>(&cur_bytes)
                    && cur_meta.generation == req.failed_generation
                    && req
                        .expected_version_id
                        .as_deref()
                        .is_none_or(|expected| expected == cur_meta.version_id)
                {
                    if disk.stat(&versions_bkp).await.is_ok() {
                        disk.rename(&versions_bkp, &versions_path)
                            .await
                            .map_err(|e| NetError::Io(e.to_string()))?;
                        disk.fsync_file(&versions_path)
                            .await
                            .map_err(|e| NetError::Io(e.to_string()))?;
                        if disk.stat(&deleted_bkp).await.is_ok() {
                            disk.rename(&deleted_bkp, &deleted_path)
                                .await
                                .map_err(|e| NetError::Io(e.to_string()))?;
                            disk.fsync_file(&deleted_path)
                                .await
                                .map_err(|e| NetError::Io(e.to_string()))?;
                        } else {
                            remove_file_idempotent(disk, &deleted_path).await?;
                        }
                    } else if disk.stat(&versions_path).await.is_ok() {
                        let mut vers = read_versions_file(disk, &versions_path).await?;
                        let before = vers.len();
                        vers.retain(|v| {
                            !(v.generation == cur_meta.generation
                                && v.version_id == cur_meta.version_id)
                        });
                        if vers.is_empty() {
                            remove_file_idempotent(disk, &versions_path).await?;
                        } else if vers.len() != before {
                            let vbytes = Bytes::from(
                                serde_json::to_vec(&vers)
                                    .map_err(|e| NetError::Io(e.to_string()))?,
                            );
                            disk.write_file(&versions_path, vbytes)
                                .await
                                .map_err(|e| NetError::Io(e.to_string()))?;
                            disk.fsync_file(&versions_path)
                                .await
                                .map_err(|e| NetError::Io(e.to_string()))?;
                        }
                    }

                    if disk.stat(&bkp_meta).await.is_ok() {
                        // Atomically restore `xl.meta.bkp -> xl.meta` via POSIX rename
                        // so power loss mid-rollback can never tear `xl.meta`!
                        disk.rename(&bkp_meta, &dst_meta)
                            .await
                            .map_err(|e| NetError::Io(e.to_string()))?;
                        disk.fsync_file(&dst_meta)
                            .await
                            .map_err(|e| NetError::Io(e.to_string()))?;
                        if !req.preserve_version_data && !cur_meta.version_id.is_empty() {
                            remove_dir_all_idempotent(
                                disk,
                                &format!("{obj_dir}/{}", cur_meta.version_id),
                            )
                            .await?;
                        }
                        disk.fsync_dir(&obj_dir)
                            .await
                            .map_err(|e| NetError::Io(e.to_string()))?;
                    } else {
                        // Unconditionally remove `dst_meta` even when `failed_generation > 1`
                        // on a drive that missed earlier generations ([D-03]).
                        remove_file_idempotent(disk, &dst_meta).await?;
                        if !req.preserve_version_data && !cur_meta.version_id.is_empty() {
                            remove_dir_all_idempotent(
                                disk,
                                &format!("{obj_dir}/{}", cur_meta.version_id),
                            )
                            .await?;
                        }
                        prune_empty_obj_dir_and_fsync(disk, &req.bucket, &req.key).await?;
                    }
                }
            }
            None => {
                // Ensure a prior volatile unlink whose fsync failed becomes durable on retry.
                prune_empty_obj_dir_and_fsync(disk, &req.bucket, &req.key).await?;
            }
        }
        Ok(RpcFrame::new(METHOD_DISK_ROLLBACK, Vec::new()))
    }

    async fn handle_cleanup_tx(&self, req: CleanupTxReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let skip_tmp_cleanup = self
            .buggify
            .should_fire_with_prob("ecstore.skip_tmp_cleanup", 0.15);
        self.probes.sometimes(
            "ecstore.buggify_fired",
            skip_tmp_cleanup,
            json!({"site": "ecstore.skip_tmp_cleanup"}),
        );
        if !skip_tmp_cleanup {
            let tmp_dir = format!(".rustfs.sys/tmp/{}", req.tx_id);
            let _ = disk.remove_dir_all(&tmp_dir).await;
            let _ = disk.fsync_dir(".rustfs.sys/tmp").await;
        }
        Ok(RpcFrame::new(METHOD_DISK_CLEANUP_TX, Vec::new()))
    }

    async fn handle_cleanup_bkp(&self, req: CleanupBkpReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let obj_dir = format!("{}/{}", req.bucket, req.key);
        let dst_meta = format!("{obj_dir}/xl.meta");
        let bkp_meta = format!("{obj_dir}/xl.meta.bkp");
        let versions_path = format!("{obj_dir}/versions.json");
        let versions_bkp = format!("{obj_dir}/versions.json.bkp");
        let deleted_bkp = format!("{obj_dir}/versions.deleted.json.bkp");

        if let Some(cur_bytes) = read_file_optional(disk, &dst_meta).await?
            && let Ok(cur_meta) = serde_json::from_slice::<XlMeta>(&cur_bytes)
            && cur_meta.generation == req.committed_generation
            && cur_meta.version_id == req.committed_version_id
        {
            let mut mutated = false;
            if let Some(bkp_bytes) = read_file_optional(disk, &bkp_meta).await? {
                let bkp_parsed = serde_json::from_slice::<XlMeta>(&bkp_bytes).ok();
                remove_file_idempotent(disk, &bkp_meta).await?;
                if let Some(old_meta) = bkp_parsed
                    && !old_meta.version_id.is_empty()
                    && old_meta.version_id != cur_meta.version_id
                    && disk.stat(&versions_path).await.is_err()
                {
                    remove_dir_all_idempotent(disk, &format!("{obj_dir}/{}", old_meta.version_id))
                        .await?;
                }
                mutated = true;
            }
            if disk.stat(&versions_bkp).await.is_ok() {
                remove_file_idempotent(disk, &versions_bkp).await?;
                mutated = true;
            }
            if disk.stat(&deleted_bkp).await.is_ok() {
                remove_file_idempotent(disk, &deleted_bkp).await?;
                mutated = true;
            }
            if let Some(ref rm_vid) = req.removed_version_id
                && !rm_vid.is_empty()
                && rm_vid != &cur_meta.version_id
            {
                let rm_dir = format!("{obj_dir}/{rm_vid}");
                if disk.stat(&rm_dir).await.is_ok() {
                    remove_dir_all_idempotent(disk, &rm_dir).await?;
                    mutated = true;
                }
            }
            if mutated {
                disk.fsync_dir(&obj_dir)
                    .await
                    .map_err(|e| NetError::Io(e.to_string()))?;
            }
        }
        Ok(RpcFrame::new(METHOD_DISK_CLEANUP_BKP, Vec::new()))
    }

    async fn handle_reclaim_deleted(&self, req: ReclaimDeletedReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let obj_dir = format!("{}/{}", req.bucket, req.key);
        let dst_meta = format!("{obj_dir}/xl.meta");
        if let Ok(cur_bytes) = disk.read_file(&dst_meta).await
            && let Ok(cur_meta) = serde_json::from_slice::<XlMeta>(&cur_bytes)
            && cur_meta.is_delete_marker
            && cur_meta.generation >= req.delete_generation
            && let Ok(entries) = disk.list_dir(&obj_dir).await
        {
            for entry in entries {
                if entry != "xl.meta" {
                    let entry_path = format!("{obj_dir}/{entry}");
                    if disk.stat(&entry_path).await.is_ok_and(|s| s.is_dir) {
                        let _ = disk.remove_dir_all(&entry_path).await;
                    } else {
                        let _ = disk.remove_file(&entry_path).await;
                    }
                }
            }
            let _ = disk.fsync_dir(&obj_dir).await;
        }
        Ok(RpcFrame::new(METHOD_DISK_RECLAIM_DELETED, Vec::new()))
    }

    async fn handle_read(&self, req: ReadShardReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let delete_watermark = if req.include_watermark {
            read_finalized_delete_watermark(disk, &req.bucket, &req.key)
                .await?
                .unwrap_or(0)
        } else {
            0
        };
        let dst_meta = format!("{}/{}/xl.meta", req.bucket, req.key);
        let resp = match disk.read_file(&dst_meta).await {
            Err(DiskError::NotFound(_)) => ReadShardResp::NotFound { delete_watermark },
            Err(e) => return Err(NetError::Io(e.to_string())),
            Ok(bytes) => match serde_json::from_slice::<XlMeta>(&bytes) {
                Err(_) => ReadShardResp::CorruptMeta {
                    empty: bytes.is_empty(),
                    delete_watermark,
                },
                Ok(meta) => {
                    let shard_bytes = if req.include_data && !meta.is_delete_marker {
                        let part_path =
                            format!("{}/{}/{}/part.1", req.bucket, req.key, meta.version_id);
                        match disk.read_file(&part_path).await {
                            Ok(b) => Some(b.to_vec()),
                            Err(_) => None,
                        }
                    } else {
                        None
                    };
                    ReadShardResp::Found {
                        meta,
                        shard_bytes,
                        delete_watermark,
                    }
                }
            },
        };
        let payload = serde_json::to_vec(&resp).map_err(|e| NetError::Io(e.to_string()))?;
        Ok(RpcFrame::new(METHOD_DISK_READ, payload))
    }

    async fn handle_read_versions(&self, req: ReadVersionsReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let obj_dir = format!("{}/{}", req.bucket, req.key);
        let versions_path = format!("{obj_dir}/versions.json");
        let deleted_path = format!("{obj_dir}/versions.deleted.json");
        let versions = read_versions_file(disk, &versions_path).await?;
        let deleted_version_ids = read_deleted_versions_file(disk, &deleted_path).await?;
        let payload = serde_json::to_vec(&ReadVersionsResp {
            versions,
            deleted_version_ids,
        })
        .map_err(|e| NetError::Io(e.to_string()))?;
        Ok(RpcFrame::new(METHOD_DISK_READ_VERSIONS, payload))
    }

    async fn handle_read_version_shard(
        &self,
        req: ReadVersionShardReq,
    ) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let part_path = format!("{}/{}/{}/part.1", req.bucket, req.key, req.version_id);
        let shard_bytes = read_file_optional(disk, &part_path)
            .await?
            .map(|b| b.to_vec());
        let payload = serde_json::to_vec(&ReadVersionShardResp { shard_bytes })
            .map_err(|e| NetError::Io(e.to_string()))?;
        Ok(RpcFrame::new(METHOD_DISK_READ_VERSION_SHARD, payload))
    }

    async fn handle_list_bucket(&self, req: ListBucketReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        if req.max_entries == Some(0) {
            let payload = serde_json::to_vec(&ListBucketResp {
                metas: Vec::new(),
                corrupt_keys: Vec::new(),
                delete_watermarks: BTreeMap::new(),
                truncated: false,
                last_key: None,
            })
            .map_err(|e| NetError::Io(e.to_string()))?;
            return Ok(RpcFrame::new(METHOD_DISK_LIST_BUCKET, payload));
        }

        let all_watermarks = read_bucket_finalized_delete_watermarks(disk, &req.bucket).await?;
        let passes_filter = |key: &str| -> bool {
            if !key.starts_with(&req.prefix) {
                return false;
            }
            if req.key_after.as_deref().is_some_and(|c| key <= c) {
                return false;
            }
            match (
                req.marker.as_deref(),
                folded_listing_prefix(key, &req.prefix, &req.delimiter),
            ) {
                (Some(m), Some(folded)) => folded > m,
                (Some(m), None) => key > m,
                (None, _) => true,
            }
        };

        let can_subtree_match = |rel_key: &str| -> bool {
            if !req.prefix.is_empty()
                && !rel_key.starts_with(&req.prefix)
                && !(req.prefix.starts_with(rel_key)
                    && req.prefix.as_bytes().get(rel_key.len()) == Some(&b'/'))
            {
                return false;
            }
            let rel_slash = format!("{rel_key}/");
            if let Some(bound) = req.key_after.as_deref()
                && rel_slash.as_str() < bound
                && !bound.starts_with(rel_slash.as_str())
            {
                return false;
            }
            if let Some(m) = req.marker.as_deref() {
                if rel_slash.as_str() < m && !m.starts_with(rel_slash.as_str()) {
                    return false;
                }
                if !req.delimiter.is_empty() && rel_key.starts_with(&req.prefix) {
                    if let Some(folded) =
                        folded_listing_prefix(rel_key, &req.prefix, &req.delimiter)
                    {
                        if folded <= m {
                            return false;
                        }
                    } else if let Some(folded_desc) =
                        folded_listing_prefix(&rel_slash, &req.prefix, &req.delimiter)
                        && rel_key <= m
                        && folded_desc <= m
                    {
                        return false;
                    }
                }
            }
            true
        };

        let (start_dir, start_rel_prefix) = match req.prefix.rsplit_once('/') {
            Some((sub, _)) if !sub.is_empty() => {
                (format!("{}/{sub}", req.bucket), format!("{sub}/"))
            }
            _ => (req.bucket.clone(), String::new()),
        };
        let mut heap: BinaryHeap<Reverse<String>> = BinaryHeap::new();
        match disk.list_dir(&start_dir).await {
            Ok(entries) => {
                if !(start_dir != req.bucket && entries.iter().any(|e| e == "xl.meta")) {
                    for child in entries {
                        if child == "xl.meta.bkp"
                            || (child.starts_with(DELETE_RECEIPT_PREFIX)
                                && child.ends_with(".json"))
                        {
                            continue;
                        }
                        let child_rel = format!("{start_rel_prefix}{child}");
                        if can_subtree_match(&child_rel) {
                            heap.push(Reverse(child_rel));
                        }
                    }
                }
            }
            Err(DiskError::NotFound(_) | DiskError::InvalidPath(_)) => {}
            Err(e) => return Err(NetError::Io(e.to_string())),
        }

        let mut metas = Vec::new();
        let mut corrupt_keys = Vec::new();
        let mut seen_live_entries = BTreeSet::new();
        let mut truncated = false;
        let mut last_key = None;

        while let Some(Reverse(rel_key)) = heap.pop() {
            let dir = format!("{}/{rel_key}", req.bucket);
            let entries = match disk.list_dir(&dir).await {
                Ok(entries) => entries,
                Err(DiskError::NotFound(_) | DiskError::InvalidPath(_)) => continue,
                Err(e) => return Err(NetError::Io(e.to_string())),
            };
            if entries.iter().any(|e| e == "xl.meta") {
                if !passes_filter(&rel_key) {
                    continue;
                }
                if let Some(limit) = req.max_entries
                    && seen_live_entries.len() >= limit
                {
                    truncated = true;
                    break;
                }
                let meta_path = format!("{dir}/xl.meta");
                if let Some(bytes) = read_file_optional(disk, &meta_path).await? {
                    match serde_json::from_slice::<XlMeta>(&bytes) {
                        Ok(meta) => {
                            if !all_watermarks
                                .get(&meta.key)
                                .is_some_and(|&wm_gen| wm_gen >= meta.generation)
                            {
                                last_key = Some(meta.key.clone());
                                let counts_as_live = !meta.is_delete_marker;
                                let entry_key = if counts_as_live {
                                    folded_listing_prefix(&meta.key, &req.prefix, &req.delimiter)
                                        .unwrap_or(&meta.key)
                                        .to_string()
                                } else {
                                    String::new()
                                };
                                metas.push(meta);
                                if counts_as_live {
                                    seen_live_entries.insert(entry_key);
                                    if let Some(limit) = req.max_entries
                                        && seen_live_entries.len() >= limit
                                        && !heap.is_empty()
                                    {
                                        truncated = true;
                                        break;
                                    }
                                }
                            }
                        }
                        Err(_) => {
                            if !all_watermarks.contains_key(&rel_key) {
                                corrupt_keys.push(rel_key);
                            }
                        }
                    }
                }
                continue;
            }
            for child in entries {
                if child == "xl.meta.bkp"
                    || (child.starts_with(DELETE_RECEIPT_PREFIX) && child.ends_with(".json"))
                {
                    continue;
                }
                let child_rel = format!("{rel_key}/{child}");
                if can_subtree_match(&child_rel) {
                    heap.push(Reverse(child_rel));
                }
            }
        }

        let delete_watermarks = all_watermarks
            .into_iter()
            .filter(|(k, _)| {
                passes_filter(k)
                    && (!truncated || last_key.as_deref().is_none_or(|lk| k.as_str() <= lk))
            })
            .collect();

        let payload = serde_json::to_vec(&ListBucketResp {
            metas,
            corrupt_keys,
            delete_watermarks,
            truncated,
            last_key,
        })
        .map_err(|e| NetError::Io(e.to_string()))?;
        Ok(RpcFrame::new(METHOD_DISK_LIST_BUCKET, payload))
    }

    async fn handle_heal_write(&self, req: HealWriteReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let obj_dir = format!("{}/{}", req.meta.bucket, req.meta.key);
        let ver_dir = format!("{obj_dir}/{}", req.meta.version_id);
        let dst_part = format!("{ver_dir}/part.1");
        let dst_meta = format!("{obj_dir}/xl.meta");

        // Never resurrect an object superseded by a finalized DeleteWatermark,
        // even when `force_overwrite_orphan` is set.
        if let Some(wm_gen) =
            read_finalized_delete_watermark(disk, &req.meta.bucket, &req.meta.key).await?
            && wm_gen >= req.meta.generation
        {
            return Err(NetError::Io(format!(
                "refusing heal_write for generation {} <= finalized delete watermark {}",
                req.meta.generation, wm_gen
            )));
        }

        // Never overwrite a strictly newer committed generation during heal
        // unless the cluster proved the local entry is an unrecoverable orphan.
        if !req.force_overwrite_orphan
            && let Ok(existing_bytes) = disk.read_file(&dst_meta).await
            && let Ok(existing_meta) = serde_json::from_slice::<XlMeta>(&existing_bytes)
            && existing_meta.generation > req.meta.generation
        {
            return Ok(RpcFrame::new(METHOD_DISK_HEAL_WRITE, Vec::new()));
        }

        disk.create_dir_all(&obj_dir)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        if !req.meta.is_delete_marker {
            disk.create_dir_all(&ver_dir)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
            disk.write_file(&dst_part, Bytes::from(req.shard_bytes))
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
            disk.fsync_file(&dst_part)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
            disk.fsync_dir(&ver_dir)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
        }
        let meta_bytes =
            Bytes::from(serde_json::to_vec(&req.meta).map_err(|e| NetError::Io(e.to_string()))?);
        disk.write_file(&dst_meta, meta_bytes)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        let full_key = format!("{}/{}", req.meta.bucket, req.meta.key);
        if self.crashes.take_if_armed_on_drive(
            CrashPoint::HealWriteBeforeMetaFsync,
            &full_key,
            &self.node_id,
            req.drive_idx,
        ) {
            disk.crash_and_reboot();
            return Err(NetError::NodeDown(
                "crash:HealWriteBeforeMetaFsync".to_string(),
            ));
        }
        disk.fsync_file(&dst_meta)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        let flat_bkp = format!("{obj_dir}/xl.meta.bkp");
        if let Some(bkp_raw) = read_file_optional(disk, &flat_bkp).await? {
            let old_parsed = serde_json::from_slice::<XlMeta>(&bkp_raw).ok();
            let _ = remove_file_idempotent(disk, &flat_bkp).await;
            if let Some(old_meta) = old_parsed
                && !old_meta.version_id.is_empty()
                && old_meta.version_id != req.meta.version_id
                && req.version_history.is_empty()
                && disk
                    .stat(&format!("{obj_dir}/versions.json"))
                    .await
                    .is_err()
            {
                let _ =
                    remove_dir_all_idempotent(disk, &format!("{obj_dir}/{}", old_meta.version_id))
                        .await;
            }
        }
        for hs in req.historical_shards {
            let hs_dir = format!("{obj_dir}/{}", hs.version_id);
            let hs_part = format!("{hs_dir}/part.1");
            disk.create_dir_all(&hs_dir)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
            disk.write_file(&hs_part, Bytes::from(hs.shard_bytes))
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
            disk.fsync_file(&hs_part)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
            disk.fsync_dir(&hs_dir)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
        }
        if !req.version_history.is_empty() || !req.deleted_version_ids.is_empty() {
            let versions_path = format!("{obj_dir}/versions.json");
            let deleted_path = format!("{obj_dir}/versions.deleted.json");
            let mut deleted_set: BTreeSet<String> = read_deleted_versions_file(disk, &deleted_path)
                .await?
                .into_iter()
                .collect();
            for del_vid in &req.deleted_version_ids {
                deleted_set.insert(del_vid.clone());
                let rm_dir = format!("{obj_dir}/{del_vid}");
                if disk.stat(&rm_dir).await.is_ok() {
                    let _ = remove_dir_all_idempotent(disk, &rm_dir).await;
                }
            }
            if !deleted_set.is_empty() {
                let dvec: Vec<String> = deleted_set.iter().cloned().collect();
                let dbytes = Bytes::from(
                    serde_json::to_vec(&dvec).map_err(|e| NetError::Io(e.to_string()))?,
                );
                disk.write_file(&deleted_path, dbytes)
                    .await
                    .map_err(|e| NetError::Io(e.to_string()))?;
                disk.fsync_file(&deleted_path)
                    .await
                    .map_err(|e| NetError::Io(e.to_string()))?;
            }
            let mut merged = read_versions_file(disk, &versions_path).await?;
            for rec in req.version_history {
                if !merged
                    .iter()
                    .any(|v| v.generation == rec.generation && v.version_id == rec.version_id)
                {
                    merged.push(rec);
                }
            }
            merged.retain(|v| !deleted_set.contains(&v.version_id));
            merged.sort();
            let vbytes =
                Bytes::from(serde_json::to_vec(&merged).map_err(|e| NetError::Io(e.to_string()))?);
            disk.write_file(&versions_path, vbytes)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
            disk.fsync_file(&versions_path)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
        }
        fsync_dir_chain(disk, &obj_dir)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        Ok(RpcFrame::new(METHOD_DISK_HEAL_WRITE, Vec::new()))
    }

    async fn handle_stage_part(&self, req: StagePartReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let dir = multipart_data_dir(&req.upload_id, &req.data_dir);
        let path = multipart_part_path(
            &req.upload_id,
            &req.data_dir,
            req.part_number,
            &req.attempt_id,
        );
        let meta_path = format!("{path}.meta");
        let meta = PartOnDiskMeta {
            part_etag: req.part_etag,
            shard_sha256: req.shard_sha256,
            original_len: req.original_len,
        };
        let meta_bytes =
            Bytes::from(serde_json::to_vec(&meta).map_err(|e| NetError::Io(e.to_string()))?);
        disk.create_dir_all(&dir)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        disk.write_file(&path, Bytes::from(req.shard_bytes))
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        disk.fsync_file(&path)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        disk.write_file(&meta_path, meta_bytes)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        disk.fsync_file(&meta_path)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        fsync_dir_chain(disk, &dir)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        Ok(RpcFrame::new(METHOD_DISK_STAGE_PART, Vec::new()))
    }

    async fn handle_read_part(&self, req: ReadPartReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let path = multipart_part_path(
            &req.upload_id,
            &req.data_dir,
            req.part_number,
            &req.attempt_id,
        );
        let meta_path = format!("{path}.meta");
        let meta_bytes = disk
            .read_file(&meta_path)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        let meta: PartOnDiskMeta = serde_json::from_slice(&meta_bytes)
            .map_err(|e| NetError::Io(format!("corrupt part meta: {e}")))?;
        let data = disk
            .read_file(&path)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        if sha256_hex(&data) != meta.shard_sha256 {
            return Err(NetError::Io("staged part checksum mismatch".to_string()));
        }
        let resp = ReadPartResp {
            part_etag: meta.part_etag,
            shard_sha256: meta.shard_sha256,
            shard_bytes: data.to_vec(),
        };
        let payload = serde_json::to_vec(&resp).map_err(|e| NetError::Io(e.to_string()))?;
        Ok(RpcFrame::new(METHOD_DISK_READ_PART, payload))
    }

    async fn handle_cleanup_part(&self, req: CleanupPartReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let dir = multipart_data_dir(&req.upload_id, &req.data_dir);
        let path = multipart_part_path(
            &req.upload_id,
            &req.data_dir,
            req.part_number,
            &req.attempt_id,
        );
        let meta_path = format!("{path}.meta");
        let _ = disk.remove_file(&path).await;
        let _ = disk.remove_file(&meta_path).await;
        let _ = disk.fsync_dir(&dir).await;
        Ok(RpcFrame::new(METHOD_DISK_CLEANUP_PART, Vec::new()))
    }

    async fn handle_cleanup_mp(&self, req: CleanupMultipartReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let dir = multipart_upload_dir(&req.upload_id);
        let _ = disk.remove_dir_all(&dir).await;
        let _ = disk.fsync_dir(".rustfs.sys/multipart").await;
        Ok(RpcFrame::new(METHOD_DISK_CLEANUP_MP, Vec::new()))
    }

    async fn handle_create_mp(&self, req: CreateMultipartReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        // Persist only `<upload_dir>/xl.meta`; `<upload_dir>/<data_dir>/` is created
        // lazily on `StagePart` so 0-part `ListParts` observes `NotFound` on `<data_dir>/`.
        let dir = multipart_upload_dir(&req.meta.upload_id);
        let meta_path = format!("{dir}/xl.meta");
        let tmp_path = format!("{dir}/xl.meta.tmp");
        let bytes =
            Bytes::from(serde_json::to_vec(&req.meta).map_err(|e| NetError::Io(e.to_string()))?);
        disk.create_dir_all(&dir)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        disk.write_file(&tmp_path, bytes)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        disk.fsync_file(&tmp_path)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        disk.rename(&tmp_path, &meta_path)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        disk.fsync_file(&meta_path)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        fsync_dir_chain(disk, &dir)
            .await
            .map_err(|e| NetError::Io(e.to_string()))?;
        Ok(RpcFrame::new(METHOD_DISK_CREATE_MP, Vec::new()))
    }

    async fn handle_read_mp_meta(&self, req: ReadMpMetaReq) -> Result<RpcFrame, NetError> {
        let encode_status = |status: &DiskMpMetaStatus| -> Result<RpcFrame, NetError> {
            let payload = serde_json::to_vec(status).map_err(|e| NetError::Io(e.to_string()))?;
            Ok(RpcFrame::new(METHOD_DISK_READ_MP_META, payload))
        };

        let disk = self.disk(req.drive_idx)?;
        if disk.is_offline() {
            return encode_status(&DiskMpMetaStatus::Offline);
        }
        let meta_path = format!("{}/xl.meta", multipart_upload_dir(&req.upload_id));
        match disk.read_file(&meta_path).await {
            Ok(raw) => match serde_json::from_slice::<MultipartUploadMeta>(&raw) {
                Ok(meta) => encode_status(&DiskMpMetaStatus::Present(meta)),
                Err(e) => encode_status(&DiskMpMetaStatus::Error(format!(
                    "corrupt multipart xl.meta: {e}"
                ))),
            },
            Err(DiskError::NotFound(_)) => encode_status(&DiskMpMetaStatus::Absent),
            Err(DiskError::Offline) => encode_status(&DiskMpMetaStatus::Offline),
            Err(e) => encode_status(&DiskMpMetaStatus::Error(e.to_string())),
        }
    }

    async fn handle_list_parts(&self, req: ListPartsReq) -> Result<RpcFrame, NetError> {
        let encode_status = |status: &DiskListPartsStatus| -> Result<RpcFrame, NetError> {
            let payload = serde_json::to_vec(status).map_err(|e| NetError::Io(e.to_string()))?;
            Ok(RpcFrame::new(METHOD_DISK_LIST_PARTS, payload))
        };

        let disk = self.disk(req.drive_idx)?;
        if disk.is_offline() {
            return encode_status(&DiskListPartsStatus::Offline);
        }
        let dir = multipart_data_dir(&req.upload_id, &req.data_dir);
        let entries = match disk.list_dir(&dir).await {
            Ok(entries) => entries,
            Err(DiskError::NotFound(_)) => return encode_status(&DiskListPartsStatus::Absent),
            Err(DiskError::Offline) => return encode_status(&DiskListPartsStatus::Offline),
            Err(e) => return encode_status(&DiskListPartsStatus::Error(e.to_string())),
        };

        // Production `SetDisks::list_parts` (`multipart.rs`) only lists directory
        // entries (`reduce_quorum_part_numbers` requires both `part.<N>` and
        // `part.<N>.meta` entries) and `read_parts` reads `part.<N>.meta`; it
        // never reads shard payloads or verifies shard SHA-256 bitrot during `ListParts`.
        let has_part_or_txn_artifact = has_part_directory_artifact(&entries);
        let present_files: BTreeSet<&str> = entries
            .iter()
            .filter(|e| !e.ends_with('/'))
            .map(String::as_str)
            .collect();
        let mut parts = Vec::new();
        for entry in &entries {
            if entry.ends_with('/') {
                continue;
            }
            if let Some(rest) = entry
                .strip_prefix("part.")
                .and_then(|s| s.strip_suffix(".meta"))
                && let Some((part_str, attempt_id)) = rest.split_once('.')
                && let Ok(part_number) = part_str.parse::<u32>()
            {
                let companion_data = format!("part.{part_number}.{attempt_id}");
                if !present_files.contains(companion_data.as_str()) {
                    continue;
                }
                let meta_path = format!("{dir}/{entry}");
                let meta_raw = match disk.read_file(&meta_path).await {
                    Ok(raw) => raw,
                    Err(DiskError::NotFound(_)) => continue,
                    Err(DiskError::Offline) => {
                        return encode_status(&DiskListPartsStatus::Offline);
                    }
                    Err(e) => return encode_status(&DiskListPartsStatus::Error(e.to_string())),
                };
                let meta: PartOnDiskMeta = match serde_json::from_slice(&meta_raw) {
                    Ok(m) => m,
                    Err(e) => {
                        return encode_status(&DiskListPartsStatus::Error(format!(
                            "corrupt part meta {entry}: {e}"
                        )));
                    }
                };
                parts.push(DiskListedPart {
                    part_number,
                    attempt_id: attempt_id.to_string(),
                    etag: meta.part_etag,
                    size: meta.original_len,
                });
            }
        }

        encode_status(&DiskListPartsStatus::Present {
            has_part_or_txn_artifact,
            parts,
        })
    }

    async fn handle_sweep_tmp(&self, req: SweepTmpReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        if let Ok(entries) = disk.list_dir(".rustfs.sys/tmp").await {
            for entry in entries {
                let _ = disk
                    .remove_dir_all(&format!(".rustfs.sys/tmp/{entry}"))
                    .await;
            }
            let _ = disk.fsync_dir(".rustfs.sys/tmp").await;
        }
        for path in disk.all_files() {
            if let Some(dir) = path.strip_suffix("/xl.meta.bkp")
                && !dir.starts_with(".rustfs.sys")
            {
                let sibling_meta = format!("{dir}/xl.meta");
                if let Ok(raw) = disk.read_file(&sibling_meta).await
                    && let Ok(cur_meta) = serde_json::from_slice::<XlMeta>(&raw)
                {
                    let old_parsed = disk
                        .read_file(&path)
                        .await
                        .ok()
                        .and_then(|b| serde_json::from_slice::<XlMeta>(&b).ok());
                    let _ = disk.remove_file(&path).await;
                    if let Some(old_meta) = old_parsed
                        && !old_meta.version_id.is_empty()
                        && old_meta.version_id != cur_meta.version_id
                        && disk.stat(&format!("{dir}/versions.json")).await.is_err()
                    {
                        let _ = disk
                            .remove_dir_all(&format!("{dir}/{}", old_meta.version_id))
                            .await;
                    }
                    let _ = disk.fsync_dir(dir).await;
                }
            }
        }
        Ok(RpcFrame::new(METHOD_DISK_SWEEP_TMP, Vec::new()))
    }

    async fn handle_prepare_absence_delete(
        &self,
        req: PrepareAbsenceDeleteReq,
    ) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let obj_dir = format!("{}/{}", req.bucket, req.key);
        let dst_meta = format!("{obj_dir}/xl.meta");
        if let Some(raw) = read_file_optional(disk, &dst_meta).await? {
            let meta: XlMeta = serde_json::from_slice(&raw).map_err(|e| {
                NetError::Io(format!("corrupt xl.meta during absence prepare: {e}"))
            })?;
            if meta.generation >= req.delete_generation {
                return Err(NetError::Io(format!(
                    "stale absence delete_generation {} <= existing {}",
                    req.delete_generation, meta.generation
                )));
            }
        }
        let flat_bkp = format!("{obj_dir}/xl.meta.bkp");
        if let Some(raw) = read_file_optional(disk, &flat_bkp).await? {
            let bkp: XlMeta = serde_json::from_slice(&raw).map_err(|e| {
                NetError::Io(format!("corrupt xl.meta.bkp during absence prepare: {e}"))
            })?;
            if bkp.generation >= req.delete_generation {
                return Err(NetError::Io(format!(
                    "stale absence delete_generation {} <= flat xl.meta.bkp {}",
                    req.delete_generation, bkp.generation
                )));
            }
        }
        let existing_wm = read_delete_watermark(disk, &req.bucket, &req.key).await?;
        let previous_generation = if let Some(ref wm) = existing_wm {
            if let Some(finalized_gen) = wm.finalized_generation()
                && finalized_gen >= req.delete_generation
            {
                return Err(NetError::Io(format!(
                    "stale absence delete_generation {} <= finalized delete watermark {}",
                    req.delete_generation, finalized_gen
                )));
            }
            // Only record an already-finalized generation as `previous_generation`.
            // If `existing_wm` is already tentative (`pending_tx_id.is_some()`),
            // preserve `existing_wm.previous_generation` instead of saving the
            // aborted/in-flight tentative `wm.delete_generation`, so rollback can
            // NEVER promote a tentative watermark into a finalized tombstone.
            wm.finalized_generation()
        } else {
            None
        };
        let wm = DeleteWatermark {
            bucket: req.bucket,
            key: req.key,
            delete_generation: req.delete_generation,
            previous_generation,
            pending_tx_id: Some(req.tx_id),
        };
        write_delete_watermark_atomic(disk, &wm).await?;
        Ok(RpcFrame::new(
            METHOD_DISK_PREPARE_ABSENCE_DELETE,
            Vec::new(),
        ))
    }

    async fn handle_commit_absence_delete(
        &self,
        req: CommitAbsenceDeleteReq,
    ) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let obj_dir = format!("{}/{}", req.bucket, req.key);
        let dst_meta = format!("{obj_dir}/xl.meta");
        if let Some(raw) = read_file_optional(disk, &dst_meta).await? {
            let meta: XlMeta = serde_json::from_slice(&raw)
                .map_err(|e| NetError::Io(format!("corrupt xl.meta during absence commit: {e}")))?;
            if meta.generation >= req.delete_generation {
                return Err(NetError::Io(format!(
                    "stale absence commit delete_generation {} <= existing {}",
                    req.delete_generation, meta.generation
                )));
            }
        }
        let flat_bkp = format!("{obj_dir}/xl.meta.bkp");
        if let Some(raw) = read_file_optional(disk, &flat_bkp).await? {
            let bkp: XlMeta = serde_json::from_slice(&raw).map_err(|e| {
                NetError::Io(format!("corrupt xl.meta.bkp during absence commit: {e}"))
            })?;
            if bkp.generation >= req.delete_generation {
                return Err(NetError::Io(format!(
                    "stale absence commit delete_generation {} <= flat xl.meta.bkp {}",
                    req.delete_generation, bkp.generation
                )));
            }
        }
        if let Some(existing_wm) = read_delete_watermark(disk, &req.bucket, &req.key).await?
            && let Some(finalized_gen) = existing_wm.finalized_generation()
            && finalized_gen > req.delete_generation
        {
            return Err(NetError::Io(format!(
                "stale absence commit delete_generation {} < finalized delete watermark {}",
                req.delete_generation, finalized_gen
            )));
        }
        let _ = &req.tx_id;
        persist_finalized_delete_watermark(disk, &req.bucket, &req.key, req.delete_generation)
            .await?;
        Ok(RpcFrame::new(METHOD_DISK_COMMIT_ABSENCE_DELETE, Vec::new()))
    }

    async fn handle_rollback_absence_delete(
        &self,
        req: RollbackAbsenceDeleteReq,
    ) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let wm_dir = delete_watermark_dir(&req.bucket);
        let wm_path = delete_watermark_path(&req.bucket, &req.key);
        match read_delete_watermark(disk, &req.bucket, &req.key).await? {
            Some(wm) if wm.pending_tx_id.as_deref() == Some(req.tx_id.as_str()) => {
                if let Some(prev) = wm.previous_generation {
                    let restored = DeleteWatermark {
                        bucket: req.bucket,
                        key: req.key,
                        delete_generation: prev,
                        previous_generation: None,
                        pending_tx_id: None,
                    };
                    write_delete_watermark_atomic(disk, &restored).await?;
                } else {
                    remove_file_idempotent(disk, &wm_path).await?;
                    match disk.fsync_dir(&wm_dir).await {
                        Ok(()) | Err(DiskError::NotFound(_)) => {}
                        Err(e) => return Err(NetError::Io(e.to_string())),
                    }
                }
            }
            Some(wm) if wm.pending_tx_id.is_none() => {
                // Never clobber a finalized watermark, but ensure any previously
                // restored finalized watermark whose fsync failed becomes durable on retry.
                match disk.fsync_file(&wm_path).await {
                    Ok(()) | Err(DiskError::NotFound(_)) => {}
                    Err(e) => return Err(NetError::Io(e.to_string())),
                }
                match fsync_dir_chain(disk, &wm_dir).await {
                    Ok(()) | Err(DiskError::NotFound(_)) => {}
                    Err(e) => return Err(NetError::Io(e.to_string())),
                }
            }
            Some(_) => {
                // Belongs to a different in-flight prepare transaction; do not clobber it.
            }
            None => {
                // Always fsync_dir even on idempotent retry so an earlier volatile unlink
                // whose fsync_dir failed becomes crash-durable across reboot.
                match disk.fsync_dir(&wm_dir).await {
                    Ok(()) | Err(DiskError::NotFound(_)) => {}
                    Err(e) => return Err(NetError::Io(e.to_string())),
                }
            }
        }
        Ok(RpcFrame::new(
            METHOD_DISK_ROLLBACK_ABSENCE_DELETE,
            Vec::new(),
        ))
    }

    async fn handle_absence_delete(&self, req: AbsenceDeleteReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let obj_dir = format!("{}/{}", req.bucket, req.key);
        let dir_existed = list_dir_optional(disk, &obj_dir).await?.is_some();

        let mut meta_to_remove: Option<XlMeta> = None;
        let mut flat_bkp_to_remove: Option<XlMeta> = None;
        if dir_existed {
            let dst_meta = format!("{obj_dir}/xl.meta");
            if let Some(raw) = read_file_optional(disk, &dst_meta).await? {
                let meta: XlMeta = serde_json::from_slice(&raw).map_err(|e| {
                    NetError::Io(format!("corrupt xl.meta during absence delete: {e}"))
                })?;
                if meta.generation >= req.delete_generation {
                    return Err(NetError::Io(format!(
                        "stale absence delete_generation {} <= existing {}",
                        req.delete_generation, meta.generation
                    )));
                }
                meta_to_remove = Some(meta);
            }
            let flat_bkp = format!("{obj_dir}/xl.meta.bkp");
            if let Some(raw) = read_file_optional(disk, &flat_bkp).await? {
                let bkp: XlMeta = serde_json::from_slice(&raw).map_err(|e| {
                    NetError::Io(format!("corrupt xl.meta.bkp during absence delete: {e}"))
                })?;
                if bkp.generation >= req.delete_generation {
                    return Err(NetError::Io(format!(
                        "stale absence delete_generation {} <= flat xl.meta.bkp {}",
                        req.delete_generation, bkp.generation
                    )));
                }
                flat_bkp_to_remove = Some(bkp);
            }
        }

        // Persist durable delete watermark before unlinking metadata/shards so
        // subsequent PUTs after reboot always allocate generation > delete_generation.
        persist_finalized_delete_watermark(disk, &req.bucket, &req.key, req.delete_generation)
            .await?;

        if let Some(meta) = meta_to_remove {
            let dst_meta = format!("{obj_dir}/xl.meta");
            remove_file_idempotent(disk, &dst_meta).await?;
            if !meta.version_id.is_empty() {
                remove_dir_all_idempotent(disk, &format!("{obj_dir}/{}", meta.version_id)).await?;
            }
        }
        if let Some(bkp) = flat_bkp_to_remove {
            let flat_bkp = format!("{obj_dir}/xl.meta.bkp");
            remove_file_idempotent(disk, &flat_bkp).await?;
            if !bkp.version_id.is_empty() {
                remove_dir_all_idempotent(disk, &format!("{obj_dir}/{}", bkp.version_id)).await?;
            }
        }

        if let Some(receipt) = req.receipt {
            disk.create_dir_all(&obj_dir)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
            let rcpt_path = format!(
                "{obj_dir}/{DELETE_RECEIPT_PREFIX}{}.json",
                receipt.receipt_id
            );
            let bytes =
                Bytes::from(serde_json::to_vec(&receipt).map_err(|e| NetError::Io(e.to_string()))?);
            disk.write_file(&rcpt_path, bytes)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
            disk.fsync_file(&rcpt_path)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
            fsync_dir_chain(disk, &obj_dir)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
        } else {
            prune_empty_obj_dir_and_fsync(disk, &req.bucket, &req.key).await?;
        }
        Ok(RpcFrame::new(METHOD_DISK_ABSENCE_DELETE, Vec::new()))
    }

    async fn handle_inspect_key_dir(&self, req: InspectKeyDirReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let obj_dir = format!("{}/{}", req.bucket, req.key);
        let entries = match disk.list_dir(&obj_dir).await {
            Ok(entries) => entries,
            Err(DiskError::NotFound(_)) => {
                let resp = InspectKeyDirResp {
                    dir_exists: false,
                    is_raw_file: false,
                    meta: None,
                    corrupt_meta: false,
                    flat_bkp_meta: None,
                    rollback_backups: Vec::new(),
                    receipts: Vec::new(),
                    other_entries: Vec::new(),
                };
                let payload = serde_json::to_vec(&resp).map_err(|e| NetError::Io(e.to_string()))?;
                return Ok(RpcFrame::new(METHOD_DISK_INSPECT_KEY_DIR, payload));
            }
            Err(DiskError::InvalidPath(_)) => {
                let resp = InspectKeyDirResp {
                    dir_exists: false,
                    is_raw_file: true,
                    meta: None,
                    corrupt_meta: false,
                    flat_bkp_meta: None,
                    rollback_backups: Vec::new(),
                    receipts: Vec::new(),
                    other_entries: vec![req.key.clone()],
                };
                let payload = serde_json::to_vec(&resp).map_err(|e| NetError::Io(e.to_string()))?;
                return Ok(RpcFrame::new(METHOD_DISK_INSPECT_KEY_DIR, payload));
            }
            Err(e) => return Err(NetError::Io(e.to_string())),
        };

        let mut meta = None;
        let mut corrupt_meta = false;
        let mut flat_bkp_meta = None;
        let mut rollback_backups = Vec::new();
        let mut rollback_dirs = BTreeSet::new();
        let mut receipts = Vec::new();
        let mut receipt_files = BTreeSet::new();
        let mut other_entries = Vec::new();

        if entries.iter().any(|e| e == "xl.meta") {
            match disk.read_file(&format!("{obj_dir}/xl.meta")).await {
                Ok(raw) => match serde_json::from_slice::<XlMeta>(&raw) {
                    Ok(m) => meta = Some(m),
                    Err(_) => corrupt_meta = true,
                },
                Err(DiskError::NotFound(_)) => {}
                Err(DiskError::InvalidPath(_)) => corrupt_meta = true,
                Err(e) => return Err(NetError::Io(e.to_string())),
            }
        }
        if entries.iter().any(|e| e == "xl.meta.bkp") {
            match disk.read_file(&format!("{obj_dir}/xl.meta.bkp")).await {
                Ok(raw) => match serde_json::from_slice::<XlMeta>(&raw) {
                    Ok(m) => flat_bkp_meta = Some(m),
                    Err(_) => other_entries.push("xl.meta.bkp".to_string()),
                },
                Err(DiskError::NotFound(_)) => {}
                Err(DiskError::InvalidPath(_)) => other_entries.push("xl.meta.bkp".to_string()),
                Err(e) => return Err(NetError::Io(e.to_string())),
            }
        }

        for entry in &entries {
            if entry == "xl.meta" || entry == "xl.meta.bkp" {
                continue;
            }
            if entry.starts_with(DELETE_RECEIPT_PREFIX) && entry.ends_with(".json") {
                match disk.read_file(&format!("{obj_dir}/{entry}")).await {
                    Ok(raw) => match serde_json::from_slice::<DeleteReceipt>(&raw) {
                        Ok(rcpt) => {
                            receipt_files.insert(entry.clone());
                            receipts.push(rcpt);
                        }
                        Err(_) => other_entries.push(entry.clone()),
                    },
                    Err(DiskError::NotFound(_)) => {}
                    Err(DiskError::InvalidPath(_)) => other_entries.push(entry.clone()),
                    Err(e) => return Err(NetError::Io(e.to_string())),
                }
                continue;
            }
            let nested_bkp = format!("{obj_dir}/{entry}/xl.meta.bkp");
            match disk.read_file(&nested_bkp).await {
                Ok(raw) => match serde_json::from_slice::<RollbackBackupMeta>(&raw) {
                    Ok(rb) => {
                        rollback_dirs.insert(entry.clone());
                        rollback_backups.push((entry.clone(), rb));
                    }
                    Err(_) => other_entries.push(format!("{entry}/xl.meta.bkp")),
                },
                Err(DiskError::NotFound(_)) => {}
                Err(DiskError::InvalidPath(_)) => {
                    other_entries.push(format!("{entry}/xl.meta.bkp"));
                }
                Err(e) => return Err(NetError::Io(e.to_string())),
            }
        }

        let mut owned_data_dirs = BTreeSet::new();
        if let Some(ref m) = meta {
            owned_data_dirs.insert(m.version_id.clone());
        }
        if let Some(ref b) = flat_bkp_meta {
            owned_data_dirs.insert(b.version_id.clone());
        }
        for (_, rb) in &rollback_backups {
            if rb.is_pure_write_rollback {
                owned_data_dirs.insert(rb.old_data_dir.clone());
                owned_data_dirs.insert(rb.new_data_dir.clone());
            }
        }

        for entry in &entries {
            if entry == "xl.meta"
                || entry == "xl.meta.bkp"
                || rollback_dirs.contains(entry)
                || receipt_files.contains(entry)
                || owned_data_dirs.contains(entry)
            {
                continue;
            }
            other_entries.push(entry.clone());
        }

        let resp = InspectKeyDirResp {
            dir_exists: true,
            is_raw_file: false,
            meta,
            corrupt_meta,
            flat_bkp_meta,
            rollback_backups,
            receipts,
            other_entries,
        };
        let payload = serde_json::to_vec(&resp).map_err(|e| NetError::Io(e.to_string()))?;
        Ok(RpcFrame::new(METHOD_DISK_INSPECT_KEY_DIR, payload))
    }

    async fn handle_settle_absence(&self, req: SettleAbsenceReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let obj_dir = format!("{}/{}", req.bucket, req.key);
        let Some(entries) = list_dir_optional(disk, &obj_dir).await? else {
            persist_finalized_delete_watermark(disk, &req.bucket, &req.key, req.delete_generation)
                .await?;
            prune_empty_obj_dir_and_fsync(disk, &req.bucket, &req.key).await?;
            let resp = SettleAbsenceResp {
                adopted_superseded_meta: false,
                settled_rollback_backups: 0,
            };
            let payload = serde_json::to_vec(&resp).map_err(|e| NetError::Io(e.to_string()))?;
            return Ok(RpcFrame::new(METHOD_DISK_SETTLE_ABSENCE, payload));
        };

        // Validate every metadata and rollback backup entry BEFORE mutating disk (fail closed).
        let dst_meta = format!("{obj_dir}/xl.meta");
        let meta_to_settle = match read_file_optional(disk, &dst_meta).await? {
            None => None,
            Some(raw) => {
                let meta: XlMeta = serde_json::from_slice(&raw).map_err(|e| {
                    NetError::Io(format!("corrupt xl.meta during settle_absence: {e}"))
                })?;
                if meta.generation >= req.delete_generation {
                    return Err(NetError::Io(format!(
                        "refusing to settle xl.meta generation {} >= delete_generation {}",
                        meta.generation, req.delete_generation
                    )));
                }
                Some(meta)
            }
        };

        let flat_bkp = format!("{obj_dir}/xl.meta.bkp");
        let flat_bkp_to_settle = match read_file_optional(disk, &flat_bkp).await? {
            None => None,
            Some(raw) => {
                let bkp: XlMeta = serde_json::from_slice(&raw).map_err(|e| {
                    NetError::Io(format!("corrupt xl.meta.bkp during settle_absence: {e}"))
                })?;
                if bkp.generation >= req.delete_generation {
                    return Err(NetError::Io(format!(
                        "refusing to settle flat xl.meta.bkp generation {} >= delete_generation {}",
                        bkp.generation, req.delete_generation
                    )));
                }
                Some(bkp)
            }
        };

        let mut nested_to_settle = Vec::new();
        for entry in entries {
            if entry == "xl.meta" || entry == "xl.meta.bkp" {
                continue;
            }
            let nested_bkp = format!("{obj_dir}/{entry}/xl.meta.bkp");
            match disk.read_file(&nested_bkp).await {
                Ok(raw) => {
                    let rb: RollbackBackupMeta = serde_json::from_slice(&raw).map_err(|e| {
                        NetError::Io(format!(
                            "corrupt rollback backup {entry}/xl.meta.bkp during settle_absence: {e}"
                        ))
                    })?;
                    if !rb.is_pure_write_rollback
                        || rb.old_generation >= req.delete_generation
                        || rb.new_generation >= req.delete_generation
                    {
                        return Err(NetError::Io(format!(
                            "refusing to settle rollback backup {entry} (pure={}, old_gen={}, new_gen={}) against delete_generation {}",
                            rb.is_pure_write_rollback,
                            rb.old_generation,
                            rb.new_generation,
                            req.delete_generation
                        )));
                    }
                    nested_to_settle.push((entry, rb));
                }
                Err(DiskError::NotFound(_)) => {}
                Err(e) => return Err(NetError::Io(e.to_string())),
            }
        }

        persist_finalized_delete_watermark(disk, &req.bucket, &req.key, req.delete_generation)
            .await?;

        let mut adopted_superseded_meta = false;
        let mut settled_rollback_backups = 0usize;

        if let Some(meta) = meta_to_settle {
            remove_file_idempotent(disk, &dst_meta).await?;
            if !meta.version_id.is_empty() {
                remove_dir_all_idempotent(disk, &format!("{obj_dir}/{}", meta.version_id)).await?;
            }
            adopted_superseded_meta = true;
        }

        if let Some(bkp) = flat_bkp_to_settle {
            remove_file_idempotent(disk, &flat_bkp).await?;
            if !bkp.version_id.is_empty() {
                remove_dir_all_idempotent(disk, &format!("{obj_dir}/{}", bkp.version_id)).await?;
            }
            settled_rollback_backups += 1;
        }

        for (entry, rb) in nested_to_settle {
            remove_dir_all_idempotent(disk, &format!("{obj_dir}/{entry}")).await?;
            if !rb.old_data_dir.is_empty() {
                remove_dir_all_idempotent(disk, &format!("{obj_dir}/{}", rb.old_data_dir)).await?;
            }
            if !rb.new_data_dir.is_empty() {
                remove_dir_all_idempotent(disk, &format!("{obj_dir}/{}", rb.new_data_dir)).await?;
            }
            settled_rollback_backups += 1;
        }

        prune_empty_obj_dir_and_fsync(disk, &req.bucket, &req.key).await?;

        let resp = SettleAbsenceResp {
            adopted_superseded_meta,
            settled_rollback_backups,
        };
        let payload = serde_json::to_vec(&resp).map_err(|e| NetError::Io(e.to_string()))?;
        Ok(RpcFrame::new(METHOD_DISK_SETTLE_ABSENCE, payload))
    }

    async fn handle_reclaim_rollback(&self, req: ReclaimRollbackReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let obj_dir = format!("{}/{}", req.bucket, req.key);
        let Some(entries) = list_dir_optional(disk, &obj_dir).await? else {
            fsync_dir_or_parent_bucket(disk, &req.bucket, &req.key).await?;
            let resp = ReclaimRollbackResp {
                reclaimed_backups: 0,
            };
            let payload = serde_json::to_vec(&resp).map_err(|e| NetError::Io(e.to_string()))?;
            return Ok(RpcFrame::new(METHOD_DISK_RECLAIM_ROLLBACK, payload));
        };

        let mut reclaimed_backups = 0usize;

        let flat_bkp = format!("{obj_dir}/xl.meta.bkp");
        if let Some(raw) = read_file_optional(disk, &flat_bkp).await? {
            let bkp: XlMeta = serde_json::from_slice(&raw).map_err(|e| {
                NetError::Io(format!("corrupt xl.meta.bkp during reclaim_rollback: {e}"))
            })?;
            if bkp.generation < req.quorum_generation {
                remove_file_idempotent(disk, &flat_bkp).await?;
                if !bkp.version_id.is_empty() && bkp.version_id != req.quorum_data_dir {
                    remove_dir_all_idempotent(disk, &format!("{obj_dir}/{}", bkp.version_id))
                        .await?;
                }
                reclaimed_backups += 1;
            }
        }

        for entry in entries {
            if entry == "xl.meta" || entry == "xl.meta.bkp" {
                continue;
            }
            let nested_bkp = format!("{obj_dir}/{entry}/xl.meta.bkp");
            match disk.read_file(&nested_bkp).await {
                Ok(raw) => {
                    let rb: RollbackBackupMeta = serde_json::from_slice(&raw).map_err(|e| {
                        NetError::Io(format!(
                            "corrupt rollback backup {entry}/xl.meta.bkp during reclaim_rollback: {e}"
                        ))
                    })?;
                    if rb.is_pure_write_rollback
                        && rb.old_generation < req.quorum_generation
                        && rb.old_data_dir != req.quorum_data_dir
                    {
                        remove_dir_all_idempotent(disk, &format!("{obj_dir}/{entry}")).await?;
                        if !rb.old_data_dir.is_empty() {
                            remove_dir_all_idempotent(
                                disk,
                                &format!("{obj_dir}/{}", rb.old_data_dir),
                            )
                            .await?;
                        }
                        reclaimed_backups += 1;
                    }
                }
                Err(DiskError::NotFound(_)) => {}
                Err(e) => return Err(NetError::Io(e.to_string())),
            }
        }

        // Always durably fsync the directory (or its parent bucket dir if removed),
        // even when `reclaimed_backups == 0` on retry after an earlier failed `fsync_dir`,
        // so `crash_and_reboot()` cannot resurrect reclaimed backups.
        fsync_dir_or_parent_bucket(disk, &req.bucket, &req.key).await?;
        let resp = ReclaimRollbackResp { reclaimed_backups };
        let payload = serde_json::to_vec(&resp).map_err(|e| NetError::Io(e.to_string()))?;
        Ok(RpcFrame::new(METHOD_DISK_RECLAIM_ROLLBACK, payload))
    }

    async fn handle_delete_bucket(&self, req: DeleteBucketReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let remaining = match disk.list_dir(&req.bucket).await {
            Ok(entries) if entries.is_empty() => {
                if !req.dry_run {
                    disk.remove_dir_all(&req.bucket)
                        .await
                        .map_err(|e| NetError::Io(e.to_string()))?;
                    disk.fsync_dir("")
                        .await
                        .map_err(|e| NetError::Io(e.to_string()))?;
                }
                Vec::new()
            }
            Ok(entries) => entries,
            Err(DiskError::NotFound(_)) => {
                if !req.dry_run {
                    // Ensure a prior volatile bucket removal whose root fsync failed
                    // becomes crash-durable on retry instead of resurrecting on reboot.
                    disk.fsync_dir("")
                        .await
                        .map_err(|e| NetError::Io(e.to_string()))?;
                }
                Vec::new()
            }
            Err(e) => return Err(NetError::Io(e.to_string())),
        };
        let resp = DeleteBucketResp { remaining };
        let payload = serde_json::to_vec(&resp).map_err(|e| NetError::Io(e.to_string()))?;
        Ok(RpcFrame::new(METHOD_DISK_DELETE_BUCKET, payload))
    }

    async fn handle_discover_bucket_entries(
        &self,
        req: DiscoverBucketEntriesReq,
    ) -> Result<RpcFrame, NetError> {
        enum WalkFrame {
            Visit(String),
            FinalizeDir {
                rel_path: String,
                start_obj_len: usize,
                start_raw_len: usize,
            },
        }

        let disk = self.disk(req.drive_idx)?;
        let Some(top_entries) = list_dir_optional(disk, &req.bucket).await? else {
            let resp = DiscoverBucketEntriesResp {
                object_keys: Vec::new(),
                raw_entries: Vec::new(),
            };
            let payload = serde_json::to_vec(&resp).map_err(|e| NetError::Io(e.to_string()))?;
            return Ok(RpcFrame::new(METHOD_DISK_DISCOVER_BUCKET_ENTRIES, payload));
        };

        let mut object_keys = Vec::new();
        let mut raw_entries = Vec::new();
        let mut stack: Vec<WalkFrame> = top_entries
            .into_iter()
            .rev()
            .map(WalkFrame::Visit)
            .collect();

        while let Some(frame) = stack.pop() {
            match frame {
                WalkFrame::Visit(rel) => {
                    let full = format!("{}/{rel}", req.bucket);
                    let children = match disk.list_dir(&full).await {
                        Ok(children) => children,
                        Err(DiskError::NotFound(_)) => continue,
                        Err(DiskError::InvalidPath(_)) => {
                            raw_entries.push(rel);
                            continue;
                        }
                        Err(e) => return Err(NetError::Io(e.to_string())),
                    };

                    let mut is_obj_dir = children.iter().any(|c| {
                        c == "xl.meta"
                            || c == "xl.meta.bkp"
                            || (c.starts_with(DELETE_RECEIPT_PREFIX) && c.ends_with(".json"))
                    });
                    if !is_obj_dir {
                        for child in &children {
                            let nested_bkp = format!("{full}/{child}/xl.meta.bkp");
                            match disk.read_file(&nested_bkp).await {
                                Ok(_) | Err(DiskError::InvalidPath(_)) => {
                                    is_obj_dir = true;
                                    break;
                                }
                                Err(DiskError::NotFound(_)) => {}
                                Err(e) => return Err(NetError::Io(e.to_string())),
                            }
                        }
                    }

                    if is_obj_dir {
                        object_keys.push(rel);
                    } else if children.is_empty() {
                        raw_entries.push(rel);
                    } else {
                        stack.push(WalkFrame::FinalizeDir {
                            rel_path: rel.clone(),
                            start_obj_len: object_keys.len(),
                            start_raw_len: raw_entries.len(),
                        });
                        for child in children.into_iter().rev() {
                            stack.push(WalkFrame::Visit(format!("{rel}/{child}")));
                        }
                    }
                }
                WalkFrame::FinalizeDir {
                    rel_path,
                    start_obj_len,
                    start_raw_len,
                } => {
                    if object_keys.len() == start_obj_len {
                        raw_entries.truncate(start_raw_len);
                        raw_entries.push(rel_path);
                    }
                }
            }
        }

        let resp = DiscoverBucketEntriesResp {
            object_keys,
            raw_entries,
        };
        let payload = serde_json::to_vec(&resp).map_err(|e| NetError::Io(e.to_string()))?;
        Ok(RpcFrame::new(METHOD_DISK_DISCOVER_BUCKET_ENTRIES, payload))
    }

    async fn handle_bucket_exists(&self, req: BucketExistsReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let exists = match disk.stat(&req.bucket).await {
            Ok(stat) => stat.is_dir,
            Err(DiskError::NotFound(_)) => false,
            Err(e) => return Err(NetError::Io(e.to_string())),
        };
        let resp = BucketExistsResp { exists };
        let payload = serde_json::to_vec(&resp).map_err(|e| NetError::Io(e.to_string()))?;
        Ok(RpcFrame::new(METHOD_DISK_BUCKET_EXISTS, payload))
    }

    async fn handle_adopt_commit(&self, req: AdoptCommitReq) -> Result<RpcFrame, NetError> {
        let disk = self.disk(req.drive_idx)?;
        let obj_dir = format!("{}/{}", req.bucket, req.key);
        let settle_max_gen = req
            .cleanup_max_delete_generation
            .max(req.receipt.delete_generation);
        let Some(entries) = list_dir_optional(disk, &obj_dir).await? else {
            if req.receipt.kind == DeleteReceiptKind::CommitAuthority && settle_max_gen > 0 {
                persist_finalized_delete_watermark(disk, &req.bucket, &req.key, settle_max_gen)
                    .await?;
            }
            prune_empty_obj_dir_and_fsync(disk, &req.bucket, &req.key).await?;
            let status = AdoptCommitStatus::Adopted {
                adopted_superseded_meta: false,
                settled_rollback_backups: 0,
                removed_receipts: 0,
            };
            let payload = serde_json::to_vec(&status).map_err(|e| NetError::Io(e.to_string()))?;
            return Ok(RpcFrame::new(METHOD_DISK_ADOPT_COMMIT, payload));
        };

        // Validate xl.meta, flat xl.meta.bkp, receipts, and nested rollback backups BEFORE mutating disk.
        let dst_meta = format!("{obj_dir}/xl.meta");
        let meta_to_adopt = match read_file_optional(disk, &dst_meta).await? {
            None => None,
            Some(raw) => {
                let meta: XlMeta = serde_json::from_slice(&raw).map_err(|e| {
                    NetError::Io(format!("corrupt xl.meta during adopt_commit: {e}"))
                })?;
                if req.receipt.kind == DeleteReceiptKind::WitnessOnly
                    || meta.generation >= req.receipt.delete_generation
                {
                    let status = AdoptCommitStatus::OutdatedXLMeta {
                        local_generation: meta.generation,
                        local_version_id: meta.version_id,
                        receipt_delete_generation: req.receipt.delete_generation,
                        receipt_kind: req.receipt.kind,
                    };
                    let payload =
                        serde_json::to_vec(&status).map_err(|e| NetError::Io(e.to_string()))?;
                    return Ok(RpcFrame::new(METHOD_DISK_ADOPT_COMMIT, payload));
                }
                Some(meta)
            }
        };

        let flat_bkp = format!("{obj_dir}/xl.meta.bkp");
        let flat_bkp_to_settle = match read_file_optional(disk, &flat_bkp).await? {
            None => None,
            Some(raw) => {
                let bkp: XlMeta = serde_json::from_slice(&raw).map_err(|e| {
                    NetError::Io(format!("corrupt xl.meta.bkp during adopt_commit: {e}"))
                })?;
                if req.receipt.kind != DeleteReceiptKind::CommitAuthority
                    || bkp.generation >= settle_max_gen
                {
                    return Err(NetError::Io(format!(
                        "refusing to settle flat xl.meta.bkp generation {} against receipt kind {:?} / gen {}",
                        bkp.generation, req.receipt.kind, settle_max_gen
                    )));
                }
                Some(bkp)
            }
        };

        let mut receipts_to_remove = Vec::new();
        let mut nested_to_settle = Vec::new();
        for entry in entries {
            if entry == "xl.meta" || entry == "xl.meta.bkp" {
                continue;
            }
            if entry.starts_with(DELETE_RECEIPT_PREFIX) && entry.ends_with(".json") {
                let rcpt_path = format!("{obj_dir}/{entry}");
                if let Some(raw) = read_file_optional(disk, &rcpt_path).await? {
                    let rcpt: DeleteReceipt = serde_json::from_slice(&raw).map_err(|e| {
                        NetError::Io(format!(
                            "corrupt delete receipt {entry} during adopt_commit: {e}"
                        ))
                    })?;
                    if rcpt.delete_generation <= settle_max_gen {
                        receipts_to_remove.push(rcpt_path);
                    }
                }
                continue;
            }
            let nested_bkp = format!("{obj_dir}/{entry}/xl.meta.bkp");
            match disk.read_file(&nested_bkp).await {
                Ok(raw) => {
                    let rb: RollbackBackupMeta = serde_json::from_slice(&raw).map_err(|e| {
                        NetError::Io(format!(
                            "corrupt rollback backup {entry}/xl.meta.bkp during adopt_commit: {e}"
                        ))
                    })?;
                    if req.receipt.kind != DeleteReceiptKind::CommitAuthority
                        || !rb.is_pure_write_rollback
                        || rb.old_generation >= settle_max_gen
                        || rb.new_generation >= settle_max_gen
                    {
                        return Err(NetError::Io(format!(
                            "refusing to settle rollback backup {entry} (pure={}, old_gen={}, new_gen={}) against receipt kind {:?} / gen {}",
                            rb.is_pure_write_rollback,
                            rb.old_generation,
                            rb.new_generation,
                            req.receipt.kind,
                            settle_max_gen
                        )));
                    }
                    nested_to_settle.push((entry, rb));
                }
                Err(DiskError::NotFound(_)) => {}
                Err(e) => return Err(NetError::Io(e.to_string())),
            }
        }

        if req.receipt.kind == DeleteReceiptKind::CommitAuthority && settle_max_gen > 0 {
            persist_finalized_delete_watermark(disk, &req.bucket, &req.key, settle_max_gen).await?;
        }

        let mut adopted_superseded_meta = false;
        let mut settled_rollback_backups = 0usize;
        let mut removed_receipts = 0usize;

        if let Some(meta) = meta_to_adopt {
            remove_file_idempotent(disk, &dst_meta).await?;
            if !meta.version_id.is_empty() {
                remove_dir_all_idempotent(disk, &format!("{obj_dir}/{}", meta.version_id)).await?;
            }
            adopted_superseded_meta = true;
        }

        if let Some(bkp) = flat_bkp_to_settle {
            remove_file_idempotent(disk, &flat_bkp).await?;
            if !bkp.version_id.is_empty() {
                remove_dir_all_idempotent(disk, &format!("{obj_dir}/{}", bkp.version_id)).await?;
            }
            settled_rollback_backups += 1;
        }

        for rcpt_path in receipts_to_remove {
            remove_file_idempotent(disk, &rcpt_path).await?;
            removed_receipts += 1;
        }

        for (entry, rb) in nested_to_settle {
            remove_dir_all_idempotent(disk, &format!("{obj_dir}/{entry}")).await?;
            if !rb.old_data_dir.is_empty() {
                remove_dir_all_idempotent(disk, &format!("{obj_dir}/{}", rb.old_data_dir)).await?;
            }
            if !rb.new_data_dir.is_empty() {
                remove_dir_all_idempotent(disk, &format!("{obj_dir}/{}", rb.new_data_dir)).await?;
            }
            settled_rollback_backups += 1;
        }

        prune_empty_obj_dir_and_fsync(disk, &req.bucket, &req.key).await?;

        let status = AdoptCommitStatus::Adopted {
            adopted_superseded_meta,
            settled_rollback_backups,
            removed_receipts,
        };
        let payload = serde_json::to_vec(&status).map_err(|e| NetError::Io(e.to_string()))?;
        Ok(RpcFrame::new(METHOD_DISK_ADOPT_COMMIT, payload))
    }
}

#[async_trait]
impl RpcHandler for NodeRpcServer {
    async fn handle(&self, from: &str, request: RpcFrame) -> Result<RpcFrame, NetError> {
        let extra_yield = self
            .buggify
            .should_fire_with_prob("ecstore.extra_rpc_yield", 0.15);
        self.probes.sometimes(
            "ecstore.buggify_fired",
            extra_yield,
            json!({"site": "ecstore.extra_rpc_yield"}),
        );
        if extra_yield {
            tokio::task::yield_now().await;
        }
        match request.method.as_str() {
            METHOD_LOCK_ACQUIRE | METHOD_LOCK_CONFIRM | METHOD_LOCK_RELEASE => {
                self.locks.handle(from, request).await
            }
            METHOD_DISK_STAGE => {
                let req: CommitShardReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_stage(req).await
            }
            METHOD_DISK_COMMIT => {
                let req: CommitShardReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_commit(req).await
            }
            METHOD_DISK_ROLLBACK => {
                let req: RollbackMetaReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_rollback(req).await
            }
            METHOD_DISK_CLEANUP_TX => {
                let req: CleanupTxReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_cleanup_tx(req).await
            }
            METHOD_DISK_CLEANUP_BKP => {
                let req: CleanupBkpReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_cleanup_bkp(req).await
            }
            METHOD_DISK_RECLAIM_DELETED => {
                let req: ReclaimDeletedReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_reclaim_deleted(req).await
            }
            METHOD_DISK_READ => {
                let req: ReadShardReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_read(req).await
            }
            METHOD_DISK_READ_VERSIONS => {
                let req: ReadVersionsReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_read_versions(req).await
            }
            METHOD_DISK_READ_VERSION_SHARD => {
                let req: ReadVersionShardReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_read_version_shard(req).await
            }
            METHOD_DISK_LIST_BUCKET => {
                let req: ListBucketReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_list_bucket(req).await
            }
            METHOD_DISK_HEAL_WRITE => {
                let req: HealWriteReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_heal_write(req).await
            }
            METHOD_DISK_STAGE_PART => {
                let req: StagePartReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_stage_part(req).await
            }
            METHOD_DISK_READ_PART => {
                let req: ReadPartReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_read_part(req).await
            }
            METHOD_DISK_CREATE_MP => {
                let req: CreateMultipartReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_create_mp(req).await
            }
            METHOD_DISK_READ_MP_META => {
                let req: ReadMpMetaReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_read_mp_meta(req).await
            }
            METHOD_DISK_LIST_PARTS => {
                let req: ListPartsReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_list_parts(req).await
            }
            METHOD_DISK_CLEANUP_MP => {
                let req: CleanupMultipartReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_cleanup_mp(req).await
            }
            METHOD_DISK_CLEANUP_PART => {
                let req: CleanupPartReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_cleanup_part(req).await
            }
            METHOD_DISK_SWEEP_TMP => {
                let req: SweepTmpReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_sweep_tmp(req).await
            }
            METHOD_DISK_PREPARE_ABSENCE_DELETE => {
                let req: PrepareAbsenceDeleteReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_prepare_absence_delete(req).await
            }
            METHOD_DISK_COMMIT_ABSENCE_DELETE => {
                let req: CommitAbsenceDeleteReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_commit_absence_delete(req).await
            }
            METHOD_DISK_ROLLBACK_ABSENCE_DELETE => {
                let req: RollbackAbsenceDeleteReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_rollback_absence_delete(req).await
            }
            METHOD_DISK_ABSENCE_DELETE => {
                let req: AbsenceDeleteReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_absence_delete(req).await
            }
            METHOD_DISK_INSPECT_KEY_DIR => {
                let req: InspectKeyDirReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_inspect_key_dir(req).await
            }
            METHOD_DISK_SETTLE_ABSENCE => {
                let req: SettleAbsenceReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_settle_absence(req).await
            }
            METHOD_DISK_RECLAIM_ROLLBACK => {
                let req: ReclaimRollbackReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_reclaim_rollback(req).await
            }
            METHOD_DISK_DELETE_BUCKET => {
                let req: DeleteBucketReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_delete_bucket(req).await
            }
            METHOD_DISK_DISCOVER_BUCKET_ENTRIES => {
                let req: DiscoverBucketEntriesReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_discover_bucket_entries(req).await
            }
            METHOD_DISK_BUCKET_EXISTS => {
                let req: BucketExistsReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_bucket_exists(req).await
            }
            METHOD_DISK_ADOPT_COMMIT => {
                let req: AdoptCommitReq = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                self.handle_adopt_commit(req).await
            }
            other => Err(NetError::Io(format!("unknown RPC method: {other}"))),
        }
    }
}

/// Active multipart upload metadata tracked on the coordinator.
#[derive(Clone, Debug)]
struct MultipartSession {
    bucket: String,
    key: String,
    data_dir: String,
    require_sha256: bool,
    ssec_key_md5: Option<String>,
    checksum_algo: ChecksumAlgorithm,
    parts: BTreeMap<u32, MultipartPart>,
}

pub(crate) enum PartChecksum<'a> {
    Crc32,
    Sha256(&'a str),
}

#[derive(Clone, Debug)]
struct MultipartPart {
    attempt_id: String,
    etag: String,
    original_len: usize,
    plain_len: usize,
    part_checksum: String,
}

/// Reason a background repair intent was emitted by `SimCluster`'s data path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MrfReason {
    DegradedWrite,
    DegradedDelete,
    ReadRepairBitrot,
    ReadRepairDegraded,
    CorruptMeta,
}

/// Real data-path MRF / inline Read-Repair intent emitted by [`SimCluster`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MrfIntent {
    pub bucket: String,
    pub key: String,
    pub version_id: String,
    pub generation: u64,
    pub reason: MrfReason,
    pub enqueued_ns: u64,
}

/// Optional cluster simulation configuration controlling discrete-event time and
/// per-drive latency/IOPS/bandwidth contention modeling.
#[derive(Clone, Debug)]
pub struct ClusterSimConfig {
    pub auto_advance_clock: bool,
    pub disk_perf: Option<DiskPerfConfig>,
    pub buggify_prob: f64,
}

impl Default for ClusterSimConfig {
    fn default() -> Self {
        Self {
            auto_advance_clock: true,
            disk_perf: None,
            buggify_prob: 0.35,
        }
    }
}

/// A simulated multi-node RustFS cluster wired over deterministic runtime traits.
pub struct SimCluster {
    pub topology: TopologySpec,
    pub clock: SimClock,
    pub rng: SimRng,
    pub network: SimNetwork,
    pub nodes: BTreeMap<String, SimNodeEnv>,
    pub lock_services: BTreeMap<String, NodeLockService>,
    pub crashes: CrashRegistry,
    pub buggify: Buggify,
    pub probes: ProbeRegistry,
    pub mrf_intents: Arc<Mutex<Vec<MrfIntent>>>,
    pub read_repair_intents: Arc<Mutex<Vec<MrfIntent>>>,
    pub delete_recovery_set_id: ErasureSetId,
    pub delete_recovery: Arc<Mutex<DeleteRecoveryRuntime>>,
    upgrade_parity_on_offline_drives: Arc<AtomicBool>,
    pre_rename_barrier: Arc<Mutex<Option<Arc<CommitPreRenameBarrier>>>>,
    disable_conditional_rename_fence: Arc<AtomicBool>,
    post_stage_offline_once: Arc<Mutex<Option<(String, usize)>>>,
    multipart_sessions: BTreeMap<String, MultipartSession>,
    versioned_buckets: Arc<Mutex<BTreeSet<String>>>,
    ssec_objects: Arc<Mutex<SsecManifestMap>>,
}

type SsecManifestMap = BTreeMap<(String, String, String), SsecObjectManifest>;

pub(crate) type ClusterMedia = BTreeMap<String, (Vec<Arc<SimDiskIo>>, Arc<SimDiskIo>)>;

#[derive(Default)]
struct CorruptHeads {
    count: usize,
    has_empty: bool,
}

impl SimCluster {
    pub fn new(topology: TopologySpec, seed: u64) -> Self {
        Self::new_with_config(topology, seed, ClusterSimConfig::default())
    }

    /// Construct a cluster whose virtual clock operates in discrete-event mode
    /// (`auto_advance_clock = false`), driven by [`SimClock::drive_to_completion`].
    pub fn new_discrete_event(topology: TopologySpec, seed: u64) -> Self {
        Self::new_with_config(
            topology,
            seed,
            ClusterSimConfig {
                auto_advance_clock: false,
                ..Default::default()
            },
        )
    }

    pub fn new_with_config(topology: TopologySpec, seed: u64, config: ClusterSimConfig) -> Self {
        let clock = SimClock::new().with_auto_advance(config.auto_advance_clock);
        Self::new_with_shared_clock(topology, seed, clock, config)
    }

    /// Construct a simulated cluster bound to an existing shared [`SimClock`],
    /// enabling multi-site / cross-cluster replication on one unified virtual timeline.
    pub fn new_with_shared_clock(
        topology: TopologySpec,
        seed: u64,
        clock: SimClock,
        config: ClusterSimConfig,
    ) -> Self {
        Self::open_with_media(topology, seed, clock, config, None)
    }

    pub(crate) fn media(&self) -> ClusterMedia {
        self.nodes
            .iter()
            .map(|(id, node)| {
                (
                    id.clone(),
                    (node.disks.clone(), self.lock_services[id].epoch_disk()),
                )
            })
            .collect()
    }

    /// Start fresh RPC handlers and lock services over a prior process's durable media.
    pub(crate) fn reopen(topology: TopologySpec, seed: u64, media: &ClusterMedia) -> Self {
        let config = ClusterSimConfig {
            buggify_prob: 0.0,
            ..Default::default()
        };
        for (data, lock) in media.values() {
            for disk in data.iter().chain([lock]) {
                disk.crash_and_reboot();
            }
        }
        let clock = SimClock::new().with_auto_advance(config.auto_advance_clock);
        Self::open_with_media(topology, seed, clock, config, Some(media))
    }

    fn open_with_media(
        topology: TopologySpec,
        seed: u64,
        clock: SimClock,
        config: ClusterSimConfig,
        media: Option<&ClusterMedia>,
    ) -> Self {
        let rng = SimRng::from_seed(seed);
        let network = SimNetwork::new(clock.clone(), rng.fork("network"));
        let crashes = CrashRegistry::new();
        let buggify = Buggify::seeded(seed, config.buggify_prob);
        let probes = ProbeRegistry::new();

        let pre_rename_barrier: Arc<Mutex<Option<Arc<CommitPreRenameBarrier>>>> =
            Arc::new(Mutex::new(None));
        let disable_conditional_rename_fence = Arc::new(AtomicBool::new(false));
        let mut nodes = BTreeMap::new();
        let mut lock_services = BTreeMap::new();
        for node_id in topology.node_ids() {
            let (env, lock_disk) = if let Some(media) = media {
                let (disks, lock_disk) = &media[&node_id];
                assert_eq!(disks.len(), topology.drives_per_node);
                (
                    SimNodeEnv {
                        node_id: node_id.clone(),
                        clock: clock.for_node(&node_id),
                        rng: rng.fork(&format!("node:{node_id}")),
                        network: network.clone(),
                        disks: disks.clone(),
                    },
                    lock_disk.clone(),
                )
            } else {
                let env = SimNodeEnv::new_with_disk_perf(
                    node_id.clone(),
                    &clock,
                    &rng,
                    network.clone(),
                    topology.drives_per_node,
                    config.disk_perf.clone(),
                );
                let lock_disk = Arc::new(SimDiskIo::new(
                    format!("{node_id}:lock"),
                    env.rng.fork("lock-epoch-disk"),
                ));
                (env, lock_disk)
            };
            let lock_svc = NodeLockService::with_runtime(
                env.clock.clone(),
                lock_disk,
                Duration::from_millis(DEFAULT_MAX_LEASE_TTL_MS),
                buggify.clone(),
                probes.clone(),
            );
            let server = Arc::new(NodeRpcServer {
                node_id: node_id.clone(),
                disks: env.disks.clone(),
                locks: lock_svc.clone(),
                crashes: crashes.clone(),
                buggify: buggify.clone(),
                probes: probes.clone(),
                pre_rename_barrier: Arc::clone(&pre_rename_barrier),
                disable_conditional_rename_fence: Arc::clone(&disable_conditional_rename_fence),
            });
            network.register(node_id.clone(), server);
            lock_services.insert(node_id.clone(), lock_svc);
            nodes.insert(node_id, env);
        }

        let default_set_id = ErasureSetId {
            pool_idx: 0,
            set_idx: 0,
        };
        let cluster = Self {
            topology,
            clock,
            rng,
            network,
            nodes,
            lock_services,
            crashes,
            buggify,
            probes,
            mrf_intents: Arc::new(Mutex::new(Vec::new())),
            read_repair_intents: Arc::new(Mutex::new(Vec::new())),
            delete_recovery_set_id: default_set_id,
            delete_recovery: Arc::new(Mutex::new(DeleteRecoveryRuntime::new(
                DeleteRecoveryRuntimeMode::Fixed,
            ))),
            upgrade_parity_on_offline_drives: Arc::new(AtomicBool::new(false)),
            pre_rename_barrier,
            disable_conditional_rename_fence,
            post_stage_offline_once: Arc::new(Mutex::new(None)),
            multipart_sessions: BTreeMap::new(),
            versioned_buckets: Arc::new(Mutex::new(BTreeSet::new())),
            ssec_objects: Arc::new(Mutex::new(BTreeMap::new())),
        };
        if media.is_some() {
            cluster.rehydrate_delete_recovery_from_durable_media(0);
        }
        cluster
    }

    /// Enable or disable opt-in write-time parity upgrade when known drives are
    /// offline (`rustfs/rustfs#9675`).
    pub fn set_upgrade_parity_on_offline_drives(&self, enabled: bool) {
        self.upgrade_parity_on_offline_drives
            .store(enabled, Ordering::SeqCst);
    }

    /// Return whether opt-in write-time parity upgrade is enabled.
    pub fn upgrade_parity_on_offline_drives(&self) -> bool {
        self.upgrade_parity_on_offline_drives.load(Ordering::SeqCst)
    }

    /// Install or clear a deterministic pre-rename barrier on `handle_commit`.
    pub fn set_commit_pre_rename_barrier(&self, barrier: Option<Arc<CommitPreRenameBarrier>>) {
        *self
            .pre_rename_barrier
            .lock()
            .expect("pre_rename_barrier lock poisoned") = barrier;
    }

    /// Disable `SimDiskIo::rename_conditional` in `handle_commit` (used strictly
    /// by negative-control tests to prove plain `rename` clobbers newer overwrites).
    pub fn set_disable_conditional_rename_fence_for_negative_control(&self, disabled: bool) {
        self.disable_conditional_rename_fence
            .store(disabled, Ordering::SeqCst);
    }

    /// Arm a one-shot drive-offline fault triggered between Phase-1 staging and
    /// Phase-2 commit in `commit_object_inner` (models losing the floor drive
    /// after encoding, `rustfs/crates/ecstore/src/set_disk/ops/object.rs:28913`).
    pub fn set_post_stage_drive_offline_once(&self, node_id: &str, drive_idx: usize) {
        *self
            .post_stage_offline_once
            .lock()
            .expect("post_stage_offline_once lock poisoned") =
            Some((node_id.to_string(), drive_idx));
    }

    /// Assign the `(pool_idx, set_idx)` identity of this erasure set and re-scope
    /// any pending delete-recovery hints owned by this cluster.
    pub fn set_erasure_set_id(&mut self, set_id: ErasureSetId) {
        let old = self.delete_recovery_set_id;
        self.delete_recovery_set_id = set_id;
        if old != set_id {
            let mut rt = self
                .delete_recovery
                .lock()
                .expect("delete_recovery lock poisoned");
            rt.rekey_set_id(old, set_id);
        }
    }

    /// Switch the wired `DeleteRecoveryRuntime` execution mode (e.g. for legacy negative controls).
    pub fn set_delete_recovery_mode(&self, mode: DeleteRecoveryRuntimeMode) {
        self.delete_recovery
            .lock()
            .expect("delete_recovery lock poisoned")
            .set_mode(mode);
    }

    /// Scan durable `.delete-receipt-*.json` artifacts across every drive in this cluster
    /// and enqueue pending delete-recovery hints into the wired runtime.
    pub fn rehydrate_delete_recovery_from_durable_media(&self, now_ms: u64) -> usize {
        let receipts = self.scan_durable_delete_receipts();
        let mut rt = self
            .delete_recovery
            .lock()
            .expect("delete_recovery lock poisoned");
        let set_id = self.delete_recovery_set_id;
        let mut count = 0usize;
        for ((bucket, key), max_del_gen) in receipts {
            rt.enqueue_hint(set_id, bucket, key, max_del_gen, now_ms);
            count += 1;
        }
        count
    }

    /// Enumerate durable pending `(bucket, key) -> max_delete_generation` receipts across drives.
    pub fn scan_durable_delete_receipts(&self) -> BTreeMap<(String, String), u64> {
        let mut out: BTreeMap<(String, String), u64> = BTreeMap::new();
        for env in self.nodes.values() {
            for disk in &env.disks {
                if disk.is_offline() {
                    continue;
                }
                for path in disk.all_files() {
                    if path.starts_with(".rustfs.sys/") {
                        continue;
                    }
                    let Some(file_name) = path.rsplit('/').next() else {
                        continue;
                    };
                    if !(file_name.starts_with(DELETE_RECEIPT_PREFIX)
                        && file_name.ends_with(".json"))
                    {
                        continue;
                    }
                    let Some(raw) = disk.read_durable_file_sync(&path) else {
                        continue;
                    };
                    if let Ok(rcpt) = serde_json::from_slice::<DeleteReceipt>(&raw) {
                        out.entry((rcpt.bucket, rcpt.key))
                            .and_modify(|g| *g = (*g).max(rcpt.delete_generation))
                            .or_insert(rcpt.delete_generation);
                    }
                }
            }
        }
        out
    }

    /// Enqueue a pending delete-recovery hint directly on this cluster's wired runtime.
    pub fn enqueue_delete_recovery_hint(
        &self,
        bucket: impl Into<String>,
        key: impl Into<String>,
        delete_generation: u64,
        now_ms: u64,
    ) {
        self.delete_recovery
            .lock()
            .expect("delete_recovery lock poisoned")
            .enqueue_hint(
                self.delete_recovery_set_id,
                bucket,
                key,
                delete_generation,
                now_ms,
            );
    }

    /// Notify this cluster's wired `DeleteRecoveryRuntime` that a remote peer returned.
    pub fn notify_remote_peer_returned(&self, peer_node: &str, now_ms: u64) -> usize {
        self.delete_recovery
            .lock()
            .expect("delete_recovery lock poisoned")
            .on_remote_peer_returned(self.delete_recovery_set_id, peer_node, now_ms)
    }

    /// Snapshot metrics from this cluster's wired `DeleteRecoveryRuntime`.
    pub fn delete_recovery_metrics(&self) -> DeleteRecoveryRuntimeMetrics {
        self.delete_recovery
            .lock()
            .expect("delete_recovery lock poisoned")
            .metrics()
    }

    /// Snapshot pending hints from this cluster's wired `DeleteRecoveryRuntime`.
    pub fn delete_recovery_pending_hints(&self) -> Vec<DeleteRecoveryHint> {
        self.delete_recovery
            .lock()
            .expect("delete_recovery lock poisoned")
            .pending_for_set(self.delete_recovery_set_id)
    }

    /// Poll all due hints on this cluster's wired `DeleteRecoveryRuntime` without
    /// holding the mutex across `.await` boundaries.
    pub async fn poll_delete_recovery(
        &self,
        via_node: &str,
        now_ms: u64,
    ) -> Vec<DeleteRecoveryStepResult> {
        let set_id = self.delete_recovery_set_id;
        let (mode, due_hints) = {
            let mut rt = self
                .delete_recovery
                .lock()
                .expect("delete_recovery lock poisoned");
            (rt.mode, rt.take_due_hints(set_id, now_ms))
        };
        let mut results = Vec::new();
        for (map_key, hint) in due_hints {
            let step =
                DeleteRecoveryRuntime::execute_hint(mode, set_id, self, via_node, &hint).await;
            let mut rt = self
                .delete_recovery
                .lock()
                .expect("delete_recovery lock poisoned");
            results.push(rt.apply_hint_execution(map_key, hint, step, now_ms));
        }
        results
    }

    /// Drain pending write/delete-path MRF repair intents emitted by degraded quorums.
    pub fn drain_mrf_intents(&self) -> Vec<MrfIntent> {
        let mut guard = self.mrf_intents.lock().expect("mrf_intents lock poisoned");
        std::mem::take(&mut *guard)
    }

    /// Drain pending inline read-repair intents emitted on bitrot/degraded reads.
    pub fn drain_read_repair_intents(&self) -> Vec<MrfIntent> {
        let mut guard = self
            .read_repair_intents
            .lock()
            .expect("read_repair_intents lock poisoned");
        std::mem::take(&mut *guard)
    }

    /// Wipe a drive completely to simulate bare-disk replacement.
    pub fn wipe_drive(&self, node_id: &str, drive_idx: usize) {
        if let Some(env) = self.nodes.get(node_id)
            && let Some(disk) = env.disks.get(drive_idx)
        {
            disk.wipe_drive();
        }
    }

    /// Adjust single-drive gray-failure latency multiplier (1 = healthy).
    pub fn set_drive_gray_slowdown(&self, node_id: &str, drive_idx: usize, factor: u32) {
        if let Some(env) = self.nodes.get(node_id)
            && let Some(disk) = env.disks.get(drive_idx)
        {
            disk.set_gray_slowdown(factor);
        }
    }

    /// Set or clear byte capacity quota on a drive (for ENOSPC fault injection).
    pub fn set_drive_capacity(&self, node_id: &str, drive_idx: usize, capacity: Option<u64>) {
        if let Some(env) = self.nodes.get(node_id)
            && let Some(disk) = env.disks.get(drive_idx)
        {
            disk.set_capacity_bytes(capacity);
        }
    }

    /// Enumerate `(bucket, key)` pairs stored on a specific drive by walking its
    /// actual `xl.meta` entries (real drive-walk discovery for Data Scanner).
    pub fn scan_drive_objects(&self, node_id: &str, drive_idx: usize) -> Vec<(String, String)> {
        let Some(env) = self.nodes.get(node_id) else {
            return Vec::new();
        };
        let Some(disk) = env.disks.get(drive_idx) else {
            return Vec::new();
        };
        if disk.is_offline() {
            return Vec::new();
        }
        let mut out = BTreeSet::new();
        for path in disk.all_files() {
            if path.starts_with(".rustfs.sys/") {
                continue;
            }
            if let Some(prefix) = path.strip_suffix("/xl.meta")
                && let Some((bucket, key)) = prefix.split_once('/')
                && !bucket.is_empty()
                && !key.is_empty()
            {
                out.insert((bucket.to_string(), key.to_string()));
            }
        }
        out.into_iter().collect()
    }

    /// Aggregate virtual latency and I/O class metrics across every drive in the cluster.
    pub fn aggregate_disk_metrics(&self) -> DiskIoMetrics {
        let mut agg = DiskIoMetrics::default();
        for env in self.nodes.values() {
            for disk in &env.disks {
                let m = disk.metrics_snapshot();
                agg.fg_read_latencies_ns.extend(m.fg_read_latencies_ns);
                agg.fg_write_latencies_ns.extend(m.fg_write_latencies_ns);
                agg.fg_ops_total += m.fg_ops_total;
                agg.fg_bytes_total += m.fg_bytes_total;
                agg.bg_ops_total += m.bg_ops_total;
                agg.bg_bytes_total += m.bg_bytes_total;
                agg.bg_window_peak_iops = agg.bg_window_peak_iops.max(m.bg_window_peak_iops);
                agg.bg_window_peak_bytes_per_sec = agg
                    .bg_window_peak_bytes_per_sec
                    .max(m.bg_window_peak_bytes_per_sec);
                agg.fg_queue_wait_ns_total += m.fg_queue_wait_ns_total;
                agg.busy_ns_total += m.busy_ns_total;
                for (k, v) in m.ops_by_class {
                    *agg.ops_by_class.entry(k).or_insert(0) += v;
                }
                for (k, v) in m.bytes_by_class {
                    *agg.bytes_by_class.entry(k).or_insert(0) += v;
                }
            }
        }
        agg
    }

    /// Reset virtual disk metrics across all drives (e.g., after seeding warmup).
    pub fn reset_all_disk_metrics(&self) {
        for env in self.nodes.values() {
            for disk in &env.disks {
                disk.reset_metrics();
            }
        }
    }

    /// Deterministic SHA-256 over all drives' durable state hashes in this cluster.
    pub fn all_durable_state_hash(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        for (node_id, env) in &self.nodes {
            for (idx, disk) in env.disks.iter().enumerate() {
                hasher.update(node_id.as_bytes());
                hasher.update(idx.to_le_bytes());
                hasher.update(disk.durable_state_hash());
            }
        }
        hasher.finalize().into()
    }

    /// Enumerate every drive slot `(node_id, local_drive_idx, global_shard_idx)`.
    pub fn drive_slots(&self) -> Vec<(String, usize, usize)> {
        let mut slots = Vec::with_capacity(self.topology.total_drives);
        let mut global_idx = 0usize;
        for (node_id, env) in &self.nodes {
            for local_idx in 0..env.disks.len() {
                slots.push((node_id.clone(), local_idx, global_idx));
                global_idx += 1;
            }
        }
        slots
    }

    pub fn lock_client(&self, via_node: &str) -> QuorumLockClient {
        QuorumLockClient::new(via_node, self.topology.node_ids(), self.network.clone())
    }

    /// Simulate hard power loss on a node: drops un-fsynced disk buffers, clears
    /// volatile locks, and marks node unreachable on the network.
    pub fn crash_node(&self, node_id: &str) {
        self.network.set_node_down(node_id, true);
        if let Some(env) = self.nodes.get(node_id) {
            for disk in &env.disks {
                disk.crash_and_reboot();
            }
        }
        if let Some(lock_svc) = self.lock_services.get(node_id) {
            lock_svc.clear_on_crash();
        }
    }

    /// Simulate ALICE / CrashMonkey power loss on a node (dirty 4 KiB block
    /// subset + 512 B sector tears on un-fsynced dirty files/dentries).
    pub fn crash_node_alice(&self, node_id: &str) {
        self.network.set_node_down(node_id, true);
        if let Some(env) = self.nodes.get(node_id) {
            for disk in &env.disks {
                disk.crash_and_reboot_alice();
            }
        }
        if let Some(lock_svc) = self.lock_services.get(node_id) {
            lock_svc.clear_on_crash();
        }
    }

    /// Pause (freeze) a node without losing volatile RAM or disk page cache.
    pub fn pause_node(&self, node_id: &str) {
        self.clock.set_node_paused(node_id, true);
        self.network.set_node_paused(node_id, true);
    }

    /// Resume a previously paused node.
    pub fn resume_node(&self, node_id: &str) {
        self.network.set_node_paused(node_id, false);
        self.clock.set_node_paused(node_id, false);
    }

    /// Bring a previously crashed node back online and wake any `MissingQuorum`
    /// delete-recovery waiters on this erasure set.
    pub fn restart_node(&self, node_id: &str) {
        self.network.set_node_down(node_id, false);
        let now_ms = self.clock.now_instant().0 / 1_000_000;
        let _ = self.notify_remote_peer_returned(node_id, now_ms);
    }

    /// Take a single drive offline or back online.
    pub fn set_drive_offline(&self, node_id: &str, drive_idx: usize, offline: bool) {
        if let Some(env) = self.nodes.get(node_id)
            && let Some(disk) = env.disks.get(drive_idx)
        {
            disk.set_offline(offline);
        }
    }

    /// Apply a custom [`DiskFaultConfig`] to `(node_id, drive_idx)`.
    pub fn set_drive_faults(&self, node_id: &str, drive_idx: usize, faults: DiskFaultConfig) {
        if let Some(env) = self.nodes.get(node_id)
            && let Some(disk) = env.disks.get(drive_idx)
        {
            disk.set_faults(faults);
        }
    }

    /// Inject silent bitrot on a specific object's shard on `(node_id, drive_idx)`.
    pub fn inject_object_bitrot(
        &self,
        node_id: &str,
        drive_idx: usize,
        bucket: &str,
        key: &str,
        version_id: &str,
    ) -> bool {
        let Some(env) = self.nodes.get(node_id) else {
            return false;
        };
        let Some(disk) = env.disks.get(drive_idx) else {
            return false;
        };
        let path = format!("{bucket}/{key}/{version_id}/part.1");
        disk.inject_bitrot(&path)
    }

    /// Inject silent bitrot directly into `xl.meta` on `(node_id, drive_idx)`
    /// (reproduces `rustfs/rustfs#5837`).
    pub fn inject_xl_meta_bitrot(
        &self,
        node_id: &str,
        drive_idx: usize,
        bucket: &str,
        key: &str,
    ) -> bool {
        let Some(env) = self.nodes.get(node_id) else {
            return false;
        };
        let Some(disk) = env.disks.get(drive_idx) else {
            return false;
        };
        let path = format!("{bucket}/{key}/xl.meta");
        disk.inject_bitrot(&path)
    }

    /// Inject silent tail-truncation corruption on an object's shard
    /// (reproduces `rustfs/rustfs#8005` 1-byte tail truncation).
    pub fn inject_object_tail_truncate(
        &self,
        node_id: &str,
        drive_idx: usize,
        bucket: &str,
        key: &str,
        version_id: &str,
        trim_bytes: usize,
    ) -> bool {
        let Some(env) = self.nodes.get(node_id) else {
            return false;
        };
        let Some(disk) = env.disks.get(drive_idx) else {
            return false;
        };
        let path = format!("{bucket}/{key}/{version_id}/part.1");
        disk.inject_tail_truncate(&path, trim_bytes)
    }

    /// Heal all network partitions, restart all downed nodes, bring all drives
    /// online, clear gray slowdowns and ENOSPC quotas, and reset clock skews.
    pub fn heal_infrastructure(&self) {
        self.network.heal_all();
        self.clock.clear_faults();
        let now_ms = self.clock.now_instant().0 / 1_000_000;
        for (node_id, env) in &self.nodes {
            self.network.set_node_down(node_id, false);
            for disk in &env.disks {
                disk.set_offline(false);
                disk.set_read_only(false);
                disk.set_io_delay_ms(0, 0);
                disk.clear_latent_sector_errors();
                disk.set_gray_slowdown(1);
                disk.set_capacity_bytes(None);
                let mut faults = disk.faults();
                faults.fsync_error_prob = 0.0;
                faults.lost_write_prob = 0.0;
                disk.set_faults(faults);
            }
            let _ = self.notify_remote_peer_returned(node_id, now_ms);
        }
    }

    async fn read_all_metas(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
        include_data: bool,
    ) -> (usize, Vec<(usize, XlMeta, Option<Vec<u8>>)>) {
        let (responded, _corrupt, found, _watermarks) = self
            .read_all_metas_detailed(via_node, bucket, key, include_data, false)
            .await;
        (responded, found)
    }

    async fn read_all_metas_detailed(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
        include_data: bool,
        include_watermark: bool,
    ) -> (
        usize,
        CorruptHeads,
        Vec<(usize, XlMeta, Option<Vec<u8>>)>,
        Vec<u64>,
    ) {
        let slots = self.drive_slots();
        let io_class = current_io_class();
        let mut join_set = tokio::task::JoinSet::new();
        for (ord, (node_id, drive_idx, global_idx)) in slots.into_iter().enumerate() {
            let net = self.network.clone();
            let caller = via_node.to_string();
            let req = ReadShardReq {
                drive_idx,
                bucket: bucket.to_string(),
                key: key.to_string(),
                include_data,
                include_watermark,
            };
            let payload = serde_json::to_vec(&req).expect("serialize ReadShardReq");
            join_set.spawn(with_io_class(io_class, async move {
                let res = net
                    .call(&caller, &node_id, RpcFrame::new(METHOD_DISK_READ, payload))
                    .await;
                (ord, node_id, drive_idx, global_idx, res)
            }));
        }
        let mut ordered = vec![None; self.topology.total_drives];
        while let Some(Ok((ord, node_id, drive_idx, global_idx, res))) = join_set.join_next().await
        {
            ordered[ord] = Some((node_id, drive_idx, global_idx, res));
        }

        let mut healthy_responded = 0usize;
        let mut corrupt = CorruptHeads::default();
        let mut found = Vec::new();
        let mut watermarks = Vec::new();
        for (node_id, drive_idx, global_idx, res) in ordered.into_iter().flatten() {
            if let Ok(frame) = res
                && let Ok(resp) = serde_json::from_slice::<ReadShardResp>(&frame.payload)
            {
                match resp {
                    ReadShardResp::Found {
                        meta,
                        shard_bytes,
                        delete_watermark,
                    } => {
                        healthy_responded += 1;
                        if delete_watermark > 0 {
                            watermarks.push(delete_watermark);
                        }
                        found.push((global_idx, meta, shard_bytes));
                    }
                    ReadShardResp::CorruptMeta {
                        empty,
                        delete_watermark,
                    } => {
                        // Do NOT count `CorruptMeta` as a healthy absence witness:
                        // corrupt metadata enters `unknown` (`unreachable`) in W + R > N
                        // quorum intersection so an acknowledged write with 1 corrupt
                        // xl.meta never gets misclassified as an uncommitted orphan!
                        corrupt.count += 1;
                        corrupt.has_empty |= empty;
                        if delete_watermark > 0 {
                            watermarks.push(delete_watermark);
                        }
                        self.probes.reachable(
                            "ecstore.xl_meta_bitrot_detected",
                            json!({"bucket": bucket, "key": key, "node": node_id, "drive": drive_idx}),
                        );
                    }
                    ReadShardResp::NotFound { delete_watermark } => {
                        healthy_responded += 1;
                        if delete_watermark > 0 {
                            watermarks.push(delete_watermark);
                        }
                    }
                }
            }
        }
        (healthy_responded, corrupt, found, watermarks)
    }

    /// Execute an erasure-coded `PutObject` with optional conditional headers.
    pub async fn put_object(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
        payload: &[u8],
        conditions: PutConditions,
    ) -> Result<PutResult, StoreError> {
        self.commit_object_inner(
            via_node, bucket, key, payload, false, conditions, false, None, None, None,
        )
        .await
    }

    /// Execute a versioned `DeleteObject` committing a delete marker across write quorum.
    pub async fn delete_object(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
    ) -> Result<PutResult, StoreError> {
        self.commit_object_inner(
            via_node,
            bucket,
            key,
            &[],
            true,
            PutConditions::default(),
            false,
            None,
            None,
            None,
        )
        .await
    }

    /// Copy an existing committed version during modelled pool data movement.
    pub(crate) async fn copy_live_version(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
        object: &GetResult,
    ) -> Result<PutResult, StoreError> {
        self.commit_object_inner(
            via_node,
            bucket,
            key,
            &object.payload,
            false,
            PutConditions {
                if_none_match_any: true,
                ..Default::default()
            },
            false,
            None,
            Some((object.generation, &object.version_id)),
            None,
        )
        .await
    }

    /// Roll back an exact copied version on the destination cluster when a pool
    /// move aborts after detecting a concurrent source overwrite or delete.
    ///
    /// Requires sufficient read evidence and confirmed durable rollback on every
    /// matching drive; returns a retryable error whenever cleanup cannot be verified.
    pub(crate) async fn abort_copied_version(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
        generation: u64,
        version_id: &str,
    ) -> Result<(), StoreError> {
        let resource = format!("{bucket}/{key}");
        let lock_client = self.lock_client(via_node);
        let owner = format!("{via_node}-{}", self.rng.gen_uuid_v4());
        let lease = lock_client
            .acquire(&resource, &owner, DEFAULT_MAX_LEASE_TTL_MS, false)
            .await
            .map_err(|e| StoreError::LockUnavailable(e.to_string()))?;

        let result = self
            .abort_copied_version_locked(via_node, bucket, key, generation, version_id)
            .await;
        lock_client.release(&lease).await;
        result
    }

    async fn abort_copied_version_locked(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
        generation: u64,
        version_id: &str,
    ) -> Result<(), StoreError> {
        let (healthy_responded, corrupt, found, _) = self
            .read_all_metas_detailed(via_node, bucket, key, false, false)
            .await;
        let responded = healthy_responded + corrupt.count;
        if responded < self.topology.read_quorum {
            return Err(StoreError::ReadQuorumNotMet {
                healthy: responded,
                required: self.topology.read_quorum,
            });
        }
        let matching_slots: BTreeSet<usize> = found
            .iter()
            .filter(|(_, meta, _)| meta.generation == generation && meta.version_id == version_id)
            .map(|(global_idx, _, _)| *global_idx)
            .collect();

        let mut rollback_acked = 0usize;
        let mut rollback_failed = 0usize;
        for (node_id, drive_idx, global_idx) in self.drive_slots() {
            if !matching_slots.contains(&global_idx) {
                continue;
            }
            let rb = RollbackMetaReq {
                drive_idx,
                bucket: bucket.to_string(),
                key: key.to_string(),
                failed_generation: generation,
                expected_version_id: Some(version_id.to_string()),
                preserve_version_data: false,
            };
            let rb_bytes = serde_json::to_vec(&rb).expect("serialize RollbackMetaReq");
            match self
                .network
                .call(
                    via_node,
                    &node_id,
                    RpcFrame::new(METHOD_DISK_ROLLBACK, rb_bytes),
                )
                .await
            {
                Ok(_) => rollback_acked += 1,
                Err(_) => rollback_failed += 1,
            }
        }
        if rollback_failed > 0 {
            return Err(StoreError::WriteQuorumNotMet {
                acked: rollback_acked,
                required: matching_slots.len(),
            });
        }
        if corrupt.count > 0 {
            return Err(StoreError::ReadQuorumNotMet {
                healthy: healthy_responded,
                required: self.topology.total_drives,
            });
        }
        if responded < self.topology.total_drives {
            return Err(StoreError::MissingQuorum {
                reachable: responded,
                required: self.topology.total_drives,
            });
        }
        Ok(())
    }

    /// Execute a storage commit carrying an explicit `fence_token` without
    /// acquiring a new lock (used to test storage-node stale-fence rejection
    /// against zombie writers holding an expired lease).
    pub async fn put_object_with_explicit_fence(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
        payload: &[u8],
        fence_token: u64,
    ) -> Result<PutResult, StoreError> {
        self.commit_object_inner(
            via_node,
            bucket,
            key,
            payload,
            false,
            PutConditions::default(),
            false,
            Some(fence_token),
            None,
            None,
        )
        .await
    }

    /// Adversarially attempt a direct storage write carrying a stale or zero
    /// `stale_fence_token` (simulating a paused zombie writer waking up after
    /// its lease expired without re-acquiring a quorum lock).
    pub async fn attempt_zombie_write_with_stale_fence(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
        payload: &[u8],
        forced_generation: u64,
        stale_fence_token: u64,
    ) -> Result<PutResult, StoreError> {
        let tx_id = self.rng.gen_uuid_v4().to_string();
        let version_id = self.rng.gen_uuid_v4().to_string();
        let payload_sha256 = sha256_hex(payload);
        let shards = encode(
            payload,
            self.topology.data_shards,
            self.topology.parity_shards,
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        let all_shard_sha256s: Vec<String> = shards.iter().map(|s| s.sha256_hex.clone()).collect();
        let preserve_versions = self.is_bucket_versioned(bucket);

        let mut staged = Vec::new();
        let mut stale_fence_rejections = 0usize;
        for (node_id, drive_idx, global_idx) in self.drive_slots() {
            let s = &shards[global_idx];
            let meta = XlMeta {
                bucket: bucket.to_string(),
                key: key.to_string(),
                version_id: version_id.clone(),
                generation: forced_generation,
                fence_token: stale_fence_token,
                is_delete_marker: false,
                orig_len: payload.len(),
                payload_sha256: payload_sha256.clone(),
                shard_index: global_idx,
                shard_sha256: s.sha256_hex.clone(),
                data_shards: 0,
                parity_shards: 0,
            };
            let req = CommitShardReq {
                drive_idx,
                tx_id: tx_id.clone(),
                fence_token: stale_fence_token,
                meta,
                shard_bytes: s.bytes.clone(),
                is_multipart_commit: false,
                preserve_versions,
                reset_versions: false,
                shard_sha256s: all_shard_sha256s.clone(),
                skip_shard_write: false,
                deleted_version_id: None,
            };
            let req_bytes = serde_json::to_vec(&req).expect("serialize CommitShardReq");
            match self
                .network
                .call(
                    via_node,
                    &node_id,
                    RpcFrame::new(METHOD_DISK_STAGE, req_bytes.clone()),
                )
                .await
            {
                Ok(_) => staged.push((node_id, drive_idx, req_bytes)),
                Err(NetError::Io(msg)) if msg.contains("stale fence_token") => {
                    stale_fence_rejections += 1;
                }
                Err(_) => {}
            }
        }
        if staged.len() < self.topology.write_quorum {
            for (node_id, drive_idx, _) in &staged {
                let clean = CleanupTxReq {
                    drive_idx: *drive_idx,
                    tx_id: tx_id.clone(),
                };
                let _ = self
                    .network
                    .call(
                        via_node,
                        node_id,
                        RpcFrame::new(
                            METHOD_DISK_CLEANUP_TX,
                            serde_json::to_vec(&clean).expect("serialize CleanupTxReq"),
                        ),
                    )
                    .await;
            }
            if stale_fence_rejections > 0 {
                return Err(StoreError::StaleFence(format!(
                    "rejected on {stale_fence_rejections} drives (fence={stale_fence_token})"
                )));
            }
            return Err(StoreError::WriteQuorumNotMet {
                acked: staged.len(),
                required: self.topology.write_quorum,
            });
        }

        let mut acked = 0usize;
        let mut attempted = Vec::new();
        for (node_id, drive_idx, req_bytes) in staged {
            attempted.push((node_id.clone(), drive_idx));
            match self
                .network
                .call(
                    via_node,
                    &node_id,
                    RpcFrame::new(METHOD_DISK_COMMIT, req_bytes),
                )
                .await
            {
                Ok(_) => acked += 1,
                Err(NetError::Io(msg)) if msg.contains("stale fence_token") => {
                    stale_fence_rejections += 1;
                }
                Err(_) => {}
            }
        }
        if acked >= self.topology.write_quorum {
            return Ok(PutResult {
                generation: forced_generation,
                version_id,
                payload_sha256,
            });
        }
        for (node_id, drive_idx) in attempted {
            let rb = RollbackMetaReq {
                drive_idx,
                bucket: bucket.to_string(),
                key: key.to_string(),
                failed_generation: forced_generation,
                expected_version_id: Some(version_id.clone()),
                preserve_version_data: false,
            };
            let _ = self
                .network
                .call(
                    via_node,
                    &node_id,
                    RpcFrame::new(
                        METHOD_DISK_ROLLBACK,
                        serde_json::to_vec(&rb).expect("serialize RollbackMetaReq"),
                    ),
                )
                .await;
        }
        if stale_fence_rejections > 0 {
            Err(StoreError::StaleFence(format!(
                "rejected on {stale_fence_rejections} drives (fence={stale_fence_token})"
            )))
        } else {
            Err(StoreError::WriteQuorumNotMet {
                acked,
                required: self.topology.write_quorum,
            })
        }
    }

    /// Compute `(data_shards, parity_shards)` for a PUT, applying opt-in degraded
    /// parity upgrade (`WriteLayout::with_degraded_put_parity` in
    /// `rustfs/crates/ecstore/src/set_disk/mod.rs:4917-4938`) while keeping the
    /// baseline PUT commit quorum floor `self.topology.write_quorum` unchanged.
    fn select_write_erasure_geometry(
        &self,
        responded: usize,
        is_delete_marker: bool,
        resource: &str,
    ) -> (usize, usize) {
        let drive_count = self.topology.total_drives;
        let parity_budget = (drive_count / 2).saturating_sub(self.topology.parity_shards);
        if is_delete_marker
            || !self.upgrade_parity_on_offline_drives()
            || self.topology.parity_shards == 0
            || parity_budget == 0
        {
            return (self.topology.data_shards, self.topology.parity_shards);
        }
        let known_offline = drive_count.saturating_sub(responded);
        if known_offline == 0 {
            return (self.topology.data_shards, self.topology.parity_shards);
        }
        let extra_parity = known_offline.min(parity_budget);
        let data = self.topology.data_shards - extra_parity;
        let parity = self.topology.parity_shards + extra_parity;
        if extra_parity > 0 {
            self.probes.reachable(
                "ecstore.write_parity_upgraded_on_offline_drives",
                json!({
                    "key": resource,
                    "known_offline": known_offline,
                    "default_parity": self.topology.parity_shards,
                    "upgraded_parity": parity,
                    "data_shards": data,
                    "commit_quorum_floor": self.topology.write_quorum,
                }),
            );
        }
        (data, parity)
    }

    #[allow(clippy::too_many_arguments)]
    async fn commit_object_inner(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
        payload: &[u8],
        is_delete_marker: bool,
        conditions: PutConditions,
        is_multipart_commit: bool,
        explicit_fence: Option<u64>,
        copied_version: Option<(u64, &str)>,
        min_generation: Option<u64>,
    ) -> Result<PutResult, StoreError> {
        let resource = format!("{bucket}/{key}");
        let lock_client = self.lock_client(via_node);
        let (lease_opt, fence_token) = if let Some(explicit) = explicit_fence {
            (None, explicit)
        } else {
            let owner = format!("{via_node}-{}", self.rng.gen_uuid_v4());
            let lease = lock_client
                .acquire(&resource, &owner, DEFAULT_MAX_LEASE_TTL_MS, false)
                .await
                .map_err(|e| StoreError::LockUnavailable(e.to_string()))?;
            let token = lease.fence_token;
            (Some(lease), token)
        };

        let (healthy_responded, corrupt, found, watermarks) = self
            .read_all_metas_detailed(via_node, bucket, key, false, true)
            .await;
        let responded = healthy_responded + corrupt.count;
        let preserve_versions = self.is_bucket_versioned(bucket);
        let has_conditions = conditions.if_none_match_any
            || conditions.if_none_match_etag.is_some()
            || conditions.if_match_sha256.is_some();
        let recover_empty = preserve_versions
            && self.topology.total_drives == 1
            && corrupt.has_empty
            && !is_delete_marker
            && !is_multipart_commit
            && copied_version.is_none()
            && !has_conditions;
        let healthy = if preserve_versions && corrupt.count > 0 && !recover_empty {
            found.len()
        } else if has_conditions {
            healthy_responded
        } else {
            responded
        };
        let max_delete_watermark = watermarks.iter().copied().max().unwrap_or(0);
        let read_quorum_failed = healthy < self.topology.read_quorum;
        self.probes.sometimes(
            "ecstore.quorum_rejection",
            read_quorum_failed,
            json!({"op": "commit_read_meta", "key": resource, "responded": healthy_responded}),
        );
        if read_quorum_failed {
            if let Some(ref lease) = lease_opt {
                lock_client.release(lease).await;
            }
            return Err(StoreError::ReadQuorumNotMet {
                healthy,
                required: self.topology.read_quorum,
            });
        }

        // Resolve `current_latest` via quorum intersection: exclude provably
        // uncommitted `< write_quorum` orphans so a 1-drive crashed orphan never
        // breaks `If-Match` / `If-None-Match`, and fail closed on conditional
        // writes if the top candidate is ambiguous (`votes + skipped < W`).
        let unreachable_for_quorum = self.topology.total_drives.saturating_sub(healthy_responded);
        let mut by_gen_ver: BTreeMap<(u64, String), Vec<&ShardReadEntry>> = BTreeMap::new();
        for entry in &found {
            by_gen_ver
                .entry((entry.1.generation, entry.1.version_id.clone()))
                .or_default()
                .push(entry);
        }
        let mut ordered_candidates: Vec<Vec<&ShardReadEntry>> = by_gen_ver.into_values().collect();
        ordered_candidates.sort_by(|a, b| {
            let gen_cmp = b[0].1.generation.cmp(&a[0].1.generation);
            if gen_cmp != std::cmp::Ordering::Equal {
                gen_cmp
            } else {
                b.len()
                    .cmp(&a.len())
                    .then_with(|| b[0].1.version_id.cmp(&a[0].1.version_id))
            }
        });
        let mut current_latest: Option<XlMeta> = None;
        let mut skipped_higher_votes = 0usize;
        for entries in ordered_candidates {
            let canonical = &entries[0].1;
            if watermarks.iter().any(|&wm| wm >= canonical.generation) {
                current_latest = None;
                break;
            }
            let votes = entries.len();
            let max_possible = votes + skipped_higher_votes + unreachable_for_quorum;
            if max_possible < self.topology.write_quorum {
                skipped_higher_votes += votes;
                continue;
            }
            if has_conditions {
                let confirmed = if canonical.is_delete_marker {
                    votes + skipped_higher_votes >= self.topology.write_quorum
                } else {
                    votes + skipped_higher_votes >= self.topology.write_quorum
                        || (votes + skipped_higher_votes + corrupt.count
                            >= self.topology.write_quorum
                            && votes >= self.topology.data_shards)
                };
                if !confirmed {
                    if let Some(ref lease) = lease_opt {
                        lock_client.release(lease).await;
                    }
                    return Err(StoreError::ReadQuorumNotMet {
                        healthy: votes + skipped_higher_votes,
                        required: self.topology.write_quorum,
                    });
                }
            }
            current_latest = Some(canonical.clone());
            break;
        }

        // Enforce S3 conditional write headers (`If-None-Match: *` and `If-Match`).
        if conditions.if_none_match_any
            && let Some(cur) = &current_latest
            && (!cur.is_delete_marker || copied_version.is_some())
        {
            if let Some(ref lease) = lease_opt {
                lock_client.release(lease).await;
            }
            return Err(StoreError::PreconditionFailed);
        }
        if let Some(expected) = &conditions.if_none_match_etag {
            let bare = etag_bare(expected);
            let blocked = current_latest.as_ref().is_some_and(|meta| {
                !meta.is_delete_marker && (bare == "*" || bare == meta.payload_sha256)
            });
            if blocked {
                if let Some(ref lease) = lease_opt {
                    lock_client.release(lease).await;
                }
                return Err(StoreError::PreconditionFailed);
            }
        }
        if let Some(expected_etag) = &conditions.if_match_sha256
            && let Some(error) = match current_latest
                .as_ref()
                .filter(|meta| !meta.is_delete_marker)
            {
                None => Some(StoreError::NotFound(resource.clone())),
                Some(meta) if etag_bare(expected_etag) != meta.payload_sha256 => {
                    Some(StoreError::PreconditionFailed)
                }
                Some(_) => None,
            }
        {
            if let Some(ref lease) = lease_opt {
                lock_client.release(lease).await;
            }
            return Err(error);
        }

        let max_seen_gen = found
            .iter()
            .map(|(_, m, _)| m.generation)
            .max()
            .unwrap_or(0)
            .max(max_delete_watermark);
        let (next_gen, version_id) = match copied_version {
            Some((generation, version_id)) => (generation, version_id.to_owned()),
            None => (
                (max_seen_gen + 1).max(min_generation.unwrap_or(0)),
                self.rng.gen_uuid_v4().to_string(),
            ),
        };
        let tx_id = self.rng.gen_uuid_v4().to_string();
        let payload_sha256 = sha256_hex(payload);
        let (eff_data, eff_parity) =
            self.select_write_erasure_geometry(responded, is_delete_marker, &resource);
        let (meta_data_shards, meta_parity_shards) = if is_delete_marker {
            (0, 0)
        } else {
            (eff_data, eff_parity)
        };

        let shards = if is_delete_marker {
            Vec::new()
        } else {
            encode(payload, eff_data, eff_parity)
                .map_err(|e| StoreError::Internal(e.to_string()))?
        };
        let all_shard_sha256s: Vec<String> = shards.iter().map(|s| s.sha256_hex.clone()).collect();

        let slots = self.drive_slots();
        let mut req_payloads = Vec::with_capacity(slots.len());
        for (node_id, drive_idx, global_idx) in &slots {
            let (shard_bytes, shard_sha256) = if is_delete_marker {
                (Vec::new(), String::new())
            } else {
                let s = &shards[*global_idx];
                (s.bytes.clone(), s.sha256_hex.clone())
            };
            let meta = XlMeta {
                bucket: bucket.to_string(),
                key: key.to_string(),
                version_id: version_id.clone(),
                generation: next_gen,
                fence_token,
                is_delete_marker,
                orig_len: payload.len(),
                payload_sha256: payload_sha256.clone(),
                shard_index: *global_idx,
                shard_sha256,
                data_shards: meta_data_shards,
                parity_shards: meta_parity_shards,
            };
            let req = CommitShardReq {
                drive_idx: *drive_idx,
                tx_id: tx_id.clone(),
                fence_token,
                meta,
                shard_bytes,
                is_multipart_commit,
                preserve_versions,
                reset_versions: recover_empty,
                shard_sha256s: all_shard_sha256s.clone(),
                skip_shard_write: false,
                deleted_version_id: None,
            };
            req_payloads.push((
                node_id.clone(),
                *drive_idx,
                serde_json::to_vec(&req).expect("serialize CommitShardReq"),
            ));
        }

        // Phase 1: Stage shards in `.rustfs.sys/tmp/<tx_id>` concurrently across all drives.
        // If staging fails to reach write quorum, abort BEFORE renaming `xl.meta` on any drive!
        let io_class = current_io_class();
        let mut stage_join = tokio::task::JoinSet::new();
        for (ord, (node_id, drive_idx, req_bytes)) in req_payloads.iter().cloned().enumerate() {
            let net = self.network.clone();
            let caller = via_node.to_string();
            stage_join.spawn(with_io_class(io_class, async move {
                let res = net
                    .call(
                        &caller,
                        &node_id,
                        RpcFrame::new(METHOD_DISK_STAGE, req_bytes),
                    )
                    .await;
                (ord, node_id, drive_idx, res)
            }));
        }
        let mut stage_results = vec![None; req_payloads.len()];
        while let Some(Ok((ord, node_id, drive_idx, res))) = stage_join.join_next().await {
            stage_results[ord] = Some((node_id, drive_idx, res));
        }

        let mut staged_indices = Vec::new();
        for (ord, (_node_id, _drive_idx, res)) in stage_results.into_iter().flatten().enumerate() {
            // Treat opaque `NetError::ReplyLost` conservatively as possibly staged.
            if matches!(res, Ok(_) | Err(NetError::ReplyLost { .. })) {
                staged_indices.push(ord);
            }
        }

        let stage_quorum_failed = staged_indices.len() < self.topology.write_quorum;
        self.probes.sometimes(
            "ecstore.quorum_rejection",
            stage_quorum_failed,
            json!({"op": "stage", "key": resource, "staged": staged_indices.len()}),
        );
        if stage_quorum_failed {
            self.probes.reachable(
                "ecstore.write_quorum_rollback",
                json!({"key": resource, "acked": staged_indices.len(), "required": self.topology.write_quorum}),
            );
            for &ord in &staged_indices {
                let (ref node_id, drive_idx, _) = req_payloads[ord];
                let clean = CleanupTxReq {
                    drive_idx,
                    tx_id: tx_id.clone(),
                };
                let _ = self
                    .network
                    .call(
                        via_node,
                        node_id,
                        RpcFrame::new(
                            METHOD_DISK_CLEANUP_TX,
                            serde_json::to_vec(&clean).expect("serialize CleanupTxReq"),
                        ),
                    )
                    .await;
            }
            if let Some(ref lease) = lease_opt {
                lock_client.release(lease).await;
            }
            return Err(StoreError::WriteQuorumNotMet {
                acked: staged_indices.len(),
                required: self.topology.write_quorum,
            });
        }

        if let Some((fault_node, fault_drive)) = self
            .post_stage_offline_once
            .lock()
            .expect("post_stage_offline_once lock poisoned")
            .take()
        {
            self.set_drive_offline(&fault_node, fault_drive, true);
        }

        // Phase 2: Publish `xl.meta` concurrently across all staged drives.
        let mut attempted_commit_slots = Vec::with_capacity(staged_indices.len());
        let mut commit_join = tokio::task::JoinSet::new();
        for ord in staged_indices {
            let (node_id, drive_idx, req_bytes) = req_payloads[ord].clone();
            attempted_commit_slots.push((node_id.clone(), drive_idx));
            let net = self.network.clone();
            let caller = via_node.to_string();
            commit_join.spawn(with_io_class(io_class, async move {
                let res = net
                    .call(
                        &caller,
                        &node_id,
                        RpcFrame::new(METHOD_DISK_COMMIT, req_bytes),
                    )
                    .await;
                (ord, node_id, drive_idx, res)
            }));
        }
        let mut commit_results = vec![None; req_payloads.len()];
        while let Some(Ok((ord, node_id, drive_idx, res))) = commit_join.join_next().await {
            commit_results[ord] = Some((node_id, drive_idx, res));
        }

        let mut acked = 0usize;
        let mut reply_lost = 0usize;
        let mut committed_slots = Vec::new();
        for (node_id, drive_idx, res) in commit_results.into_iter().flatten() {
            match res {
                Ok(_) => {
                    acked += 1;
                    committed_slots.push((node_id, drive_idx));
                }
                Err(NetError::ReplyLost { .. }) => {
                    // Opaque reply loss on a mutating RPC MUST be treated conservatively
                    // as indeterminate (we cannot assume the remote drive did not commit).
                    reply_lost += 1;
                    committed_slots.push((node_id.clone(), drive_idx));
                    self.probes.reachable(
                        "ecstore.reply_lost_indeterminate",
                        json!({"key": resource, "node": node_id, "drive": drive_idx}),
                    );
                }
                Err(_) => {}
            }
        }

        let commit_quorum_failed = acked < self.topology.write_quorum;
        self.probes.sometimes(
            "ecstore.quorum_rejection",
            commit_quorum_failed,
            json!({"op": "commit", "key": resource, "acked": acked, "reply_lost": reply_lost}),
        );

        if !commit_quorum_failed {
            if !found.is_empty() && acked == self.topology.total_drives && reply_lost == 0 {
                let mut cleanup_join = tokio::task::JoinSet::new();
                for (node_id, drive_idx) in committed_slots.iter().cloned() {
                    let net = self.network.clone();
                    let caller = via_node.to_string();
                    let req = CleanupBkpReq {
                        drive_idx,
                        bucket: bucket.to_string(),
                        key: key.to_string(),
                        committed_generation: next_gen,
                        committed_version_id: version_id.clone(),
                        removed_version_id: None,
                    };
                    let req_bytes = serde_json::to_vec(&req).expect("serialize CleanupBkpReq");
                    cleanup_join.spawn(with_io_class(io_class, async move {
                        let _ = net
                            .call(
                                &caller,
                                &node_id,
                                RpcFrame::new(METHOD_DISK_CLEANUP_BKP, req_bytes),
                            )
                            .await;
                    }));
                }
                while cleanup_join.join_next().await.is_some() {}
            }
            self.probes.sometimes(
                "ecstore.degraded_quorum_put_succeeded",
                acked < self.topology.total_drives,
                json!({"key": resource, "acked": acked, "total": self.topology.total_drives}),
            );
            if acked < self.topology.total_drives {
                self.mrf_intents
                    .lock()
                    .expect("mrf_intents lock poisoned")
                    .push(MrfIntent {
                        bucket: bucket.to_string(),
                        key: key.to_string(),
                        version_id: version_id.clone(),
                        generation: next_gen,
                        reason: if is_delete_marker {
                            MrfReason::DegradedDelete
                        } else {
                            MrfReason::DegradedWrite
                        },
                        enqueued_ns: self.clock.now_instant().0,
                    });
            }
            if is_delete_marker && !preserve_versions {
                for (node_id, drive_idx, _) in self.drive_slots() {
                    let reclaim = ReclaimDeletedReq {
                        drive_idx,
                        bucket: bucket.to_string(),
                        key: key.to_string(),
                        delete_generation: next_gen,
                    };
                    let reclaim_bytes =
                        serde_json::to_vec(&reclaim).expect("serialize ReclaimDeletedReq");
                    let _ = self
                        .network
                        .call(
                            via_node,
                            &node_id,
                            RpcFrame::new(METHOD_DISK_RECLAIM_DELETED, reclaim_bytes),
                        )
                        .await;
                }
            }
            if let Some(ref lease) = lease_opt {
                lock_client.release(lease).await;
            }
            return Ok(PutResult {
                generation: next_gen,
                version_id,
                payload_sha256,
            });
        }

        if acked + reply_lost >= self.topology.write_quorum {
            if let Some(ref lease) = lease_opt {
                lock_client.release(lease).await;
            }
            return Err(StoreError::Indeterminate {
                generation: next_gen,
                version_id,
            });
        }

        // Write definitely failed below quorum -> roll back partial commits.
        let delay_rollback = self
            .buggify
            .should_fire_with_prob("ecstore.delay_rollback_cleanup", 0.20);
        self.probes.sometimes(
            "ecstore.buggify_fired",
            delay_rollback,
            json!({"site": "ecstore.delay_rollback_cleanup"}),
        );
        if delay_rollback {
            tokio::task::yield_now().await;
        }
        self.probes.reachable(
            "ecstore.write_quorum_rollback",
            json!({"key": resource, "acked": acked, "required": self.topology.write_quorum}),
        );
        for (node_id, drive_idx) in attempted_commit_slots {
            let rb = RollbackMetaReq {
                drive_idx,
                bucket: bucket.to_string(),
                key: key.to_string(),
                failed_generation: next_gen,
                expected_version_id: Some(version_id.clone()),
                preserve_version_data: false,
            };
            let rb_bytes = serde_json::to_vec(&rb).expect("serialize RollbackMetaReq");
            let _ = self
                .network
                .call(
                    via_node,
                    &node_id,
                    RpcFrame::new(METHOD_DISK_ROLLBACK, rb_bytes),
                )
                .await;
        }
        if let Some(ref lease) = lease_opt {
            lock_client.release(lease).await;
        }
        Err(StoreError::WriteQuorumNotMet {
            acked,
            required: self.topology.write_quorum,
        })
    }

    /// Execute a linearizable erasure-coded `GetObject` with bitrot detection
    /// and Reed-Solomon reconstruction.
    pub async fn get_object(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
    ) -> Result<GetResult, StoreError> {
        let extra_probe = self
            .buggify
            .should_fire_with_prob("ecstore.partial_read_quorum_extra_probe", 0.15);
        self.probes.sometimes(
            "ecstore.buggify_fired",
            extra_probe,
            json!({"site": "ecstore.partial_read_quorum_extra_probe"}),
        );
        if extra_probe {
            let _ = self.read_all_metas(via_node, bucket, key, false).await;
            tokio::task::yield_now().await;
        }
        let (healthy_responded, corrupt, found, watermarks) = self
            .read_all_metas_detailed(via_node, bucket, key, true, true)
            .await;
        if found.is_empty() {
            let read_quorum_failed = healthy_responded < self.topology.read_quorum;
            self.probes.sometimes(
                "ecstore.quorum_rejection",
                read_quorum_failed,
                json!({"op": "get", "bucket": bucket, "key": key, "responded": healthy_responded}),
            );
            if read_quorum_failed {
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: healthy_responded,
                    required: self.topology.read_quorum,
                });
            }
            if corrupt.count > 0
                && self.topology.total_drives.saturating_sub(healthy_responded)
                    >= self.topology.write_quorum
            {
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: 0,
                    required: self.topology.read_quorum,
                });
            }
            return Err(StoreError::NotFound(format!("{bucket}/{key}")));
        }

        let unreachable = self.topology.total_drives.saturating_sub(healthy_responded);
        let mut by_gen_ver: BTreeMap<(u64, String), Vec<&ShardReadEntry>> = BTreeMap::new();
        for entry in &found {
            by_gen_ver
                .entry((entry.1.generation, entry.1.version_id.clone()))
                .or_default()
                .push(entry);
        }
        // Order candidates by generation descending, breaking same-generation ties
        // (e.g. an uncommitted orphan vs a committed retry at the same generation)
        // by vote count descending so the quorum-winning version is evaluated first.
        let mut ordered_candidates: Vec<Vec<&ShardReadEntry>> = by_gen_ver.into_values().collect();
        ordered_candidates.sort_by(|a, b| {
            let gen_cmp = b[0].1.generation.cmp(&a[0].1.generation);
            if gen_cmp != std::cmp::Ordering::Equal {
                gen_cmp
            } else {
                b.len()
                    .cmp(&a.len())
                    .then_with(|| b[0].1.version_id.cmp(&a[0].1.version_id))
            }
        });

        // Newest generation first. Skip provably uncommitted orphans
        // (`max_possible < eff_write_quorum`) BEFORE validating per-object
        // `eff_read_quorum` so a sub-quorum orphan from a failed overwrite never
        // blocks reading an older committed parity-upgraded generation.
        let mut skipped_higher_votes = 0usize;
        for top_entries in ordered_candidates {
            let canonical = &top_entries[0].1;
            if watermarks.iter().any(|&wm| wm >= canonical.generation) {
                let read_quorum_failed = healthy_responded < self.topology.read_quorum;
                self.probes.sometimes(
                    "ecstore.quorum_rejection",
                    read_quorum_failed,
                    json!({"op": "get", "bucket": bucket, "key": key, "responded": healthy_responded}),
                );
                if read_quorum_failed {
                    return Err(StoreError::ReadQuorumNotMet {
                        healthy: healthy_responded,
                        required: self.topology.read_quorum,
                    });
                }
                return Err(StoreError::NotFound(format!("{bucket}/{key}")));
            }
            let eff_data = canonical.effective_data_shards(&self.topology);
            let eff_parity = canonical.effective_parity_shards(&self.topology);
            let eff_write_quorum = canonical.effective_write_quorum(&self.topology);
            let eff_read_quorum = eff_data;

            let votes = top_entries.len();
            let max_possible = votes + skipped_higher_votes + unreachable;

            if max_possible < eff_write_quorum {
                skipped_higher_votes += votes;
                self.probes.reachable(
                    "ecstore.skipped_provably_uncommitted_orphan",
                    json!({"bucket": bucket, "key": key, "orphan_gen": canonical.generation}),
                );
                continue;
            }

            let read_quorum_failed = healthy_responded < eff_read_quorum;
            self.probes.sometimes(
                "ecstore.quorum_rejection",
                read_quorum_failed,
                json!({"op": "get", "bucket": bucket, "key": key, "responded": healthy_responded}),
            );
            if read_quorum_failed {
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: healthy_responded,
                    required: eff_read_quorum,
                });
            }

            if canonical.is_delete_marker {
                if votes + skipped_higher_votes < eff_write_quorum {
                    return Err(StoreError::ReadQuorumNotMet {
                        healthy: votes + skipped_higher_votes,
                        required: eff_write_quorum,
                    });
                }
                return Err(StoreError::NotFound(format!("{bucket}/{key}")));
            }

            if votes + skipped_higher_votes + corrupt.count < eff_write_quorum {
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: votes + skipped_higher_votes,
                    required: eff_write_quorum,
                });
            }

            // Verify per-shard SHA-256 checksums to filter out silent bitrot!
            let mut healthy_shards = Vec::new();
            let mut bitrot_detected = false;
            for (_global_idx, meta, maybe_bytes) in &top_entries {
                if let Some(bytes) = maybe_bytes {
                    if sha256_hex(bytes) == meta.shard_sha256 {
                        healthy_shards.push((meta.shard_index, bytes.clone()));
                    } else {
                        bitrot_detected = true;
                        self.probes.reachable(
                            "ecstore.bitrot_detected_on_read",
                            json!({"bucket": bucket, "key": key, "shard": meta.shard_index}),
                        );
                    }
                }
            }
            healthy_shards.sort_by_key(|(idx, _)| *idx);
            healthy_shards.dedup_by_key(|(idx, _)| *idx);

            if healthy_shards.len() < eff_data {
                if bitrot_detected
                    && votes + skipped_higher_votes >= eff_write_quorum
                    && healthy_shards.len() + unreachable < eff_data
                {
                    let reachable_slots = self.topology.total_drives.saturating_sub(unreachable);
                    return Err(StoreError::UnrecoverableBitrot {
                        healthy: healthy_shards.len(),
                        required: eff_data,
                        corrupted: reachable_slots.saturating_sub(healthy_shards.len()),
                    });
                }
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: healthy_shards.len(),
                    required: eff_data,
                });
            }

            // Algebraic RS cross-shard verification & corrupt-shard localization:
            // catches swapped donor shards whose per-shard `shard_sha256` was forged/bypassed!
            if eff_parity > 0 && healthy_shards.len() > eff_data {
                let mut stripe = vec![None; eff_data + eff_parity];
                for (idx, bytes) in &healthy_shards {
                    if *idx < stripe.len() {
                        stripe[*idx] = Some(bytes.clone());
                    }
                }
                match verify_and_localize_corrupt_shards(&mut stripe, eff_data, eff_parity) {
                    Ok(bad_indices) => {
                        if !bad_indices.is_empty() {
                            bitrot_detected = true;
                            self.probes.reachable(
                                "ecstore.rs_syndrome_localized_swapped_shard",
                                json!({
                                    "bucket": bucket,
                                    "key": key,
                                    "localized_shards": bad_indices,
                                }),
                            );
                            healthy_shards.retain(|(idx, _)| !bad_indices.contains(idx));
                        }
                    }
                    Err(_) => {
                        let reachable_slots =
                            self.topology.total_drives.saturating_sub(unreachable);
                        return Err(StoreError::UnrecoverableBitrot {
                            healthy: eff_data.saturating_sub(1),
                            required: eff_data,
                            corrupted: reachable_slots.saturating_sub(eff_data.saturating_sub(1)),
                        });
                    }
                }
            }

            let payload = reconstruct(&healthy_shards, eff_data, eff_parity, canonical.orig_len)
                .map_err(|e| StoreError::Internal(e.to_string()))?;

            let computed_hash = sha256_hex(&payload);
            self.probes.always(
                "ecstore.reconstructed_payload_matches_meta_sha256",
                computed_hash == canonical.payload_sha256,
                json!({"bucket": bucket, "key": key, "gen": canonical.generation}),
            );
            if computed_hash != canonical.payload_sha256 {
                return Err(StoreError::Internal(
                    "reconstructed payload digest mismatch".to_string(),
                ));
            }

            self.probes.sometimes(
                "ecstore.bitrot_transparently_reconstructed",
                bitrot_detected,
                json!({"bucket": bucket, "key": key}),
            );
            if bitrot_detected || healthy_shards.len() < self.topology.total_drives {
                self.read_repair_intents
                    .lock()
                    .expect("read_repair_intents lock poisoned")
                    .push(MrfIntent {
                        bucket: bucket.to_string(),
                        key: key.to_string(),
                        version_id: canonical.version_id.clone(),
                        generation: canonical.generation,
                        reason: if bitrot_detected {
                            MrfReason::ReadRepairBitrot
                        } else {
                            MrfReason::ReadRepairDegraded
                        },
                        enqueued_ns: self.clock.now_instant().0,
                    });
            }

            return Ok(GetResult {
                generation: canonical.generation,
                version_id: canonical.version_id.clone(),
                payload,
                payload_sha256: canonical.payload_sha256.clone(),
            });
        }

        if healthy_responded < self.topology.read_quorum {
            return Err(StoreError::ReadQuorumNotMet {
                healthy: healthy_responded,
                required: self.topology.read_quorum,
            });
        }
        Err(StoreError::NotFound(format!("{bucket}/{key}")))
    }

    /// Inspect the canonical committed `XlMeta` for `(bucket, key)` across read quorum,
    /// returning `Ok(Some(meta))` for both live objects and committed delete markers,
    /// or `Ok(None)` when absent or only uncommitted `< write_quorum` orphans exist.
    pub async fn inspect_object_state(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
    ) -> Result<Option<XlMeta>, StoreError> {
        let (healthy_responded, corrupt, found, watermarks) = self
            .read_all_metas_detailed(via_node, bucket, key, false, true)
            .await;
        if found.is_empty() {
            if healthy_responded < self.topology.read_quorum {
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: healthy_responded,
                    required: self.topology.read_quorum,
                });
            }
            if corrupt.count > 0
                && self.topology.total_drives.saturating_sub(healthy_responded)
                    >= self.topology.write_quorum
            {
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: 0,
                    required: self.topology.read_quorum,
                });
            }
            return Ok(None);
        }
        let unreachable = self.topology.total_drives.saturating_sub(healthy_responded);
        let mut by_gen_ver: BTreeMap<(u64, String), Vec<&ShardReadEntry>> = BTreeMap::new();
        for entry in &found {
            by_gen_ver
                .entry((entry.1.generation, entry.1.version_id.clone()))
                .or_default()
                .push(entry);
        }
        let mut ordered_candidates: Vec<Vec<&ShardReadEntry>> = by_gen_ver.into_values().collect();
        ordered_candidates.sort_by(|a, b| {
            let gen_cmp = b[0].1.generation.cmp(&a[0].1.generation);
            if gen_cmp != std::cmp::Ordering::Equal {
                gen_cmp
            } else {
                b.len()
                    .cmp(&a.len())
                    .then_with(|| b[0].1.version_id.cmp(&a[0].1.version_id))
            }
        });
        let mut skipped_higher_votes = 0usize;
        for entries in ordered_candidates {
            let canonical = &entries[0].1;
            if watermarks.iter().any(|&wm| wm >= canonical.generation) {
                if healthy_responded < self.topology.read_quorum {
                    return Err(StoreError::ReadQuorumNotMet {
                        healthy: healthy_responded,
                        required: self.topology.read_quorum,
                    });
                }
                return Ok(None);
            }
            let eff_read = canonical.effective_data_shards(&self.topology);
            let eff_write = canonical.effective_write_quorum(&self.topology);
            let votes = entries.len();
            let max_possible = votes + skipped_higher_votes + unreachable;
            if max_possible < eff_write {
                skipped_higher_votes += votes;
                continue;
            }
            if healthy_responded < eff_read {
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: healthy_responded,
                    required: eff_read,
                });
            }
            if canonical.is_delete_marker {
                if votes + skipped_higher_votes >= eff_write {
                    return Ok(Some(canonical.clone()));
                }
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: votes,
                    required: eff_write,
                });
            }
            if votes >= eff_read {
                return Ok(Some(canonical.clone()));
            }
            if votes + unreachable < eff_read {
                skipped_higher_votes += votes;
                continue;
            }
            return Err(StoreError::ReadQuorumNotMet {
                healthy: votes,
                required: eff_read,
            });
        }
        if healthy_responded < self.topology.read_quorum {
            return Err(StoreError::ReadQuorumNotMet {
                healthy: healthy_responded,
                required: self.topology.read_quorum,
            });
        }
        Ok(None)
    }

    /// Metadata HEAD. Does not reconstruct shard bytes.
    pub async fn head_object(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
    ) -> Result<HeadResult, StoreError> {
        let (healthy_responded, corrupt, found, watermarks) = self
            .read_all_metas_detailed(via_node, bucket, key, false, true)
            .await;
        if found.is_empty() {
            if healthy_responded < self.topology.read_quorum {
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: healthy_responded,
                    required: self.topology.read_quorum,
                });
            }
            if corrupt.count > 0
                && self.topology.total_drives.saturating_sub(healthy_responded)
                    >= self.topology.write_quorum
            {
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: 0,
                    required: self.topology.read_quorum,
                });
            }
            return Err(StoreError::NotFound(format!("{bucket}/{key}")));
        }
        let unreachable = self.topology.total_drives.saturating_sub(healthy_responded);
        let mut by_gen_ver: BTreeMap<(u64, String), Vec<&ShardReadEntry>> = BTreeMap::new();
        for entry in &found {
            by_gen_ver
                .entry((entry.1.generation, entry.1.version_id.clone()))
                .or_default()
                .push(entry);
        }
        let mut ordered_candidates: Vec<Vec<&ShardReadEntry>> = by_gen_ver.into_values().collect();
        ordered_candidates.sort_by(|a, b| {
            let gen_cmp = b[0].1.generation.cmp(&a[0].1.generation);
            if gen_cmp != std::cmp::Ordering::Equal {
                gen_cmp
            } else {
                b.len()
                    .cmp(&a.len())
                    .then_with(|| b[0].1.version_id.cmp(&a[0].1.version_id))
            }
        });
        let mut skipped_higher_votes = 0usize;
        for entries in ordered_candidates {
            let canonical = &entries[0].1;
            if watermarks.iter().any(|&wm| wm >= canonical.generation) {
                if healthy_responded < self.topology.read_quorum {
                    return Err(StoreError::ReadQuorumNotMet {
                        healthy: healthy_responded,
                        required: self.topology.read_quorum,
                    });
                }
                return Err(StoreError::NotFound(format!("{bucket}/{key}")));
            }
            let eff_read = canonical.effective_data_shards(&self.topology);
            let eff_write = canonical.effective_write_quorum(&self.topology);
            let votes = entries.len();
            let max_possible = votes + skipped_higher_votes + unreachable;
            if max_possible < eff_write {
                skipped_higher_votes += votes;
                continue;
            }
            if healthy_responded < eff_read {
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: healthy_responded,
                    required: eff_read,
                });
            }
            if canonical.is_delete_marker {
                if votes + skipped_higher_votes >= eff_write {
                    return Err(StoreError::NotFound(format!("{bucket}/{key}")));
                }
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: votes + skipped_higher_votes,
                    required: eff_write,
                });
            }
            if votes >= eff_read {
                return Ok(HeadResult {
                    generation: canonical.generation,
                    version_id: canonical.version_id.clone(),
                    payload_sha256: canonical.payload_sha256.clone(),
                    orig_len: canonical.orig_len,
                });
            }
            if votes + unreachable < eff_read {
                skipped_higher_votes += votes;
                continue;
            }
            return Err(StoreError::ReadQuorumNotMet {
                healthy: votes,
                required: eff_read,
            });
        }
        if healthy_responded < self.topology.read_quorum {
            return Err(StoreError::ReadQuorumNotMet {
                healthy: healthy_responded,
                required: self.topology.read_quorum,
            });
        }
        Err(StoreError::NotFound(format!("{bucket}/{key}")))
    }

    /// Range GET. A missing shard that `get_object` cannot rebuild is an error
    /// with no 206 body (rustfs/rustfs#9764).
    pub async fn get_object_range(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
        start: usize,
        end: usize,
    ) -> Result<RangeGet, StoreError> {
        let got = self.get_object(via_node, bucket, key).await?;
        if start > end || end > got.payload.len() {
            return Err(StoreError::InvalidRange {
                start,
                end,
                len: got.payload.len(),
            });
        }
        let body = got.payload[start..end].to_vec();
        let status = if start == 0 && end == got.payload.len() {
            200
        } else {
            206
        };
        Ok(RangeGet {
            status,
            body,
            total_len: got.payload.len(),
        })
    }

    /// Delete one data shard file while leaving `xl.meta` in place.
    pub async fn remove_object_data_shard(
        &self,
        node_id: &str,
        drive_idx: usize,
        bucket: &str,
        key: &str,
        version_id: &str,
    ) -> bool {
        let Some(env) = self.nodes.get(node_id) else {
            return false;
        };
        let Some(disk) = env.disks.get(drive_idx) else {
            return false;
        };
        let path = format!("{bucket}/{key}/{version_id}/part.1");
        disk.remove_file(&path).await.is_ok()
    }

    /// Quorum-merged `ListObjectsV2` returning all live keys in `bucket`.
    pub async fn list_objects(
        &self,
        via_node: &str,
        bucket: &str,
    ) -> Result<Vec<ListedObject>, StoreError> {
        let mut responded = 0usize;
        let mut by_key: BTreeMap<String, Vec<XlMeta>> = BTreeMap::new();
        let mut corrupt_by_key: BTreeMap<String, usize> = BTreeMap::new();
        let mut watermarks_by_key: BTreeMap<String, u64> = BTreeMap::new();
        for (node_id, drive_idx, _) in self.drive_slots() {
            let req = ListBucketReq {
                drive_idx,
                bucket: bucket.to_string(),
                ..Default::default()
            };
            let req_bytes = serde_json::to_vec(&req).expect("serialize ListBucketReq");
            if let Ok(frame) = self
                .network
                .call(
                    via_node,
                    &node_id,
                    RpcFrame::new(METHOD_DISK_LIST_BUCKET, req_bytes),
                )
                .await
                && let Ok(resp) = serde_json::from_slice::<ListBucketResp>(&frame.payload)
            {
                responded += 1;
                for meta in resp.metas {
                    by_key.entry(meta.key.clone()).or_default().push(meta);
                }
                for ck in resp.corrupt_keys {
                    *corrupt_by_key.entry(ck.clone()).or_insert(0) += 1;
                    by_key.entry(ck).or_default();
                }
                for (key, wm_gen) in resp.delete_watermarks {
                    let slot = watermarks_by_key.entry(key).or_insert(0);
                    *slot = (*slot).max(wm_gen);
                }
            }
        }
        if by_key.is_empty() && responded < self.topology.read_quorum {
            return Err(StoreError::ReadQuorumNotMet {
                healthy: responded,
                required: self.topology.read_quorum,
            });
        }

        let unreachable = self.topology.total_drives.saturating_sub(responded);
        let mut out = Vec::new();
        let mut resolved_any_committed = false;
        for (key, metas) in by_key {
            let key_corrupt = corrupt_by_key.get(&key).copied().unwrap_or(0);
            let key_healthy_responded = responded.saturating_sub(key_corrupt);
            let key_unreachable = unreachable + key_corrupt;
            if metas.is_empty() {
                if key_healthy_responded < self.topology.read_quorum
                    || (key_corrupt > 0 && key_unreachable >= self.topology.write_quorum)
                {
                    return Err(StoreError::ReadQuorumNotMet {
                        healthy: key_healthy_responded,
                        required: self.topology.read_quorum,
                    });
                }
                continue;
            }
            let max_wm = watermarks_by_key.get(&key).copied().unwrap_or(0);
            let mut gens: Vec<u64> = metas.iter().map(|meta| meta.generation).collect();
            gens.sort_unstable();
            gens.dedup();
            let mut choice: Option<&XlMeta> = None;
            let mut ambiguous_required = None;
            let mut key_resolved = false;
            let mut skipped_higher_votes = 0usize;
            for generation in gens.into_iter().rev() {
                if max_wm >= generation {
                    choice = None;
                    ambiguous_required = None;
                    break;
                }
                let top: Vec<&XlMeta> = metas
                    .iter()
                    .filter(|meta| meta.generation == generation)
                    .collect();
                let eff_read = top[0].effective_data_shards(&self.topology);
                let eff_write = top[0].effective_write_quorum(&self.topology);
                let votes = top.len();
                let max_possible = votes + skipped_higher_votes + key_unreachable;
                if max_possible < eff_write {
                    skipped_higher_votes += votes;
                    continue;
                }
                if key_healthy_responded < eff_read {
                    ambiguous_required = Some(eff_read);
                    break;
                }
                if top[0].is_delete_marker {
                    if votes + skipped_higher_votes >= eff_write {
                        resolved_any_committed = true;
                        key_resolved = true;
                        choice = None;
                        break;
                    }
                    ambiguous_required = Some(eff_write);
                    break;
                }
                if votes + skipped_higher_votes >= eff_write
                    || (votes + skipped_higher_votes + key_corrupt >= eff_write
                        && votes >= eff_read)
                {
                    resolved_any_committed = true;
                    key_resolved = true;
                    choice = Some(top[0]);
                    break;
                }
                ambiguous_required = Some(eff_write);
                break;
            }
            if let Some(req_q) = ambiguous_required {
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: key_healthy_responded,
                    required: req_q,
                });
            }
            if !key_resolved && key_healthy_responded < self.topology.read_quorum {
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: key_healthy_responded,
                    required: self.topology.read_quorum,
                });
            }
            if let Some(meta) = choice {
                out.push(ListedObject {
                    key,
                    generation: meta.generation,
                    version_id: meta.version_id.clone(),
                    payload_sha256: meta.payload_sha256.clone(),
                });
            }
        }
        if !resolved_any_committed && responded < self.topology.read_quorum {
            return Err(StoreError::ReadQuorumNotMet {
                healthy: responded,
                required: self.topology.read_quorum,
            });
        }
        Ok(out)
    }

    /// Create a durable multipart upload session on `write_quorum` drives.
    pub async fn create_multipart_upload(
        &mut self,
        via_node: &str,
        bucket: &str,
        key: &str,
    ) -> Result<String, StoreError> {
        let upload_id = self.rng.gen_uuid_v4().to_string();
        let data_dir = self.rng.gen_uuid_v4().to_string();
        let meta = MultipartUploadMeta {
            bucket: bucket.to_string(),
            key: key.to_string(),
            upload_id: upload_id.clone(),
            data_dir: data_dir.clone(),
            data_shards: self.topology.data_shards,
            parity_shards: self.topology.parity_shards,
        };
        let mut acked = 0usize;
        for (node_id, drive_idx, _) in self.drive_slots() {
            let req = CreateMultipartReq {
                drive_idx,
                meta: meta.clone(),
            };
            let payload = serde_json::to_vec(&req).expect("serialize CreateMultipartReq");
            if self
                .network
                .call(
                    via_node,
                    &node_id,
                    RpcFrame::new(METHOD_DISK_CREATE_MP, payload),
                )
                .await
                .is_ok()
            {
                acked += 1;
            }
        }
        if acked < self.topology.write_quorum {
            self.cleanup_multipart_parts(via_node, &upload_id).await;
            return Err(StoreError::WriteQuorumNotMet {
                acked,
                required: self.topology.write_quorum,
            });
        }
        self.multipart_sessions.insert(
            upload_id.clone(),
            MultipartSession {
                bucket: bucket.to_string(),
                key: key.to_string(),
                data_dir,
                require_sha256: false,
                ssec_key_md5: None,
                checksum_algo: ChecksumAlgorithm::None,
                parts: BTreeMap::new(),
            },
        );
        Ok(upload_id)
    }

    /// List committed parts for an active multipart upload using client
    /// `QuorumAbsence` semantics.
    pub async fn list_parts(
        &self,
        via_node: &str,
        upload_id: &str,
    ) -> Result<Vec<ListedPartInfo>, StoreError> {
        self.list_parts_with_policy(via_node, upload_id, ListPartsAbsencePolicy::QuorumAbsence)
            .await
    }

    /// List committed parts for an active multipart upload under an explicit
    /// absence verification policy (`QuorumAbsence` vs `RequireAllDisks`).
    pub async fn list_parts_with_policy(
        &self,
        via_node: &str,
        upload_id: &str,
        policy: ListPartsAbsencePolicy,
    ) -> Result<Vec<ListedPartInfo>, StoreError> {
        let total_disks = self.topology.total_drives;
        let data_shards = self.topology.data_shards;
        let parity_shards = self.topology.parity_shards;
        let read_quorum = data_shards;
        let meta_read_quorum = if parity_shards == 0 {
            total_disks
        } else {
            total_disks.div_ceil(2)
        };

        // Phase 1: Verify `<upload_dir>/xl.meta` read quorum from disk responses
        // (`evaluate_object_quorum` + `all_not_found_metadata`); never short-circuit
        // via in-memory `multipart_sessions`, and reject tied split-brain `data_dir`
        // winners at `>= meta_read_quorum`.
        let mut meta_present = 0usize;
        let mut meta_absent = 0usize;
        let mut meta_errors = 0usize;
        let mut data_dir_counts: BTreeMap<String, usize> = BTreeMap::new();

        for (node_id, drive_idx, _) in self.drive_slots() {
            let req = ReadMpMetaReq {
                drive_idx,
                upload_id: upload_id.to_string(),
            };
            let payload = serde_json::to_vec(&req).expect("serialize ReadMpMetaReq");
            match self
                .network
                .call(
                    via_node,
                    &node_id,
                    RpcFrame::new(METHOD_DISK_READ_MP_META, payload),
                )
                .await
            {
                Ok(frame) => match serde_json::from_slice::<DiskMpMetaStatus>(&frame.payload) {
                    Ok(DiskMpMetaStatus::Offline) => {}
                    Ok(DiskMpMetaStatus::Error(_)) | Err(_) => meta_errors += 1,
                    Ok(DiskMpMetaStatus::Absent) => {
                        meta_absent += 1;
                    }
                    Ok(DiskMpMetaStatus::Present(meta)) => {
                        meta_present += 1;
                        *data_dir_counts.entry(meta.data_dir).or_insert(0) += 1;
                    }
                },
                Err(
                    NetError::NodeDown(_)
                    | NetError::Partitioned { .. }
                    | NetError::PacketDropped { .. }
                    | NetError::Timeout { .. },
                ) => {}
                Err(
                    NetError::Io(_) | NetError::ReplyLost { .. } | NetError::UnregisteredNode(_),
                ) => {
                    meta_errors += 1;
                }
            }
        }

        if meta_present == 0 && meta_errors == 0 && meta_absent >= 1 {
            return Err(StoreError::UploadNotFound(upload_id.to_string()));
        }

        let max_dir_count = data_dir_counts.values().copied().max().unwrap_or(0);
        let quorum_data_dir = if meta_present >= meta_read_quorum
            && meta_present >= meta_errors
            && max_dir_count >= meta_read_quorum
        {
            let mut winners = data_dir_counts
                .into_iter()
                .filter(|(_, count)| *count == max_dir_count);
            match (winners.next(), winners.next()) {
                (Some((dir, _)), None) => Some(dir),
                _ => None,
            }
        } else {
            None
        };

        let Some(data_dir) = quorum_data_dir else {
            self.probes.reachable(
                "ecstore.list_parts_fail_closed_rejected",
                json!({
                    "phase": "xl_meta",
                    "upload_id": upload_id,
                    "present": meta_present,
                    "absent": meta_absent,
                    "errors": meta_errors,
                    "required": meta_read_quorum,
                }),
            );
            return Err(StoreError::ReadQuorumNotMet {
                healthy: max_dir_count,
                required: meta_read_quorum,
            });
        };

        // Phase 2: Inspect `<upload_dir>/<data_dir>/` across all drives in the set,
        // matching `SetDisks::list_parts` (`multipart.rs:3315-3360`).
        let mut online_responded = 0usize;
        let mut offline_disks = 0usize;
        let mut confirmed_absent = 0usize;
        let mut non_ignored_errors = 0usize;
        let mut part_attempts: BTreeMap<(u32, String), (usize, ListedPartInfo)> = BTreeMap::new();

        for (node_id, drive_idx, _) in self.drive_slots() {
            let req = ListPartsReq {
                drive_idx,
                upload_id: upload_id.to_string(),
                data_dir: data_dir.clone(),
            };
            let payload = serde_json::to_vec(&req).expect("serialize ListPartsReq");
            match self
                .network
                .call(
                    via_node,
                    &node_id,
                    RpcFrame::new(METHOD_DISK_LIST_PARTS, payload),
                )
                .await
            {
                Ok(frame) => match serde_json::from_slice::<DiskListPartsStatus>(&frame.payload) {
                    Ok(DiskListPartsStatus::Offline) => offline_disks += 1,
                    Ok(DiskListPartsStatus::Error(_)) | Err(_) => non_ignored_errors += 1,
                    Ok(DiskListPartsStatus::Absent) => {
                        online_responded += 1;
                        confirmed_absent += 1;
                    }
                    Ok(DiskListPartsStatus::Present {
                        has_part_or_txn_artifact,
                        parts,
                    }) => {
                        online_responded += 1;
                        if !has_part_or_txn_artifact {
                            confirmed_absent += 1;
                        }
                        for part in parts {
                            let entry = part_attempts
                                .entry((part.part_number, part.attempt_id.clone()))
                                .or_insert_with(|| {
                                    (
                                        0,
                                        ListedPartInfo {
                                            part_number: part.part_number,
                                            etag: part.etag,
                                            size: part.size,
                                        },
                                    )
                                });
                            entry.0 += 1;
                        }
                    }
                },
                Err(
                    NetError::NodeDown(_)
                    | NetError::Partitioned { .. }
                    | NetError::PacketDropped { .. }
                    | NetError::Timeout { .. },
                ) => offline_disks += 1,
                Err(
                    NetError::Io(_) | NetError::ReplyLost { .. } | NetError::UnregisteredNode(_),
                ) => {
                    non_ignored_errors += 1;
                }
            }
        }

        let mut committed_parts: BTreeMap<u32, ListedPartInfo> = BTreeMap::new();
        let mut minority_attempts: Vec<(u32, usize)> = Vec::new();
        for ((part_number, _attempt_id), (count, info)) in &part_attempts {
            if *count >= read_quorum {
                committed_parts.insert(*part_number, info.clone());
            } else {
                minority_attempts.push((*part_number, *count));
            }
        }

        if committed_parts.is_empty() {
            if non_ignored_errors > 0 {
                self.probes.reachable(
                    "ecstore.list_parts_fail_closed_rejected",
                    json!({
                        "phase": "list_parts_empty_error",
                        "upload_id": upload_id,
                        "errors": non_ignored_errors,
                    }),
                );
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: online_responded,
                    required: total_disks,
                });
            }
            match policy {
                ListPartsAbsencePolicy::QuorumAbsence => {
                    // `all_online_reduced`: when every drive in the set answered online
                    // with zero non-ignored errors and no part reached `read_quorum`,
                    // torn below-quorum artifacts cannot hide a committed part.
                    if offline_disks == 0
                        || (confirmed_absent >= read_quorum
                            && total_disks.saturating_sub(confirmed_absent) < read_quorum)
                    {
                        self.probes.reachable(
                            "ecstore.list_parts_quorum_absence_proven",
                            json!({
                                "upload_id": upload_id,
                                "confirmed_absent": confirmed_absent,
                                "offline_disks": offline_disks,
                            }),
                        );
                        return Ok(Vec::new());
                    }
                    self.probes.reachable(
                        "ecstore.list_parts_fail_closed_rejected",
                        json!({
                            "phase": "list_parts_ambiguous_empty",
                            "upload_id": upload_id,
                            "confirmed_absent": confirmed_absent,
                            "offline_disks": offline_disks,
                        }),
                    );
                    return Err(StoreError::ReadQuorumNotMet {
                        healthy: confirmed_absent,
                        required: read_quorum.max(total_disks - read_quorum + 1),
                    });
                }
                ListPartsAbsencePolicy::RequireAllDisks => {
                    if offline_disks == 0 && confirmed_absent == total_disks {
                        return Ok(Vec::new());
                    }
                    self.probes.reachable(
                        "ecstore.list_parts_fail_closed_rejected",
                        json!({
                            "phase": "list_parts_strict_empty",
                            "upload_id": upload_id,
                            "confirmed_absent": confirmed_absent,
                            "offline_disks": offline_disks,
                        }),
                    );
                    return Err(StoreError::ReadQuorumNotMet {
                        healthy: confirmed_absent,
                        required: total_disks,
                    });
                }
            }
        }

        match policy {
            ListPartsAbsencePolicy::RequireAllDisks => {
                if non_ignored_errors > 0 || offline_disks > 0 || online_responded < total_disks {
                    self.probes.reachable(
                        "ecstore.list_parts_fail_closed_rejected",
                        json!({
                            "phase": "list_parts_strict_incomplete",
                            "upload_id": upload_id,
                            "online_responded": online_responded,
                            "errors": non_ignored_errors,
                            "offline_disks": offline_disks,
                        }),
                    );
                    return Err(StoreError::ReadQuorumNotMet {
                        healthy: online_responded,
                        required: total_disks,
                    });
                }
                for (part_number, count) in minority_attempts {
                    if !committed_parts.contains_key(&part_number) {
                        self.probes.reachable(
                            "ecstore.list_parts_fail_closed_rejected",
                            json!({
                                "phase": "list_parts_strict_minority",
                                "upload_id": upload_id,
                                "part_number": part_number,
                                "count": count,
                            }),
                        );
                        return Err(StoreError::ReadQuorumNotMet {
                            healthy: count,
                            required: read_quorum,
                        });
                    }
                }
            }
            ListPartsAbsencePolicy::QuorumAbsence => {
                if online_responded < read_quorum || online_responded < non_ignored_errors {
                    self.probes.reachable(
                        "ecstore.list_parts_fail_closed_rejected",
                        json!({
                            "phase": "list_parts_quorum_err",
                            "upload_id": upload_id,
                            "online_responded": online_responded,
                            "errors": non_ignored_errors,
                        }),
                    );
                    return Err(StoreError::ReadQuorumNotMet {
                        healthy: online_responded,
                        required: read_quorum,
                    });
                }
            }
        }

        Ok(committed_parts.into_values().collect())
    }

    /// Create a new multipart upload session.
    pub fn create_multipart(&mut self, bucket: &str, key: &str) -> String {
        self.create_multipart_with_sha256(bucket, key, false)
    }

    pub(crate) fn create_multipart_with_sha256(
        &mut self,
        bucket: &str,
        key: &str,
        require_sha256: bool,
    ) -> String {
        let upload_id = self.rng.gen_uuid_v4().to_string();
        let data_dir = self.rng.gen_uuid_v4().to_string();
        self.multipart_sessions.insert(
            upload_id.clone(),
            MultipartSession {
                bucket: bucket.to_string(),
                key: key.to_string(),
                data_dir,
                require_sha256,
                ssec_key_md5: None,
                checksum_algo: ChecksumAlgorithm::None,
                parts: BTreeMap::new(),
            },
        );
        upload_id
    }

    /// Upload and erasure-code a single multipart part onto write quorum drives.
    pub async fn upload_part(
        &mut self,
        via_node: &str,
        upload_id: &str,
        part_number: u32,
        data: &[u8],
    ) -> Result<(), StoreError> {
        self.upload_part_with_etag(via_node, upload_id, part_number, data)
            .await
            .map(|_| ())
    }

    /// Return the ETag for the version of the part that reached write quorum.
    pub async fn upload_part_with_etag(
        &mut self,
        via_node: &str,
        upload_id: &str,
        part_number: u32,
        data: &[u8],
    ) -> Result<CompletedPart, StoreError> {
        self.upload_part_with_checksum(via_node, upload_id, part_number, data, None)
            .await
    }

    pub(crate) async fn upload_part_with_checksum(
        &mut self,
        via_node: &str,
        upload_id: &str,
        part_number: u32,
        data: &[u8],
        checksum: Option<PartChecksum<'_>>,
    ) -> Result<CompletedPart, StoreError> {
        if !(1..=10_000).contains(&part_number) {
            return Err(StoreError::InvalidMultipartPart(part_number));
        }
        let session = self
            .multipart_sessions
            .get(upload_id)
            .ok_or_else(|| StoreError::UploadNotFound(upload_id.to_string()))?;
        let data_dir = session.data_dir.clone();
        let etag = sha256_hex(data);
        if session.require_sha256 {
            let Some(PartChecksum::Sha256(expected)) = checksum else {
                return Err(StoreError::PartChecksumRequired);
            };
            if expected != etag {
                return Err(StoreError::PartChecksumMismatch);
            }
        }
        let shards = encode(data, self.topology.data_shards, self.topology.parity_shards)
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let part = MultipartPart {
            attempt_id: self.rng.gen_uuid_v4().to_string(),
            etag,
            original_len: data.len(),
            plain_len: data.len(),
            part_checksum: String::new(),
        };

        let mut acked = 0usize;
        for (node_id, drive_idx, global_idx) in self.drive_slots() {
            let shard = &shards[global_idx];
            let req = StagePartReq {
                drive_idx,
                upload_id: upload_id.to_string(),
                data_dir: data_dir.clone(),
                part_number,
                attempt_id: part.attempt_id.clone(),
                part_etag: part.etag.clone(),
                shard_sha256: shard.sha256_hex.clone(),
                shard_bytes: shard.bytes.clone(),
                original_len: part.plain_len,
            };
            let payload = serde_json::to_vec(&req).expect("serialize StagePartReq");
            if self
                .network
                .call(
                    via_node,
                    &node_id,
                    RpcFrame::new(METHOD_DISK_STAGE_PART, payload),
                )
                .await
                .is_ok()
            {
                acked += 1;
            }
        }

        if acked < self.topology.write_quorum {
            self.cleanup_multipart_part(
                via_node,
                upload_id,
                &data_dir,
                part_number,
                &part.attempt_id,
            )
            .await;
            return Err(StoreError::WriteQuorumNotMet {
                acked,
                required: self.topology.write_quorum,
            });
        }

        let receipt = CompletedPart {
            part_number,
            etag: part.etag.clone(),
        };
        let previous = self
            .multipart_sessions
            .get_mut(upload_id)
            .expect("upload session cannot change during staging")
            .parts
            .insert(part_number, part);
        if let Some(previous) = previous {
            self.cleanup_multipart_part(
                via_node,
                upload_id,
                &data_dir,
                part_number,
                &previous.attempt_id,
            )
            .await;
        }
        Ok(receipt)
    }

    async fn cleanup_multipart_part(
        &self,
        via_node: &str,
        upload_id: &str,
        data_dir: &str,
        part_number: u32,
        attempt_id: &str,
    ) {
        for (node_id, drive_idx, _) in self.drive_slots() {
            let req = CleanupPartReq {
                drive_idx,
                upload_id: upload_id.to_string(),
                data_dir: data_dir.to_string(),
                part_number,
                attempt_id: attempt_id.to_string(),
            };
            let payload = serde_json::to_vec(&req).expect("serialize CleanupPartReq");
            let _ = self
                .network
                .call(
                    via_node,
                    &node_id,
                    RpcFrame::new(METHOD_DISK_CLEANUP_PART, payload),
                )
                .await;
        }
    }

    fn staged_multipart_manifest(&self, upload_id: &str) -> Result<Vec<CompletedPart>, StoreError> {
        Ok(self
            .multipart_sessions
            .get(upload_id)
            .ok_or_else(|| StoreError::UploadNotFound(upload_id.to_string()))?
            .parts
            .iter()
            .map(|(&part_number, part)| CompletedPart {
                part_number,
                etag: part.etag.clone(),
            })
            .collect())
    }

    /// Convenience for modeled callers completing every acknowledged part.
    pub async fn complete_multipart(
        &mut self,
        via_node: &str,
        upload_id: &str,
    ) -> Result<PutResult, StoreError> {
        let parts = self.staged_multipart_manifest(upload_id)?;
        self.complete_multipart_inner(via_node, upload_id, &parts, None, None)
            .await
    }

    /// Complete an upload with the client-selected ordered part/ETag manifest.
    pub async fn complete_multipart_with_parts(
        &mut self,
        via_node: &str,
        upload_id: &str,
        manifest: &[CompletedPart],
    ) -> Result<PutResult, StoreError> {
        self.complete_multipart_inner(via_node, upload_id, manifest, None, None)
            .await
    }

    /// Assemble staged multipart parts and commit at `>= min_generation`
    /// (preserves cross-pool generation monotonicity when overwriting an object
    /// whose prior confirmed generation resided on another pool).
    pub async fn complete_multipart_at_min_generation(
        &mut self,
        via_node: &str,
        upload_id: &str,
        min_generation: u64,
    ) -> Result<PutResult, StoreError> {
        let parts = self.staged_multipart_manifest(upload_id)?;
        self.complete_multipart_inner(via_node, upload_id, &parts, None, Some(min_generation))
            .await
    }

    /// Assemble staged multipart parts and commit using an externally held
    /// distributed lock fencing epoch (used by cancel-safe multipart tests).
    pub async fn complete_multipart_with_explicit_fence(
        &mut self,
        via_node: &str,
        upload_id: &str,
        fence_token: u64,
    ) -> Result<PutResult, StoreError> {
        let parts = self.staged_multipart_manifest(upload_id)?;
        self.complete_multipart_inner(via_node, upload_id, &parts, Some(fence_token), None)
            .await
    }

    async fn complete_multipart_inner(
        &mut self,
        via_node: &str,
        upload_id: &str,
        manifest: &[CompletedPart],
        explicit_fence: Option<u64>,
        min_generation: Option<u64>,
    ) -> Result<PutResult, StoreError> {
        let sess = self
            .multipart_sessions
            .get(upload_id)
            .cloned()
            .ok_or_else(|| StoreError::UploadNotFound(upload_id.to_string()))?;
        if manifest.is_empty() {
            return Err(StoreError::EmptyMultipartManifest);
        }
        if manifest
            .windows(2)
            .any(|pair| pair[0].part_number >= pair[1].part_number)
        {
            return Err(StoreError::InvalidMultipartPartOrder);
        }
        let selected_parts = manifest
            .iter()
            .map(|receipt| {
                if !(1..=10_000).contains(&receipt.part_number) {
                    return Err(StoreError::InvalidMultipartPart(receipt.part_number));
                }
                sess.parts
                    .get(&receipt.part_number)
                    .filter(|part| part.etag == receipt.etag)
                    .map(|part| (receipt.part_number, part))
                    .ok_or(StoreError::InvalidMultipartPart(receipt.part_number))
            })
            .collect::<Result<Vec<_>, _>>()?;

        let mut assembled = Vec::new();
        for (part_number, part) in selected_parts {
            let mut shards = Vec::new();
            for (node_id, drive_idx, global_idx) in self.drive_slots() {
                let req = ReadPartReq {
                    drive_idx,
                    upload_id: upload_id.to_string(),
                    data_dir: sess.data_dir.clone(),
                    part_number,
                    attempt_id: part.attempt_id.clone(),
                };
                let payload = serde_json::to_vec(&req).expect("serialize ReadPartReq");
                let Ok(frame) = self
                    .network
                    .call(
                        via_node,
                        &node_id,
                        RpcFrame::new(METHOD_DISK_READ_PART, payload),
                    )
                    .await
                else {
                    continue;
                };
                let Ok(resp) = serde_json::from_slice::<ReadPartResp>(&frame.payload) else {
                    continue;
                };
                if resp.part_etag == part.etag && sha256_hex(&resp.shard_bytes) == resp.shard_sha256
                {
                    shards.push((global_idx, resp.shard_bytes));
                }
            }
            if shards.len() < self.topology.data_shards {
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: shards.len(),
                    required: self.topology.data_shards,
                });
            }
            let part_bytes = reconstruct(
                &shards,
                self.topology.data_shards,
                self.topology.parity_shards,
                part.original_len,
            )
            .map_err(|e| StoreError::Internal(e.to_string()))?;
            if sha256_hex(&part_bytes) != part.etag {
                return Err(StoreError::Internal(format!(
                    "reconstructed payload digest mismatch for part {part_number}"
                )));
            }
            assembled.extend_from_slice(&part_bytes);
        }

        let res = self
            .commit_object_inner(
                via_node,
                &sess.bucket,
                &sess.key,
                &assembled,
                false,
                PutConditions::default(),
                true,
                explicit_fence,
                None,
                min_generation,
            )
            .await?;

        self.cleanup_multipart_parts(via_node, upload_id).await;
        self.multipart_sessions.remove(upload_id);
        Ok(res)
    }

    /// Abort a multipart upload and reclaim staged parts across all reachable drives.
    pub async fn abort_multipart(&mut self, via_node: &str, upload_id: &str) {
        self.cleanup_multipart_parts(via_node, upload_id).await;
        self.multipart_sessions.remove(upload_id);
    }

    async fn cleanup_multipart_parts(&self, via_node: &str, upload_id: &str) {
        for (node_id, drive_idx, _) in self.drive_slots() {
            let req = CleanupMultipartReq {
                drive_idx,
                upload_id: upload_id.to_string(),
            };
            let payload = serde_json::to_vec(&req).expect("serialize CleanupMultipartReq");
            let _ = self
                .network
                .call(
                    via_node,
                    &node_id,
                    RpcFrame::new(METHOD_DISK_CLEANUP_MP, payload),
                )
                .await;
        }
    }

    /// Heal a single object across all drives in the erasure set:
    /// reconstructs missing, stale, or bitrot-corrupted shards from any `k`
    /// healthy shards at the highest generation and writes them durably.
    pub async fn heal_object(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
    ) -> Result<usize, StoreError> {
        self.heal_object_observed(via_node, bucket, key).await.0
    }

    pub(crate) async fn heal_object_observed(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
    ) -> (Result<usize, StoreError>, usize) {
        let mut replies = 0;
        let result = self
            .heal_object_inner(via_node, bucket, key, None, &mut replies)
            .await;
        (result, replies)
    }

    async fn heal_object_inner(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
        mut lease_ctx: Option<(&QuorumLockClient, &mut crate::lock::DistributedLease, u64)>,
        replies: &mut usize,
    ) -> Result<usize, StoreError> {
        let mut last_renewed = self.clock.now_instant();
        let (healthy_responded, corrupt, found, watermarks) = self
            .read_all_metas_detailed(via_node, bucket, key, true, true)
            .await;
        *replies = healthy_responded;
        if found.is_empty() {
            if corrupt.count > 0
                && (healthy_responded < self.topology.read_quorum
                    || self.topology.total_drives.saturating_sub(healthy_responded)
                        >= self.topology.write_quorum)
            {
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: healthy_responded,
                    required: self.topology.read_quorum,
                });
            }
            return Ok(0);
        }
        let max_finalized_watermark = watermarks.iter().copied().max().unwrap_or(0);

        let unreachable = self.topology.total_drives.saturating_sub(healthy_responded);
        let mut by_gen_ver: BTreeMap<(u64, String), Vec<&ShardReadEntry>> = BTreeMap::new();
        for entry in &found {
            by_gen_ver
                .entry((entry.1.generation, entry.1.version_id.clone()))
                .or_default()
                .push(entry);
        }
        let mut ordered_candidates: Vec<Vec<&ShardReadEntry>> = by_gen_ver.into_values().collect();
        ordered_candidates.sort_by(|a, b| {
            let gen_cmp = b[0].1.generation.cmp(&a[0].1.generation);
            if gen_cmp != std::cmp::Ordering::Equal {
                gen_cmp
            } else {
                b.len()
                    .cmp(&a.len())
                    .then_with(|| b[0].1.version_id.cmp(&a[0].1.version_id))
            }
        });

        // Select the highest generation that is recoverable (>= eff_data
        // healthy shards or >= eff_write_quorum delete markers). Any higher
        // generation with `entries.len() + unreachable < eff_write_quorum` is a
        // provably uncommitted orphan and will be reconciled.
        let mut selected: Option<(XlMeta, BTreeMap<usize, Vec<u8>>, bool)> = None;
        let mut skipped_orphan = false;
        let mut skipped_higher_votes = 0usize;
        for entries in ordered_candidates {
            let canonical = &entries[0].1;
            if max_finalized_watermark >= canonical.generation {
                return Ok(0);
            }
            let eff_data = canonical.effective_data_shards(&self.topology);
            let eff_parity = canonical.effective_parity_shards(&self.topology);
            let eff_write_quorum = canonical.effective_write_quorum(&self.topology);
            let votes = entries.len();
            if votes + skipped_higher_votes + unreachable < eff_write_quorum {
                skipped_orphan = true;
                skipped_higher_votes += votes;
                continue;
            }
            let mut healthy_by_slot: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
            for (global_idx, meta, maybe_bytes) in &entries {
                if canonical.is_delete_marker {
                    healthy_by_slot.insert(*global_idx, Vec::new());
                } else if let Some(bytes) = maybe_bytes
                    && sha256_hex(bytes) == meta.shard_sha256
                {
                    healthy_by_slot.insert(*global_idx, bytes.clone());
                }
            }

            if !canonical.is_delete_marker && eff_parity > 0 && healthy_by_slot.len() > eff_data {
                let mut stripe = vec![None; eff_data + eff_parity];
                for (&slot_idx, bytes) in &healthy_by_slot {
                    if slot_idx < stripe.len() {
                        stripe[slot_idx] = Some(bytes.clone());
                    }
                }
                match verify_and_localize_corrupt_shards(&mut stripe, eff_data, eff_parity) {
                    Ok(bad_indices) => {
                        for bad_idx in bad_indices {
                            healthy_by_slot.remove(&bad_idx);
                        }
                    }
                    Err(_) => {
                        let reachable_slots =
                            self.topology.total_drives.saturating_sub(unreachable);
                        return Err(StoreError::UnrecoverableBitrot {
                            healthy: eff_data.saturating_sub(1),
                            required: eff_data,
                            corrupted: reachable_slots.saturating_sub(eff_data.saturating_sub(1)),
                        });
                    }
                }
            }

            let min_needed = if canonical.is_delete_marker {
                eff_write_quorum.saturating_sub(skipped_higher_votes)
            } else {
                eff_data
            };
            if healthy_by_slot.len() >= min_needed {
                selected = Some((canonical.clone(), healthy_by_slot, skipped_orphan));
                break;
            }
            if votes >= eff_write_quorum {
                if healthy_by_slot.len() + unreachable < min_needed {
                    let reachable_slots = self.topology.total_drives.saturating_sub(unreachable);
                    return Err(StoreError::UnrecoverableBitrot {
                        healthy: healthy_by_slot.len(),
                        required: min_needed,
                        corrupted: reachable_slots.saturating_sub(healthy_by_slot.len()),
                    });
                }
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: healthy_by_slot.len(),
                    required: min_needed,
                });
            }
            if healthy_by_slot.len() + unreachable < min_needed {
                skipped_orphan = true;
                skipped_higher_votes += votes;
                continue;
            }
            return Err(StoreError::ReadQuorumNotMet {
                healthy: healthy_by_slot.len(),
                required: min_needed,
            });
        }

        let Some((canonical, healthy_by_slot, force_overwrite_orphan)) = selected else {
            return Ok(0);
        };
        let eff_data = canonical.effective_data_shards(&self.topology);
        let eff_parity = canonical.effective_parity_shards(&self.topology);

        let repaired_shards = if canonical.is_delete_marker {
            Vec::new()
        } else {
            let avail: Vec<(usize, Vec<u8>)> = healthy_by_slot
                .iter()
                .map(|(&idx, b)| (idx, b.clone()))
                .collect();
            let payload = reconstruct(&avail, eff_data, eff_parity, canonical.orig_len)
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            encode(&payload, eff_data, eff_parity)
                .map_err(|e| StoreError::Internal(e.to_string()))?
        };

        let mut heal_slots = self.drive_slots();
        let reorder_heal = self
            .buggify
            .should_fire_with_prob("ecstore.reorder_heal_drives", 0.25);
        self.probes.sometimes(
            "ecstore.buggify_fired",
            reorder_heal,
            json!({"site": "ecstore.reorder_heal_drives"}),
        );
        if reorder_heal {
            heal_slots.reverse();
        }

        let (version_history, version_votes, deleted_version_ids) =
            if self.is_bucket_versioned(bucket) {
                self.collect_union_versions_with_votes_across_drives(via_node, bucket, key)
                    .await
            } else {
                (Vec::new(), BTreeMap::new(), Vec::new())
            };

        let mut historical_repaired: BTreeMap<String, Vec<crate::erasure::EncodedShard>> =
            BTreeMap::new();
        for ver in &version_history {
            if ver.is_delete_marker
                || (!canonical.is_delete_marker && ver.version_id == canonical.version_id)
            {
                continue;
            }
            let all_up_to_date = heal_slots.iter().all(|(node_id, drive_idx, global_idx)| {
                let expected_sha = ver.shard_sha256s.get(*global_idx).map(String::as_str);
                self.is_version_shard_durably_healthy(
                    node_id,
                    *drive_idx,
                    bucket,
                    key,
                    &ver.version_id,
                    expected_sha,
                )
            });
            if all_up_to_date {
                continue;
            }
            let (ver_responded, ver_shards) = self
                .read_version_shards_over_network(via_node, bucket, key, &ver.version_id)
                .await;
            let mut ver_healthy: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
            let mut ver_corrupt = 0usize;
            for (global_idx, maybe_bytes) in ver_shards {
                if let Some(bytes) = maybe_bytes {
                    let valid = ver
                        .shard_sha256s
                        .get(global_idx)
                        .is_none_or(|expected| sha256_hex(&bytes) == *expected);
                    if valid {
                        ver_healthy.insert(global_idx, bytes);
                    } else {
                        ver_corrupt += 1;
                    }
                }
            }
            if ver_healthy.len() >= self.topology.data_shards {
                let avail: Vec<(usize, Vec<u8>)> = ver_healthy.into_iter().collect();
                let payload = reconstruct(
                    &avail,
                    self.topology.data_shards,
                    self.topology.parity_shards,
                    ver.orig_len,
                )
                .map_err(|e| StoreError::Internal(e.to_string()))?;
                if sha256_hex(&payload) != ver.payload_sha256 {
                    return Err(StoreError::Internal(
                        "reconstructed historical version checksum mismatch during heal"
                            .to_string(),
                    ));
                }
                let encoded = encode(
                    &payload,
                    self.topology.data_shards,
                    self.topology.parity_shards,
                )
                .map_err(|e| StoreError::Internal(e.to_string()))?;
                historical_repaired.insert(ver.version_id.clone(), encoded);
            } else {
                let ver_votes = version_votes
                    .get(&(ver.generation, ver.version_id.clone()))
                    .copied()
                    .unwrap_or(0);
                if ver_votes >= self.topology.write_quorum {
                    let ver_unreachable = self.topology.total_drives.saturating_sub(ver_responded);
                    if ver_healthy.len() + ver_unreachable < self.topology.data_shards {
                        return Err(StoreError::UnrecoverableBitrot {
                            healthy: ver_healthy.len(),
                            required: self.topology.data_shards,
                            corrupted: ver_corrupt
                                .max(ver_responded.saturating_sub(ver_healthy.len())),
                        });
                    }
                    return Err(StoreError::ReadQuorumNotMet {
                        healthy: ver_healthy.len(),
                        required: self.topology.data_shards,
                    });
                }
            }
        }

        let mut healed_count = 0usize;
        for (node_id, drive_idx, global_idx) in heal_slots {
            let current_durable = healthy_by_slot.contains_key(&global_idx)
                && self.is_slot_durably_healthy(&node_id, drive_idx, bucket, key, &canonical);
            let versions_durable = self.is_slot_versions_durably_up_to_date(
                &node_id,
                drive_idx,
                bucket,
                key,
                global_idx,
                &version_history,
                &deleted_version_ids,
            );
            if current_durable && versions_durable {
                continue;
            }
            if let Some((lock_client, lease, lease_ms)) = lease_ctx.as_mut() {
                let elapsed = self
                    .clock
                    .now_instant()
                    .saturating_duration_since(last_renewed);
                if elapsed >= std::time::Duration::from_millis(*lease_ms / 2) {
                    **lease = lock_client
                        .acquire(&lease.resource, &lease.owner, *lease_ms, false)
                        .await
                        .map_err(|e| StoreError::LockUnavailable(e.to_string()))?;
                    last_renewed = self.clock.now_instant();
                }
            }
            let (shard_bytes, shard_sha256) = if canonical.is_delete_marker {
                (Vec::new(), String::new())
            } else {
                let s = &repaired_shards[global_idx];
                (s.bytes.clone(), s.sha256_hex.clone())
            };
            let mut repaired_meta = canonical.clone();
            repaired_meta.shard_index = global_idx;
            repaired_meta.shard_sha256 = shard_sha256;

            let mut historical_shards = Vec::new();
            for (ver_id, encoded) in &historical_repaired {
                let shard = &encoded[global_idx];
                if !self.is_version_shard_durably_healthy(
                    &node_id,
                    drive_idx,
                    bucket,
                    key,
                    ver_id,
                    Some(&shard.sha256_hex),
                ) {
                    historical_shards.push(HistoricalShardWrite {
                        version_id: ver_id.clone(),
                        shard_bytes: shard.bytes.clone(),
                    });
                }
            }

            let req = HealWriteReq {
                drive_idx,
                meta: repaired_meta,
                shard_bytes,
                force_overwrite_orphan,
                version_history: version_history.clone(),
                deleted_version_ids: deleted_version_ids.clone(),
                historical_shards,
            };
            let req_bytes = serde_json::to_vec(&req).expect("serialize HealWriteReq");
            if self
                .network
                .call(
                    via_node,
                    &node_id,
                    RpcFrame::new(METHOD_DISK_HEAL_WRITE, req_bytes),
                )
                .await
                .is_ok()
            {
                healed_count += 1;
            }
        }
        if healed_count > 0 {
            self.probes.reachable(
                "ecstore.heal_repaired_shards",
                json!({"bucket": bucket, "key": key, "healed_count": healed_count}),
            );
        }
        Ok(healed_count)
    }

    /// Lock-free deep scrub followed by lock-guarded repair only when drift, missing
    /// shards, orphans, or bitrot are detected — matching production scanner behavior
    /// so healthy scrubs never block concurrent foreground `PUT`/`DELETE` writers.
    pub async fn scrub_and_heal_object(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
    ) -> Result<usize, StoreError> {
        let (healthy_responded, corrupt, found, watermarks) = self
            .read_all_metas_detailed(via_node, bucket, key, true, true)
            .await;
        if found.is_empty() && corrupt.count == 0 {
            return Ok(0);
        }
        let max_finalized_watermark = watermarks.iter().copied().max().unwrap_or(0);
        if corrupt.count == 0
            && !found.is_empty()
            && found
                .iter()
                .all(|(_, meta, _)| max_finalized_watermark >= meta.generation)
        {
            return Ok(0);
        }
        if corrupt.count == 0
            && healthy_responded == self.topology.total_drives
            && found.len() == self.topology.total_drives
        {
            let gen0 = found[0].1.generation;
            let del0 = found[0].1.is_delete_marker;
            let eff_data = found[0].1.effective_data_shards(&self.topology);
            let eff_parity = found[0].1.effective_parity_shards(&self.topology);
            let mut all_healthy = found.iter().all(|(_, meta, maybe_bytes)| {
                meta.generation == gen0
                    && meta.is_delete_marker == del0
                    && (del0
                        || maybe_bytes
                            .as_ref()
                            .is_some_and(|b| sha256_hex(b) == meta.shard_sha256))
            });
            if all_healthy && !del0 && eff_parity > 0 {
                let mut stripe = vec![None; eff_data + eff_parity];
                for (_, meta, maybe_bytes) in &found {
                    if meta.shard_index < stripe.len() {
                        stripe[meta.shard_index] = maybe_bytes.clone();
                    }
                }
                all_healthy = verify_and_localize_corrupt_shards(&mut stripe, eff_data, eff_parity)
                    .is_ok_and(|bad| bad.is_empty());
            }
            if all_healthy {
                return Ok(0);
            }
        }
        self.heal_object_locked(via_node, bucket, key).await
    }

    /// Transplant `donor`'s intact equal-length `part.1` shard onto `target` on
    /// `(node_id, drive_idx)` AND forge `xl.meta.shard_sha256` on that drive to
    /// match `donor`'s shard digest, bypassing single-drive checksums so only
    /// RS algebraic cross-shard localization (`>= k + 1` authentic shards) can
    /// detect, localize, and heal the swapped shard.
    #[allow(clippy::too_many_arguments)]
    pub async fn swap_shard_from_donor_forged_checksum(
        &self,
        node_id: &str,
        drive_idx: usize,
        bucket: &str,
        target_key: &str,
        target_version_id: &str,
        donor_key: &str,
        donor_version_id: &str,
    ) -> Result<usize, StoreError> {
        let Some(env) = self.nodes.get(node_id) else {
            return Err(StoreError::NotFound(node_id.to_string()));
        };
        let Some(disk) = env.disks.get(drive_idx) else {
            return Err(StoreError::NotFound(format!("{node_id}:data{drive_idx}")));
        };
        let target_path = format!("{bucket}/{target_key}/{target_version_id}/part.1");
        let donor_path = format!("{bucket}/{donor_key}/{donor_version_id}/part.1");
        let target_bytes = disk
            .read_file(&target_path)
            .await
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let donor_bytes = disk
            .read_file(&donor_path)
            .await
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        if target_bytes.len() != donor_bytes.len() {
            return Err(StoreError::Internal(format!(
                "donor shard len {} != target shard len {}",
                donor_bytes.len(),
                target_bytes.len()
            )));
        }
        let donor_sha = sha256_hex(&donor_bytes);
        let written = disk
            .replace_file_bytes_durable(&target_path, donor_bytes)
            .map_err(|e| StoreError::Internal(e.to_string()))?;

        let meta_path = format!("{bucket}/{target_key}/xl.meta");
        let raw_meta = disk
            .read_file(&meta_path)
            .await
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let mut meta: XlMeta =
            serde_json::from_slice(&raw_meta).map_err(|e| StoreError::Internal(e.to_string()))?;
        meta.shard_sha256 = donor_sha;
        let forged_meta = Bytes::from(
            serde_json::to_vec(&meta).map_err(|e| StoreError::Internal(e.to_string()))?,
        );
        disk.replace_file_bytes_durable(&meta_path, forged_meta)
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(written)
    }

    /// Perform deep RS cross-shard syndrome verification and healing on `(bucket, key)`.
    ///
    /// Never reports a forged donor shard as `verified_healthy`. Localizes and heals
    /// swapped shards when `s - t >= k + 1` authentic shards survive, and fails
    /// closed with [`StoreError::UnrecoverableBitrot`] whenever `s - t <= k`.
    pub async fn deep_verify_and_heal_object(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
    ) -> Result<DeepHealReport, StoreError> {
        let (responded, _corrupt, found, watermarks) = self
            .read_all_metas_detailed(via_node, bucket, key, true, true)
            .await;
        if found.is_empty() {
            if responded < self.topology.read_quorum {
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: responded,
                    required: self.topology.read_quorum,
                });
            }
            return Err(StoreError::NotFound(format!("{bucket}/{key}")));
        }

        let unreachable = self.topology.total_drives.saturating_sub(responded);
        let mut by_gen_ver: BTreeMap<(u64, String), Vec<&ShardReadEntry>> = BTreeMap::new();
        for entry in &found {
            by_gen_ver
                .entry((entry.1.generation, entry.1.version_id.clone()))
                .or_default()
                .push(entry);
        }
        let mut ordered_candidates: Vec<Vec<&ShardReadEntry>> = by_gen_ver.into_values().collect();
        ordered_candidates.sort_by(|a, b| {
            let gen_cmp = b[0].1.generation.cmp(&a[0].1.generation);
            if gen_cmp != std::cmp::Ordering::Equal {
                gen_cmp
            } else {
                b.len()
                    .cmp(&a.len())
                    .then_with(|| b[0].1.version_id.cmp(&a[0].1.version_id))
            }
        });

        let mut skipped_higher_votes = 0usize;
        for top_entries in ordered_candidates {
            let canonical = &top_entries[0].1;
            if watermarks.iter().any(|&wm| wm >= canonical.generation) {
                if responded < self.topology.read_quorum {
                    return Err(StoreError::ReadQuorumNotMet {
                        healthy: responded,
                        required: self.topology.read_quorum,
                    });
                }
                return Err(StoreError::NotFound(format!("{bucket}/{key}")));
            }
            let eff_data = canonical.effective_data_shards(&self.topology);
            let eff_parity = canonical.effective_parity_shards(&self.topology);
            let eff_write_quorum = canonical.effective_write_quorum(&self.topology);
            let votes = top_entries.len();
            let max_possible = votes + skipped_higher_votes + unreachable;
            if max_possible < eff_write_quorum {
                skipped_higher_votes += votes;
                continue;
            }
            if responded < eff_data {
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: responded,
                    required: eff_data,
                });
            }
            if votes + skipped_higher_votes < eff_write_quorum {
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: votes + skipped_higher_votes,
                    required: eff_write_quorum,
                });
            }

            if canonical.is_delete_marker {
                let healed_shards = self.heal_object(via_node, bucket, key).await?;
                return Ok(DeepHealReport {
                    verified_healthy: healed_shards == 0
                        && top_entries.len() == self.topology.total_drives,
                    localized_swapped_shards: 0,
                    bitrot_mismatches: 0,
                    healed_shards,
                });
            }

            let expected_shard_len = canonical.orig_len.div_ceil(eff_data).max(1);
            let mut bitrot_mismatches = 0usize;
            let mut stripe = vec![None; eff_data + eff_parity];
            let mut checksum_ok_count = 0usize;

            for (_global_idx, meta, maybe_bytes) in &top_entries {
                match maybe_bytes {
                    Some(bytes)
                        if bytes.len() == expected_shard_len
                            && sha256_hex(bytes) == meta.shard_sha256
                            && meta.shard_index < stripe.len() =>
                    {
                        stripe[meta.shard_index] = Some(bytes.clone());
                        checksum_ok_count += 1;
                    }
                    _ => {
                        bitrot_mismatches += 1;
                    }
                }
            }

            if checksum_ok_count < eff_data {
                if checksum_ok_count + unreachable < eff_data {
                    let reachable_slots = self.topology.total_drives.saturating_sub(unreachable);
                    return Err(StoreError::UnrecoverableBitrot {
                        healthy: checksum_ok_count,
                        required: eff_data,
                        corrupted: reachable_slots.saturating_sub(checksum_ok_count),
                    });
                }
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: checksum_ok_count,
                    required: eff_data,
                });
            }

            let mut localized_swapped_shards = 0usize;
            if eff_parity > 0 {
                if checksum_ok_count <= eff_data {
                    // Without at least `k + 1` shards, cross-shard RS syndrome localization
                    // has zero parity redundancy left. Verify whole-object digest if available,
                    // otherwise require an extra parity shard.
                    let avail: Vec<(usize, Vec<u8>)> = stripe
                        .iter()
                        .enumerate()
                        .filter_map(|(i, s)| s.as_ref().map(|b| (i, b.clone())))
                        .collect();
                    let payload = reconstruct(&avail, eff_data, eff_parity, canonical.orig_len)
                        .map_err(|e| StoreError::Internal(e.to_string()))?;
                    if sha256_hex(&payload) != canonical.payload_sha256 {
                        let reachable_slots =
                            self.topology.total_drives.saturating_sub(unreachable);
                        return Err(StoreError::UnrecoverableBitrot {
                            healthy: eff_data.saturating_sub(1),
                            required: eff_data,
                            corrupted: reachable_slots.saturating_sub(eff_data.saturating_sub(1)),
                        });
                    }
                } else {
                    match verify_and_localize_corrupt_shards(&mut stripe, eff_data, eff_parity) {
                        Ok(bad_indices) => {
                            localized_swapped_shards = bad_indices.len();
                            if !bad_indices.is_empty() {
                                self.probes.reachable(
                                    "ecstore.rs_syndrome_localized_swapped_shard",
                                    json!({
                                        "bucket": bucket,
                                        "key": key,
                                        "localized_shards": bad_indices,
                                    }),
                                );
                            }
                        }
                        Err(_) => {
                            let reachable_slots =
                                self.topology.total_drives.saturating_sub(unreachable);
                            return Err(StoreError::UnrecoverableBitrot {
                                healthy: eff_data.saturating_sub(1),
                                required: eff_data,
                                corrupted: reachable_slots
                                    .saturating_sub(eff_data.saturating_sub(1)),
                            });
                        }
                    }
                }
            }

            let healthy_authentic = checksum_ok_count.saturating_sub(localized_swapped_shards);
            let healed_shards = if localized_swapped_shards > 0
                || bitrot_mismatches > 0
                || top_entries.len() < self.topology.total_drives
            {
                self.heal_object_locked(via_node, bucket, key).await?
            } else {
                0
            };

            return Ok(DeepHealReport {
                verified_healthy: localized_swapped_shards == 0
                    && bitrot_mismatches == 0
                    && healed_shards == 0
                    && healthy_authentic == self.topology.total_drives,
                localized_swapped_shards,
                bitrot_mismatches,
                healed_shards,
            });
        }

        if responded < self.topology.read_quorum {
            return Err(StoreError::ReadQuorumNotMet {
                healthy: responded,
                required: self.topology.read_quorum,
            });
        }
        Err(StoreError::NotFound(format!("{bucket}/{key}")))
    }

    /// Distributed-lock-guarded heal preventing races with concurrent foreground
    /// PUT/DELETE mutations on `(bucket, key)`, with automatic monotonic lease
    /// renewal across gray-slow drive repairs.
    pub async fn heal_object_locked(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
    ) -> Result<usize, StoreError> {
        const HEAL_LEASE_MS: u64 = 5_000;
        let resource = format!("{bucket}/{key}");
        let lock_client = self.lock_client(via_node);
        let owner = format!("heal-{via_node}-{}", self.rng.gen_uuid_v4());
        let mut lease = lock_client
            .acquire(&resource, &owner, HEAL_LEASE_MS, false)
            .await
            .map_err(|e| StoreError::LockUnavailable(e.to_string()))?;
        let res = self
            .heal_object_inner(
                via_node,
                bucket,
                key,
                Some((&lock_client, &mut lease, HEAL_LEASE_MS)),
                &mut 0,
            )
            .await;
        lock_client.release(&lease).await;
        res
    }

    /// Sweep orphaned `.rustfs.sys/tmp/` staging directories across all drives.
    pub async fn sweep_tmp_orphans(&self, via_node: &str) {
        for (node_id, drive_idx, _) in self.drive_slots() {
            let req = SweepTmpReq { drive_idx };
            let payload = serde_json::to_vec(&req).expect("serialize SweepTmpReq");
            let _ = self
                .network
                .call(
                    via_node,
                    &node_id,
                    RpcFrame::new(METHOD_DISK_SWEEP_TMP, payload),
                )
                .await;
        }
    }

    /// Persist a durable structured write rollback backup at
    /// `<bucket>/<key>/<rollback_dir>/xl.meta.bkp` on a specific drive.
    pub async fn write_rollback_backup(
        &self,
        node_id: &str,
        drive_idx: usize,
        bucket: &str,
        key: &str,
        rollback_dir: &str,
        backup: &RollbackBackupMeta,
    ) -> Result<(), StoreError> {
        let disk = self
            .nodes
            .get(node_id)
            .and_then(|env| env.disks.get(drive_idx))
            .ok_or_else(|| StoreError::Internal(format!("unknown drive {node_id}:{drive_idx}")))?;
        let dir = format!("{bucket}/{key}/{rollback_dir}");
        let path = format!("{dir}/xl.meta.bkp");
        let bytes = Bytes::from(
            serde_json::to_vec(backup).map_err(|e| StoreError::Internal(e.to_string()))?,
        );
        disk.create_dir_all(&dir)
            .await
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        disk.write_file(&path, bytes)
            .await
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        disk.fsync_file(&path)
            .await
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        fsync_dir_chain(disk, &dir)
            .await
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(())
    }

    /// Reclaim lagging `rollback_dir/xl.meta.bkp` backups (including when `old_data_dir != quorum data_dir`
    /// after a partitioned overwrite) once quorum has committed a strictly newer live generation,
    /// then heal lagging drives to full `N/N` convergence (Bug #18A).
    pub async fn reclaim_divergent_rollback_backups(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
    ) -> Result<usize, StoreError> {
        let Some(quorum_meta) = self.inspect_object_state(via_node, bucket, key).await? else {
            return Err(StoreError::NotFound(format!("{bucket}/{key}")));
        };
        if quorum_meta.is_delete_marker {
            return Err(StoreError::NotFound(format!("{bucket}/{key}")));
        }

        let mut total_reclaimed = 0usize;
        for (node_id, drive_idx, _) in self.drive_slots() {
            let req = ReclaimRollbackReq {
                drive_idx,
                bucket: bucket.to_string(),
                key: key.to_string(),
                quorum_generation: quorum_meta.generation,
                quorum_data_dir: quorum_meta.version_id.clone(),
            };
            let payload = serde_json::to_vec(&req).expect("serialize ReclaimRollbackReq");
            let frame = self
                .network
                .call(
                    via_node,
                    &node_id,
                    RpcFrame::new(METHOD_DISK_RECLAIM_ROLLBACK, payload),
                )
                .await
                .map_err(|e| {
                    StoreError::Internal(format!(
                        "reclaim_rollback RPC failed on {node_id}:{drive_idx}: {e}"
                    ))
                })?;
            let resp: ReclaimRollbackResp =
                serde_json::from_slice(&frame.payload).map_err(|e| {
                    StoreError::Internal(format!(
                        "decode ReclaimRollbackResp failed on {node_id}:{drive_idx}: {e}"
                    ))
                })?;
            total_reclaimed += resp.reclaimed_backups;
        }
        if total_reclaimed > 0 {
            self.probes.reachable(
                "ecstore.divergent_rollback_backup_reclaimed",
                json!({
                    "bucket": bucket,
                    "key": key,
                    "quorum_generation": quorum_meta.generation,
                    "quorum_data_dir": quorum_meta.version_id,
                    "reclaimed_backups": total_reclaimed,
                }),
            );
        }
        let _ = self.heal_object(via_node, bucket, key).await?;
        Ok(total_reclaimed)
    }

    /// Phase 1 of unversioned absence-delete: establish a durable finalized delete-decision
    /// watermark across write quorum WITHOUT unlinking any `xl.meta` or data shards:
    /// 1a. Prepare tentative watermarks (`pending_tx_id: Some(tx_id)`) across drives; on
    ///     sub-quorum failure, roll back every prepared slot and propagate any rollback
    ///     error fail-closed so all committed object shards stay intact and no tentative
    ///     watermark leaks or gets promoted.
    /// 1b. Commit/finalize the durable watermark (`pending_tx_id: None`) across write quorum
    ///     so `get_object`, `head_object`, `list_objects`, and `heal_object` all agree even
    ///     if Phase 2 shard removal later fails `< W`.
    async fn prepare_absence_delete_quorum(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
    ) -> Result<(u64, Vec<ShardReadEntry>), StoreError> {
        let (healthy_responded, corrupt, found, watermarks) = self
            .read_all_metas_detailed(via_node, bucket, key, false, true)
            .await;
        let responded = healthy_responded + corrupt.count;
        if responded < self.topology.write_quorum {
            return Err(StoreError::WriteQuorumNotMet {
                acked: responded,
                required: self.topology.write_quorum,
            });
        }
        let max_meta_gen = found
            .iter()
            .map(|(_, m, _)| m.generation)
            .max()
            .unwrap_or(0);
        let max_watermark = watermarks.iter().copied().max().unwrap_or(0);
        let delete_generation = max_meta_gen.max(max_watermark) + 1;
        let tx_id = self.rng.gen_uuid_v4().to_string();

        // Phase 1a: Prepare tentative delete watermarks across drives.
        let mut prepared_acked = 0usize;
        let mut prepared_reply_lost = 0usize;
        let mut prepared_slots = Vec::new();
        for (node_id, drive_idx, _) in self.drive_slots() {
            let req = PrepareAbsenceDeleteReq {
                drive_idx,
                bucket: bucket.to_string(),
                key: key.to_string(),
                delete_generation,
                tx_id: tx_id.clone(),
            };
            let payload = serde_json::to_vec(&req).expect("serialize PrepareAbsenceDeleteReq");
            match self
                .network
                .call(
                    via_node,
                    &node_id,
                    RpcFrame::new(METHOD_DISK_PREPARE_ABSENCE_DELETE, payload),
                )
                .await
            {
                Ok(_) => {
                    prepared_acked += 1;
                    prepared_slots.push((node_id, drive_idx));
                }
                Err(NetError::ReplyLost { .. }) => {
                    prepared_reply_lost += 1;
                    prepared_slots.push((node_id, drive_idx));
                }
                Err(_) => {}
            }
        }

        if prepared_acked < self.topology.write_quorum {
            if prepared_acked + prepared_reply_lost >= self.topology.write_quorum {
                return Err(StoreError::Indeterminate {
                    generation: delete_generation,
                    version_id: tx_id,
                });
            }
            let mut rollback_errors = Vec::new();
            for (node_id, drive_idx) in prepared_slots {
                let rb = RollbackAbsenceDeleteReq {
                    drive_idx,
                    bucket: bucket.to_string(),
                    key: key.to_string(),
                    tx_id: tx_id.clone(),
                };
                let payload = serde_json::to_vec(&rb).expect("serialize RollbackAbsenceDeleteReq");
                if let Err(err) = self
                    .network
                    .call(
                        via_node,
                        &node_id,
                        RpcFrame::new(METHOD_DISK_ROLLBACK_ABSENCE_DELETE, payload),
                    )
                    .await
                {
                    rollback_errors.push(format!("{node_id}:{drive_idx}: {err}"));
                }
            }
            if !rollback_errors.is_empty() {
                return Err(StoreError::Internal(format!(
                    "absence delete prepare sub-quorum ({prepared_acked}/{}) and rollback failed on {} drive(s): {}",
                    self.topology.write_quorum,
                    rollback_errors.len(),
                    rollback_errors.join("; ")
                )));
            }
            return Err(StoreError::WriteQuorumNotMet {
                acked: prepared_acked,
                required: self.topology.write_quorum,
            });
        }

        // Phase 1b: Commit/finalize durable delete watermark (`pending_tx_id: None`)
        // across write quorum before Phase 2 unlinks any `xl.meta` or data shards.
        let mut committed_acked = 0usize;
        let mut committed_reply_lost = 0usize;
        for (node_id, drive_idx, _) in self.drive_slots() {
            let req = CommitAbsenceDeleteReq {
                drive_idx,
                bucket: bucket.to_string(),
                key: key.to_string(),
                delete_generation,
                tx_id: tx_id.clone(),
            };
            let payload = serde_json::to_vec(&req).expect("serialize CommitAbsenceDeleteReq");
            match self
                .network
                .call(
                    via_node,
                    &node_id,
                    RpcFrame::new(METHOD_DISK_COMMIT_ABSENCE_DELETE, payload),
                )
                .await
            {
                Ok(_) => committed_acked += 1,
                Err(NetError::ReplyLost { .. }) => committed_reply_lost += 1,
                Err(_) => {}
            }
        }
        if committed_acked < self.topology.write_quorum {
            if committed_acked + committed_reply_lost >= self.topology.write_quorum {
                return Err(StoreError::Indeterminate {
                    generation: delete_generation,
                    version_id: tx_id,
                });
            }
            return Err(StoreError::WriteQuorumNotMet {
                acked: committed_acked,
                required: self.topology.write_quorum,
            });
        }

        Ok((delete_generation, found))
    }

    /// Execute an unversioned committed absence-delete across write quorum drives:
    /// first establishes a durable delete-decision watermark across write quorum
    /// (preserving all data shards on any sub-quorum failure), then removes `xl.meta`
    /// and live data shards on all reachable drives and returns the committed
    /// `delete_generation` (`superseded_generation + 1`) used by delete recovery.
    pub async fn delete_object_unversioned_absence(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
    ) -> Result<u64, StoreError> {
        let resource = format!("{bucket}/{key}");
        let lock_client = self.lock_client(via_node);
        let owner = format!("absence-del-{via_node}-{}", self.rng.gen_uuid_v4());
        let lease = lock_client
            .acquire(&resource, &owner, DEFAULT_MAX_LEASE_TTL_MS, false)
            .await
            .map_err(|e| StoreError::LockUnavailable(e.to_string()))?;

        let result = self
            .delete_object_unversioned_absence_locked(via_node, bucket, key)
            .await;
        lock_client.release(&lease).await;
        result
    }

    async fn delete_object_unversioned_absence_locked(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
    ) -> Result<u64, StoreError> {
        let (delete_generation, _found) = self
            .prepare_absence_delete_quorum(via_node, bucket, key)
            .await?;

        let mut acked = 0usize;
        for (node_id, drive_idx, _) in self.drive_slots() {
            let req = AbsenceDeleteReq {
                drive_idx,
                bucket: bucket.to_string(),
                key: key.to_string(),
                delete_generation,
                receipt: None,
            };
            let payload = serde_json::to_vec(&req).expect("serialize AbsenceDeleteReq");
            if self
                .network
                .call(
                    via_node,
                    &node_id,
                    RpcFrame::new(METHOD_DISK_ABSENCE_DELETE, payload),
                )
                .await
                .is_ok()
            {
                acked += 1;
            }
        }
        if acked < self.topology.write_quorum {
            return Err(StoreError::WriteQuorumNotMet {
                acked,
                required: self.topology.write_quorum,
            });
        }
        Ok(delete_generation)
    }

    /// Reconcile lagging drives after a committed unversioned absence-delete (Bugs #15 & #18B):
    /// - Holds the key's distributed namespace lock across `InspectKeyDir -> SettleAbsence`
    ///   so concurrent `PUT`s cannot race between inspection and settlement.
    /// - Adopts strictly older superseded null generations (`local_gen < delete_generation`,
    ///   even when a lagging drive missed an intermediate partitioned overwrite) instead of
    ///   parking as `BlockedDeleteGenerationConflict`.
    /// - Settles pure write rollback backups (`rollback_dir/xl.meta.bkp` and flat `xl.meta.bkp`)
    ///   strictly older than `delete_generation` (`old_generation < delete_generation` AND
    ///   `new_generation < delete_generation`) so `delete_bucket` succeeds cleanly without
    ///   `DeleteRecoveryLegacyAmbiguous`.
    /// - Fails closed with `BlockedDeleteGenerationConflict` on newer/concurrent metadata
    ///   (`local_gen >= delete_generation`, including delete markers) and with
    ///   `DeleteRecoveryLegacyAmbiguous` on unknown non-rollback legacy residue or newer backups.
    pub async fn recover_unversioned_delete(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
        delete_generation: u64,
    ) -> Result<DeleteRecoveryOutcome, StoreError> {
        let resource = format!("{bucket}/{key}");
        let lock_client = self.lock_client(via_node);
        let owner = format!("recover-del-{via_node}-{}", self.rng.gen_uuid_v4());
        let lease = lock_client
            .acquire(&resource, &owner, DEFAULT_MAX_LEASE_TTL_MS, false)
            .await
            .map_err(|e| StoreError::LockUnavailable(e.to_string()))?;

        let result = self
            .recover_unversioned_delete_locked(via_node, bucket, key, delete_generation)
            .await;
        lock_client.release(&lease).await;
        result
    }

    async fn recover_unversioned_delete_locked(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
        delete_generation: u64,
    ) -> Result<DeleteRecoveryOutcome, StoreError> {
        let mut responded = 0usize;
        let mut absent_meta_drives = 0usize;
        let mut inspected = Vec::new();
        for (node_id, drive_idx, global_idx) in self.drive_slots() {
            let req = InspectKeyDirReq {
                drive_idx,
                bucket: bucket.to_string(),
                key: key.to_string(),
            };
            let payload = serde_json::to_vec(&req).expect("serialize InspectKeyDirReq");
            if let Ok(frame) = self
                .network
                .call(
                    via_node,
                    &node_id,
                    RpcFrame::new(METHOD_DISK_INSPECT_KEY_DIR, payload),
                )
                .await
                && let Ok(resp) = serde_json::from_slice::<InspectKeyDirResp>(&frame.payload)
            {
                responded += 1;
                if resp.meta.is_none() && !resp.corrupt_meta {
                    absent_meta_drives += 1;
                }
                inspected.push((node_id, drive_idx, global_idx, resp));
            }
        }
        if responded < self.topology.read_quorum || absent_meta_drives < self.topology.write_quorum
        {
            return Err(StoreError::ReadQuorumNotMet {
                healthy: absent_meta_drives,
                required: self.topology.write_quorum,
            });
        }
        if responded < self.topology.total_drives {
            return Err(StoreError::MissingQuorum {
                reachable: responded,
                required: self.topology.total_drives,
            });
        }

        // Guard 1: Any xl.meta (live object OR delete marker) with generation >= delete_generation
        // MUST fail closed as BlockedDeleteGenerationConflict!
        for (_, _, _, resp) in &inspected {
            if let Some(ref meta) = resp.meta
                && meta.generation >= delete_generation
            {
                self.probes.reachable(
                    "ecstore.delete_recovery_blocked_newer_generation",
                    json!({
                        "bucket": bucket,
                        "key": key,
                        "conflicting_generation": meta.generation,
                        "is_delete_marker": meta.is_delete_marker,
                        "delete_generation": delete_generation,
                    }),
                );
                return Ok(DeleteRecoveryOutcome::BlockedDeleteGenerationConflict {
                    conflicting_generation: meta.generation,
                    delete_generation,
                });
            }
        }

        // Guard 2: Any unknown/non-rollback legacy residue, corrupt metadata, or backup at/beyond
        // delete_generation MUST fail closed BEFORE deleting anything!
        for (_, _, global_idx, resp) in &inspected {
            if resp.corrupt_meta {
                self.probes.reachable(
                    "ecstore.delete_recovery_legacy_ambiguous",
                    json!({"bucket": bucket, "key": key, "slot": global_idx, "entry": "xl.meta"}),
                );
                return Ok(DeleteRecoveryOutcome::DeleteRecoveryLegacyAmbiguous {
                    drive_slot: *global_idx,
                    residue_entry: "xl.meta".to_string(),
                });
            }
            if resp.is_raw_file {
                self.probes.reachable(
                    "ecstore.delete_recovery_legacy_ambiguous",
                    json!({"bucket": bucket, "key": key, "slot": global_idx, "entry": key}),
                );
                return Ok(DeleteRecoveryOutcome::DeleteRecoveryLegacyAmbiguous {
                    drive_slot: *global_idx,
                    residue_entry: key.to_string(),
                });
            }
            if let Some(unknown) = resp.other_entries.first() {
                self.probes.reachable(
                    "ecstore.delete_recovery_legacy_ambiguous",
                    json!({"bucket": bucket, "key": key, "slot": global_idx, "entry": unknown}),
                );
                return Ok(DeleteRecoveryOutcome::DeleteRecoveryLegacyAmbiguous {
                    drive_slot: *global_idx,
                    residue_entry: unknown.clone(),
                });
            }
            if let Some(ref flat_bkp) = resp.flat_bkp_meta
                && flat_bkp.generation >= delete_generation
            {
                self.probes.reachable(
                    "ecstore.delete_recovery_legacy_ambiguous",
                    json!({
                        "bucket": bucket,
                        "key": key,
                        "slot": global_idx,
                        "entry": "xl.meta.bkp",
                        "flat_bkp_generation": flat_bkp.generation,
                        "delete_generation": delete_generation,
                    }),
                );
                return Ok(DeleteRecoveryOutcome::DeleteRecoveryLegacyAmbiguous {
                    drive_slot: *global_idx,
                    residue_entry: "xl.meta.bkp".to_string(),
                });
            }
            for (rb_dir, rb) in &resp.rollback_backups {
                if !rb.is_pure_write_rollback
                    || rb.old_generation >= delete_generation
                    || rb.new_generation >= delete_generation
                {
                    self.probes.reachable(
                        "ecstore.delete_recovery_legacy_ambiguous",
                        json!({"bucket": bucket, "key": key, "slot": global_idx, "entry": rb_dir}),
                    );
                    return Ok(DeleteRecoveryOutcome::DeleteRecoveryLegacyAmbiguous {
                        drive_slot: *global_idx,
                        residue_entry: rb_dir.clone(),
                    });
                }
            }
        }

        // Adopt strictly older superseded null generations & settle pure write rollback backups.
        let mut superseded_drives_adopted = 0usize;
        let mut rollback_backups_settled = 0usize;
        for (node_id, drive_idx, _, resp) in inspected {
            if !resp.dir_exists {
                continue;
            }
            let req = SettleAbsenceReq {
                drive_idx,
                bucket: bucket.to_string(),
                key: key.to_string(),
                delete_generation,
            };
            let payload = serde_json::to_vec(&req).expect("serialize SettleAbsenceReq");
            let frame = self
                .network
                .call(
                    via_node,
                    &node_id,
                    RpcFrame::new(METHOD_DISK_SETTLE_ABSENCE, payload),
                )
                .await
                .map_err(|e| {
                    StoreError::Internal(format!(
                        "settle_absence RPC failed on {node_id}:{drive_idx}: {e}"
                    ))
                })?;
            let settle: SettleAbsenceResp =
                serde_json::from_slice(&frame.payload).map_err(|e| {
                    StoreError::Internal(format!(
                        "decode SettleAbsenceResp failed on {node_id}:{drive_idx}: {e}"
                    ))
                })?;
            if settle.adopted_superseded_meta {
                superseded_drives_adopted += 1;
            }
            rollback_backups_settled += settle.settled_rollback_backups;
        }
        if superseded_drives_adopted > 0 {
            self.probes.reachable(
                "ecstore.delete_recovery_adopted_superseded_null_gen",
                json!({
                    "bucket": bucket,
                    "key": key,
                    "delete_generation": delete_generation,
                    "adopted_drives": superseded_drives_adopted,
                }),
            );
        }
        if rollback_backups_settled > 0 {
            self.probes.reachable(
                "ecstore.delete_recovery_settled_rollback_backups",
                json!({
                    "bucket": bucket,
                    "key": key,
                    "delete_generation": delete_generation,
                    "settled_backups": rollback_backups_settled,
                }),
            );
        }
        Ok(DeleteRecoveryOutcome::AdoptedAndSettled {
            superseded_drives_adopted,
            rollback_backups_settled,
        })
    }

    /// Delete an empty bucket across every drive in the erasure set, failing closed with
    /// `BucketNotEmpty` if any drive still retains object directories or residue in either
    /// Phase 1 (dry run) or Phase 2 (commit).
    pub async fn delete_bucket(
        &self,
        via_node: &str,
        bucket: &str,
    ) -> Result<DeleteBucketOutcome, StoreError> {
        let slots = self.drive_slots();
        // Phase 1: Dry-run emptiness verification on every drive before mutating any drive.
        for (node_id, drive_idx, global_idx) in &slots {
            let req = DeleteBucketReq {
                drive_idx: *drive_idx,
                bucket: bucket.to_string(),
                dry_run: true,
            };
            let payload = serde_json::to_vec(&req).expect("serialize DeleteBucketReq");
            let frame = self
                .network
                .call(
                    via_node,
                    node_id,
                    RpcFrame::new(METHOD_DISK_DELETE_BUCKET, payload),
                )
                .await
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            let resp: DeleteBucketResp = serde_json::from_slice(&frame.payload)
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            if !resp.remaining.is_empty() {
                return Ok(DeleteBucketOutcome::BucketNotEmpty {
                    drive_slot: *global_idx,
                    remaining: resp.remaining,
                });
            }
        }
        // Phase 2: All drives verified empty -> durably delete bucket directory everywhere,
        // checking commit-phase `remaining` in case a concurrent PUT raced after dry-run.
        for (node_id, drive_idx, global_idx) in slots {
            let req = DeleteBucketReq {
                drive_idx,
                bucket: bucket.to_string(),
                dry_run: false,
            };
            let payload = serde_json::to_vec(&req).expect("serialize DeleteBucketReq");
            let frame = self
                .network
                .call(
                    via_node,
                    &node_id,
                    RpcFrame::new(METHOD_DISK_DELETE_BUCKET, payload),
                )
                .await
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            let resp: DeleteBucketResp = serde_json::from_slice(&frame.payload)
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            if !resp.remaining.is_empty() {
                return Ok(DeleteBucketOutcome::BucketNotEmpty {
                    drive_slot: global_idx,
                    remaining: resp.remaining,
                });
            }
        }
        Ok(DeleteBucketOutcome::Deleted)
    }

    /// Quorum check for whether `bucket` currently exists on the erasure set (Bug #22A).
    /// Returns `Err(StoreError::MissingQuorum)` if fewer than `read_quorum` drives respond so
    /// network partitions are NEVER misclassified as `BucketNotFound`.
    pub async fn bucket_exists(&self, via_node: &str, bucket: &str) -> Result<bool, StoreError> {
        let mut responded = 0usize;
        let mut exists_count = 0usize;
        let mut absent_count = 0usize;
        for (node_id, drive_idx, _) in self.drive_slots() {
            let req = BucketExistsReq {
                drive_idx,
                bucket: bucket.to_string(),
            };
            let payload = serde_json::to_vec(&req).expect("serialize BucketExistsReq");
            if let Ok(frame) = self
                .network
                .call(
                    via_node,
                    &node_id,
                    RpcFrame::new(METHOD_DISK_BUCKET_EXISTS, payload),
                )
                .await
                && let Ok(resp) = serde_json::from_slice::<BucketExistsResp>(&frame.payload)
            {
                responded += 1;
                if resp.exists {
                    exists_count += 1;
                } else {
                    absent_count += 1;
                }
            }
        }
        if responded < self.topology.read_quorum {
            return Err(StoreError::MissingQuorum {
                reachable: responded,
                required: self.topology.read_quorum,
            });
        }
        if exists_count > 0 {
            return Ok(true);
        }
        if absent_count >= self.topology.write_quorum {
            return Ok(false);
        }
        Err(StoreError::MissingQuorum {
            reachable: responded,
            required: self.topology.write_quorum,
        })
    }

    /// Durably plant a structured delete-recovery receipt on a specific drive (Bug #22D).
    pub async fn plant_delete_receipt(
        &self,
        node_id: &str,
        drive_idx: usize,
        bucket: &str,
        key: &str,
        receipt: &DeleteReceipt,
    ) -> Result<(), StoreError> {
        let disk = self
            .nodes
            .get(node_id)
            .and_then(|env| env.disks.get(drive_idx))
            .ok_or_else(|| StoreError::Internal(format!("unknown drive {node_id}:{drive_idx}")))?;
        let obj_dir = format!("{bucket}/{key}");
        let rcpt_path = format!(
            "{obj_dir}/{DELETE_RECEIPT_PREFIX}{}.json",
            receipt.receipt_id
        );
        let bytes = Bytes::from(
            serde_json::to_vec(receipt).map_err(|e| StoreError::Internal(e.to_string()))?,
        );
        disk.create_dir_all(&obj_dir)
            .await
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        disk.write_file(&rcpt_path, bytes)
            .await
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        disk.fsync_file(&rcpt_path)
            .await
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        fsync_dir_chain(disk, &obj_dir)
            .await
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(())
    }

    /// Execute a quorum unversioned absence-delete that establishes a durable delete decision
    /// before unlinking shards, persists a delete-recovery receipt whenever any drive/peer in
    /// the erasure set was unreachable, and automatically enqueues a recovery hint on this
    /// cluster's wired `DeleteRecoveryRuntime` (Bugs #22B/C).
    pub async fn delete_object_unversioned_absence_with_receipt(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
    ) -> Result<PartitionedDeleteReceiptResult, StoreError> {
        let resource = format!("{bucket}/{key}");
        let lock_client = self.lock_client(via_node);
        let owner = format!("absence-del-rcpt-{via_node}-{}", self.rng.gen_uuid_v4());
        let lease = lock_client
            .acquire(&resource, &owner, DEFAULT_MAX_LEASE_TTL_MS, false)
            .await
            .map_err(|e| StoreError::LockUnavailable(e.to_string()))?;

        let result = self
            .delete_object_unversioned_absence_with_receipt_locked(via_node, bucket, key)
            .await;
        lock_client.release(&lease).await;
        result
    }

    async fn delete_object_unversioned_absence_with_receipt_locked(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
    ) -> Result<PartitionedDeleteReceiptResult, StoreError> {
        let (delete_generation, found) = self
            .prepare_absence_delete_quorum(via_node, bucket, key)
            .await?;
        let max_gen = found
            .iter()
            .map(|(_, m, _)| m.generation)
            .max()
            .unwrap_or(0);
        let max_versions: BTreeSet<String> = found
            .iter()
            .filter(|(_, m, _)| m.generation == max_gen && !m.is_delete_marker)
            .map(|(_, m, _)| m.version_id.clone())
            .collect();
        let target_version_id = if max_versions.len() == 1 {
            max_versions.into_iter().next()
        } else {
            None
        };
        let receipt = DeleteReceipt {
            receipt_id: format!("rcpt-g{delete_generation}-{via_node}"),
            authority_peer: via_node.to_string(),
            bucket: bucket.to_string(),
            key: key.to_string(),
            delete_generation,
            target_version_id,
            kind: DeleteReceiptKind::CommitAuthority,
        };

        let mut acked = 0usize;
        let slots = self.drive_slots();
        for (node_id, drive_idx, _) in &slots {
            let req = AbsenceDeleteReq {
                drive_idx: *drive_idx,
                bucket: bucket.to_string(),
                key: key.to_string(),
                delete_generation,
                receipt: Some(receipt.clone()),
            };
            let payload = serde_json::to_vec(&req).expect("serialize AbsenceDeleteReq");
            if self
                .network
                .call(
                    via_node,
                    node_id,
                    RpcFrame::new(METHOD_DISK_ABSENCE_DELETE, payload),
                )
                .await
                .is_ok()
            {
                acked += 1;
            }
        }
        if acked < self.topology.write_quorum {
            return Err(StoreError::WriteQuorumNotMet {
                acked,
                required: self.topology.write_quorum,
            });
        }

        // If every drive in the erasure set participated, settle the temporary receipt cleanly.
        // If any settle RPC fails, keep `pending_recovery = true` and enqueue a recovery hint.
        let mut pending_recovery = acked < self.topology.total_drives;
        if !pending_recovery {
            for (node_id, drive_idx, _) in slots {
                let req = AdoptCommitReq {
                    drive_idx,
                    bucket: bucket.to_string(),
                    key: key.to_string(),
                    receipt: receipt.clone(),
                    cleanup_max_delete_generation: delete_generation,
                };
                let payload = serde_json::to_vec(&req).expect("serialize AdoptCommitReq");
                let settled_ok = match self
                    .network
                    .call(
                        via_node,
                        &node_id,
                        RpcFrame::new(METHOD_DISK_ADOPT_COMMIT, payload),
                    )
                    .await
                {
                    Ok(frame) => matches!(
                        serde_json::from_slice::<AdoptCommitStatus>(&frame.payload),
                        Ok(AdoptCommitStatus::Adopted { .. })
                    ),
                    Err(_) => false,
                };
                if !settled_ok {
                    pending_recovery = true;
                }
            }
        }
        if pending_recovery {
            let now_ms = self.clock.now_instant().0 / 1_000_000;
            self.enqueue_delete_recovery_hint(bucket, key, delete_generation, now_ms);
        }
        Ok(PartitionedDeleteReceiptResult {
            receipt,
            acked_drives: acked,
            missing_drives: self.topology.total_drives.saturating_sub(acked),
            pending_recovery,
        })
    }

    /// Multi-receipt `AdoptCommit` delete recovery (Bug #22D):
    /// - Holds the key's distributed namespace lock across `InspectKeyDir -> AdoptCommit`.
    /// - Requires full set reachability before clearing pending receipts so partitioned peers
    ///   cannot resurface stale copies (`MissingQuorum` until returning remote peers reconnect).
    /// - In `PerCopyMatchingAuthority` mode, selects a per-copy matching `CommitAuthority`
    ///   receipt for each lagging drive (preferring exact `target_version_id` match, then
    ///   strictly superseding `delete_generation > local_gen`), and cleanly classifies
    ///   superseding witness-only (`r.delete_generation > meta.generation`) null conflicts as
    ///   `UnadoptableNullConflict` without looping on `OutdatedXLMeta` (while classifying
    ///   newer live copies `meta.generation >= r.delete_generation` as
    ///   `BlockedDeleteGenerationConflict`).
    /// - In `LegacySingleReceipt` mode (pre-`04a97e686` negative control), applies the first
    ///   receipt globally across all drives, reproducing `OutdatedXLMeta` retry loops.
    pub async fn recover_unversioned_delete_multi_receipt(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
        fallback_delete_generation: Option<u64>,
        mode: AdoptCommitSelectionMode,
    ) -> Result<DeleteRecoveryOutcome, StoreError> {
        let resource = format!("{bucket}/{key}");
        let lock_client = self.lock_client(via_node);
        let owner = format!("recover-multi-{via_node}-{}", self.rng.gen_uuid_v4());
        let lease = lock_client
            .acquire(&resource, &owner, DEFAULT_MAX_LEASE_TTL_MS, false)
            .await
            .map_err(|e| StoreError::LockUnavailable(e.to_string()))?;

        let result = self
            .recover_unversioned_delete_multi_receipt_locked(
                via_node,
                bucket,
                key,
                fallback_delete_generation,
                mode,
            )
            .await;
        lock_client.release(&lease).await;
        result
    }

    async fn recover_unversioned_delete_multi_receipt_locked(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
        fallback_delete_generation: Option<u64>,
        mode: AdoptCommitSelectionMode,
    ) -> Result<DeleteRecoveryOutcome, StoreError> {
        let mut responded = 0usize;
        let mut absent_meta_drives = 0usize;
        let mut inspected = Vec::new();
        for (node_id, drive_idx, global_idx) in self.drive_slots() {
            let req = InspectKeyDirReq {
                drive_idx,
                bucket: bucket.to_string(),
                key: key.to_string(),
            };
            let payload = serde_json::to_vec(&req).expect("serialize InspectKeyDirReq");
            if let Ok(frame) = self
                .network
                .call(
                    via_node,
                    &node_id,
                    RpcFrame::new(METHOD_DISK_INSPECT_KEY_DIR, payload),
                )
                .await
                && let Ok(resp) = serde_json::from_slice::<InspectKeyDirResp>(&frame.payload)
            {
                responded += 1;
                if resp.meta.is_none() && !resp.corrupt_meta {
                    absent_meta_drives += 1;
                }
                inspected.push((node_id, drive_idx, global_idx, resp));
            }
        }
        if responded < self.topology.write_quorum {
            return Err(StoreError::MissingQuorum {
                reachable: responded,
                required: self.topology.write_quorum,
            });
        }
        if responded < self.topology.total_drives {
            return Err(StoreError::MissingQuorum {
                reachable: responded,
                required: self.topology.total_drives,
            });
        }
        if absent_meta_drives < self.topology.write_quorum {
            return Err(StoreError::ReadQuorumNotMet {
                healthy: absent_meta_drives,
                required: self.topology.write_quorum,
            });
        }

        // Collect all unique delete receipts across drives in deterministic order.
        let mut receipt_set = BTreeSet::new();
        for (_, _, _, resp) in &inspected {
            for rcpt in &resp.receipts {
                receipt_set.insert(rcpt.clone());
            }
        }
        let mut all_receipts: Vec<DeleteReceipt> = receipt_set.into_iter().collect();
        all_receipts.sort_by(|a, b| {
            (
                a.delete_generation,
                &a.authority_peer,
                &a.receipt_id,
                a.kind,
            )
                .cmp(&(
                    b.delete_generation,
                    &b.authority_peer,
                    &b.receipt_id,
                    b.kind,
                ))
        });

        let mut commit_receipts: Vec<DeleteReceipt> = all_receipts
            .iter()
            .filter(|r| r.kind == DeleteReceiptKind::CommitAuthority)
            .cloned()
            .collect();
        let witness_receipts: Vec<DeleteReceipt> = all_receipts
            .iter()
            .filter(|r| r.kind == DeleteReceiptKind::WitnessOnly)
            .cloned()
            .collect();

        if commit_receipts.is_empty()
            && witness_receipts.is_empty()
            && let Some(del_gen) = fallback_delete_generation
        {
            let synthetic = DeleteReceipt {
                receipt_id: format!("fallback-g{del_gen}-{via_node}"),
                authority_peer: via_node.to_string(),
                bucket: bucket.to_string(),
                key: key.to_string(),
                delete_generation: del_gen,
                target_version_id: None,
                kind: DeleteReceiptKind::CommitAuthority,
            };
            commit_receipts.push(synthetic.clone());
            all_receipts.push(synthetic);
        }

        // Guard 1: Unknown/raw residue or corrupt metadata MUST always fail closed.
        for (_, _, global_idx, resp) in &inspected {
            if resp.corrupt_meta {
                self.probes.reachable(
                    "ecstore.delete_recovery_legacy_ambiguous",
                    json!({"bucket": bucket, "key": key, "slot": global_idx, "entry": "xl.meta"}),
                );
                return Ok(DeleteRecoveryOutcome::DeleteRecoveryLegacyAmbiguous {
                    drive_slot: *global_idx,
                    residue_entry: "xl.meta".to_string(),
                });
            }
            if resp.is_raw_file {
                self.probes.reachable(
                    "ecstore.delete_recovery_legacy_ambiguous",
                    json!({"bucket": bucket, "key": key, "slot": global_idx, "entry": key}),
                );
                return Ok(DeleteRecoveryOutcome::DeleteRecoveryLegacyAmbiguous {
                    drive_slot: *global_idx,
                    residue_entry: key.to_string(),
                });
            }
            if let Some(unknown) = resp.other_entries.first() {
                self.probes.reachable(
                    "ecstore.delete_recovery_legacy_ambiguous",
                    json!({"bucket": bucket, "key": key, "slot": global_idx, "entry": unknown}),
                );
                return Ok(DeleteRecoveryOutcome::DeleteRecoveryLegacyAmbiguous {
                    drive_slot: *global_idx,
                    residue_entry: unknown.clone(),
                });
            }
        }

        let max_commit_receipt = commit_receipts
            .iter()
            .max_by(|a, b| {
                (a.delete_generation, &a.authority_peer, &a.receipt_id).cmp(&(
                    b.delete_generation,
                    &b.authority_peer,
                    &b.receipt_id,
                ))
            })
            .cloned();
        let max_commit_delete_gen = max_commit_receipt
            .as_ref()
            .map(|r| r.delete_generation)
            .unwrap_or(0);

        // Guard 2: Verify every flat and nested rollback backup is strictly older than
        // commit authority (`old_generation < max_commit_delete_gen` and `new_generation < max_commit_delete_gen`).
        for (_, _, global_idx, resp) in &inspected {
            if let Some(ref flat_bkp) = resp.flat_bkp_meta
                && (max_commit_delete_gen == 0 || flat_bkp.generation >= max_commit_delete_gen)
            {
                self.probes.reachable(
                    "ecstore.delete_recovery_legacy_ambiguous",
                    json!({
                        "bucket": bucket,
                        "key": key,
                        "slot": global_idx,
                        "entry": "xl.meta.bkp",
                        "flat_bkp_generation": flat_bkp.generation,
                        "delete_generation": max_commit_delete_gen,
                    }),
                );
                return Ok(DeleteRecoveryOutcome::DeleteRecoveryLegacyAmbiguous {
                    drive_slot: *global_idx,
                    residue_entry: "xl.meta.bkp".to_string(),
                });
            }
            for (rb_dir, rb) in &resp.rollback_backups {
                if !rb.is_pure_write_rollback
                    || max_commit_delete_gen == 0
                    || rb.old_generation >= max_commit_delete_gen
                    || rb.new_generation >= max_commit_delete_gen
                {
                    self.probes.reachable(
                        "ecstore.delete_recovery_legacy_ambiguous",
                        json!({"bucket": bucket, "key": key, "slot": global_idx, "entry": rb_dir}),
                    );
                    return Ok(DeleteRecoveryOutcome::DeleteRecoveryLegacyAmbiguous {
                        drive_slot: *global_idx,
                        residue_entry: rb_dir.clone(),
                    });
                }
            }
        }

        // Phase 1: Plan per-copy receipt authority (or legacy single-receipt plan).
        let mut per_copy_plan: BTreeMap<usize, DeleteReceipt> = BTreeMap::new();
        match mode {
            AdoptCommitSelectionMode::PerCopyMatchingAuthority => {
                for (_, _, global_idx, resp) in &inspected {
                    if let Some(ref meta) = resp.meta {
                        let exact = if meta.is_delete_marker {
                            None
                        } else {
                            commit_receipts
                                .iter()
                                .filter(|r| {
                                    r.target_version_id.as_deref() == Some(meta.version_id.as_str())
                                        && r.delete_generation > meta.generation
                                })
                                .max_by(|a, b| {
                                    (a.delete_generation, &a.authority_peer, &a.receipt_id).cmp(&(
                                        b.delete_generation,
                                        &b.authority_peer,
                                        &b.receipt_id,
                                    ))
                                })
                        };
                        let chosen = exact.or_else(|| {
                            commit_receipts
                                .iter()
                                .filter(|r| r.delete_generation > meta.generation)
                                .max_by(|a, b| {
                                    (a.delete_generation, &a.authority_peer, &a.receipt_id).cmp(&(
                                        b.delete_generation,
                                        &b.authority_peer,
                                        &b.receipt_id,
                                    ))
                                })
                        });
                        if let Some(rcpt) = chosen {
                            per_copy_plan.insert(*global_idx, rcpt.clone());
                        } else if !meta.is_delete_marker {
                            // Only classify as `UnadoptableNullConflict` when a `WitnessOnly`
                            // receipt actually supersedes the copy (`r.delete_generation > meta.generation`).
                            let superseding_witness_count = witness_receipts
                                .iter()
                                .filter(|r| r.delete_generation > meta.generation)
                                .count();
                            if superseding_witness_count > 0 {
                                self.probes.reachable(
                                    "ecstore.delete_recovery_witness_only_null_conflict_classified",
                                    json!({
                                        "bucket": bucket,
                                        "key": key,
                                        "drive_slot": global_idx,
                                        "copy_generation": meta.generation,
                                        "copy_version_id": meta.version_id,
                                        "witness_only_receipts": superseding_witness_count,
                                    }),
                                );
                                return Ok(DeleteRecoveryOutcome::UnadoptableNullConflict {
                                    drive_slot: *global_idx,
                                    copy_generation: meta.generation,
                                    copy_version_id: meta.version_id.clone(),
                                    witness_only_receipts: superseding_witness_count,
                                    outdated_xl_meta_retries: 0,
                                });
                            }
                            let max_seen_delete_gen = max_commit_delete_gen.max(
                                witness_receipts
                                    .iter()
                                    .map(|r| r.delete_generation)
                                    .max()
                                    .unwrap_or(0),
                            );
                            self.probes.reachable(
                                "ecstore.delete_recovery_blocked_newer_generation",
                                json!({
                                    "bucket": bucket,
                                    "key": key,
                                    "conflicting_generation": meta.generation,
                                    "delete_generation": max_seen_delete_gen,
                                }),
                            );
                            return Ok(DeleteRecoveryOutcome::BlockedDeleteGenerationConflict {
                                conflicting_generation: meta.generation,
                                delete_generation: max_seen_delete_gen,
                            });
                        } else {
                            let max_seen_delete_gen = max_commit_delete_gen.max(
                                witness_receipts
                                    .iter()
                                    .map(|r| r.delete_generation)
                                    .max()
                                    .unwrap_or(0),
                            );
                            self.probes.reachable(
                                "ecstore.delete_recovery_blocked_newer_generation",
                                json!({
                                    "bucket": bucket,
                                    "key": key,
                                    "conflicting_generation": meta.generation,
                                    "is_delete_marker": true,
                                    "delete_generation": max_seen_delete_gen,
                                }),
                            );
                            return Ok(DeleteRecoveryOutcome::BlockedDeleteGenerationConflict {
                                conflicting_generation: meta.generation,
                                delete_generation: max_seen_delete_gen,
                            });
                        }
                    }
                }
            }
            AdoptCommitSelectionMode::LegacySingleReceipt => {
                if let Some(first) = all_receipts.first() {
                    for (_, _, global_idx, resp) in &inspected {
                        if resp.dir_exists {
                            per_copy_plan.insert(*global_idx, first.clone());
                        }
                    }
                }
            }
        }

        // Phase 2: Execute `AdoptCommit` RPCs with the selected per-copy authority receipts.
        let default_cleanup_receipt = match mode {
            AdoptCommitSelectionMode::PerCopyMatchingAuthority => max_commit_receipt
                .clone()
                .or_else(|| witness_receipts.last().cloned()),
            AdoptCommitSelectionMode::LegacySingleReceipt => all_receipts.first().cloned(),
        };
        let cleanup_max_delete_generation = match mode {
            AdoptCommitSelectionMode::PerCopyMatchingAuthority => all_receipts
                .iter()
                .map(|r| r.delete_generation)
                .max()
                .unwrap_or(0),
            AdoptCommitSelectionMode::LegacySingleReceipt => default_cleanup_receipt
                .as_ref()
                .map(|r| r.delete_generation)
                .unwrap_or(0),
        };

        let mut superseded_drives_adopted = 0usize;
        let mut rollback_backups_settled = 0usize;
        let mut receipts_cleaned = 0usize;
        let mut selected_authorities = Vec::new();

        // Adopt every lagging drive holding `xl.meta` BEFORE cleaning receipts on receipt-only
        // drives so an adopt failure (`OutdatedXLMeta`, crash, or disconnect) never erases
        // delete-recovery receipts while stale copies still exist.
        let (lagging_meta_drives, receipt_or_bkp_drives): (Vec<_>, Vec<_>) = inspected
            .into_iter()
            .filter(|(_, _, _, resp)| resp.dir_exists)
            .partition(|(_, _, _, resp)| resp.meta.is_some());

        for (node_id, drive_idx, global_idx, _resp) in
            lagging_meta_drives.into_iter().chain(receipt_or_bkp_drives)
        {
            let Some(receipt) = per_copy_plan
                .get(&global_idx)
                .cloned()
                .or_else(|| default_cleanup_receipt.clone())
            else {
                continue;
            };
            let req = AdoptCommitReq {
                drive_idx,
                bucket: bucket.to_string(),
                key: key.to_string(),
                receipt: receipt.clone(),
                cleanup_max_delete_generation,
            };
            let payload = serde_json::to_vec(&req).expect("serialize AdoptCommitReq");
            let frame = self
                .network
                .call(
                    via_node,
                    &node_id,
                    RpcFrame::new(METHOD_DISK_ADOPT_COMMIT, payload),
                )
                .await
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            let status: AdoptCommitStatus = serde_json::from_slice(&frame.payload)
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            match status {
                AdoptCommitStatus::Adopted {
                    adopted_superseded_meta,
                    settled_rollback_backups,
                    removed_receipts,
                } => {
                    if adopted_superseded_meta {
                        superseded_drives_adopted += 1;
                        selected_authorities.push((
                            global_idx,
                            receipt.authority_peer.clone(),
                            receipt.receipt_id.clone(),
                        ));
                    }
                    rollback_backups_settled += settled_rollback_backups;
                    receipts_cleaned += removed_receipts;
                }
                AdoptCommitStatus::OutdatedXLMeta {
                    local_generation,
                    receipt_delete_generation,
                    receipt_kind,
                    ..
                } => {
                    return Err(StoreError::OutdatedXLMeta {
                        drive_slot: global_idx,
                        local_generation,
                        receipt_delete_generation,
                        receipt_kind,
                    });
                }
            }
        }

        if commit_receipts.len() > 1 && !selected_authorities.is_empty() {
            self.probes.reachable(
                "ecstore.delete_recovery_multi_receipt_authority_selected",
                json!({
                    "bucket": bucket,
                    "key": key,
                    "commit_receipt_count": commit_receipts.len(),
                    "selected_authorities": selected_authorities,
                }),
            );
        }

        Ok(DeleteRecoveryOutcome::MultiReceiptAdoptedAndSettled {
            superseded_drives_adopted,
            rollback_backups_settled,
            receipts_cleaned,
            selected_authorities,
        })
    }

    /// Ordinary `DeleteBucket` with Bug #22C non-destructive pending delete-recovery settlement:
    /// recursively discovers both flat and nested object keys (e.g. `dir/obj`) separately from
    /// raw metadata-less residue, settles pending delete-recovery receipts and lagging stale
    /// copies before failing with `409 BucketNotEmpty` (`orphan_directory`), while leaving raw
    /// metadata-less residue, live objects, and unadoptable conflicts 100% untouched.
    pub async fn delete_bucket_with_recovery_settlement(
        &self,
        via_node: &str,
        bucket: &str,
    ) -> Result<DeleteBucketRecoveryResult, StoreError> {
        let slots = self.drive_slots();

        // Phase 0: Recursively discover object key directories (including nested `dir/obj` keys)
        // and raw metadata-less residue across every drive without mutating disk.
        let mut union_object_keys = BTreeSet::new();
        let mut union_raw_entries = BTreeSet::new();
        for (discovered_drives, (node_id, drive_idx, _)) in slots.iter().enumerate() {
            let req = DiscoverBucketEntriesReq {
                drive_idx: *drive_idx,
                bucket: bucket.to_string(),
            };
            let payload = serde_json::to_vec(&req).expect("serialize DiscoverBucketEntriesReq");
            let frame = self
                .network
                .call(
                    via_node,
                    node_id,
                    RpcFrame::new(METHOD_DISK_DISCOVER_BUCKET_ENTRIES, payload),
                )
                .await
                .map_err(|_| StoreError::MissingQuorum {
                    reachable: discovered_drives,
                    required: self.topology.total_drives,
                })?;
            let resp: DiscoverBucketEntriesResp = serde_json::from_slice(&frame.payload)
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            for key in resp.object_keys {
                union_object_keys.insert(key);
            }
            for raw in resp.raw_entries {
                union_raw_entries.insert(raw);
            }
        }

        // Phase 1: Non-destructively settle ONLY discovered object keys that carry pending
        // delete-recovery receipts.
        let mut settled_keys = 0usize;
        let mut settled_stale_copies = 0usize;
        let mut cleaned_receipts = 0usize;
        let mut preserved_raw_set: BTreeSet<String> = union_raw_entries
            .into_iter()
            .filter(|raw| !union_object_keys.contains(raw))
            .collect();

        for entry in union_object_keys {
            let mut has_any_receipt = false;
            let mut has_any_meta_or_bkp = false;
            let mut has_raw_or_unknown = false;
            for (inspected_drives, (node_id, drive_idx, _)) in slots.iter().enumerate() {
                let req = InspectKeyDirReq {
                    drive_idx: *drive_idx,
                    bucket: bucket.to_string(),
                    key: entry.clone(),
                };
                let payload = serde_json::to_vec(&req).expect("serialize InspectKeyDirReq");
                let frame = self
                    .network
                    .call(
                        via_node,
                        node_id,
                        RpcFrame::new(METHOD_DISK_INSPECT_KEY_DIR, payload),
                    )
                    .await
                    .map_err(|_| StoreError::MissingQuorum {
                        reachable: inspected_drives,
                        required: self.topology.total_drives,
                    })?;
                let resp: InspectKeyDirResp = serde_json::from_slice(&frame.payload)
                    .map_err(|e| StoreError::Internal(e.to_string()))?;
                if !resp.receipts.is_empty() {
                    has_any_receipt = true;
                }
                if resp.meta.is_some()
                    || resp.flat_bkp_meta.is_some()
                    || !resp.rollback_backups.is_empty()
                {
                    has_any_meta_or_bkp = true;
                }
                if resp.is_raw_file || !resp.other_entries.is_empty() {
                    has_raw_or_unknown = true;
                }
            }

            if !has_any_receipt {
                // Live object or raw metadata-less residue: NEVER delete destructively!
                if !has_any_meta_or_bkp && has_raw_or_unknown {
                    preserved_raw_set.insert(entry);
                }
                continue;
            }

            match self
                .recover_unversioned_delete_multi_receipt(
                    via_node,
                    bucket,
                    &entry,
                    None,
                    AdoptCommitSelectionMode::PerCopyMatchingAuthority,
                )
                .await?
            {
                DeleteRecoveryOutcome::MultiReceiptAdoptedAndSettled {
                    superseded_drives_adopted,
                    receipts_cleaned,
                    ..
                } => {
                    settled_keys += 1;
                    settled_stale_copies += superseded_drives_adopted;
                    cleaned_receipts += receipts_cleaned;
                }
                DeleteRecoveryOutcome::AdoptedAndSettled {
                    superseded_drives_adopted,
                    ..
                } => {
                    settled_keys += 1;
                    settled_stale_copies += superseded_drives_adopted;
                }
                DeleteRecoveryOutcome::BlockedDeleteGenerationConflict { .. }
                | DeleteRecoveryOutcome::UnadoptableNullConflict { .. }
                | DeleteRecoveryOutcome::DeleteRecoveryLegacyAmbiguous { .. } => {
                    if has_raw_or_unknown {
                        preserved_raw_set.insert(entry);
                    }
                }
            }
        }
        let preserved_raw_residue: Vec<String> = preserved_raw_set.into_iter().collect();

        // Phase 2: Fail-closed emptiness check & durable bucket removal.
        match self.delete_bucket(via_node, bucket).await? {
            DeleteBucketOutcome::Deleted => {
                if settled_keys > 0 {
                    self.probes.reachable(
                        "ecstore.delete_bucket_settled_pending_recovery",
                        json!({
                            "bucket": bucket,
                            "settled_keys": settled_keys,
                            "settled_stale_copies": settled_stale_copies,
                            "cleaned_receipts": cleaned_receipts,
                        }),
                    );
                }
                Ok(DeleteBucketRecoveryResult {
                    http_status: 200,
                    outcome: DeleteBucketOutcome::Deleted,
                    settled_keys,
                    settled_stale_copies,
                    cleaned_receipts,
                    preserved_raw_residue,
                })
            }
            outcome @ DeleteBucketOutcome::BucketNotEmpty { .. } => {
                Ok(DeleteBucketRecoveryResult {
                    http_status: 409,
                    outcome,
                    settled_keys,
                    settled_stale_copies,
                    cleaned_receipts,
                    preserved_raw_residue,
                })
            }
        }
    }

    /// Check that each key has matching generation and version metadata on
    /// every drive, with valid shard checksums for live objects. Supply keys
    /// with an expected live object or retained delete marker. Check
    /// intentionally absent keys through the read or list APIs.
    ///
    /// Also report any remaining `.rustfs.sys/tmp/` orphans.
    pub async fn verify_cluster_convergence(&self, bucket: &str, keys: &[String]) -> Vec<String> {
        let mut errors = Vec::new();
        for key in keys {
            let mut versions = BTreeSet::new();
            let mut valid_drives = 0usize;
            let mut sample_meta: Option<XlMeta> = None;
            let mut stripe_by_slot: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
            for (node_id, drive_idx, _) in self.drive_slots() {
                let disk = &self.nodes[&node_id].disks[drive_idx];
                let meta_path = format!("{bucket}/{key}/xl.meta");
                if let Ok(bytes) = disk.read_file(&meta_path).await
                    && let Ok(meta) = serde_json::from_slice::<XlMeta>(&bytes)
                {
                    versions.insert((meta.generation, meta.version_id.clone()));
                    if sample_meta.is_none() {
                        sample_meta = Some(meta.clone());
                    }
                    if meta.is_delete_marker {
                        valid_drives += 1;
                    } else {
                        let part_path = format!("{bucket}/{key}/{}/part.1", meta.version_id);
                        if let Ok(part_bytes) = disk.read_file(&part_path).await {
                            if sha256_hex(&part_bytes) == meta.shard_sha256 {
                                stripe_by_slot.insert(meta.shard_index, part_bytes.to_vec());
                                valid_drives += 1;
                            } else {
                                errors.push(format!(
                                    "{bucket}/{key} on {node_id}:data{} still has bitrot after heal",
                                    drive_idx + 1
                                ));
                            }
                        }
                    }
                }
            }
            if versions.len() == 1
                && valid_drives == self.topology.total_drives
                && let Some(ref meta) = sample_meta
                && !meta.is_delete_marker
            {
                let eff_data = meta.effective_data_shards(&self.topology);
                let eff_parity = meta.effective_parity_shards(&self.topology);
                if eff_parity > 0 && stripe_by_slot.len() == eff_data + eff_parity {
                    let mut stripe: Vec<Option<Vec<u8>>> = (0..eff_data + eff_parity)
                        .map(|i| stripe_by_slot.get(&i).cloned())
                        .collect();
                    match verify_and_localize_corrupt_shards(&mut stripe, eff_data, eff_parity) {
                        Ok(bad) if !bad.is_empty() => {
                            errors.push(format!(
                                "{bucket}/{key} has cross-shard RS syndrome mismatch at slots {bad:?}"
                            ));
                        }
                        Err(err) => {
                            errors.push(format!(
                                "{bucket}/{key} failed cross-shard RS parity verification: {err}"
                            ));
                        }
                        Ok(_) => {}
                    }
                }
            }
            if versions.len() > 1 {
                errors.push(format!(
                    "{bucket}/{key} diverged generations/versions across drives after heal: {versions:?}"
                ));
            }
            if valid_drives != self.topology.total_drives {
                errors.push(format!(
                    "{bucket}/{key} converged only {valid_drives}/{} drives",
                    self.topology.total_drives
                ));
            }
        }

        // Verify zero temp staging leaks after sweep.
        for (node_id, env) in &self.nodes {
            for (idx, disk) in env.disks.iter().enumerate() {
                let orphans: Vec<String> = disk
                    .all_files()
                    .into_iter()
                    .filter(|p| p.starts_with(".rustfs.sys/tmp/"))
                    .collect();
                if !orphans.is_empty() {
                    errors.push(format!(
                        "{node_id}:data{} leaked {} tmp orphan files: {:?}",
                        idx + 1,
                        orphans.len(),
                        orphans
                    ));
                }
            }
        }
        errors
    }

    /// Check whether `(node_id, drive_idx)` already holds a crash-durable `xl.meta`
    /// and (when not a delete marker) matching `part.1` shard for `canonical`.
    /// Prevents a prior cancelled `handle_heal_write` that left dirty un-fsynced
    /// bytes in volatile page cache from fooling a follow-up heal into skipping fsync.
    fn is_slot_durably_healthy(
        &self,
        node_id: &str,
        drive_idx: usize,
        bucket: &str,
        key: &str,
        canonical: &XlMeta,
    ) -> bool {
        let Some(disk) = self.nodes.get(node_id).and_then(|n| n.disks.get(drive_idx)) else {
            return false;
        };
        let meta_path = format!("{bucket}/{key}/xl.meta");
        let Some(raw_meta) = disk.read_durable_file_sync(&meta_path) else {
            return false;
        };
        if disk.read_volatile_file_sync(&meta_path).as_ref() != Some(&raw_meta) {
            return false;
        }
        let Ok(durable_meta) = serde_json::from_slice::<XlMeta>(&raw_meta) else {
            return false;
        };
        if durable_meta.generation != canonical.generation
            || durable_meta.version_id != canonical.version_id
            || durable_meta.is_delete_marker != canonical.is_delete_marker
        {
            return false;
        }
        if canonical.is_delete_marker {
            return true;
        }
        let part_path = format!("{bucket}/{key}/{}/part.1", durable_meta.version_id);
        let durable_ok = disk
            .read_durable_file_sync(&part_path)
            .is_some_and(|bytes| sha256_hex(&bytes) == durable_meta.shard_sha256);
        let volatile_ok = disk
            .read_volatile_file_sync(&part_path)
            .is_some_and(|bytes| sha256_hex(&bytes) == durable_meta.shard_sha256);
        durable_ok && volatile_ok
    }

    fn is_version_shard_durably_healthy(
        &self,
        node_id: &str,
        drive_idx: usize,
        bucket: &str,
        key: &str,
        version_id: &str,
        expected_sha: Option<&str>,
    ) -> bool {
        let Some(disk) = self.nodes.get(node_id).and_then(|n| n.disks.get(drive_idx)) else {
            return false;
        };
        let part_path = format!("{bucket}/{key}/{version_id}/part.1");
        let durable_ok = disk
            .read_durable_file_sync(&part_path)
            .is_some_and(|bytes| expected_sha.is_none_or(|sha| sha256_hex(&bytes) == sha));
        let volatile_ok = disk
            .read_volatile_file_sync(&part_path)
            .is_some_and(|bytes| expected_sha.is_none_or(|sha| sha256_hex(&bytes) == sha));
        durable_ok && volatile_ok
    }

    #[allow(clippy::too_many_arguments)]
    fn is_slot_versions_durably_up_to_date(
        &self,
        node_id: &str,
        drive_idx: usize,
        bucket: &str,
        key: &str,
        global_idx: usize,
        version_history: &[ObjectVersionRecord],
        deleted_version_ids: &[String],
    ) -> bool {
        if version_history.is_empty() && deleted_version_ids.is_empty() {
            return true;
        }
        let Some(disk) = self.nodes.get(node_id).and_then(|n| n.disks.get(drive_idx)) else {
            return false;
        };
        let versions_path = format!("{bucket}/{key}/versions.json");
        let Some(raw_versions) = disk.read_durable_file_sync(&versions_path) else {
            return version_history.is_empty() && deleted_version_ids.is_empty();
        };
        if disk.read_volatile_file_sync(&versions_path).as_ref() != Some(&raw_versions) {
            return false;
        }
        let Ok(local_versions) = serde_json::from_slice::<Vec<ObjectVersionRecord>>(&raw_versions)
        else {
            return false;
        };
        for del_vid in deleted_version_ids {
            if local_versions.iter().any(|lv| &lv.version_id == del_vid) {
                return false;
            }
        }
        for ver in version_history {
            if !local_versions
                .iter()
                .any(|lv| lv.generation == ver.generation && lv.version_id == ver.version_id)
            {
                return false;
            }
            if !ver.is_delete_marker {
                let expected_sha = ver.shard_sha256s.get(global_idx).map(String::as_str);
                if !self.is_version_shard_durably_healthy(
                    node_id,
                    drive_idx,
                    bucket,
                    key,
                    &ver.version_id,
                    expected_sha,
                ) {
                    return false;
                }
            }
        }
        true
    }

    /// Count how many lock peers currently hold a non-expired lease on `resource`.
    pub fn active_lock_count(&self, resource: &str) -> usize {
        self.lock_services
            .values()
            .filter(|svc| svc.active_lease_owner(resource).is_some())
            .count()
    }

    /// Count staged multipart artifact files remaining on disk for `upload_id`.
    pub fn count_multipart_artifacts(&self, upload_id: &str) -> usize {
        let prefix = format!(".rustfs.sys/multipart/{upload_id}/");
        self.nodes
            .values()
            .flat_map(|env| env.disks.iter())
            .map(|disk| {
                disk.all_files()
                    .into_iter()
                    .filter(|p| p.starts_with(&prefix))
                    .count()
            })
            .sum()
    }

    /// Synchronously inspect every drive for torn or mismatched `xl.meta` vs
    /// `part.1` shard data for `(bucket, key)`.
    pub fn verify_no_torn_meta_or_data(&self, bucket: &str, key: &str) -> Vec<String> {
        let mut errors = Vec::new();
        let meta_path = format!("{bucket}/{key}/xl.meta");
        for (node_id, env) in &self.nodes {
            for (idx, disk) in env.disks.iter().enumerate() {
                if let Some(raw) = disk.read_durable_file_sync(&meta_path) {
                    match serde_json::from_slice::<XlMeta>(&raw) {
                        Err(err) => {
                            errors.push(format!(
                                "{node_id}:data{} corrupt xl.meta for {bucket}/{key}: {err}",
                                idx + 1
                            ));
                        }
                        Ok(meta) => {
                            if !meta.is_delete_marker {
                                let part_path =
                                    format!("{bucket}/{key}/{}/part.1", meta.version_id);
                                match disk.read_durable_file_sync(&part_path) {
                                    None => errors.push(format!(
                                        "{node_id}:data{} torn meta without shard data at {part_path}",
                                        idx + 1
                                    )),
                                    Some(bytes) => {
                                        let digest = sha256_hex(&bytes);
                                        if digest != meta.shard_sha256 {
                                            errors.push(format!(
                                                "{node_id}:data{} mismatched meta/shard digest for {bucket}/{key} gen={}",
                                                idx + 1,
                                                meta.generation
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        errors
    }

    /// Recover a cancelled write at `target_generation`:
    /// - If `0 < votes < write_quorum`, roll back the uncommitted partial commits
    ///   using `xl.meta.bkp` so the predecessor version remains cleanly readable.
    /// - If `votes >= write_quorum`, heal the committed generation across all drives.
    /// - Always sweep `.rustfs.sys/tmp` orphans.
    pub async fn recover_cancelled_write(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
        target_generation: u64,
    ) -> Result<(), StoreError> {
        let (_responded, _corrupt, found, _watermarks) = self
            .read_all_metas_detailed(via_node, bucket, key, false, false)
            .await;

        let matching_slots: Vec<(usize, String)> = found
            .iter()
            .filter(|(_, meta, _)| meta.generation == target_generation)
            .map(|(global_idx, meta, _)| (*global_idx, meta.version_id.clone()))
            .collect();

        if !matching_slots.is_empty() && matching_slots.len() < self.topology.write_quorum {
            for (node_id, drive_idx, global_idx) in self.drive_slots() {
                if let Some((_, vid)) = matching_slots.iter().find(|(g, _)| *g == global_idx) {
                    let rb = RollbackMetaReq {
                        drive_idx,
                        bucket: bucket.to_string(),
                        key: key.to_string(),
                        failed_generation: target_generation,
                        expected_version_id: Some(vid.clone()),
                        preserve_version_data: false,
                    };
                    let rb_bytes = serde_json::to_vec(&rb).expect("serialize RollbackMetaReq");
                    let _ = self
                        .network
                        .call(
                            via_node,
                            &node_id,
                            RpcFrame::new(METHOD_DISK_ROLLBACK, rb_bytes),
                        )
                        .await;
                }
            }
        } else if matching_slots.len() >= self.topology.write_quorum {
            self.heal_object(via_node, bucket, key).await?;
        }

        self.sweep_tmp_orphans(via_node).await;
        Ok(())
    }
}

/// Deterministic behavioral model of RustFS `delete_recovery_runtime` (Bug #22A/22B/22D,
/// `rustfs/rustfs#9942` commit `04a97e686`).
///
/// Tracks pending delete-recovery hints per erasure set using deterministic virtual timestamps:
/// - **Bug #22A**: Drops stale hints immediately on `BucketNotFound` (zero leaked `pending_keys`,
///   zero `failed` spin), while never dropping hints on transient `MissingQuorum` partitions.
/// - **Bug #22B**: Immediately wakes `MissingQuorum` waiters on the affected erasure set when a
///   partitioned remote peer returns instead of waiting for local-only 30s inventory refresh or
///   exponential backoff.
/// - **Bug #22D**: Uses per-copy matching receipt authority selection and parks witness-only /
///   unadoptable null conflicts cleanly without looping on `OutdatedXLMeta`.
#[derive(Clone, Debug)]
pub struct DeleteRecoveryRuntime {
    mode: DeleteRecoveryRuntimeMode,
    pending: BTreeMap<(ErasureSetId, String, String), DeleteRecoveryHint>,
    parked_conflicts: BTreeMap<(ErasureSetId, String, String), DeleteRecoveryOutcome>,
    metrics: DeleteRecoveryRuntimeMetrics,
}

#[derive(Clone, Debug)]
enum DeleteRecoveryExecution {
    Settled,
    DroppedBucketNotFound,
    FailedBucketNotFoundLegacy,
    ParkedMissingQuorum,
    ParkedUnadoptableConflict(DeleteRecoveryOutcome),
    FailedOutdatedXLMeta(String),
    FailedOther(String),
}

impl DeleteRecoveryRuntime {
    pub fn new(mode: DeleteRecoveryRuntimeMode) -> Self {
        Self {
            mode,
            pending: BTreeMap::new(),
            parked_conflicts: BTreeMap::new(),
            metrics: DeleteRecoveryRuntimeMetrics::default(),
        }
    }

    pub fn set_mode(&mut self, mode: DeleteRecoveryRuntimeMode) {
        self.mode = mode;
    }

    pub fn rekey_set_id(&mut self, old: ErasureSetId, new: ErasureSetId) {
        if old == new {
            return;
        }
        let existing_pending = std::mem::take(&mut self.pending);
        for ((sid, bucket, key), mut hint) in existing_pending {
            let sid = if sid == old { new } else { sid };
            hint.set_id = sid;
            self.pending.insert((sid, bucket, key), hint);
        }
        let existing_parked = std::mem::take(&mut self.parked_conflicts);
        for ((sid, bucket, key), outcome) in existing_parked {
            let sid = if sid == old { new } else { sid };
            self.parked_conflicts.insert((sid, bucket, key), outcome);
        }
        self.metrics.pending_keys = self.pending.len();
    }

    pub fn enqueue_hint(
        &mut self,
        set_id: ErasureSetId,
        bucket: impl Into<String>,
        key: impl Into<String>,
        delete_generation: u64,
        now_ms: u64,
    ) {
        let bucket = bucket.into();
        let key = key.into();
        let map_key = (set_id, bucket.clone(), key.clone());
        self.pending
            .entry(map_key)
            .and_modify(|existing| {
                existing.delete_generation = existing.delete_generation.max(delete_generation);
                existing.next_retry_at_ms = existing.next_retry_at_ms.min(now_ms);
            })
            .or_insert(DeleteRecoveryHint {
                set_id,
                bucket,
                key,
                delete_generation,
                attempts: 0,
                next_retry_at_ms: now_ms,
                waiting_missing_quorum: false,
            });
        self.metrics.pending_keys = self.pending.len();
    }

    /// Notify the runtime that a previously partitioned remote peer returned on `set_id` (Bug #22B).
    /// Returns the number of `MissingQuorum` waiters immediately woken on `set_id`.
    pub fn on_remote_peer_returned(
        &mut self,
        set_id: ErasureSetId,
        _peer_node: &str,
        now_ms: u64,
    ) -> usize {
        if self.mode == DeleteRecoveryRuntimeMode::LegacyPreBug22 {
            return 0;
        }
        let mut woken = 0usize;
        for hint in self.pending.values_mut() {
            if hint.set_id == set_id && hint.waiting_missing_quorum {
                hint.next_retry_at_ms = now_ms;
                woken += 1;
            }
        }
        self.metrics.remote_peer_wakeups += woken as u64;
        woken
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    pub fn pending_for_set(&self, set_id: ErasureSetId) -> Vec<DeleteRecoveryHint> {
        self.pending
            .values()
            .filter(|h| h.set_id == set_id)
            .cloned()
            .collect()
    }

    pub fn parked_conflicts(
        &self,
    ) -> &BTreeMap<(ErasureSetId, String, String), DeleteRecoveryOutcome> {
        &self.parked_conflicts
    }

    pub fn metrics(&self) -> DeleteRecoveryRuntimeMetrics {
        let mut m = self.metrics.clone();
        m.pending_keys = self.pending.len();
        m
    }

    fn compute_backoff_ms(attempts: u32) -> u64 {
        let shift = attempts.saturating_sub(1).min(5);
        (DELETE_RECOVERY_INITIAL_BACKOFF_MS << shift).min(DELETE_RECOVERY_MAX_BACKOFF_MS)
    }

    fn take_due_hints(
        &mut self,
        set_id: ErasureSetId,
        now_ms: u64,
    ) -> Vec<((ErasureSetId, String, String), DeleteRecoveryHint)> {
        let due_keys: Vec<(ErasureSetId, String, String)> = self
            .pending
            .iter()
            .filter(|((sid, _, _), hint)| *sid == set_id && hint.next_retry_at_ms <= now_ms)
            .map(|(k, _)| k.clone())
            .collect();
        let mut out = Vec::with_capacity(due_keys.len());
        for map_key in due_keys {
            if let Some(hint) = self.pending.remove(&map_key) {
                out.push((map_key, hint));
            }
        }
        self.metrics.pending_keys = self.pending.len();
        out
    }

    async fn execute_hint(
        mode: DeleteRecoveryRuntimeMode,
        set_id: ErasureSetId,
        cluster: &SimCluster,
        via_node: &str,
        hint: &DeleteRecoveryHint,
    ) -> DeleteRecoveryExecution {
        let selection_mode = match mode {
            DeleteRecoveryRuntimeMode::Fixed => AdoptCommitSelectionMode::PerCopyMatchingAuthority,
            DeleteRecoveryRuntimeMode::LegacyPreBug22 => {
                AdoptCommitSelectionMode::LegacySingleReceipt
            }
        };
        match cluster.bucket_exists(via_node, &hint.bucket).await {
            Err(StoreError::MissingQuorum { .. } | StoreError::ReadQuorumNotMet { .. }) => {
                DeleteRecoveryExecution::ParkedMissingQuorum
            }
            Ok(false) => match mode {
                DeleteRecoveryRuntimeMode::Fixed => {
                    cluster.probes.reachable(
                        "ecstore.delete_recovery_dropped_bucket_not_found",
                        json!({
                            "set_id": set_id,
                            "bucket": hint.bucket,
                            "key": hint.key,
                        }),
                    );
                    DeleteRecoveryExecution::DroppedBucketNotFound
                }
                DeleteRecoveryRuntimeMode::LegacyPreBug22 => {
                    DeleteRecoveryExecution::FailedBucketNotFoundLegacy
                }
            },
            Ok(true) => match cluster
                .recover_unversioned_delete_multi_receipt(
                    via_node,
                    &hint.bucket,
                    &hint.key,
                    Some(hint.delete_generation),
                    selection_mode,
                )
                .await
            {
                Ok(
                    DeleteRecoveryOutcome::MultiReceiptAdoptedAndSettled { .. }
                    | DeleteRecoveryOutcome::AdoptedAndSettled { .. },
                ) => DeleteRecoveryExecution::Settled,
                Ok(
                    outcome @ (DeleteRecoveryOutcome::UnadoptableNullConflict { .. }
                    | DeleteRecoveryOutcome::BlockedDeleteGenerationConflict { .. }
                    | DeleteRecoveryOutcome::DeleteRecoveryLegacyAmbiguous { .. }),
                ) => DeleteRecoveryExecution::ParkedUnadoptableConflict(outcome),
                Err(StoreError::MissingQuorum { .. } | StoreError::ReadQuorumNotMet { .. }) => {
                    DeleteRecoveryExecution::ParkedMissingQuorum
                }
                Err(err @ StoreError::OutdatedXLMeta { .. }) => {
                    DeleteRecoveryExecution::FailedOutdatedXLMeta(err.to_string())
                }
                Err(err) => DeleteRecoveryExecution::FailedOther(err.to_string()),
            },
            Err(err) => DeleteRecoveryExecution::FailedOther(err.to_string()),
        }
    }

    fn apply_hint_execution(
        &mut self,
        map_key: (ErasureSetId, String, String),
        mut hint: DeleteRecoveryHint,
        execution: DeleteRecoveryExecution,
        now_ms: u64,
    ) -> DeleteRecoveryStepResult {
        let res = match execution {
            DeleteRecoveryExecution::Settled => {
                self.metrics.settled_keys += 1;
                DeleteRecoveryStepResult::Settled {
                    bucket: hint.bucket,
                    key: hint.key,
                }
            }
            DeleteRecoveryExecution::DroppedBucketNotFound => {
                self.metrics.dropped_bucket_not_found += 1;
                DeleteRecoveryStepResult::DroppedBucketNotFound {
                    bucket: hint.bucket,
                    key: hint.key,
                }
            }
            DeleteRecoveryExecution::FailedBucketNotFoundLegacy => {
                hint.attempts += 1;
                let next_retry = now_ms + Self::compute_backoff_ms(hint.attempts);
                hint.next_retry_at_ms = next_retry;
                self.metrics.failed_spins += 1;
                let step = DeleteRecoveryStepResult::FailedRequeued {
                    bucket: hint.bucket.clone(),
                    key: hint.key.clone(),
                    reason: "BucketNotFound".to_string(),
                    next_retry_at_ms: next_retry,
                };
                self.pending.insert(map_key, hint);
                step
            }
            DeleteRecoveryExecution::ParkedMissingQuorum => {
                hint.attempts += 1;
                hint.waiting_missing_quorum = true;
                let next_retry = now_ms + Self::compute_backoff_ms(hint.attempts);
                hint.next_retry_at_ms = next_retry;
                self.metrics.missing_quorum_parks += 1;
                let step = DeleteRecoveryStepResult::ParkedMissingQuorum {
                    bucket: hint.bucket.clone(),
                    key: hint.key.clone(),
                    next_retry_at_ms: next_retry,
                };
                self.pending.insert(map_key, hint);
                step
            }
            DeleteRecoveryExecution::ParkedUnadoptableConflict(outcome) => {
                self.metrics.unadoptable_conflicts_parked += 1;
                self.parked_conflicts.insert(map_key, outcome.clone());
                DeleteRecoveryStepResult::ParkedUnadoptableConflict {
                    bucket: hint.bucket,
                    key: hint.key,
                    outcome,
                }
            }
            DeleteRecoveryExecution::FailedOutdatedXLMeta(reason) => {
                hint.attempts += 1;
                let next_retry = now_ms + Self::compute_backoff_ms(hint.attempts);
                hint.next_retry_at_ms = next_retry;
                self.metrics.outdated_xl_meta_errors += 1;
                self.metrics.failed_spins += 1;
                let step = DeleteRecoveryStepResult::FailedRequeued {
                    bucket: hint.bucket.clone(),
                    key: hint.key.clone(),
                    reason,
                    next_retry_at_ms: next_retry,
                };
                self.pending.insert(map_key, hint);
                step
            }
            DeleteRecoveryExecution::FailedOther(reason) => {
                hint.attempts += 1;
                let next_retry = now_ms + Self::compute_backoff_ms(hint.attempts);
                hint.next_retry_at_ms = next_retry;
                self.metrics.failed_spins += 1;
                let step = DeleteRecoveryStepResult::FailedRequeued {
                    bucket: hint.bucket.clone(),
                    key: hint.key.clone(),
                    reason,
                    next_retry_at_ms: next_retry,
                };
                self.pending.insert(map_key, hint);
                step
            }
        };
        self.metrics.pending_keys = self.pending.len();
        res
    }

    /// Poll all hints due at `now_ms` for `set_id` against `cluster`.
    pub async fn poll_due(
        &mut self,
        set_id: ErasureSetId,
        cluster: &SimCluster,
        via_node: &str,
        now_ms: u64,
    ) -> Vec<DeleteRecoveryStepResult> {
        let mode = self.mode;
        let due_hints = self.take_due_hints(set_id, now_ms);
        let mut results = Vec::with_capacity(due_hints.len());
        for (map_key, hint) in due_hints {
            let execution = Self::execute_hint(mode, set_id, cluster, via_node, &hint).await;
            results.push(self.apply_hint_execution(map_key, hint, execution, now_ms));
        }
        results
    }
}

/// Deterministic IEEE 802.3 CRC-32 checksum.
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

/// Hex-encoded IEEE CRC-32 checksum.
pub fn crc32_hex(data: &[u8]) -> String {
    format!("{:08x}", crc32_ieee(data))
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Compute RFC 1321 MD5 digest encoded as standard Base64 (for S3 `x-amz-server-side-encryption-customer-key-MD5`).
pub fn md5_base64(data: &[u8]) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76a_a478,
        0xe8c7_b756,
        0x2420_70db,
        0xc1bd_ceee,
        0xf57c_0faf,
        0x4787_c62a,
        0xa830_4613,
        0xfd46_9501,
        0x6980_98d8,
        0x8b44_f7af,
        0xffff_5bb1,
        0x895c_d7be,
        0x6b90_1122,
        0xfd98_7193,
        0xa679_438e,
        0x49b4_0821,
        0xf61e_2562,
        0xc040_b340,
        0x265e_5a51,
        0xe9b6_c7aa,
        0xd62f_105d,
        0x0244_1453,
        0xd8a1_e681,
        0xe7d3_fbc8,
        0x21e1_cde6,
        0xc337_07d6,
        0xf4d5_0d87,
        0x455a_14ed,
        0xa9e3_e905,
        0xfcef_a3f8,
        0x676f_02d9,
        0x8d2a_4c8a,
        0xfffa_3942,
        0x8771_f681,
        0x6d9d_6122,
        0xfde5_380c,
        0xa4be_ea44,
        0x4bde_cfa9,
        0xf6bb_4b60,
        0xbebf_bc70,
        0x289b_7ec6,
        0xeaa1_27fa,
        0xd4ef_3085,
        0x0488_1d05,
        0xd9d4_d039,
        0xe6db_99e5,
        0x1fa2_7cf8,
        0xc4ac_5665,
        0xf429_2244,
        0x432a_ff97,
        0xab94_23a7,
        0xfc93_a039,
        0x655b_59c3,
        0x8f0c_cc92,
        0xffef_f47d,
        0x8584_5dd1,
        0x6fa8_7e4f,
        0xfe2c_e6e0,
        0xa301_4314,
        0x4e08_11a1,
        0xf753_7e82,
        0xbd3a_f235,
        0x2ad7_d2bb,
        0xeb86_d391,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x6745_2301;
    let mut b0: u32 = 0xefcd_ab89;
    let mut c0: u32 = 0x98ba_dcfe;
    let mut d0: u32 = 0x1032_5476;

    for chunk in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, word) in m.iter_mut().enumerate() {
            let off = i * 4;
            *word =
                u32::from_le_bytes([chunk[off], chunk[off + 1], chunk[off + 2], chunk[off + 3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = temp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut digest = [0u8; 16];
    digest[0..4].copy_from_slice(&a0.to_le_bytes());
    digest[4..8].copy_from_slice(&b0.to_le_bytes());
    digest[8..12].copy_from_slice(&c0.to_le_bytes());
    digest[12..16].copy_from_slice(&d0.to_le_bytes());
    encode_base64(&digest)
}

/// Customer-provided SSE-C encryption key (`AES256`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsecCustomerKey {
    pub algorithm: String,
    pub key: [u8; 32],
    pub key_md5: String,
}

impl SsecCustomerKey {
    pub fn new(key: [u8; 32]) -> Self {
        Self {
            algorithm: "AES256".to_string(),
            key,
            key_md5: md5_base64(&key),
        }
    }

    pub fn validate(&self) -> Result<(), StoreError> {
        if self.algorithm != "AES256" {
            return Err(StoreError::SsecInvalid(format!(
                "unsupported SSE-C algorithm: {}",
                self.algorithm
            )));
        }
        if self.key_md5 != md5_base64(&self.key) {
            return Err(StoreError::SsecInvalid(
                "SSE-C customer key MD5 mismatch".to_string(),
            ));
        }
        Ok(())
    }
}

/// Additional multipart checksum algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ChecksumAlgorithm {
    None,
    Crc32,
    Sha256,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SsecPartSegment {
    part_number: u32,
    offset: usize,
    len: usize,
    part_checksum: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SsecObjectManifest {
    upload_id: String,
    key_md5: String,
    checksum_algo: ChecksumAlgorithm,
    composite_checksum: Option<String>,
    segments: Vec<SsecPartSegment>,
}

fn ssec_xor_transform(key: &[u8; 32], upload_id: &str, part_number: u32, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for (block_idx, chunk) in (0_u64..).zip(data.chunks(32)) {
        let mut h = Sha256::new();
        h.update(key);
        h.update(upload_id.as_bytes());
        h.update(part_number.to_le_bytes());
        h.update(block_idx.to_le_bytes());
        let mask = h.finalize();
        for (idx, &b) in chunk.iter().enumerate() {
            out.push(b ^ mask[idx]);
        }
    }
    out
}

/// Request parameters for AWS S3 `ListObjectsV2` with delimiter folding and `StartAfter`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListObjectsV2Req {
    pub bucket: String,
    pub prefix: String,
    pub delimiter: String,
    pub start_after: Option<String>,
    pub continuation_token: Option<String>,
    pub max_keys: usize,
}

/// Response from [`SimCluster::list_objects_v2`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListObjectsV2Resp {
    pub contents: Vec<ListedObject>,
    pub common_prefixes: Vec<String>,
    pub is_truncated: bool,
    pub next_continuation_token: Option<String>,
    pub key_count: usize,
    pub scanned_entries: usize,
}

/// Fold a key under `(prefix, delimiter)` into its immediate `CommonPrefix` (`list_objects.rs`).
pub fn folded_listing_prefix<'a>(key: &'a str, prefix: &str, delimiter: &str) -> Option<&'a str> {
    if delimiter.is_empty() {
        return None;
    }
    let suffix = key.strip_prefix(prefix)?;
    let end = prefix.len() + suffix.find(delimiter)? + delimiter.len();
    key.get(..end)
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ListEntryItem {
    Object(ListedObject),
    Prefix(String),
}

impl ListEntryItem {
    fn sort_key(&self) -> &str {
        match self {
            Self::Object(o) => &o.key,
            Self::Prefix(p) => p,
        }
    }
}

/// Apply AWS S3 folded-prefix `StartAfter` (`*prefix > start_after`) and `MaxKeys` pagination
/// over already-resolved live objects while preserving raw `scanned_entries` telemetry.
pub fn fold_and_paginate_entries(
    live_objects: &[ListedObject],
    scanned_entries: usize,
    req: &ListObjectsV2Req,
) -> ListObjectsV2Resp {
    let after = req
        .continuation_token
        .as_deref()
        .or(req.start_after.as_deref());

    let mut seen_prefixes = BTreeSet::new();
    let mut items = Vec::new();
    let mut sorted = live_objects.to_vec();
    sorted.sort_by(|a, b| a.key.cmp(&b.key));
    sorted.dedup_by(|a, b| a.key == b.key);

    for obj in sorted {
        if !obj.key.starts_with(&req.prefix) {
            continue;
        }
        if let Some(folded) = folded_listing_prefix(&obj.key, &req.prefix, &req.delimiter) {
            if after.is_none_or(|marker| folded > marker)
                && seen_prefixes.insert(folded.to_string())
            {
                items.push(ListEntryItem::Prefix(folded.to_string()));
            }
        } else if after.is_none_or(|marker| obj.key.as_str() > marker) {
            items.push(ListEntryItem::Object(obj));
        }
    }

    items.sort_by(|a, b| a.sort_key().cmp(b.sort_key()));

    if req.max_keys == 0 {
        return ListObjectsV2Resp {
            contents: Vec::new(),
            common_prefixes: Vec::new(),
            is_truncated: false,
            next_continuation_token: None,
            key_count: 0,
            scanned_entries,
        };
    }

    let is_truncated = items.len() > req.max_keys;
    let take_len = items.len().min(req.max_keys);
    let mut contents = Vec::new();
    let mut common_prefixes = Vec::new();
    let mut last_token = None;
    for entry in items.into_iter().take(take_len) {
        last_token = Some(entry.sort_key().to_string());
        match entry {
            ListEntryItem::Object(o) => contents.push(o),
            ListEntryItem::Prefix(p) => common_prefixes.push(p),
        }
    }
    let key_count = contents.len() + common_prefixes.len();
    ListObjectsV2Resp {
        contents,
        common_prefixes,
        is_truncated,
        next_continuation_token: if is_truncated { last_token } else { None },
        key_count,
        scanned_entries,
    }
}

impl SimCluster {
    /// Enable S3-style object versioning on `bucket` so `delete_object` preserves historical
    /// versions behind `DeleteMarker`s and `heal_object` reconciles missing `DeleteMarker` history.
    pub fn enable_bucket_versioning(&self, bucket: &str) {
        self.versioned_buckets
            .lock()
            .expect("versioned_buckets poisoned")
            .insert(bucket.to_string());
    }

    pub fn is_bucket_versioned(&self, bucket: &str) -> bool {
        self.versioned_buckets
            .lock()
            .expect("versioned_buckets poisoned")
            .contains(bucket)
    }

    async fn collect_union_versions_with_votes_across_drives(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
    ) -> (
        Vec<ObjectVersionRecord>,
        BTreeMap<(u64, String), usize>,
        Vec<String>,
    ) {
        let slots = self.drive_slots();
        let io_class = current_io_class();
        let mut join_set = tokio::task::JoinSet::new();
        for (node_id, drive_idx, _) in slots {
            let net = self.network.clone();
            let caller = via_node.to_string();
            let req = ReadVersionsReq {
                drive_idx,
                bucket: bucket.to_string(),
                key: key.to_string(),
            };
            let payload = serde_json::to_vec(&req).expect("serialize ReadVersionsReq");
            join_set.spawn(with_io_class(io_class, async move {
                net.call(
                    &caller,
                    &node_id,
                    RpcFrame::new(METHOD_DISK_READ_VERSIONS, payload),
                )
                .await
            }));
        }
        let mut union = BTreeSet::new();
        let mut deleted_union = BTreeSet::new();
        let mut votes: BTreeMap<(u64, String), usize> = BTreeMap::new();
        while let Some(Ok(res)) = join_set.join_next().await {
            if let Ok(frame) = res
                && let Ok(resp) = serde_json::from_slice::<ReadVersionsResp>(&frame.payload)
            {
                for d in resp.deleted_version_ids {
                    deleted_union.insert(d);
                }
                for v in resp.versions {
                    *votes
                        .entry((v.generation, v.version_id.clone()))
                        .or_insert(0) += 1;
                    union.insert(v);
                }
            }
        }
        let filtered: Vec<ObjectVersionRecord> = union
            .into_iter()
            .filter(|v| !deleted_union.contains(&v.version_id))
            .collect();
        (filtered, votes, deleted_union.into_iter().collect())
    }

    async fn read_version_shards_over_network(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
        version_id: &str,
    ) -> (usize, Vec<(usize, Option<Vec<u8>>)>) {
        let slots = self.drive_slots();
        let io_class = current_io_class();
        let mut join_set = tokio::task::JoinSet::new();
        for (ord, (node_id, drive_idx, global_idx)) in slots.into_iter().enumerate() {
            let net = self.network.clone();
            let caller = via_node.to_string();
            let req = ReadVersionShardReq {
                drive_idx,
                bucket: bucket.to_string(),
                key: key.to_string(),
                version_id: version_id.to_string(),
            };
            let payload = serde_json::to_vec(&req).expect("serialize ReadVersionShardReq");
            join_set.spawn(with_io_class(io_class, async move {
                let res = net
                    .call(
                        &caller,
                        &node_id,
                        RpcFrame::new(METHOD_DISK_READ_VERSION_SHARD, payload),
                    )
                    .await;
                (ord, global_idx, res)
            }));
        }
        let mut ordered = vec![None; self.topology.total_drives];
        while let Some(Ok((ord, global_idx, res))) = join_set.join_next().await {
            ordered[ord] = Some((global_idx, res));
        }
        let mut responded = 0usize;
        let mut out = Vec::new();
        for (global_idx, res) in ordered.into_iter().flatten() {
            if let Ok(frame) = res
                && let Ok(resp) = serde_json::from_slice::<ReadVersionShardResp>(&frame.payload)
            {
                responded += 1;
                out.push((global_idx, resp.shard_bytes));
            }
        }
        (responded, out)
    }

    /// List all version records (live versions and `DeleteMarker`s) for `(bucket, key)` across quorum.
    pub async fn list_object_versions(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
    ) -> Result<Vec<ObjectVersionRecord>, StoreError> {
        let (healthy_responded, corrupt, found, _) = self
            .read_all_metas_detailed(via_node, bucket, key, false, false)
            .await;
        if healthy_responded < self.topology.read_quorum {
            return Err(StoreError::ReadQuorumNotMet {
                healthy: healthy_responded,
                required: self.topology.read_quorum,
            });
        }
        if corrupt.count > 0 && !found.is_empty() {
            let unreachable = self.topology.total_drives.saturating_sub(healthy_responded);
            let mut by_gen: BTreeMap<u64, usize> = BTreeMap::new();
            let mut is_del: BTreeMap<u64, bool> = BTreeMap::new();
            for (_, m, _) in &found {
                *by_gen.entry(m.generation).or_insert(0) += 1;
                is_del.insert(m.generation, m.is_delete_marker);
            }
            let mut skipped_higher_votes = 0usize;
            for (g, votes) in by_gen.into_iter().rev() {
                if votes + skipped_higher_votes + unreachable < self.topology.write_quorum {
                    skipped_higher_votes += votes;
                    continue;
                }
                if is_del[&g] && votes + skipped_higher_votes < self.topology.write_quorum {
                    return Err(StoreError::ReadQuorumNotMet {
                        healthy: votes + skipped_higher_votes,
                        required: self.topology.write_quorum,
                    });
                }
                break;
            }
        }

        let slots = self.drive_slots();
        let io_class = current_io_class();
        let mut join_set = tokio::task::JoinSet::new();
        for (node_id, drive_idx, _) in slots {
            let net = self.network.clone();
            let caller = via_node.to_string();
            let req = ReadVersionsReq {
                drive_idx,
                bucket: bucket.to_string(),
                key: key.to_string(),
            };
            let payload = serde_json::to_vec(&req).expect("serialize ReadVersionsReq");
            join_set.spawn(with_io_class(io_class, async move {
                net.call(
                    &caller,
                    &node_id,
                    RpcFrame::new(METHOD_DISK_READ_VERSIONS, payload),
                )
                .await
            }));
        }
        let mut responded = 0usize;
        let mut union = BTreeSet::new();
        let mut deleted_union = BTreeSet::new();
        while let Some(Ok(res)) = join_set.join_next().await {
            if let Ok(frame) = res
                && let Ok(resp) = serde_json::from_slice::<ReadVersionsResp>(&frame.payload)
            {
                responded += 1;
                for d in resp.deleted_version_ids {
                    deleted_union.insert(d);
                }
                for v in resp.versions {
                    union.insert(v);
                }
            }
        }
        if responded < self.topology.read_quorum {
            return Err(StoreError::ReadQuorumNotMet {
                healthy: responded,
                required: self.topology.read_quorum,
            });
        }
        Ok(union
            .into_iter()
            .filter(|v| !deleted_union.contains(&v.version_id))
            .collect())
    }

    /// Permanently delete a specific `target_version_id` from a versioned bucket
    /// (`DELETE /{bucket}/{key}?versionId=...`), promoting the newest remaining
    /// version (if any) as current head and preserving all surviving version shards
    /// if the delete fails below write quorum.
    pub async fn delete_object_version(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
        target_version_id: &str,
    ) -> Result<bool, StoreError> {
        let resource = format!("{bucket}/{key}");
        let lock_client = self.lock_client(via_node);
        let owner = format!("{via_node}-{}", self.rng.gen_uuid_v4());
        let lease = lock_client
            .acquire(&resource, &owner, DEFAULT_MAX_LEASE_TTL_MS, false)
            .await
            .map_err(|e| StoreError::LockUnavailable(e.to_string()))?;

        let (healthy_responded, _corrupt, found, watermarks) = self
            .read_all_metas_detailed(via_node, bucket, key, false, true)
            .await;
        if healthy_responded < self.topology.read_quorum {
            lock_client.release(&lease).await;
            return Err(StoreError::ReadQuorumNotMet {
                healthy: healthy_responded,
                required: self.topology.read_quorum,
            });
        }
        let versions = match self.list_object_versions(via_node, bucket, key).await {
            Ok(v) => v,
            Err(e) => {
                lock_client.release(&lease).await;
                return Err(e);
            }
        };
        let Some(target_rec) = versions
            .iter()
            .find(|v| v.version_id == target_version_id)
            .cloned()
        else {
            lock_client.release(&lease).await;
            return Err(StoreError::NotFound(format!(
                "{bucket}/{key}?versionId={target_version_id}"
            )));
        };

        let remaining: Vec<ObjectVersionRecord> = versions
            .into_iter()
            .filter(|v| v.version_id != target_version_id)
            .collect();
        let max_delete_watermark = watermarks.iter().copied().max().unwrap_or(0);
        let max_seen_gen = found
            .iter()
            .map(|(_, m, _)| m.generation)
            .chain(remaining.iter().map(|v| v.generation))
            .chain([target_rec.generation, max_delete_watermark])
            .max()
            .unwrap_or(0);
        let next_gen = max_seen_gen + 1;
        let tx_id = self.rng.gen_uuid_v4().to_string();
        let fence_token = lease.fence_token;

        let (new_ver_id, new_is_del, new_orig_len, new_payload_sha, per_slot_sha) =
            if let Some(top) = remaining.last() {
                (
                    top.version_id.clone(),
                    top.is_delete_marker,
                    top.orig_len,
                    top.payload_sha256.clone(),
                    top.shard_sha256s.clone(),
                )
            } else {
                (
                    self.rng.gen_uuid_v4().to_string(),
                    true,
                    0,
                    String::new(),
                    Vec::new(),
                )
            };

        let slots = self.drive_slots();
        let mut req_payloads = Vec::with_capacity(slots.len());
        for (node_id, drive_idx, global_idx) in &slots {
            let shard_sha256 = per_slot_sha.get(*global_idx).cloned().unwrap_or_default();
            let meta = XlMeta {
                bucket: bucket.to_string(),
                key: key.to_string(),
                version_id: new_ver_id.clone(),
                generation: next_gen,
                fence_token,
                is_delete_marker: new_is_del,
                orig_len: new_orig_len,
                payload_sha256: new_payload_sha.clone(),
                shard_index: *global_idx,
                shard_sha256,
                data_shards: 0,
                parity_shards: 0,
            };
            let req = CommitShardReq {
                drive_idx: *drive_idx,
                tx_id: tx_id.clone(),
                fence_token,
                meta,
                shard_bytes: Vec::new(),
                is_multipart_commit: false,
                preserve_versions: true,
                reset_versions: false,
                shard_sha256s: per_slot_sha.clone(),
                skip_shard_write: true,
                deleted_version_id: Some(target_version_id.to_string()),
            };
            req_payloads.push((
                node_id.clone(),
                *drive_idx,
                serde_json::to_vec(&req).expect("serialize CommitShardReq"),
            ));
        }

        let io_class = current_io_class();
        let mut stage_join = tokio::task::JoinSet::new();
        for (ord, (node_id, drive_idx, req_bytes)) in req_payloads.iter().cloned().enumerate() {
            let net = self.network.clone();
            let caller = via_node.to_string();
            stage_join.spawn(with_io_class(io_class, async move {
                let res = net
                    .call(
                        &caller,
                        &node_id,
                        RpcFrame::new(METHOD_DISK_STAGE, req_bytes),
                    )
                    .await;
                (ord, node_id, drive_idx, res)
            }));
        }
        let mut stage_results = vec![None; req_payloads.len()];
        while let Some(Ok((ord, node_id, drive_idx, res))) = stage_join.join_next().await {
            stage_results[ord] = Some((node_id, drive_idx, res));
        }
        let mut staged_indices = Vec::new();
        for (ord, (_node_id, _drive_idx, res)) in stage_results.into_iter().flatten().enumerate() {
            if matches!(res, Ok(_) | Err(NetError::ReplyLost { .. })) {
                staged_indices.push(ord);
            }
        }
        if staged_indices.len() < self.topology.write_quorum {
            for &ord in &staged_indices {
                let (ref node_id, drive_idx, _) = req_payloads[ord];
                let clean = CleanupTxReq {
                    drive_idx,
                    tx_id: tx_id.clone(),
                };
                let _ = self
                    .network
                    .call(
                        via_node,
                        node_id,
                        RpcFrame::new(
                            METHOD_DISK_CLEANUP_TX,
                            serde_json::to_vec(&clean).expect("serialize CleanupTxReq"),
                        ),
                    )
                    .await;
            }
            lock_client.release(&lease).await;
            return Err(StoreError::WriteQuorumNotMet {
                acked: staged_indices.len(),
                required: self.topology.write_quorum,
            });
        }

        let mut attempted_commit_slots = Vec::with_capacity(staged_indices.len());
        let mut commit_join = tokio::task::JoinSet::new();
        for ord in staged_indices {
            let (node_id, drive_idx, req_bytes) = req_payloads[ord].clone();
            attempted_commit_slots.push((node_id.clone(), drive_idx));
            let net = self.network.clone();
            let caller = via_node.to_string();
            commit_join.spawn(with_io_class(io_class, async move {
                let res = net
                    .call(
                        &caller,
                        &node_id,
                        RpcFrame::new(METHOD_DISK_COMMIT, req_bytes),
                    )
                    .await;
                (ord, node_id, drive_idx, res)
            }));
        }
        let mut commit_results = vec![None; req_payloads.len()];
        while let Some(Ok((ord, node_id, drive_idx, res))) = commit_join.join_next().await {
            commit_results[ord] = Some((node_id, drive_idx, res));
        }

        let mut acked = 0usize;
        let mut reply_lost = 0usize;
        let mut committed_slots = Vec::new();
        for (node_id, drive_idx, res) in commit_results.into_iter().flatten() {
            match res {
                Ok(_) => {
                    acked += 1;
                    committed_slots.push((node_id, drive_idx));
                }
                Err(NetError::ReplyLost { .. }) => {
                    reply_lost += 1;
                    committed_slots.push((node_id, drive_idx));
                }
                Err(_) => {}
            }
        }

        if acked >= self.topology.write_quorum {
            for (node_id, drive_idx) in committed_slots {
                let clean = CleanupBkpReq {
                    drive_idx,
                    bucket: bucket.to_string(),
                    key: key.to_string(),
                    committed_generation: next_gen,
                    committed_version_id: new_ver_id.clone(),
                    removed_version_id: Some(target_version_id.to_string()),
                };
                let _ = self
                    .network
                    .call(
                        via_node,
                        &node_id,
                        RpcFrame::new(
                            METHOD_DISK_CLEANUP_BKP,
                            serde_json::to_vec(&clean).expect("serialize CleanupBkpReq"),
                        ),
                    )
                    .await;
            }
            lock_client.release(&lease).await;
            return Ok(target_rec.is_delete_marker);
        }

        if acked + reply_lost >= self.topology.write_quorum {
            lock_client.release(&lease).await;
            return Err(StoreError::Indeterminate {
                generation: next_gen,
                version_id: new_ver_id,
            });
        }

        for (node_id, drive_idx) in attempted_commit_slots {
            let rb = RollbackMetaReq {
                drive_idx,
                bucket: bucket.to_string(),
                key: key.to_string(),
                failed_generation: next_gen,
                expected_version_id: Some(new_ver_id.clone()),
                preserve_version_data: true,
            };
            let _ = self
                .network
                .call(
                    via_node,
                    &node_id,
                    RpcFrame::new(
                        METHOD_DISK_ROLLBACK,
                        serde_json::to_vec(&rb).expect("serialize RollbackMetaReq"),
                    ),
                )
                .await;
        }
        lock_client.release(&lease).await;
        Err(StoreError::WriteQuorumNotMet {
            acked,
            required: self.topology.write_quorum,
        })
    }

    /// Retrieve a specific historical `version_id` from a versioned bucket using Reed-Solomon reconstruction.
    pub async fn get_object_version(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
        version_id: &str,
    ) -> Result<GetResult, StoreError> {
        let versions = self.list_object_versions(via_node, bucket, key).await?;
        let rec = versions
            .into_iter()
            .find(|v| v.version_id == version_id)
            .ok_or_else(|| {
                StoreError::NotFound(format!("{bucket}/{key}?versionId={version_id}"))
            })?;
        if rec.is_delete_marker {
            return Err(StoreError::InvalidRequest(
                "cannot GET a DeleteMarker version".to_string(),
            ));
        }

        let (responded, shard_resps) = self
            .read_version_shards_over_network(via_node, bucket, key, version_id)
            .await;
        let mut healthy_shards = Vec::new();
        let mut corrupt_shards = 0usize;
        for (global_idx, maybe_bytes) in shard_resps {
            if let Some(bytes) = maybe_bytes {
                let valid = rec
                    .shard_sha256s
                    .get(global_idx)
                    .is_none_or(|expected| sha256_hex(&bytes) == *expected);
                if valid {
                    healthy_shards.push((global_idx, bytes));
                } else {
                    corrupt_shards += 1;
                }
            }
        }
        if healthy_shards.len() < self.topology.data_shards {
            let unreachable = self.topology.total_drives.saturating_sub(responded);
            if unreachable == 0 && corrupt_shards > 0 {
                return Err(StoreError::UnrecoverableBitrot {
                    healthy: healthy_shards.len(),
                    required: self.topology.data_shards,
                    corrupted: corrupt_shards,
                });
            }
            return Err(StoreError::ReadQuorumNotMet {
                healthy: healthy_shards.len(),
                required: self.topology.data_shards,
            });
        }
        let payload = reconstruct(
            &healthy_shards,
            self.topology.data_shards,
            self.topology.parity_shards,
            rec.orig_len,
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        let computed = sha256_hex(&payload);
        if computed != rec.payload_sha256 {
            return Err(StoreError::Internal(
                "reconstructed historical version checksum mismatch".to_string(),
            ));
        }
        Ok(GetResult {
            generation: rec.generation,
            version_id: rec.version_id,
            payload,
            payload_sha256: rec.payload_sha256,
        })
    }

    /// HTTP `RangeSpec` GET with `PR #10056` 0-byte suffix range `416` and overflow safety.
    pub async fn get_object_http_range(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
        spec: &RangeSpec,
    ) -> Result<RangeGet, StoreError> {
        let got = self.get_object(via_node, bucket, key).await?;
        let resolved = spec
            .resolve(got.payload.len() as u64)
            .map_err(|e| match e {
                RangeError::NotSatisfiable => StoreError::RangeNotSatisfiable,
                RangeError::InvalidSyntax(msg) => StoreError::InvalidRequest(msg),
                RangeError::Overflow => StoreError::InvalidRequest("range overflow".to_string()),
            })?;
        let start = usize::try_from(resolved.start)
            .map_err(|_| StoreError::InvalidRequest("range start overflow".to_string()))?;
        let end = usize::try_from(resolved.end_inclusive)
            .map_err(|_| StoreError::InvalidRequest("range end overflow".to_string()))?;
        Ok(RangeGet {
            status: 206,
            body: got.payload[start..=end].to_vec(),
            total_len: got.payload.len(),
        })
    }

    /// Folded-prefix `ListObjectsV2` with `StartAfter`, `Delimiter`, `MaxKeys`, and cursor pushdown.
    pub async fn list_objects_v2(
        &self,
        via_node: &str,
        req: &ListObjectsV2Req,
    ) -> Result<ListObjectsV2Resp, StoreError> {
        if req.max_keys == 0 {
            return Ok(ListObjectsV2Resp {
                contents: Vec::new(),
                common_prefixes: Vec::new(),
                is_truncated: false,
                next_continuation_token: None,
                key_count: 0,
                scanned_entries: 0,
            });
        }

        let user_marker = req
            .continuation_token
            .as_deref()
            .or(req.start_after.as_deref())
            .map(ToOwned::to_owned);
        let mut key_after: Option<String> = None;
        let mut scanned_entries = 0usize;
        let mut live = Vec::new();
        let mut distinct_items = BTreeSet::new();
        let target_items = req.max_keys.saturating_add(1);

        loop {
            let need = target_items.saturating_sub(distinct_items.len()).max(1);
            let slots = self.drive_slots();
            let io_class = current_io_class();
            let mut join_set = tokio::task::JoinSet::new();
            for (ord, (node_id, drive_idx, _)) in slots.into_iter().enumerate() {
                let net = self.network.clone();
                let caller = via_node.to_string();
                let disk_req = ListBucketReq {
                    drive_idx,
                    bucket: req.bucket.clone(),
                    prefix: req.prefix.clone(),
                    delimiter: req.delimiter.clone(),
                    marker: user_marker.clone(),
                    key_after: key_after.clone(),
                    max_entries: if req.max_keys == usize::MAX {
                        None
                    } else {
                        Some(need)
                    },
                };
                let req_bytes = serde_json::to_vec(&disk_req).expect("serialize ListBucketReq");
                join_set.spawn(with_io_class(io_class, async move {
                    let res = net
                        .call(
                            &caller,
                            &node_id,
                            RpcFrame::new(METHOD_DISK_LIST_BUCKET, req_bytes),
                        )
                        .await;
                    (ord, res)
                }));
            }
            let mut ordered = vec![None; self.topology.total_drives];
            while let Some(Ok((ord, res))) = join_set.join_next().await {
                ordered[ord] = Some(res);
            }

            let mut responded = 0usize;
            let mut by_key: BTreeMap<String, Vec<XlMeta>> = BTreeMap::new();
            let mut corrupt_by_key: BTreeMap<String, usize> = BTreeMap::new();
            let mut watermarks_by_key: BTreeMap<String, u64> = BTreeMap::new();
            let mut min_truncated_last_key: Option<String> = None;
            for res in ordered.into_iter().flatten() {
                if let Ok(frame) = res
                    && let Ok(resp) = serde_json::from_slice::<ListBucketResp>(&frame.payload)
                {
                    responded += 1;
                    scanned_entries = scanned_entries
                        .saturating_add(resp.metas.len())
                        .saturating_add(resp.delete_watermarks.len());
                    if resp.truncated
                        && let Some(ref lk) = resp.last_key
                    {
                        min_truncated_last_key = Some(match min_truncated_last_key {
                            Some(cur) => cur.min(lk.clone()),
                            None => lk.clone(),
                        });
                    }
                    for meta in resp.metas {
                        by_key.entry(meta.key.clone()).or_default().push(meta);
                    }
                    for ck in resp.corrupt_keys {
                        *corrupt_by_key.entry(ck.clone()).or_insert(0) += 1;
                        by_key.entry(ck).or_default();
                    }
                    for (key, wm_gen) in resp.delete_watermarks {
                        let slot = watermarks_by_key.entry(key).or_insert(0);
                        *slot = (*slot).max(wm_gen);
                    }
                }
            }
            if responded < self.topology.read_quorum {
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: responded,
                    required: self.topology.read_quorum,
                });
            }

            let unreachable = self.topology.total_drives.saturating_sub(responded);
            for (key, metas) in by_key {
                if min_truncated_last_key
                    .as_deref()
                    .is_some_and(|frontier| key.as_str() > frontier)
                {
                    continue;
                }
                let key_corrupt = corrupt_by_key.get(&key).copied().unwrap_or(0);
                let key_healthy_responded = responded.saturating_sub(key_corrupt);
                let key_unreachable = unreachable + key_corrupt;
                if metas.is_empty() {
                    if key_healthy_responded < self.topology.read_quorum
                        || (key_corrupt > 0 && key_unreachable >= self.topology.write_quorum)
                    {
                        return Err(StoreError::ReadQuorumNotMet {
                            healthy: key_healthy_responded,
                            required: self.topology.read_quorum,
                        });
                    }
                    continue;
                }
                let max_wm = watermarks_by_key.get(&key).copied().unwrap_or(0);
                let mut gens: Vec<u64> = metas.iter().map(|meta| meta.generation).collect();
                gens.sort_unstable();
                gens.dedup();
                let mut choice: Option<&XlMeta> = None;
                let mut ambiguous = false;
                let mut key_resolved = false;
                let mut skipped_higher_votes = 0usize;
                for generation in gens.into_iter().rev() {
                    if max_wm >= generation {
                        choice = None;
                        ambiguous = false;
                        break;
                    }
                    let top: Vec<&XlMeta> = metas
                        .iter()
                        .filter(|meta| meta.generation == generation)
                        .collect();
                    let eff_read = top[0].effective_data_shards(&self.topology);
                    let eff_write = top[0].effective_write_quorum(&self.topology);
                    let votes = top.len();
                    let max_possible = votes + skipped_higher_votes + key_unreachable;
                    if max_possible < eff_write {
                        skipped_higher_votes += votes;
                        continue;
                    }
                    if key_healthy_responded < eff_read {
                        ambiguous = true;
                        break;
                    }
                    if top[0].is_delete_marker {
                        if votes + skipped_higher_votes >= eff_write {
                            key_resolved = true;
                            choice = None;
                            break;
                        }
                        ambiguous = true;
                        break;
                    }
                    if votes + skipped_higher_votes >= eff_write
                        || (votes + skipped_higher_votes + key_corrupt >= eff_write
                            && votes >= eff_read)
                    {
                        key_resolved = true;
                        choice = Some(top[0]);
                        break;
                    }
                    ambiguous = true;
                    break;
                }
                if !ambiguous && !key_resolved && key_healthy_responded < self.topology.read_quorum
                {
                    ambiguous = true;
                }
                if ambiguous {
                    return Err(StoreError::ReadQuorumNotMet {
                        healthy: key_healthy_responded,
                        required: self.topology.read_quorum,
                    });
                }
                if let Some(meta) = choice {
                    let item_key = folded_listing_prefix(&key, &req.prefix, &req.delimiter)
                        .unwrap_or(&key)
                        .to_string();
                    distinct_items.insert(item_key);
                    live.push(ListedObject {
                        key,
                        generation: meta.generation,
                        version_id: meta.version_id.clone(),
                        payload_sha256: meta.payload_sha256.clone(),
                    });
                }
            }

            if distinct_items.len() >= target_items {
                break;
            }
            match min_truncated_last_key {
                Some(frontier) => {
                    key_after = Some(frontier);
                }
                None => break,
            }
        }
        Ok(fold_and_paginate_entries(&live, scanned_entries, req))
    }

    /// Create an SSE-C and/or Checksum-enforced multipart upload session.
    pub fn create_multipart_ssec(
        &mut self,
        bucket: &str,
        key: &str,
        ssec: Option<&SsecCustomerKey>,
        checksum_algo: ChecksumAlgorithm,
    ) -> Result<String, StoreError> {
        let ssec_key_md5 = match ssec {
            Some(k) => {
                k.validate()?;
                Some(k.key_md5.clone())
            }
            None => None,
        };
        let upload_id = self.rng.gen_uuid_v4().to_string();
        let data_dir = self.rng.gen_uuid_v4().to_string();
        self.multipart_sessions.insert(
            upload_id.clone(),
            MultipartSession {
                bucket: bucket.to_string(),
                key: key.to_string(),
                data_dir,
                require_sha256: checksum_algo == ChecksumAlgorithm::Sha256,
                ssec_key_md5,
                checksum_algo,
                parts: BTreeMap::new(),
            },
        );
        Ok(upload_id)
    }

    /// Upload an SSE-C encrypted and/or checksummed multipart part.
    pub async fn upload_part_ssec(
        &mut self,
        via_node: &str,
        upload_id: &str,
        part_number: u32,
        plaintext: &[u8],
        ssec: Option<&SsecCustomerKey>,
        provided_checksum_hex: Option<&str>,
    ) -> Result<(), StoreError> {
        let sess = self
            .multipart_sessions
            .get(upload_id)
            .cloned()
            .ok_or_else(|| StoreError::UploadNotFound(upload_id.to_string()))?;

        let stored_bytes = if let Some(expected_md5) = &sess.ssec_key_md5 {
            let key = ssec.ok_or_else(|| {
                StoreError::SsecInvalid("SSE-C customer key required for UploadPart".to_string())
            })?;
            key.validate()?;
            if &key.key_md5 != expected_md5 {
                return Err(StoreError::SsecInvalid(
                    "SSE-C customer key MD5 does not match CreateMultipartUpload".to_string(),
                ));
            }
            ssec_xor_transform(&key.key, upload_id, part_number, plaintext)
        } else {
            plaintext.to_vec()
        };

        let computed_checksum = match sess.checksum_algo {
            ChecksumAlgorithm::None => String::new(),
            ChecksumAlgorithm::Crc32 => {
                let c = crc32_hex(plaintext);
                if let Some(expected) = provided_checksum_hex
                    && expected != c
                {
                    return Err(StoreError::PartChecksumMismatch);
                }
                c
            }
            ChecksumAlgorithm::Sha256 => {
                let s = sha256_hex(plaintext);
                let Some(expected) = provided_checksum_hex else {
                    return Err(StoreError::PartChecksumRequired);
                };
                if expected != s {
                    return Err(StoreError::PartChecksumMismatch);
                }
                s
            }
        };

        let shards = encode(
            &stored_bytes,
            self.topology.data_shards,
            self.topology.parity_shards,
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        let part = MultipartPart {
            attempt_id: self.rng.gen_uuid_v4().to_string(),
            etag: sha256_hex(&stored_bytes),
            original_len: stored_bytes.len(),
            plain_len: plaintext.len(),
            part_checksum: computed_checksum,
        };

        let mut acked = 0usize;
        for (node_id, drive_idx, global_idx) in self.drive_slots() {
            let shard = &shards[global_idx];
            let req = StagePartReq {
                drive_idx,
                upload_id: upload_id.to_string(),
                data_dir: sess.data_dir.clone(),
                part_number,
                attempt_id: part.attempt_id.clone(),
                part_etag: part.etag.clone(),
                shard_sha256: shard.sha256_hex.clone(),
                shard_bytes: shard.bytes.clone(),
                original_len: part.plain_len,
            };
            let payload = serde_json::to_vec(&req).expect("serialize StagePartReq");
            if self
                .network
                .call(
                    via_node,
                    &node_id,
                    RpcFrame::new(METHOD_DISK_STAGE_PART, payload),
                )
                .await
                .is_ok()
            {
                acked += 1;
            }
        }
        if acked < self.topology.write_quorum {
            self.cleanup_multipart_part(
                via_node,
                upload_id,
                &sess.data_dir,
                part_number,
                &part.attempt_id,
            )
            .await;
            return Err(StoreError::WriteQuorumNotMet {
                acked,
                required: self.topology.write_quorum,
            });
        }
        let previous = self
            .multipart_sessions
            .get_mut(upload_id)
            .expect("upload session present")
            .parts
            .insert(part_number, part);
        if let Some(previous) = previous {
            self.cleanup_multipart_part(
                via_node,
                upload_id,
                &sess.data_dir,
                part_number,
                &previous.attempt_id,
            )
            .await;
        }
        Ok(())
    }

    /// Complete an SSE-C / Checksum multipart upload.
    ///
    /// Enforces the AWS S3 rule: when an upload uses **both** SSE-C and an additional checksum
    /// (`CRC32` / `SHA256`), `CompleteMultipartUpload` without the customer key returns
    /// `Err(StoreError::InvalidRequest)` (`HTTP 400`).
    pub async fn complete_multipart_ssec(
        &mut self,
        via_node: &str,
        upload_id: &str,
        ssec: Option<&SsecCustomerKey>,
    ) -> Result<PutResult, StoreError> {
        let sess = self
            .multipart_sessions
            .get(upload_id)
            .cloned()
            .ok_or_else(|| StoreError::UploadNotFound(upload_id.to_string()))?;

        if let Some(expected_md5) = &sess.ssec_key_md5 {
            if sess.checksum_algo != ChecksumAlgorithm::None && ssec.is_none() {
                return Err(StoreError::InvalidRequest(
                    "SSE-C multipart uploads with additional checksums require the customer key for completion.".to_string(),
                ));
            }
            if let Some(key) = ssec {
                key.validate()?;
                if &key.key_md5 != expected_md5 {
                    return Err(StoreError::SsecInvalid(
                        "SSE-C customer key MD5 mismatch on CompleteMultipartUpload".to_string(),
                    ));
                }
            }
        }

        let mut assembled = Vec::new();
        let mut segments = Vec::with_capacity(sess.parts.len());
        let mut composite_hasher = Sha256::new();
        let mut offset = 0usize;
        for (&part_number, part) in &sess.parts {
            let mut shards = Vec::new();
            for (node_id, drive_idx, global_idx) in self.drive_slots() {
                let req = ReadPartReq {
                    drive_idx,
                    upload_id: upload_id.to_string(),
                    data_dir: sess.data_dir.clone(),
                    part_number,
                    attempt_id: part.attempt_id.clone(),
                };
                let payload = serde_json::to_vec(&req).expect("serialize ReadPartReq");
                let Ok(frame) = self
                    .network
                    .call(
                        via_node,
                        &node_id,
                        RpcFrame::new(METHOD_DISK_READ_PART, payload),
                    )
                    .await
                else {
                    continue;
                };
                let Ok(resp) = serde_json::from_slice::<ReadPartResp>(&frame.payload) else {
                    continue;
                };
                if resp.part_etag == part.etag && sha256_hex(&resp.shard_bytes) == resp.shard_sha256
                {
                    shards.push((global_idx, resp.shard_bytes));
                }
            }
            if shards.len() < self.topology.data_shards {
                return Err(StoreError::ReadQuorumNotMet {
                    healthy: shards.len(),
                    required: self.topology.data_shards,
                });
            }
            let part_bytes = reconstruct(
                &shards,
                self.topology.data_shards,
                self.topology.parity_shards,
                part.original_len,
            )
            .map_err(|e| StoreError::Internal(e.to_string()))?;
            if sha256_hex(&part_bytes) != part.etag {
                return Err(StoreError::Internal(format!(
                    "reconstructed payload digest mismatch for part {part_number}"
                )));
            }
            composite_hasher.update(part.part_checksum.as_bytes());
            segments.push(SsecPartSegment {
                part_number,
                offset,
                len: part.plain_len,
                part_checksum: part.part_checksum.clone(),
            });
            offset += part_bytes.len();
            assembled.extend_from_slice(&part_bytes);
        }

        let res = self
            .commit_object_inner(
                via_node,
                &sess.bucket,
                &sess.key,
                &assembled,
                false,
                PutConditions::default(),
                true,
                None,
                None,
                None,
            )
            .await?;

        if let Some(key_md5) = sess.ssec_key_md5 {
            let composite = if sess.checksum_algo != ChecksumAlgorithm::None {
                Some(format!(
                    "{:x}-{}",
                    composite_hasher.finalize(),
                    segments.len()
                ))
            } else {
                None
            };
            self.ssec_objects
                .lock()
                .expect("ssec_objects poisoned")
                .insert(
                    (
                        sess.bucket.clone(),
                        sess.key.clone(),
                        res.version_id.clone(),
                    ),
                    SsecObjectManifest {
                        upload_id: upload_id.to_string(),
                        key_md5,
                        checksum_algo: sess.checksum_algo,
                        composite_checksum: composite,
                        segments,
                    },
                );
        }

        self.cleanup_multipart_parts(via_node, upload_id).await;
        self.multipart_sessions.remove(upload_id);
        Ok(res)
    }

    /// Range GET across an SSE-C encrypted (possibly multipart, cross-part seam) object.
    pub async fn get_object_range_ssec(
        &self,
        via_node: &str,
        bucket: &str,
        key: &str,
        spec: &RangeSpec,
        ssec: Option<&SsecCustomerKey>,
    ) -> Result<RangeGet, StoreError> {
        let got = self.get_object(via_node, bucket, key).await?;
        let manifest = self
            .ssec_objects
            .lock()
            .expect("ssec_objects poisoned")
            .get(&(bucket.to_string(), key.to_string(), got.version_id.clone()))
            .cloned();

        let plaintext = if let Some(manifest) = manifest {
            let cust_key = ssec.ok_or_else(|| {
                StoreError::SsecInvalid("SSE-C customer key required to decrypt object".to_string())
            })?;
            cust_key.validate()?;
            if cust_key.key_md5 != manifest.key_md5 {
                return Err(StoreError::SsecInvalid(
                    "SSE-C customer key MD5 mismatch on GET".to_string(),
                ));
            }
            let _ = (&manifest.checksum_algo, &manifest.composite_checksum);
            let mut plain = Vec::with_capacity(got.payload.len());
            for seg in &manifest.segments {
                let slice = &got.payload[seg.offset..seg.offset + seg.len];
                let dec =
                    ssec_xor_transform(&cust_key.key, &manifest.upload_id, seg.part_number, slice);
                plain.extend_from_slice(&dec);
            }
            plain
        } else {
            got.payload
        };

        let resolved = spec.resolve(plaintext.len() as u64).map_err(|e| match e {
            RangeError::NotSatisfiable => StoreError::RangeNotSatisfiable,
            RangeError::InvalidSyntax(msg) => StoreError::InvalidRequest(msg),
            RangeError::Overflow => StoreError::InvalidRequest("range overflow".to_string()),
        })?;
        let start = usize::try_from(resolved.start)
            .map_err(|_| StoreError::InvalidRequest("range start overflow".to_string()))?;
        let end = usize::try_from(resolved.end_inclusive)
            .map_err(|_| StoreError::InvalidRequest("range end overflow".to_string()))?;
        Ok(RangeGet {
            status: 206,
            body: plaintext[start..=end].to_vec(),
            total_len: plaintext.len(),
        })
    }
}

/// Persisted global compression counters (`BUG-NEW-2` model).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompressionTotalInfo {
    pub original_bytes_total: u64,
    pub compressed_bytes_total: u64,
    pub compression_operations_total: u64,
}

impl CompressionTotalInfo {
    pub fn is_zero(&self) -> bool {
        self.original_bytes_total == 0
            && self.compressed_bytes_total == 0
            && self.compression_operations_total == 0
    }

    pub fn add_assign(&mut self, other: &Self) {
        self.original_bytes_total = self
            .original_bytes_total
            .saturating_add(other.original_bytes_total);
        self.compressed_bytes_total = self
            .compressed_bytes_total
            .saturating_add(other.compressed_bytes_total);
        self.compression_operations_total = self
            .compression_operations_total
            .saturating_add(other.compression_operations_total);
    }
}

/// Execution mode for [`SimCompressionCluster`] (`BUG-NEW-2` fixed vs legacy pre-fix control).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompressionPersistMode {
    /// Pre-fix `01f521e0` behavior: unconditional shutdown flush even when clean,
    /// global snapshot overwrite (lost updates), and `||` debounce.
    LegacyBuggyOverwrite,
    /// Fixed behavior: `dirty` zero-IO shutdown fast-exit, atomic `pending_delta` CAS merge
    /// with rollback on failure, `&&` debounce, and single-flight `AtomicBool` guard.
    FixedDeltaCas,
}

/// Observability & lock-storm counters produced by [`SimCompressionCluster`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CompressionClusterMetrics {
    pub lock_acquire_attempts: u64,
    pub lock_timeouts_or_quorum_errors: u64,
    pub backend_reads: u64,
    pub backend_writes: u64,
    pub skipped_clean_shutdowns: u64,
    pub skipped_single_flight: u64,
    pub rollbacks_on_io_failure: u64,
}

/// RAII single-flight guard ensuring [`SimCompressionTracker::in_flight`] is reset
/// to `false` on completion, error, or cancellation drop.
#[derive(Debug)]
pub struct CompressionFlushGuard {
    in_flight: Arc<AtomicBool>,
}

impl Drop for CompressionFlushGuard {
    fn drop(&mut self) {
        self.in_flight.store(false, Ordering::Release);
    }
}

struct DeltaRollbackGuard<'a> {
    tracker_cell: &'a Arc<Mutex<SimCompressionTracker>>,
    delta: CompressionTotalInfo,
    armed: bool,
}

impl Drop for DeltaRollbackGuard<'_> {
    fn drop(&mut self) {
        if self.armed
            && let Ok(mut tracker) = self.tracker_cell.lock()
        {
            tracker.pending_delta.add_assign(&self.delta);
            tracker.dirty = true;
        }
    }
}

/// Per-node compression telemetry state modeling `CompressionTotalState` (`BUG-NEW-2`).
#[derive(Clone, Debug)]
pub struct SimCompressionTracker {
    pub node_id: String,
    pub inited: bool,
    pub dirty: bool,
    pub ops_since_persist: u64,
    pub last_persist_ms: u64,
    pub pending_delta: CompressionTotalInfo,
    pub persisted_view: CompressionTotalInfo,
    pub in_flight: Arc<AtomicBool>,
}

impl SimCompressionTracker {
    pub fn new(
        node_id: impl Into<String>,
        initial_backend: CompressionTotalInfo,
        now_ms: u64,
    ) -> Self {
        Self {
            node_id: node_id.into(),
            inited: true,
            dirty: false,
            ops_since_persist: 0,
            last_persist_ms: now_ms,
            pending_delta: CompressionTotalInfo::default(),
            persisted_view: initial_backend,
            in_flight: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Acquire an RAII single-flight guard if no flush is currently active on this node.
    pub fn try_acquire_in_flight(&self) -> Option<CompressionFlushGuard> {
        self.in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| CompressionFlushGuard {
                in_flight: Arc::clone(&self.in_flight),
            })
    }

    /// Record a compression operation in node-local memory.
    ///
    /// Returns `true` if the debounce guard triggers a background persist flush.
    /// Note: callers dispatching an async flush should acquire [`Self::try_acquire_in_flight`]
    /// so `in_flight` is always cleared via [`CompressionFlushGuard::drop`].
    pub fn record_compression(
        &mut self,
        original_bytes: u64,
        compressed_bytes: u64,
        now_ms: u64,
        batch_size: u64,
        min_interval_ms: u64,
        mode: CompressionPersistMode,
    ) -> bool {
        if !self.inited {
            return false;
        }
        self.pending_delta.original_bytes_total = self
            .pending_delta
            .original_bytes_total
            .saturating_add(original_bytes);
        self.pending_delta.compressed_bytes_total = self
            .pending_delta
            .compressed_bytes_total
            .saturating_add(compressed_bytes);
        self.pending_delta.compression_operations_total = self
            .pending_delta
            .compression_operations_total
            .saturating_add(1);
        self.dirty = true;
        self.ops_since_persist = self.ops_since_persist.saturating_add(1);

        let elapsed = now_ms.saturating_sub(self.last_persist_ms);
        let should_flush = match mode {
            CompressionPersistMode::LegacyBuggyOverwrite => {
                self.ops_since_persist >= batch_size || elapsed >= min_interval_ms
            }
            CompressionPersistMode::FixedDeltaCas => {
                self.ops_since_persist > 0
                    && self.ops_since_persist >= batch_size
                    && elapsed >= min_interval_ms
            }
        };
        if !should_flush {
            return false;
        }
        if mode == CompressionPersistMode::FixedDeltaCas && self.in_flight.load(Ordering::Acquire) {
            return false;
        }
        self.ops_since_persist = 0;
        self.last_persist_ms = now_ms;
        true
    }
}

/// Multi-node cluster coordinator modeling `.rustfs.sys/buckets/.compression.json`
/// shutdown lock contention and cross-node atomic delta CAS merging (`BUG-NEW-2`).
#[derive(Clone, Debug)]
pub struct SimCompressionCluster {
    pub mode: CompressionPersistMode,
    pub batch_size: u64,
    pub min_interval_ms: u64,
    pub nodes: BTreeMap<String, Arc<Mutex<SimCompressionTracker>>>,
    pub backend_total: Arc<Mutex<CompressionTotalInfo>>,
    pub metrics: Arc<Mutex<CompressionClusterMetrics>>,
    backend_lock: Arc<tokio::sync::Mutex<()>>,
    inject_io_failure: Arc<AtomicBool>,
}

impl SimCompressionCluster {
    pub fn new(node_ids: &[String], mode: CompressionPersistMode) -> Self {
        let initial = CompressionTotalInfo::default();
        let nodes = node_ids
            .iter()
            .map(|id| {
                (
                    id.clone(),
                    Arc::new(Mutex::new(SimCompressionTracker::new(
                        id.clone(),
                        initial,
                        0,
                    ))),
                )
            })
            .collect();
        Self {
            mode,
            batch_size: 100,
            min_interval_ms: 30_000,
            nodes,
            backend_total: Arc::new(Mutex::new(initial)),
            metrics: Arc::new(Mutex::new(CompressionClusterMetrics::default())),
            backend_lock: Arc::new(tokio::sync::Mutex::new(())),
            inject_io_failure: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn set_inject_io_failure(&self, fail: bool) {
        self.inject_io_failure.store(fail, Ordering::Release);
    }

    pub fn node_snapshot(&self, node_id: &str) -> SimCompressionTracker {
        self.nodes
            .get(node_id)
            .expect("unknown compression node")
            .lock()
            .expect("compression tracker poisoned")
            .clone()
    }

    pub fn is_node_dirty(&self, node_id: &str) -> bool {
        self.node_snapshot(node_id).dirty
    }

    pub fn is_node_in_flight(&self, node_id: &str) -> bool {
        self.nodes
            .get(node_id)
            .expect("unknown compression node")
            .lock()
            .expect("compression tracker poisoned")
            .in_flight
            .load(Ordering::Acquire)
    }

    pub fn record_on_node(
        &self,
        node_id: &str,
        original_bytes: u64,
        compressed_bytes: u64,
        now_ms: u64,
    ) -> bool {
        let tracker_cell = self.nodes.get(node_id).expect("unknown compression node");
        let mut tracker = tracker_cell.lock().expect("compression tracker poisoned");
        let was_in_flight = self.mode == CompressionPersistMode::FixedDeltaCas
            && tracker.in_flight.load(Ordering::Acquire);
        let elapsed = now_ms.saturating_sub(tracker.last_persist_ms);
        let would_debounce_fire = self.mode == CompressionPersistMode::FixedDeltaCas
            && tracker.inited
            && tracker.ops_since_persist.saturating_add(1) >= self.batch_size
            && elapsed >= self.min_interval_ms;
        let should_flush = tracker.record_compression(
            original_bytes,
            compressed_bytes,
            now_ms,
            self.batch_size,
            self.min_interval_ms,
            self.mode,
        );
        if !should_flush && was_in_flight && would_debounce_fire {
            self.metrics
                .lock()
                .expect("metrics poisoned")
                .skipped_single_flight += 1;
        }
        should_flush
    }

    /// Execute a background single-flight flush for `node_id` (`FixedDeltaCas` / `LegacyBuggyOverwrite`).
    ///
    /// In `FixedDeltaCas`, acquires [`CompressionFlushGuard`] so `in_flight` resets to `false` on
    /// completion, error, or cancellation drop, and rolls back `pending_delta` if I/O fails or cancels.
    pub async fn flush_node_background(&self, node_id: &str) -> Result<(), StoreError> {
        let tracker_cell = self.nodes.get(node_id).expect("unknown compression node");
        let in_flight_guard = {
            let tracker = tracker_cell.lock().expect("compression tracker poisoned");
            if !tracker.inited {
                return Ok(());
            }
            if self.mode == CompressionPersistMode::FixedDeltaCas {
                match tracker.try_acquire_in_flight() {
                    Some(g) => Some(g),
                    None => {
                        self.metrics
                            .lock()
                            .expect("metrics poisoned")
                            .skipped_single_flight += 1;
                        return Ok(());
                    }
                }
            } else {
                None
            }
        };
        let res = self.persist_node_inner(tracker_cell, false).await;
        drop(in_flight_guard);
        res
    }

    /// Execute `store_compression_total_in_backend` for a single node during shutdown.
    pub async fn shutdown_flush_node(&self, node_id: &str) -> Result<(), StoreError> {
        let tracker_cell = self.nodes.get(node_id).expect("unknown compression node");
        if self.mode == CompressionPersistMode::FixedDeltaCas {
            loop {
                // Always acquire single-flight ownership BEFORE checking `dirty`/`pending_delta`
                // so shutdown never returns early while an in-flight `flush_node_background` has
                // cleared `dirty`/`pending_delta` prior to persisting (or may still roll back on
                // I/O failure or cancellation).
                let guard_opt = {
                    let tracker = tracker_cell.lock().expect("compression tracker poisoned");
                    if !tracker.inited {
                        return Ok(());
                    }
                    tracker.try_acquire_in_flight()
                };
                let Some(in_flight_guard) = guard_opt else {
                    tokio::task::yield_now().await;
                    continue;
                };
                let (inited, is_clean) = {
                    let tracker = tracker_cell.lock().expect("compression tracker poisoned");
                    (
                        tracker.inited,
                        !tracker.dirty || tracker.pending_delta.is_zero(),
                    )
                };
                if !inited {
                    drop(in_flight_guard);
                    return Ok(());
                }
                if is_clean {
                    self.metrics
                        .lock()
                        .expect("metrics poisoned")
                        .skipped_clean_shutdowns += 1;
                    drop(in_flight_guard);
                    return Ok(());
                }
                let res = self.persist_node_inner(tracker_cell, true).await;
                drop(in_flight_guard);
                return res;
            }
        } else {
            self.persist_node_inner(tracker_cell, true).await
        }
    }

    async fn persist_node_inner(
        &self,
        tracker_cell: &Arc<Mutex<SimCompressionTracker>>,
        is_shutdown: bool,
    ) -> Result<(), StoreError> {
        const LEGACY_LOCK_WAIT_YIELDS: usize = 5;
        const LEGACY_LOCK_HOLD_YIELDS: usize = 3;

        let (delta, legacy_snapshot) = {
            let mut tracker = tracker_cell.lock().expect("compression tracker poisoned");
            if !tracker.inited {
                return Ok(());
            }
            let delta = tracker.pending_delta;
            let mut snap = tracker.persisted_view;
            snap.add_assign(&delta);
            if self.mode == CompressionPersistMode::FixedDeltaCas {
                if !tracker.dirty || delta.is_zero() {
                    if is_shutdown {
                        self.metrics
                            .lock()
                            .expect("metrics poisoned")
                            .skipped_clean_shutdowns += 1;
                    }
                    return Ok(());
                }
                tracker.pending_delta = CompressionTotalInfo::default();
                tracker.dirty = false;
                tracker.ops_since_persist = 0;
            }
            (delta, snap)
        };

        let mut rollback_guard = if self.mode == CompressionPersistMode::FixedDeltaCas {
            Some(DeltaRollbackGuard {
                tracker_cell,
                delta,
                armed: true,
            })
        } else {
            None
        };

        self.metrics
            .lock()
            .expect("metrics poisoned")
            .lock_acquire_attempts += 1;

        match self.mode {
            CompressionPersistMode::LegacyBuggyOverwrite => {
                // Model real distributed lock contention across concurrent shutdown peers:
                // contenders spin/yield up to `LEGACY_LOCK_WAIT_YIELDS` while an active holder
                // performs slow RMW I/O (`LEGACY_LOCK_HOLD_YIELDS`).
                let mut acquired = None;
                for attempt in 0..=LEGACY_LOCK_WAIT_YIELDS {
                    if let Ok(guard) = self.backend_lock.try_lock() {
                        acquired = Some(guard);
                        break;
                    }
                    if attempt < LEGACY_LOCK_WAIT_YIELDS {
                        tokio::task::yield_now().await;
                    }
                }
                let Some(_guard) = acquired else {
                    self.metrics
                        .lock()
                        .expect("metrics poisoned")
                        .lock_timeouts_or_quorum_errors += 1;
                    return Err(StoreError::LockUnavailable(
                        "Namespace lock timeout acquiring .rustfs.sys/buckets/.compression.json@latest"
                            .to_string(),
                    ));
                };
                for _ in 0..LEGACY_LOCK_HOLD_YIELDS {
                    tokio::task::yield_now().await;
                }
                if self.inject_io_failure.load(Ordering::Acquire) {
                    return Err(StoreError::Internal(
                        "injected backend write failure on .compression.json".to_string(),
                    ));
                }
                let mut backend = self.backend_total.lock().expect("backend_total poisoned");
                let mut m = self.metrics.lock().expect("metrics poisoned");
                m.backend_reads += 1;
                m.backend_writes += 1;
                *backend = legacy_snapshot;
                let mut tracker = tracker_cell.lock().expect("compression tracker poisoned");
                tracker.persisted_view = legacy_snapshot;
                tracker.pending_delta = CompressionTotalInfo::default();
                tracker.dirty = false;
                Ok(())
            }
            CompressionPersistMode::FixedDeltaCas => {
                let _guard = self.backend_lock.lock().await;
                tokio::task::yield_now().await;
                if self.inject_io_failure.load(Ordering::Acquire) {
                    self.metrics
                        .lock()
                        .expect("metrics poisoned")
                        .rollbacks_on_io_failure += 1;
                    return Err(StoreError::Internal(
                        "injected backend write failure on .compression.json".to_string(),
                    ));
                }
                let mut backend = self.backend_total.lock().expect("backend_total poisoned");
                let mut m = self.metrics.lock().expect("metrics poisoned");
                m.backend_reads += 1;
                m.backend_writes += 1;
                backend.add_assign(&delta);
                let new_total = *backend;
                let mut tracker = tracker_cell.lock().expect("compression tracker poisoned");
                tracker.persisted_view = new_total;
                if let Some(ref mut g) = rollback_guard {
                    g.armed = false;
                }
                Ok(())
            }
        }
    }

    /// Simultaneously flush all nodes in the cluster during graceful shutdown via concurrent tasks.
    pub async fn shutdown_all_simultaneous(&self) -> Vec<(String, Result<(), StoreError>)> {
        let node_ids: Vec<String> = self.nodes.keys().cloned().collect();
        let mut join_set = tokio::task::JoinSet::new();
        for id in node_ids {
            let cluster = self.clone();
            join_set.spawn(async move {
                let res = cluster.shutdown_flush_node(&id).await;
                (id, res)
            });
        }
        let mut results = Vec::with_capacity(self.nodes.len());
        while let Some(Ok(item)) = join_set.join_next().await {
            results.push(item);
        }
        results.sort_by(|a, b| a.0.cmp(&b.0));
        results
    }

    pub fn backend_total(&self) -> CompressionTotalInfo {
        *self.backend_total.lock().expect("backend_total poisoned")
    }

    pub fn metrics(&self) -> CompressionClusterMetrics {
        self.metrics.lock().expect("metrics poisoned").clone()
    }
}

pub(crate) async fn run_degraded_empty_list_parts_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut crate::oracle::ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let outcome = execute_issue_10678_matrix(topology, seed, Some(probes.clone())).await;
    probes.always(
        "degraded_empty_list_parts.xl_meta_quorum_enforced",
        outcome.xl_meta_quorum_ok,
        json!({"topology": topology.name}),
    );
    probes.always(
        "degraded_empty_list_parts.degraded_empty_and_part_lifecycle",
        outcome.degraded_lifecycle_ok,
        json!({"topology": topology.name}),
    );
    probes.always(
        "degraded_empty_list_parts.all_online_reduced_vs_strict",
        outcome.all_online_reduced_ok,
        json!({"topology": topology.name}),
    );
    probes.always(
        "degraded_empty_list_parts.ambiguous_artifacts_and_trailing_slash_fail_closed",
        outcome.ambiguous_artifacts_ok,
        json!({"topology": topology.name}),
    );
    probes.always(
        "degraded_empty_list_parts.minority_attempts_and_error_reduction_fail_closed",
        outcome.minority_and_error_reduction_ok,
        json!({"topology": topology.name}),
    );
    probes.always(
        "degraded_empty_list_parts.subquorum_crash_fails_closed",
        outcome.subquorum_crash_ok,
        json!({"topology": topology.name}),
    );
    probes.always(
        "degraded_empty_list_parts.partition_crash_reboot_and_negative_controls",
        outcome.partition_crash_and_neg_ctrl_ok,
        json!({"topology": topology.name}),
    );
    for violation in outcome.violations {
        oracle.record_violation("degraded_empty_list_parts", topology.name, violation);
    }
    trace.push(format!(
        "degraded_empty_list_parts:topology={}:drives={}:xl_meta={}:lifecycle={}:all_online={}:ambig={}:minority_err={}:subquorum={}:part_crash_neg={}",
        topology.name,
        topology.total_drives,
        outcome.xl_meta_quorum_ok,
        outcome.degraded_lifecycle_ok,
        outcome.all_online_reduced_ok,
        outcome.ambiguous_artifacts_ok,
        outcome.minority_and_error_reduction_ok,
        outcome.subquorum_crash_ok,
        outcome.partition_crash_and_neg_ctrl_ok,
    ));
    outcome.ops
}

struct Issue10678Outcome {
    ops: u64,
    xl_meta_quorum_ok: bool,
    degraded_lifecycle_ok: bool,
    all_online_reduced_ok: bool,
    ambiguous_artifacts_ok: bool,
    minority_and_error_reduction_ok: bool,
    subquorum_crash_ok: bool,
    partition_crash_and_neg_ctrl_ok: bool,
    violations: Vec<String>,
}

async fn read_upload_meta_from_disk(cluster: &SimCluster, upload_id: &str) -> MultipartUploadMeta {
    let meta_path = format!("{}/xl.meta", multipart_upload_dir(upload_id));
    for (node_id, drive_idx, _) in cluster.drive_slots() {
        if let Ok(raw) = cluster.nodes[&node_id].disks[drive_idx]
            .read_file(&meta_path)
            .await
            && let Ok(meta) = serde_json::from_slice::<MultipartUploadMeta>(&raw)
        {
            return meta;
        }
    }
    panic!("missing xl.meta for upload {upload_id}");
}

async fn read_upload_data_dir_from_disk(cluster: &SimCluster, upload_id: &str) -> String {
    read_upload_meta_from_disk(cluster, upload_id)
        .await
        .data_dir
}

fn count_list_parts_rpcs(cluster: &SimCluster) -> usize {
    cluster
        .network
        .trace_snapshot()
        .into_iter()
        .filter(|ev| ev.method == METHOD_DISK_LIST_PARTS)
        .count()
}

fn is_503_read_quorum(res: &Result<Vec<ListedPartInfo>, StoreError>) -> bool {
    matches!(res, Err(StoreError::ReadQuorumNotMet { .. }))
        && res.as_ref().unwrap_err().http_status() == 503
}

/// Unpatched mutant 1: `BTreeMap::into_iter().max_by_key` tie-breaker silently picks
/// the lexicographically largest `data_dir` on an `8 vs 8` split-brain `xl.meta` tie.
fn mutant_lexicographic_split_brain_data_dir(
    counts: &BTreeMap<String, usize>,
    meta_read_quorum: usize,
) -> Option<String> {
    counts
        .iter()
        .max_by_key(|(_, count)| **count)
        .filter(|(_, count)| **count >= meta_read_quorum)
        .map(|(dir, _)| dir.clone())
}

/// Unpatched mutant 2: directory artifact check that ignores hidden `.part*`
/// transaction directories returned with trailing `/` by `list_dir`.
fn mutant_ignores_hidden_txn_directory_artifact(entries: &[String]) -> bool {
    entries.iter().any(|entry| entry.starts_with("part."))
}

async fn verify_4x4_split_brain_and_not_found_quorum(
    seed: u64,
    shared_probes: Option<ProbeRegistry>,
) -> (bool, Vec<String>) {
    let mut violations = Vec::new();
    let mut check = |cond: bool, msg: String| {
        if !cond {
            violations.push(msg);
        }
    };

    let t4x4 = crate::topology::TopologyKind::FourByFour.spec();
    let mut cl = SimCluster::new_with_config(
        t4x4,
        seed ^ 0x4408_4408,
        ClusterSimConfig {
            auto_advance_clock: true,
            disk_perf: None,
            buggify_prob: 0.0,
        },
    );
    if let Some(ref p) = shared_probes {
        cl.probes = p.clone();
    }

    // (a) `8 vs 8` split-brain `data_dir` tie on `4x4` (`meta_read_quorum = 8`):
    //     Unpatched `max_by_key` mutant accepts the tie; production-aligned Phase 1
    //     MUST fail closed with 503 (`ReadQuorumNotMet`). Healing 1 drive to `9 vs 7`
    //     restores a unique winner and returns `Ok([])`.
    let split_uid = cl
        .create_multipart_upload("n1", "harbor", "blobs/split-brain-8v8")
        .await
        .expect("4x4 split-brain create_multipart_upload");
    let base_meta = read_upload_meta_from_disk(&cl, &split_uid).await;
    let meta_path = format!("{}/xl.meta", multipart_upload_dir(&split_uid));
    let dir_a = "00000000-0000-4000-8000-00000000000a".to_string();
    let dir_b = "ffffffff-ffff-4fff-8fff-fffffffffffb".to_string();
    let slots = cl.drive_slots();
    for (idx, (node_id, drive_idx, _)) in slots.iter().enumerate() {
        let mut m = base_meta.clone();
        m.data_dir = if idx < 8 {
            dir_a.clone()
        } else {
            dir_b.clone()
        };
        let bytes = Bytes::from(serde_json::to_vec(&m).unwrap());
        cl.nodes[node_id].disks[*drive_idx]
            .write_file(&meta_path, bytes)
            .await
            .unwrap();
        cl.nodes[node_id].disks[*drive_idx]
            .fsync_file(&meta_path)
            .await
            .unwrap();
    }
    let split_counts = BTreeMap::from([(dir_a.clone(), 8usize), (dir_b.clone(), 8usize)]);
    let mutant_accepts_tie = mutant_lexicographic_split_brain_data_dir(&split_counts, 8).is_some();
    let split_res = cl.list_parts("n1", &split_uid).await;
    check(
        mutant_accepts_tie && is_503_read_quorum(&split_res),
        format!(
            "4x4 8-vs-8 split-brain data_dir must fail closed with 503 (mutant={mutant_accepts_tie}): {split_res:?}"
        ),
    );

    // Break the tie to `9 vs 7` -> unique winner at `>= 8` succeeds.
    {
        let (n8, d8, _) = &slots[8];
        let mut m = base_meta.clone();
        m.data_dir = dir_a;
        cl.nodes[n8].disks[*d8]
            .write_file(&meta_path, Bytes::from(serde_json::to_vec(&m).unwrap()))
            .await
            .unwrap();
        cl.nodes[n8].disks[*d8]
            .fsync_file(&meta_path)
            .await
            .unwrap();
    }
    let healed_split_res = cl.list_parts("n1", &split_uid).await;
    check(
        healed_split_res == Ok(Vec::new()),
        format!("4x4 9-vs-7 unique data_dir winner >= 8 must succeed: {healed_split_res:?}"),
    );

    // (b) `all_not_found_metadata` & `evaluate_object_quorum` boundaries on `4x4`:
    //     1) `12` absent + `4` present (`meta_absent >= write_quorum` while `meta_present > 0`) -> 503 (NOT 404!).
    //     2) `8` absent + `8` offline (`meta_present == 0 && meta_errors == 0 && meta_absent >= 1`) -> 404 `UploadNotFound`!
    //     3) `15` absent + `1` corrupt `xl.meta` (`meta_errors == 1`) -> 503 (NOT 404!).
    let boundary_uid = cl
        .create_multipart_upload("n1", "harbor", "blobs/not-found-boundaries")
        .await
        .expect("4x4 boundary create_multipart_upload");
    let boundary_meta_path = format!("{}/xl.meta", multipart_upload_dir(&boundary_uid));
    for (node_id, drive_idx, _) in slots.iter().take(12) {
        cl.nodes[node_id].disks[*drive_idx]
            .remove_file(&boundary_meta_path)
            .await
            .unwrap();
    }
    let minority_present_res = cl.list_parts("n1", &boundary_uid).await;
    check(
        is_503_read_quorum(&minority_present_res),
        format!(
            "12 absent + 4 present xl.meta on 4x4 must fail closed with 503 (not UploadNotFound): {minority_present_res:?}"
        ),
    );

    for (node_id, drive_idx, _) in slots.iter().skip(12) {
        cl.nodes[node_id].disks[*drive_idx]
            .remove_file(&boundary_meta_path)
            .await
            .unwrap();
    }
    for (node_id, drive_idx, _) in slots.iter().skip(8) {
        cl.set_drive_offline(node_id, *drive_idx, true);
    }
    let eight_absent_eight_offline = cl.list_parts("n1", &boundary_uid).await;
    check(
        matches!(
            eight_absent_eight_offline,
            Err(StoreError::UploadNotFound(_))
        ),
        format!(
            "8 absent + 8 offline xl.meta (all_not_found_metadata) must return UploadNotFound: {eight_absent_eight_offline:?}"
        ),
    );
    for (node_id, drive_idx, _) in slots.iter().skip(8) {
        cl.set_drive_offline(node_id, *drive_idx, false);
    }

    let (c_node, c_drive, _) = &slots[0];
    cl.nodes[c_node].disks[*c_drive]
        .write_file(&boundary_meta_path, Bytes::from_static(b"{corrupt-xl-meta"))
        .await
        .unwrap();
    let absent_plus_one_err = cl.list_parts("n1", &boundary_uid).await;
    check(
        is_503_read_quorum(&absent_plus_one_err),
        format!(
            "15 absent + 1 corrupt xl.meta must fail closed with 503 (not UploadNotFound): {absent_plus_one_err:?}"
        ),
    );

    (violations.is_empty(), violations)
}

async fn verify_network_partition_and_crash_reboot(
    topology: TopologySpec,
    seed: u64,
    shared_probes: Option<ProbeRegistry>,
) -> (bool, Vec<String>) {
    let mut violations = Vec::new();
    let mut check = |cond: bool, msg: String| {
        if !cond {
            violations.push(msg);
        }
    };

    // Use the active topology when multi-node (`nodes >= 3`), otherwise a `4x4`
    // multi-node cluster so `SimNetwork::partition` is always genuinely exercised.
    let part_topo = if topology.nodes >= 3 {
        topology
    } else {
        crate::topology::TopologyKind::FourByFour.spec()
    };
    let mut cl = SimCluster::new_with_config(
        part_topo,
        seed ^ 0x9A27_C8A5,
        ClusterSimConfig {
            auto_advance_clock: true,
            disk_perf: None,
            buggify_prob: 0.0,
        },
    );
    if let Some(ref p) = shared_probes {
        cl.probes = p.clone();
    }
    let node_ids = part_topo.node_ids();
    let isolated = node_ids.last().unwrap().clone();
    let majority: Vec<&str> = node_ids[..node_ids.len() - 1]
        .iter()
        .map(String::as_str)
        .collect();
    // 1. `SimNetwork::isolate_node`: partition 1 live node from the majority quorum.
    //    - `pre_part_uid` (created before partition): `isolated` holds `xl.meta` locally
    //      below `meta_read_quorum`, so `isolated` fails closed with 503 while `majority`
    //      proves empty `ListParts` (`Ok([])`) and `RequireAllDisks` fails closed with 503.
    //    - `post_part_uid` (created during partition): `isolated` has only local `Absent`
    //      plus partitioned peers (`all_not_found_metadata` -> `UploadNotFound`), while
    //      `majority` proves empty `ListParts` (`Ok([])`).
    let pre_part_uid = cl
        .create_multipart_upload(majority[0], "harbor", "blobs/net-pre-partition")
        .await
        .expect("create_multipart_upload before partition");
    cl.network.isolate_node(&isolated);
    let post_part_uid = cl
        .create_multipart_upload(majority[0], "harbor", "blobs/net-post-partition")
        .await
        .expect("create_multipart_upload across majority partition");
    let maj_pre_empty = cl.list_parts(majority[0], &pre_part_uid).await;
    let maj_post_empty = cl.list_parts(majority[0], &post_part_uid).await;
    let maj_strict = cl
        .list_parts_with_policy(
            majority[0],
            &post_part_uid,
            ListPartsAbsencePolicy::RequireAllDisks,
        )
        .await;
    let iso_pre_res = cl.list_parts(&isolated, &pre_part_uid).await;
    let iso_post_res = cl.list_parts(&isolated, &post_part_uid).await;
    check(
        maj_pre_empty == Ok(Vec::new())
            && maj_post_empty == Ok(Vec::new())
            && is_503_read_quorum(&maj_strict)
            && is_503_read_quorum(&iso_pre_res)
            && matches!(iso_post_res, Err(StoreError::UploadNotFound(_))),
        format!(
            "SimNetwork partition ListParts mismatch: maj_pre={maj_pre_empty:?}, maj_post={maj_post_empty:?}, maj_strict={maj_strict:?}, iso_pre={iso_pre_res:?}, iso_post={iso_post_res:?}"
        ),
    );
    cl.network.heal_all();

    // 2. `SimDiskIo::crash_and_reboot` (ALICE volatile page-cache drop):
    //    Plant an un-fsynced volatile `.part-txn-volatile/` directory entry on `majority[0]`
    //    drive 0, verify `RequireAllDisks` sees it before crash, then crash-and-reboot all drives:
    //    durable `xl.meta` survives while un-fsynced volatile directory entries disappear,
    //    and a durable fsynced `upload_part` survives a second `crash_and_reboot`.
    let crash_uid = cl
        .create_multipart_upload(majority[0], "harbor", "blobs/crash-reboot")
        .await
        .expect("create_multipart_upload before crash_and_reboot");
    let crash_data_dir = read_upload_data_dir_from_disk(&cl, &crash_uid).await;
    let crash_dir_path = multipart_data_dir(&crash_uid, &crash_data_dir);
    let volatile_txn = format!("{crash_dir_path}/.part-txn-volatile");
    cl.nodes[majority[0]].disks[0]
        .create_dir_all(&volatile_txn)
        .await
        .unwrap();
    let pre_crash_strict = cl
        .list_parts_with_policy(
            majority[0],
            &crash_uid,
            ListPartsAbsencePolicy::RequireAllDisks,
        )
        .await;
    for env in cl.nodes.values() {
        for disk in &env.disks {
            disk.crash_and_reboot();
        }
    }
    let post_crash_strict = cl
        .list_parts_with_policy(
            majority[0],
            &crash_uid,
            ListPartsAbsencePolicy::RequireAllDisks,
        )
        .await;
    let durable_payload = b"durable-part-survives-power-loss";
    cl.upload_part(majority[0], &crash_uid, 1, durable_payload)
        .await
        .expect("upload_part after first crash_and_reboot");
    for env in cl.nodes.values() {
        for disk in &env.disks {
            disk.crash_and_reboot();
        }
    }
    let post_part_crash = cl.list_parts(majority[1], &crash_uid).await;
    check(
        is_503_read_quorum(&pre_crash_strict)
            && post_crash_strict == Ok(Vec::new())
            && post_part_crash
                == Ok(vec![ListedPartInfo {
                    part_number: 1,
                    etag: sha256_hex(durable_payload),
                    size: durable_payload.len(),
                }]),
        format!(
            "SimDiskIo crash_and_reboot mismatch: pre_strict={pre_crash_strict:?}, post_strict={post_crash_strict:?}, post_part={post_part_crash:?}"
        ),
    );

    (violations.is_empty(), violations)
}

async fn execute_issue_10678_matrix(
    topology: TopologySpec,
    seed: u64,
    shared_probes: Option<ProbeRegistry>,
) -> Issue10678Outcome {
    let mut violations = Vec::new();
    let mut ops = 0u64;
    let (split_and_nf_ok, split_violations) =
        verify_4x4_split_brain_and_not_found_quorum(seed, shared_probes.clone()).await;
    violations.extend(split_violations);
    let (net_and_crash_ok, net_crash_violations) =
        verify_network_partition_and_crash_reboot(topology, seed, shared_probes.clone()).await;
    violations.extend(net_crash_violations);

    let mut check = |cond: bool, msg: String| {
        if !cond {
            violations.push(msg);
        }
    };

    // Direct unit parity + negative mutant control for `has_part_directory_artifact` trailing-slash handling.
    let slash_entries = vec![".part.1.rustfs-txn/".to_string()];
    let uuid_txn_entries = vec![".part-txn-deadbeef/".to_string()];
    let artifact_helper_ok = has_part_directory_artifact(&slash_entries)
        && has_part_directory_artifact(&uuid_txn_entries)
        && has_part_directory_artifact(&["part.1.attempt".to_string()])
        && !has_part_directory_artifact(&[])
        && !has_part_directory_artifact(&["/".to_string(), String::new()]);
    let artifact_neg_ctrl_ok = !mutant_ignores_hidden_txn_directory_artifact(&slash_entries)
        && !mutant_ignores_hidden_txn_directory_artifact(&uuid_txn_entries);
    check(
        artifact_helper_ok && artifact_neg_ctrl_ok,
        "has_part_directory_artifact trailing-slash / negative-control check failed".to_string(),
    );
    ops += 12;

    let mut cluster = SimCluster::new_with_config(
        topology,
        seed,
        ClusterSimConfig {
            auto_advance_clock: true,
            disk_perf: None,
            buggify_prob: 0.0,
        },
    );
    if let Some(p) = shared_probes {
        cluster.probes = p;
    }
    let bucket = "harbor";
    let nodes = topology.node_ids();
    let via_primary = nodes[0].as_str();
    let via_second = if nodes.len() > 2 {
        nodes[1].as_str()
    } else {
        via_primary
    };

    // 1. `create_multipart_upload` writes `<upload_dir>/xl.meta` only (no `<data_dir>/`).
    //    Verify:
    //    (a) missing `xl.meta` quorum fails closed with 503 even while `multipart_sessions`
    //        still has the session in memory;
    //    (b) removing the in-memory session still succeeds strictly from disk `xl.meta` quorum;
    //    (c) Phase 1 tolerates minority `xl.meta` corruption when `meta_present >= meta_read_quorum`
    //        and `meta_present >= meta_errors` (`evaluate_object_quorum`).
    let meta_check_id = cluster
        .create_multipart_upload(via_primary, bucket, "blobs/meta-quorum")
        .await
        .expect("create_multipart_upload for xl.meta check");
    ops += 1;
    let meta_check_data_dir = read_upload_data_dir_from_disk(&cluster, &meta_check_id).await;
    let meta_data_dir_path = multipart_data_dir(&meta_check_id, &meta_check_data_dir);
    let mut data_dir_absent_everywhere = true;
    for (node_id, drive_idx, _) in cluster.drive_slots() {
        if cluster.nodes[&node_id].disks[drive_idx]
            .list_dir(&meta_data_dir_path)
            .await
            .is_ok()
        {
            data_dir_absent_everywhere = false;
        }
    }
    check(
        data_dir_absent_everywhere,
        "create_multipart_upload must not pre-create <upload_dir>/<data_dir>/".to_string(),
    );

    let saved_session = cluster
        .multipart_sessions
        .remove(&meta_check_id)
        .expect("session created");
    let restart_list_res = cluster.list_parts(via_second, &meta_check_id).await;
    ops += 1;
    let restart_ok = restart_list_res == Ok(Vec::new());
    check(
        restart_ok,
        format!(
            "list_parts without in-memory session must rely on disk xl.meta: {restart_list_res:?}"
        ),
    );
    cluster
        .multipart_sessions
        .insert(meta_check_id.clone(), saved_session);

    let meta_read_quorum = if topology.parity_shards == 0 {
        topology.total_drives
    } else {
        topology.total_drives.div_ceil(2)
    };
    let slots = cluster.drive_slots();
    let meta_file_path = format!("{}/xl.meta", multipart_upload_dir(&meta_check_id));

    // Verify minority `xl.meta` corruption is tolerated when `meta_present >= meta_read_quorum`
    // and `meta_present >= meta_errors` (`evaluate_object_quorum`).
    let mut minority_meta_err_ok = true;
    if topology.parity_shards > 0 && topology.total_drives > meta_read_quorum {
        let (c_node, c_drive, _) = &slots[0];
        let orig_meta = cluster.nodes[c_node].disks[*c_drive]
            .read_file(&meta_file_path)
            .await
            .expect("read original xl.meta");
        cluster.nodes[c_node].disks[*c_drive]
            .write_file(&meta_file_path, Bytes::from_static(b"{corrupt-minority-xl"))
            .await
            .unwrap();
        let tolerated_res = cluster.list_parts(via_primary, &meta_check_id).await;
        ops += 1;
        minority_meta_err_ok = tolerated_res == Ok(Vec::new());
        check(
            minority_meta_err_ok,
            format!(
                "Phase 1 must tolerate 1 corrupt xl.meta when meta_present >= meta_read_quorum: {tolerated_res:?}"
            ),
        );
        cluster.nodes[c_node].disks[*c_drive]
            .write_file(&meta_file_path, orig_meta)
            .await
            .unwrap();
        cluster.nodes[c_node].disks[*c_drive]
            .fsync_file(&meta_file_path)
            .await
            .unwrap();
    }

    // Delete `xl.meta` on enough drives so `xl.meta` drops below metadata read quorum
    // (`ceil(N/2)` for parity > 0, `N` for parity == 0) while `multipart_sessions` STILL has it!
    let meta_delete_target = topology.total_drives - meta_read_quorum + 1;
    let mut bypass_guard_ok = true;
    if topology.total_drives > 1 {
        let mut deleted = 0usize;
        for (node_id, drive_idx, _) in &slots {
            if deleted < meta_delete_target && deleted + 1 < topology.total_drives {
                let _ = cluster.nodes[node_id].disks[*drive_idx]
                    .remove_file(&meta_file_path)
                    .await;
                deleted += 1;
            }
        }
        for (node_id, drive_idx, _) in slots
            .iter()
            .skip(deleted)
            .take(topology.total_drives - deleted - (meta_read_quorum - 1))
        {
            cluster.set_drive_offline(node_id, *drive_idx, true);
        }
        let bypass_guard_res = cluster.list_parts(via_primary, &meta_check_id).await;
        ops += 1;
        bypass_guard_ok = is_503_read_quorum(&bypass_guard_res);
        check(
            bypass_guard_ok,
            format!(
                "xl.meta below metadata read quorum while session exists in memory must fail closed with 503: {bypass_guard_res:?}"
            ),
        );
        for (node_id, drive_idx, _) in &slots {
            cluster.set_drive_offline(node_id, *drive_idx, false);
        }
    }

    // Also check `EC:0` (`parity == 0`) metadata read quorum `== N` when `multipart_sessions` still has the upload.
    let ec0_meta_ok = {
        let ec0_topo = TopologySpec::with_parity("ec0-4x1", 4, 1, 0);
        let mut ec0_cluster = SimCluster::new_with_config(
            ec0_topo,
            seed ^ 0xEC0,
            ClusterSimConfig {
                auto_advance_clock: true,
                disk_perf: None,
                buggify_prob: 0.0,
            },
        );
        let ec0_uid = ec0_cluster
            .create_multipart_upload("n1", bucket, "blobs/ec0-meta")
            .await
            .expect("ec0 create_multipart_upload");
        let ec0_meta_path = format!("{}/xl.meta", multipart_upload_dir(&ec0_uid));
        let _ = ec0_cluster.nodes["n4"].disks[0]
            .remove_file(&ec0_meta_path)
            .await;
        let ec0_res = ec0_cluster.list_parts("n1", &ec0_uid).await;
        is_503_read_quorum(&ec0_res)
    };
    check(
        ec0_meta_ok,
        "EC:0 missing 1 xl.meta while session exists in memory must fail closed with 503"
            .to_string(),
    );
    let xl_meta_quorum_ok = data_dir_absent_everywhere
        && restart_ok
        && minority_meta_err_ok
        && bypass_guard_ok
        && ec0_meta_ok
        && split_and_nf_ok;

    // Single-drive (`1x1`) fast path after verifying shared `xl.meta`, `4x4` split-brain,
    // `SimNetwork` partition, `SimDiskIo::crash_and_reboot`, and EC:0 checks.
    if topology.total_drives == 1 {
        let uid = cluster
            .create_multipart_upload(via_primary, bucket, "blobs/1x1")
            .await
            .expect("1x1 create_multipart_upload");
        let empty_res = cluster.list_parts(via_primary, &uid).await;
        let strict_res = cluster
            .list_parts_with_policy(via_primary, &uid, ListPartsAbsencePolicy::RequireAllDisks)
            .await;
        cluster.set_drive_offline(via_primary, 0, true);
        let down_res = cluster.list_parts(via_primary, &uid).await;
        cluster.set_drive_offline(via_primary, 0, false);
        cluster
            .upload_part(via_primary, &uid, 1, b"1x1-part")
            .await
            .expect("1x1 upload_part");
        let part_res = cluster.list_parts(via_primary, &uid).await;
        cluster
            .complete_multipart(via_primary, &uid)
            .await
            .expect("1x1 complete_multipart");
        let gone_res = cluster.list_parts(via_primary, &uid).await;
        let lifecycle_ok = empty_res == Ok(Vec::new())
            && strict_res == Ok(Vec::new())
            && matches!(part_res, Ok(ref p) if p.len() == 1 && p[0].part_number == 1)
            && matches!(gone_res, Err(StoreError::UploadNotFound(_)));
        let sub_ok = is_503_read_quorum(&down_res);
        check(lifecycle_ok, format!("1x1 lifecycle failed: {empty_res:?}"));
        check(
            sub_ok,
            format!("1x1 offline drive did not fail closed: {down_res:?}"),
        );
        return Issue10678Outcome {
            ops: ops + 6,
            xl_meta_quorum_ok,
            degraded_lifecycle_ok: lifecycle_ok,
            all_online_reduced_ok: true,
            ambiguous_artifacts_ok: artifact_helper_ok,
            minority_and_error_reduction_ok: true,
            subquorum_crash_ok: sub_ok,
            partition_crash_and_neg_ctrl_ok: artifact_neg_ctrl_ok
                && split_and_nf_ok
                && net_and_crash_ok,
            violations,
        };
    }

    // Helper closure-style slot sets for `total_drives >= 3` topologies (`1x4`, `3x1`, `3x2`, `4x1`, `4x2`, `4x4`).
    let degraded_offline_slots: Vec<(String, usize)> = if nodes.len() > 1 {
        let last_node = nodes.last().unwrap();
        (0..topology.drives_per_node)
            .map(|d| (last_node.clone(), d))
            .collect()
    } else {
        vec![(nodes[0].clone(), topology.drives_per_node - 1)]
    };
    let set_degraded_offline = |cl: &SimCluster, offline: bool| {
        if nodes.len() > 1 {
            let last_node = nodes.last().unwrap();
            if offline {
                cl.crash_node(last_node);
            } else {
                cl.restart_node(last_node);
            }
        } else {
            for (n, d) in &degraded_offline_slots {
                cl.set_drive_offline(n, *d, offline);
            }
        }
    };

    // Create uploads before the degraded outage.
    let pre_complete_id = cluster
        .create_multipart_upload(via_primary, bucket, "blobs/pre-complete")
        .await
        .expect("pre-crash create_multipart_upload (complete)");
    let pre_abort_id = cluster
        .create_multipart_upload(via_primary, bucket, "blobs/pre-abort")
        .await
        .expect("pre-crash create_multipart_upload (abort)");
    let subquorum_id = cluster
        .create_multipart_upload(via_primary, bucket, "blobs/subquorum")
        .await
        .expect("pre-crash create_multipart_upload (subquorum)");
    let ambig_shard_id = cluster
        .create_multipart_upload(via_primary, bucket, "blobs/ambig-shard")
        .await
        .expect("pre-crash create_multipart_upload (ambig-shard)");
    let ambig_txn_id = cluster
        .create_multipart_upload(via_primary, bucket, "blobs/ambig-txn")
        .await
        .expect("pre-crash create_multipart_upload (ambig-txn)");
    let ambig_slash_txn_id = cluster
        .create_multipart_upload(via_primary, bucket, "blobs/ambig-slash-txn")
        .await
        .expect("pre-crash create_multipart_upload (ambig-slash-txn)");
    let minority_part2_id = cluster
        .create_multipart_upload(via_primary, bucket, "blobs/minority-part2")
        .await
        .expect("pre-crash create_multipart_upload (minority-part2)");
    let bitrot_non_empty_id = cluster
        .create_multipart_upload(via_primary, bucket, "blobs/bitrot-non-empty")
        .await
        .expect("pre-crash create_multipart_upload (bitrot-non-empty)");
    let hidden_boundary_id = cluster
        .create_multipart_upload(via_primary, bucket, "blobs/hidden-boundary")
        .await
        .expect("pre-crash create_multipart_upload (hidden-boundary)");
    ops += 9;

    set_degraded_offline(&cluster, true);

    // 2. Degraded pre/post empty ListParts -> UploadPart -> ListParts -> Complete/Abort,
    //    including explicit negative-control contrast (`QuorumAbsence` == `Ok([])` vs
    //    pre-#10683 `RequireAllDisks` == `503 ReadQuorumNotMet` on the exact degraded state).
    let pre_empty_res = cluster.list_parts(via_primary, &pre_complete_id).await;
    let strict_pre = cluster
        .list_parts_with_policy(
            via_primary,
            &pre_complete_id,
            ListPartsAbsencePolicy::RequireAllDisks,
        )
        .await;
    let degraded_neg_ctrl_ok = pre_empty_res == Ok(Vec::new()) && is_503_read_quorum(&strict_pre);
    check(
        pre_empty_res == Ok(Vec::new()),
        format!("pre-crash empty ListParts failed with 1 faulted node/drive: {pre_empty_res:?}"),
    );
    check(
        is_503_read_quorum(&strict_pre),
        format!("strict_size must fail closed during degraded outage: {strict_pre:?}"),
    );

    let post_complete_id = cluster
        .create_multipart_upload(via_primary, bucket, "blobs/post-complete")
        .await
        .expect("post-crash create_multipart_upload (complete)");
    let post_abort_id = cluster
        .create_multipart_upload(via_primary, bucket, "blobs/post-abort")
        .await
        .expect("post-crash create_multipart_upload (abort)");
    for (label, id) in [
        ("post-complete", &post_complete_id),
        ("post-abort", &post_abort_id),
    ] {
        let empty = cluster.list_parts(via_primary, id).await;
        let strict = cluster
            .list_parts_with_policy(via_primary, id, ListPartsAbsencePolicy::RequireAllDisks)
            .await;
        check(
            empty == Ok(Vec::new()),
            format!("{label}: empty ListParts failed: {empty:?}"),
        );
        check(
            is_503_read_quorum(&strict),
            format!("{label}: strict_size must fail closed while degraded: {strict:?}"),
        );
    }

    let pre_payload = b"harbor-pre-crash-layer-1";
    let post_payload = b"harbor-post-crash-layer-1";
    cluster
        .upload_part(via_primary, &pre_complete_id, 1, pre_payload)
        .await
        .expect("pre-crash upload_part(1)");
    cluster
        .upload_part(via_primary, &post_complete_id, 1, post_payload)
        .await
        .expect("post-crash upload_part(1)");
    cluster
        .upload_part(via_primary, &post_abort_id, 1, b"abort-after-part")
        .await
        .expect("post-crash abort upload_part(1)");

    let pre_listed = cluster.list_parts(via_second, &pre_complete_id).await;
    let post_listed = cluster.list_parts(via_second, &post_complete_id).await;
    let abort_listed = cluster.list_parts(via_second, &post_abort_id).await;
    check(
        pre_listed
            == Ok(vec![ListedPartInfo {
                part_number: 1,
                etag: sha256_hex(pre_payload),
                size: pre_payload.len(),
            }]),
        format!("pre-crash list_parts mismatch: {pre_listed:?}"),
    );
    check(
        post_listed
            == Ok(vec![ListedPartInfo {
                part_number: 1,
                etag: sha256_hex(post_payload),
                size: post_payload.len(),
            }]),
        format!("post-crash list_parts mismatch: {post_listed:?}"),
    );
    check(
        matches!(abort_listed, Ok(ref p) if p.len() == 1 && p[0].part_number == 1),
        format!("post-abort list_parts mismatch: {abort_listed:?}"),
    );

    cluster
        .complete_multipart(via_primary, &pre_complete_id)
        .await
        .expect("complete pre-crash upload while degraded");
    cluster
        .complete_multipart(via_primary, &post_complete_id)
        .await
        .expect("complete post-crash upload while degraded");
    let got_pre = cluster
        .get_object(via_second, bucket, "blobs/pre-complete")
        .await
        .expect("get pre-complete");
    let got_post = cluster
        .get_object(via_second, bucket, "blobs/post-complete")
        .await
        .expect("get post-complete");
    check(
        got_pre.payload == pre_payload && got_post.payload == post_payload,
        "completed multipart payload mismatch".to_string(),
    );

    cluster.abort_multipart(via_primary, &pre_abort_id).await;
    cluster.abort_multipart(via_primary, &post_abort_id).await;
    let mut gone_ok = true;
    for gone_id in [
        &pre_complete_id,
        &post_complete_id,
        &pre_abort_id,
        &post_abort_id,
    ] {
        let gone = matches!(
            cluster.list_parts(via_primary, gone_id).await,
            Err(StoreError::UploadNotFound(_))
        );
        if !gone {
            gone_ok = false;
        }
        check(
            gone,
            format!("completed/aborted upload {gone_id} must return UploadNotFound"),
        );
    }
    ops += 16;
    let degraded_lifecycle_ok = degraded_neg_ctrl_ok
        && got_pre.payload == pre_payload
        && got_post.payload == post_payload
        && gone_ok;

    // 3. Degraded ambiguity & trailing-slash txn directory artifacts + hidden-committed-part boundary.
    let online_after_degraded = topology.total_drives - degraded_offline_slots.len();
    let ambig_artifact_count = if online_after_degraded > topology.read_quorum
        && topology.total_drives - (online_after_degraded - 1) < topology.read_quorum
    {
        topology.read_quorum - degraded_offline_slots.len()
    } else {
        1
    };
    let ambig_slots: Vec<(String, usize, usize)> = slots
        .iter()
        .filter(|(n, d, _)| {
            !degraded_offline_slots
                .iter()
                .any(|(on, od)| on == n && od == d)
        })
        .take(ambig_artifact_count)
        .cloned()
        .collect();

    let ambig_shard_data_dir = read_upload_data_dir_from_disk(&cluster, &ambig_shard_id).await;
    let minority_bytes = b"minority-orphan-shard";
    let shards = encode(minority_bytes, topology.data_shards, topology.parity_shards)
        .expect("encode minority shard");
    for (node_id, drive_idx, global_idx) in &ambig_slots {
        let stage_req = StagePartReq {
            drive_idx: *drive_idx,
            upload_id: ambig_shard_id.clone(),
            data_dir: ambig_shard_data_dir.clone(),
            part_number: 1,
            attempt_id: "orphan-attempt".to_string(),
            part_etag: sha256_hex(minority_bytes),
            shard_sha256: shards[*global_idx].sha256_hex.clone(),
            shard_bytes: shards[*global_idx].bytes.clone(),
            original_len: minority_bytes.len(),
        };
        cluster
            .network
            .call(
                via_primary,
                node_id,
                RpcFrame::new(
                    METHOD_DISK_STAGE_PART,
                    serde_json::to_vec(&stage_req).unwrap(),
                ),
            )
            .await
            .expect("plant minority shard on online slot");
    }
    let ambig_shard_res = cluster.list_parts(via_second, &ambig_shard_id).await;
    let ambig_shard_ok = is_503_read_quorum(&ambig_shard_res);
    check(
        ambig_shard_ok,
        format!(
            "{ambig_artifact_count} live shard(s) + degraded outage must fail closed with 503: {ambig_shard_res:?}"
        ),
    );

    let ambig_txn_data_dir = read_upload_data_dir_from_disk(&cluster, &ambig_txn_id).await;
    let txn_dir = multipart_data_dir(&ambig_txn_id, &ambig_txn_data_dir);
    let txn_path = format!("{txn_dir}/txn.part.1");
    for (node_id, drive_idx, _) in &ambig_slots {
        cluster.nodes[node_id].disks[*drive_idx]
            .create_dir_all(&txn_dir)
            .await
            .unwrap();
        cluster.nodes[node_id].disks[*drive_idx]
            .write_file(&txn_path, Bytes::from_static(b"pending-txn"))
            .await
            .unwrap();
        cluster.nodes[node_id].disks[*drive_idx]
            .fsync_file(&txn_path)
            .await
            .unwrap();
        fsync_dir_chain(&cluster.nodes[node_id].disks[*drive_idx], &txn_dir)
            .await
            .unwrap();
    }
    let ambig_txn_res = cluster.list_parts(via_second, &ambig_txn_id).await;
    let ambig_txn_ok = is_503_read_quorum(&ambig_txn_res);
    check(
        ambig_txn_ok,
        format!(
            "{ambig_artifact_count} txn artifact(s) + degraded outage must fail closed with 503: {ambig_txn_res:?}"
        ),
    );

    // Trailing-slash `.part.1.rustfs-txn/` and `.part-txn-<uuid>/` directories inside `<data_dir>/`
    // while degraded offline drives exist MUST each independently fail closed with 503.
    let slash_data_dir = read_upload_data_dir_from_disk(&cluster, &ambig_slash_txn_id).await;
    let slash_base = multipart_data_dir(&ambig_slash_txn_id, &slash_data_dir);
    let part_txn_dir = format!("{slash_base}/.part.1.rustfs-txn");
    for (node_id, drive_idx, _) in &ambig_slots {
        cluster.nodes[node_id].disks[*drive_idx]
            .create_dir_all(&part_txn_dir)
            .await
            .unwrap();
        fsync_dir_chain(&cluster.nodes[node_id].disks[*drive_idx], &slash_base)
            .await
            .unwrap();
    }
    let slash_txn_res_1 = cluster.list_parts(via_second, &ambig_slash_txn_id).await;
    // Remove `.part.1.rustfs-txn/` first and verify `<data_dir>/` returns `Ok([])` so
    // `slash_txn_res_2` is never shadowed by residual `.part.1.rustfs-txn/`.
    for (node_id, drive_idx, _) in &ambig_slots {
        cluster.nodes[node_id].disks[*drive_idx]
            .remove_dir_all(&part_txn_dir)
            .await
            .unwrap();
        fsync_dir_chain(&cluster.nodes[node_id].disks[*drive_idx], &slash_base)
            .await
            .unwrap();
    }
    let slash_cleared_res = cluster.list_parts(via_second, &ambig_slash_txn_id).await;
    let part_txn_uuid_dir = format!("{slash_base}/.part-txn-11111111-2222-3333-4444-555555555555");
    for (node_id, drive_idx, _) in &ambig_slots {
        cluster.nodes[node_id].disks[*drive_idx]
            .create_dir_all(&part_txn_uuid_dir)
            .await
            .unwrap();
        fsync_dir_chain(&cluster.nodes[node_id].disks[*drive_idx], &slash_base)
            .await
            .unwrap();
    }
    let slash_txn_res_2 = cluster.list_parts(via_second, &ambig_slash_txn_id).await;
    let slash_txn_ok = is_503_read_quorum(&slash_txn_res_1)
        && slash_cleared_res == Ok(Vec::new())
        && is_503_read_quorum(&slash_txn_res_2);
    check(
        slash_txn_ok,
        format!(
            "trailing-slash txn directories + offline disk must independently fail closed with 503: r1={slash_txn_res_1:?}, cleared={slash_cleared_res:?}, r2={slash_txn_res_2:?}"
        ),
    );

    // Hidden-committed-part boundary: on `4x4` (N=16, D=12, P=4), `8` online shards + `4` online empty + `4` offline (`8 + 4 = 12 == R`) MUST fail closed with 503!
    let hidden_data_dir = read_upload_data_dir_from_disk(&cluster, &hidden_boundary_id).await;
    let hidden_bytes = b"hidden-committed-part-boundary";
    let hidden_shards = encode(hidden_bytes, topology.data_shards, topology.parity_shards)
        .expect("encode hidden boundary");
    let online_hidden_target = topology
        .read_quorum
        .saturating_sub(degraded_offline_slots.len())
        .max(1);
    let mut planted_hidden = 0usize;
    for (node_id, drive_idx, global_idx) in &slots {
        if degraded_offline_slots
            .iter()
            .any(|(n, d)| n == node_id && d == drive_idx)
        {
            continue;
        }
        if planted_hidden >= online_hidden_target {
            break;
        }
        let shard = &hidden_shards[*global_idx];
        let req = StagePartReq {
            drive_idx: *drive_idx,
            upload_id: hidden_boundary_id.clone(),
            data_dir: hidden_data_dir.clone(),
            part_number: 1,
            attempt_id: "hidden-attempt".to_string(),
            part_etag: sha256_hex(hidden_bytes),
            shard_sha256: shard.sha256_hex.clone(),
            shard_bytes: shard.bytes.clone(),
            original_len: hidden_bytes.len(),
        };
        cluster
            .network
            .call(
                via_primary,
                node_id,
                RpcFrame::new(METHOD_DISK_STAGE_PART, serde_json::to_vec(&req).unwrap()),
            )
            .await
            .expect("plant hidden boundary shard");
        planted_hidden += 1;
    }
    let hidden_res = cluster.list_parts(via_second, &hidden_boundary_id).await;
    let hidden_ok = is_503_read_quorum(&hidden_res);
    check(
        hidden_ok,
        format!(
            "hidden-committed-part boundary ({planted_hidden} online shards + {} offline == R={}) must fail closed with 503: {hidden_res:?}",
            degraded_offline_slots.len(),
            topology.read_quorum
        ),
    );
    ops += 6;

    // 4. `minority_attempts` under `QuorumAbsence` vs `RequireAllDisks` while degraded:
    //    Part 1 is committed (`>= read_quorum`), while Part 2 has a minority of online
    //    shards (`count + offline >= read_quorum`). Production `SetDisks::list_parts`
    //    (`multipart.rs:3350-3355`) returns `Ok([Part 1])` under `QuorumAbsence` and
    //    fails closed with 503 under `RequireAllDisks` (`validate_part_size_observations`).
    let part1_bytes = b"committed-part-1";
    cluster
        .upload_part(via_primary, &minority_part2_id, 1, part1_bytes)
        .await
        .expect("upload committed part 1");
    let expected_part1 = vec![ListedPartInfo {
        part_number: 1,
        etag: sha256_hex(part1_bytes),
        size: part1_bytes.len(),
    }];
    let minority_p2_data_dir = read_upload_data_dir_from_disk(&cluster, &minority_part2_id).await;
    let part2_bytes = b"minority-part-2";
    let part2_shards = encode(part2_bytes, topology.data_shards, topology.parity_shards)
        .expect("encode minority part 2");
    let mut planted_p2 = 0usize;
    let p2_target = topology
        .read_quorum
        .saturating_sub(degraded_offline_slots.len())
        .max(1);
    for (node_id, drive_idx, global_idx) in &slots {
        if degraded_offline_slots
            .iter()
            .any(|(n, d)| n == node_id && d == drive_idx)
        {
            continue;
        }
        if planted_p2 >= p2_target {
            break;
        }
        let shard = &part2_shards[*global_idx];
        let req = StagePartReq {
            drive_idx: *drive_idx,
            upload_id: minority_part2_id.clone(),
            data_dir: minority_p2_data_dir.clone(),
            part_number: 2,
            attempt_id: "p2-minority".to_string(),
            part_etag: sha256_hex(part2_bytes),
            shard_sha256: shard.sha256_hex.clone(),
            shard_bytes: shard.bytes.clone(),
            original_len: part2_bytes.len(),
        };
        cluster
            .network
            .call(
                via_primary,
                node_id,
                RpcFrame::new(METHOD_DISK_STAGE_PART, serde_json::to_vec(&req).unwrap()),
            )
            .await
            .expect("plant minority part 2 shard");
        planted_p2 += 1;
    }
    let minority_degraded_quorum = cluster.list_parts(via_second, &minority_part2_id).await;
    let minority_degraded_strict = cluster
        .list_parts_with_policy(
            via_second,
            &minority_part2_id,
            ListPartsAbsencePolicy::RequireAllDisks,
        )
        .await;
    let minority_degraded_ok = minority_degraded_quorum == Ok(expected_part1.clone())
        && is_503_read_quorum(&minority_degraded_strict);
    check(
        minority_degraded_ok,
        format!(
            "degraded committed Part 1 + minority Part 2 ({planted_p2} shards + {} offline): QuorumAbsence must return Ok([1]) ({minority_degraded_quorum:?}) and RequireAllDisks must fail 503 ({minority_degraded_strict:?})",
            degraded_offline_slots.len()
        ),
    );

    // 5. Sub-quorum crash MUST fail closed with 503 for both ListParts and CreateMultipartUpload.
    let subquorum_target_offline = (topology.total_drives - topology.write_quorum + 1)
        .max(topology.total_drives - topology.read_quorum);
    let mut extra_offline_slots = Vec::new();
    for (node_id, drive_idx, _) in &slots {
        if degraded_offline_slots.len() + extra_offline_slots.len() >= subquorum_target_offline {
            break;
        }
        if !degraded_offline_slots
            .iter()
            .any(|(n, d)| n == node_id && d == drive_idx)
        {
            cluster.set_drive_offline(node_id, *drive_idx, true);
            extra_offline_slots.push((node_id.clone(), *drive_idx));
        }
    }
    let sub_list_res = cluster.list_parts(via_primary, &subquorum_id).await;
    let sub_create_res = cluster
        .create_multipart_upload(via_primary, bucket, "blobs/subquorum-new")
        .await;
    let subquorum_crash_ok = is_503_read_quorum(&sub_list_res)
        && matches!(sub_create_res, Err(StoreError::WriteQuorumNotMet { .. }))
        && sub_create_res.as_ref().unwrap_err().http_status() == 503;
    check(
        subquorum_crash_ok,
        format!(
            "sub-quorum outage must fail ListParts ({sub_list_res:?}) and CreateMultipartUpload ({sub_create_res:?}) with 503"
        ),
    );

    // 6. Recover all nodes/drives -> verify:
    //    (a) `all_online_reduced`: 100% online with torn shard / txn artifact returns `Ok([])`
    //        under `QuorumAbsence`, while `RequireAllDisks` still fails closed with 503;
    //    (b) `minority_attempts` with 100% online returns `Ok([Part 1])` under `QuorumAbsence`
    //        and fails closed with 503 under `RequireAllDisks`;
    //    (c) Shard payload bitrot does NOT fail `list_parts` (no payload bitrot reads in Phase 2);
    //    (d) Non-vacuous Phase-2 `part.1.meta` corruption on `parity_shards` drives allows
    //        `Ok([Part 1])` under `QuorumAbsence` (`reduce_read_quorum_errs`), fails closed
    //        under `RequireAllDisks`, and fails closed under `QuorumAbsence` once `parity_shards + 1`
    //        drives have corrupt `part.1.meta` (all proved to execute Phase 2 `METHOD_DISK_LIST_PARTS`);
    //    (e) Non-vacuous Phase-2 directory listing error on 0-part upload fails closed with 503
    //        while Phase 1 `xl.meta` succeeds on all drives.
    for (node_id, drive_idx) in &extra_offline_slots {
        cluster.set_drive_offline(node_id, *drive_idx, false);
    }
    set_degraded_offline(&cluster, false);

    let all_online_shard = cluster.list_parts(via_second, &ambig_shard_id).await;
    let strict_online_shard = cluster
        .list_parts_with_policy(
            via_second,
            &ambig_shard_id,
            ListPartsAbsencePolicy::RequireAllDisks,
        )
        .await;
    let all_online_txn = cluster.list_parts(via_second, &ambig_slash_txn_id).await;
    let strict_online_txn = cluster
        .list_parts_with_policy(
            via_second,
            &ambig_slash_txn_id,
            ListPartsAbsencePolicy::RequireAllDisks,
        )
        .await;
    let all_online_reduced_ok = all_online_shard == Ok(Vec::new())
        && is_503_read_quorum(&strict_online_shard)
        && all_online_txn == Ok(Vec::new())
        && is_503_read_quorum(&strict_online_txn);
    check(
        all_online_reduced_ok,
        format!(
            "all_online_reduced vs RequireAllDisks mismatch: shard=({all_online_shard:?}, {strict_online_shard:?}), txn=({all_online_txn:?}, {strict_online_txn:?})"
        ),
    );

    let minority_recovered_res = cluster.list_parts(via_second, &minority_part2_id).await;
    let minority_recovered_strict = cluster
        .list_parts_with_policy(
            via_second,
            &minority_part2_id,
            ListPartsAbsencePolicy::RequireAllDisks,
        )
        .await;
    let minority_recovered_ok = minority_recovered_res == Ok(expected_part1)
        && is_503_read_quorum(&minority_recovered_strict);
    check(
        minority_recovered_ok,
        format!(
            "all-online minority Part 2: QuorumAbsence must return [Part 1] ({minority_recovered_res:?}) and RequireAllDisks must fail 503 ({minority_recovered_strict:?})"
        ),
    );

    let bitrot_payload = b"committed-part-with-phase2-meta-errors";
    cluster
        .upload_part(via_primary, &bitrot_non_empty_id, 1, bitrot_payload)
        .await
        .expect("upload part 1 on all drives");
    let expected_bitrot_part = vec![ListedPartInfo {
        part_number: 1,
        etag: sha256_hex(bitrot_payload),
        size: bitrot_payload.len(),
    }];
    let bitrot_data_dir = read_upload_data_dir_from_disk(&cluster, &bitrot_non_empty_id).await;
    let bitrot_attempt = cluster.multipart_sessions[&bitrot_non_empty_id].parts[&1]
        .attempt_id
        .clone();
    let corrupt_count = topology.parity_shards.max(1);
    let corrupt_slots = &slots[slots.len() - corrupt_count..];

    // Shard-payload bitrot on all `corrupt_slots` must NOT fail `ListParts` (even `RequireAllDisks`),
    // because production `SetDisks::list_parts` never reads shard payloads.
    for (b_node, b_drive, _) in corrupt_slots {
        let part_data_path =
            multipart_part_path(&bitrot_non_empty_id, &bitrot_data_dir, 1, &bitrot_attempt);
        let mut flipped = cluster.nodes[b_node].disks[*b_drive]
            .read_file(&part_data_path)
            .await
            .expect("read staged shard before bitrot")
            .to_vec();
        flipped[0] ^= 0xff;
        cluster.nodes[b_node].disks[*b_drive]
            .write_file(&part_data_path, Bytes::from(flipped))
            .await
            .expect("write bitrot shard");
        cluster.nodes[b_node].disks[*b_drive]
            .fsync_file(&part_data_path)
            .await
            .expect("fsync bitrot shard");
    }
    let payload_bitrot_strict_res = cluster
        .list_parts_with_policy(
            via_primary,
            &bitrot_non_empty_id,
            ListPartsAbsencePolicy::RequireAllDisks,
        )
        .await;
    let payload_bitrot_ignored_ok = payload_bitrot_strict_res == Ok(expected_bitrot_part.clone());
    check(
        payload_bitrot_ignored_ok,
        format!(
            "shard payload bitrot must not be read during ListParts: {payload_bitrot_strict_res:?}"
        ),
    );

    // Targeted Phase-2 `part.1.<attempt>.meta` corruption across `corrupt_count` (`parity_shards`) drives:
    // Phase 1 `xl.meta` remains intact on 100% of drives, so Phase 2 genuinely executes all `total_drives` RPCs!
    for (err_node, err_drive, _) in corrupt_slots {
        let part_meta_path = format!(
            "{}.meta",
            multipart_part_path(&bitrot_non_empty_id, &bitrot_data_dir, 1, &bitrot_attempt)
        );
        cluster.nodes[err_node].disks[*err_drive]
            .write_file(&part_meta_path, Bytes::from_static(b"{corrupt-part-1-meta"))
            .await
            .expect("corrupt part.1.meta");
    }
    let rpcs_before_parity_err = count_list_parts_rpcs(&cluster);
    let committed_quorum_res = cluster.list_parts(via_primary, &bitrot_non_empty_id).await;
    let rpcs_after_parity_err = count_list_parts_rpcs(&cluster);
    let committed_strict_res = cluster
        .list_parts_with_policy(
            via_primary,
            &bitrot_non_empty_id,
            ListPartsAbsencePolicy::RequireAllDisks,
        )
        .await;
    let parity_phase2_ran = rpcs_after_parity_err - rpcs_before_parity_err == topology.total_drives;

    // Corrupt ONE MORE `part.1.<attempt>.meta` (`parity_shards + 1` errors, `read_quorum - 1` healthy) ->
    // `QuorumAbsence` now drops below `read_quorum` and MUST fail closed with 503 in Phase 2!
    let (extra_err_node, extra_err_drive, _) = &slots[slots.len() - corrupt_count - 1];
    let extra_meta_path = format!(
        "{}.meta",
        multipart_part_path(&bitrot_non_empty_id, &bitrot_data_dir, 1, &bitrot_attempt)
    );
    cluster.nodes[extra_err_node].disks[*extra_err_drive]
        .write_file(
            &extra_meta_path,
            Bytes::from_static(b"{corrupt-extra-part-meta"),
        )
        .await
        .expect("corrupt extra part.1.meta");
    let rpcs_before_sub_err = count_list_parts_rpcs(&cluster);
    let committed_subquorum_err_res = cluster.list_parts(via_primary, &bitrot_non_empty_id).await;
    let rpcs_after_sub_err = count_list_parts_rpcs(&cluster);
    let sub_phase2_ran = rpcs_after_sub_err - rpcs_before_sub_err == topology.total_drives;

    let committed_err_ok = payload_bitrot_ignored_ok
        && parity_phase2_ran
        && sub_phase2_ran
        && committed_quorum_res == Ok(expected_bitrot_part)
        && is_503_read_quorum(&committed_strict_res)
        && is_503_read_quorum(&committed_subquorum_err_res);
    check(
        committed_err_ok,
        format!(
            "Phase-2 part.1.meta error reduction mismatch (rpcs_ran={parity_phase2_ran}/{sub_phase2_ran}): quorum_at_parity={committed_quorum_res:?}, strict_at_parity={committed_strict_res:?}, quorum_over_parity={committed_subquorum_err_res:?}"
        ),
    );

    // Targeted Phase-2 directory listing error on 0-part upload (`subquorum_id`):
    // Write a regular file at `<upload_dir>/<data_dir>` on 1 drive while `<upload_dir>/xl.meta`
    // stays valid on all `total_drives`, proving Phase 1 succeeds and Phase 2 fails closed on
    // `non_ignored_errors == 1` when `committed_parts.is_empty()`!
    let sub_data_dir = read_upload_data_dir_from_disk(&cluster, &subquorum_id).await;
    let sub_data_dir_path = multipart_data_dir(&subquorum_id, &sub_data_dir);
    cluster.nodes[via_primary].disks[0]
        .write_file(&sub_data_dir_path, Bytes::from_static(b"not-a-directory"))
        .await
        .expect("plant file at <upload_dir>/<data_dir> to trigger Phase-2 list_dir error");
    let rpcs_before_dir_err = count_list_parts_rpcs(&cluster);
    let io_err_res = cluster.list_parts(via_second, &subquorum_id).await;
    let rpcs_after_dir_err = count_list_parts_rpcs(&cluster);
    let dir_err_phase2_ran = rpcs_after_dir_err - rpcs_before_dir_err == topology.total_drives;
    cluster.nodes[via_primary].disks[0]
        .remove_file(&sub_data_dir_path)
        .await
        .expect("remove planted non-dir file");
    let io_recovered_res = cluster.list_parts(via_second, &subquorum_id).await;
    let io_err_ok =
        dir_err_phase2_ran && is_503_read_quorum(&io_err_res) && io_recovered_res == Ok(Vec::new());
    check(
        io_err_ok,
        format!(
            "Phase-2 0-part list_dir error must execute Phase 2 ({dir_err_phase2_ran}) and fail closed with 503 ({io_err_res:?}), then recover ({io_recovered_res:?})"
        ),
    );
    ops += 16;

    Issue10678Outcome {
        ops,
        xl_meta_quorum_ok,
        degraded_lifecycle_ok,
        all_online_reduced_ok,
        ambiguous_artifacts_ok: artifact_helper_ok
            && ambig_shard_ok
            && ambig_txn_ok
            && slash_txn_ok
            && hidden_ok,
        minority_and_error_reduction_ok: minority_degraded_ok
            && minority_recovered_ok
            && committed_err_ok
            && io_err_ok,
        subquorum_crash_ok,
        partition_crash_and_neg_ctrl_ok: artifact_neg_ctrl_ok
            && degraded_neg_ctrl_ok
            && split_and_nf_ok
            && net_and_crash_ok,
        violations,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::topology::TopologyKind;
    use rustfs_dst_runtime::disk::DiskIo;

    #[tokio::test]
    async fn convergence_requires_metadata_for_live_keys_and_delete_markers() {
        let cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 42);
        let keys = ["live".to_owned(), "deleted".to_owned()];
        for key in &keys {
            cluster
                .put_object("n1", "bkt", key, b"payload", PutConditions::default())
                .await
                .expect("put object");
        }
        cluster
            .delete_object("n1", "bkt", "deleted")
            .await
            .expect("commit delete marker");
        cluster.sweep_tmp_orphans("n1").await;
        let errors = cluster.verify_cluster_convergence("bkt", &keys).await;
        assert!(errors.is_empty(), "{errors:?}");

        for (node_id, drive_idx, _) in cluster.drive_slots() {
            let disk = &cluster.nodes[&node_id].disks[drive_idx];
            for key in &keys {
                disk.remove_file(&format!("bkt/{key}/xl.meta"))
                    .await
                    .expect("remove committed metadata");
            }
        }
        let errors = cluster.verify_cluster_convergence("bkt", &keys).await;
        for key in &keys {
            let expected = format!(
                "bkt/{key} converged only 0/{} drives",
                cluster.topology.total_drives
            );
            assert!(errors.contains(&expected), "{errors:?}");
        }
    }

    async fn plant_meta(cluster: &SimCluster, drives: usize, meta: &XlMeta) {
        let bytes = Bytes::from(serde_json::to_vec(meta).expect("meta"));
        let path = format!("{}/{}/xl.meta", meta.bucket, meta.key);
        for (node_id, drive_idx, _) in cluster.drive_slots().into_iter().take(drives) {
            cluster.nodes[&node_id].disks[drive_idx]
                .write_file(&path, bytes.clone())
                .await
                .expect("plant xl.meta");
        }
    }

    fn delete_meta(generation: u64) -> XlMeta {
        XlMeta {
            bucket: "bkt".to_string(),
            key: "obj".to_string(),
            version_id: format!("del-{generation}"),
            generation,
            fence_token: 0,
            is_delete_marker: true,
            orig_len: 0,
            payload_sha256: String::new(),
            shard_index: 0,
            shard_sha256: String::new(),
            data_shards: 0,
            parity_shards: 0,
        }
    }

    #[tokio::test]
    async fn sub_write_quorum_delete_marker_does_not_hide_the_object() {
        let cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 11);
        let payload = b"ledger-v1-visible";
        let put = cluster
            .put_object("n1", "bkt", "obj", payload, PutConditions::default())
            .await
            .expect("put");
        // 3x2 write quorum is 4. Three delete markers used to satisfy read
        // quorum (3) and were reported as NotFound.
        plant_meta(&cluster, 3, &delete_meta(put.generation + 1)).await;

        let got = cluster
            .get_object("n2", "bkt", "obj")
            .await
            .expect("older object remains readable");
        assert_eq!(got.payload, payload);
        assert_eq!(got.generation, put.generation);

        let listed = cluster.list_objects("n1", "bkt").await.expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].key, "obj");

        plant_meta(
            &cluster,
            cluster.topology.total_drives,
            &delete_meta(put.generation + 2),
        )
        .await;
        assert!(matches!(
            cluster.get_object("n1", "bkt", "obj").await,
            Err(StoreError::NotFound(_))
        ));
        let listed = cluster
            .list_objects("n1", "bkt")
            .await
            .expect("list after quorum delete");
        assert!(listed.is_empty());
    }

    #[tokio::test]
    async fn unreadable_uncommitted_version_falls_back_to_older_object() {
        let cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 12);
        let payload = b"committed-v1";
        let put = cluster
            .put_object("n1", "bkt", "obj", payload, PutConditions::default())
            .await
            .expect("put");
        let mut bogus = delete_meta(put.generation + 1);
        bogus.is_delete_marker = false;
        bogus.orig_len = 4;
        bogus.payload_sha256 = "not-a-real-payload".to_string();
        bogus.shard_sha256 = "00".to_string();
        // Metadata without a matching shard cannot be reconstructed, and three
        // copies are below write quorum, so GET must return v1 instead of failing closed.
        plant_meta(&cluster, 3, &bogus).await;
        let got = cluster
            .get_object("n3", "bkt", "obj")
            .await
            .expect("fallback");
        assert_eq!(got.payload, payload);
        assert_eq!(got.generation, put.generation);
    }

    #[tokio::test]
    async fn heal_does_not_promote_a_sub_write_quorum_delete() {
        let cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 13);
        let payload = b"keep-me";
        let put = cluster
            .put_object("n1", "bkt", "obj", payload, PutConditions::default())
            .await
            .expect("put");
        plant_meta(&cluster, 3, &delete_meta(put.generation + 1)).await;
        cluster.heal_object("n1", "bkt", "obj").await.expect("heal");
        let got = cluster
            .get_object("n2", "bkt", "obj")
            .await
            .expect("still live");
        assert_eq!(got.payload, payload);
        let errors = cluster
            .verify_cluster_convergence("bkt", &["obj".to_string()])
            .await;
        assert!(errors.is_empty(), "{errors:?}");
    }

    #[tokio::test]
    async fn issue_10308_heal_and_restart_preserve_subquorum_delete_evidence() {
        use rustfs_dst_runtime::disk::DiskFaultConfig;

        for (key, split, legacy) in [
            ("split", true, false),
            ("legacy-backups", false, true),
            ("known-rollback", false, false),
        ] {
            let cluster = SimCluster::new_with_config(
                TopologyKind::FourByFour.spec(),
                10308,
                ClusterSimConfig {
                    buggify_prob: 0.0,
                    ..Default::default()
                },
            );
            assert_eq!(cluster.topology.data_shards, 12);
            assert_eq!(cluster.topology.total_drives, 16);
            let bucket = "subquorum-delete";
            let object_dir = format!("{bucket}/{key}");
            let meta_path = format!("{object_dir}/xl.meta");
            let mut put = cluster
                .put_object("n1", bucket, key, b"retained", PutConditions::default())
                .await
                .expect("commit a healthy starting object");
            let slots = cluster.drive_slots();
            // Positive control for the same 10+6 layout with identifiable rollback records.
            if !split && !legacy {
                let prior = put;
                put = cluster
                    .put_object("n1", bucket, key, b"current", PutConditions::default())
                    .await
                    .expect("commit the overwrite");
                let rollback = RollbackBackupMeta {
                    bucket: bucket.into(),
                    key: key.into(),
                    old_data_dir: prior.version_id,
                    old_generation: prior.generation,
                    new_data_dir: put.version_id.clone(),
                    new_generation: put.generation,
                    is_pure_write_rollback: true,
                };
                for (node, drive, _) in &slots[8..] {
                    cluster
                        .write_rollback_backup(node, *drive, bucket, key, "rollback", &rollback)
                        .await
                        .expect("stage a pure write rollback");
                }
            }
            for (node, drive, idx) in &slots {
                let disk = &cluster.nodes[node].disks[*drive];
                // Two live replicas and all six missing replicas retain legacy backups.
                if legacy && *idx >= 8 {
                    let backup = disk.read_file(&meta_path).await.unwrap();
                    let backup_dir = format!("{object_dir}/legacy");
                    let backup_path = format!("{backup_dir}/xl.meta.bkp");
                    disk.create_dir_all(&backup_dir).await.unwrap();
                    disk.write_file(&backup_path, backup).await.unwrap();
                    disk.fsync_file(&backup_path).await.unwrap();
                    fsync_dir_chain(disk, &backup_dir).await.unwrap();
                }
                if split && *idx == 11 {
                    let marker = XlMeta {
                        bucket: bucket.to_owned(),
                        key: key.to_owned(),
                        ..delete_meta(put.generation + 1)
                    };
                    let bytes = serde_json::to_vec(&marker).expect("encode simulated marker");
                    disk.write_file(&meta_path, bytes.into()).await.unwrap();
                    disk.fsync_file(&meta_path).await.unwrap();
                } else if split && *idx >= 12 {
                    disk.remove_dir_all(&object_dir).await.unwrap();
                    disk.fsync_dir(bucket).await.unwrap();
                    continue;
                } else if !split && *idx >= 10 {
                    disk.remove_file(&meta_path).await.unwrap();
                }
                disk.fsync_dir(&object_dir).await.unwrap();
            }

            let snapshot = async || {
                let mut files = BTreeMap::new();
                for (node, drive, slot) in &slots {
                    let disk = &cluster.nodes[node].disks[*drive];
                    for path in disk.all_files() {
                        files.insert((*slot, path.clone()), disk.read_file(&path).await.unwrap());
                    }
                }
                files
            };
            let before = snapshot().await;
            for peer in ["n2", "n3"] {
                match (split, cluster.get_object(peer, bucket, key).await) {
                    (
                        true,
                        Err(StoreError::ReadQuorumNotMet {
                            healthy: 11,
                            required: 12,
                        }),
                    ) => {}
                    (false, Err(StoreError::NotFound(_))) => {}
                    result => panic!("{key}: unexpected read result: {result:?}"),
                }
                assert_eq!(
                    cluster.heal_object_locked(peer, bucket, key).await,
                    Ok(0),
                    "{key}"
                );
                assert_eq!(snapshot().await, before, "{key}: heal changed evidence");
                for (node, drive, _) in &slots {
                    cluster.nodes[node].disks[*drive].crash_and_reboot();
                }
                assert_eq!(
                    cluster.rehydrate_delete_recovery_from_durable_media(0),
                    0,
                    "{key}"
                );
                assert_eq!(snapshot().await, before, "{key}: reboot changed evidence");
            }
            if legacy {
                // A read miss does not authorize replay against the ten current copies.
                let recovery = cluster
                    .recover_unversioned_delete_multi_receipt(
                        "n1",
                        bucket,
                        key,
                        None,
                        AdoptCommitSelectionMode::PerCopyMatchingAuthority,
                    )
                    .await;
                assert!(matches!(
                    recovery,
                    Err(StoreError::ReadQuorumNotMet {
                        healthy: 6,
                        required: 12
                    })
                ));
                assert_eq!(snapshot().await, before, "replay changed legacy evidence");
                continue;
            }

            // Model the transaction after admission. All drives answer reads, but
            // only eleven can prepare. Even a restart must leave the layout intact.
            for (node, drive, _) in &slots[11..] {
                cluster.nodes[node].disks[*drive].set_faults(DiskFaultConfig {
                    write_error_prob: 1.0,
                    ..Default::default()
                });
            }
            let failed = cluster
                .delete_object_unversioned_absence_with_receipt("n1", bucket, key)
                .await;
            assert!(
                matches!(
                    failed,
                    Err(StoreError::WriteQuorumNotMet {
                        acked: 11,
                        required: 12
                    })
                ),
                "{key}: {failed:?}"
            );
            for (node, drive, _) in &slots {
                let disk = &cluster.nodes[node].disks[*drive];
                disk.set_faults(DiskFaultConfig::default());
                disk.crash_and_reboot();
            }
            assert_eq!(
                snapshot().await,
                before,
                "{key}: failed prepare changed evidence"
            );

            let committed = cluster
                .delete_object_unversioned_absence_with_receipt("n2", bucket, key)
                .await
                .expect("retry with all drives writable");
            let expected_generation = put.generation + u64::from(split) + 1;
            assert_eq!(committed.receipt.delete_generation, expected_generation);
            assert_eq!(committed.acked_drives, 16);
            assert!(!committed.pending_recovery);
            for (node, drive, _) in &slots {
                let disk = &cluster.nodes[node].disks[*drive];
                disk.crash_and_reboot();
                assert_eq!(
                    read_finalized_delete_watermark(disk, bucket, key)
                        .await
                        .unwrap(),
                    Some(expected_generation),
                    "{key}: {node}:{drive}"
                );
                assert!(
                    !disk
                        .all_files()
                        .iter()
                        .any(|path| path == &meta_path || path.ends_with("/xl.meta.bkp"))
                );
            }
            assert!(matches!(
                cluster.get_object("n3", bucket, key).await,
                Err(StoreError::NotFound(_))
            ));
        }
    }

    #[tokio::test]
    async fn failed_upload_part_removes_only_that_attempt() {
        let mut cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 14);
        for (node_id, drive_idx, _) in cluster.drive_slots().into_iter().skip(3) {
            cluster.set_drive_offline(&node_id, drive_idx, true);
        }
        let upload_id = cluster.create_multipart("bkt", "obj");
        let err = cluster
            .upload_part("n1", &upload_id, 1, b"partial-part-bytes")
            .await;
        assert!(matches!(err, Err(StoreError::WriteQuorumNotMet { .. })));
        for env in cluster.nodes.values() {
            for disk in &env.disks {
                let leaked: Vec<String> = disk
                    .all_files()
                    .into_iter()
                    .filter(|path| path.contains("multipart"))
                    .collect();
                assert!(leaked.is_empty(), "{leaked:?}");
            }
        }
    }
    #[tokio::test]
    async fn failed_replacement_preserves_the_acknowledged_part() {
        let original = b"acknowledged-part";
        for replacement in [original.as_slice(), b"different-payload"] {
            let mut cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 15);
            let upload_id = cluster.create_multipart("bkt", "obj");
            // The acknowledged part initially exists on exactly the write quorum.
            for (node, drive, _) in cluster.drive_slots().into_iter().skip(4) {
                cluster.set_drive_offline(&node, drive, true);
            }
            cluster
                .upload_part("n1", &upload_id, 1, original)
                .await
                .expect("initial part");

            for (node, drive, _) in cluster.drive_slots().into_iter().skip(3) {
                cluster.set_drive_offline(&node, drive, true);
            }
            assert!(matches!(
                cluster.upload_part("n1", &upload_id, 1, replacement).await,
                Err(StoreError::WriteQuorumNotMet { .. })
            ));
            cluster.heal_infrastructure();

            cluster
                .complete_multipart("n1", &upload_id)
                .await
                .expect("previously acknowledged part must still complete");
            let got = cluster.get_object("n2", "bkt", "obj").await.expect("get");
            assert_eq!(got.payload, original);
        }
    }

    #[tokio::test]
    async fn successful_replacement_is_selected_by_completion() {
        let mut cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 16);
        let upload_id = cluster.create_multipart("bkt", "obj");
        cluster
            .upload_part("n1", &upload_id, 1, b"old-part")
            .await
            .expect("initial part");
        cluster
            .upload_part("n1", &upload_id, 1, b"new-part-with-different-length")
            .await
            .expect("replace part");

        cluster
            .complete_multipart("n1", &upload_id)
            .await
            .expect("complete replacement");
        let got = cluster.get_object("n2", "bkt", "obj").await.expect("get");
        assert_eq!(got.payload, b"new-part-with-different-length");
    }

    #[tokio::test]
    async fn sub_write_quorum_data_version_does_not_shadow_older_object_or_get_healed() {
        // 3x2: N=6, k=3, m=3, R=3, W=4. Planting 3 valid shards of v2 (< W=4)
        // must NEVER shadow v1 in GET/LIST or get promoted by heal_object ([D-01]).
        let cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 21);
        let v1 = b"committed-v1-payload";
        let put1 = cluster
            .put_object("n1", "bkt", "obj", v1, PutConditions::default())
            .await
            .expect("put v1");

        let v2 = b"uncommitted-v2-payload";
        let shards_v2 = encode(v2, 3, 3).expect("encode v2");
        for (node_id, drive_idx, global_idx) in cluster.drive_slots().into_iter().take(3) {
            let disk = &cluster.nodes[&node_id].disks[drive_idx];
            let ver_id = "orphan-v2".to_string();
            let part_path = format!("bkt/obj/{ver_id}/part.1");
            disk.write_file(&part_path, Bytes::from(shards_v2[global_idx].bytes.clone()))
                .await
                .unwrap();
            let meta = XlMeta {
                bucket: "bkt".into(),
                key: "obj".into(),
                version_id: ver_id,
                generation: put1.generation + 1,
                fence_token: 0,
                is_delete_marker: false,
                orig_len: v2.len(),
                payload_sha256: sha256_hex(v2),
                shard_index: global_idx,
                shard_sha256: shards_v2[global_idx].sha256_hex.clone(),
                data_shards: 0,
                parity_shards: 0,
            };
            disk.write_file(
                "bkt/obj/xl.meta",
                Bytes::from(serde_json::to_vec(&meta).unwrap()),
            )
            .await
            .unwrap();
        }

        let got = cluster
            .get_object("n2", "bkt", "obj")
            .await
            .expect("v1 readable");
        assert_eq!(got.payload, v1);
        assert_eq!(got.generation, put1.generation);

        let listed = cluster.list_objects("n1", "bkt").await.expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].generation, put1.generation);

        cluster
            .heal_object("n1", "bkt", "obj")
            .await
            .expect("heal rolls back orphan v2");
        let errors = cluster
            .verify_cluster_convergence("bkt", &["obj".to_string()])
            .await;
        assert!(errors.is_empty(), "{errors:?}");
        let after_heal = cluster
            .get_object("n3", "bkt", "obj")
            .await
            .expect("after heal");
        assert_eq!(after_heal.payload, v1);
    }

    #[tokio::test]
    async fn delayed_partial_write_replay_preserves_a_newer_quorum_commit() {
        for seed in [1, 42, 2026] {
            let cluster = SimCluster::new(TopologyKind::FourByFour.spec(), seed);
            cluster.crash_node("n4");
            let first = cluster
                .put_object(
                    "n1",
                    "bucket",
                    "key",
                    b"before-overwrite",
                    PutConditions::default(),
                )
                .await
                .expect("first degraded PUT reaches quorum");
            let mut delayed = cluster.drain_mrf_intents();
            assert_eq!(delayed.len(), 1);
            assert_eq!(delayed[0].generation, first.generation);
            assert_eq!(delayed[0].reason, MrfReason::DegradedWrite);

            let second = cluster
                .put_object(
                    "n2",
                    "bucket",
                    "key",
                    b"latest-overwrite",
                    PutConditions::default(),
                )
                .await
                .expect("second coordinator can overwrite while the first repair is delayed");
            let mut newer = cluster.drain_mrf_intents();
            assert_eq!(newer.len(), 1);
            assert_eq!(newer[0].generation, second.generation);
            assert!(second.generation > first.generation);

            cluster.crash_node("n1");
            cluster.restart_node("n1");
            cluster.restart_node("n4");
            // Force the newer notification to replay before the delayed older one.
            newer.append(&mut delayed);
            // Let any pre-crash lock votes expire before replay on the rejoined topology.
            cluster.clock.advance(std::time::Duration::from_millis(
                crate::lock::DEFAULT_MAX_LEASE_TTL_MS,
            ));
            for intent in newer {
                cluster
                    .heal_object_locked("n3", &intent.bucket, &intent.key)
                    .await
                    .expect("repair reads the current committed generation");
                let actual = cluster
                    .get_object("n4", "bucket", "key")
                    .await
                    .expect("returning peer can read");
                assert_eq!(actual.generation, second.generation);
                assert_eq!(actual.payload, b"latest-overwrite");
            }
            let errors = cluster
                .verify_cluster_convergence("bucket", &["key".to_owned()])
                .await;
            assert!(errors.is_empty(), "seed={seed}: {errors:?}");
        }
    }

    #[tokio::test]
    async fn rollback_cleans_uncommitted_meta_when_drive_missed_first_generation() {
        let cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 22);
        // Take n3:data2 offline during gen=1 so it has no xl.meta and no xl.meta.bkp.
        cluster.set_drive_offline("n3", 1, true);
        cluster
            .put_object("n1", "bkt", "obj", b"v1", PutConditions::default())
            .await
            .expect("v1 degraded put");
        cluster.set_drive_offline("n3", 1, false);

        // Plant failed gen=2 directly on n3:data2 (which has no xl.meta.bkp) and invoke rollback.
        let disk = &cluster.nodes["n3"].disks[1];
        let meta = XlMeta {
            bucket: "bkt".into(),
            key: "obj".into(),
            version_id: "failed-g2".into(),
            generation: 2,
            fence_token: 0,
            is_delete_marker: false,
            orig_len: 2,
            payload_sha256: sha256_hex(b"v2"),
            shard_index: 5,
            shard_sha256: sha256_hex(b"v2"),
            data_shards: 0,
            parity_shards: 0,
        };
        disk.write_file(
            "bkt/obj/xl.meta",
            Bytes::from(serde_json::to_vec(&meta).unwrap()),
        )
        .await
        .unwrap();
        let rb = RollbackMetaReq {
            drive_idx: 1,
            bucket: "bkt".into(),
            key: "obj".into(),
            failed_generation: 2,
            expected_version_id: None,
            preserve_version_data: false,
        };
        cluster
            .network
            .call(
                "n1",
                "n3",
                RpcFrame::new(METHOD_DISK_ROLLBACK, serde_json::to_vec(&rb).unwrap()),
            )
            .await
            .unwrap();
        assert!(matches!(
            disk.read_file("bkt/obj/xl.meta").await,
            Err(DiskError::NotFound(_))
        ));
    }

    #[tokio::test]
    async fn concurrent_writers_with_if_match_cas_serialize_linearizably() {
        let cluster = Arc::new(SimCluster::new(TopologyKind::FourByFour.spec(), 23));
        let init = cluster
            .put_object("n1", "bkt", "cas-key", b"base", PutConditions::default())
            .await
            .expect("seed base");

        let c_a = Arc::clone(&cluster);
        let c_b = Arc::clone(&cluster);
        let etag_a = init.payload_sha256.clone();
        let etag_b = init.payload_sha256;

        let (res_a, res_b) = tokio::join!(
            c_a.put_object(
                "n1",
                "bkt",
                "cas-key",
                b"writer-a",
                PutConditions {
                    if_match_sha256: Some(etag_a),
                    ..PutConditions::default()
                }
            ),
            c_b.put_object(
                "n2",
                "bkt",
                "cas-key",
                b"writer-b",
                PutConditions {
                    if_match_sha256: Some(etag_b),
                    ..PutConditions::default()
                }
            )
        );
        let successes = usize::from(res_a.is_ok()) + usize::from(res_b.is_ok());
        assert_eq!(
            successes, 1,
            "expected exactly 1 CAS winner: a={res_a:?}, b={res_b:?}"
        );
    }

    #[tokio::test]
    async fn cold_restart_preserves_missing_drive_slot_and_degraded_quorum() {
        let bucket = "cold-restart";
        let original_key = "committed-before-loss";
        let new_key = "written-after-restart";
        let original_payload = b"acknowledged before the disk failure";
        let new_payload = b"attempted with one disk missing";

        for (topology, can_write) in [
            (TopologySpec::new("1x2", 1, 2), false),
            (TopologyKind::OneByFour.spec(), true),
            (TopologyKind::FourByTwo.spec(), true),
        ] {
            let warm = SimCluster::new(topology, 10047);
            let slots = warm.drive_slots();
            let (node, drive, _) = &slots[1];
            let original = warm
                .put_object(
                    node,
                    bucket,
                    original_key,
                    original_payload,
                    PutConditions::default(),
                )
                .await
                .expect("commit before disk loss");
            let shard_path = format!("{bucket}/{original_key}/{}/part.1", original.version_id);
            let disk = &warm.nodes[node].disks[*drive];
            let original_shard = disk
                .read_durable_file_sync(&shard_path)
                .expect("original slot holds its durable shard");
            let disk_hash = disk.durable_state_hash();
            let disk_files = disk.all_files();
            warm.set_drive_offline(node, *drive, true);

            let media = warm.media();
            drop(warm);
            let cold = SimCluster::reopen(topology, 10048, &media);
            let disk = &cold.nodes[node].disks[*drive];
            let offline_slots: Vec<_> = cold
                .drive_slots()
                .into_iter()
                .filter(|(n, index, _)| cold.nodes[n].disks[*index].is_offline())
                .collect();
            assert_eq!(cold.drive_slots(), slots);

            let head = cold
                .head_object(node, bucket, original_key)
                .await
                .expect("surviving drives retain metadata read quorum");
            assert_eq!(head.version_id, original.version_id);
            assert_eq!(head.generation, original.generation);
            assert_eq!(head.orig_len, original_payload.len());

            if can_write {
                // SimCluster's GET also requires observed write-quorum commit votes.
                let got = cold
                    .get_object(node, bucket, original_key)
                    .await
                    .expect("survivors provide enough commit votes for data reads");
                assert_eq!(got.payload, original_payload);
            }

            let put = cold
                .put_object(node, bucket, new_key, new_payload, PutConditions::default())
                .await;
            if can_write {
                put.expect("surviving drives retain write quorum");
                assert_eq!(
                    cold.get_object(node, bucket, new_key)
                        .await
                        .unwrap()
                        .payload,
                    new_payload
                );
            } else {
                assert!(
                    matches!(put, Err(StoreError::WriteQuorumNotMet { .. })),
                    "one of two drives cannot acknowledge a new write: {put:?}"
                );
            }
            assert_eq!(
                cold.heal_object(node, bucket, original_key).await.unwrap(),
                0
            );
            assert_eq!(offline_slots, [slots[1].clone()]);
            assert_eq!(disk.durable_state_hash(), disk_hash);
            assert_eq!(disk.all_files(), disk_files);

            if can_write {
                cold.wipe_drive(node, *drive);
                cold.set_drive_offline(node, *drive, false);
                assert_eq!(
                    cold.heal_object(node, bucket, original_key).await.unwrap(),
                    1
                );
                assert_eq!(
                    disk.read_durable_file_sync(&shard_path),
                    Some(original_shard)
                );
            } else {
                // The model has no surviving commit proof for a blank 1x2 replacement.
                cold.set_drive_offline(node, *drive, false);
                assert_eq!(
                    cold.get_object(node, bucket, original_key)
                        .await
                        .unwrap()
                        .payload,
                    original_payload
                );
                assert!(
                    matches!(
                        cold.get_object(node, bucket, new_key).await,
                        Err(StoreError::NotFound(_))
                    ),
                    "the rejected write must stay absent after the original disk returns"
                );
            }
        }
    }

    #[tokio::test]
    async fn stale_if_match_preserves_committed_marker_across_node_restart() {
        let cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 3473);
        let bucket = "bkt";
        let key = "conditional";
        let original = cluster
            .put_object("n1", bucket, key, b"original", PutConditions::default())
            .await
            .expect("seed version before deletion");
        let marker = cluster
            .delete_object("n2", bucket, key)
            .await
            .expect("commit delete marker before node failure");

        cluster.crash_node("n2");
        let result = cluster
            .put_object(
                "n3",
                bucket,
                key,
                b"stale writer must not resurrect the key",
                PutConditions {
                    if_match_sha256: Some(original.payload_sha256),
                    ..PutConditions::default()
                },
            )
            .await;
        assert!(matches!(result, Err(StoreError::NotFound(_))), "{result:?}");

        cluster.restart_node("n2");
        for node in cluster.topology.node_ids() {
            let current = cluster
                .inspect_object_state(&node, bucket, key)
                .await
                .expect("read current metadata after restart")
                .expect("the acknowledged marker should survive");
            assert!(current.is_delete_marker, "{node}: {current:?}");
            assert_eq!(current.version_id, marker.version_id, "{node}");
            assert_eq!(current.generation, marker.generation, "{node}");
        }
    }

    #[tokio::test]
    async fn storage_nodes_reject_stale_fence_token_writes() {
        let cluster = SimCluster::new(TopologyKind::FourByFour.spec(), 27);
        cluster
            .put_object_with_explicit_fence("n1", "bkt", "fenced", b"v-new-fence", 10)
            .await
            .expect("commit with fence 10");

        let stale = cluster
            .put_object_with_explicit_fence("n2", "bkt", "fenced", b"zombie-stale-write", 5)
            .await;
        assert!(
            matches!(stale, Err(StoreError::WriteQuorumNotMet { .. })),
            "stale fence write must be rejected by storage nodes: {stale:?}"
        );
        let got = cluster
            .get_object("n3", "bkt", "fenced")
            .await
            .expect("read intact object");
        assert_eq!(got.payload, b"v-new-fence");
        let probes = cluster.probes.snapshot();
        assert!(
            probes
                .get("ecstore.stale_fence_rejected")
                .is_some_and(|s| s.pass_count > 0)
        );
    }

    #[tokio::test]
    async fn delete_object_succeeds_under_100_percent_enospc_and_reclaims_space() {
        let cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 31);
        let big = vec![0x5Au8; 16 * 1024];
        cluster
            .put_object("n1", "bkt", "obj-full", &big, PutConditions::default())
            .await
            .expect("seed large object");

        // Freeze every drive at its exact current byte usage (100% ENOSPC).
        for env in cluster.nodes.values() {
            for disk in &env.disks {
                disk.set_capacity_bytes(Some(disk.used_bytes()));
            }
        }

        // New PUT must fail because every drive is at ENOSPC.
        let blocked = cluster
            .put_object(
                "n1",
                "bkt",
                "obj-next",
                b"blocked-by-enospc",
                PutConditions::default(),
            )
            .await;
        assert!(matches!(blocked, Err(StoreError::WriteQuorumNotMet { .. })));

        // DeleteObject MUST succeed through SimCluster under 100% ENOSPC and free space.
        cluster
            .delete_object("n1", "bkt", "obj-full")
            .await
            .expect("delete_object must succeed under ENOSPC");
        assert!(matches!(
            cluster.get_object("n2", "bkt", "obj-full").await,
            Err(StoreError::NotFound(_))
        ));

        // Follow-up PUT must now succeed using the reclaimed drive space.
        cluster
            .put_object(
                "n1",
                "bkt",
                "obj-next",
                b"reclaimed-space-works",
                PutConditions::default(),
            )
            .await
            .expect("put after ENOSPC delete reclaim");
        let got = cluster.get_object("n3", "bkt", "obj-next").await.unwrap();
        assert_eq!(got.payload, b"reclaimed-space-works");
    }

    #[tokio::test]
    async fn heal_fails_closed_on_committed_object_with_unrecoverable_bitrot() {
        let cluster = SimCluster::new(TopologyKind::FourByFour.spec(), 29);
        let v1 = cluster
            .put_object("n1", "bkt", "obj", b"v1-data", PutConditions::default())
            .await
            .expect("put v1");
        let v2 = cluster
            .put_object("n1", "bkt", "obj", b"v2-data", PutConditions::default())
            .await
            .expect("put v2");
        assert!(v2.generation > v1.generation);

        // Corrupt parity_shards + 1 (= 5) shards on committed v2 so only 11 < 12 remain healthy.
        for (node_id, drive_idx, _) in cluster.drive_slots().into_iter().take(5) {
            assert!(cluster.inject_object_bitrot(
                &node_id,
                drive_idx,
                "bkt",
                "obj",
                &v2.version_id
            ));
        }

        let err = cluster.heal_object("n1", "bkt", "obj").await;
        assert!(
            matches!(
                err,
                Err(StoreError::UnrecoverableBitrot {
                    healthy: 11,
                    required: 12,
                    corrupted: 5
                })
            ),
            "expected UnrecoverableBitrot for committed unrecoverable object, got {err:?}"
        );
    }

    #[tokio::test]
    async fn heal_object_locked_enforces_lock_contention_and_renews_lease_under_slowdown() {
        let cfg = ClusterSimConfig {
            auto_advance_clock: true,
            disk_perf: Some(DiskPerfConfig::hdd_default()),
            buggify_prob: 0.0,
        };
        let cluster = SimCluster::new_with_config(TopologyKind::ThreeByTwo.spec(), 37, cfg);
        let put = cluster
            .put_object(
                "n1",
                "bkt",
                "locked-obj",
                b"important-payload",
                PutConditions::default(),
            )
            .await
            .expect("put");

        // Contention check: holding an active foreground lock on `bkt/locked-obj` MUST
        // reject `heal_object_locked` with `StoreError::LockUnavailable`.
        let fg_lock = cluster.lock_client("n1");
        let held = fg_lock
            .acquire("bkt/locked-obj", "fg-writer", 10_000, false)
            .await
            .expect("fg lock");
        let contended = cluster.heal_object_locked("n2", "bkt", "locked-obj").await;
        assert!(
            matches!(contended, Err(StoreError::LockUnavailable(_))),
            "expected LockUnavailable while lock held, got {contended:?}"
        );
        fg_lock.release(&held).await;

        // Wipe 2 drives and apply heavy 40x gray slowdown so repair spans > 2.5s virtual time,
        // exercising automatic lease renewal inside `heal_object_locked`.
        cluster.wipe_drive("n2", 0);
        cluster.wipe_drive("n3", 0);
        cluster.set_drive_gray_slowdown("n2", 0, 40);
        cluster.set_drive_gray_slowdown("n3", 0, 40);
        let healed = cluster
            .heal_object_locked("n1", "bkt", "locked-obj")
            .await
            .expect("heal with lease renewal");
        assert_eq!(healed, 2);

        // Also verify wiped drives + bitrot past parity reports total missing/corrupted > 0.
        cluster.wipe_drive("n2", 0);
        cluster.wipe_drive("n3", 0);
        assert!(cluster.inject_object_bitrot("n1", 0, "bkt", "locked-obj", &put.version_id));
        assert!(cluster.inject_object_bitrot("n1", 1, "bkt", "locked-obj", &put.version_id));
        let unrec = cluster.heal_object_locked("n1", "bkt", "locked-obj").await;
        assert!(
            matches!(
                unrec,
                Err(StoreError::UnrecoverableBitrot {
                    healthy: 2,
                    required: 3,
                    corrupted: 4
                })
            ),
            "expected corrupted=4 (2 wiped + 2 bitrot), got {unrec:?}"
        );
    }

    #[tokio::test]
    async fn bug15_partitioned_unversioned_overwrite_then_delete_adopts_superseded_null_generation()
    {
        let cluster = SimCluster::new(TopologyKind::FourByFour.spec(), 1501);
        let bucket = "bug15-unversioned";
        let key = "overwrite-then-delete";

        // 1. Seed v1 (gen=1) on all 16 drives.
        let v1 = cluster
            .put_object("n1", bucket, key, b"null-gen-1", PutConditions::default())
            .await
            .expect("put v1");
        assert_eq!(v1.generation, 1);

        // 2. Partition/take lagging drive n4:data0 offline during overwrite + absence-delete.
        cluster.set_drive_offline("n4", 0, true);
        let v2 = cluster
            .put_object(
                "n1",
                bucket,
                key,
                b"null-gen-2-overwrite",
                PutConditions::default(),
            )
            .await
            .expect("overwrite v2 on quorum");
        assert_eq!(v2.generation, 2);
        assert_ne!(v1.version_id, v2.version_id);

        let delete_gen = cluster
            .delete_object_unversioned_absence("n1", bucket, key)
            .await
            .expect("unversioned absence-delete on quorum");
        assert_eq!(delete_gen, 3);

        // 3. Rejoin lagging drive (still holding strictly older superseded gen=1 / v1 data_dir).
        cluster.set_drive_offline("n4", 0, false);
        let lagging_meta: XlMeta = serde_json::from_slice(
            &cluster.nodes["n4"].disks[0]
                .read_file(&format!("{bucket}/{key}/xl.meta"))
                .await
                .expect("lagging drive still holds gen=1 xl.meta"),
        )
        .expect("decode lagging xl.meta");
        assert_eq!(lagging_meta.generation, 1);
        assert_eq!(lagging_meta.version_id, v1.version_id);

        // DeleteBucket must fail BEFORE recovery because lagging drive still has stale gen=1.
        assert!(matches!(
            cluster
                .delete_bucket("n1", bucket)
                .await
                .expect("delete_bucket"),
            DeleteBucketOutcome::BucketNotEmpty { .. }
        ));

        // 4. Bug #15 fix: delete recovery adopts the strictly older superseded null generation
        //    cleanly instead of parking as BlockedDeleteGenerationConflict!
        let outcome = cluster
            .recover_unversioned_delete("n1", bucket, key, delete_gen)
            .await
            .expect("recover unversioned delete");
        assert_eq!(
            outcome,
            DeleteRecoveryOutcome::AdoptedAndSettled {
                superseded_drives_adopted: 1,
                rollback_backups_settled: 0,
            }
        );
        assert!(matches!(
            cluster.get_object("n2", bucket, key).await,
            Err(StoreError::NotFound(_))
        ));
        assert!(
            cluster
                .list_objects("n1", bucket)
                .await
                .expect("list")
                .is_empty()
        );
        assert_eq!(
            cluster
                .delete_bucket("n1", bucket)
                .await
                .expect("delete_bucket"),
            DeleteBucketOutcome::Deleted
        );

        // Crash & reboot every drive: bucket deletion must remain durable!
        for env in cluster.nodes.values() {
            for disk in &env.disks {
                disk.crash_and_reboot();
            }
        }
        assert_eq!(
            cluster
                .delete_bucket("n1", bucket)
                .await
                .expect("delete_bucket after reboot"),
            DeleteBucketOutcome::Deleted
        );

        // Negative control: a strictly NEWER live generation (> delete_gen) on a drive MUST
        // still park fail-closed as BlockedDeleteGenerationConflict!
        let conflict_bucket = "bug15-newer-conflict";
        let conflict_key = "newer-live-incarnation";
        cluster
            .put_object(
                "n1",
                conflict_bucket,
                conflict_key,
                b"v1",
                PutConditions::default(),
            )
            .await
            .expect("put v1");
        let stale_del_gen = cluster
            .delete_object_unversioned_absence("n1", conflict_bucket, conflict_key)
            .await
            .expect("delete v1");
        assert_eq!(stale_del_gen, 2);
        // Simulate a newer incarnation written on one drive with gen=3 > stale_del_gen=2.
        let newer_meta = XlMeta {
            bucket: conflict_bucket.into(),
            key: conflict_key.into(),
            version_id: "newer-v3".into(),
            generation: 3,
            fence_token: 0,
            is_delete_marker: false,
            orig_len: 4,
            payload_sha256: sha256_hex(b"live"),
            shard_index: 0,
            shard_sha256: sha256_hex(b"live"),
            data_shards: 0,
            parity_shards: 0,
        };
        let d0 = &cluster.nodes["n1"].disks[0];
        d0.create_dir_all(&format!("{conflict_bucket}/{conflict_key}"))
            .await
            .unwrap();
        d0.write_file(
            &format!("{conflict_bucket}/{conflict_key}/xl.meta"),
            Bytes::from(serde_json::to_vec(&newer_meta).unwrap()),
        )
        .await
        .unwrap();
        let blocked = cluster
            .recover_unversioned_delete("n1", conflict_bucket, conflict_key, stale_del_gen)
            .await
            .expect("recover must classify conflict");
        assert_eq!(
            blocked,
            DeleteRecoveryOutcome::BlockedDeleteGenerationConflict {
                conflicting_generation: 3,
                delete_generation: 2,
            }
        );
    }

    #[tokio::test]
    async fn bug18a_partitioned_overwrite_reclaims_divergent_rollback_backup() {
        let cluster = SimCluster::new(TopologyKind::FourByFour.spec(), 1801);
        let bucket = "bug18a-rollback";
        let key = "divergent-overwrite";

        // 1. Put v1 (D1, gen=1) across all 16 drives.
        let v1 = cluster
            .put_object("n1", bucket, key, b"payload-v1", PutConditions::default())
            .await
            .expect("put v1");

        // 2. Partition lagging drive n4:data0 during v2 (D2, gen=2).
        cluster.set_drive_offline("n4", 0, true);
        let v2 = cluster
            .put_object("n1", bucket, key, b"payload-v2", PutConditions::default())
            .await
            .expect("put v2");
        assert_eq!(v2.generation, 2);

        // 3. Rejoin n4:data0; v3 (D3, gen=3) commits on quorum while n4:data0 records a lagging
        //    rollback_dir/xl.meta.bkp whose old_data_dir (D1) != quorum data_dir (D3) AND != D2!
        cluster.set_drive_offline("n4", 0, false);
        cluster.set_drive_offline("n4", 0, true);
        let v3 = cluster
            .put_object(
                "n1",
                bucket,
                key,
                b"payload-v3-quorum",
                PutConditions::default(),
            )
            .await
            .expect("put v3");
        assert_eq!(v3.generation, 3);
        cluster.set_drive_offline("n4", 0, false);

        let divergent_bkp = RollbackBackupMeta {
            bucket: bucket.into(),
            key: key.into(),
            old_data_dir: v1.version_id.clone(),
            old_generation: v1.generation,
            new_data_dir: v3.version_id.clone(),
            new_generation: v3.generation,
            is_pure_write_rollback: true,
        };
        cluster
            .write_rollback_backup("n4", 0, bucket, key, "rb-divergent-18a", &divergent_bkp)
            .await
            .expect("plant divergent rollback backup");

        // 4. Reclaim divergent rollback backups and heal lagging drive to quorum D3.
        let reclaimed = cluster
            .reclaim_divergent_rollback_backups("n1", bucket, key)
            .await
            .expect("reclaim divergent rollback backups");
        assert!(reclaimed >= 1);

        // Verify zero rollback backups or obsolete D1 shards remain on n4:data0 and full convergence.
        let n4_files = cluster.nodes["n4"].disks[0].all_files();
        assert!(
            !n4_files.iter().any(|p| p.contains("xl.meta.bkp")),
            "lagging rollback_dir/xl.meta.bkp was not reclaimed: {n4_files:?}"
        );
        assert!(
            !n4_files.iter().any(|p| p.contains(&v1.version_id)),
            "obsolete old_data_dir shard was not reclaimed: {n4_files:?}"
        );
        let got = cluster
            .get_object("n2", bucket, key)
            .await
            .expect("read v3");
        assert_eq!(got.payload, b"payload-v3-quorum");
        let errors = cluster
            .verify_cluster_convergence(bucket, &[key.to_string()])
            .await;
        assert!(errors.is_empty(), "{errors:?}");

        // Negative control: a rollback backup pointing at live quorum_data_dir (old_gen == quorum_gen)
        // MUST NOT destroy the live quorum data dir!
        let live_guard_bkp = RollbackBackupMeta {
            bucket: bucket.into(),
            key: key.into(),
            old_data_dir: v3.version_id.clone(),
            old_generation: v3.generation,
            new_data_dir: "uncommitted-v4".into(),
            new_generation: v3.generation + 1,
            is_pure_write_rollback: true,
        };
        cluster
            .write_rollback_backup("n4", 0, bucket, key, "rb-live-guard", &live_guard_bkp)
            .await
            .expect("plant live guard rollback backup");
        let reclaimed_live = cluster
            .reclaim_divergent_rollback_backups("n1", bucket, key)
            .await
            .expect("reclaim check");
        assert_eq!(reclaimed_live, 0);
        assert_eq!(
            cluster.get_object("n3", bucket, key).await.unwrap().payload,
            b"payload-v3-quorum"
        );
    }

    #[tokio::test]
    async fn issue_11012_committed_delete_retries_colocated_backup_after_reboot() {
        use rustfs_dst_runtime::disk::DiskFaultConfig;

        let cluster = SimCluster::new(TopologyKind::FourByTwo.spec(), 11012);
        let bucket = "delete-recovery";
        let key = "object";
        let old = cluster
            .put_object("n1", bucket, key, b"old", PutConditions::default())
            .await
            .unwrap();
        let current = cluster
            .put_object("n1", bucket, key, b"current", PutConditions::default())
            .await
            .unwrap();
        let disk = &cluster.nodes["n4"].disks[1];
        let dir = format!("{bucket}/{key}/{}", current.version_id);
        let part = format!("{dir}/part.1");
        let shard = disk.read_file(&part).await.unwrap();
        let generation = cluster
            .delete_object_unversioned_absence("n1", bucket, key)
            .await
            .unwrap();

        // Recreate one unfinished drive. DST represents rollback evidence by generations,
        // while the marker is a physical co-resident file, not the authority to delete.
        let backup = RollbackBackupMeta {
            bucket: bucket.into(),
            key: key.into(),
            old_data_dir: old.version_id,
            old_generation: old.generation,
            new_data_dir: current.version_id.clone(),
            new_generation: current.generation,
            is_pure_write_rollback: true,
        };
        cluster
            .write_rollback_backup("n4", 1, bucket, key, &current.version_id, &backup)
            .await
            .unwrap();
        let marker = format!("{dir}/recovery-delete-data.{}", cluster.rng.gen_uuid_v4());
        for (path, bytes) in [(&part, shard), (&marker, Bytes::new())] {
            disk.write_file(path, bytes).await.unwrap();
            disk.fsync_file(path).await.unwrap();
        }
        disk.fsync_dir(&dir).await.unwrap();
        disk.set_faults(DiskFaultConfig {
            write_error_prob: 1.0,
            ..Default::default()
        });
        assert!(matches!(
            cluster
                .recover_unversioned_delete("n1", bucket, key, generation)
                .await,
            Err(StoreError::Internal(_))
        ));
        disk.set_faults(DiskFaultConfig::default());
        disk.crash_and_reboot();
        for path in [part, marker, format!("{dir}/xl.meta.bkp")] {
            assert!(
                disk.read_file(&path).await.is_ok(),
                "missing {path} before retry"
            );
        }

        for expected in [1, 0] {
            assert_eq!(
                cluster
                    .recover_unversioned_delete("n2", bucket, key, generation)
                    .await
                    .unwrap(),
                DeleteRecoveryOutcome::AdoptedAndSettled {
                    superseded_drives_adopted: 0,
                    rollback_backups_settled: expected,
                }
            );
            disk.crash_and_reboot();
            assert!(matches!(
                disk.list_dir(&dir).await,
                Err(DiskError::NotFound(_))
            ));
        }
        assert_eq!(
            cluster.delete_bucket("n1", bucket).await.unwrap(),
            DeleteBucketOutcome::Deleted
        );
    }

    #[tokio::test]
    async fn bug18b_committed_absence_delete_settles_pure_write_rollback_backups_for_delete_bucket()
    {
        let cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 1802);
        let bucket = "bug18b-delete-bucket";
        let key = "pure-write-rollback";

        let v1 = cluster
            .put_object("n1", bucket, key, b"v1-data", PutConditions::default())
            .await
            .expect("put v1");
        let v2 = cluster
            .put_object("n1", bucket, key, b"v2-data", PutConditions::default())
            .await
            .expect("put v2");

        // Plant stranded pure write rollback backups on two drives before committed absence-delete.
        let pure_bkp = RollbackBackupMeta {
            bucket: bucket.into(),
            key: key.into(),
            old_data_dir: v1.version_id.clone(),
            old_generation: v1.generation,
            new_data_dir: v2.version_id.clone(),
            new_generation: v2.generation,
            is_pure_write_rollback: true,
        };
        cluster
            .write_rollback_backup("n2", 0, bucket, key, "rb-write-0", &pure_bkp)
            .await
            .expect("plant backup 0");
        cluster
            .write_rollback_backup("n3", 1, bucket, key, "rb-write-1", &pure_bkp)
            .await
            .expect("plant backup 1");

        // Commit unversioned absence-delete across quorum.
        let delete_gen = cluster
            .delete_object_unversioned_absence("n1", bucket, key)
            .await
            .expect("absence delete");
        assert_eq!(delete_gen, 3);

        // Before recovery, DeleteBucket fails with BucketNotEmpty due to stranded rollback backups.
        assert!(matches!(
            cluster
                .delete_bucket("n1", bucket)
                .await
                .expect("pre-recovery delete_bucket"),
            DeleteBucketOutcome::BucketNotEmpty { .. }
        ));

        // Bug #18B fix: delete recovery settles pure write rollback backups cleanly instead of
        // returning DeleteRecoveryLegacyAmbiguous, allowing DeleteBucket to succeed!
        let settled = cluster
            .recover_unversioned_delete("n1", bucket, key, delete_gen)
            .await
            .expect("settle rollback backups");
        assert_eq!(
            settled,
            DeleteRecoveryOutcome::AdoptedAndSettled {
                superseded_drives_adopted: 0,
                rollback_backups_settled: 2,
            }
        );
        assert_eq!(
            cluster
                .delete_bucket("n1", bucket)
                .await
                .expect("delete_bucket"),
            DeleteBucketOutcome::Deleted
        );

        // Negative control: unknown non-rollback legacy residue MUST still fail closed as
        // DeleteRecoveryLegacyAmbiguous and block DeleteBucket!
        let legacy_bucket = "bug18b-unknown-legacy";
        let legacy_key = "unknown-residue";
        cluster
            .put_object(
                "n1",
                legacy_bucket,
                legacy_key,
                b"live",
                PutConditions::default(),
            )
            .await
            .expect("put");
        let legacy_del_gen = cluster
            .delete_object_unversioned_absence("n1", legacy_bucket, legacy_key)
            .await
            .expect("absence delete");
        let d = &cluster.nodes["n2"].disks[0];
        d.create_dir_all(&format!("{legacy_bucket}/{legacy_key}"))
            .await
            .unwrap();
        d.write_file(
            &format!("{legacy_bucket}/{legacy_key}/unknown-legacy.dat"),
            Bytes::from_static(b"ambiguous-user-file"),
        )
        .await
        .unwrap();
        let ambiguous = cluster
            .recover_unversioned_delete("n1", legacy_bucket, legacy_key, legacy_del_gen)
            .await
            .expect("classify unknown legacy");
        assert!(matches!(
            ambiguous,
            DeleteRecoveryOutcome::DeleteRecoveryLegacyAmbiguous {
                ref residue_entry,
                ..
            } if residue_entry == "unknown-legacy.dat"
        ));
        assert!(matches!(
            cluster
                .delete_bucket("n1", legacy_bucket)
                .await
                .expect("delete_bucket"),
            DeleteBucketOutcome::BucketNotEmpty { .. }
        ));
    }

    #[tokio::test]
    async fn bug22a_deleted_bucket_hints_dropped_on_bucket_not_found_with_zero_leaked_pending_keys()
    {
        let cluster = SimCluster::new(TopologyKind::FourByFour.spec(), 2201);
        let set0 = ErasureSetId {
            pool_idx: 0,
            set_idx: 0,
        };

        // Seed and delete `deleted-bkt` so it no longer exists on any drive, and keep `live-bkt` alive.
        cluster
            .put_object(
                "n1",
                "deleted-bkt",
                "stale-key",
                b"ephemeral",
                PutConditions::default(),
            )
            .await
            .expect("put deleted-bkt");
        cluster
            .delete_object_unversioned_absence("n1", "deleted-bkt", "stale-key")
            .await
            .expect("delete stale-key");
        assert_eq!(
            cluster
                .delete_bucket("n1", "deleted-bkt")
                .await
                .expect("delete bucket"),
            DeleteBucketOutcome::Deleted
        );

        cluster
            .put_object(
                "n1",
                "live-bkt",
                "live-key",
                b"stay-alive",
                PutConditions::default(),
            )
            .await
            .expect("put live-bkt");

        // Bug #22A fixed runtime: stale hints for deleted & retired buckets MUST be dropped on
        // `BucketNotFound` with zero leaked `pending_keys` and zero `failed_spins`.
        let mut fixed = DeleteRecoveryRuntime::new(DeleteRecoveryRuntimeMode::Fixed);
        fixed.enqueue_hint(set0, "deleted-bkt", "stale-key", 2, 0);
        fixed.enqueue_hint(set0, "retired-bkt", "retired-key", 5, 0);
        assert_eq!(fixed.pending_count(), 2);

        let step = fixed.poll_due(set0, &cluster, "n1", 0).await;
        assert_eq!(
            step,
            vec![
                DeleteRecoveryStepResult::DroppedBucketNotFound {
                    bucket: "deleted-bkt".to_string(),
                    key: "stale-key".to_string(),
                },
                DeleteRecoveryStepResult::DroppedBucketNotFound {
                    bucket: "retired-bkt".to_string(),
                    key: "retired-key".to_string(),
                },
            ]
        );
        let metrics = fixed.metrics();
        assert_eq!(metrics.pending_keys, 0);
        assert_eq!(metrics.dropped_bucket_not_found, 2);
        assert_eq!(metrics.failed_spins, 0);

        // Subsequent polls perform zero work (no failed spin).
        for tick in 1..=10u64 {
            assert!(
                fixed
                    .poll_due(set0, &cluster, "n1", tick * 5_000)
                    .await
                    .is_empty()
            );
        }
        assert_eq!(fixed.metrics().pending_keys, 0);
        assert_eq!(fixed.metrics().failed_spins, 0);

        // Partition safety guard: when 2/4 nodes are partitioned (`MissingQuorum`), a live bucket's
        // hint MUST park as `MissingQuorum` and NEVER be falsely dropped as `BucketNotFound`.
        fixed.enqueue_hint(set0, "live-bkt", "live-key", 2, 60_000);
        cluster.network.isolate_node("n3");
        cluster.network.isolate_node("n4");
        let part_step = fixed.poll_due(set0, &cluster, "n1", 60_000).await;
        assert!(matches!(
            part_step.as_slice(),
            [DeleteRecoveryStepResult::ParkedMissingQuorum { bucket, .. }] if bucket == "live-bkt"
        ));
        assert_eq!(fixed.pending_count(), 1);
        assert_eq!(fixed.metrics().dropped_bucket_not_found, 2);
        cluster.network.heal_all();

        // Negative control (pre-04a97e686 legacy runtime): requeues `BucketNotFound` hints forever,
        // leaking `pending_keys` and spinning `failed_spins`.
        let mut legacy = DeleteRecoveryRuntime::new(DeleteRecoveryRuntimeMode::LegacyPreBug22);
        legacy.enqueue_hint(set0, "deleted-bkt", "stale-key", 2, 0);
        legacy.enqueue_hint(set0, "retired-bkt", "retired-key", 5, 0);
        for now_ms in [0u64, 1_000, 3_000, 7_000, 15_000, 31_000] {
            let _ = legacy.poll_due(set0, &cluster, "n1", now_ms).await;
        }
        let legacy_m = legacy.metrics();
        assert_eq!(
            legacy_m.pending_keys, 2,
            "legacy negative control must leak pending_keys"
        );
        assert_eq!(legacy_m.dropped_bucket_not_found, 0);
        assert!(
            legacy_m.failed_spins >= 10,
            "legacy negative control must spin failed count: {legacy_m:?}"
        );
    }

    #[tokio::test]
    async fn bug22b_remote_peer_return_immediately_wakes_missing_quorum_waiters_on_affected_set() {
        let cluster = SimCluster::new(TopologyKind::FourByFour.spec(), 2202);
        let set0 = ErasureSetId {
            pool_idx: 0,
            set_idx: 0,
        };
        let unrelated_set = ErasureSetId {
            pool_idx: 1,
            set_idx: 0,
        };
        let bucket = "bug22b-wake";
        let key = "partition-deleted";

        cluster
            .put_object("n1", bucket, key, b"payload-22b", PutConditions::default())
            .await
            .expect("seed object");

        // Partition remote peer `n4` and execute quorum absence-delete with durable receipt.
        cluster.network.isolate_node("n4");
        let del = cluster
            .delete_object_unversioned_absence_with_receipt("n1", bucket, key)
            .await
            .expect("quorum delete while n4 partitioned");
        assert!(del.pending_recovery);
        assert_eq!(del.acked_drives, 12);
        assert_eq!(del.missing_drives, 4);

        // Also partition `n3` so recovery hits strict MissingQuorum (8/16 drives) and backs off
        // exponentially across multiple polls (backoff grows to 16_000ms -> next_retry=30_000ms).
        cluster.network.isolate_node("n3");

        let mut fixed = DeleteRecoveryRuntime::new(DeleteRecoveryRuntimeMode::Fixed);
        fixed.enqueue_hint(set0, bucket, key, del.receipt.delete_generation, 0);
        fixed.enqueue_hint(unrelated_set, "other-bkt", "other-key", 2, 0);

        for t in [0u64, 1_000, 3_000, 7_000, 15_000] {
            let _ = fixed.poll_due(set0, &cluster, "n1", t).await;
        }
        // Park unrelated set waiter too so we prove wakeups are strictly scoped to the affected set.
        let _ = fixed.poll_due(unrelated_set, &cluster, "n1", 0).await;
        let pending_before = fixed.pending_for_set(set0);
        assert_eq!(pending_before.len(), 1);
        assert!(pending_before[0].waiting_missing_quorum);
        assert_eq!(pending_before[0].next_retry_at_ms, 31_000);
        let unrelated_next_before = fixed.pending_for_set(unrelated_set)[0].next_retry_at_ms;

        // Remote peers `n3` & `n4` return at t=15_250ms — 15.75s BEFORE exponential backoff or
        // 30s local-only inventory refresh would fire!
        let t_return = 15_250u64;
        cluster.network.heal_all();
        let woken = fixed.on_remote_peer_returned(set0, "n4", t_return);
        assert_eq!(woken, 1);
        assert_eq!(
            fixed.pending_for_set(unrelated_set)[0].next_retry_at_ms,
            unrelated_next_before,
            "returning peer on set0 must not spuriously wake unrelated set"
        );

        let wake_res = fixed.poll_due(set0, &cluster, "n1", t_return).await;
        assert_eq!(
            wake_res,
            vec![DeleteRecoveryStepResult::Settled {
                bucket: bucket.to_string(),
                key: key.to_string(),
            }]
        );
        assert!(fixed.pending_for_set(set0).is_empty());
        assert_eq!(fixed.metrics().settled_keys, 1);
        assert_eq!(fixed.metrics().remote_peer_wakeups, 1);
        assert_eq!(
            cluster
                .delete_bucket("n1", bucket)
                .await
                .expect("delete bucket after prompt wake"),
            DeleteBucketOutcome::Deleted
        );

        // Negative control (pre-04a97e686 legacy runtime): ignores remote peer return so the
        // `MissingQuorum` waiter remains stalled through t=29_000ms until backoff/30s refresh.
        let neg_cluster = SimCluster::new(TopologyKind::FourByFour.spec(), 2202);
        neg_cluster
            .put_object("n1", bucket, key, b"payload-22b", PutConditions::default())
            .await
            .expect("seed neg object");
        neg_cluster.network.isolate_node("n4");
        let neg_del = neg_cluster
            .delete_object_unversioned_absence_with_receipt("n1", bucket, key)
            .await
            .expect("neg quorum delete");
        neg_cluster.network.isolate_node("n3");

        let mut legacy = DeleteRecoveryRuntime::new(DeleteRecoveryRuntimeMode::LegacyPreBug22);
        legacy.enqueue_hint(set0, bucket, key, neg_del.receipt.delete_generation, 0);
        for t in [0u64, 1_000, 3_000, 7_000, 15_000] {
            let _ = legacy.poll_due(set0, &neg_cluster, "n1", t).await;
        }
        neg_cluster.network.heal_all();
        assert_eq!(legacy.on_remote_peer_returned(set0, "n4", t_return), 0);
        for t in [t_return, 20_000, 29_000] {
            assert!(
                legacy
                    .poll_due(set0, &neg_cluster, "n1", t)
                    .await
                    .is_empty(),
                "legacy runtime must remain stalled before backoff/30s refresh"
            );
        }
        assert_eq!(legacy.pending_count(), 1);
        assert_eq!(legacy.metrics().settled_keys, 0);
        assert!(matches!(
            neg_cluster.delete_bucket("n1", bucket).await.unwrap(),
            DeleteBucketOutcome::BucketNotEmpty { .. }
        ));
    }

    #[tokio::test]
    async fn bug22c_delete_bucket_immediately_settles_partition_healed_recovery_and_preserves_raw_residue()
     {
        let cluster = SimCluster::new(TopologyKind::FourByFour.spec(), 2203);
        let bucket = "bug22c-immediate-delete";

        let v1 = cluster
            .put_object("n1", bucket, "k1", b"obj1-v1", PutConditions::default())
            .await
            .expect("put k1");
        let v2_old = cluster
            .put_object("n1", bucket, "k2", b"obj2-v1", PutConditions::default())
            .await
            .expect("put k2 v1");
        let v2_new = cluster
            .put_object("n1", bucket, "k2", b"obj2-v2", PutConditions::default())
            .await
            .expect("put k2 v2");
        let pure_rb = RollbackBackupMeta {
            bucket: bucket.to_string(),
            key: "k2".to_string(),
            old_data_dir: v2_old.version_id.clone(),
            old_generation: v2_old.generation,
            new_data_dir: v2_new.version_id.clone(),
            new_generation: v2_new.generation,
            is_pure_write_rollback: true,
        };
        cluster
            .write_rollback_backup("n4", 0, bucket, "k2", "rb-22c", &pure_rb)
            .await
            .expect("plant pure rollback backup on n4");

        // Partition `n4` and quorum-delete both objects with pending delete-recovery receipts.
        cluster.network.isolate_node("n4");
        let d1 = cluster
            .delete_object_unversioned_absence_with_receipt("n1", bucket, "k1")
            .await
            .expect("delete k1");
        let d2 = cluster
            .delete_object_unversioned_absence_with_receipt("n1", bucket, "k2")
            .await
            .expect("delete k2");
        assert!(d1.pending_recovery && d2.pending_recovery);

        // Heal partition: `n4` still holds stale `v1` + `v2_new` + rollback backup, while `n1..n3`
        // hold delete-recovery receipts.
        cluster.network.heal_all();
        assert_eq!(
            serde_json::from_slice::<XlMeta>(
                &cluster.nodes["n4"].disks[0]
                    .read_file(&format!("{bucket}/k1/xl.meta"))
                    .await
                    .expect("n4 stale k1")
            )
            .unwrap()
            .version_id,
            v1.version_id
        );

        // Pre-Bug #22C naive `delete_bucket` fails with `BucketNotEmpty` (`orphan_directory`).
        assert!(matches!(
            cluster
                .delete_bucket("n1", bucket)
                .await
                .expect("naive delete_bucket"),
            DeleteBucketOutcome::BucketNotEmpty { .. }
        ));

        // Bug #22C ordinary `DeleteBucket` IMMEDIATELY settles pending recovery receipts & stale
        // copies without waiting for background recovery, returning HTTP 200 Deleted!
        let res = cluster
            .delete_bucket_with_recovery_settlement("n1", bucket)
            .await
            .expect("immediate delete_bucket_with_recovery_settlement");
        assert_eq!(res.http_status, 200);
        assert_eq!(res.outcome, DeleteBucketOutcome::Deleted);
        assert_eq!(res.settled_keys, 2);
        assert_eq!(res.settled_stale_copies, 8);
        assert_eq!(res.cleaned_receipts, 24);
        assert!(res.preserved_raw_residue.is_empty());

        // Crash & reboot every drive: bucket deletion must remain durable!
        for env in cluster.nodes.values() {
            for disk in &env.disks {
                disk.crash_and_reboot();
            }
        }
        assert!(!cluster.bucket_exists("n1", bucket).await.unwrap());

        // Raw metadata-less residue negative control: `DeleteBucket` MUST settle quorum-deleted
        // recovery entries while leaving raw metadata-less files & directories 100% untouched
        // and failing closed with HTTP 409 `BucketNotEmpty`.
        let raw_bkt = "bug22c-raw-residue";
        cluster
            .put_object(
                "n1",
                raw_bkt,
                "deleted-key",
                b"to-be-settled",
                PutConditions::default(),
            )
            .await
            .expect("put deleted-key");
        cluster.network.isolate_node("n4");
        cluster
            .delete_object_unversioned_absence_with_receipt("n1", raw_bkt, "deleted-key")
            .await
            .expect("quorum delete deleted-key");
        cluster.network.heal_all();

        let raw_dir_payload = b"raw-metadata-less-dir-blob";
        let raw_file_payload = b"raw-top-level-blob";
        let d_raw_dir = &cluster.nodes["n2"].disks[0];
        d_raw_dir
            .create_dir_all(&format!("{raw_bkt}/raw-orphan-dir"))
            .await
            .unwrap();
        d_raw_dir
            .write_file(
                &format!("{raw_bkt}/raw-orphan-dir/blob.dat"),
                Bytes::from_static(raw_dir_payload),
            )
            .await
            .unwrap();
        d_raw_dir
            .fsync_file(&format!("{raw_bkt}/raw-orphan-dir/blob.dat"))
            .await
            .unwrap();
        fsync_dir_chain(d_raw_dir, &format!("{raw_bkt}/raw-orphan-dir"))
            .await
            .unwrap();

        let d_raw_file = &cluster.nodes["n3"].disks[1];
        d_raw_file
            .write_file(
                &format!("{raw_bkt}/raw-top-level.bin"),
                Bytes::from_static(raw_file_payload),
            )
            .await
            .unwrap();
        d_raw_file
            .fsync_file(&format!("{raw_bkt}/raw-top-level.bin"))
            .await
            .unwrap();
        fsync_dir_chain(d_raw_file, raw_bkt).await.unwrap();

        let blocked = cluster
            .delete_bucket_with_recovery_settlement("n1", raw_bkt)
            .await
            .expect("raw residue delete_bucket");
        assert_eq!(blocked.http_status, 409);
        assert!(matches!(
            blocked.outcome,
            DeleteBucketOutcome::BucketNotEmpty { .. }
        ));
        assert_eq!(blocked.settled_keys, 1);
        assert_eq!(
            blocked.preserved_raw_residue,
            vec![
                "raw-orphan-dir".to_string(),
                "raw-top-level.bin".to_string(),
            ]
        );

        // Verify raw metadata-less residue survived intact even across crash & reboot!
        for env in cluster.nodes.values() {
            for disk in &env.disks {
                disk.crash_and_reboot();
            }
        }
        assert_eq!(
            cluster.nodes["n2"].disks[0]
                .read_file(&format!("{raw_bkt}/raw-orphan-dir/blob.dat"))
                .await
                .expect("raw dir file intact"),
            Bytes::from_static(raw_dir_payload)
        );
        assert_eq!(
            cluster.nodes["n3"].disks[1]
                .read_file(&format!("{raw_bkt}/raw-top-level.bin"))
                .await
                .expect("raw top-level file intact"),
            Bytes::from_static(raw_file_payload)
        );
    }

    #[tokio::test]
    async fn bug22d_multi_receipt_adopt_commit_selects_per_copy_authority_and_classifies_witness_only_null_conflict()
     {
        let cluster = SimCluster::new(TopologyKind::FourByFour.spec(), 2204);
        let set0 = ErasureSetId {
            pool_idx: 0,
            set_idx: 0,
        };
        let bucket = "bug22d-multi-receipt";
        let key = "divergent-copies";

        // 1. Seed v1 (gen=1) everywhere, take n4:data0 offline (retains v1/gen=1).
        let v1 = cluster
            .put_object("n1", bucket, key, b"copy-v1", PutConditions::default())
            .await
            .expect("put v1");
        cluster.set_drive_offline("n4", 0, true);

        // 2. Overwrite to v2 (gen=2), then take n4:data1 offline (retains v2/gen=2).
        let v2 = cluster
            .put_object("n1", bucket, key, b"copy-v2", PutConditions::default())
            .await
            .expect("put v2");
        assert_eq!(v2.generation, 2);
        cluster.set_drive_offline("n4", 1, true);

        // 3. Quorum absence-delete across remaining 14 drives (delete_gen=3).
        let del_gen = cluster
            .delete_object_unversioned_absence("n1", bucket, key)
            .await
            .expect("quorum absence delete");
        assert_eq!(del_gen, 3);

        // Bring both lagging drives back online and plant TWO distinct peer CommitAuthority
        // receipts: R1 on `n1` (delete_gen=2, matches v1) and R2 on `n2`/`n3` (delete_gen=3, matches v2).
        cluster.set_drive_offline("n4", 0, false);
        cluster.set_drive_offline("n4", 1, false);

        let rcpt_n1_v1 = DeleteReceipt {
            receipt_id: "rcpt-01-v1".to_string(),
            authority_peer: "n1".to_string(),
            bucket: bucket.to_string(),
            key: key.to_string(),
            delete_generation: 2,
            target_version_id: Some(v1.version_id.clone()),
            kind: DeleteReceiptKind::CommitAuthority,
        };
        let rcpt_n2_v2 = DeleteReceipt {
            receipt_id: "rcpt-02-v2".to_string(),
            authority_peer: "n2".to_string(),
            bucket: bucket.to_string(),
            key: key.to_string(),
            delete_generation: 3,
            target_version_id: Some(v2.version_id.clone()),
            kind: DeleteReceiptKind::CommitAuthority,
        };
        for drive_idx in 0..4 {
            cluster
                .plant_delete_receipt("n1", drive_idx, bucket, key, &rcpt_n1_v1)
                .await
                .expect("plant R1 on n1");
            cluster
                .plant_delete_receipt("n2", drive_idx, bucket, key, &rcpt_n2_v2)
                .await
                .expect("plant R2 on n2");
            cluster
                .plant_delete_receipt("n3", drive_idx, bucket, key, &rcpt_n2_v2)
                .await
                .expect("plant R2 on n3");
        }

        // Negative control A: legacy single-receipt selection picks R1 (gen=2) globally and fails
        // on n4:data1 (v2, gen=2) with `OutdatedXLMeta`!
        let legacy_err = cluster
            .recover_unversioned_delete_multi_receipt(
                "n1",
                bucket,
                key,
                None,
                AdoptCommitSelectionMode::LegacySingleReceipt,
            )
            .await
            .expect_err("legacy single-receipt must fail with OutdatedXLMeta");
        assert!(matches!(
            legacy_err,
            StoreError::OutdatedXLMeta {
                drive_slot: 13,
                local_generation: 2,
                receipt_delete_generation: 2,
                receipt_kind: DeleteReceiptKind::CommitAuthority,
            }
        ));

        // Verify per-copy matching authority selection cleanly on an identical fresh cluster so
        // BOTH n4:data0 (v1 -> n1/R1) and n4:data1 (v2 -> n2/R2) adopt in a single pass!
        let fresh = SimCluster::new(TopologyKind::FourByFour.spec(), 2204);
        let fv1 = fresh
            .put_object("n1", bucket, key, b"copy-v1", PutConditions::default())
            .await
            .expect("put fv1");
        fresh.set_drive_offline("n4", 0, true);
        let fv2 = fresh
            .put_object("n1", bucket, key, b"copy-v2", PutConditions::default())
            .await
            .expect("put fv2");
        fresh.set_drive_offline("n4", 1, true);
        fresh
            .delete_object_unversioned_absence("n1", bucket, key)
            .await
            .expect("fresh absence delete");
        fresh.set_drive_offline("n4", 0, false);
        fresh.set_drive_offline("n4", 1, false);

        let f_rcpt_n1 = DeleteReceipt {
            receipt_id: "rcpt-01-v1".to_string(),
            authority_peer: "n1".to_string(),
            bucket: bucket.to_string(),
            key: key.to_string(),
            delete_generation: 2,
            target_version_id: Some(fv1.version_id.clone()),
            kind: DeleteReceiptKind::CommitAuthority,
        };
        let f_rcpt_n2 = DeleteReceipt {
            receipt_id: "rcpt-02-v2".to_string(),
            authority_peer: "n2".to_string(),
            bucket: bucket.to_string(),
            key: key.to_string(),
            delete_generation: 3,
            target_version_id: Some(fv2.version_id.clone()),
            kind: DeleteReceiptKind::CommitAuthority,
        };
        for drive_idx in 0..4 {
            fresh
                .plant_delete_receipt("n1", drive_idx, bucket, key, &f_rcpt_n1)
                .await
                .unwrap();
            fresh
                .plant_delete_receipt("n2", drive_idx, bucket, key, &f_rcpt_n2)
                .await
                .unwrap();
            fresh
                .plant_delete_receipt("n3", drive_idx, bucket, key, &f_rcpt_n2)
                .await
                .unwrap();
        }

        let adopted = fresh
            .recover_unversioned_delete_multi_receipt(
                "n1",
                bucket,
                key,
                None,
                AdoptCommitSelectionMode::PerCopyMatchingAuthority,
            )
            .await
            .expect("per-copy matching receipt authority must converge cleanly");
        assert_eq!(
            adopted,
            DeleteRecoveryOutcome::MultiReceiptAdoptedAndSettled {
                superseded_drives_adopted: 2,
                rollback_backups_settled: 1,
                receipts_cleaned: 12,
                selected_authorities: vec![
                    (12, "n1".to_string(), "rcpt-01-v1".to_string()),
                    (13, "n2".to_string(), "rcpt-02-v2".to_string()),
                ],
            }
        );
        assert_eq!(
            fresh.delete_bucket("n1", bucket).await.unwrap(),
            DeleteBucketOutcome::Deleted
        );

        // Part 2: Witness-only / unadoptable null conflict MUST classify cleanly on the first
        // attempt with ZERO `OutdatedXLMeta` loops while preserving the live null copy untouched!
        let w_bkt = "bug22d-witness-conflict";
        let w_key = "witness-null-copy";
        let wv1 = fresh
            .put_object(
                "n1",
                w_bkt,
                w_key,
                b"live-null-copy",
                PutConditions::default(),
            )
            .await
            .expect("put wv1");
        fresh.set_drive_offline("n4", 0, true);
        fresh
            .delete_object_unversioned_absence("n1", w_bkt, w_key)
            .await
            .expect("delete wv1 on quorum");
        fresh.set_drive_offline("n4", 0, false);

        let witness_only = DeleteReceipt {
            receipt_id: "witness-01-n1".to_string(),
            authority_peer: "n1".to_string(),
            bucket: w_bkt.to_string(),
            key: w_key.to_string(),
            delete_generation: 2,
            target_version_id: Some(wv1.version_id.clone()),
            kind: DeleteReceiptKind::WitnessOnly,
        };
        for node in ["n1", "n2", "n3"] {
            for drive_idx in 0..4 {
                fresh
                    .plant_delete_receipt(node, drive_idx, w_bkt, w_key, &witness_only)
                    .await
                    .unwrap();
            }
        }

        // Fixed runtime classifies witness-only null conflict in 1 attempt with 0 OutdatedXLMeta.
        let mut fixed_rt = DeleteRecoveryRuntime::new(DeleteRecoveryRuntimeMode::Fixed);
        fixed_rt.enqueue_hint(set0, w_bkt, w_key, 2, 0);
        let res = fixed_rt.poll_due(set0, &fresh, "n1", 0).await;
        assert_eq!(
            res,
            vec![DeleteRecoveryStepResult::ParkedUnadoptableConflict {
                bucket: w_bkt.to_string(),
                key: w_key.to_string(),
                outcome: DeleteRecoveryOutcome::UnadoptableNullConflict {
                    drive_slot: 12,
                    copy_generation: 1,
                    copy_version_id: wv1.version_id.clone(),
                    witness_only_receipts: 1,
                    outdated_xl_meta_retries: 0,
                },
            }]
        );
        let fm = fixed_rt.metrics();
        assert_eq!(fm.pending_keys, 0);
        assert_eq!(fm.unadoptable_conflicts_parked, 1);
        assert_eq!(fm.outdated_xl_meta_errors, 0);
        assert_eq!(fm.failed_spins, 0);

        // Live null copy on n4:data0 MUST still be intact and ordinary DeleteBucket MUST fail closed!
        assert!(
            fresh.nodes["n4"].disks[0]
                .read_file(&format!("{w_bkt}/{w_key}/xl.meta"))
                .await
                .is_ok()
        );
        let del_w = fresh
            .delete_bucket_with_recovery_settlement("n1", w_bkt)
            .await
            .expect("delete bucket over witness conflict");
        assert_eq!(del_w.http_status, 409);
        assert!(matches!(
            del_w.outcome,
            DeleteBucketOutcome::BucketNotEmpty { .. }
        ));

        // Negative control B: legacy runtime blindly retries `WitnessOnly` receipt and loops on
        // `OutdatedXLMeta`!
        let mut legacy_rt = DeleteRecoveryRuntime::new(DeleteRecoveryRuntimeMode::LegacyPreBug22);
        legacy_rt.enqueue_hint(set0, w_bkt, w_key, 2, 0);
        for t in [0u64, 1_000, 3_000, 7_000] {
            let _ = legacy_rt.poll_due(set0, &fresh, "n1", t).await;
        }
        let lm = legacy_rt.metrics();
        assert_eq!(lm.pending_keys, 1);
        assert_eq!(lm.unadoptable_conflicts_parked, 0);
        assert_eq!(lm.outdated_xl_meta_errors, 4);
        assert_eq!(lm.failed_spins, 4);
    }

    #[tokio::test]
    async fn absence_delete_and_settlement_and_reclaim_propagate_disk_and_rpc_errors() {
        use rustfs_dst_runtime::disk::DiskFaultConfig;

        let cluster = SimCluster::new_with_config(
            TopologyKind::FourByFour.spec(),
            9101,
            ClusterSimConfig {
                buggify_prob: 0.0,
                ..Default::default()
            },
        );
        let bucket = "err-prop";
        let key = "obj";
        let v1 = cluster
            .put_object("n1", bucket, key, b"v1", PutConditions::default())
            .await
            .expect("put v1");

        // 1. `handle_absence_delete` MUST propagate disk write/remove/fsync errors.
        cluster.nodes["n1"].disks[0].set_faults(DiskFaultConfig {
            write_error_prob: 1.0,
            ..Default::default()
        });
        let abs_req = AbsenceDeleteReq {
            drive_idx: 0,
            bucket: bucket.into(),
            key: key.into(),
            delete_generation: 2,
            receipt: None,
        };
        let abs_err = cluster
            .network
            .call(
                "n1",
                "n1",
                RpcFrame::new(
                    METHOD_DISK_ABSENCE_DELETE,
                    serde_json::to_vec(&abs_req).unwrap(),
                ),
            )
            .await;
        assert!(
            abs_err.is_err(),
            "handle_absence_delete must propagate write/remove/fsync errors: {abs_err:?}"
        );
        cluster.nodes["n1"].disks[0].set_faults(DiskFaultConfig::default());

        // 2. `handle_inspect_key_dir` MUST propagate read errors on nested `xl.meta.bkp`,
        //    and `recover_unversioned_delete` MUST fail closed instead of returning AdoptedAndSettled.
        let v2 = cluster
            .put_object("n1", bucket, key, b"v2", PutConditions::default())
            .await
            .expect("put v2");
        let rb = RollbackBackupMeta {
            bucket: bucket.into(),
            key: key.into(),
            old_data_dir: v1.version_id.clone(),
            old_generation: v1.generation,
            new_data_dir: v2.version_id.clone(),
            new_generation: v2.generation,
            is_pure_write_rollback: true,
        };
        cluster
            .write_rollback_backup("n4", 0, bucket, key, "rb-nested", &rb)
            .await
            .expect("write rollback backup");
        let del_gen = cluster
            .delete_object_unversioned_absence("n1", bucket, key)
            .await
            .expect("absence delete");

        cluster.nodes["n4"].disks[0].set_faults(DiskFaultConfig {
            read_error_prob: 1.0,
            ..Default::default()
        });
        let inspect_req = InspectKeyDirReq {
            drive_idx: 0,
            bucket: bucket.into(),
            key: key.into(),
        };
        let inspect_err = cluster
            .network
            .call(
                "n1",
                "n4",
                RpcFrame::new(
                    METHOD_DISK_INSPECT_KEY_DIR,
                    serde_json::to_vec(&inspect_req).unwrap(),
                ),
            )
            .await;
        assert!(
            inspect_err.is_err(),
            "handle_inspect_key_dir must propagate nested xl.meta.bkp read errors: {inspect_err:?}"
        );
        let rec_read_err = cluster
            .recover_unversioned_delete("n1", bucket, key, del_gen)
            .await;
        assert!(
            matches!(rec_read_err, Err(StoreError::MissingQuorum { .. })),
            "recover_unversioned_delete must fail closed when inspect fails: {rec_read_err:?}"
        );

        // 3. `handle_settle_absence` and `recover_unversioned_delete` MUST propagate settlement
        //    write/fsync/RPC errors instead of returning AdoptedAndSettled.
        cluster.nodes["n4"].disks[0].set_faults(DiskFaultConfig {
            write_error_prob: 1.0,
            ..Default::default()
        });
        let rec_settle_err = cluster
            .recover_unversioned_delete("n1", bucket, key, del_gen)
            .await;
        assert!(
            matches!(rec_settle_err, Err(StoreError::Internal(_))),
            "recover_unversioned_delete must propagate settlement errors: {rec_settle_err:?}"
        );
        cluster.nodes["n4"].disks[0].set_faults(DiskFaultConfig::default());
        assert!(matches!(
            cluster
                .recover_unversioned_delete("n1", bucket, key, del_gen)
                .await
                .expect("retry recovery after fault cleared"),
            DeleteRecoveryOutcome::AdoptedAndSettled {
                rollback_backups_settled: 1,
                ..
            }
        ));

        // 4. `reclaim_divergent_rollback_backups` / `handle_reclaim_rollback` MUST propagate
        //    read/write/fsync/RPC errors instead of swallowing them.
        let r_bkt = "err-reclaim";
        let rv1 = cluster
            .put_object("n1", r_bkt, key, b"r-v1", PutConditions::default())
            .await
            .expect("put rv1");
        let rv2 = cluster
            .put_object("n1", r_bkt, key, b"r-v2", PutConditions::default())
            .await
            .expect("put rv2");
        let rb2 = RollbackBackupMeta {
            bucket: r_bkt.into(),
            key: key.into(),
            old_data_dir: rv1.version_id.clone(),
            old_generation: rv1.generation,
            new_data_dir: rv2.version_id.clone(),
            new_generation: rv2.generation,
            is_pure_write_rollback: true,
        };
        cluster
            .write_rollback_backup("n4", 0, r_bkt, key, "rb-reclaim-err", &rb2)
            .await
            .expect("write rb2");

        cluster.nodes["n4"].disks[0].set_faults(DiskFaultConfig {
            write_error_prob: 1.0,
            ..Default::default()
        });
        let reclaim_write_err = cluster
            .reclaim_divergent_rollback_backups("n1", r_bkt, key)
            .await;
        assert!(
            matches!(reclaim_write_err, Err(StoreError::Internal(_))),
            "reclaim_divergent_rollback_backups must propagate write/fsync errors: {reclaim_write_err:?}"
        );

        cluster.nodes["n4"].disks[0].set_faults(DiskFaultConfig {
            read_error_prob: 1.0,
            ..Default::default()
        });
        let reclaim_read_err = cluster
            .reclaim_divergent_rollback_backups("n1", r_bkt, key)
            .await;
        assert!(
            matches!(reclaim_read_err, Err(StoreError::Internal(_))),
            "reclaim_divergent_rollback_backups must propagate read errors: {reclaim_read_err:?}"
        );
        cluster.nodes["n4"].disks[0].set_faults(DiskFaultConfig::default());
    }

    #[tokio::test]
    async fn delete_bucket_retry_after_failed_root_fsync_makes_removal_durable_across_reboot() {
        use rustfs_dst_runtime::disk::DiskFaultConfig;

        let cluster = SimCluster::new_with_config(
            TopologyKind::ThreeByTwo.spec(),
            9102,
            ClusterSimConfig {
                buggify_prob: 0.0,
                ..Default::default()
            },
        );
        let bucket = "retry-root-fsync";
        cluster
            .put_object("n1", bucket, "k", b"data", PutConditions::default())
            .await
            .expect("put");
        cluster
            .delete_object_unversioned_absence("n1", bucket, "k")
            .await
            .expect("absence delete");

        // Simulate attempt 1 removing the bucket directory in the volatile tree on n1:data0
        // followed by a failed root `fsync_dir("")`.
        let d0 = &cluster.nodes["n1"].disks[0];
        d0.remove_dir_all(bucket)
            .await
            .expect("volatile remove bucket");
        d0.set_faults(DiskFaultConfig {
            write_error_prob: 1.0,
            ..Default::default()
        });
        let failed_retry = cluster.delete_bucket("n1", bucket).await;
        assert!(
            matches!(failed_retry, Err(StoreError::Internal(_))),
            "delete_bucket retry must propagate root fsync failure on NotFound path: {failed_retry:?}"
        );

        // Clear fault and retry: `handle_delete_bucket` hits `NotFound` on n1:data0 and MUST
        // still `fsync_dir("")` so reboot does not resurrect the bucket!
        d0.set_faults(DiskFaultConfig::default());
        assert_eq!(
            cluster
                .delete_bucket("n1", bucket)
                .await
                .expect("retry delete_bucket"),
            DeleteBucketOutcome::Deleted
        );
        for env in cluster.nodes.values() {
            for disk in &env.disks {
                disk.crash_and_reboot();
            }
        }
        assert!(
            !cluster
                .bucket_exists("n1", bucket)
                .await
                .expect("bucket_exists"),
            "bucket resurrected after reboot because root fsync was skipped on NotFound retry"
        );
    }

    #[tokio::test]
    async fn abort_copied_version_requires_read_evidence_and_confirmed_durable_rollback() {
        use rustfs_dst_runtime::disk::DiskFaultConfig;

        let cluster = SimCluster::new_with_config(
            TopologyKind::FourByFour.spec(),
            9103,
            ClusterSimConfig {
                buggify_prob: 0.0,
                ..Default::default()
            },
        );
        let bucket = "abort-copy";
        let key = "migrated";
        let put = cluster
            .put_object(
                "n1",
                bucket,
                key,
                b"copied-payload",
                PutConditions::default(),
            )
            .await
            .expect("seed copied object");

        // 1. Sub-read-quorum (5/16 drives offline -> 11 < 12) MUST fail closed.
        for (node_id, drive_idx, _) in cluster.drive_slots().into_iter().take(5) {
            cluster.set_drive_offline(&node_id, drive_idx, true);
        }
        let err_read = cluster
            .abort_copied_version("n1", bucket, key, put.generation, &put.version_id)
            .await;
        assert!(
            matches!(err_read, Err(StoreError::ReadQuorumNotMet { .. })),
            "abort_copied_version must require read quorum evidence: {err_read:?}"
        );
        cluster.heal_infrastructure();

        // 2. Unreachable single drive (15/16 online) MUST return retryable MissingQuorum rather
        //    than falsely reporting Ok while 1 drive still retains the stale copy.
        cluster.set_drive_offline("n4", 3, true);
        let err_partial = cluster
            .abort_copied_version("n1", bucket, key, put.generation, &put.version_id)
            .await;
        assert!(
            matches!(
                err_partial,
                Err(StoreError::MissingQuorum {
                    reachable: 15,
                    required: 16
                })
            ),
            "abort_copied_version must fail closed when any drive is unreachable: {err_partial:?}"
        );
        cluster.set_drive_offline("n4", 3, false);

        // 3. Rollback write/fsync failure on the remaining matching drive MUST return error.
        cluster.nodes["n4"].disks[3].set_faults(DiskFaultConfig {
            write_error_prob: 1.0,
            ..Default::default()
        });
        let err_rb = cluster
            .abort_copied_version("n1", bucket, key, put.generation, &put.version_id)
            .await;
        assert!(
            matches!(err_rb, Err(StoreError::WriteQuorumNotMet { .. })),
            "abort_copied_version must fail closed when rollback RPC fails: {err_rb:?}"
        );
        cluster.nodes["n4"].disks[3].set_faults(DiskFaultConfig::default());

        // 4. Retry once healthy confirms durable rollback across all 16 drives & reboot.
        cluster
            .abort_copied_version("n1", bucket, key, put.generation, &put.version_id)
            .await
            .expect("retry abort_copied_version succeeds cleanly");
        for env in cluster.nodes.values() {
            for disk in &env.disks {
                disk.crash_and_reboot();
            }
        }
        assert!(matches!(
            cluster.get_object("n2", bucket, key).await,
            Err(StoreError::NotFound(_))
        ));
    }

    #[tokio::test]
    async fn sub_quorum_absence_delete_preserves_all_committed_shards_and_object_readability() {
        use rustfs_dst_runtime::disk::DiskFaultConfig;

        let cluster = SimCluster::new_with_config(
            TopologyKind::FourByFour.spec(),
            9104,
            ClusterSimConfig {
                buggify_prob: 0.0,
                ..Default::default()
            },
        );
        let bucket = "pre-quorum-delete";
        let key = "precious";
        let payload = b"must-not-be-corrupted-by-sub-quorum-absence-delete";
        let put = cluster
            .put_object("n1", bucket, key, payload, PutConditions::default())
            .await
            .expect("put committed object");

        // Fail 11/16 drives on write so exactly 5 drives succeed Phase 1 (< W=12 on 4x4).
        // Previously this unlinked 5 shards permanently, leaving 11 < 12 and destroying the object.
        for (node_id, drive_idx, _) in cluster.drive_slots().into_iter().skip(5) {
            cluster.nodes[&node_id].disks[drive_idx].set_faults(DiskFaultConfig {
                write_error_prob: 1.0,
                ..Default::default()
            });
        }
        let err = cluster
            .delete_object_unversioned_absence("n1", bucket, key)
            .await;
        assert!(
            matches!(
                err,
                Err(StoreError::WriteQuorumNotMet {
                    acked: 5,
                    required: 12
                })
            ),
            "expected WriteQuorumNotMet(5/12), got {err:?}"
        );
        let err_rcpt = cluster
            .delete_object_unversioned_absence_with_receipt("n1", bucket, key)
            .await;
        assert!(
            matches!(
                err_rcpt,
                Err(StoreError::WriteQuorumNotMet {
                    acked: 5,
                    required: 12
                })
            ),
            "expected WriteQuorumNotMet(5/12) for receipt delete, got {err_rcpt:?}"
        );

        // Clear faults and verify all 16/16 shards & xl.meta survived completely intact!
        for env in cluster.nodes.values() {
            for disk in &env.disks {
                disk.set_faults(DiskFaultConfig::default());
            }
        }
        let got = cluster
            .get_object("n2", bucket, key)
            .await
            .expect("committed object must remain 100% readable after failed sub-quorum delete");
        assert_eq!(got.payload, payload);
        assert_eq!(got.generation, put.generation);
        let conv = cluster
            .verify_cluster_convergence(bucket, &[key.to_string()])
            .await;
        assert!(
            conv.is_empty(),
            "all 16 shards must remain intact after sub-quorum delete failure: {conv:?}"
        );
    }

    #[tokio::test]
    async fn absence_delete_persists_durable_watermark_and_recovery_holds_namespace_lock() {
        let cluster = SimCluster::new_with_config(
            TopologyKind::FourByFour.spec(),
            9105,
            ClusterSimConfig {
                buggify_prob: 0.0,
                ..Default::default()
            },
        );
        let bucket = "watermark-bkt";
        let key = "recreated-key";

        let p1 = cluster
            .put_object("n1", bucket, key, b"gen-1", PutConditions::default())
            .await
            .expect("put gen 1");
        assert_eq!(p1.generation, 1);

        let del_gen = cluster
            .delete_object_unversioned_absence("n1", bucket, key)
            .await
            .expect("absence delete");
        assert_eq!(del_gen, 2);

        // Crash & reboot every drive so only durable on-disk watermarks survive.
        for env in cluster.nodes.values() {
            for disk in &env.disks {
                disk.crash_and_reboot();
            }
        }

        // Recreated PUT MUST allocate generation > delete_generation (gen=3, NOT gen=1!).
        let p2 = cluster
            .put_object(
                "n2",
                bucket,
                key,
                b"recreated-after-delete",
                PutConditions::default(),
            )
            .await
            .expect("recreate object");
        assert_eq!(
            p2.generation, 3,
            "PUT after absence-delete must allocate generation > durable delete watermark"
        );

        // Even if only 1 drive holds the recreated gen=3 while 15 drives are absent, stale
        // recovery for del_gen=2 MUST fail closed as BlockedDeleteGenerationConflict!
        for (node_id, drive_idx, _) in cluster.drive_slots().into_iter().skip(1) {
            let disk = &cluster.nodes[&node_id].disks[drive_idx];
            let _ = disk.remove_file(&format!("{bucket}/{key}/xl.meta")).await;
        }
        let conflict = cluster
            .recover_unversioned_delete("n1", bucket, key, del_gen)
            .await
            .expect("stale recovery must classify conflict");
        assert_eq!(
            conflict,
            DeleteRecoveryOutcome::BlockedDeleteGenerationConflict {
                conflicting_generation: 3,
                delete_generation: 2,
            }
        );
        assert!(
            cluster.nodes["n1"].disks[0]
                .read_file(&format!("{bucket}/{key}/xl.meta"))
                .await
                .is_ok(),
            "stale recovery must never delete recreated generation 3"
        );

        // Recovery MUST hold the key's distributed namespace lock across Inspect -> Settle/Adopt.
        let lock_bkt = "lock-guard-bkt";
        let lock_key = "locked-recovery";
        cluster
            .put_object("n1", lock_bkt, lock_key, b"v1", PutConditions::default())
            .await
            .expect("put");
        cluster.set_drive_offline("n4", 0, true);
        let d_gen = cluster
            .delete_object_unversioned_absence("n1", lock_bkt, lock_key)
            .await
            .expect("delete");
        cluster.set_drive_offline("n4", 0, false);

        let fg_lock = cluster.lock_client("n1");
        let held = fg_lock
            .acquire(
                &format!("{lock_bkt}/{lock_key}"),
                "fg-writer",
                10_000,
                false,
            )
            .await
            .expect("acquire fg lock");
        assert!(matches!(
            cluster
                .recover_unversioned_delete("n2", lock_bkt, lock_key, d_gen)
                .await,
            Err(StoreError::LockUnavailable(_))
        ));
        assert!(matches!(
            cluster
                .recover_unversioned_delete_multi_receipt(
                    "n2",
                    lock_bkt,
                    lock_key,
                    Some(d_gen),
                    AdoptCommitSelectionMode::PerCopyMatchingAuthority,
                )
                .await,
            Err(StoreError::LockUnavailable(_))
        ));
        fg_lock.release(&held).await;

        assert!(matches!(
            cluster
                .recover_unversioned_delete("n2", lock_bkt, lock_key, d_gen)
                .await
                .expect("recovery succeeds once lock released"),
            DeleteRecoveryOutcome::AdoptedAndSettled {
                superseded_drives_adopted: 1,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn recovery_rejects_newer_rollback_backups_flat_backups_and_delete_markers() {
        let cluster = SimCluster::new_with_config(
            TopologyKind::ThreeByTwo.spec(),
            9106,
            ClusterSimConfig {
                buggify_prob: 0.0,
                ..Default::default()
            },
        );

        // Case A: Nested rollback backup with old_generation=1 < delete=3 BUT new_generation=4 >= 3
        // MUST fail closed BEFORE deleting the backup or leaving orphan new_data_dir!
        let bkt_a = "guard-new-gen";
        let key_a = "k";
        cluster
            .put_object("n1", bkt_a, key_a, b"v1", PutConditions::default())
            .await
            .expect("put");
        let del_a = cluster
            .delete_object_unversioned_absence("n1", bkt_a, key_a)
            .await
            .expect("delete");
        let delete_gen_a = del_a + 1; // 3
        let newer_rb = RollbackBackupMeta {
            bucket: bkt_a.into(),
            key: key_a.into(),
            old_data_dir: "old-v1".into(),
            old_generation: 1,
            new_data_dir: "new-v4".into(),
            new_generation: 4,
            is_pure_write_rollback: true,
        };
        cluster
            .write_rollback_backup("n2", 0, bkt_a, key_a, "rb-newer", &newer_rb)
            .await
            .expect("plant newer rollback backup");
        let out_a = cluster
            .recover_unversioned_delete("n1", bkt_a, key_a, delete_gen_a)
            .await
            .expect("classify newer rollback backup");
        assert!(matches!(
            out_a,
            DeleteRecoveryOutcome::DeleteRecoveryLegacyAmbiguous {
                ref residue_entry,
                ..
            } if residue_entry == "rb-newer"
        ));
        assert!(
            cluster.nodes["n2"].disks[0]
                .read_file(&format!("{bkt_a}/{key_a}/rb-newer/xl.meta.bkp"))
                .await
                .is_ok(),
            "newer rollback backup must NOT be deleted before failing closed"
        );
        let out_a_multi = cluster
            .recover_unversioned_delete_multi_receipt(
                "n1",
                bkt_a,
                key_a,
                Some(delete_gen_a),
                AdoptCommitSelectionMode::PerCopyMatchingAuthority,
            )
            .await
            .expect("multi-receipt classify newer rollback backup");
        assert!(matches!(
            out_a_multi,
            DeleteRecoveryOutcome::DeleteRecoveryLegacyAmbiguous {
                ref residue_entry,
                ..
            } if residue_entry == "rb-newer"
        ));

        // Case B: Flat `xl.meta.bkp` with generation >= delete_generation MUST fail closed.
        let bkt_b = "guard-flat-bkp";
        cluster
            .put_object("n1", bkt_b, key_a, b"v1", PutConditions::default())
            .await
            .expect("put");
        let del_b = cluster
            .delete_object_unversioned_absence("n1", bkt_b, key_a)
            .await
            .expect("delete");
        let flat_bkp = XlMeta {
            bucket: bkt_b.into(),
            key: key_a.into(),
            version_id: "flat-newer".into(),
            generation: del_b,
            fence_token: 0,
            is_delete_marker: false,
            orig_len: 2,
            payload_sha256: sha256_hex(b"v2"),
            shard_index: 0,
            shard_sha256: sha256_hex(b"v2"),
            data_shards: 0,
            parity_shards: 0,
        };
        let d_b = &cluster.nodes["n2"].disks[0];
        d_b.create_dir_all(&format!("{bkt_b}/{key_a}"))
            .await
            .unwrap();
        d_b.write_file(
            &format!("{bkt_b}/{key_a}/xl.meta.bkp"),
            Bytes::from(serde_json::to_vec(&flat_bkp).unwrap()),
        )
        .await
        .unwrap();
        let out_b = cluster
            .recover_unversioned_delete("n1", bkt_b, key_a, del_b)
            .await
            .expect("classify newer flat backup");
        assert!(matches!(
            out_b,
            DeleteRecoveryOutcome::DeleteRecoveryLegacyAmbiguous {
                ref residue_entry,
                ..
            } if residue_entry == "xl.meta.bkp"
        ));

        // Case C: Delete-marker `xl.meta` at generation >= delete_generation MUST fail closed
        // as BlockedDeleteGenerationConflict (not falsely return AdoptedAndSettled!).
        let bkt_c = "guard-del-marker";
        cluster
            .put_object("n1", bkt_c, key_a, b"v1", PutConditions::default())
            .await
            .expect("put");
        let del_c = cluster
            .delete_object_unversioned_absence("n1", bkt_c, key_a)
            .await
            .expect("delete");
        let dm = XlMeta {
            bucket: bkt_c.into(),
            key: key_a.into(),
            version_id: "dm-newer".into(),
            generation: del_c,
            fence_token: 0,
            is_delete_marker: true,
            orig_len: 0,
            payload_sha256: String::new(),
            shard_index: 0,
            shard_sha256: String::new(),
            data_shards: 0,
            parity_shards: 0,
        };
        let d_c = &cluster.nodes["n3"].disks[0];
        d_c.create_dir_all(&format!("{bkt_c}/{key_a}"))
            .await
            .unwrap();
        d_c.write_file(
            &format!("{bkt_c}/{key_a}/xl.meta"),
            Bytes::from(serde_json::to_vec(&dm).unwrap()),
        )
        .await
        .unwrap();
        let out_c = cluster
            .recover_unversioned_delete("n1", bkt_c, key_a, del_c)
            .await
            .expect("classify newer delete marker");
        assert_eq!(
            out_c,
            DeleteRecoveryOutcome::BlockedDeleteGenerationConflict {
                conflicting_generation: del_c,
                delete_generation: del_c,
            }
        );
        let out_c_multi = cluster
            .recover_unversioned_delete_multi_receipt(
                "n1",
                bkt_c,
                key_a,
                Some(del_c),
                AdoptCommitSelectionMode::PerCopyMatchingAuthority,
            )
            .await
            .expect("multi-receipt classify newer delete marker");
        assert_eq!(
            out_c_multi,
            DeleteRecoveryOutcome::BlockedDeleteGenerationConflict {
                conflicting_generation: del_c,
                delete_generation: del_c,
            }
        );
    }

    #[tokio::test]
    async fn delete_bucket_phase2_checks_remaining_entries_on_concurrent_put() {
        let cluster = Arc::new(SimCluster::new_with_config(
            TopologyKind::FourByFour.spec(),
            9107,
            ClusterSimConfig {
                buggify_prob: 0.0,
                ..Default::default()
            },
        ));
        let bucket = "phase2-race-bkt";
        cluster
            .put_object("n1", bucket, "init", b"x", PutConditions::default())
            .await
            .expect("put");
        cluster
            .delete_object_unversioned_absence("n1", bucket, "init")
            .await
            .expect("delete");

        // Race `delete_bucket` with a write arriving on slot 0 (`n1:data0`) right AFTER Phase 1
        // dry-run inspected slot 0 and BEFORE Phase 2 commit hits slot 0.
        let c_del = Arc::clone(&cluster);
        let c_race = Arc::clone(&cluster);
        let del_task = tokio::spawn(async move { c_del.delete_bucket("n1", bucket).await });
        let race_task = tokio::spawn(async move {
            for _ in 0..4 {
                tokio::task::yield_now().await;
            }
            let d0 = &c_race.nodes["n1"].disks[0];
            d0.create_dir_all(&format!("{bucket}/raced-key"))
                .await
                .unwrap();
            d0.write_file(
                &format!("{bucket}/raced-key/xl.meta"),
                Bytes::from_static(b"concurrent-write"),
            )
            .await
            .unwrap();
            d0.fsync_file(&format!("{bucket}/raced-key/xl.meta"))
                .await
                .unwrap();
            fsync_dir_chain(d0, &format!("{bucket}/raced-key"))
                .await
                .unwrap();
        });
        let (del_res, race_res) = tokio::join!(del_task, race_task);
        race_res.expect("race task join");
        let outcome = del_res
            .expect("delete task join")
            .expect("delete_bucket result");
        assert_eq!(
            outcome,
            DeleteBucketOutcome::BucketNotEmpty {
                drive_slot: 0,
                remaining: vec!["raced-key".to_string()],
            },
            "Phase 2 must inspect DeleteBucketResp.remaining and return BucketNotEmpty"
        );
        assert!(
            cluster.nodes["n1"].disks[0]
                .read_file(&format!("{bucket}/raced-key/xl.meta"))
                .await
                .is_ok(),
            "raced object must remain intact"
        );
    }

    #[tokio::test]
    async fn multi_receipt_witness_only_checks_delete_generation_and_wired_simcluster_runtime() {
        let cluster = SimCluster::new_with_config(
            TopologyKind::FourByFour.spec(),
            9108,
            ClusterSimConfig {
                buggify_prob: 0.0,
                ..Default::default()
            },
        );
        let bkt = "witness-gen-check";
        let key = "newer-live";
        cluster
            .put_object("n1", bkt, key, b"v1", PutConditions::default())
            .await
            .expect("put v1");
        cluster
            .delete_object_unversioned_absence("n1", bkt, key)
            .await
            .expect("delete gen 2");

        // Plant an OLD WitnessOnly receipt (delete_generation=2) alongside a NEWER live copy
        // (generation=3 > 2) on n4:data0 -> MUST classify as BlockedDeleteGenerationConflict,
        // NOT UnadoptableNullConflict!
        let old_witness = DeleteReceipt {
            receipt_id: "old-witness-g2".into(),
            authority_peer: "n1".into(),
            bucket: bkt.into(),
            key: key.into(),
            delete_generation: 2,
            target_version_id: None,
            kind: DeleteReceiptKind::WitnessOnly,
        };
        for drive_idx in 0..4 {
            cluster
                .plant_delete_receipt("n1", drive_idx, bkt, key, &old_witness)
                .await
                .unwrap();
        }
        let newer_live = XlMeta {
            bucket: bkt.into(),
            key: key.into(),
            version_id: "live-g3".into(),
            generation: 3,
            fence_token: 0,
            is_delete_marker: false,
            orig_len: 4,
            payload_sha256: sha256_hex(b"live"),
            shard_index: 12,
            shard_sha256: sha256_hex(b"live"),
            data_shards: 0,
            parity_shards: 0,
        };
        let d_n4 = &cluster.nodes["n4"].disks[0];
        d_n4.create_dir_all(&format!("{bkt}/{key}")).await.unwrap();
        d_n4.write_file(
            &format!("{bkt}/{key}/xl.meta"),
            Bytes::from(serde_json::to_vec(&newer_live).unwrap()),
        )
        .await
        .unwrap();

        let out = cluster
            .recover_unversioned_delete_multi_receipt(
                "n1",
                bkt,
                key,
                None,
                AdoptCommitSelectionMode::PerCopyMatchingAuthority,
            )
            .await
            .expect("classify newer live vs old witness receipt");
        assert_eq!(
            out,
            DeleteRecoveryOutcome::BlockedDeleteGenerationConflict {
                conflicting_generation: 3,
                delete_generation: 2,
            }
        );

        // Exercise `SimCluster`'s own wired `DeleteRecoveryRuntime` end-to-end:
        // partitioned delete auto-enqueues, poll parks MissingQuorum, peer return wakes and settles.
        let wired_bkt = "wired-simcluster-rt";
        let wired_key = "auto-enqueued";
        cluster
            .put_object(
                "n1",
                wired_bkt,
                wired_key,
                b"wired-data",
                PutConditions::default(),
            )
            .await
            .expect("put wired");
        cluster.network.isolate_node("n4");
        let del = cluster
            .delete_object_unversioned_absence_with_receipt("n1", wired_bkt, wired_key)
            .await
            .expect("partitioned delete auto-enqueues");
        assert!(del.pending_recovery);
        assert_eq!(cluster.delete_recovery_pending_hints().len(), 1);

        let parked = cluster.poll_delete_recovery("n1", 0).await;
        assert!(matches!(
            parked.as_slice(),
            [DeleteRecoveryStepResult::ParkedMissingQuorum { bucket, .. }] if bucket == wired_bkt
        ));

        cluster.network.heal_all();
        assert_eq!(cluster.notify_remote_peer_returned("n4", 250), 1);
        let settled = cluster.poll_delete_recovery("n1", 250).await;
        assert_eq!(
            settled,
            vec![DeleteRecoveryStepResult::Settled {
                bucket: wired_bkt.into(),
                key: wired_key.into(),
            }]
        );
        assert_eq!(cluster.delete_recovery_metrics().pending_keys, 0);
        assert_eq!(cluster.delete_recovery_metrics().settled_keys, 1);
        assert_eq!(
            cluster.delete_bucket("n1", wired_bkt).await.unwrap(),
            DeleteBucketOutcome::Deleted
        );
    }

    #[tokio::test]
    async fn delete_bucket_with_recovery_settlement_handles_nested_keys_and_live_nested_objects() {
        let cluster = SimCluster::new_with_config(
            TopologyKind::FourByFour.spec(),
            9109,
            ClusterSimConfig {
                buggify_prob: 0.0,
                ..Default::default()
            },
        );

        // Bucket A: nested deleted keys (`dir/obj1`, `dir/sub/deep/obj2`) settle cleanly and
        // allow DeleteBucket to return HTTP 200 Deleted without misclassifying `dir` as raw residue!
        let bkt_nested = "nested-deleted-bkt";
        cluster
            .put_object("n1", bkt_nested, "dir/obj1", b"a", PutConditions::default())
            .await
            .expect("put dir/obj1");
        cluster
            .put_object(
                "n1",
                bkt_nested,
                "dir/sub/deep/obj2",
                b"b",
                PutConditions::default(),
            )
            .await
            .expect("put dir/sub/deep/obj2");
        cluster.network.isolate_node("n4");
        cluster
            .delete_object_unversioned_absence_with_receipt("n1", bkt_nested, "dir/obj1")
            .await
            .expect("del dir/obj1");
        cluster
            .delete_object_unversioned_absence_with_receipt("n1", bkt_nested, "dir/sub/deep/obj2")
            .await
            .expect("del dir/sub/deep/obj2");
        cluster.network.heal_all();

        let res_nested = cluster
            .delete_bucket_with_recovery_settlement("n1", bkt_nested)
            .await
            .expect("settle nested keys");
        assert_eq!(res_nested.http_status, 200);
        assert_eq!(res_nested.outcome, DeleteBucketOutcome::Deleted);
        assert_eq!(res_nested.settled_keys, 2);
        assert!(res_nested.preserved_raw_residue.is_empty());

        for env in cluster.nodes.values() {
            for disk in &env.disks {
                disk.crash_and_reboot();
            }
        }
        assert!(!cluster.bucket_exists("n1", bkt_nested).await.unwrap());

        // Bucket B: nested LIVE key (`live/sub/keep`) + nested deleted key (`live/gone`) ->
        // settles `live/gone`, preserves `live/sub/keep` readable, returns 409 BucketNotEmpty,
        // and does NOT misclassify `live` or `live/sub/keep` as raw residue!
        let bkt_live = "nested-live-bkt";
        cluster
            .put_object(
                "n1",
                bkt_live,
                "live/sub/keep",
                b"stay-intact",
                PutConditions::default(),
            )
            .await
            .expect("put live/sub/keep");
        cluster
            .put_object(
                "n1",
                bkt_live,
                "live/gone",
                b"delete-me",
                PutConditions::default(),
            )
            .await
            .expect("put live/gone");
        cluster.network.isolate_node("n4");
        cluster
            .delete_object_unversioned_absence_with_receipt("n1", bkt_live, "live/gone")
            .await
            .expect("del live/gone");
        cluster.network.heal_all();

        let res_live = cluster
            .delete_bucket_with_recovery_settlement("n1", bkt_live)
            .await
            .expect("delete bucket with nested live object");
        assert_eq!(res_live.http_status, 409);
        assert!(matches!(
            res_live.outcome,
            DeleteBucketOutcome::BucketNotEmpty { .. }
        ));
        assert_eq!(res_live.settled_keys, 1);
        assert!(
            res_live.preserved_raw_residue.is_empty(),
            "live nested key must not be misclassified as raw residue: {res_live:?}"
        );
        assert_eq!(
            cluster
                .get_object("n2", bkt_live, "live/sub/keep")
                .await
                .expect("live nested object intact")
                .payload,
            b"stay-intact"
        );

        // Bucket C: nested deleted key (`mix/gone`) + sibling raw file (`mix/raw.dat`) ->
        // settles `mix/gone`, preserves `mix/raw.dat` untouched, and reports `mix/raw.dat`.
        let bkt_mix = "nested-mixed-raw-bkt";
        cluster
            .put_object(
                "n1",
                bkt_mix,
                "mix/gone",
                b"ephemeral",
                PutConditions::default(),
            )
            .await
            .expect("put mix/gone");
        cluster.network.isolate_node("n4");
        cluster
            .delete_object_unversioned_absence_with_receipt("n1", bkt_mix, "mix/gone")
            .await
            .expect("del mix/gone");
        cluster.network.heal_all();

        let d_mix = &cluster.nodes["n2"].disks[0];
        d_mix
            .write_file(
                &format!("{bkt_mix}/mix/raw.dat"),
                Bytes::from_static(b"nested-raw-blob"),
            )
            .await
            .unwrap();
        d_mix
            .fsync_file(&format!("{bkt_mix}/mix/raw.dat"))
            .await
            .unwrap();
        fsync_dir_chain(d_mix, &format!("{bkt_mix}/mix"))
            .await
            .unwrap();

        let res_mix = cluster
            .delete_bucket_with_recovery_settlement("n1", bkt_mix)
            .await
            .expect("delete bucket with nested raw sibling");
        assert_eq!(res_mix.http_status, 409);
        assert_eq!(res_mix.settled_keys, 1);
        assert_eq!(
            res_mix.preserved_raw_residue,
            vec!["mix/raw.dat".to_string()]
        );
        assert_eq!(
            d_mix
                .read_file(&format!("{bkt_mix}/mix/raw.dat"))
                .await
                .expect("raw sibling intact"),
            Bytes::from_static(b"nested-raw-blob")
        );
    }

    struct MethodFaultRpcHandler {
        inner: NodeRpcServer,
        fail_method: &'static str,
    }

    #[async_trait]
    impl RpcHandler for MethodFaultRpcHandler {
        async fn handle(&self, from: &str, request: RpcFrame) -> Result<RpcFrame, NetError> {
            if request.method == self.fail_method {
                return Err(NetError::Io(format!(
                    "injected {} failure on {}",
                    self.fail_method, self.inner.node_id
                )));
            }
            self.inner.handle(from, request).await
        }
    }

    fn build_node_rpc_server(cluster: &SimCluster, node_id: &str) -> NodeRpcServer {
        NodeRpcServer {
            node_id: node_id.to_string(),
            disks: cluster.nodes[node_id].disks.clone(),
            locks: cluster.lock_services[node_id].clone(),
            crashes: cluster.crashes.clone(),
            buggify: cluster.buggify.clone(),
            probes: cluster.probes.clone(),
            pre_rename_barrier: Arc::clone(&cluster.pre_rename_barrier),
            disable_conditional_rename_fence: Arc::clone(&cluster.disable_conditional_rename_fence),
        }
    }

    fn install_method_fault(cluster: &SimCluster, node_id: &str, fail_method: &'static str) {
        cluster.network.register(
            node_id,
            Arc::new(MethodFaultRpcHandler {
                inner: build_node_rpc_server(cluster, node_id),
                fail_method,
            }),
        );
    }

    fn restore_node_rpc(cluster: &SimCluster, node_id: &str) {
        cluster
            .network
            .register(node_id, Arc::new(build_node_rpc_server(cluster, node_id)));
    }

    #[tokio::test]
    async fn tentative_prepare_watermark_never_leaks_promotes_or_drops_rollback_errors() {
        use rustfs_dst_runtime::disk::DiskFaultConfig;

        let cluster = SimCluster::new_with_config(
            TopologyKind::FourByFour.spec(),
            9110,
            ClusterSimConfig {
                buggify_prob: 0.0,
                ..Default::default()
            },
        );
        let bucket = "tentative-wm-bkt";
        let key = "live-key";
        let payload = b"must-stay-visible-during-tentative-prepare";
        let v1 = cluster
            .put_object("n1", bucket, key, payload, PutConditions::default())
            .await
            .expect("put v1");
        assert_eq!(v1.generation, 1);

        // 1. Prepare a tentative watermark (`pending_tx_id: Some("tx-1")`) across ALL 16 drives.
        //    `handle_read` MUST NOT leak tentative `delete_generation = 2`, and GET/HEAD/LIST
        //    MUST continue serving the live object!
        for (node_id, drive_idx, _) in cluster.drive_slots() {
            let prep = PrepareAbsenceDeleteReq {
                drive_idx,
                bucket: bucket.into(),
                key: key.into(),
                delete_generation: 2,
                tx_id: "tx-1".into(),
            };
            cluster
                .network
                .call(
                    "n1",
                    &node_id,
                    RpcFrame::new(
                        METHOD_DISK_PREPARE_ABSENCE_DELETE,
                        serde_json::to_vec(&prep).unwrap(),
                    ),
                )
                .await
                .expect("prepare tx-1");

            let read_req = ReadShardReq {
                drive_idx,
                bucket: bucket.into(),
                key: key.into(),
                include_data: false,
                include_watermark: true,
            };
            let frame = cluster
                .network
                .call(
                    "n1",
                    &node_id,
                    RpcFrame::new(METHOD_DISK_READ, serde_json::to_vec(&read_req).unwrap()),
                )
                .await
                .expect("handle_read");
            let resp: ReadShardResp = serde_json::from_slice(&frame.payload).unwrap();
            match resp {
                ReadShardResp::Found {
                    delete_watermark, ..
                } => assert_eq!(
                    delete_watermark, 0,
                    "handle_read must NEVER leak tentative watermark on {node_id}:{drive_idx}"
                ),
                other => panic!("expected Found on {node_id}:{drive_idx}, got {other:?}"),
            }
        }
        assert_eq!(
            cluster
                .get_object("n2", bucket, key)
                .await
                .expect("GET must ignore tentative watermarks")
                .payload,
            payload
        );
        assert_eq!(
            cluster
                .head_object("n2", bucket, key)
                .await
                .expect("HEAD must ignore tentative watermarks")
                .generation,
            1
        );
        assert_eq!(
            cluster
                .list_objects("n2", bucket)
                .await
                .expect("LIST must ignore tentative watermarks")
                .len(),
            1
        );

        // 2. Prepare a SECOND tentative watermark (`tx-2`, gen=3) on top of tentative `tx-1` (gen=2)
        //    on `n1:0`. Rolling back `tx-2` MUST remove the watermark rather than promoting
        //    aborted tentative `tx-1` (gen=2) into a finalized tombstone!
        let prep2 = PrepareAbsenceDeleteReq {
            drive_idx: 0,
            bucket: bucket.into(),
            key: key.into(),
            delete_generation: 3,
            tx_id: "tx-2".into(),
        };
        cluster
            .network
            .call(
                "n1",
                "n1",
                RpcFrame::new(
                    METHOD_DISK_PREPARE_ABSENCE_DELETE,
                    serde_json::to_vec(&prep2).unwrap(),
                ),
            )
            .await
            .expect("prepare tx-2 over tentative tx-1");

        let d0 = &cluster.nodes["n1"].disks[0];
        let wm_after_prep2 = read_delete_watermark(d0, bucket, key)
            .await
            .expect("read wm")
            .expect("wm present");
        assert_eq!(wm_after_prep2.pending_tx_id.as_deref(), Some("tx-2"));
        assert_eq!(wm_after_prep2.delete_generation, 3);
        assert_eq!(
            wm_after_prep2.previous_generation, None,
            "preparing over a tentative watermark must NOT save tentative gen as previous_generation"
        );

        // Stale rollback for `tx-1` must NOT clobber active tentative `tx-2`.
        let stale_rb = RollbackAbsenceDeleteReq {
            drive_idx: 0,
            bucket: bucket.into(),
            key: key.into(),
            tx_id: "tx-1".into(),
        };
        cluster
            .network
            .call(
                "n1",
                "n1",
                RpcFrame::new(
                    METHOD_DISK_ROLLBACK_ABSENCE_DELETE,
                    serde_json::to_vec(&stale_rb).unwrap(),
                ),
            )
            .await
            .expect("stale rollback tx-1 no-op");
        let wm_still_tx2 = read_delete_watermark(d0, bucket, key)
            .await
            .expect("read wm")
            .expect("tx-2 still present");
        assert_eq!(wm_still_tx2.pending_tx_id.as_deref(), Some("tx-2"));

        // Matching rollback for `tx-2` must remove the watermark file (never promote gen=2!).
        let rb2 = RollbackAbsenceDeleteReq {
            drive_idx: 0,
            bucket: bucket.into(),
            key: key.into(),
            tx_id: "tx-2".into(),
        };
        cluster
            .network
            .call(
                "n1",
                "n1",
                RpcFrame::new(
                    METHOD_DISK_ROLLBACK_ABSENCE_DELETE,
                    serde_json::to_vec(&rb2).unwrap(),
                ),
            )
            .await
            .expect("rollback tx-2");
        d0.crash_and_reboot();
        assert_eq!(
            read_delete_watermark(d0, bucket, key).await.unwrap(),
            None,
            "rollback of second tentative prepare must remove watermark, not promote first tentative"
        );

        // 3. Idempotent rollback retry after volatile unlink + failed `fsync_dir` MUST still run
        //    `fsync_dir` and survive `crash_and_reboot()` without resurrecting the watermark.
        let prep3 = PrepareAbsenceDeleteReq {
            drive_idx: 0,
            bucket: bucket.into(),
            key: key.into(),
            delete_generation: 4,
            tx_id: "tx-3".into(),
        };
        cluster
            .network
            .call(
                "n1",
                "n1",
                RpcFrame::new(
                    METHOD_DISK_PREPARE_ABSENCE_DELETE,
                    serde_json::to_vec(&prep3).unwrap(),
                ),
            )
            .await
            .expect("prepare tx-3");
        let wm_path = delete_watermark_path(bucket, key);
        d0.remove_file(&wm_path).await.expect("volatile unlink wm");
        d0.set_faults(DiskFaultConfig {
            write_error_prob: 1.0,
            ..Default::default()
        });
        let rb3 = RollbackAbsenceDeleteReq {
            drive_idx: 0,
            bucket: bucket.into(),
            key: key.into(),
            tx_id: "tx-3".into(),
        };
        let rb3_err = cluster
            .network
            .call(
                "n1",
                "n1",
                RpcFrame::new(
                    METHOD_DISK_ROLLBACK_ABSENCE_DELETE,
                    serde_json::to_vec(&rb3).unwrap(),
                ),
            )
            .await;
        assert!(
            rb3_err.is_err(),
            "idempotent rollback retry must still execute fsync_dir and propagate errors: {rb3_err:?}"
        );
        d0.set_faults(DiskFaultConfig::default());
        cluster
            .network
            .call(
                "n1",
                "n1",
                RpcFrame::new(
                    METHOD_DISK_ROLLBACK_ABSENCE_DELETE,
                    serde_json::to_vec(&rb3).unwrap(),
                ),
            )
            .await
            .expect("retry rollback tx-3 fsyncs dir");
        d0.crash_and_reboot();
        assert_eq!(
            read_delete_watermark(d0, bucket, key).await.unwrap(),
            None,
            "watermark must not resurrect after reboot once idempotent rollback fsynced dir"
        );

        // Roll back remaining drives' `tx-1` cleanly.
        for (node_id, drive_idx, _) in cluster.drive_slots().into_iter().skip(1) {
            let rb = RollbackAbsenceDeleteReq {
                drive_idx,
                bucket: bucket.into(),
                key: key.into(),
                tx_id: "tx-1".into(),
            };
            cluster
                .network
                .call(
                    "n1",
                    &node_id,
                    RpcFrame::new(
                        METHOD_DISK_ROLLBACK_ABSENCE_DELETE,
                        serde_json::to_vec(&rb).unwrap(),
                    ),
                )
                .await
                .expect("rollback tx-1");
        }

        // 4. With an existing FINALIZED watermark (gen=2), preparing tentative tx-a (gen=4) then
        //    tentative tx-b (gen=5) MUST only expose finalized gen=2 on `handle_read` and restore
        //    finalized gen=2 (NOT tentative gen=4!) on rollback of tx-b.
        let del_gen = cluster
            .delete_object_unversioned_absence("n1", bucket, key)
            .await
            .expect("commit finalized delete gen=2");
        assert_eq!(del_gen, 2);
        let v3 = cluster
            .put_object("n1", bucket, key, b"recreated-v3", PutConditions::default())
            .await
            .expect("recreate gen=3");
        assert_eq!(v3.generation, 3);

        for (tx_id, del_gen_val) in [("tx-a", 4u64), ("tx-b", 5u64)] {
            let prep = PrepareAbsenceDeleteReq {
                drive_idx: 0,
                bucket: bucket.into(),
                key: key.into(),
                delete_generation: del_gen_val,
                tx_id: tx_id.into(),
            };
            cluster
                .network
                .call(
                    "n1",
                    "n1",
                    RpcFrame::new(
                        METHOD_DISK_PREPARE_ABSENCE_DELETE,
                        serde_json::to_vec(&prep).unwrap(),
                    ),
                )
                .await
                .expect("prepare over finalized watermark");
            let read_req = ReadShardReq {
                drive_idx: 0,
                bucket: bucket.into(),
                key: key.into(),
                include_data: false,
                include_watermark: true,
            };
            let frame = cluster
                .network
                .call(
                    "n1",
                    "n1",
                    RpcFrame::new(METHOD_DISK_READ, serde_json::to_vec(&read_req).unwrap()),
                )
                .await
                .expect("read over finalized+tentative");
            let resp: ReadShardResp = serde_json::from_slice(&frame.payload).unwrap();
            match resp {
                ReadShardResp::Found {
                    delete_watermark, ..
                } => assert_eq!(
                    delete_watermark, 2,
                    "handle_read must return ONLY finalized previous_generation=2, not tentative {del_gen_val}"
                ),
                other => panic!("expected Found, got {other:?}"),
            }
        }
        let rb_b = RollbackAbsenceDeleteReq {
            drive_idx: 0,
            bucket: bucket.into(),
            key: key.into(),
            tx_id: "tx-b".into(),
        };
        cluster
            .network
            .call(
                "n1",
                "n1",
                RpcFrame::new(
                    METHOD_DISK_ROLLBACK_ABSENCE_DELETE,
                    serde_json::to_vec(&rb_b).unwrap(),
                ),
            )
            .await
            .expect("rollback tx-b");
        d0.crash_and_reboot();
        let restored = read_delete_watermark(d0, bucket, key)
            .await
            .unwrap()
            .expect("finalized gen=2 restored");
        assert_eq!(restored.delete_generation, 2);
        assert_eq!(restored.pending_tx_id, None);
        assert_eq!(restored.previous_generation, None);
        // Unrelated rollback MUST NOT clobber finalized watermark gen=2.
        let rb_unrelated = RollbackAbsenceDeleteReq {
            drive_idx: 0,
            bucket: bucket.into(),
            key: key.into(),
            tx_id: "unrelated-tx".into(),
        };
        cluster
            .network
            .call(
                "n1",
                "n1",
                RpcFrame::new(
                    METHOD_DISK_ROLLBACK_ABSENCE_DELETE,
                    serde_json::to_vec(&rb_unrelated).unwrap(),
                ),
            )
            .await
            .expect("unrelated rollback");
        assert_eq!(
            read_finalized_delete_watermark(d0, bucket, key)
                .await
                .unwrap(),
            Some(2)
        );
        assert_eq!(
            cluster
                .get_object("n2", bucket, key)
                .await
                .expect("v3 stays readable")
                .payload,
            b"recreated-v3"
        );

        // 5. `prepare_absence_delete_quorum` MUST NOT discard `RollbackAbsenceDelete` errors!
        //    Fail writes on drives 5..16 so prepare reaches 5/12 (< W), and fail
        //    `METHOD_DISK_ROLLBACK_ABSENCE_DELETE` on `n1` (which prepared drives 0..4).
        let rb_bkt = "rollback-err-bkt";
        let rb_key = "k";
        cluster
            .put_object("n1", rb_bkt, rb_key, b"keep-me", PutConditions::default())
            .await
            .expect("put keep-me");
        for (node_id, drive_idx, _) in cluster.drive_slots().into_iter().skip(5) {
            cluster.nodes[&node_id].disks[drive_idx].set_faults(DiskFaultConfig {
                write_error_prob: 1.0,
                ..Default::default()
            });
        }
        install_method_fault(&cluster, "n1", METHOD_DISK_ROLLBACK_ABSENCE_DELETE);
        let rb_fail = cluster
            .delete_object_unversioned_absence("n2", rb_bkt, rb_key)
            .await;
        assert!(
            matches!(rb_fail, Err(StoreError::Internal(ref msg)) if msg.contains("rollback failed")),
            "prepare_absence_delete_quorum must surface rollback RPC errors fail-closed, got {rb_fail:?}"
        );
        restore_node_rpc(&cluster, "n1");
        for env in cluster.nodes.values() {
            for disk in &env.disks {
                disk.set_faults(DiskFaultConfig::default());
            }
        }
        // Even with leftover tentative watermarks on n1:0..4 (whose rollback failed),
        // committed object shards remain intact AND readable/listable!
        assert_eq!(
            cluster
                .get_object("n2", rb_bkt, rb_key)
                .await
                .expect("object remains readable despite unrolled-back tentative watermarks")
                .payload,
            b"keep-me"
        );
        assert_eq!(
            cluster
                .list_objects("n2", rb_bkt)
                .await
                .expect("object remains listable despite unrolled-back tentative watermarks")
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn phase2_absence_delete_quorum_failure_prevents_list_split_brain_heal_resurrection_and_bucket_settlement_swallow()
     {
        let cluster = SimCluster::new_with_config(
            TopologyKind::FourByFour.spec(),
            9111,
            ClusterSimConfig {
                buggify_prob: 0.0,
                ..Default::default()
            },
        );
        let bucket = "phase2-split-bkt";
        let key = "do-not-resurrect";
        let v1 = cluster
            .put_object("n1", bucket, key, b"ephemeral-v1", PutConditions::default())
            .await
            .expect("put v1");
        assert_eq!(v1.generation, 1);

        // Inject Phase 2 `METHOD_DISK_ABSENCE_DELETE` failure on n2, n3, n4 (12/16 drives)
        // while allowing Phase 1 (`PrepareAbsenceDelete` + `CommitAbsenceDelete`) to commit
        // finalized `DeleteWatermark` across all 16 drives and Phase 2 to succeed on n1 (4 < W=12).
        for node in ["n2", "n3", "n4"] {
            install_method_fault(&cluster, node, METHOD_DISK_ABSENCE_DELETE);
        }
        let del_err = cluster
            .delete_object_unversioned_absence("n1", bucket, key)
            .await;
        assert_eq!(
            del_err,
            Err(StoreError::WriteQuorumNotMet {
                acked: 4,
                required: 12
            }),
            "expected Phase 2 WriteQuorumNotMet(4/12), got {del_err:?}"
        );
        for node in ["n2", "n3", "n4"] {
            restore_node_rpc(&cluster, node);
        }

        // Verify post-failure disk state:
        // - n1:0..4 unlinked `xl.meta` and hold finalized DeleteWatermark(gen=2)
        // - n2..n4 (12 drives) still retain stale `xl.meta`(gen=1) alongside finalized DeleteWatermark(gen=2)
        for (drive_idx, disk) in cluster.nodes["n1"].disks.iter().enumerate() {
            assert!(
                disk.read_file(&format!("{bucket}/{key}/xl.meta"))
                    .await
                    .is_err(),
                "n1:{drive_idx} should have unlinked xl.meta in Phase 2"
            );
            assert_eq!(
                read_finalized_delete_watermark(disk, bucket, key)
                    .await
                    .unwrap(),
                Some(2)
            );
        }
        for node in ["n2", "n3", "n4"] {
            for (drive_idx, disk) in cluster.nodes[node].disks.iter().enumerate() {
                assert!(
                    disk.read_file(&format!("{bucket}/{key}/xl.meta"))
                        .await
                        .is_ok(),
                    "{node}:{drive_idx} should still retain stale xl.meta after Phase 2 failure"
                );
                assert_eq!(
                    read_finalized_delete_watermark(disk, bucket, key)
                        .await
                        .unwrap(),
                    Some(2)
                );
            }
        }

        // 1. ZERO split-brain: GET, HEAD, inspect_object_state, and LIST MUST ALL agree the object is deleted!
        assert!(matches!(
            cluster.get_object("n1", bucket, key).await,
            Err(StoreError::NotFound(_))
        ));
        assert!(matches!(
            cluster.head_object("n1", bucket, key).await,
            Err(StoreError::NotFound(_))
        ));
        assert_eq!(
            cluster
                .inspect_object_state("n1", bucket, key)
                .await
                .expect("inspect_object_state"),
            None
        );
        assert!(
            cluster
                .list_objects("n1", bucket)
                .await
                .expect("list_objects must not split-brain with GET/HEAD")
                .is_empty(),
            "list_objects must NOT surface object superseded by committed DeleteWatermark"
        );

        // 2. Cross-drive watermark check in `list_objects`: even if 4 drives (n4:0..4) missed
        //    the watermark and still hold stale `xl.meta` (while 12 drives hold finalized wm=2),
        //    `list_objects` STILL omits the deleted object cleanly without ReadQuorumNotMet!
        let wm_path = delete_watermark_path(bucket, key);
        let wm_dir = delete_watermark_dir(bucket);
        for d in &cluster.nodes["n4"].disks {
            d.remove_file(&wm_path).await.unwrap();
            d.fsync_dir(&wm_dir).await.unwrap();
        }
        assert!(
            cluster
                .list_objects("n1", bucket)
                .await
                .expect(
                    "list_objects suppresses stale xl.meta via cross-drive finalized watermarks"
                )
                .is_empty()
        );
        // Even with 4 drives offline (n1:0..4 offline -> 12 drives online, 8 with finalized wm=2
        // and 4 without watermark), W+R>N guarantees GET/HEAD/LIST all still agree!
        for drive_idx in 0..4 {
            cluster.set_drive_offline("n1", drive_idx, true);
        }
        assert!(matches!(
            cluster.get_object("n2", bucket, key).await,
            Err(StoreError::NotFound(_))
        ));
        assert!(matches!(
            cluster.head_object("n2", bucket, key).await,
            Err(StoreError::NotFound(_))
        ));
        assert!(
            cluster
                .list_objects("n2", bucket)
                .await
                .expect("list_objects under degraded quorum")
                .is_empty()
        );
        cluster.heal_infrastructure();

        // 3. ZERO resurrection via `heal_object`, `scrub_and_heal_object`, or direct `handle_heal_write`!
        assert_eq!(
            cluster
                .heal_object("n1", bucket, key)
                .await
                .expect("heal_object must not resurrect"),
            0
        );
        assert_eq!(
            cluster
                .scrub_and_heal_object("n1", bucket, key)
                .await
                .expect("scrub_and_heal_object must not resurrect"),
            0
        );
        for (drive_idx, disk) in cluster.nodes["n1"].disks.iter().enumerate() {
            assert!(
                disk.read_file(&format!("{bucket}/{key}/xl.meta"))
                    .await
                    .is_err(),
                "heal_object must NEVER write xl.meta back onto deleted drive n1:{drive_idx}"
            );
        }

        // Direct `METHOD_DISK_HEAL_WRITE` onto deleted drive `n1:0` MUST fail and refuse to write
        // `xl.meta` for BOTH `force_overwrite_orphan: false` and `true`.
        let stale_meta: XlMeta = serde_json::from_slice(
            &cluster.nodes["n2"].disks[0]
                .read_file(&format!("{bucket}/{key}/xl.meta"))
                .await
                .unwrap(),
        )
        .unwrap();
        for force in [false, true] {
            let hw = HealWriteReq {
                drive_idx: 0,
                meta: stale_meta.clone(),
                shard_bytes: b"stale-shard".to_vec(),
                force_overwrite_orphan: force,
                version_history: Vec::new(),
                deleted_version_ids: Vec::new(),
                historical_shards: Vec::new(),
            };
            let hw_err = cluster
                .network
                .call(
                    "n1",
                    "n1",
                    RpcFrame::new(METHOD_DISK_HEAL_WRITE, serde_json::to_vec(&hw).unwrap()),
                )
                .await;
            assert!(
                hw_err.is_err(),
                "handle_heal_write(force={force}) must reject generation <= finalized watermark: {hw_err:?}"
            );
            assert!(
                cluster.nodes["n1"].disks[0]
                    .read_file(&format!("{bucket}/{key}/xl.meta"))
                    .await
                    .is_err(),
                "handle_heal_write(force={force}) must not write xl.meta on n1:0"
            );
        }

        // 4. Subsequent PUT recreates at gen=3 > 2, becoming readable, listable, and healable.
        let v3 = cluster
            .put_object(
                "n1",
                bucket,
                key,
                b"recreated-after-phase2-fail",
                PutConditions::default(),
            )
            .await
            .expect("recreate object at gen=3");
        assert_eq!(v3.generation, 3);
        assert_eq!(
            cluster.get_object("n2", bucket, key).await.unwrap().payload,
            b"recreated-after-phase2-fail"
        );
        let listed = cluster.list_objects("n2", bucket).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].generation, 3);

        // 5. `delete_bucket_with_recovery_settlement` Phase 1 MUST propagate
        //    `recover_unversioned_delete_multi_receipt` errors fail-closed (never swallow in `_ =>`).
        let err_bkt = "settle-err-prop-bkt";
        let err_key = "pending-key";
        cluster
            .put_object("n1", err_bkt, err_key, b"data", PutConditions::default())
            .await
            .expect("put pending-key");
        cluster.network.isolate_node("n4");
        cluster
            .delete_object_unversioned_absence_with_receipt("n1", err_bkt, err_key)
            .await
            .expect("partitioned delete with receipt");
        cluster.network.heal_all();

        // Case 5a: LockUnavailable during settlement MUST propagate as Err(LockUnavailable),
        // NOT be swallowed into Ok(409 BucketNotEmpty)!
        let fg_lock = cluster.lock_client("n1");
        let held = fg_lock
            .acquire(&format!("{err_bkt}/{err_key}"), "blocker", 10_000, false)
            .await
            .expect("acquire fg lock");
        let lock_err = cluster
            .delete_bucket_with_recovery_settlement("n2", err_bkt)
            .await;
        assert!(
            matches!(lock_err, Err(StoreError::LockUnavailable(_))),
            "delete_bucket_with_recovery_settlement must propagate LockUnavailable fail-closed, got {lock_err:?}"
        );
        fg_lock.release(&held).await;

        // Case 5b: AdoptCommit RPC failure during settlement MUST propagate as Err(Internal)!
        install_method_fault(&cluster, "n4", METHOD_DISK_ADOPT_COMMIT);
        let adopt_err = cluster
            .delete_bucket_with_recovery_settlement("n1", err_bkt)
            .await;
        assert!(
            matches!(adopt_err, Err(StoreError::Internal(_))),
            "delete_bucket_with_recovery_settlement must propagate AdoptCommit errors fail-closed, got {adopt_err:?}"
        );
        restore_node_rpc(&cluster, "n4");

        // Once healthy, settlement completes and bucket deletes cleanly.
        let ok_res = cluster
            .delete_bucket_with_recovery_settlement("n1", err_bkt)
            .await
            .expect("settlement succeeds once fault cleared");
        assert_eq!(ok_res.http_status, 200);
        assert_eq!(ok_res.outcome, DeleteBucketOutcome::Deleted);
    }

    #[tokio::test]
    async fn reclaim_rollback_retry_after_failed_fsync_dir_makes_reclamation_durable_across_reboot()
    {
        use rustfs_dst_runtime::disk::DiskFaultConfig;

        let cluster = SimCluster::new_with_config(
            TopologyKind::FourByFour.spec(),
            9112,
            ClusterSimConfig {
                buggify_prob: 0.0,
                ..Default::default()
            },
        );
        let bucket = "reclaim-retry-fsync";
        let key = "obj";
        let v1 = cluster
            .put_object("n1", bucket, key, b"v1-data", PutConditions::default())
            .await
            .expect("put v1");
        let v2 = cluster
            .put_object("n1", bucket, key, b"v2-data", PutConditions::default())
            .await
            .expect("put v2");

        // Reclaim the overwrite's flat `xl.meta.bkp` cleanly first so only the nested
        // rollback backup remains and attempt 1 below hits `fsync_dir` right after
        // `remove_dir_all` removes it from volatile state.
        cluster
            .reclaim_divergent_rollback_backups("n1", bucket, key)
            .await
            .expect("clean initial flat backups");

        let rb = RollbackBackupMeta {
            bucket: bucket.into(),
            key: key.into(),
            old_data_dir: v1.version_id.clone(),
            old_generation: v1.generation,
            new_data_dir: v2.version_id.clone(),
            new_generation: v2.generation,
            is_pure_write_rollback: true,
        };
        cluster
            .write_rollback_backup("n4", 0, bucket, key, "rb-durable", &rb)
            .await
            .expect("write durable rollback backup");

        let d_n4 = &cluster.nodes["n4"].disks[0];
        let bkp_path = format!("{bucket}/{key}/rb-durable/xl.meta.bkp");
        assert!(d_n4.read_durable_file_sync(&bkp_path).is_some());

        // Attempt 1 with `write_error_prob: 1.0`: `remove_dir_all` removes `rb-durable` from
        // volatile state, then `fsync_dir(&obj_dir)` fails!
        d_n4.set_faults(DiskFaultConfig {
            write_error_prob: 1.0,
            ..Default::default()
        });
        let err1 = cluster
            .reclaim_divergent_rollback_backups("n1", bucket, key)
            .await;
        assert!(
            matches!(err1, Err(StoreError::Internal(_))),
            "attempt 1 must fail at fsync_dir: {err1:?}"
        );
        // Confirm `rb-durable` is unlinked in volatile state yet STILL exists in durable state.
        assert!(d_n4.read_file(&bkp_path).await.is_err());
        assert!(
            d_n4.read_durable_file_sync(&bkp_path).is_some(),
            "failed fsync_dir must leave backup in durable state until retry fsyncs dir"
        );

        // Attempt 2 while `write_error_prob: 1.0` is STILL armed: `reclaimed_backups == 0`
        // in volatile state, yet `handle_reclaim_rollback` MUST still execute `fsync_dir(&obj_dir)`
        // and fail closed instead of falsely returning Ok!
        let err2 = cluster
            .reclaim_divergent_rollback_backups("n1", bucket, key)
            .await;
        assert!(
            matches!(err2, Err(StoreError::Internal(_))),
            "retry with reclaimed_backups == 0 must STILL call fsync_dir and propagate error: {err2:?}"
        );

        // Attempt 3 after clearing fault: runs `fsync_dir(&obj_dir)` even with `reclaimed_backups == 0`,
        // making the removal crash-durable across `crash_and_reboot()`!
        d_n4.set_faults(DiskFaultConfig::default());
        let reclaimed = cluster
            .reclaim_divergent_rollback_backups("n1", bucket, key)
            .await
            .expect("retry succeeds once fsync_dir fault clears");
        assert_eq!(reclaimed, 0);

        for env in cluster.nodes.values() {
            for disk in &env.disks {
                disk.crash_and_reboot();
            }
        }
        assert!(
            d_n4.read_file(&bkp_path).await.is_err(),
            "reclaimed rollback backup MUST NOT resurrect after crash_and_reboot()"
        );
        assert!(
            d_n4.read_durable_file_sync(&bkp_path).is_none(),
            "durable layer must have persisted rollback backup removal"
        );

        // Also verify the `obj_dir` NotFound path in `handle_reclaim_rollback` fsyncs the parent
        // bucket dir so a volatile removal of `obj_dir` survives `crash_and_reboot()`.
        let rm_key = "removed-obj";
        cluster
            .put_object("n1", bucket, rm_key, b"rm", PutConditions::default())
            .await
            .expect("put removed-obj");
        let rm_obj_dir = format!("{bucket}/{rm_key}");
        let rm_meta_path = format!("{rm_obj_dir}/xl.meta");
        d_n4.remove_dir_all(&rm_obj_dir)
            .await
            .expect("volatile remove obj_dir");
        assert!(d_n4.read_durable_file_sync(&rm_meta_path).is_some());

        d_n4.set_faults(DiskFaultConfig {
            write_error_prob: 1.0,
            ..Default::default()
        });
        let req = ReclaimRollbackReq {
            drive_idx: 0,
            bucket: bucket.into(),
            key: rm_key.into(),
            quorum_generation: 2,
            quorum_data_dir: "v2".into(),
        };
        let parent_fsync_err = cluster
            .network
            .call(
                "n1",
                "n4",
                RpcFrame::new(
                    METHOD_DISK_RECLAIM_ROLLBACK,
                    serde_json::to_vec(&req).unwrap(),
                ),
            )
            .await;
        assert!(
            parent_fsync_err.is_err(),
            "NotFound path in handle_reclaim_rollback must fsync parent bucket dir: {parent_fsync_err:?}"
        );
        d_n4.set_faults(DiskFaultConfig::default());
        cluster
            .network
            .call(
                "n1",
                "n4",
                RpcFrame::new(
                    METHOD_DISK_RECLAIM_ROLLBACK,
                    serde_json::to_vec(&req).unwrap(),
                ),
            )
            .await
            .expect("retry NotFound path fsyncs parent bucket dir");
        d_n4.crash_and_reboot();
        assert!(
            d_n4.read_file(&rm_meta_path).await.is_err(),
            "removed object dir must not resurrect after reboot once parent bucket dir was fsynced"
        );
    }

    async fn run_issue_10678_list_parts_matrix(topology: TopologySpec, seed: u64) {
        let outcome = execute_issue_10678_matrix(topology, seed, None).await;
        assert!(
            outcome.violations.is_empty(),
            "issue #10678 matrix failed on {} seed={seed}: {:?}",
            topology.name,
            outcome.violations
        );
    }

    #[tokio::test]
    async fn issue_10678_degraded_empty_list_parts_respects_quorum_absence() {
        let t4x1 = TopologySpec::new("4x1", 4, 1);
        assert_eq!(
            (
                t4x1.data_shards,
                t4x1.parity_shards,
                t4x1.read_quorum,
                t4x1.write_quorum
            ),
            (2, 2, 2, 3)
        );
        let t4x4 = TopologyKind::FourByFour.spec();
        assert_eq!(
            (
                t4x4.data_shards,
                t4x4.parity_shards,
                t4x4.read_quorum,
                t4x4.write_quorum
            ),
            (12, 4, 12, 12)
        );

        for topo in [t4x1, t4x4] {
            for seed in [10678u64, 2026] {
                run_issue_10678_list_parts_matrix(topo, seed).await;
            }
        }
    }

    #[tokio::test]
    async fn multipart_completion_validates_client_manifest_before_mutating() {
        let mut cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 28);
        let upload = cluster.create_multipart("bucket", "key");
        assert!(matches!(
            cluster.complete_multipart("n1", &upload).await,
            Err(StoreError::EmptyMultipartManifest)
        ));
        for part_number in [0, 10_001] {
            assert_eq!(
                cluster
                    .upload_part("n1", &upload, part_number, b"invalid")
                    .await,
                Err(StoreError::InvalidMultipartPart(part_number))
            );
        }
        let old = cluster
            .upload_part_with_etag("n1", &upload, 1, b"previous")
            .await
            .unwrap();
        let first = cluster
            .upload_part_with_etag("n1", &upload, 1, b"current")
            .await
            .unwrap();
        let extra = cluster
            .upload_part_with_etag("n1", &upload, 3, b"omitted")
            .await
            .unwrap();
        let last = cluster
            .upload_part_with_etag("n1", &upload, 9, b"last")
            .await
            .unwrap();
        for (parts, expected) in [
            (vec![old], StoreError::InvalidMultipartPart(1)),
            (
                vec![CompletedPart {
                    part_number: 2,
                    etag: extra.etag,
                }],
                StoreError::InvalidMultipartPart(2),
            ),
            (
                vec![first.clone(), first.clone()],
                StoreError::InvalidMultipartPartOrder,
            ),
            (
                vec![last.clone(), first.clone()],
                StoreError::InvalidMultipartPartOrder,
            ),
        ] {
            assert_eq!(
                cluster
                    .complete_multipart_with_parts("n1", &upload, &parts)
                    .await
                    .err(),
                Some(expected)
            );
        }
        assert!(matches!(
            cluster.get_object("n2", "bucket", "key").await,
            Err(StoreError::NotFound(_))
        ));
        cluster
            .complete_multipart_with_parts("n1", &upload, &[first, last])
            .await
            .unwrap();
        assert_eq!(
            cluster
                .get_object("n2", "bucket", "key")
                .await
                .unwrap()
                .payload,
            b"currentlast"
        );
        assert!(matches!(
            cluster.complete_multipart("n1", &upload).await,
            Err(StoreError::UploadNotFound(_))
        ));
    }

    #[tokio::test]
    async fn corrupt_xl_meta_on_quorum_committed_write_never_falls_back_or_loses_data_on_heal() {
        // P0 regression test on 3x2 (N=6, k=3, m=3, W=4):
        // Gen 1 ("OLD-V1") committed on all 6 drives.
        // Gen 2 ("NEW-V2-ACKED") committed on 4 drives (W=4, acknowledged!); 2 drives stayed offline.
        // Drive 0 then suffers 1-byte xl.meta bitrot (CorruptMeta).
        // GET, HEAD, LIST, and HEAL MUST preserve Gen 2 ("NEW-V2-ACKED") and never fall back to Gen 1!
        let cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 71);
        cluster
            .put_object("n1", "bkt", "obj", b"OLD-V1", PutConditions::default())
            .await
            .expect("put v1");

        let slots = cluster.drive_slots();
        for (n, d, _) in &slots[4..6] {
            cluster.set_drive_offline(n, *d, true);
        }
        let put2 = cluster
            .put_object(
                "n1",
                "bkt",
                "obj",
                b"NEW-V2-ACKED",
                PutConditions::default(),
            )
            .await
            .expect("gen 2 commits on W=4 drives");
        for (n, d, _) in &slots[4..6] {
            cluster.set_drive_offline(n, *d, false);
        }

        // Corrupt xl.meta on drive 0 -> 3 drives report valid Gen 2 + 1 CorruptMeta + 2 Gen 1!
        assert!(cluster.inject_xl_meta_bitrot(&slots[0].0, slots[0].1, "bkt", "obj"));

        let got = cluster
            .get_object("n2", "bkt", "obj")
            .await
            .expect("GET must reconstruct acknowledged Gen 2, never fall back to Gen 1!");
        assert_eq!(got.generation, put2.generation);
        assert_eq!(got.payload, b"NEW-V2-ACKED");

        let head = cluster
            .head_object("n2", "bkt", "obj")
            .await
            .expect("HEAD must observe acknowledged Gen 2");
        assert_eq!(head.generation, put2.generation);

        let listed = cluster
            .list_objects("n2", "bkt")
            .await
            .expect("LIST must observe acknowledged Gen 2");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].generation, put2.generation);

        let healed = cluster
            .heal_object("n1", "bkt", "obj")
            .await
            .expect("heal converges to Gen 2");
        assert_eq!(healed, 3);
        assert_eq!(
            cluster
                .heal_object("n1", "bkt", "obj")
                .await
                .expect("idempotent re-heal"),
            0
        );
        let after = cluster
            .get_object("n3", "bkt", "obj")
            .await
            .expect("post-heal read");
        assert_eq!(after.payload, b"NEW-V2-ACKED");
        cluster.sweep_tmp_orphans("n1").await;
        let errs = cluster
            .verify_cluster_convergence("bkt", &["obj".to_string()])
            .await;
        assert!(errs.is_empty(), "{errs:?}");

        // Boundary negative control: when 2 of 4 committed Gen 3 drives suffer CorruptMeta
        // (leaving only 2 < k = 3 valid Gen 3 shards alongside 2 stale Gen 2 drives),
        // GET and HEAL must fail closed (`ReadQuorumNotMet`) — NEVER fall back to Gen 2!
        for (n, d, _) in &slots[4..6] {
            cluster.set_drive_offline(n, *d, true);
        }
        cluster
            .put_object(
                "n1",
                "bkt",
                "obj",
                b"NEWEST-V3-ACKED",
                PutConditions::default(),
            )
            .await
            .expect("gen 3 commits on W=4 drives");
        for (n, d, _) in &slots[4..6] {
            cluster.set_drive_offline(n, *d, false);
        }
        assert!(cluster.inject_xl_meta_bitrot(&slots[0].0, slots[0].1, "bkt", "obj"));
        assert!(cluster.inject_xl_meta_bitrot(&slots[1].0, slots[1].1, "bkt", "obj"));
        assert!(
            matches!(
                cluster.get_object("n2", "bkt", "obj").await,
                Err(StoreError::ReadQuorumNotMet { .. })
            ),
            "2 CorruptMeta on W=4 Gen 3 must fail closed rather than falling back to Gen 2"
        );
        assert!(
            matches!(
                cluster.heal_object("n2", "bkt", "obj").await,
                Err(StoreError::ReadQuorumNotMet { .. })
            ),
            "heal must fail closed rather than clobbering Gen 3 with stale Gen 2"
        );
    }

    #[tokio::test]
    async fn zero_and_stale_fence_tokens_are_rejected_without_fence_inflation() {
        // Reviewer blocker regression test (`overtrue`):
        // 1. Storage drives MUST reject `req_fence == 0` when `existing_meta.fence_token > 0`.
        // 2. `commit_object_inner` MUST NOT inflate `commit_fence` via `.max(max_seen_fence + 1)`:
        //    both `put_object_with_explicit_fence` and `attempt_zombie_write_with_stale_fence`
        //    with `fence_token == 0`, `< existing_fence`, or `== existing_fence` MUST be rejected!
        let cluster = SimCluster::new(TopologyKind::FourByFour.spec(), 72);
        let p1 = cluster
            .put_object("n1", "bkt", "obj", b"v1", PutConditions::default())
            .await
            .expect("v1");
        let p2 = cluster
            .put_object("n2", "bkt", "obj", b"v2-fresh", PutConditions::default())
            .await
            .expect("v2");
        assert!(p2.generation > p1.generation);

        let meta_bytes = cluster.nodes["n1"].disks[0]
            .read_file("bkt/obj/xl.meta")
            .await
            .expect("read committed xl.meta");
        let on_disk: XlMeta = serde_json::from_slice(&meta_bytes).expect("decode xl.meta");
        assert!(
            on_disk.fence_token >= 2,
            "expected committed fence_token >= 2, got {}",
            on_disk.fence_token
        );

        // Explicit fence == 0, 1, and equal to existing_meta.fence_token must ALL fail closed!
        for bad_fence in [0u64, 1, on_disk.fence_token] {
            let explicit_res = cluster
                .put_object_with_explicit_fence("n1", "bkt", "obj", b"bypass-attempt", bad_fence)
                .await;
            assert!(
                matches!(
                    explicit_res,
                    Err(StoreError::WriteQuorumNotMet { acked: 0, .. })
                ),
                "put_object_with_explicit_fence(fence={bad_fence}) must be rejected on all drives: {explicit_res:?}"
            );

            let zombie_res = cluster
                .attempt_zombie_write_with_stale_fence(
                    "n1",
                    "bkt",
                    "obj",
                    b"zombie-corrupt-v3",
                    p2.generation + 1,
                    bad_fence,
                )
                .await;
            assert!(
                matches!(zombie_res, Err(StoreError::StaleFence(_))),
                "attempt_zombie_write_with_stale_fence(fence={bad_fence}) must return StaleFence: {zombie_res:?}"
            );
        }

        // Strict higher fence token (> existing_meta.fence_token) succeeds cleanly.
        let p3 = cluster
            .put_object_with_explicit_fence(
                "n1",
                "bkt",
                "obj",
                b"v3-valid-fence",
                on_disk.fence_token + 1,
            )
            .await
            .expect("higher fence token must commit");
        assert_eq!(p3.generation, p2.generation + 1);
        let got = cluster.get_object("n3", "bkt", "obj").await.expect("get");
        assert_eq!(got.payload, b"v3-valid-fence");
    }

    #[tokio::test]
    async fn overwrite_cleans_xl_meta_bkp_and_rollback_atomically_renames_bkp() {
        let cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 73);
        cluster.buggify.set_enabled(false);
        let p1 = cluster
            .put_object("n1", "bkt", "obj", b"v1", PutConditions::default())
            .await
            .expect("v1");
        let p2 = cluster
            .put_object("n1", "bkt", "obj", b"v2", PutConditions::default())
            .await
            .expect("v2");
        assert!(p2.generation > p1.generation);

        // Post-quorum CleanupBackup MUST have removed flat `bkt/obj/xl.meta.bkp` on all drives!
        let errs = cluster
            .verify_cluster_convergence("bkt", &["obj".to_string()])
            .await;
        assert!(errs.is_empty(), "{errs:?}");

        // Sub-quorum Phase-2 crash on 3 of 6 drives (< W=4) MUST roll back the remaining 3 drives
        // by atomically renaming `xl.meta.bkp -> xl.meta`, leaving v2 intact and zero leaked bkp!
        let slots = cluster.drive_slots();
        for (n, d, _) in &slots[0..3] {
            cluster
                .crashes
                .arm_on_drive(CrashPoint::RenameAfterDataRename, "bkt/obj", n, *d);
        }
        let failed = cluster
            .put_object(
                "n1",
                "bkt",
                "obj",
                b"v3-subquorum",
                PutConditions::default(),
            )
            .await;
        assert!(matches!(failed, Err(StoreError::WriteQuorumNotMet { .. })));

        let got = cluster
            .get_object("n2", "bkt", "obj")
            .await
            .expect("v2 intact");
        assert_eq!(got.payload, b"v2");
        let _ = cluster.heal_object("n1", "bkt", "obj").await.unwrap();
        cluster.sweep_tmp_orphans("n1").await;
        let errs2 = cluster
            .verify_cluster_convergence("bkt", &["obj".to_string()])
            .await;
        assert!(errs2.is_empty(), "{errs2:?}");
    }

    #[tokio::test]
    async fn uncommitted_orphan_and_ambiguous_delete_marker_preserve_conditional_put_safety() {
        let cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 74);
        cluster.enable_bucket_versioning("bkt");
        let p1 = cluster
            .put_object("n1", "bkt", "obj", b"v1-base", PutConditions::default())
            .await
            .expect("v1");
        // Plant 1-drive uncommitted delete marker orphan at gen=2.
        plant_meta(&cluster, 1, &delete_meta(p1.generation + 1)).await;

        // `If-None-Match: *` MUST STILL REJECT because gen=1 is live!
        let bad_create = cluster
            .put_object(
                "n2",
                "bkt",
                "obj",
                b"should-fail",
                PutConditions {
                    if_none_match_any: true,
                    ..Default::default()
                },
            )
            .await;
        assert!(matches!(bad_create, Err(StoreError::PreconditionFailed)));

        // `If-Match: sha(v1)` MUST STILL SUCCEED despite the 1-drive orphan!
        let p2 = cluster
            .put_object(
                "n2",
                "bkt",
                "obj",
                b"v2-cas",
                PutConditions {
                    if_match_sha256: Some(p1.payload_sha256),
                    ..Default::default()
                },
            )
            .await
            .expect("If-Match against committed v1 must succeed");

        // Now plant 1-drive orphan delete marker above p2 AND corrupt 3 other drives ->
        // ambiguous delete marker MUST fail closed on conditional PUT, list_object_versions, and get_object_version!
        plant_meta(&cluster, 1, &delete_meta(p2.generation + 1)).await;
        for (node, drive, _) in cluster.drive_slots().into_iter().skip(1).take(3) {
            assert!(cluster.inject_xl_meta_bitrot(&node, drive, "bkt", "obj"));
        }
        assert!(matches!(
            cluster
                .put_object(
                    "n1",
                    "bkt",
                    "obj",
                    b"wrong",
                    PutConditions {
                        if_none_match_any: true,
                        ..Default::default()
                    }
                )
                .await,
            Err(StoreError::ReadQuorumNotMet { .. })
        ));
        assert!(matches!(
            cluster.list_object_versions("n1", "bkt", "obj").await,
            Err(StoreError::ReadQuorumNotMet { .. })
        ));
        assert!(matches!(
            cluster
                .get_object_version("n1", "bkt", "obj", &p2.version_id)
                .await,
            Err(StoreError::ReadQuorumNotMet { .. })
        ));
    }

    #[tokio::test]
    async fn list_and_heal_fail_closed_when_only_corrupt_metadata_observes_a_key() {
        let cluster = SimCluster::new(TopologyKind::OneByOne.spec(), 76);
        cluster
            .put_object("n1", "bkt", "obj", b"acked", PutConditions::default())
            .await
            .unwrap();
        assert!(cluster.inject_xl_meta_bitrot("n1", 0, "bkt", "obj"));
        assert!(matches!(
            cluster.list_objects("n1", "bkt").await,
            Err(StoreError::ReadQuorumNotMet { .. })
        ));
        assert!(matches!(
            cluster.heal_object("n1", "bkt", "obj").await,
            Err(StoreError::ReadQuorumNotMet { .. })
        ));
    }

    #[tokio::test]
    async fn versioned_delete_object_version_resurrects_prior_and_preserves_shards_on_rollback() {
        let cluster = SimCluster::new(TopologyKind::ThreeByTwo.spec(), 75);
        cluster.enable_bucket_versioning("vbkt");
        let v1 = cluster
            .put_object("n1", "vbkt", "doc", b"version-1", PutConditions::default())
            .await
            .expect("v1");
        let v2 = cluster
            .put_object("n2", "vbkt", "doc", b"version-2", PutConditions::default())
            .await
            .expect("v2");
        let dm = cluster
            .delete_object("n3", "vbkt", "doc")
            .await
            .expect("dm");

        assert!(matches!(
            cluster.get_object("n1", "vbkt", "doc").await,
            Err(StoreError::NotFound(_))
        ));

        // Deleting the delete marker restores v2 as current!
        assert!(
            cluster
                .delete_object_version("n1", "vbkt", "doc", &dm.version_id)
                .await
                .expect("delete dm")
        );
        let restored = cluster.get_object("n2", "vbkt", "doc").await.unwrap();
        assert_eq!(restored.version_id, v2.version_id);
        assert_eq!(restored.payload, b"version-2");

        // Sub-quorum crash during delete_object_version(v1) MUST roll back without losing v2's shards!
        let slots = cluster.drive_slots();
        for (n, d, _) in &slots[0..3] {
            cluster
                .crashes
                .arm_on_drive(CrashPoint::RenameAfterDataRename, "vbkt/doc", n, *d);
        }
        assert!(matches!(
            cluster
                .delete_object_version("n1", "vbkt", "doc", &v1.version_id)
                .await,
            Err(StoreError::WriteQuorumNotMet { .. })
        ));
        for (node, drive, _) in cluster.drive_slots() {
            assert!(
                cluster.nodes[&node].disks[drive]
                    .read_file(&format!("vbkt/doc/{}/part.1", v2.version_id))
                    .await
                    .is_ok(),
                "{node}:data{drive} lost surviving v2 shard on rolled-back version delete"
            );
        }

        // Deleting both remaining versions leaves empty list_object_versions and NotFound GET!
        cluster
            .delete_object_version("n1", "vbkt", "doc", &v1.version_id)
            .await
            .unwrap();
        cluster
            .delete_object_version("n1", "vbkt", "doc", &v2.version_id)
            .await
            .unwrap();
        assert!(
            cluster
                .list_object_versions("n1", "vbkt", "doc")
                .await
                .unwrap()
                .is_empty()
        );
        assert!(matches!(
            cluster.get_object("n1", "vbkt", "doc").await,
            Err(StoreError::NotFound(_))
        ));
    }

    #[tokio::test]
    async fn stale_commit_paused_after_precheck_fenced_specifically_by_rename_conditional_with_negative_control()
     {
        async fn run_race(disable_conditional_fence: bool) -> (usize, Vec<u8>) {
            let cfg = ClusterSimConfig {
                buggify_prob: 0.0,
                ..Default::default()
            };
            let cluster = Arc::new(SimCluster::new_with_config(
                TopologyKind::FourByOne.spec(),
                41,
                cfg,
            ));
            cluster.set_disable_conditional_rename_fence_for_negative_control(
                disable_conditional_fence,
            );
            cluster
                .put_object("n1", "bkt", "k", b"payload-X", PutConditions::default())
                .await
                .expect("put X");

            // Pause commit A (gen=2) on all 4 drives AFTER commit_precheck and BEFORE Step 4 rename!
            let barrier = CommitPreRenameBarrier::new("bkt", "k", 2, 4);
            cluster.set_commit_pre_rename_barrier(Some(Arc::clone(&barrier)));

            let c_a = Arc::clone(&cluster);
            let fut_a = async move {
                c_a.put_object(
                    "n2",
                    "bkt",
                    "k",
                    b"stale-payload-A",
                    PutConditions::default(),
                )
                .await
            };
            let fut_b = async {
                barrier.wait_until_paused().await;
                assert_eq!(barrier.arrived_count(), 4);
                // Expire A's distributed lock lease so B acquires a strictly newer lease & generation!
                cluster
                    .clock
                    .advance(Duration::from_millis(DEFAULT_MAX_LEASE_TTL_MS + 1_000));
                cluster
                    .put_object(
                        "n1",
                        "bkt",
                        "k",
                        b"committed-payload-B",
                        PutConditions::default(),
                    )
                    .await
                    .expect("put B while A paused after precheck");
                barrier.release();
            };
            let (res_a, ()) = tokio::join!(fut_a, fut_b);
            if !disable_conditional_fence {
                assert!(
                    matches!(res_a, Err(StoreError::WriteQuorumNotMet { acked: 0, .. })),
                    "expected A fenced on all 4 drives at rename_conditional, got {res_a:?}"
                );
            }

            for node in cluster.topology.node_ids() {
                cluster.crash_node(&node);
            }
            cluster.heal_infrastructure();
            let got = cluster
                .get_object("n1", "bkt", "k")
                .await
                .expect("get after reboot");
            (barrier.rejected_at_rename_count(), got.payload)
        }

        let (rejected_fenced, payload_fenced) = run_race(false).await;
        assert_eq!(rejected_fenced, 4);
        assert_eq!(payload_fenced, b"committed-payload-B");

        // Negative control: replacing rename_conditional with plain rename clobbers B with stale A!
        let (rejected_unconditional, payload_unconditional) = run_race(true).await;
        assert_eq!(rejected_unconditional, 0);
        assert_eq!(payload_unconditional, b"stale-payload-A");
    }

    #[tokio::test]
    async fn donor_shard_swap_forged_checksum_localized_by_rs_syndrome_and_fails_closed_at_k_boundary()
     {
        let cfg = ClusterSimConfig {
            buggify_prob: 0.0,
            ..Default::default()
        };
        let cluster = SimCluster::new_with_config(TopologyKind::FourByTwo.spec(), 42, cfg);
        let target_payload: Vec<u8> = (0..4096).map(|i| ((i * 31 + 7) % 251) as u8).collect();
        let donor_payload: Vec<u8> = (0..4096).map(|i| ((i * 89 + 53) % 251) as u8).collect();
        let target = cluster
            .put_object(
                "n1",
                "bkt",
                "target",
                &target_payload,
                PutConditions::default(),
            )
            .await
            .expect("put target");
        let donor = cluster
            .put_object(
                "n1",
                "bkt",
                "donor",
                &donor_payload,
                PutConditions::default(),
            )
            .await
            .expect("put donor");

        // Swap 1 data shard with forged xl.meta.shard_sha256 -> per-shard hash passes,
        // RS syndrome localization catches, reconstructs, and heals it!
        let slot0 = cluster.drive_slots()[0].clone();
        cluster
            .swap_shard_from_donor_forged_checksum(
                &slot0.0,
                slot0.1,
                "bkt",
                "target",
                &target.version_id,
                "donor",
                &donor.version_id,
            )
            .await
            .expect("swap 1 shard with forged checksum");

        let got_before_heal = cluster
            .get_object("n2", "bkt", "target")
            .await
            .expect("get localizes swapped shard");
        assert_eq!(got_before_heal.payload, target_payload);

        let report = cluster
            .deep_verify_and_heal_object("n1", "bkt", "target")
            .await
            .expect("deep verify heals 1 swapped shard");
        assert!(!report.verified_healthy);
        assert_eq!(report.localized_swapped_shards, 1);
        assert_eq!(report.healed_shards, 1);

        let post_heal = cluster
            .deep_verify_and_heal_object("n1", "bkt", "target")
            .await
            .expect("post-heal deep verify");
        assert!(post_heal.verified_healthy);

        // Ambiguous s - t == k boundary on 4+4: 3 offline + 1 swapped (5 present => 5 - 1 == 4 == k)
        // MUST fail closed on both GET and deep heal!
        let slots = cluster.drive_slots();
        for (n, d, _) in slots.iter().skip(5) {
            cluster.set_drive_offline(n, *d, true);
        }
        cluster
            .swap_shard_from_donor_forged_checksum(
                &slots[0].0,
                slots[0].1,
                "bkt",
                "target",
                &target.version_id,
                "donor",
                &donor.version_id,
            )
            .await
            .expect("swap 1 shard at s=k+1");
        assert!(matches!(
            cluster.get_object("n1", "bkt", "target").await,
            Err(StoreError::UnrecoverableBitrot { .. })
        ));
        assert!(matches!(
            cluster
                .deep_verify_and_heal_object("n1", "bkt", "target")
                .await,
            Err(StoreError::UnrecoverableBitrot { .. })
        ));
    }

    #[tokio::test]
    async fn opt_in_parity_upgrade_preserves_put_commit_floor_and_survives_post_commit_node_loss() {
        let topo = TopologySpec::new("3x4", 3, 4); // 12 drives, EC:4 (data=8, parity=4, W=8)
        let payload = vec![0x3Cu8; 8192];
        let cfg = ClusterSimConfig {
            buggify_prob: 0.0,
            ..Default::default()
        };
        let upgraded = SimCluster::new_with_config(topo, 43, cfg.clone());
        upgraded.set_upgrade_parity_on_offline_drives(true);
        let control = SimCluster::new_with_config(topo, 43, cfg);

        // 1. 1 drive offline before PUT -> upgrades to 7+5, commits on 11 >= 8 drives.
        upgraded.set_drive_offline("n1", 0, true);
        control.set_drive_offline("n1", 0, true);
        upgraded
            .put_object("n2", "bkt", "obj", &payload, PutConditions::default())
            .await
            .expect("upgraded put");
        control
            .put_object("n2", "bkt", "obj", &payload, PutConditions::default())
            .await
            .expect("control put");

        let meta_up = upgraded
            .inspect_object_state("n2", "bkt", "obj")
            .await
            .unwrap()
            .unwrap();
        assert_eq!((meta_up.data_shards, meta_up.parity_shards), (7, 5));

        // 2. Lose 4-drive node n3 (5 total missing, 7 surviving) -> upgraded GET, HEAD,
        //    inspect, and list_objects ALL succeed while control fails closed!
        upgraded.crash_node("n3");
        control.crash_node("n3");
        assert_eq!(
            upgraded
                .get_object("n2", "bkt", "obj")
                .await
                .unwrap()
                .payload,
            payload
        );
        assert_eq!(
            upgraded
                .head_object("n2", "bkt", "obj")
                .await
                .unwrap()
                .orig_len,
            payload.len()
        );
        assert_eq!(upgraded.list_objects("n2", "bkt").await.unwrap().len(), 1);
        assert!(matches!(
            control.get_object("n2", "bkt", "obj").await,
            Err(StoreError::ReadQuorumNotMet {
                healthy: 7,
                required: 8
            })
        ));

        // 3. Baseline PUT commit quorum floor = 8 MUST hold even when parity caps at 6+6!
        upgraded.heal_infrastructure();
        for d in 0..4 {
            upgraded.set_drive_offline("n3", d, true);
        }
        // 8 online drives -> 6+6 PUT succeeds at exact commit floor 8.
        upgraded
            .put_object("n2", "bkt", "capped", &payload, PutConditions::default())
            .await
            .expect("8 commits satisfy baseline floor 8");
        let capped_meta = upgraded
            .inspect_object_state("n2", "bkt", "capped")
            .await
            .unwrap()
            .unwrap();
        assert_eq!((capped_meta.data_shards, capped_meta.parity_shards), (6, 6));

        // Losing the 8th drive after Phase-1 staging (7 commits) MUST fail closed and roll back!
        upgraded.set_post_stage_drive_offline_once("n2", 3);
        let below_floor = upgraded
            .put_object(
                "n1",
                "bkt",
                "commit-below-floor",
                &payload,
                PutConditions::default(),
            )
            .await;
        assert!(
            matches!(
                below_floor,
                Err(StoreError::WriteQuorumNotMet {
                    acked: 7,
                    required: 8
                })
            ),
            "7 commits must fail baseline 8-drive PUT commit floor: {below_floor:?}"
        );
        upgraded.set_drive_offline("n2", 3, false);
        assert!(
            upgraded
                .inspect_object_state("n1", "bkt", "commit-below-floor")
                .await
                .unwrap()
                .is_none(),
            "aborted 7-commit PUT must roll back cleanly"
        );
    }
}
