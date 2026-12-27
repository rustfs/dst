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

//! Deterministic commit crash-point registry mirroring RustFS's
//! `crates/ecstore/src/crash_inject.rs`.
//!
//! Arming a [`CrashPoint`] for a given `(point, key)` causes the simulated
//! storage commit sequence to abort immediately **without rollback** and drop
//! un-fsynced page-cache state on the affected drive(s), testing the
//! "old-or-new-never-mixed" durability invariant.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

/// Named crash windows inside RustFS's erasure-coded commit sequences.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CrashPoint {
    /// After data shard rename into destination, before `xl.meta.bkp` is written (pre-commit).
    RenameAfterDataRename,
    /// After `xl.meta.bkp` is durable, immediately before atomic `xl.meta` commit rename (pre-commit).
    RenameAfterBackupBeforeMetaCommit,
    /// After `xl.meta` commit rename lands, before final `fsync_dir` durability barrier (post-commit).
    RenameAfterMetaCommit,
    /// After replacement `xl.meta` is staged in `.rustfs.sys/tmp`, before commit rename (pre-commit).
    MetaWriteAfterTmpBeforeRename,
    /// Multipart commit: after parts are staged and locked, before `rename_data` commit (pre-commit).
    MultipartBeforeCommitRename,
    /// Multipart commit: after `rename_data` succeeds, before stale part cleanup (post-commit).
    MultipartAfterCommitBeforeCleanup,
    /// Scanner usage publication: after staging usage JSON, before atomic rename into `.rustfs.sys`.
    UsagePublishBeforeRename,
    /// ILM tier transition: after remote tier upload succeeds, before local stub `xl.meta` fsync.
    IlmTierBeforeStubFsync,
    /// ILM delete of tiered object: after local version removal, before remote tier free-version GC.
    IlmDeleteBeforeRemoteFree,
    /// Heal write: after repaired shard write, before healed `xl.meta` fsync.
    HealWriteBeforeMetaFsync,
    /// Replication backlog: after queueing failed replica intent in memory, before MRF journal fsync.
    ReplBacklogBeforeFsync,
    /// S3 Express append: during/after streaming segment shard write, before integrity proof sync.
    ExpressAppendSegmentWrite,
    /// S3 Express append: after segment write, before integrity proof & manifest fsync.
    ExpressAppendProofSync,
    /// S3 Express append: at zonal metadata/index commit boundary before durable ack.
    ExpressAppendMetaCommit,
    /// S3 Express append: after durable zonal commit succeeds, reply dropped before reaching client.
    ExpressAppendResponseDrop,
    /// S3 Express rename: during/after sorted dual-key lock acquisition, before prepare record.
    ExpressRenameDualLock,
    /// S3 Express rename: after staging prepare record, before atomic zonal index + idempotency commit.
    ExpressRenamePrepare,
    /// S3 Express rename: immediately after atomic zonal index + idempotency commit lands.
    ExpressRenameIndexCommit,
    /// S3 Express rename: after commit, before stale read-cache invalidation completes.
    ExpressRenameCacheInvalidate,
    /// S3 Express rename: after commit and cache invalidation, before replaced-target GC cleanup.
    ExpressRenameGcCleanup,
    /// S3 Express auth: while publishing monotonic revocation epoch / key rotation to quorum.
    ExpressAuthEpochPublish,
    /// S3 Express zone fence: during partial AZ pool registration / binding persistence.
    ExpressZoneBindPartial,
    /// S3 Express upgrade capability: before/after persisting irreversible `min_read_version`.
    ExpressCapabilityMinReadPersist,
}

impl CrashPoint {
    /// Return the 6 core `xl.meta`/multipart commit crash points in canonical order.
    pub const ALL: [CrashPoint; 6] = [
        CrashPoint::RenameAfterDataRename,
        CrashPoint::RenameAfterBackupBeforeMetaCommit,
        CrashPoint::RenameAfterMetaCommit,
        CrashPoint::MetaWriteAfterTmpBeforeRename,
        CrashPoint::MultipartBeforeCommitRename,
        CrashPoint::MultipartAfterCommitBeforeCleanup,
    ];

    /// Return the 5 scanner/ILM/heal/replication background maintenance crash points.
    pub const SCANNER_ALL: [CrashPoint; 5] = [
        CrashPoint::UsagePublishBeforeRename,
        CrashPoint::IlmTierBeforeStubFsync,
        CrashPoint::IlmDeleteBeforeRemoteFree,
        CrashPoint::HealWriteBeforeMetaFsync,
        CrashPoint::ReplBacklogBeforeFsync,
    ];

    /// Return all 12 S3 Express One Zone crash points in canonical order.
    pub const S3_EXPRESS_ALL: [CrashPoint; 12] = [
        CrashPoint::ExpressAppendSegmentWrite,
        CrashPoint::ExpressAppendProofSync,
        CrashPoint::ExpressAppendMetaCommit,
        CrashPoint::ExpressAppendResponseDrop,
        CrashPoint::ExpressRenameDualLock,
        CrashPoint::ExpressRenamePrepare,
        CrashPoint::ExpressRenameIndexCommit,
        CrashPoint::ExpressRenameCacheInvalidate,
        CrashPoint::ExpressRenameGcCleanup,
        CrashPoint::ExpressAuthEpochPublish,
        CrashPoint::ExpressZoneBindPartial,
        CrashPoint::ExpressCapabilityMinReadPersist,
    ];

    /// Return the 4 S3 Express append crash points (`DST-01`).
    pub const S3_EXPRESS_APPEND_ALL: [CrashPoint; 4] = [
        CrashPoint::ExpressAppendSegmentWrite,
        CrashPoint::ExpressAppendProofSync,
        CrashPoint::ExpressAppendMetaCommit,
        CrashPoint::ExpressAppendResponseDrop,
    ];

    /// Return the 5 S3 Express atomic rename crash points (`DST-02`).
    pub const S3_EXPRESS_RENAME_ALL: [CrashPoint; 5] = [
        CrashPoint::ExpressRenameDualLock,
        CrashPoint::ExpressRenamePrepare,
        CrashPoint::ExpressRenameIndexCommit,
        CrashPoint::ExpressRenameCacheInvalidate,
        CrashPoint::ExpressRenameGcCleanup,
    ];

    /// Canonical snake_case identifier for traces and CodeProbe emission.
    pub const fn slug(self) -> &'static str {
        match self {
            Self::RenameAfterDataRename => "rename_after_data_rename",
            Self::RenameAfterBackupBeforeMetaCommit => "rename_after_backup_before_meta_commit",
            Self::RenameAfterMetaCommit => "rename_after_meta_commit",
            Self::MetaWriteAfterTmpBeforeRename => "meta_write_after_tmp_before_rename",
            Self::MultipartBeforeCommitRename => "multipart_before_commit_rename",
            Self::MultipartAfterCommitBeforeCleanup => "multipart_after_commit_before_cleanup",
            Self::UsagePublishBeforeRename => "usage_publish_before_rename",
            Self::IlmTierBeforeStubFsync => "ilm_tier_before_stub_fsync",
            Self::IlmDeleteBeforeRemoteFree => "ilm_delete_before_remote_free",
            Self::HealWriteBeforeMetaFsync => "heal_write_before_meta_fsync",
            Self::ReplBacklogBeforeFsync => "repl_backlog_before_fsync",
            Self::ExpressAppendSegmentWrite => "express_append_segment_write",
            Self::ExpressAppendProofSync => "express_append_proof_sync",
            Self::ExpressAppendMetaCommit => "express_append_meta_commit",
            Self::ExpressAppendResponseDrop => "express_append_response_drop",
            Self::ExpressRenameDualLock => "express_rename_dual_lock",
            Self::ExpressRenamePrepare => "express_rename_prepare",
            Self::ExpressRenameIndexCommit => "express_rename_index_commit",
            Self::ExpressRenameCacheInvalidate => "express_rename_cache_invalidate",
            Self::ExpressRenameGcCleanup => "express_rename_gc_cleanup",
            Self::ExpressAuthEpochPublish => "express_auth_epoch_publish",
            Self::ExpressZoneBindPartial => "express_zone_bind_partial",
            Self::ExpressCapabilityMinReadPersist => "express_capability_min_read_persist",
        }
    }

    /// Required reachability probe ID corresponding to each S3 Express crash point.
    pub const fn express_probe_id(self) -> Option<&'static str> {
        match self {
            Self::ExpressAppendSegmentWrite => Some("express.dst01.crash_segment_write"),
            Self::ExpressAppendProofSync => Some("express.dst01.crash_proof_sync"),
            Self::ExpressAppendMetaCommit => Some("express.dst01.crash_meta_commit"),
            Self::ExpressAppendResponseDrop => Some("express.dst01.crash_response_drop"),
            Self::ExpressRenameDualLock => Some("express.dst02.crash_dual_lock"),
            Self::ExpressRenamePrepare => Some("express.dst02.crash_prepare"),
            Self::ExpressRenameIndexCommit => Some("express.dst02.crash_index_commit"),
            Self::ExpressRenameCacheInvalidate => Some("express.dst02.crash_cache_invalidate"),
            Self::ExpressRenameGcCleanup => Some("express.dst02.crash_gc_cleanup"),
            Self::ExpressAuthEpochPublish => Some("express.dst03.crash_auth_epoch_publish"),
            Self::ExpressZoneBindPartial => Some("express.dst04.crash_zone_bind_partial"),
            Self::ExpressCapabilityMinReadPersist => {
                Some("express.dst05.crash_capability_min_read_persist")
            }
            _ => None,
        }
    }
}

type ArmedEntry = (CrashPoint, String, Option<(String, usize)>);

/// Keyed crash-point registry shared by a simulated cluster.
#[derive(Clone, Debug, Default)]
pub struct CrashRegistry {
    armed: Arc<Mutex<BTreeSet<ArmedEntry>>>,
}

impl CrashRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Arm a one-shot crash at `(point, key)` on the first matching drive.
    pub fn arm(&self, point: CrashPoint, key: impl Into<String>) {
        let mut guard = self.armed.lock().expect("CrashRegistry lock poisoned");
        guard.insert((point, key.into(), None));
    }

    /// Arm a one-shot crash at `(point, key)` specifically targeting `(node_id, drive_idx)`.
    pub fn arm_on_drive(
        &self,
        point: CrashPoint,
        key: impl Into<String>,
        node_id: impl Into<String>,
        drive_idx: usize,
    ) {
        let mut guard = self.armed.lock().expect("CrashRegistry lock poisoned");
        guard.insert((point, key.into(), Some((node_id.into(), drive_idx))));
    }

    /// Check and consume a wildcard armed crash point for `(point, key)`.
    pub fn take_if_armed(&self, point: CrashPoint, key: &str) -> bool {
        let mut guard = self.armed.lock().expect("CrashRegistry lock poisoned");
        guard.remove(&(point, key.to_string(), None))
    }

    /// Check and consume an armed crash point matching either the specific
    /// `(node_id, drive_idx)` or a wildcard arm for `(point, key)`.
    pub fn take_if_armed_on_drive(
        &self,
        point: CrashPoint,
        key: &str,
        node_id: &str,
        drive_idx: usize,
    ) -> bool {
        let mut guard = self.armed.lock().expect("CrashRegistry lock poisoned");
        guard.remove(&(
            point,
            key.to_string(),
            Some((node_id.to_string(), drive_idx)),
        )) || guard.remove(&(point, key.to_string(), None))
    }

    /// Disarm all crash points.
    pub fn clear(&self) {
        let mut guard = self.armed.lock().expect("CrashRegistry lock poisoned");
        guard.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drive_specific_crash_arm_targets_only_selected_drive() {
        let reg = CrashRegistry::new();
        reg.arm_on_drive(CrashPoint::RenameAfterMetaCommit, "bkt/k", "n3", 2);

        assert!(!reg.take_if_armed_on_drive(CrashPoint::RenameAfterMetaCommit, "bkt/k", "n1", 0));
        assert!(!reg.take_if_armed_on_drive(CrashPoint::RenameAfterMetaCommit, "bkt/k", "n3", 1));
        assert!(reg.take_if_armed_on_drive(CrashPoint::RenameAfterMetaCommit, "bkt/k", "n3", 2));
        // One-shot: second call on the same drive does not fire again.
        assert!(!reg.take_if_armed_on_drive(CrashPoint::RenameAfterMetaCommit, "bkt/k", "n3", 2));
    }

    #[test]
    fn s3_express_crash_points_have_unique_slugs_and_required_probes() {
        let mut slugs = BTreeSet::new();
        let mut probes = BTreeSet::new();
        assert_eq!(CrashPoint::S3_EXPRESS_ALL.len(), 12);
        assert_eq!(CrashPoint::S3_EXPRESS_APPEND_ALL.len(), 4);
        assert_eq!(CrashPoint::S3_EXPRESS_RENAME_ALL.len(), 5);
        for cp in CrashPoint::S3_EXPRESS_ALL {
            assert!(slugs.insert(cp.slug()), "duplicate slug for {cp:?}");
            let probe = cp
                .express_probe_id()
                .expect("every S3 Express crash point must map to a required probe");
            assert!(probes.insert(probe), "duplicate probe {probe} for {cp:?}");
        }
    }
}
