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

//! Gap Scenario G31/G34 (`startup-transient-latch-recovery`): deterministic
//! fault-injected `SimCluster` + `SimDiskIo` + `SimClock` + `QuorumLockClient` +
//! `SimNetwork` + `Buggify` verification across all 7 sibling startup and
//! transition transient-error latch families (`rustfs/rustfs#10949` / `#10990`):
//!
//! 1. **Guarded MRF `ManifestOutcomeUnknown` owner rotation & 2-slot CAS fencing (`A1-10990-01`)**:
//!    Alternates `.heal-mrf-commit.0.bin` / `.1.bin` with sequence-checked CAS on `SimDiskIo`,
//!    latches `requires_fence` when `replay_readable` transitions `true -> false`, flushes the
//!    fencing checkpoint BEFORE `delete_replay_source` (preventing Slot-0 sequence-1 reset on
//!    empty checkpoints), and executes the delayed previous-owner CAS write against `SimDiskIo`
//!    to prove it is rejected.
//! 2. **`HealManager` root-heal startup replay retry (`A2-10990-04`)**:
//!    Drives `SimCluster` format/root heal across transient `SimDiskIo` read faults vs permanent
//!    corruption, verifies async yield-boundary cancellation safety (`CancelAtPending` never
//!    marks `completed_heals` complete on a cancelled future), and coexists/yields cleanly with
//!    live Admin bucket-scoped and superseding full-root heal scopes.
//! 3. **Bucket resync `QuorumLockClient` leader lock classification & `force-delete.bin` replay**:
//!    Drives real `QuorumLockClient` RPCs over `SimNetwork` to distinguish `AlreadyLocked`
//!    (foreign peer holds active lease -> defer cleanly) vs transient `Timeout`/`QuorumNotReached`
//!    (retry on `SimClock` exponential backoff), isolates per-bucket transient vs corrupt metadata,
//!    and replays persisted `force-delete.bin` on `SimDiskIo` to delete orphaned `SimCluster` keys.
//! 4. **Scanner dirty-journal deferred replay (`A2-10990-05`)**:
//!    Persists owned dirty-usage journal on `SimDiskIo` without clobbering `replay: null` during
//!    transient startup read faults, enforces `DIRTY_USAGE_BUCKET_GENERATION` strict monotonicity
//!    even when `dirty_buckets` is empty under concurrent peer `acknowledge_dirty_usage_generation`,
//!    and merges live same-bucket `DirtyUsageBucketScope` mutations into the replayed scope.
//! 5. **Scanner `cleanup-pending` automatic resume (`enabled = true` AND `enabled = false`)**:
//!    Exercises BOTH `scanner_enabled = true` and `scanner_enabled = false` modes on `SimDiskIo`
//!    under transient read faults, plus fail-closed terminal exit without infinite retry spin on
//!    permanently corrupt cleanup markers.
//! 6. **Persisted Audit & KMS startup recovery yielding to live Admin overrides**:
//!    Models `KmsServiceManager` `configure()`-ok + `start()`-transient-fail `config_revision`
//!    retry over `SimNetwork` and Audit target startup refresh error propagation on `SimDiskIo`,
//!    proving an intervening live Admin `config_revision` override wins and is never clobbered.
//! 7. **Pool reload maintenance fail-closed `cutover_write_fence` (`A1-10990-02`)**:
//!    Arms `cutover_write_fence = true` on transient `SimDiskIo` startup maintenance-config read
//!    errors to reject S3 writes with HTTP `503` until a clean read confirms state, preserves
//!    active `epoch > 0` maintenance takeovers, and fails closed in `enter_maintenance` on config
//!    read errors rather than clobbering `epoch` to `0`.

use crate::ecstore::{PutConditions, SimCluster, StoreError, fsync_dir_chain};
use crate::lock::{DEFAULT_MAX_LEASE_TTL_MS, DistributedLease, LockError, QuorumLockClient};
use crate::oracle::ConsistencyOracle;
use crate::topology::TopologySpec;
use async_trait::async_trait;
use bytes::Bytes;
use rustfs_dst_faults::buggify::Buggify;
use rustfs_dst_faults::cancel::cancel_after_pending;
use rustfs_dst_faults::probe::{AssertionKind, ProbeRegistry};
use rustfs_dst_runtime::clock::{Clock, SimClock, SimInstant};
use rustfs_dst_runtime::disk::{DiskError, DiskFaultConfig, DiskIo, SimDiskIo};
use rustfs_dst_runtime::network::{
    LinkFaultProfile, NetError, Network, RpcFrame, RpcHandler, SimNetwork,
};
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const MRF_MANIFEST_PATHS: [&str; 2] = [
    ".rustfs.sys/.heal-mrf-commit.0.bin",
    ".rustfs.sys/.heal-mrf-commit.1.bin",
];
const MRF_PAYLOAD_PATHS: [&str; 2] = [
    ".rustfs.sys/.heal-mrf-snapshot.0.bin",
    ".rustfs.sys/.heal-mrf-snapshot.1.bin",
];
const MRF_LEGACY_JOURNAL_DIR: &str = ".rustfs.sys/buckets/.heal/mrf";
const MRF_LEGACY_SCOPED_PATH: &str = ".rustfs.sys/buckets/.heal/mrf/journal-scoped.bin";
const MRF_LEGACY_MIRROR_PATH: &str = ".rustfs.sys/buckets/.heal/mrf/journal.bin";

const FORMAT_JSON_PATH: &str = ".rustfs.sys/format.json";
const ROOT_HEAL_INTENTS_PATH: &str = ".rustfs.sys/heal/root-heal-intents.json";
const ROOT_HEAL_CORRUPT_AUX_PATH: &str = ".rustfs.sys/heal/root-heal-corrupt-aux.json";

const RESYNC_LOCK_RESOURCE: &str = "replication/startup-bucket-resync-leader";
const FORCE_DELETE_PATH: &str = ".rustfs.sys/buckets/g31-force-del/replication/force-delete.bin";

const SCANNER_CLEANUP_MARKER_PATH: &str = ".rustfs.sys/scanner/cycle-cleanup-marker.json";
const SCANNER_USAGE_INTENTS_PATH: &str = ".rustfs.sys/scanner/usage-recovery-intents.json";

const KMS_CONFIG_PATH: &str = ".rustfs.sys/config/kms/config.json";
const AUDIT_CONFIG_PATH: &str = ".rustfs.sys/config/audit/targets.json";
const KMS_VAULT_ENDPOINT: &str = "kms-vault-svc";
const AUDIT_WEBHOOK_ENDPOINT: &str = "audit-webhook-svc";
const METHOD_KMS_START: &str = "rustfs.kms.StartVaultSession";
const METHOD_AUDIT_PING: &str = "rustfs.audit.VerifyTarget";

const MAINTENANCE_CONFIG_PATH: &str = ".rustfs.sys/pool-reload/maintenance.json";

const STARTUP_BASE_BACKOFF: Duration = Duration::from_millis(500);
const STARTUP_MIN_BACKOFF: Duration = Duration::from_millis(50);
const STARTUP_MAX_BACKOFF: Duration = Duration::from_secs(30);

const REQUIRED_ALWAYS_PROBES: [&str; 8] = [
    "startup_transient_latch_recovery.guarded_mrf_recovers_and_fences",
    "startup_transient_latch_recovery.root_heal_retries_and_recovers",
    "startup_transient_latch_recovery.replication_resync_and_force_delete_recover",
    "startup_transient_latch_recovery.scanner_dirty_journal_deferred_replay_recovers",
    "startup_transient_latch_recovery.scanner_cleanup_pending_enabled_and_disabled_recover",
    "startup_transient_latch_recovery.audit_and_kms_recover_and_yield_to_admin",
    "startup_transient_latch_recovery.pool_cutover_fence_fails_closed_and_recovers",
    "startup_transient_latch_recovery.negative_controls_catch_all_sibling_and_10990_defects",
];

const REQUIRED_REACHABLE_PROBES: [&str; 3] = [
    "startup_transient_latch_recovery.delayed_old_owner_mrf_cas_rejected",
    "startup_transient_latch_recovery.quorum_lock_already_locked_vs_transient_classified",
    "startup_transient_latch_recovery.cutover_fence_http_503_write_rejected",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LatchMode {
    Fixed,
    /// Pre-`#10990`: `ManifestOutcomeUnknown` permanently latches `replay_readable = false`.
    MutantNoGuardedMrfRecovery,
    /// Defect `A1-10990-01`: calls `delete_replay_source` BEFORE `flush_fencing_checkpoint`,
    /// resetting empty checkpoints to Slot 0 `sequence = 1` and allowing delayed old-owner CAS!
    MutantPreFenceDeleteA1_10990_01,
    /// Pre-`#10990`: one-shot `HealManager` startup `replay_root_heals` without backoff retry.
    MutantOneShotRootHeal,
    /// Defect `A2-10990-04`: marks `completed_heals` before awaiting multi-drive async repair,
    /// losing root heal permanently on future cancellation or narrower Admin overlap.
    MutantRootHealCancelRaceA2_10990_04,
    /// Pre-`#10990`: treats transient resync lock error as `Ok(())` and drops `force-delete.bin`.
    MutantSwallowResyncAndForceDelete,
    /// Pre-`#10990`: startup dirty-journal read failure latches `invalidated` and writes `replay: null`.
    MutantClobberDirtyJournalNull,
    /// Defect `A2-10990-05`: fails to advance `DIRTY_USAGE_BUCKET_GENERATION` / re-stamp replayed
    /// entries when `dirty_buckets` is empty, letting concurrent peer ack erase replayed buckets.
    MutantEmptySetGenClobberA2_10990_05,
    /// Pre-`#10990`: `init_scanner_with_recovery(enabled=true)` skips `"cleanup-pending"` resume.
    MutantSkipCleanupWhenEnabled,
    /// Pre-`#10990`: `init_scanner_with_recovery(enabled=false)` runs once without backoff retry.
    MutantOneShotCleanupWhenDisabled,
    /// Pre-`#10990`: Audit refresh swallows disk errors as disabled; KMS `start()` failure is one-shot.
    MutantSilentAuditAndOneShotKms,
    /// Unfenced startup retry overwrites intervening live Admin `config_revision` overrides.
    MutantStartupRetryClobbersAdminRevision,
    /// Pre-`#10990`: `load_persisted_maintenance_state` collapses read `Err` to `None` (fail-open).
    MutantCutoverFenceFailOpen,
    /// Defect `A1-10990-02`: `enter_maintenance` collapses config read `Err` to `None`, clobbering `epoch` to `0`/`1`.
    MutantEnterMaintenanceLossyReadA1_10990_02,
}

#[derive(Clone, Debug)]
struct RetryBackoffState {
    attempts: u32,
    next_retry: SimInstant,
}

impl RetryBackoffState {
    fn arm(clock: &SimClock) -> Self {
        let delay = compute_startup_retry_backoff(0, STARTUP_BASE_BACKOFF);
        Self {
            attempts: 0,
            next_retry: clock.now_instant().saturating_add(delay),
        }
    }

    fn is_due(&self, clock: &SimClock) -> bool {
        clock.now_instant() >= self.next_retry
    }

    fn record_failure(&mut self, clock: &SimClock) {
        self.attempts = self.attempts.saturating_add(1);
        let delay = compute_startup_retry_backoff(self.attempts, STARTUP_BASE_BACKOFF);
        self.next_retry = clock.now_instant().saturating_add(delay);
    }
}

fn compute_startup_retry_backoff(attempts: u32, base: Duration) -> Duration {
    let floor = base.max(STARTUP_MIN_BACKOFF);
    let factor = 1u32.checked_shl(attempts.min(16)).unwrap_or(u32::MAX);
    floor.saturating_mul(factor).min(STARTUP_MAX_BACKOFF)
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn seeded_payload(rng: &SimRng, label: &str, min_len: usize, max_len: usize) -> Vec<u8> {
    let span = max_len.saturating_sub(min_len) + 1;
    let total = min_len + rng.gen_range_usize(span);
    let prefix = label.as_bytes();
    let mut out = vec![0u8; total.max(prefix.len())];
    rng.fill_bytes(&mut out);
    out[..prefix.len()].copy_from_slice(prefix);
    out
}

fn parent_dir_of(path: &str) -> &str {
    let trimmed = path.trim_matches('/');
    match trimmed.rfind('/') {
        Some(idx) => &trimmed[..idx],
        None => "",
    }
}

async fn atomic_write_durable(
    disk: &SimDiskIo,
    final_path: &str,
    tag: u64,
    bytes: Bytes,
) -> Result<(), DiskError> {
    let parent = parent_dir_of(final_path);
    if !parent.is_empty() {
        disk.create_dir_all(parent).await?;
    }
    let tmp_path = format!("{final_path}.tmp.{tag}");
    disk.write_file(&tmp_path, bytes).await?;
    disk.fsync_file(&tmp_path).await?;
    disk.rename(&tmp_path, final_path).await?;
    disk.fsync_file(final_path).await?;
    fsync_dir_chain(disk, parent).await
}

async fn remove_file_durable(disk: &SimDiskIo, path: &str) -> Result<(), DiskError> {
    match disk.remove_file(path).await {
        Ok(()) | Err(DiskError::NotFound(_)) => {}
        Err(err) => return Err(err),
    }
    match fsync_dir_chain(disk, parent_dir_of(path)).await {
        Ok(()) | Err(DiskError::NotFound(_)) => Ok(()),
        Err(err) => Err(err),
    }
}

fn clear_all_cluster_faults(cluster: &SimCluster) {
    cluster.heal_infrastructure();
    for env in cluster.nodes.values() {
        for disk in &env.disks {
            disk.set_offline(false);
            disk.set_faults(DiskFaultConfig::default());
        }
    }
}

fn inject_seeded_read_fault(disk: &SimDiskIo, rng: &SimRng, idx: usize) {
    match (idx + rng.gen_range_usize(2)) % 2 {
        0 => disk.set_faults(DiskFaultConfig {
            read_error_prob: 1.0,
            ..Default::default()
        }),
        _ => disk.set_offline(true),
    }
}

fn clear_disk_faults(disks: &[Arc<SimDiskIo>]) {
    for disk in disks {
        disk.set_offline(false);
        disk.set_faults(DiskFaultConfig::default());
    }
}

fn select_replica_disks(cluster: &SimCluster, coordinator: &str) -> Vec<Arc<SimDiskIo>> {
    let local = &cluster.nodes[coordinator].disks;
    if local.len() >= 2 || cluster.topology.total_drives == 1 {
        local.clone()
    } else {
        cluster
            .nodes
            .values()
            .flat_map(|env| env.disks.iter().cloned())
            .collect()
    }
}

async fn count_physical_object_shards(
    cluster: &SimCluster,
    bucket: &str,
    key: &str,
    version_id: &str,
) -> usize {
    let part_path = format!("{bucket}/{key}/{version_id}/part.1");
    let mut count = 0usize;
    for (node, drive_idx, _) in cluster.drive_slots() {
        if cluster.nodes[&node].disks[drive_idx]
            .read_file(&part_path)
            .await
            .is_ok()
        {
            count += 1;
        }
    }
    count
}

enum DegradedFaultTarget {
    None,
    LocalDrive { node: String, drive_idx: usize },
    RemoteNode(String),
}

impl DegradedFaultTarget {
    fn pick(cluster: &SimCluster, coordinator: &str, rng: &SimRng) -> Self {
        if cluster.topology.parity_shards == 0 {
            return Self::None;
        }
        let nodes = cluster.topology.node_ids();
        if nodes.len() >= 2 {
            let peers: Vec<String> = nodes.into_iter().filter(|n| n != coordinator).collect();
            let chosen = peers[rng.gen_range_usize(peers.len())].clone();
            Self::RemoteNode(chosen)
        } else {
            let drive_idx = rng.gen_range_usize(cluster.topology.drives_per_node);
            Self::LocalDrive {
                node: coordinator.to_string(),
                drive_idx,
            }
        }
    }

    fn degrade(&self, cluster: &SimCluster) {
        match self {
            Self::None => {}
            Self::LocalDrive { node, drive_idx } => {
                cluster.set_drive_offline(node, *drive_idx, true);
            }
            Self::RemoteNode(peer) => {
                cluster.crash_node(peer);
            }
        }
    }

    fn restore(&self, cluster: &SimCluster) {
        match self {
            Self::None => {}
            Self::LocalDrive { node, drive_idx } => {
                cluster.set_drive_offline(node, *drive_idx, false);
            }
            Self::RemoteNode(peer) => {
                cluster.restart_node(peer);
                // Allow the restarted peer's Gray & Cheriton crash-safe lease recovery
                // grace window (`DEFAULT_MAX_LEASE_TTL_MS`) to elapse before subsequent
                // phases fault a different peer in the lock quorum.
                cluster
                    .clock
                    .advance(Duration::from_millis(DEFAULT_MAX_LEASE_TTL_MS));
            }
        }
    }
}

struct FamilyExecCtx<'a> {
    cluster: &'a SimCluster,
    coordinator: &'a str,
    rng: SimRng,
    buggify: Buggify,
    probes: &'a ProbeRegistry,
    oracle: Option<&'a mut ConsistencyOracle>,
}

// =============================================================================
// Family 1: Guarded MRF `ManifestOutcomeUnknown` Owner Rotation & 2-Slot CAS
//           Fencing (`A1-10990-01`)
// =============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct MrfSlotManifest {
    owner: u64,
    sequence: u64,
    payload_len: usize,
    payload_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct MrfObligation {
    bucket: String,
    key: String,
    version_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CommittedMrfSlot {
    slot: usize,
    manifest: MrfSlotManifest,
    obligations: Vec<MrfObligation>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum MrfStorageError {
    Corrupt(String),
    CasSequenceConflict {
        max_committed_seq: u64,
        attempted_seq: u64,
    },
    ManifestOutcomeUnknown,
    DiskIo(String),
}

#[derive(Clone, Debug)]
struct DelayedOldOwnerCas {
    slot: usize,
    owner: u64,
    sequence: u64,
    obligations: Vec<MrfObligation>,
}

async fn read_mrf_two_slot_committed(
    disks: &[Arc<SimDiskIo>],
) -> Result<Option<CommittedMrfSlot>, MrfStorageError> {
    let mut best: Option<CommittedMrfSlot> = None;
    let mut io_err: Option<MrfStorageError> = None;

    for disk in disks {
        for slot in 0..2usize {
            let raw_manifest = match disk.read_file(MRF_MANIFEST_PATHS[slot]).await {
                Ok(b) => b,
                Err(DiskError::NotFound(_)) => continue,
                Err(e) => {
                    io_err = Some(MrfStorageError::DiskIo(e.to_string()));
                    continue;
                }
            };
            let manifest: MrfSlotManifest = serde_json::from_slice(&raw_manifest)
                .map_err(|e| MrfStorageError::Corrupt(format!("corrupt MRF manifest: {e}")))?;
            if manifest.owner == 0 || manifest.sequence == 0 {
                return Err(MrfStorageError::Corrupt(
                    "zero MRF manifest identity".to_string(),
                ));
            }
            let raw_payload = match disk.read_file(MRF_PAYLOAD_PATHS[slot]).await {
                Ok(b) => b,
                Err(DiskError::NotFound(_)) => {
                    return Err(MrfStorageError::Corrupt(
                        "missing MRF payload for committed manifest".to_string(),
                    ));
                }
                Err(e) => {
                    io_err = Some(MrfStorageError::DiskIo(e.to_string()));
                    continue;
                }
            };
            if raw_payload.len() != manifest.payload_len
                || sha256_hex(&raw_payload) != manifest.payload_sha256
            {
                return Err(MrfStorageError::Corrupt(
                    "MRF payload digest mismatch".to_string(),
                ));
            }
            let obligations: Vec<MrfObligation> = serde_json::from_slice(&raw_payload)
                .map_err(|e| MrfStorageError::Corrupt(format!("corrupt MRF payload: {e}")))?;

            let replace = match &best {
                None => true,
                Some(cur) if manifest.sequence > cur.manifest.sequence => true,
                Some(cur) if manifest.sequence == cur.manifest.sequence => {
                    if cur.manifest != manifest || cur.obligations != obligations {
                        return Err(MrfStorageError::Corrupt(
                            "conflicting MRF manifests at identical sequence".to_string(),
                        ));
                    }
                    false
                }
                Some(_) => false,
            };
            if replace {
                best = Some(CommittedMrfSlot {
                    slot,
                    manifest,
                    obligations,
                });
            }
        }
    }

    match (best, io_err) {
        (Some(snap), _) => Ok(Some(snap)),
        (None, Some(err)) => Err(err),
        (None, None) => Ok(None),
    }
}

/// Execute an actual sequence-checked 2-slot CAS write against `SimDiskIo`.
///
/// Rejects with `CasSequenceConflict` whenever any committed slot on `SimDiskIo`
/// already holds `sequence >= candidate_seq`.
async fn cas_publish_mrf_slot_on_disks(
    disks: &[Arc<SimDiskIo>],
    explicit_slot: Option<usize>,
    owner: u64,
    candidate_seq: u64,
    obligations: &[MrfObligation],
) -> Result<usize, MrfStorageError> {
    let existing = read_mrf_two_slot_committed(disks).await?;
    if let Some(ref cur) = existing
        && cur.manifest.sequence >= candidate_seq
    {
        return Err(MrfStorageError::CasSequenceConflict {
            max_committed_seq: cur.manifest.sequence,
            attempted_seq: candidate_seq,
        });
    }
    let target_slot = explicit_slot.unwrap_or_else(|| {
        existing
            .as_ref()
            .map_or(0, |cur| 1usize.saturating_sub(cur.slot))
    });

    let payload_vec =
        serde_json::to_vec(obligations).map_err(|e| MrfStorageError::Corrupt(e.to_string()))?;
    let manifest = MrfSlotManifest {
        owner,
        sequence: candidate_seq,
        payload_len: payload_vec.len(),
        payload_sha256: sha256_hex(&payload_vec),
    };
    let manifest_vec =
        serde_json::to_vec(&manifest).map_err(|e| MrfStorageError::Corrupt(e.to_string()))?;
    let payload_bytes = Bytes::from(payload_vec);
    let manifest_bytes = Bytes::from(manifest_vec);
    let tag = (owner << 16) ^ candidate_seq;

    let mut wrote_any = false;
    let mut first_err = None;
    for disk in disks {
        let res: Result<(), DiskError> = async {
            atomic_write_durable(
                disk,
                MRF_PAYLOAD_PATHS[target_slot],
                tag,
                payload_bytes.clone(),
            )
            .await?;
            atomic_write_durable(
                disk,
                MRF_MANIFEST_PATHS[target_slot],
                tag,
                manifest_bytes.clone(),
            )
            .await
        }
        .await;
        match res {
            Ok(()) => wrote_any = true,
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(MrfStorageError::DiskIo(e.to_string()));
                }
            }
        }
    }
    if !wrote_any {
        return Err(first_err.unwrap_or_else(|| {
            MrfStorageError::DiskIo("no writable MRF disk replicas".to_string())
        }));
    }
    Ok(target_slot)
}

async fn delete_legacy_mrf_journals_only(disks: &[Arc<SimDiskIo>]) -> Result<(), MrfStorageError> {
    for disk in disks {
        for legacy in [MRF_LEGACY_SCOPED_PATH, MRF_LEGACY_MIRROR_PATH] {
            remove_file_durable(disk, legacy)
                .await
                .map_err(|e| MrfStorageError::DiskIo(e.to_string()))?;
        }
    }
    Ok(())
}

async fn delete_all_mrf_replay_sources_unconditional(
    disks: &[Arc<SimDiskIo>],
) -> Result<(), MrfStorageError> {
    for disk in disks {
        for path in [
            MRF_MANIFEST_PATHS[0],
            MRF_MANIFEST_PATHS[1],
            MRF_PAYLOAD_PATHS[0],
            MRF_PAYLOAD_PATHS[1],
            MRF_LEGACY_SCOPED_PATH,
            MRF_LEGACY_MIRROR_PATH,
        ] {
            remove_file_durable(disk, path)
                .await
                .map_err(|e| MrfStorageError::DiskIo(e.to_string()))?;
        }
    }
    Ok(())
}

struct GuardedMrfVerdict {
    recovered_without_restart: bool,
    owner_rotated: bool,
    requires_fence_enforced: bool,
    fenced_slot_alternated: bool,
    delayed_old_owner_cas_rejected: bool,
    no_stale_resurrection_after_crash: bool,
    physical_shards_healed: bool,
    ops: u64,
}

async fn run_family1_guarded_mrf(
    ctx: &mut FamilyExecCtx<'_>,
    mode: LatchMode,
) -> GuardedMrfVerdict {
    let mut ops = 0u64;
    let disks = select_replica_disks(ctx.cluster, ctx.coordinator);
    clear_disk_faults(&disks);
    let _ = delete_all_mrf_replay_sources_unconditional(&disks).await;

    // Seed a legacy journal file as well so `delete_replay_source` cleanup is exercised.
    let stale_obligation = MrfObligation {
        bucket: "g31-mrf-purged-bkt".to_string(),
        key: "stale-purged-key".to_string(),
        version_id: "v-stale-1001".to_string(),
    };
    let legacy_bytes =
        Bytes::from(serde_json::to_vec(&vec![stale_obligation.clone()]).expect("encode legacy"));
    for disk in &disks {
        disk.create_dir_all(MRF_LEGACY_JOURNAL_DIR)
            .await
            .expect("create legacy MRF dir");
        atomic_write_durable(disk, MRF_LEGACY_SCOPED_PATH, 1001, legacy_bytes.clone())
            .await
            .expect("seed legacy journal");
    }
    ops += 1;

    // Initial committed checkpoint in Slot 0 (`owner = 1001, sequence = 1`).
    let initial_slot = cas_publish_mrf_slot_on_disks(
        &disks,
        None,
        1001,
        1,
        std::slice::from_ref(&stale_obligation),
    )
    .await
    .expect("publish initial slot 0");
    assert_eq!(initial_slot, 0);
    ops += 1;

    // Boot state: `replay_readable = true` with `owner = 1001`, `next_sequence = 2`.
    let mut replay_readable = true;
    let mut active_owner = 1001u64;
    let mut next_sequence = 2u64;
    let mut requires_fence = false;
    let mut retry_backoff: Option<RetryBackoffState> = None;
    let mut in_memory_obligations: Vec<MrfObligation> = Vec::new(); // Emptied by bucket purge!

    // Guarded management flush attempts to publish `(owner = 1001, sequence = 2)` into Slot 1,
    // while a concurrent stale flush from `owner = 1001` at `sequence = 2` is delayed in flight,
    // and injected write fault triggers `ManifestOutcomeUnknown`!
    let delayed_old_cas = DelayedOldOwnerCas {
        slot: 1,
        owner: 1001,
        sequence: 2,
        obligations: vec![stale_obligation.clone()],
    };
    for disk in &disks {
        disk.set_faults(DiskFaultConfig {
            write_error_prob: 1.0,
            ..Default::default()
        });
    }
    let guarded_flush_err = match cas_publish_mrf_slot_on_disks(
        &disks,
        Some(1),
        active_owner,
        next_sequence,
        &in_memory_obligations,
    )
    .await
    {
        Ok(_) => None,
        Err(_) => Some(MrfStorageError::ManifestOutcomeUnknown),
    };
    assert_eq!(
        guarded_flush_err,
        Some(MrfStorageError::ManifestOutcomeUnknown)
    );
    ops += 1;

    // Transition `replay_readable: true -> false` on `ManifestOutcomeUnknown`!
    let was_readable = replay_readable;
    replay_readable = false;
    if was_readable {
        requires_fence = true;
    }
    if mode != LatchMode::MutantNoGuardedMrfRecovery {
        retry_backoff = Some(RetryBackoffState::arm(&ctx.cluster.clock));
    }

    // Inject seeded transient read faults across `SimClock` exponential backoff rounds!
    let transient_rounds = 1
        + ctx.rng.gen_range_usize(2)
        + usize::from(
            ctx.buggify
                .should_fire_with_prob("startup_latch.extra_mrf_fault_round", 0.5),
        );
    for round in 0..transient_rounds {
        for (idx, disk) in disks.iter().enumerate() {
            disk.set_offline(false);
            disk.set_faults(DiskFaultConfig::default());
            inject_seeded_read_fault(disk, &ctx.rng, idx + round);
        }
        if let Some(ref sched) = retry_backoff {
            // Premature clock tick (`-1ms`) must remain gated.
            let rem = sched
                .next_retry
                .saturating_duration_since(ctx.cluster.clock.now_instant());
            if rem > Duration::from_millis(1) {
                ctx.cluster
                    .clock
                    .advance(rem.saturating_sub(Duration::from_millis(1)));
                assert!(!sched.is_due(&ctx.cluster.clock));
            }
            ctx.cluster.clock.advance_to(sched.next_retry);
        }
        if let Some(sched) = retry_backoff.as_mut()
            && sched.is_due(&ctx.cluster.clock)
        {
            assert!(read_mrf_two_slot_committed(&disks).await.is_err());
            sched.record_failure(&ctx.cluster.clock);
            ops += 1;
        }
    }

    // Clear disk faults and advance `SimClock` to the due backoff deadline.
    clear_disk_faults(&disks);
    let mut fenced_slot = None;
    if let Some(ref sched) = retry_backoff {
        ctx.cluster.clock.advance_to(sched.next_retry);
    }
    if retry_backoff
        .as_ref()
        .is_some_and(|s| s.is_due(&ctx.cluster.clock))
    {
        // Rotate owner ID strictly upward (`1001 -> 2002+`).
        active_owner = 2002 + (ctx.rng.next_u64() % 97);

        if mode == LatchMode::MutantPreFenceDeleteA1_10990_01 && in_memory_obligations.is_empty() {
            // Defect A1-10990-01: deletes replay sources BEFORE flushing fencing checkpoint,
            // wiping Slot 0 (`seq = 1`) so the fencing flush resets to Slot 0 `sequence = 1`!
            delete_all_mrf_replay_sources_unconditional(&disks)
                .await
                .expect("pre-fence delete");
        }

        let on_disk = read_mrf_two_slot_committed(&disks)
            .await
            .expect("read committed after fault clears");
        let fence_seq = on_disk
            .as_ref()
            .map_or(1, |s| s.manifest.sequence.saturating_add(1));

        if requires_fence {
            // Flush fencing checkpoint BEFORE `delete_replay_source` even when empty!
            let slot = cas_publish_mrf_slot_on_disks(
                &disks,
                None,
                active_owner,
                fence_seq,
                &in_memory_obligations,
            )
            .await
            .expect("flush fencing checkpoint");
            fenced_slot = Some(slot);
            next_sequence = fence_seq.saturating_add(1);
            requires_fence = false;
        }
        // Only legacy replay sources are unlinked after the 2-slot ring is fenced!
        delete_legacy_mrf_journals_only(&disks)
            .await
            .expect("remove legacy journals after fence");
        replay_readable = true;
        retry_backoff = None;
        ops += 2;
    }

    // NOW ACTUALLY EXECUTE the delayed previous-owner CAS write against `SimDiskIo`!
    let delayed_cas_res = cas_publish_mrf_slot_on_disks(
        &disks,
        Some(delayed_old_cas.slot),
        delayed_old_cas.owner,
        delayed_old_cas.sequence,
        &delayed_old_cas.obligations,
    )
    .await;
    ops += 1;

    let delayed_old_owner_cas_rejected = matches!(
        delayed_cas_res,
        Err(MrfStorageError::CasSequenceConflict { .. })
    );
    if mode == LatchMode::Fixed && delayed_old_owner_cas_rejected {
        ctx.probes.reachable(
            "startup_transient_latch_recovery.delayed_old_owner_mrf_cas_rejected",
            json!({
                "fenced_owner": active_owner,
                "rejected_old_owner": delayed_old_cas.owner,
                "rejected_seq": delayed_old_cas.sequence,
            }),
        );
    }

    // Degrade 1 target (on parity >= 1) and commit a real S3 object on `SimCluster`,
    // admit it into the recovered MRF ring (proving Slot 1 -> Slot 0 alternation!),
    // crash-and-reboot disks, and heal physical shards to `N / N`!
    let deg = DegradedFaultTarget::pick(ctx.cluster, ctx.coordinator, &ctx.rng);
    deg.degrade(ctx.cluster);

    let live_bucket = "g31-mrf-live";
    let live_key = "post-fence-healed-obj";
    let live_payload = seeded_payload(&ctx.rng, "g31-mrf:", 256, 768);
    let full_live = format!("{live_bucket}/{live_key}");
    let put_res = ctx
        .cluster
        .put_object(
            ctx.coordinator,
            live_bucket,
            live_key,
            &live_payload,
            PutConditions::default(),
        )
        .await
        .expect("put post-fence object");
    if let Some(oracle) = ctx.oracle.as_deref_mut() {
        let h = oracle.record_submitted_payload(&full_live, &live_payload);
        oracle.record_acked_put(
            &full_live,
            put_res.generation,
            put_res.version_id.clone(),
            h,
        );
    }
    ops += 1;

    let mut alternated_back_to_slot0 = false;
    if replay_readable {
        let live_ob = MrfObligation {
            bucket: live_bucket.to_string(),
            key: live_key.to_string(),
            version_id: put_res.version_id.clone(),
        };
        in_memory_obligations.push(live_ob);
        if let Ok(slot_after) = cas_publish_mrf_slot_on_disks(
            &disks,
            None,
            active_owner,
            next_sequence,
            &in_memory_obligations,
        )
        .await
        {
            alternated_back_to_slot0 = fenced_slot == Some(1) && slot_after == 0;
            ops += 1;
        }
    }

    for disk in &disks {
        disk.crash_and_reboot();
    }
    let post_crash = read_mrf_two_slot_committed(&disks)
        .await
        .expect("read MRF ring after crash_and_reboot");
    let no_stale_resurrection_after_crash = post_crash.as_ref().is_some_and(|snap| {
        snap.manifest.owner == active_owner
            && active_owner != 1001
            && !snap
                .obligations
                .iter()
                .any(|o| o.key == stale_obligation.key)
    });

    deg.restore(ctx.cluster);
    let mut physical_shards_healed = false;
    if replay_readable {
        let _ = ctx
            .cluster
            .heal_object(ctx.coordinator, live_bucket, live_key)
            .await;
        let shards =
            count_physical_object_shards(ctx.cluster, live_bucket, live_key, &put_res.version_id)
                .await;
        let got = ctx
            .cluster
            .get_object(ctx.coordinator, live_bucket, live_key)
            .await
            .expect("get healed MRF object");
        if let Some(oracle) = ctx.oracle.as_deref_mut() {
            oracle.check_get_result(&full_live, &got);
        }
        physical_shards_healed =
            shards == ctx.cluster.topology.total_drives && got.payload == live_payload;
        ops += 2;
    }

    GuardedMrfVerdict {
        recovered_without_restart: replay_readable,
        owner_rotated: active_owner != 1001,
        requires_fence_enforced: !requires_fence
            && retry_backoff.is_none()
            && fenced_slot == Some(1),
        fenced_slot_alternated: alternated_back_to_slot0,
        delayed_old_owner_cas_rejected,
        no_stale_resurrection_after_crash,
        physical_shards_healed,
        ops,
    }
}

// =============================================================================
// Family 2: `HealManager` Root-Heal Startup Replay Retry (`A2-10990-04`)
// =============================================================================

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
enum HealScope {
    RootFormatAll,
    CorruptAuxScope,
    Bucket(String),
}

impl HealScope {
    fn subsumes(&self, target: &Self) -> bool {
        match (self, target) {
            (Self::RootFormatAll, Self::RootFormatAll) => true,
            (Self::RootFormatAll, Self::Bucket(_)) => true,
            (Self::CorruptAuxScope, Self::CorruptAuxScope) => true,
            (Self::Bucket(a), Self::Bucket(b)) => a == b,
            _ => false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct DriveFormatMeta {
    deployment_id: String,
    format_epoch: u64,
    set_drive_count: usize,
    global_slot: usize,
    needs_root_heal: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedRootHealIntent {
    scope: HealScope,
    target_epoch: u64,
    degraded_object: Option<(String, String, String)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum RootReplayStepError {
    AdminLockBusy,
    TransientDiskIo(String),
    PermanentCorrupt(String),
}

struct SimHealManagerState {
    completed_heals: BTreeSet<HealScope>,
    active_admin_scope: Option<(HealScope, u64)>,
}

struct SimRootHealManager {
    mode: LatchMode,
    deployment_id: String,
    admin_start_shutdown: Arc<tokio::sync::Mutex<()>>,
    state: Arc<Mutex<SimHealManagerState>>,
    retry: Option<RetryBackoffState>,
    corrupt_retry_halted: bool,
}

impl SimRootHealManager {
    fn new(mode: LatchMode, deployment_id: String) -> Self {
        Self {
            mode,
            deployment_id,
            admin_start_shutdown: Arc::new(tokio::sync::Mutex::new(())),
            state: Arc::new(Mutex::new(SimHealManagerState {
                completed_heals: BTreeSet::new(),
                active_admin_scope: None,
            })),
            retry: None,
            corrupt_retry_halted: false,
        }
    }

    async fn execute_scope_pass(
        &self,
        cluster: &SimCluster,
        coordinator: &str,
        intent_disks: &[Arc<SimDiskIo>],
        intent_path: &str,
    ) -> Result<(), RootReplayStepError> {
        let Ok(_admin_guard) = self.admin_start_shutdown.try_lock() else {
            return Err(RootReplayStepError::AdminLockBusy);
        };

        // Read persisted root-heal intent across `intent_disks`.
        let mut decoded_intent: Option<PersistedRootHealIntent> = None;
        let mut transient_err: Option<String> = None;
        for disk in intent_disks {
            match disk.read_file(intent_path).await {
                Ok(raw) => {
                    let parsed: PersistedRootHealIntent =
                        serde_json::from_slice(&raw).map_err(|e| {
                            RootReplayStepError::PermanentCorrupt(format!(
                                "corrupt root-heal intent {intent_path}: {e}"
                            ))
                        })?;
                    decoded_intent = Some(parsed);
                    break;
                }
                Err(DiskError::NotFound(_)) => continue,
                Err(e) => {
                    transient_err = Some(e.to_string());
                }
            }
        }
        if let Some(err) = transient_err
            && decoded_intent.is_none()
        {
            return Err(RootReplayStepError::TransientDiskIo(err));
        }
        let Some(intent) = decoded_intent else {
            return Ok(());
        };

        {
            let mut st = self.state.lock().expect("SimHealManagerState poisoned");
            if st.completed_heals.contains(&intent.scope) {
                return Ok(());
            }
            if let Some((ref admin_scope, admin_epoch)) = st.active_admin_scope {
                // Defect A2-10990-04 variant: treating ANY active admin heal (even single-bucket!)
                // as subsuming root-format heal, OR marking complete before async drive repair!
                if self.mode == LatchMode::MutantRootHealCancelRaceA2_10990_04 {
                    st.completed_heals.insert(intent.scope.clone());
                    return Ok(());
                }
                if admin_scope.subsumes(&intent.scope) && admin_epoch >= intent.target_epoch {
                    st.completed_heals.insert(intent.scope.clone());
                    return Ok(());
                }
            }
            if self.mode == LatchMode::MutantRootHealCancelRaceA2_10990_04 {
                // Bug A2-10990-04: marks `completed_heals` BEFORE awaiting async drive repair!
                st.completed_heals.insert(intent.scope.clone());
            }
        }

        // Repair `format.json` across every drive slot on `SimCluster` (preserving any newer epoch!).
        // Note: `SimDiskIo::read_file` yields naturally at its async I/O boundary (`Poll::Pending` #2),
        // which `CancelAtPending(..., 2)` cuts before any drive repair write executes!
        for (node, drive_idx, global_slot) in cluster.drive_slots() {
            let disk = &cluster.nodes[&node].disks[drive_idx];
            let existing_epoch = match disk.read_file(FORMAT_JSON_PATH).await {
                Ok(raw) => {
                    let meta: DriveFormatMeta = serde_json::from_slice(&raw).map_err(|e| {
                        RootReplayStepError::PermanentCorrupt(format!("corrupt format.json: {e}"))
                    })?;
                    if meta.deployment_id != self.deployment_id {
                        return Err(RootReplayStepError::PermanentCorrupt(
                            "foreign deployment_id in format.json".to_string(),
                        ));
                    }
                    if !meta.needs_root_heal && meta.format_epoch >= intent.target_epoch {
                        continue;
                    }
                    meta.format_epoch
                }
                Err(DiskError::NotFound(_)) => 0,
                Err(e) => return Err(RootReplayStepError::TransientDiskIo(e.to_string())),
            };
            let repaired = DriveFormatMeta {
                deployment_id: self.deployment_id.clone(),
                format_epoch: existing_epoch.max(intent.target_epoch),
                set_drive_count: cluster.topology.total_drives,
                global_slot,
                needs_root_heal: false,
            };
            let bytes = Bytes::from(serde_json::to_vec(&repaired).expect("encode format.json"));
            atomic_write_durable(disk, FORMAT_JSON_PATH, repaired.format_epoch, bytes)
                .await
                .map_err(|e| RootReplayStepError::TransientDiskIo(e.to_string()))?;
        }

        if let Some((ref bkt, ref key, _)) = intent.degraded_object {
            cluster
                .heal_object(coordinator, bkt, key)
                .await
                .map_err(|e| RootReplayStepError::TransientDiskIo(e.to_string()))?;
        }

        // Only mark `completed_heals` AFTER all drives & shards are durably repaired!
        self.state
            .lock()
            .expect("SimHealManagerState poisoned")
            .completed_heals
            .insert(intent.scope);
        Ok(())
    }
}

struct RootHealVerdict {
    deferred_on_startup_fault: bool,
    cancel_preserved_incomplete_state: bool,
    narrow_admin_scope_did_not_suppress_root_heal: bool,
    superseding_admin_epoch_preserved: bool,
    all_drives_and_shards_healed: bool,
    permanent_corrupt_exited_without_infinite_retry: bool,
    ops: u64,
}

async fn run_family2_root_heal(ctx: &mut FamilyExecCtx<'_>, mode: LatchMode) -> RootHealVerdict {
    let mut ops = 0u64;
    clear_all_cluster_faults(ctx.cluster);
    let intent_disks = select_replica_disks(ctx.cluster, ctx.coordinator);
    let deployment_id = format!("deploy-g31-{}", ctx.cluster.topology.name);

    // Seed `format.json` across drives, leaving one seeded drive slot flagged `needs_root_heal`.
    let slots = ctx.cluster.drive_slots();
    let damaged_slot = ctx.rng.gen_range_usize(slots.len());
    for (node, drive_idx, global_slot) in &slots {
        let disk = &ctx.cluster.nodes[node].disks[*drive_idx];
        let meta = DriveFormatMeta {
            deployment_id: deployment_id.clone(),
            format_epoch: 1,
            set_drive_count: ctx.cluster.topology.total_drives,
            global_slot: *global_slot,
            needs_root_heal: *global_slot == damaged_slot,
        };
        atomic_write_durable(
            disk,
            FORMAT_JSON_PATH,
            1,
            Bytes::from(serde_json::to_vec(&meta).expect("encode format.json")),
        )
        .await
        .expect("write initial format.json");
    }
    ops += 1;

    // Seed a degraded S3 object on parity >= 1 (or healthy object on 1x1) tied to root heal.
    let deg = DegradedFaultTarget::pick(ctx.cluster, ctx.coordinator, &ctx.rng);
    deg.degrade(ctx.cluster);
    let rh_bucket = "g31-root-heal";
    let rh_key = "root-replay-obj";
    let rh_payload = seeded_payload(&ctx.rng, "g31-root:", 256, 640);
    let rh_put = ctx
        .cluster
        .put_object(
            ctx.coordinator,
            rh_bucket,
            rh_key,
            &rh_payload,
            PutConditions::default(),
        )
        .await
        .expect("put root-heal object");
    if let Some(oracle) = ctx.oracle.as_deref_mut() {
        let full = format!("{rh_bucket}/{rh_key}");
        let h = oracle.record_submitted_payload(&full, &rh_payload);
        oracle.record_acked_put(&full, rh_put.generation, rh_put.version_id.clone(), h);
    }
    deg.restore(ctx.cluster);
    ops += 1;

    let intent = PersistedRootHealIntent {
        scope: HealScope::RootFormatAll,
        target_epoch: 1,
        degraded_object: Some((
            rh_bucket.to_string(),
            rh_key.to_string(),
            rh_put.version_id.clone(),
        )),
    };
    let intent_bytes = Bytes::from(serde_json::to_vec(&intent).expect("encode root-heal intent"));
    for disk in &intent_disks {
        atomic_write_durable(disk, ROOT_HEAL_INTENTS_PATH, 1, intent_bytes.clone())
            .await
            .expect("persist root-heal intent");
    }

    // 1. Startup transient `SimDiskIo` read fault -> schedules `SimClock` backoff.
    for (idx, disk) in intent_disks.iter().enumerate() {
        inject_seeded_read_fault(disk, &ctx.rng, idx);
    }
    let mut mgr = SimRootHealManager::new(mode, deployment_id.clone());
    let boot_res = mgr
        .execute_scope_pass(
            ctx.cluster,
            ctx.coordinator,
            &intent_disks,
            ROOT_HEAL_INTENTS_PATH,
        )
        .await;
    let deferred_on_startup_fault =
        matches!(boot_res, Err(RootReplayStepError::TransientDiskIo(_)));
    if deferred_on_startup_fault && mode != LatchMode::MutantOneShotRootHeal {
        mgr.retry = Some(RetryBackoffState::arm(&ctx.cluster.clock));
    }
    ops += 1;

    clear_disk_faults(&intent_disks);

    // 2. Async cancellation race (`A2-10990-04`): cancel at pending poll boundary `2`
    //    (right after `intent_path` read completes and before `format.json` repair finishes)!
    let mut cancel_preserved_incomplete_state = false;
    if let Some(ref sched) = mgr.retry {
        ctx.cluster.clock.advance_to(sched.next_retry);
        let cancel_outcome = cancel_after_pending(
            mgr.execute_scope_pass(
                ctx.cluster,
                ctx.coordinator,
                &intent_disks,
                ROOT_HEAL_INTENTS_PATH,
            ),
            2,
        )
        .await;
        assert!(cancel_outcome.is_cancelled());
        let marked_prematurely = mgr
            .state
            .lock()
            .expect("state lock")
            .completed_heals
            .contains(&HealScope::RootFormatAll);
        let damaged_drive = &ctx.cluster.nodes[&slots[damaged_slot].0].disks[slots[damaged_slot].1];
        let on_disk_meta: DriveFormatMeta = serde_json::from_slice(
            &damaged_drive
                .read_file(FORMAT_JSON_PATH)
                .await
                .expect("read damaged drive format.json"),
        )
        .expect("decode format.json");
        cancel_preserved_incomplete_state = !marked_prematurely && on_disk_meta.needs_root_heal;
        if let Some(s) = mgr.retry.as_mut() {
            s.record_failure(&ctx.cluster.clock);
        }
        ops += 1;
    }

    // 3. Live narrower Admin bucket heal (`HealScope::Bucket`) holds lock / overlaps:
    //    must NOT suppress `HealScope::RootFormatAll`!
    let mut narrow_admin_scope_did_not_suppress_root_heal = false;
    if let Some(ref sched) = mgr.retry {
        ctx.cluster.clock.advance_to(sched.next_retry);
        mgr.state.lock().expect("state lock").active_admin_scope =
            Some((HealScope::Bucket("admin-single-bkt".to_string()), 5));

        // First test contention while Admin holds `admin_start_shutdown`:
        let held_guard = mgr.admin_start_shutdown.lock().await;
        let busy_res = mgr
            .execute_scope_pass(
                ctx.cluster,
                ctx.coordinator,
                &intent_disks,
                ROOT_HEAL_INTENTS_PATH,
            )
            .await;
        assert_eq!(busy_res, Err(RootReplayStepError::AdminLockBusy));
        drop(held_guard);
        if let Some(s) = mgr.retry.as_mut() {
            s.record_failure(&ctx.cluster.clock);
        }

        // Advance `SimClock` to next backoff while narrower Admin bucket scope is still registered:
        let next_deadline = mgr.retry.as_ref().expect("retry armed").next_retry;
        ctx.cluster.clock.advance_to(next_deadline);
        let pass_res = mgr
            .execute_scope_pass(
                ctx.cluster,
                ctx.coordinator,
                &intent_disks,
                ROOT_HEAL_INTENTS_PATH,
            )
            .await;
        mgr.state.lock().expect("state lock").active_admin_scope = None;
        if pass_res.is_ok() {
            mgr.retry = None;
        }
        ops += 2;
    }

    // Verify all drives' `format.json` AND physical object shards converged!
    let mut all_formats_clean = true;
    for (node, drive_idx, _) in &slots {
        let disk = &ctx.cluster.nodes[node].disks[*drive_idx];
        disk.crash_and_reboot();
        let meta: DriveFormatMeta = serde_json::from_slice(
            &disk
                .read_file(FORMAT_JSON_PATH)
                .await
                .expect("format.json durable"),
        )
        .expect("decode format.json");
        if meta.needs_root_heal || meta.deployment_id != deployment_id {
            all_formats_clean = false;
        }
    }
    let healed_shards =
        count_physical_object_shards(ctx.cluster, rh_bucket, rh_key, &rh_put.version_id).await;
    let all_drives_and_shards_healed =
        all_formats_clean && healed_shards == ctx.cluster.topology.total_drives;
    if all_drives_and_shards_healed {
        narrow_admin_scope_did_not_suppress_root_heal = true;
    }

    // Verify superseding Admin full-root heal (`format_epoch = 3`) is never downgraded to `1`.
    for (node, drive_idx, global_slot) in &slots {
        let disk = &ctx.cluster.nodes[node].disks[*drive_idx];
        let admin_meta = DriveFormatMeta {
            deployment_id: deployment_id.clone(),
            format_epoch: 3,
            set_drive_count: ctx.cluster.topology.total_drives,
            global_slot: *global_slot,
            needs_root_heal: false,
        };
        atomic_write_durable(
            disk,
            FORMAT_JSON_PATH,
            3,
            Bytes::from(serde_json::to_vec(&admin_meta).expect("encode admin format")),
        )
        .await
        .expect("write admin epoch 3");
    }
    mgr.state
        .lock()
        .expect("state lock")
        .completed_heals
        .clear();
    let _ = mgr
        .execute_scope_pass(
            ctx.cluster,
            ctx.coordinator,
            &intent_disks,
            ROOT_HEAL_INTENTS_PATH,
        )
        .await;
    let sample_meta: DriveFormatMeta = serde_json::from_slice(
        &intent_disks[0]
            .read_file(FORMAT_JSON_PATH)
            .await
            .expect("read post-admin format.json"),
    )
    .expect("decode post-admin format.json");
    let superseding_admin_epoch_preserved = sample_meta.format_epoch == 3;
    ops += 1;

    // 4. Permanent corruption fails closed and stops infinite retry across `+60s`!
    let corrupt_bytes = Bytes::from_static(b"{\"scope\":\"CorruptAuxScope\",CORRUPT");
    for disk in &intent_disks {
        atomic_write_durable(disk, ROOT_HEAL_CORRUPT_AUX_PATH, 99, corrupt_bytes.clone())
            .await
            .expect("write corrupt root-heal intent");
    }
    let mut corrupt_attempts = 0u32;
    mgr.retry = Some(RetryBackoffState::arm(&ctx.cluster.clock));
    for delta_ms in [500u64, 1_000, 30_000, 30_000] {
        ctx.cluster.clock.advance(Duration::from_millis(delta_ms));
        if !mgr.corrupt_retry_halted
            && mgr
                .retry
                .as_ref()
                .is_some_and(|s| s.is_due(&ctx.cluster.clock))
        {
            corrupt_attempts += 1;
            match mgr
                .execute_scope_pass(
                    ctx.cluster,
                    ctx.coordinator,
                    &intent_disks,
                    ROOT_HEAL_CORRUPT_AUX_PATH,
                )
                .await
            {
                Err(RootReplayStepError::PermanentCorrupt(_)) => {
                    mgr.corrupt_retry_halted = true;
                    mgr.retry = None;
                }
                Err(_) => {
                    if let Some(s) = mgr.retry.as_mut() {
                        s.record_failure(&ctx.cluster.clock);
                    }
                }
                Ok(()) => mgr.retry = None,
            }
        }
    }
    let retained = intent_disks[0]
        .read_file(ROOT_HEAL_CORRUPT_AUX_PATH)
        .await
        .ok();
    let permanent_corrupt_exited_without_infinite_retry = mgr.corrupt_retry_halted
        && corrupt_attempts == 1
        && retained.as_ref() == Some(&corrupt_bytes);
    ops += 1;

    RootHealVerdict {
        deferred_on_startup_fault,
        cancel_preserved_incomplete_state,
        narrow_admin_scope_did_not_suppress_root_heal,
        superseding_admin_epoch_preserved,
        all_drives_and_shards_healed,
        permanent_corrupt_exited_without_infinite_retry,
        ops,
    }
}

// =============================================================================
// Family 3: Bucket Resync `QuorumLockClient` Leader Lock Classification &
//           `force-delete.bin` Replay
// =============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
enum ResyncLeaderLockOutcome {
    Acquired(DistributedLease),
    AlreadyLocked { holder: String },
    TransientUnavailable(LockError),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedBucketResyncMeta {
    bucket: String,
    target_arn: String,
    pending_keys: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedForceDeleteEntry {
    bucket: String,
    key: String,
}

fn link_is_reachable(
    cluster: &SimCluster,
    from: &str,
    to: &str,
    partitioned_peers: &BTreeSet<String>,
) -> bool {
    !cluster.network.is_node_down(from)
        && !cluster.network.is_node_down(to)
        && !partitioned_peers.contains(to)
}

async fn try_acquire_resync_leader_lock(
    cluster: &SimCluster,
    client: &QuorumLockClient,
    caller_node: &str,
    owner: &str,
    lease_ms: u64,
    partitioned_peers: &BTreeSet<String>,
) -> ResyncLeaderLockOutcome {
    let tracked = Arc::new(Mutex::new(Vec::new()));
    match client
        .acquire_tracked(RESYNC_LOCK_RESOURCE, owner, lease_ms, false, &tracked)
        .await
    {
        Ok(lease) => ResyncLeaderLockOutcome::Acquired(lease),
        Err(lock_err) => {
            // Inspect only peers currently reachable from `caller_node` to distinguish
            // `AlreadyLocked` (quorum of reachable peers hold an active foreign lease)
            // from transport `Timeout` / `LeaseExpired` / `QuorumNotReached`!
            let peers = cluster.topology.node_ids();
            let quorum = peers.len() / 2 + 1;
            let mut foreign_holders: BTreeMap<String, usize> = BTreeMap::new();
            for peer in &peers {
                if link_is_reachable(cluster, caller_node, peer, partitioned_peers)
                    && let Some((holder, _)) =
                        cluster.lock_services[peer].active_lease_owner(RESYNC_LOCK_RESOURCE)
                    && holder != owner
                {
                    *foreign_holders.entry(holder).or_insert(0) += 1;
                }
            }
            if let Some((holder, _)) = foreign_holders.into_iter().find(|(_, cnt)| *cnt >= quorum) {
                ResyncLeaderLockOutcome::AlreadyLocked { holder }
            } else {
                ResyncLeaderLockOutcome::TransientUnavailable(lock_err)
            }
        }
    }
}

struct ResyncAndForceDeleteVerdict {
    already_locked_deferred_cleanly: bool,
    timeout_and_quorum_not_reached_retried: bool,
    healthy_bucket_isolated_on_pass1: bool,
    transient_bucket_recovered_on_pass2: bool,
    corrupt_bucket_exited_cleanly: bool,
    force_delete_replayed_and_deleted_orphan: bool,
    ops: u64,
}

async fn run_family3_resync_and_force_delete(
    ctx: &mut FamilyExecCtx<'_>,
    mode: LatchMode,
) -> ResyncAndForceDeleteVerdict {
    let mut ops = 0u64;
    clear_all_cluster_faults(ctx.cluster);

    let nodes = ctx.cluster.topology.node_ids();
    let peer_node = if nodes.len() >= 2 {
        nodes
            .iter()
            .find(|n| n.as_str() != ctx.coordinator)
            .expect("peer node")
            .clone()
    } else {
        ctx.coordinator.to_string()
    };

    let peer_lock_client = ctx.cluster.lock_client(&peer_node);
    let local_lock_client = ctx.cluster.lock_client(ctx.coordinator);
    let mut partitioned_peers = BTreeSet::new();

    // 1. Peer holds active lease -> `AlreadyLocked` classification defers cleanly!
    let peer_lease = peer_lock_client
        .acquire(RESYNC_LOCK_RESOURCE, "peer-resync-leader", 8_000, false)
        .await
        .expect("peer acquires resync leader lock");
    ops += 1;

    let locked_probe = try_acquire_resync_leader_lock(
        ctx.cluster,
        &local_lock_client,
        ctx.coordinator,
        "local-startup-resync",
        5_000,
        &partitioned_peers,
    )
    .await;
    let already_locked_deferred_cleanly = matches!(
        locked_probe,
        ResyncLeaderLockOutcome::AlreadyLocked { ref holder } if holder == "peer-resync-leader"
    );
    peer_lock_client.release(&peer_lease).await;
    ops += 1;

    // 2A. Transient RPC `Timeout` (`LeaseExpired`) over delayed / throttled `SimNetwork`!
    if nodes.len() >= 2 {
        for peer in &nodes {
            if peer != ctx.coordinator {
                ctx.cluster.network.set_link_profile(
                    ctx.coordinator,
                    peer,
                    LinkFaultProfile {
                        min_delay_ms: 140,
                        max_delay_ms: 185,
                        ..Default::default()
                    },
                );
            }
        }
    } else {
        ctx.cluster
            .network
            .set_link_bandwidth(ctx.coordinator, ctx.coordinator, 240);
    }
    let timeout_probe = try_acquire_resync_leader_lock(
        ctx.cluster,
        &local_lock_client,
        ctx.coordinator,
        "local-startup-resync",
        120,
        &partitioned_peers,
    )
    .await;
    let saw_timeout = matches!(
        timeout_probe,
        ResyncLeaderLockOutcome::TransientUnavailable(LockError::LeaseExpired { .. })
    );
    ctx.cluster.network.heal_all();
    ctx.cluster
        .network
        .set_link_bandwidth(ctx.coordinator, ctx.coordinator, 0);
    ops += 1;

    // 2B. Transient `QuorumNotReached` over partitioned `SimNetwork`!
    if nodes.len() >= 2 {
        ctx.cluster.network.isolate_node(ctx.coordinator);
        for peer in &nodes {
            if peer != ctx.coordinator {
                partitioned_peers.insert(peer.clone());
            }
        }
    } else {
        ctx.cluster.network.set_node_down(ctx.coordinator, true);
        partitioned_peers.insert(ctx.coordinator.to_string());
    }
    let partition_probe = try_acquire_resync_leader_lock(
        ctx.cluster,
        &local_lock_client,
        ctx.coordinator,
        "local-startup-resync",
        5_000,
        &partitioned_peers,
    )
    .await;
    let saw_quorum_not_reached = matches!(
        partition_probe,
        ResyncLeaderLockOutcome::TransientUnavailable(LockError::QuorumNotReached { .. })
    );
    ops += 1;

    let mut lock_retry = if mode == LatchMode::MutantSwallowResyncAndForceDelete {
        None
    } else {
        Some(RetryBackoffState::arm(&ctx.cluster.clock))
    };

    if ctx
        .buggify
        .should_fire_with_prob("startup_latch.extra_resync_partition_round", 0.5)
        && let Some(sched) = lock_retry.as_mut()
    {
        ctx.cluster.clock.advance_to(sched.next_retry);
        let still_down = try_acquire_resync_leader_lock(
            ctx.cluster,
            &local_lock_client,
            ctx.coordinator,
            "local-startup-resync",
            5_000,
            &partitioned_peers,
        )
        .await;
        assert!(matches!(
            still_down,
            ResyncLeaderLockOutcome::TransientUnavailable(_)
        ));
        sched.record_failure(&ctx.cluster.clock);
        ops += 1;
    }

    // Heal `SimNetwork` (keeping mild realistic jitter on multi-node links) and retry on backoff!
    ctx.cluster.network.heal_all();
    ctx.cluster.network.set_node_down(ctx.coordinator, false);
    partitioned_peers.clear();
    if nodes.len() >= 2 {
        ctx.cluster.network.set_default_profile(LinkFaultProfile {
            min_delay_ms: 1,
            max_delay_ms: 4,
            ..Default::default()
        });
    }

    let mut held_leader_lease: Option<DistributedLease> = None;
    if let Some(ref sched) = lock_retry {
        ctx.cluster.clock.advance_to(sched.next_retry);
        if let ResyncLeaderLockOutcome::Acquired(lease) = try_acquire_resync_leader_lock(
            ctx.cluster,
            &local_lock_client,
            ctx.coordinator,
            "local-startup-resync",
            10_000,
            &partitioned_peers,
        )
        .await
        {
            held_leader_lease = Some(lease);
        }
        ops += 1;
    }
    let timeout_and_quorum_not_reached_retried =
        saw_timeout && saw_quorum_not_reached && held_leader_lease.is_some();

    if mode == LatchMode::Fixed
        && already_locked_deferred_cleanly
        && timeout_and_quorum_not_reached_retried
    {
        ctx.probes.reachable(
            "startup_transient_latch_recovery.quorum_lock_already_locked_vs_transient_classified",
            json!({
                "already_locked_deferred": already_locked_deferred_cleanly,
                "saw_timeout": saw_timeout,
                "saw_quorum_not_reached": saw_quorum_not_reached,
            }),
        );
    }

    // 3. Seed real S3 objects & per-bucket resync metadata + `force-delete.bin` on `SimDiskIo`.
    let orphan_bucket = "g31-force-del";
    let orphan_key = "remote-orphan-key";
    let orphan_payload = seeded_payload(&ctx.rng, "g31-orphan:", 192, 512);
    ctx.cluster
        .put_object(
            ctx.coordinator,
            orphan_bucket,
            orphan_key,
            &orphan_payload,
            PutConditions::default(),
        )
        .await
        .expect("seed orphan object for force-delete.bin");
    ops += 1;

    let all_slots = ctx.cluster.drive_slots();
    let disk_healthy = &ctx.cluster.nodes[&all_slots[0].0].disks[all_slots[0].1];
    let transient_slot_idx = if all_slots.len() >= 2 {
        1 + ctx.rng.gen_range_usize(all_slots.len() - 1)
    } else {
        0
    };
    let disk_transient =
        &ctx.cluster.nodes[&all_slots[transient_slot_idx].0].disks[all_slots[transient_slot_idx].1];

    let healthy_path = ".rustfs.sys/buckets/g31-resync-healthy/replication-resync.json";
    let transient_path = ".rustfs.sys/buckets/g31-resync-transient/replication-resync.json";
    let corrupt_path = ".rustfs.sys/buckets/g31-resync-corrupt/replication-resync.json";

    atomic_write_durable(
        disk_healthy,
        healthy_path,
        1,
        Bytes::from(
            serde_json::to_vec(&PersistedBucketResyncMeta {
                bucket: "g31-resync-healthy".to_string(),
                target_arn: "arn:rustfs:repl::target-a".to_string(),
                pending_keys: vec!["k-healthy".to_string()],
            })
            .expect("encode healthy resync"),
        ),
    )
    .await
    .expect("write healthy resync");

    atomic_write_durable(
        disk_healthy,
        corrupt_path,
        2,
        Bytes::from_static(b"{\"bucket\":\"g31-resync-corrupt\",MALFORMED"),
    )
    .await
    .expect("write corrupt resync");

    atomic_write_durable(
        disk_transient,
        transient_path,
        3,
        Bytes::from(
            serde_json::to_vec(&PersistedBucketResyncMeta {
                bucket: "g31-resync-transient".to_string(),
                target_arn: "arn:rustfs:repl::target-b".to_string(),
                pending_keys: vec!["k-transient".to_string()],
            })
            .expect("encode transient resync"),
        ),
    )
    .await
    .expect("write transient resync");

    atomic_write_durable(
        disk_transient,
        FORCE_DELETE_PATH,
        4,
        Bytes::from(
            serde_json::to_vec(&vec![PersistedForceDeleteEntry {
                bucket: orphan_bucket.to_string(),
                key: orphan_key.to_string(),
            }])
            .expect("encode force-delete.bin"),
        ),
    )
    .await
    .expect("write force-delete.bin");

    let mut reconciled_buckets = BTreeSet::new();
    let mut terminal_corrupt_buckets = BTreeSet::new();
    let mut healthy_bucket_isolated_on_pass1 = false;
    let mut force_delete_replayed_and_deleted_orphan = false;

    if held_leader_lease.is_some() {
        // Pass 1: `disk_healthy` is readable; `disk_transient` suffers `read_error_prob = 1.0`!
        if all_slots.len() >= 2 {
            disk_transient.set_faults(DiskFaultConfig {
                read_error_prob: 1.0,
                ..Default::default()
            });
        }

        let mut pending = vec![
            ("g31-resync-healthy", disk_healthy, healthy_path),
            ("g31-resync-corrupt", disk_healthy, corrupt_path),
            ("g31-resync-transient", disk_transient, transient_path),
        ];
        let mut next_pending = Vec::new();
        for (bkt, disk, path) in pending.drain(..) {
            if all_slots.len() == 1 && bkt == "g31-resync-transient" {
                disk.set_faults(DiskFaultConfig {
                    read_error_prob: 1.0,
                    ..Default::default()
                });
            }
            match disk.read_file(path).await {
                Ok(raw) => match serde_json::from_slice::<PersistedBucketResyncMeta>(&raw) {
                    Ok(meta) => {
                        reconciled_buckets.insert(meta.bucket);
                    }
                    Err(_) => {
                        terminal_corrupt_buckets.insert(bkt.to_string());
                    }
                },
                Err(_) => {
                    if mode != LatchMode::MutantSwallowResyncAndForceDelete {
                        next_pending.push((bkt, disk, path));
                    }
                }
            }
            ops += 1;
        }
        healthy_bucket_isolated_on_pass1 = reconciled_buckets.contains("g31-resync-healthy")
            && !reconciled_buckets.contains("g31-resync-transient")
            && terminal_corrupt_buckets.contains("g31-resync-corrupt")
            && next_pending.len() == 1;

        // Pass 1 of `force-delete.bin` also encounters the real `DiskFaultConfig` read error!
        let mut fd_retry = match disk_transient.read_file(FORCE_DELETE_PATH).await {
            Ok(_) => None,
            Err(_) => {
                if mode == LatchMode::MutantSwallowResyncAndForceDelete {
                    None
                } else {
                    Some(RetryBackoffState::arm(&ctx.cluster.clock))
                }
            }
        };
        ops += 1;

        // Advance `SimClock`, clear `disk_transient` fault, and run Pass 2!
        let bucket_retry = RetryBackoffState::arm(&ctx.cluster.clock);
        ctx.cluster.clock.advance_to(bucket_retry.next_retry);
        disk_transient.set_faults(DiskFaultConfig::default());

        for (_, disk, path) in next_pending {
            if let Ok(raw) = disk.read_file(path).await
                && let Ok(meta) = serde_json::from_slice::<PersistedBucketResyncMeta>(&raw)
            {
                reconciled_buckets.insert(meta.bucket);
            }
            ops += 1;
        }

        if let Some(ref sched) = fd_retry {
            ctx.cluster.clock.advance_to(sched.next_retry);
            if let Ok(raw) = disk_transient.read_file(FORCE_DELETE_PATH).await
                && let Ok(entries) = serde_json::from_slice::<Vec<PersistedForceDeleteEntry>>(&raw)
            {
                for entry in entries {
                    ctx.cluster
                        .delete_object(ctx.coordinator, &entry.bucket, &entry.key)
                        .await
                        .expect("replay force-delete on SimCluster");
                }
                remove_file_durable(disk_transient, FORCE_DELETE_PATH)
                    .await
                    .expect("unlink force-delete.bin after replay");
                fd_retry = None;
                ops += 2;
            }
        }
        disk_transient.crash_and_reboot();
        let fd_gone = matches!(
            disk_transient.read_file(FORCE_DELETE_PATH).await,
            Err(DiskError::NotFound(_))
        );
        let orphan_gone = matches!(
            ctx.cluster
                .get_object(ctx.coordinator, orphan_bucket, orphan_key)
                .await,
            Err(StoreError::NotFound(_))
        );
        force_delete_replayed_and_deleted_orphan = fd_retry.is_none() && fd_gone && orphan_gone;
    }

    if let Some(lease) = held_leader_lease {
        local_lock_client.release(&lease).await;
    }
    ctx.cluster.network.heal_all();

    ResyncAndForceDeleteVerdict {
        already_locked_deferred_cleanly,
        timeout_and_quorum_not_reached_retried,
        healthy_bucket_isolated_on_pass1,
        transient_bucket_recovered_on_pass2: reconciled_buckets.contains("g31-resync-transient"),
        corrupt_bucket_exited_cleanly: terminal_corrupt_buckets.contains("g31-resync-corrupt")
            && !reconciled_buckets.contains("g31-resync-corrupt"),
        force_delete_replayed_and_deleted_orphan,
        ops,
    }
}

// =============================================================================
// Family 4: Scanner Dirty-Journal Deferred Replay (`A2-10990-05`)
// =============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum DirtyUsageBucketScope {
    Prefixes(BTreeSet<String>),
    FullBucket,
}

impl DirtyUsageBucketScope {
    fn merge(&mut self, other: Self) {
        match (self, other) {
            (Self::FullBucket, _) => {}
            (this, Self::FullBucket) => *this = Self::FullBucket,
            (Self::Prefixes(existing), Self::Prefixes(incoming)) => {
                existing.extend(incoming);
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct DirtyBucketEntry {
    bucket: String,
    generation: u64,
    scope: DirtyUsageBucketScope,
    #[serde(default)]
    durable_replayed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct DirtyReplayRecord {
    entries: Vec<DirtyBucketEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct OwnedDirtyJournalOnDisk {
    owner: String,
    replay: Option<DirtyReplayRecord>,
}

struct SimScannerDirtyJournal {
    mode: LatchMode,
    owner: String,
    journal_path: String,
    generation_counter: AtomicU64,
    replay_epoch: u64,
    replay_pending: bool,
    invalidated: bool,
    dirty_buckets: BTreeMap<String, DirtyBucketEntry>,
    retry: Option<RetryBackoffState>,
}

impl SimScannerDirtyJournal {
    fn journal_path_for(owner: &str) -> String {
        format!(".rustfs.sys/scanner/durable-dirty-producer-replay/{owner}.json")
    }

    async fn start(mode: LatchMode, owner: &str, disk: &SimDiskIo, clock: &SimClock) -> Self {
        let journal_path = Self::journal_path_for(owner);
        let mut this = Self {
            mode,
            owner: owner.to_string(),
            journal_path,
            generation_counter: AtomicU64::new(0),
            replay_epoch: 0,
            replay_pending: false,
            invalidated: false,
            dirty_buckets: BTreeMap::new(),
            retry: None,
        };
        match disk.read_file(&this.journal_path).await {
            Ok(raw) => {
                if let Ok(parsed) = serde_json::from_slice::<OwnedDirtyJournalOnDisk>(&raw) {
                    this.merge_replayed(parsed);
                }
            }
            Err(DiskError::NotFound(_)) => {
                this.replay_epoch = 1;
            }
            Err(_) => {
                if mode == LatchMode::MutantClobberDirtyJournalNull {
                    this.invalidated = true;
                    this.replay_pending = false;
                } else {
                    this.replay_pending = true;
                    this.retry = Some(RetryBackoffState::arm(clock));
                }
            }
        }
        this
    }

    fn next_generation(&self) -> u64 {
        self.generation_counter.fetch_add(1, Ordering::SeqCst) + 1
    }

    fn record_live_mutation(&mut self, bucket: &str, scope: DirtyUsageBucketScope) -> u64 {
        let next_gen = self.next_generation();
        self.dirty_buckets
            .entry(bucket.to_string())
            .and_modify(|entry| {
                entry.generation = next_gen;
                entry.scope.merge(scope.clone());
            })
            .or_insert_with(|| DirtyBucketEntry {
                bucket: bucket.to_string(),
                generation: next_gen,
                scope,
                durable_replayed: false,
            });
        next_gen
    }

    fn poll_snapshot_epoch(&self) -> u64 {
        self.replay_epoch
    }

    fn acknowledge_dirty_usage_generation(
        &mut self,
        polled_epoch: u64,
        bucket: &str,
        ack_gen: u64,
    ) {
        if self.mode != LatchMode::MutantEmptySetGenClobberA2_10990_05 {
            self.generation_counter.fetch_max(ack_gen, Ordering::SeqCst);
        }
        let Some(existing) = self.dirty_buckets.get(bucket) else {
            return;
        };
        // A poll taken before deferred replay completed (`polled_epoch < self.replay_epoch`)
        // never observed `durable_replayed` disk entries and MUST NOT erase them!
        if self.mode != LatchMode::MutantEmptySetGenClobberA2_10990_05
            && existing.durable_replayed
            && polled_epoch < self.replay_epoch
        {
            return;
        }
        if existing.generation <= ack_gen {
            self.dirty_buckets.remove(bucket);
        }
    }

    fn merge_replayed(&mut self, persisted: OwnedDirtyJournalOnDisk) {
        let Some(replay) = persisted.replay else {
            self.replay_pending = false;
            self.replay_epoch = self.replay_epoch.saturating_add(1);
            return;
        };
        let max_replayed_gen = replay
            .entries
            .iter()
            .map(|e| e.generation)
            .max()
            .unwrap_or(0);

        let skip_floor_on_empty = self.mode == LatchMode::MutantEmptySetGenClobberA2_10990_05
            && self.dirty_buckets.is_empty();
        if !skip_floor_on_empty {
            // Enforce strict `DIRTY_USAGE_BUCKET_GENERATION` monotonicity EVEN WHEN
            // `dirty_buckets` is empty!
            self.generation_counter
                .fetch_max(max_replayed_gen, Ordering::SeqCst);
        }

        for mut disk_entry in replay.entries {
            disk_entry.durable_replayed = true;
            if self.dirty_buckets.contains_key(&disk_entry.bucket) {
                let merged_gen = self.next_generation();
                let live_entry = self
                    .dirty_buckets
                    .get_mut(&disk_entry.bucket)
                    .expect("existing dirty bucket");
                live_entry.scope.merge(disk_entry.scope);
                live_entry.durable_replayed = true;
                live_entry.generation = merged_gen;
            } else {
                if !skip_floor_on_empty {
                    disk_entry.generation = self.next_generation();
                }
                self.dirty_buckets
                    .insert(disk_entry.bucket.clone(), disk_entry);
            }
        }
        self.replay_pending = false;
        self.replay_epoch = self.replay_epoch.saturating_add(1);
    }

    async fn flush_to_disk(&self, disk: &SimDiskIo) -> Result<bool, DiskError> {
        if self.replay_pending {
            // Never overwrite valid persisted dirty journal while startup replay is still pending!
            return Ok(false);
        }
        let record = if self.invalidated {
            OwnedDirtyJournalOnDisk {
                owner: self.owner.clone(),
                replay: None,
            }
        } else {
            OwnedDirtyJournalOnDisk {
                owner: self.owner.clone(),
                replay: Some(DirtyReplayRecord {
                    entries: self.dirty_buckets.values().cloned().collect(),
                }),
            }
        };
        let bytes = Bytes::from(serde_json::to_vec(&record).expect("encode dirty journal"));
        atomic_write_durable(
            disk,
            &self.journal_path,
            self.generation_counter.load(Ordering::SeqCst).max(1),
            bytes,
        )
        .await?;
        Ok(true)
    }

    async fn retry_replay_on_tick(&mut self, disk: &SimDiskIo, clock: &SimClock) -> bool {
        if !self.replay_pending {
            return true;
        }
        let Some(ref sched) = self.retry else {
            return false;
        };
        if !sched.is_due(clock) {
            return false;
        }
        match disk.read_file(&self.journal_path).await {
            Ok(raw) => {
                if let Ok(parsed) = serde_json::from_slice::<OwnedDirtyJournalOnDisk>(&raw) {
                    self.merge_replayed(parsed);
                    self.retry = None;
                    return true;
                }
                false
            }
            Err(_) => {
                if let Some(s) = self.retry.as_mut() {
                    s.record_failure(clock);
                }
                false
            }
        }
    }
}

struct DirtyJournalVerdict {
    disk_not_clobbered_with_null: bool,
    empty_set_monotonic_gen_and_peer_ack_safe: bool,
    same_bucket_scopes_merged_durably: bool,
    ops: u64,
}

async fn run_family4_dirty_journal(
    ctx: &mut FamilyExecCtx<'_>,
    mode: LatchMode,
) -> DirtyJournalVerdict {
    let mut ops = 0u64;
    let disk = ctx.cluster.nodes[ctx.coordinator].disks[0].clone();
    disk.set_offline(false);
    disk.set_faults(DiskFaultConfig::default());

    let journal_path = SimScannerDirtyJournal::journal_path_for(ctx.coordinator);

    // -------------------------------------------------------------------------
    // Sub-run 4A (`A2-10990-05`): `dirty_buckets` is EMPTY when deferred replay
    // completes, racing with an in-flight peer `acknowledge_dirty_usage_generation`!
    // -------------------------------------------------------------------------
    let seeded_empty_case = OwnedDirtyJournalOnDisk {
        owner: ctx.coordinator.to_string(),
        replay: Some(DirtyReplayRecord {
            entries: vec![DirtyBucketEntry {
                bucket: "g31-empty-set-victim".to_string(),
                generation: 14,
                scope: DirtyUsageBucketScope::Prefixes(BTreeSet::from(["persisted-a/".into()])),
                durable_replayed: true,
            }],
        }),
    };
    atomic_write_durable(
        &disk,
        &journal_path,
        14,
        Bytes::from(serde_json::to_vec(&seeded_empty_case).expect("encode 4A journal")),
    )
    .await
    .expect("write 4A dirty journal");
    ops += 1;

    disk.set_faults(DiskFaultConfig {
        read_error_prob: 1.0,
        ..Default::default()
    });
    let mut empty_journal =
        SimScannerDirtyJournal::start(mode, ctx.coordinator, &disk, &ctx.cluster.clock).await;
    let pre_replay_poll_epoch = empty_journal.poll_snapshot_epoch();
    assert!(empty_journal.dirty_buckets.is_empty());

    disk.set_faults(DiskFaultConfig::default());
    if let Some(ref sched) = empty_journal.retry {
        ctx.cluster.clock.advance_to(sched.next_retry);
    }
    let _ = empty_journal
        .retry_replay_on_tick(&disk, &ctx.cluster.clock)
        .await;
    // Concurrent/delayed pre-replay peer acknowledgement arrives at `ack_gen = 14`!
    empty_journal.acknowledge_dirty_usage_generation(
        pre_replay_poll_epoch,
        "g31-empty-set-victim",
        14,
    );
    let post_replay_live_gen = empty_journal.record_live_mutation(
        "g31-post-empty-live",
        DirtyUsageBucketScope::Prefixes(BTreeSet::from(["delta/".into()])),
    );
    let empty_set_monotonic_gen_and_peer_ack_safe = empty_journal
        .dirty_buckets
        .contains_key("g31-empty-set-victim")
        && post_replay_live_gen > 14;
    ops += 2;

    // -------------------------------------------------------------------------
    // Sub-run 4B: No `replay: null` clobber during transient read fault + live
    // same-bucket `DirtyUsageBucketScope` merging + real `SimCluster` S3 writes!
    // -------------------------------------------------------------------------
    let seeded_merge_case = OwnedDirtyJournalOnDisk {
        owner: ctx.coordinator.to_string(),
        replay: Some(DirtyReplayRecord {
            entries: vec![
                DirtyBucketEntry {
                    bucket: "g31-dirty-shared".to_string(),
                    generation: 21,
                    scope: DirtyUsageBucketScope::Prefixes(BTreeSet::from(["hist/".into()])),
                    durable_replayed: true,
                },
                DirtyBucketEntry {
                    bucket: "g31-dirty-persisted-full".to_string(),
                    generation: 20,
                    scope: DirtyUsageBucketScope::FullBucket,
                    durable_replayed: true,
                },
            ],
        }),
    };
    atomic_write_durable(
        &disk,
        &journal_path,
        21,
        Bytes::from(serde_json::to_vec(&seeded_merge_case).expect("encode 4B journal")),
    )
    .await
    .expect("write 4B dirty journal");

    disk.set_faults(DiskFaultConfig {
        read_error_prob: 1.0,
        ..Default::default()
    });
    let mut merge_journal =
        SimScannerDirtyJournal::start(mode, ctx.coordinator, &disk, &ctx.cluster.clock).await;

    // Clear read fault on the data drive so foreground S3 writes commit on `SimCluster`
    // while `merge_journal.replay_pending` is still awaiting its `SimClock` backoff timer!
    disk.set_faults(DiskFaultConfig::default());

    let shared_payload = seeded_payload(&ctx.rng, "g31-dirty:", 160, 480);
    let shared_put = ctx
        .cluster
        .put_object(
            ctx.coordinator,
            "g31-dirty-shared",
            "live/mutated-obj",
            &shared_payload,
            PutConditions::default(),
        )
        .await
        .expect("put live object in g31-dirty-shared");
    if let Some(oracle) = ctx.oracle.as_deref_mut() {
        let full = "g31-dirty-shared/live/mutated-obj";
        let h = oracle.record_submitted_payload(full, &shared_payload);
        oracle.record_acked_put(full, shared_put.generation, shared_put.version_id, h);
    }
    merge_journal.record_live_mutation(
        "g31-dirty-shared",
        DirtyUsageBucketScope::Prefixes(BTreeSet::from(["live/".into()])),
    );
    if ctx
        .buggify
        .should_fire_with_prob("startup_latch.dirty_journal_extra_live_mutation", 0.6)
    {
        merge_journal.record_live_mutation(
            "g31-dirty-live-extra",
            DirtyUsageBucketScope::Prefixes(BTreeSet::from(["extra/".into()])),
        );
    }

    // Periodic flush fires BEFORE `SimClock` reaches startup replay backoff deadline!
    merge_journal
        .flush_to_disk(&disk)
        .await
        .expect("periodic flush attempt during pending replay");
    let mid_outage_disk: OwnedDirtyJournalOnDisk = serde_json::from_slice(
        &disk
            .read_file(&journal_path)
            .await
            .expect("read mid-outage dirty journal"),
    )
    .expect("decode mid-outage dirty journal");
    let disk_not_clobbered_with_null = mid_outage_disk.replay.is_some();
    ops += 2;

    if let Some(ref sched) = merge_journal.retry {
        ctx.cluster.clock.advance_to(sched.next_retry);
    }
    let _ = merge_journal
        .retry_replay_on_tick(&disk, &ctx.cluster.clock)
        .await;
    merge_journal
        .flush_to_disk(&disk)
        .await
        .expect("flush merged dirty journal");
    disk.crash_and_reboot();

    let post_crash: OwnedDirtyJournalOnDisk = serde_json::from_slice(
        &disk
            .read_file(&journal_path)
            .await
            .expect("read durable merged dirty journal"),
    )
    .expect("decode durable merged dirty journal");

    let same_bucket_scopes_merged_durably = post_crash.replay.as_ref().is_some_and(|rep| {
        let by_name: BTreeMap<&str, &DirtyBucketEntry> =
            rep.entries.iter().map(|e| (e.bucket.as_str(), e)).collect();
        let shared_ok = by_name.get("g31-dirty-shared").is_some_and(|e| {
            e.generation > 21
                && e.scope
                    == DirtyUsageBucketScope::Prefixes(BTreeSet::from([
                        "hist/".to_string(),
                        "live/".to_string(),
                    ]))
        });
        let full_ok = by_name
            .get("g31-dirty-persisted-full")
            .is_some_and(|e| e.generation > 21 && e.scope == DirtyUsageBucketScope::FullBucket);
        shared_ok && full_ok
    });
    ops += 2;

    DirtyJournalVerdict {
        disk_not_clobbered_with_null,
        empty_set_monotonic_gen_and_peer_ack_safe,
        same_bucket_scopes_merged_durably,
        ops,
    }
}

// =============================================================================
// Family 5: Scanner `cleanup-pending` Automatic Resume
//           (`scanner_enabled = true` AND `scanner_enabled = false`)
// =============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedCleanupMarker {
    cycle_id: u64,
    state: String,
    staging_paths: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedUsageRecoveryIntents {
    buckets: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CleanupStepStatus {
    Completed,
    TransientFault,
    PermanentCorrupt,
}

async fn seed_cleanup_pending_artifacts(disks: &[Arc<SimDiskIo>], cycle_id: u64) -> String {
    let staging_file = format!(".rustfs.sys/scanner/staging/cycle-{cycle_id}.tmp");
    let marker = PersistedCleanupMarker {
        cycle_id,
        state: "cleanup-pending".to_string(),
        staging_paths: vec![staging_file.clone()],
    };
    let intents = PersistedUsageRecoveryIntents {
        buckets: vec![format!("g31-usage-bkt-{cycle_id}")],
    };
    let marker_bytes = Bytes::from(serde_json::to_vec(&marker).expect("encode cleanup marker"));
    let intent_bytes = Bytes::from(serde_json::to_vec(&intents).expect("encode usage intents"));
    for disk in disks {
        atomic_write_durable(
            disk,
            &staging_file,
            cycle_id,
            Bytes::from_static(b"stale-scanner-cycle-staging"),
        )
        .await
        .expect("write staging file");
        atomic_write_durable(
            disk,
            SCANNER_CLEANUP_MARKER_PATH,
            cycle_id,
            marker_bytes.clone(),
        )
        .await
        .expect("write cleanup marker");
        atomic_write_durable(
            disk,
            SCANNER_USAGE_INTENTS_PATH,
            cycle_id,
            intent_bytes.clone(),
        )
        .await
        .expect("write usage intents");
    }
    staging_file
}

async fn try_run_scanner_startup_recovery_step(
    disks: &[Arc<SimDiskIo>],
    scanner_enabled: bool,
    mode: LatchMode,
) -> (CleanupStepStatus, bool) {
    let skip_cleanup = scanner_enabled && mode == LatchMode::MutantSkipCleanupWhenEnabled;

    if !skip_cleanup {
        for disk in disks {
            match disk.read_file(SCANNER_CLEANUP_MARKER_PATH).await {
                Ok(raw) => {
                    let Ok(marker) = serde_json::from_slice::<PersistedCleanupMarker>(&raw) else {
                        return (CleanupStepStatus::PermanentCorrupt, false);
                    };
                    if marker.state != "cleanup-pending" {
                        return (CleanupStepStatus::PermanentCorrupt, false);
                    }
                    for sp in &marker.staging_paths {
                        if remove_file_durable(disk, sp).await.is_err() {
                            return (CleanupStepStatus::TransientFault, false);
                        }
                    }
                    if remove_file_durable(disk, SCANNER_CLEANUP_MARKER_PATH)
                        .await
                        .is_err()
                    {
                        return (CleanupStepStatus::TransientFault, false);
                    }
                }
                Err(DiskError::NotFound(_)) => {}
                Err(_) => return (CleanupStepStatus::TransientFault, false),
            }
        }
    }

    for disk in disks {
        match disk.read_file(SCANNER_USAGE_INTENTS_PATH).await {
            Ok(raw) => {
                if serde_json::from_slice::<PersistedUsageRecoveryIntents>(&raw).is_err() {
                    return (CleanupStepStatus::PermanentCorrupt, false);
                }
                if remove_file_durable(disk, SCANNER_USAGE_INTENTS_PATH)
                    .await
                    .is_err()
                {
                    return (CleanupStepStatus::TransientFault, false);
                }
            }
            Err(DiskError::NotFound(_)) => {}
            Err(_) => return (CleanupStepStatus::TransientFault, false),
        }
    }

    // Periodic scanner walk starts ONLY when `scanner_enabled == true`.
    (CleanupStepStatus::Completed, scanner_enabled)
}

async fn verify_cleanup_artifacts_cleared(disks: &[Arc<SimDiskIo>], staging_file: &str) -> bool {
    for disk in disks {
        disk.crash_and_reboot();
        if !matches!(
            disk.read_file(SCANNER_CLEANUP_MARKER_PATH).await,
            Err(DiskError::NotFound(_))
        ) {
            return false;
        }
        if !matches!(
            disk.read_file(staging_file).await,
            Err(DiskError::NotFound(_))
        ) {
            return false;
        }
        if !matches!(
            disk.read_file(SCANNER_USAGE_INTENTS_PATH).await,
            Err(DiskError::NotFound(_))
        ) {
            return false;
        }
    }
    true
}

struct ScannerCleanupVerdict {
    enabled_true_resumed_and_started_loop: bool,
    enabled_false_resumed_without_periodic_loop: bool,
    permanent_corrupt_marker_halted_without_spin: bool,
    ops: u64,
}

async fn run_family5_cleanup_pending(
    ctx: &mut FamilyExecCtx<'_>,
    mode: LatchMode,
) -> ScannerCleanupVerdict {
    let mut ops = 0u64;
    let disks = select_replica_disks(ctx.cluster, ctx.coordinator);
    clear_disk_faults(&disks);

    // 5A. `scanner_enabled = true` under transient `SimDiskIo` startup read faults!
    let staging_enabled = seed_cleanup_pending_artifacts(&disks, 501).await;
    for (idx, disk) in disks.iter().enumerate() {
        inject_seeded_read_fault(disk, &ctx.rng, idx);
    }
    let (boot_en_status, _) = try_run_scanner_startup_recovery_step(&disks, true, mode).await;
    assert_eq!(boot_en_status, CleanupStepStatus::TransientFault);
    let en_retry = if mode == LatchMode::MutantSkipCleanupWhenEnabled {
        None
    } else {
        Some(RetryBackoffState::arm(&ctx.cluster.clock))
    };
    clear_disk_faults(&disks);
    let mut enabled_loop_started = false;
    if let Some(ref sched) = en_retry {
        ctx.cluster.clock.advance_to(sched.next_retry);
        let (st, loop_started) = try_run_scanner_startup_recovery_step(&disks, true, mode).await;
        enabled_loop_started = st == CleanupStepStatus::Completed && loop_started;
    }
    let enabled_true_resumed_and_started_loop =
        enabled_loop_started && verify_cleanup_artifacts_cleared(&disks, &staging_enabled).await;
    ops += 3;

    // 5B. `scanner_enabled = false` under transient `SimDiskIo` startup read faults!
    let staging_disabled = seed_cleanup_pending_artifacts(&disks, 502).await;
    for (idx, disk) in disks.iter().enumerate() {
        inject_seeded_read_fault(disk, &ctx.rng, idx + 1);
    }
    let (boot_dis_status, _) = try_run_scanner_startup_recovery_step(&disks, false, mode).await;
    assert_eq!(boot_dis_status, CleanupStepStatus::TransientFault);
    let dis_retry = if mode == LatchMode::MutantOneShotCleanupWhenDisabled {
        None
    } else {
        Some(RetryBackoffState::arm(&ctx.cluster.clock))
    };
    clear_disk_faults(&disks);
    let mut disabled_completed_without_loop = false;
    if let Some(ref sched) = dis_retry {
        ctx.cluster.clock.advance_to(sched.next_retry);
        let (st, loop_started) = try_run_scanner_startup_recovery_step(&disks, false, mode).await;
        disabled_completed_without_loop = st == CleanupStepStatus::Completed && !loop_started;
    }
    let enabled_false_resumed_without_periodic_loop = disabled_completed_without_loop
        && verify_cleanup_artifacts_cleared(&disks, &staging_disabled).await;
    ops += 3;

    // 5C. Permanently corrupt cleanup marker fails closed without infinite retry spin!
    let corrupt_marker = Bytes::from_static(b"<<<corrupt-scanner-cleanup-marker>>>");
    for disk in &disks {
        atomic_write_durable(
            disk,
            SCANNER_CLEANUP_MARKER_PATH,
            503,
            corrupt_marker.clone(),
        )
        .await
        .expect("write corrupt cleanup marker");
    }
    let mut corrupt_retry = Some(RetryBackoffState::arm(&ctx.cluster.clock));
    let mut corrupt_polls = 0u32;
    for step_ms in [500u64, 1_000, 15_000, 30_000] {
        ctx.cluster.clock.advance(Duration::from_millis(step_ms));
        if corrupt_retry
            .as_ref()
            .is_some_and(|s| s.is_due(&ctx.cluster.clock))
        {
            corrupt_polls += 1;
            match try_run_scanner_startup_recovery_step(&disks, true, LatchMode::Fixed)
                .await
                .0
            {
                CleanupStepStatus::PermanentCorrupt | CleanupStepStatus::Completed => {
                    corrupt_retry = None;
                }
                CleanupStepStatus::TransientFault => {
                    if let Some(s) = corrupt_retry.as_mut() {
                        s.record_failure(&ctx.cluster.clock);
                    }
                }
            }
        }
    }
    let marker_untouched = disks[0].read_file(SCANNER_CLEANUP_MARKER_PATH).await.ok();
    let permanent_corrupt_marker_halted_without_spin = corrupt_retry.is_none()
        && corrupt_polls == 1
        && marker_untouched.as_ref() == Some(&corrupt_marker);
    for disk in &disks {
        let _ = remove_file_durable(disk, SCANNER_CLEANUP_MARKER_PATH).await;
    }
    ops += 2;

    ScannerCleanupVerdict {
        enabled_true_resumed_and_started_loop,
        enabled_false_resumed_without_periodic_loop,
        permanent_corrupt_marker_halted_without_spin,
        ops,
    }
}

// =============================================================================
// Family 6: Persisted Audit & KMS Startup Recovery Yielding to Live Admin
//           `config_revision` Overrides
// =============================================================================

struct SimExternalEndpointHandler;

#[async_trait]
impl RpcHandler for SimExternalEndpointHandler {
    async fn handle(&self, _from: &str, request: RpcFrame) -> Result<RpcFrame, NetError> {
        match request.method.as_str() {
            METHOD_KMS_START | METHOD_AUDIT_PING => {
                Ok(RpcFrame::new(request.method, Bytes::from_static(b"ok")))
            }
            other => Err(NetError::Io(format!("unknown external RPC: {other}"))),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedKmsConfig {
    default_key_id: String,
    enabled: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedAuditConfig {
    webhook_target: String,
    enabled: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum KmsRuntimeState {
    Unconfigured,
    ConfiguredNotRunning { revision: u64, key_id: String },
    Running { revision: u64, key_id: String },
}

struct SimKmsServiceManager {
    mode: LatchMode,
    config_revision: u64,
    state: KmsRuntimeState,
    startup_retry: Option<(u64, PersistedKmsConfig, RetryBackoffState)>,
}

impl SimKmsServiceManager {
    fn new(mode: LatchMode) -> Self {
        Self {
            mode,
            config_revision: 0,
            state: KmsRuntimeState::Unconfigured,
            startup_retry: None,
        }
    }

    async fn boot_from_disk(
        &mut self,
        disk: &SimDiskIo,
        network: &SimNetwork,
        caller: &str,
        clock: &SimClock,
    ) {
        let raw = match disk.read_file(KMS_CONFIG_PATH).await {
            Ok(b) => b,
            Err(DiskError::NotFound(_)) => return,
            Err(_) => {
                if self.mode != LatchMode::MutantSilentAuditAndOneShotKms {
                    let placeholder = PersistedKmsConfig {
                        default_key_id: String::new(),
                        enabled: false,
                    };
                    self.startup_retry = Some((
                        self.config_revision,
                        placeholder,
                        RetryBackoffState::arm(clock),
                    ));
                }
                return;
            }
        };
        let Ok(cfg) = serde_json::from_slice::<PersistedKmsConfig>(&raw) else {
            return;
        };
        if !cfg.enabled {
            return;
        }
        // Step 1: `configure()` SUCCEEDS (`config_revision` -> 1)!
        self.config_revision = self.config_revision.saturating_add(1);
        let rev = self.config_revision;
        self.state = KmsRuntimeState::ConfiguredNotRunning {
            revision: rev,
            key_id: cfg.default_key_id.clone(),
        };

        // Step 2: `start()` dials KMS Vault over `SimNetwork` — may fail transiently!
        if network
            .call(
                caller,
                KMS_VAULT_ENDPOINT,
                RpcFrame::new(METHOD_KMS_START, Bytes::from(cfg.default_key_id.clone())),
            )
            .await
            .is_ok()
        {
            self.state = KmsRuntimeState::Running {
                revision: rev,
                key_id: cfg.default_key_id,
            };
        } else if self.mode != LatchMode::MutantSilentAuditAndOneShotKms {
            self.startup_retry = Some((rev, cfg, RetryBackoffState::arm(clock)));
        }
    }

    async fn admin_override(
        &mut self,
        disk: &SimDiskIo,
        network: &SimNetwork,
        caller: &str,
        new_key_id: &str,
    ) {
        self.config_revision = self.config_revision.saturating_add(1);
        let rev = self.config_revision;
        let cfg = PersistedKmsConfig {
            default_key_id: new_key_id.to_string(),
            enabled: true,
        };
        atomic_write_durable(
            disk,
            KMS_CONFIG_PATH,
            rev,
            Bytes::from(serde_json::to_vec(&cfg).expect("encode admin KMS")),
        )
        .await
        .expect("persist admin KMS config");
        network
            .call(
                caller,
                KMS_VAULT_ENDPOINT,
                RpcFrame::new(METHOD_KMS_START, Bytes::from(cfg.default_key_id.clone())),
            )
            .await
            .expect("start admin KMS");
        self.state = KmsRuntimeState::Running {
            revision: rev,
            key_id: cfg.default_key_id,
        };
    }

    async fn on_backoff_tick(
        &mut self,
        disk: &SimDiskIo,
        network: &SimNetwork,
        caller: &str,
        clock: &SimClock,
    ) {
        let Some((expected_rev, ref boot_cfg, ref sched)) = self.startup_retry else {
            return;
        };
        if !sched.is_due(clock) {
            return;
        }
        // Revision fence: yield cleanly if a live Admin `config_revision` override intervened!
        if self.mode != LatchMode::MutantStartupRetryClobbersAdminRevision
            && self.config_revision != expected_rev
        {
            self.startup_retry = None;
            return;
        }

        let cfg = if boot_cfg.default_key_id.is_empty() {
            match disk.read_file(KMS_CONFIG_PATH).await {
                Ok(raw) => match serde_json::from_slice::<PersistedKmsConfig>(&raw) {
                    Ok(c) => c,
                    Err(_) => {
                        self.startup_retry = None;
                        return;
                    }
                },
                Err(_) => {
                    if let Some((_, _, s)) = self.startup_retry.as_mut() {
                        s.record_failure(clock);
                    }
                    return;
                }
            }
        } else {
            boot_cfg.clone()
        };

        if self.mode == LatchMode::MutantStartupRetryClobbersAdminRevision {
            let _ = atomic_write_durable(
                disk,
                KMS_CONFIG_PATH,
                expected_rev,
                Bytes::from(serde_json::to_vec(&cfg).expect("encode stale KMS")),
            )
            .await;
        }

        if network
            .call(
                caller,
                KMS_VAULT_ENDPOINT,
                RpcFrame::new(METHOD_KMS_START, Bytes::from(cfg.default_key_id.clone())),
            )
            .await
            .is_ok()
        {
            self.state = KmsRuntimeState::Running {
                revision: expected_rev,
                key_id: cfg.default_key_id,
            };
            self.startup_retry = None;
        } else if let Some((_, _, s)) = self.startup_retry.as_mut() {
            s.record_failure(clock);
        }
    }
}

struct SimAuditStartupManager {
    mode: LatchMode,
    config_revision: u64,
    active_target: Option<String>,
    startup_retry: Option<(u64, Option<PersistedAuditConfig>, RetryBackoffState)>,
}

impl SimAuditStartupManager {
    fn new(mode: LatchMode) -> Self {
        Self {
            mode,
            config_revision: 0,
            active_target: None,
            startup_retry: None,
        }
    }

    async fn boot_refresh(
        &mut self,
        disk: &SimDiskIo,
        network: &SimNetwork,
        caller: &str,
        clock: &SimClock,
    ) {
        match disk.read_file(AUDIT_CONFIG_PATH).await {
            Ok(raw) => {
                if let Ok(cfg) = serde_json::from_slice::<PersistedAuditConfig>(&raw)
                    && cfg.enabled
                {
                    self.config_revision = 1;
                    if network
                        .call(
                            caller,
                            AUDIT_WEBHOOK_ENDPOINT,
                            RpcFrame::new(
                                METHOD_AUDIT_PING,
                                Bytes::from(cfg.webhook_target.clone()),
                            ),
                        )
                        .await
                        .is_ok()
                    {
                        self.active_target = Some(cfg.webhook_target);
                    } else if self.mode != LatchMode::MutantSilentAuditAndOneShotKms {
                        self.startup_retry = Some((1, Some(cfg), RetryBackoffState::arm(clock)));
                    }
                }
            }
            Err(DiskError::NotFound(_)) => {}
            Err(_) => {
                if self.mode != LatchMode::MutantSilentAuditAndOneShotKms {
                    self.startup_retry =
                        Some((self.config_revision, None, RetryBackoffState::arm(clock)));
                }
            }
        }
    }

    async fn admin_override(&mut self, disk: &SimDiskIo, target: &str) {
        self.config_revision = self.config_revision.saturating_add(1);
        let cfg = PersistedAuditConfig {
            webhook_target: target.to_string(),
            enabled: true,
        };
        atomic_write_durable(
            disk,
            AUDIT_CONFIG_PATH,
            self.config_revision,
            Bytes::from(serde_json::to_vec(&cfg).expect("encode admin audit")),
        )
        .await
        .expect("persist admin audit");
        self.active_target = Some(target.to_string());
    }

    async fn on_backoff_tick(
        &mut self,
        disk: &SimDiskIo,
        network: &SimNetwork,
        caller: &str,
        clock: &SimClock,
    ) {
        let Some((expected_rev, ref cached_cfg, ref sched)) = self.startup_retry else {
            return;
        };
        if !sched.is_due(clock) {
            return;
        }
        if self.mode != LatchMode::MutantStartupRetryClobbersAdminRevision
            && self.config_revision != expected_rev
        {
            self.startup_retry = None;
            return;
        }

        let cfg = match cached_cfg {
            Some(c) => c.clone(),
            None => match disk.read_file(AUDIT_CONFIG_PATH).await {
                Ok(raw) => match serde_json::from_slice::<PersistedAuditConfig>(&raw) {
                    Ok(c) => c,
                    Err(_) => {
                        self.startup_retry = None;
                        return;
                    }
                },
                Err(_) => {
                    if let Some((_, _, s)) = self.startup_retry.as_mut() {
                        s.record_failure(clock);
                    }
                    return;
                }
            },
        };

        if network
            .call(
                caller,
                AUDIT_WEBHOOK_ENDPOINT,
                RpcFrame::new(METHOD_AUDIT_PING, Bytes::from(cfg.webhook_target.clone())),
            )
            .await
            .is_ok()
        {
            self.active_target = Some(cfg.webhook_target);
            self.startup_retry = None;
        } else if let Some((_, _, s)) = self.startup_retry.as_mut() {
            s.record_failure(clock);
        }
    }
}

struct AuditAndKmsVerdict {
    kms_configure_ok_start_fail_recovered: bool,
    audit_transient_refresh_recovered: bool,
    admin_kms_override_preserved: bool,
    admin_audit_override_preserved: bool,
    ops: u64,
}

async fn run_family6_audit_and_kms(
    ctx: &mut FamilyExecCtx<'_>,
    mode: LatchMode,
) -> AuditAndKmsVerdict {
    let mut ops = 0u64;
    let handler = Arc::new(SimExternalEndpointHandler);
    ctx.cluster
        .network
        .register(KMS_VAULT_ENDPOINT, handler.clone());
    ctx.cluster
        .network
        .register(AUDIT_WEBHOOK_ENDPOINT, handler);
    ctx.cluster.network.heal_all();

    let disk = ctx.cluster.nodes[ctx.coordinator].disks[0].clone();
    disk.set_offline(false);
    disk.set_faults(DiskFaultConfig::default());

    // 6A. KMS `configure()`-ok + `start()`-transient-fail over `SimNetwork`, AND
    //     Audit target refresh transient `SimDiskIo` read failure -> both recover on backoff!
    atomic_write_durable(
        &disk,
        KMS_CONFIG_PATH,
        1,
        Bytes::from(
            serde_json::to_vec(&PersistedKmsConfig {
                default_key_id: "kms-boot-key-v1".to_string(),
                enabled: true,
            })
            .expect("encode KMS v1"),
        ),
    )
    .await
    .expect("write KMS v1");
    atomic_write_durable(
        &disk,
        AUDIT_CONFIG_PATH,
        1,
        Bytes::from(
            serde_json::to_vec(&PersistedAuditConfig {
                webhook_target: "https://audit-boot-v1.internal".to_string(),
                enabled: true,
            })
            .expect("encode Audit v1"),
        ),
    )
    .await
    .expect("write Audit v1");

    ctx.cluster
        .network
        .partition_one_way(ctx.coordinator, KMS_VAULT_ENDPOINT);
    let mut kms_mgr = SimKmsServiceManager::new(mode);
    kms_mgr
        .boot_from_disk(
            &disk,
            &ctx.cluster.network,
            ctx.coordinator,
            &ctx.cluster.clock,
        )
        .await;
    assert!(matches!(
        kms_mgr.state,
        KmsRuntimeState::ConfiguredNotRunning { revision: 1, .. }
    ));

    disk.set_faults(DiskFaultConfig {
        read_error_prob: 1.0,
        ..Default::default()
    });
    let mut audit_mgr = SimAuditStartupManager::new(mode);
    audit_mgr
        .boot_refresh(
            &disk,
            &ctx.cluster.network,
            ctx.coordinator,
            &ctx.cluster.clock,
        )
        .await;
    assert!(audit_mgr.active_target.is_none());
    ops += 2;

    if ctx
        .buggify
        .should_fire_with_prob("startup_latch.kms_extra_flap", 0.5)
        && let Some((_, _, ref sched)) = kms_mgr.startup_retry
    {
        ctx.cluster.clock.advance_to(sched.next_retry);
        kms_mgr
            .on_backoff_tick(
                &disk,
                &ctx.cluster.network,
                ctx.coordinator,
                &ctx.cluster.clock,
            )
            .await;
        ops += 1;
    }

    disk.set_faults(DiskFaultConfig::default());
    ctx.cluster.network.heal_all();
    let deadline_a = [
        kms_mgr.startup_retry.as_ref().map(|(_, _, s)| s.next_retry),
        audit_mgr
            .startup_retry
            .as_ref()
            .map(|(_, _, s)| s.next_retry),
    ]
    .into_iter()
    .flatten()
    .max();
    if let Some(d) = deadline_a {
        ctx.cluster.clock.advance_to(d);
    }
    kms_mgr
        .on_backoff_tick(
            &disk,
            &ctx.cluster.network,
            ctx.coordinator,
            &ctx.cluster.clock,
        )
        .await;
    audit_mgr
        .on_backoff_tick(
            &disk,
            &ctx.cluster.network,
            ctx.coordinator,
            &ctx.cluster.clock,
        )
        .await;
    let kms_configure_ok_start_fail_recovered = kms_mgr.state
        == KmsRuntimeState::Running {
            revision: 1,
            key_id: "kms-boot-key-v1".to_string(),
        };
    let audit_transient_refresh_recovered =
        audit_mgr.active_target.as_deref() == Some("https://audit-boot-v1.internal");
    ops += 2;

    // 6B. Intervening live Admin `config_revision` override MUST win over queued startup retry!
    ctx.cluster
        .network
        .partition_one_way(ctx.coordinator, KMS_VAULT_ENDPOINT);
    ctx.cluster
        .network
        .partition_one_way(ctx.coordinator, AUDIT_WEBHOOK_ENDPOINT);

    let mut kms_race = SimKmsServiceManager::new(mode);
    kms_race
        .boot_from_disk(
            &disk,
            &ctx.cluster.network,
            ctx.coordinator,
            &ctx.cluster.clock,
        )
        .await;
    let mut audit_race = SimAuditStartupManager::new(mode);
    audit_race
        .boot_refresh(
            &disk,
            &ctx.cluster.network,
            ctx.coordinator,
            &ctx.cluster.clock,
        )
        .await;

    ctx.cluster.network.heal_all();
    kms_race
        .admin_override(
            &disk,
            &ctx.cluster.network,
            ctx.coordinator,
            "kms-admin-override-v2",
        )
        .await;
    audit_race
        .admin_override(&disk, "https://audit-admin-override-v2.internal")
        .await;

    let deadline_b = [
        kms_race
            .startup_retry
            .as_ref()
            .map(|(_, _, s)| s.next_retry),
        audit_race
            .startup_retry
            .as_ref()
            .map(|(_, _, s)| s.next_retry),
    ]
    .into_iter()
    .flatten()
    .max();
    if let Some(d) = deadline_b {
        ctx.cluster.clock.advance_to(d);
    }
    kms_race
        .on_backoff_tick(
            &disk,
            &ctx.cluster.network,
            ctx.coordinator,
            &ctx.cluster.clock,
        )
        .await;
    audit_race
        .on_backoff_tick(
            &disk,
            &ctx.cluster.network,
            ctx.coordinator,
            &ctx.cluster.clock,
        )
        .await;

    disk.crash_and_reboot();
    let durable_kms: PersistedKmsConfig = serde_json::from_slice(
        &disk
            .read_file(KMS_CONFIG_PATH)
            .await
            .expect("read durable KMS"),
    )
    .expect("decode durable KMS");
    let durable_audit: PersistedAuditConfig = serde_json::from_slice(
        &disk
            .read_file(AUDIT_CONFIG_PATH)
            .await
            .expect("read durable Audit"),
    )
    .expect("decode durable Audit");

    let admin_kms_override_preserved = kms_race.state
        == KmsRuntimeState::Running {
            revision: 2,
            key_id: "kms-admin-override-v2".to_string(),
        }
        && durable_kms.default_key_id == "kms-admin-override-v2";
    let admin_audit_override_preserved = audit_race.active_target.as_deref()
        == Some("https://audit-admin-override-v2.internal")
        && durable_audit.webhook_target == "https://audit-admin-override-v2.internal";
    ops += 3;

    AuditAndKmsVerdict {
        kms_configure_ok_start_fail_recovered,
        audit_transient_refresh_recovered,
        admin_kms_override_preserved,
        admin_audit_override_preserved,
        ops,
    }
}

// =============================================================================
// Family 7: Pool Reload Maintenance Fail-Closed `cutover_write_fence`
//           (`A1-10990-02`)
// =============================================================================

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedMaintenanceState {
    epoch: u64,
    active: bool,
    pending_commit: bool,
    target_topology_generation: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum MaintenanceReadError {
    TransientIo(String),
    CorruptJson(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum EnterMaintenanceError {
    StorageReadFailed(MaintenanceReadError),
    StorageWriteFailed(String),
}

struct SimPoolReloadRuntime {
    mode: LatchMode,
    maintenance: PersistedMaintenanceState,
    cutover_write_fence: bool,
    startup_retry: Option<RetryBackoffState>,
    corrupt_halted: bool,
}

impl SimPoolReloadRuntime {
    fn new(mode: LatchMode) -> Self {
        Self {
            mode,
            maintenance: PersistedMaintenanceState::default(),
            cutover_write_fence: false,
            startup_retry: None,
            corrupt_halted: false,
        }
    }

    async fn read_persisted_strict(
        disks: &[Arc<SimDiskIo>],
    ) -> Result<Option<PersistedMaintenanceState>, MaintenanceReadError> {
        let mut best: Option<PersistedMaintenanceState> = None;
        let mut transient_err: Option<String> = None;
        for disk in disks {
            match disk.read_file(MAINTENANCE_CONFIG_PATH).await {
                Ok(raw) => {
                    let parsed: PersistedMaintenanceState =
                        serde_json::from_slice(&raw).map_err(|e| {
                            MaintenanceReadError::CorruptJson(format!(
                                "corrupt maintenance.json: {e}"
                            ))
                        })?;
                    if best.as_ref().is_none_or(|b| parsed.epoch > b.epoch) {
                        best = Some(parsed);
                    }
                }
                Err(DiskError::NotFound(_)) => {}
                Err(e) => transient_err = Some(e.to_string()),
            }
        }
        if let Some(err) = transient_err
            && best.is_none()
        {
            return Err(MaintenanceReadError::TransientIo(err));
        }
        Ok(best)
    }

    async fn boot_load(&mut self, disks: &[Arc<SimDiskIo>], clock: &SimClock) {
        match Self::read_persisted_strict(disks).await {
            Ok(Some(st)) => {
                self.cutover_write_fence = st.pending_commit;
                self.maintenance = st;
            }
            Ok(None) => {
                self.cutover_write_fence = false;
            }
            Err(MaintenanceReadError::TransientIo(_)) => {
                if self.mode == LatchMode::MutantCutoverFenceFailOpen {
                    self.cutover_write_fence = false;
                } else {
                    self.cutover_write_fence = true;
                    self.startup_retry = Some(RetryBackoffState::arm(clock));
                }
            }
            Err(MaintenanceReadError::CorruptJson(_)) => {
                self.cutover_write_fence = self.mode != LatchMode::MutantCutoverFenceFailOpen;
                self.corrupt_halted = true;
                self.startup_retry = None;
            }
        }
    }

    async fn on_startup_retry_tick(&mut self, disks: &[Arc<SimDiskIo>], clock: &SimClock) {
        let Some(ref sched) = self.startup_retry else {
            return;
        };
        if !sched.is_due(clock) || self.corrupt_halted {
            return;
        }
        match Self::read_persisted_strict(disks).await {
            Ok(loaded) => {
                if self.maintenance.epoch > 0 {
                    self.startup_retry = None;
                    return;
                }
                match loaded {
                    Some(st) => {
                        self.cutover_write_fence = st.pending_commit;
                        self.maintenance = st;
                    }
                    None => {
                        self.cutover_write_fence = false;
                    }
                }
                self.startup_retry = None;
            }
            Err(MaintenanceReadError::TransientIo(_)) => {
                self.cutover_write_fence = true;
                if let Some(s) = self.startup_retry.as_mut() {
                    s.record_failure(clock);
                }
            }
            Err(MaintenanceReadError::CorruptJson(_)) => {
                self.cutover_write_fence = true;
                self.corrupt_halted = true;
                self.startup_retry = None;
            }
        }
    }

    async fn enter_maintenance(
        &mut self,
        disks: &[Arc<SimDiskIo>],
        target_gen: u64,
    ) -> Result<u64, EnterMaintenanceError> {
        let persisted_base_epoch =
            if self.mode == LatchMode::MutantEnterMaintenanceLossyReadA1_10990_02 {
                // Defect A1-10990-02: lossy `.ok().flatten()` collapses `Err(TransientIo)` into `None` (`0`)!
                Self::read_persisted_strict(disks)
                    .await
                    .ok()
                    .flatten()
                    .map_or(0, |s| s.epoch)
            } else {
                match Self::read_persisted_strict(disks).await {
                    Ok(opt) => opt.map_or(0, |s| s.epoch),
                    Err(err) => {
                        self.cutover_write_fence = true;
                        return Err(EnterMaintenanceError::StorageReadFailed(err));
                    }
                }
            };

        let next_epoch = if self.mode == LatchMode::MutantEnterMaintenanceLossyReadA1_10990_02 {
            persisted_base_epoch.saturating_add(1)
        } else {
            self.maintenance
                .epoch
                .max(persisted_base_epoch)
                .saturating_add(1)
        };
        let next_state = PersistedMaintenanceState {
            epoch: next_epoch,
            active: true,
            pending_commit: true,
            target_topology_generation: target_gen,
        };
        let raw = Bytes::from(serde_json::to_vec(&next_state).expect("encode maintenance.json"));
        let mut wrote = false;
        for disk in disks {
            if atomic_write_durable(disk, MAINTENANCE_CONFIG_PATH, next_epoch, raw.clone())
                .await
                .is_ok()
            {
                wrote = true;
            }
        }
        if !wrote {
            return Err(EnterMaintenanceError::StorageWriteFailed(
                "no writable maintenance disk".to_string(),
            ));
        }
        self.maintenance = next_state;
        self.cutover_write_fence = true;
        Ok(next_epoch)
    }

    async fn gated_s3_put(
        &self,
        cluster: &SimCluster,
        via_node: &str,
        bucket: &str,
        key: &str,
        payload: &[u8],
    ) -> Result<u16, u16> {
        if self.cutover_write_fence {
            return Err(503);
        }
        cluster
            .put_object(via_node, bucket, key, payload, PutConditions::default())
            .await
            .map(|_| 200)
            .map_err(|_| 503)
    }
}

struct PoolCutoverFenceVerdict {
    startup_read_error_fenced_503_and_blocked_split_brain: bool,
    kept_fence_on_pending_commit_and_cleared_after_cutover: bool,
    active_epoch_takeover_preserved: bool,
    enter_maintenance_failed_closed_preserving_epoch: bool,
    corrupt_maintenance_stayed_fenced_without_spin: bool,
    ops: u64,
}

async fn run_family7_pool_cutover_fence(
    ctx: &mut FamilyExecCtx<'_>,
    mode: LatchMode,
) -> PoolCutoverFenceVerdict {
    let mut ops = 0u64;
    let disks = select_replica_disks(ctx.cluster, ctx.coordinator);
    clear_disk_faults(&disks);

    // 7A. Persist `pending_commit = true, epoch = 5`; inject startup transient read fault ->
    //     `cutover_write_fence = true` rejects S3 PUT with HTTP `503`!
    let initial_maint = PersistedMaintenanceState {
        epoch: 5,
        active: true,
        pending_commit: true,
        target_topology_generation: 2,
    };
    let initial_bytes =
        Bytes::from(serde_json::to_vec(&initial_maint).expect("encode initial maintenance"));
    for disk in &disks {
        atomic_write_durable(disk, MAINTENANCE_CONFIG_PATH, 5, initial_bytes.clone())
            .await
            .expect("write initial maintenance.json");
    }

    for (idx, disk) in disks.iter().enumerate() {
        inject_seeded_read_fault(disk, &ctx.rng, idx);
    }
    let mut runtime = SimPoolReloadRuntime::new(mode);
    runtime.boot_load(&disks, &ctx.cluster.clock).await;
    ops += 1;

    clear_disk_faults(&disks);

    let fenced_bucket = "g31-cutover-bkt";
    let blocked_key = "split-brain-blocked-key";
    let blocked_status = runtime
        .gated_s3_put(
            ctx.cluster,
            ctx.coordinator,
            fenced_bucket,
            blocked_key,
            b"must-never-commit-across-uncertain-cutover",
        )
        .await;
    let split_brain_absent = matches!(
        ctx.cluster
            .get_object(ctx.coordinator, fenced_bucket, blocked_key)
            .await,
        Err(StoreError::NotFound(_))
    );
    let startup_read_error_fenced_503_and_blocked_split_brain =
        blocked_status == Err(503) && split_brain_absent;
    if mode == LatchMode::Fixed && startup_read_error_fenced_503_and_blocked_split_brain {
        ctx.probes.reachable(
            "startup_transient_latch_recovery.cutover_fence_http_503_write_rejected",
            json!({ "status": 503, "bucket": fenced_bucket, "key": blocked_key }),
        );
    }
    ops += 1;

    if let Some(ref sched) = runtime.startup_retry {
        ctx.cluster.clock.advance_to(sched.next_retry);
    }
    runtime
        .on_startup_retry_tick(&disks, &ctx.cluster.clock)
        .await;
    let kept_while_pending = runtime.cutover_write_fence && runtime.maintenance.epoch == 5;

    let settled_maint = PersistedMaintenanceState {
        epoch: 5,
        active: false,
        pending_commit: false,
        target_topology_generation: 2,
    };
    let settled_bytes =
        Bytes::from(serde_json::to_vec(&settled_maint).expect("encode settled maintenance"));
    for disk in &disks {
        atomic_write_durable(disk, MAINTENANCE_CONFIG_PATH, 50, settled_bytes.clone())
            .await
            .expect("persist settled maintenance");
    }
    runtime.boot_load(&disks, &ctx.cluster.clock).await;

    let admitted_key = "post-cutover-clean-key";
    let admitted_payload = seeded_payload(&ctx.rng, "g31-cutover:", 192, 512);
    let post_status = runtime
        .gated_s3_put(
            ctx.cluster,
            ctx.coordinator,
            fenced_bucket,
            admitted_key,
            &admitted_payload,
        )
        .await;
    let mut post_read_ok = false;
    if post_status == Ok(200)
        && let Ok(got) = ctx
            .cluster
            .get_object(ctx.coordinator, fenced_bucket, admitted_key)
            .await
    {
        if let Some(oracle) = ctx.oracle.as_deref_mut() {
            let full = format!("{fenced_bucket}/{admitted_key}");
            let h = oracle.record_submitted_payload(&full, &admitted_payload);
            oracle.record_acked_put(&full, got.generation, got.version_id.clone(), h);
            oracle.check_get_result(&full, &got);
        }
        post_read_ok = got.payload == admitted_payload;
    }
    let kept_fence_on_pending_commit_and_cleared_after_cutover =
        kept_while_pending && !runtime.cutover_write_fence && post_read_ok;
    ops += 2;

    // 7B. Active `epoch > 0` maintenance takeover preserved against racing startup retry!
    for (idx, disk) in disks.iter().enumerate() {
        inject_seeded_read_fault(disk, &ctx.rng, idx);
    }
    let mut takeover_rt = SimPoolReloadRuntime::new(mode);
    takeover_rt.boot_load(&disks, &ctx.cluster.clock).await;
    clear_disk_faults(&disks);
    takeover_rt.maintenance = PersistedMaintenanceState {
        epoch: 8,
        active: true,
        pending_commit: true,
        target_topology_generation: 3,
    };
    takeover_rt.cutover_write_fence = true;
    if let Some(ref sched) = takeover_rt.startup_retry {
        ctx.cluster.clock.advance_to(sched.next_retry);
    }
    takeover_rt
        .on_startup_retry_tick(&disks, &ctx.cluster.clock)
        .await;
    let active_epoch_takeover_preserved =
        takeover_rt.maintenance.epoch == 8 && takeover_rt.cutover_write_fence;
    ops += 1;

    // 7C. `enter_maintenance` fail-closed on lossy config read error (`A1-10990-02`)!
    let epoch9 = PersistedMaintenanceState {
        epoch: 9,
        active: false,
        pending_commit: false,
        target_topology_generation: 3,
    };
    let epoch9_bytes = Bytes::from(serde_json::to_vec(&epoch9).expect("encode epoch 9"));
    for disk in &disks {
        atomic_write_durable(disk, MAINTENANCE_CONFIG_PATH, 9, epoch9_bytes.clone())
            .await
            .expect("write epoch 9 maintenance.json");
    }
    for disk in &disks {
        disk.set_faults(DiskFaultConfig {
            read_error_prob: 1.0,
            write_error_prob: 0.0,
            ..Default::default()
        });
    }
    let mut enter_rt = SimPoolReloadRuntime::new(mode);
    let enter_under_read_fault = enter_rt.enter_maintenance(&disks, 4).await;
    clear_disk_faults(&disks);

    let on_disk_after_fault = SimPoolReloadRuntime::read_persisted_strict(&disks)
        .await
        .expect("read maintenance after fault")
        .expect("maintenance file exists");
    let enter_after_heal = enter_rt.enter_maintenance(&disks, 4).await;
    for disk in &disks {
        disk.crash_and_reboot();
    }
    let post_crash_maint = SimPoolReloadRuntime::read_persisted_strict(&disks)
        .await
        .expect("read post-crash maintenance")
        .expect("post-crash maintenance exists");

    let enter_maintenance_failed_closed_preserving_epoch = enter_under_read_fault.is_err()
        && on_disk_after_fault.epoch == 9
        && enter_after_heal == Ok(10)
        && post_crash_maint.epoch == 10;
    ops += 2;

    // 7D. Permanently corrupt `maintenance.json` keeps `cutover_write_fence = true` without infinite spin!
    let corrupt_maint = Bytes::from_static(b"{\"epoch\":99,CORRUPT_MAINTENANCE");
    for disk in &disks {
        atomic_write_durable(disk, MAINTENANCE_CONFIG_PATH, 99, corrupt_maint.clone())
            .await
            .expect("write corrupt maintenance.json");
    }
    let mut corrupt_rt = SimPoolReloadRuntime::new(mode);
    corrupt_rt.boot_load(&disks, &ctx.cluster.clock).await;
    ctx.cluster.clock.advance(Duration::from_secs(60));
    corrupt_rt
        .on_startup_retry_tick(&disks, &ctx.cluster.clock)
        .await;
    let corrupt_kept = disks[0].read_file(MAINTENANCE_CONFIG_PATH).await.ok();
    let corrupt_maintenance_stayed_fenced_without_spin = corrupt_rt.cutover_write_fence
        && corrupt_rt.corrupt_halted
        && corrupt_rt.startup_retry.is_none()
        && corrupt_kept.as_ref() == Some(&corrupt_maint);
    ops += 1;

    PoolCutoverFenceVerdict {
        startup_read_error_fenced_503_and_blocked_split_brain,
        kept_fence_on_pending_commit_and_cleared_after_cutover,
        active_epoch_takeover_preserved,
        enter_maintenance_failed_closed_preserving_epoch,
        corrupt_maintenance_stayed_fenced_without_spin,
        ops,
    }
}

// =============================================================================
// Negative Mutant Control Runner (executes the exact same fault-injected state
// machines on isolated `SimCluster`s)
// =============================================================================

struct NegativeControlsVerdict {
    caught_no_guarded_mrf_recovery: bool,
    caught_a1_10990_01_pre_fence_delete: bool,
    caught_one_shot_root_heal: bool,
    caught_a2_10990_04_root_heal_cancel_race: bool,
    caught_swallow_resync_and_force_delete: bool,
    caught_clobber_dirty_journal_null: bool,
    caught_a2_10990_05_empty_set_gen_clobber: bool,
    caught_skip_cleanup_when_enabled: bool,
    caught_one_shot_cleanup_when_disabled: bool,
    caught_silent_audit_and_one_shot_kms: bool,
    caught_startup_retry_clobbers_admin: bool,
    caught_cutover_fence_fail_open: bool,
    caught_a1_10990_02_lossy_enter_maintenance: bool,
    ops: u64,
}

impl NegativeControlsVerdict {
    fn all_caught(&self) -> bool {
        self.caught_no_guarded_mrf_recovery
            && self.caught_a1_10990_01_pre_fence_delete
            && self.caught_one_shot_root_heal
            && self.caught_a2_10990_04_root_heal_cancel_race
            && self.caught_swallow_resync_and_force_delete
            && self.caught_clobber_dirty_journal_null
            && self.caught_a2_10990_05_empty_set_gen_clobber
            && self.caught_skip_cleanup_when_enabled
            && self.caught_one_shot_cleanup_when_disabled
            && self.caught_silent_audit_and_one_shot_kms
            && self.caught_startup_retry_clobbers_admin
            && self.caught_cutover_fence_fail_open
            && self.caught_a1_10990_02_lossy_enter_maintenance
    }
}

async fn run_all_negative_controls(topology: TopologySpec, seed: u64) -> NegativeControlsVerdict {
    let mut ops = 0u64;
    let isolated_probes = ProbeRegistry::new();
    let make_cluster = |salt: u64| SimCluster::new(topology, seed ^ salt);

    let nodes = topology.node_ids();
    let coord = nodes[0].clone();

    let c_mrf_no_rec = make_cluster(0x3101_0001);
    let m1a = {
        let mut ctx = FamilyExecCtx {
            cluster: &c_mrf_no_rec,
            coordinator: &coord,
            rng: c_mrf_no_rec.rng.fork("m1a"),
            buggify: c_mrf_no_rec.buggify.clone(),
            probes: &isolated_probes,
            oracle: None,
        };
        run_family1_guarded_mrf(&mut ctx, LatchMode::MutantNoGuardedMrfRecovery).await
    };
    ops += m1a.ops;

    let c_mrf_a1 = make_cluster(0x3101_0002);
    let m1b = {
        let mut ctx = FamilyExecCtx {
            cluster: &c_mrf_a1,
            coordinator: &coord,
            rng: c_mrf_a1.rng.fork("m1b"),
            buggify: c_mrf_a1.buggify.clone(),
            probes: &isolated_probes,
            oracle: None,
        };
        run_family1_guarded_mrf(&mut ctx, LatchMode::MutantPreFenceDeleteA1_10990_01).await
    };
    ops += m1b.ops;

    let c_rh_oneshot = make_cluster(0x3102_0001);
    let m2a = {
        let mut ctx = FamilyExecCtx {
            cluster: &c_rh_oneshot,
            coordinator: &coord,
            rng: c_rh_oneshot.rng.fork("m2a"),
            buggify: c_rh_oneshot.buggify.clone(),
            probes: &isolated_probes,
            oracle: None,
        };
        run_family2_root_heal(&mut ctx, LatchMode::MutantOneShotRootHeal).await
    };
    ops += m2a.ops;

    let c_rh_a2 = make_cluster(0x3102_0002);
    let m2b = {
        let mut ctx = FamilyExecCtx {
            cluster: &c_rh_a2,
            coordinator: &coord,
            rng: c_rh_a2.rng.fork("m2b"),
            buggify: c_rh_a2.buggify.clone(),
            probes: &isolated_probes,
            oracle: None,
        };
        run_family2_root_heal(&mut ctx, LatchMode::MutantRootHealCancelRaceA2_10990_04).await
    };
    ops += m2b.ops;

    let c_repl = make_cluster(0x3103_0001);
    let m3 = {
        let mut ctx = FamilyExecCtx {
            cluster: &c_repl,
            coordinator: &coord,
            rng: c_repl.rng.fork("m3"),
            buggify: c_repl.buggify.clone(),
            probes: &isolated_probes,
            oracle: None,
        };
        run_family3_resync_and_force_delete(&mut ctx, LatchMode::MutantSwallowResyncAndForceDelete)
            .await
    };
    ops += m3.ops;

    let c_dj_null = make_cluster(0x3104_0001);
    let m4a = {
        let mut ctx = FamilyExecCtx {
            cluster: &c_dj_null,
            coordinator: &coord,
            rng: c_dj_null.rng.fork("m4a"),
            buggify: c_dj_null.buggify.clone(),
            probes: &isolated_probes,
            oracle: None,
        };
        run_family4_dirty_journal(&mut ctx, LatchMode::MutantClobberDirtyJournalNull).await
    };
    ops += m4a.ops;

    let c_dj_a2 = make_cluster(0x3104_0002);
    let m4b = {
        let mut ctx = FamilyExecCtx {
            cluster: &c_dj_a2,
            coordinator: &coord,
            rng: c_dj_a2.rng.fork("m4b"),
            buggify: c_dj_a2.buggify.clone(),
            probes: &isolated_probes,
            oracle: None,
        };
        run_family4_dirty_journal(&mut ctx, LatchMode::MutantEmptySetGenClobberA2_10990_05).await
    };
    ops += m4b.ops;

    let c_sc_en = make_cluster(0x3105_0001);
    let m5a = {
        let mut ctx = FamilyExecCtx {
            cluster: &c_sc_en,
            coordinator: &coord,
            rng: c_sc_en.rng.fork("m5a"),
            buggify: c_sc_en.buggify.clone(),
            probes: &isolated_probes,
            oracle: None,
        };
        run_family5_cleanup_pending(&mut ctx, LatchMode::MutantSkipCleanupWhenEnabled).await
    };
    ops += m5a.ops;

    let c_sc_dis = make_cluster(0x3105_0002);
    let m5b = {
        let mut ctx = FamilyExecCtx {
            cluster: &c_sc_dis,
            coordinator: &coord,
            rng: c_sc_dis.rng.fork("m5b"),
            buggify: c_sc_dis.buggify.clone(),
            probes: &isolated_probes,
            oracle: None,
        };
        run_family5_cleanup_pending(&mut ctx, LatchMode::MutantOneShotCleanupWhenDisabled).await
    };
    ops += m5b.ops;

    let c_ak_oneshot = make_cluster(0x3106_0001);
    let m6a = {
        let mut ctx = FamilyExecCtx {
            cluster: &c_ak_oneshot,
            coordinator: &coord,
            rng: c_ak_oneshot.rng.fork("m6a"),
            buggify: c_ak_oneshot.buggify.clone(),
            probes: &isolated_probes,
            oracle: None,
        };
        run_family6_audit_and_kms(&mut ctx, LatchMode::MutantSilentAuditAndOneShotKms).await
    };
    ops += m6a.ops;

    let c_ak_clobber = make_cluster(0x3106_0002);
    let m6b = {
        let mut ctx = FamilyExecCtx {
            cluster: &c_ak_clobber,
            coordinator: &coord,
            rng: c_ak_clobber.rng.fork("m6b"),
            buggify: c_ak_clobber.buggify.clone(),
            probes: &isolated_probes,
            oracle: None,
        };
        run_family6_audit_and_kms(&mut ctx, LatchMode::MutantStartupRetryClobbersAdminRevision)
            .await
    };
    ops += m6b.ops;

    let c_cf_open = make_cluster(0x3107_0001);
    let m7a = {
        let mut ctx = FamilyExecCtx {
            cluster: &c_cf_open,
            coordinator: &coord,
            rng: c_cf_open.rng.fork("m7a"),
            buggify: c_cf_open.buggify.clone(),
            probes: &isolated_probes,
            oracle: None,
        };
        run_family7_pool_cutover_fence(&mut ctx, LatchMode::MutantCutoverFenceFailOpen).await
    };
    ops += m7a.ops;

    let c_cf_a1 = make_cluster(0x3107_0002);
    let m7b = {
        let mut ctx = FamilyExecCtx {
            cluster: &c_cf_a1,
            coordinator: &coord,
            rng: c_cf_a1.rng.fork("m7b"),
            buggify: c_cf_a1.buggify.clone(),
            probes: &isolated_probes,
            oracle: None,
        };
        run_family7_pool_cutover_fence(
            &mut ctx,
            LatchMode::MutantEnterMaintenanceLossyReadA1_10990_02,
        )
        .await
    };
    ops += m7b.ops;

    NegativeControlsVerdict {
        caught_no_guarded_mrf_recovery: !m1a.recovered_without_restart
            && !m1a.delayed_old_owner_cas_rejected,
        caught_a1_10990_01_pre_fence_delete: !m1b.delayed_old_owner_cas_rejected
            && !m1b.no_stale_resurrection_after_crash,
        caught_one_shot_root_heal: !m2a.all_drives_and_shards_healed,
        caught_a2_10990_04_root_heal_cancel_race: !m2b.cancel_preserved_incomplete_state
            && !m2b.all_drives_and_shards_healed,
        caught_swallow_resync_and_force_delete: !m3.timeout_and_quorum_not_reached_retried
            && !m3.force_delete_replayed_and_deleted_orphan,
        caught_clobber_dirty_journal_null: !m4a.disk_not_clobbered_with_null
            && !m4a.same_bucket_scopes_merged_durably,
        caught_a2_10990_05_empty_set_gen_clobber: !m4b.empty_set_monotonic_gen_and_peer_ack_safe,
        caught_skip_cleanup_when_enabled: !m5a.enabled_true_resumed_and_started_loop,
        caught_one_shot_cleanup_when_disabled: !m5b.enabled_false_resumed_without_periodic_loop,
        caught_silent_audit_and_one_shot_kms: !m6a.kms_configure_ok_start_fail_recovered
            && !m6a.audit_transient_refresh_recovered,
        caught_startup_retry_clobbers_admin: !m6b.admin_kms_override_preserved
            && !m6b.admin_audit_override_preserved,
        caught_cutover_fence_fail_open: !m7a.startup_read_error_fenced_503_and_blocked_split_brain,
        caught_a1_10990_02_lossy_enter_maintenance: !m7b
            .enter_maintenance_failed_closed_preserving_epoch,
        ops,
    }
}

/// Execute the full G31/G34 `startup-transient-latch-recovery` DST suite against `cluster`.
pub(crate) async fn run_startup_transient_latch_recovery_scenario(
    cluster: &SimCluster,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    for probe_id in REQUIRED_ALWAYS_PROBES {
        probes.register_must_hit(probe_id, AssertionKind::Always);
    }
    for probe_id in REQUIRED_REACHABLE_PROBES {
        probes.register_must_hit(probe_id, AssertionKind::Reachable);
    }

    let rng = cluster.rng.fork("g31_startup_latches");
    let nodes = cluster.topology.node_ids();
    let coordinator = nodes[rng.gen_range_usize(nodes.len())].clone();
    let buggify = Buggify::seeded(seed ^ 0x0031_1099, 0.60);

    let mut ctx = FamilyExecCtx {
        cluster,
        coordinator: &coordinator,
        rng,
        buggify: buggify.clone(),
        probes: &probes,
        oracle: Some(oracle),
    };

    let f1 = run_family1_guarded_mrf(&mut ctx, LatchMode::Fixed).await;
    let f2 = run_family2_root_heal(&mut ctx, LatchMode::Fixed).await;
    let f3 = run_family3_resync_and_force_delete(&mut ctx, LatchMode::Fixed).await;
    let f4 = run_family4_dirty_journal(&mut ctx, LatchMode::Fixed).await;
    let f5 = run_family5_cleanup_pending(&mut ctx, LatchMode::Fixed).await;
    let f6 = run_family6_audit_and_kms(&mut ctx, LatchMode::Fixed).await;
    let f7 = run_family7_pool_cutover_fence(&mut ctx, LatchMode::Fixed).await;
    clear_all_cluster_faults(cluster);

    let neg = run_all_negative_controls(cluster.topology, seed).await;

    let f1_ok = f1.recovered_without_restart
        && f1.owner_rotated
        && f1.requires_fence_enforced
        && f1.fenced_slot_alternated
        && f1.delayed_old_owner_cas_rejected
        && f1.no_stale_resurrection_after_crash
        && f1.physical_shards_healed;

    let f2_ok = f2.deferred_on_startup_fault
        && f2.cancel_preserved_incomplete_state
        && f2.narrow_admin_scope_did_not_suppress_root_heal
        && f2.superseding_admin_epoch_preserved
        && f2.all_drives_and_shards_healed
        && f2.permanent_corrupt_exited_without_infinite_retry;

    let f3_ok = f3.already_locked_deferred_cleanly
        && f3.timeout_and_quorum_not_reached_retried
        && f3.healthy_bucket_isolated_on_pass1
        && f3.transient_bucket_recovered_on_pass2
        && f3.corrupt_bucket_exited_cleanly
        && f3.force_delete_replayed_and_deleted_orphan;

    let f4_ok = f4.disk_not_clobbered_with_null
        && f4.empty_set_monotonic_gen_and_peer_ack_safe
        && f4.same_bucket_scopes_merged_durably;

    let f5_ok = f5.enabled_true_resumed_and_started_loop
        && f5.enabled_false_resumed_without_periodic_loop
        && f5.permanent_corrupt_marker_halted_without_spin;

    let f6_ok = f6.kms_configure_ok_start_fail_recovered
        && f6.audit_transient_refresh_recovered
        && f6.admin_kms_override_preserved
        && f6.admin_audit_override_preserved;

    let f7_ok = f7.startup_read_error_fenced_503_and_blocked_split_brain
        && f7.kept_fence_on_pending_commit_and_cleared_after_cutover
        && f7.active_epoch_takeover_preserved
        && f7.enter_maintenance_failed_closed_preserving_epoch
        && f7.corrupt_maintenance_stayed_fenced_without_spin;

    let neg_ok = neg.all_caught();

    probes.always(
        "startup_transient_latch_recovery.guarded_mrf_recovers_and_fences",
        f1_ok,
        json!({
            "recovered": f1.recovered_without_restart,
            "owner_rotated": f1.owner_rotated,
            "requires_fence_enforced": f1.requires_fence_enforced,
            "fenced_slot_alternated": f1.fenced_slot_alternated,
            "delayed_cas_rejected": f1.delayed_old_owner_cas_rejected,
            "no_stale_resurrection": f1.no_stale_resurrection_after_crash,
            "shards_healed": f1.physical_shards_healed,
        }),
    );
    probes.always(
        "startup_transient_latch_recovery.root_heal_retries_and_recovers",
        f2_ok,
        json!({
            "deferred_on_fault": f2.deferred_on_startup_fault,
            "cancel_safe": f2.cancel_preserved_incomplete_state,
            "narrow_admin_coexisted": f2.narrow_admin_scope_did_not_suppress_root_heal,
            "superseding_admin_epoch": f2.superseding_admin_epoch_preserved,
            "drives_and_shards_healed": f2.all_drives_and_shards_healed,
            "permanent_corrupt_halted": f2.permanent_corrupt_exited_without_infinite_retry,
        }),
    );
    probes.always(
        "startup_transient_latch_recovery.replication_resync_and_force_delete_recover",
        f3_ok,
        json!({
            "already_locked_deferred": f3.already_locked_deferred_cleanly,
            "timeout_and_partition_retried": f3.timeout_and_quorum_not_reached_retried,
            "healthy_isolated": f3.healthy_bucket_isolated_on_pass1,
            "transient_recovered": f3.transient_bucket_recovered_on_pass2,
            "corrupt_exited": f3.corrupt_bucket_exited_cleanly,
            "force_delete_replayed": f3.force_delete_replayed_and_deleted_orphan,
        }),
    );
    probes.always(
        "startup_transient_latch_recovery.scanner_dirty_journal_deferred_replay_recovers",
        f4_ok,
        json!({
            "not_clobbered_null": f4.disk_not_clobbered_with_null,
            "empty_set_monotonic_and_ack_safe": f4.empty_set_monotonic_gen_and_peer_ack_safe,
            "same_bucket_scopes_merged": f4.same_bucket_scopes_merged_durably,
        }),
    );
    probes.always(
        "startup_transient_latch_recovery.scanner_cleanup_pending_enabled_and_disabled_recover",
        f5_ok,
        json!({
            "enabled_true_ok": f5.enabled_true_resumed_and_started_loop,
            "enabled_false_ok": f5.enabled_false_resumed_without_periodic_loop,
            "corrupt_marker_halted": f5.permanent_corrupt_marker_halted_without_spin,
        }),
    );
    probes.always(
        "startup_transient_latch_recovery.audit_and_kms_recover_and_yield_to_admin",
        f6_ok,
        json!({
            "kms_recovered": f6.kms_configure_ok_start_fail_recovered,
            "audit_recovered": f6.audit_transient_refresh_recovered,
            "admin_kms_won": f6.admin_kms_override_preserved,
            "admin_audit_won": f6.admin_audit_override_preserved,
        }),
    );
    probes.always(
        "startup_transient_latch_recovery.pool_cutover_fence_fails_closed_and_recovers",
        f7_ok,
        json!({
            "fenced_503_split_brain_blocked": f7.startup_read_error_fenced_503_and_blocked_split_brain,
            "kept_pending_and_cleared": f7.kept_fence_on_pending_commit_and_cleared_after_cutover,
            "epoch_takeover_preserved": f7.active_epoch_takeover_preserved,
            "enter_maintenance_fail_closed": f7.enter_maintenance_failed_closed_preserving_epoch,
            "corrupt_stayed_fenced": f7.corrupt_maintenance_stayed_fenced_without_spin,
        }),
    );
    probes.always(
        "startup_transient_latch_recovery.negative_controls_catch_all_sibling_and_10990_defects",
        neg_ok,
        json!({
            "a1_10990_01_pre_fence_delete": neg.caught_a1_10990_01_pre_fence_delete,
            "a2_10990_04_root_heal_cancel": neg.caught_a2_10990_04_root_heal_cancel_race,
            "a2_10990_05_empty_set_gen": neg.caught_a2_10990_05_empty_set_gen_clobber,
            "a1_10990_02_lossy_enter_maint": neg.caught_a1_10990_02_lossy_enter_maintenance,
            "all_sibling_mutants_caught": neg_ok,
        }),
    );

    if !(f1_ok && f2_ok && f3_ok && f4_ok && f5_ok && f6_ok && f7_ok) {
        oracle.record_violation(
            "startup_transient_latch_recovery_invariant",
            "g31",
            format!(
                "sibling latch recovery failed: f1={f1_ok} f2={f2_ok} f3={f3_ok} f4={f4_ok} f5={f5_ok} f6={f6_ok} f7={f7_ok}"
            ),
        );
    }
    if !neg_ok {
        oracle.record_violation(
            "startup_transient_latch_recovery_negative_controls",
            "g31",
            "one or more sibling latch or #10990 defect negative controls was not caught",
        );
    }

    let total_ops = f1.ops + f2.ops + f3.ops + f4.ops + f5.ops + f6.ops + f7.ops + neg.ops;
    trace.push(format!(
        "startup_transient_latch_recovery:topo={}:drives={}:coord={coordinator}:now_ms={}:buggify={:?}:ops={total_ops}:ok={}",
        cluster.topology.name,
        cluster.topology.total_drives,
        cluster.clock.now_instant().as_millis(),
        buggify.fired_counts(),
        f1_ok && f2_ok && f3_ok && f4_ok && f5_ok && f6_ok && f7_ok && neg_ok,
    ));

    total_ops
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::topology::TopologyKind;

    #[test]
    fn startup_backoff_respects_floor_exponential_doubling_and_30s_ceiling() {
        assert_eq!(
            compute_startup_retry_backoff(0, Duration::from_millis(5)),
            STARTUP_MIN_BACKOFF
        );
        assert_eq!(
            compute_startup_retry_backoff(0, STARTUP_BASE_BACKOFF),
            Duration::from_millis(500)
        );
        assert_eq!(
            compute_startup_retry_backoff(1, STARTUP_BASE_BACKOFF),
            Duration::from_millis(1_000)
        );
        assert_eq!(
            compute_startup_retry_backoff(5, STARTUP_BASE_BACKOFF),
            Duration::from_millis(16_000)
        );
        assert_eq!(
            compute_startup_retry_backoff(6, STARTUP_BASE_BACKOFF),
            STARTUP_MAX_BACKOFF
        );
    }

    #[tokio::test]
    async fn defect_a1_10990_01_pre_fence_delete_allows_delayed_cas_while_fixed_rejects() {
        let cluster_fixed = SimCluster::new(TopologyKind::OneByFour.spec(), 10_990);
        let probes = ProbeRegistry::new();
        let mut ctx_fixed = FamilyExecCtx {
            cluster: &cluster_fixed,
            coordinator: "n1",
            rng: cluster_fixed.rng.fork("unit_f1_fixed"),
            buggify: Buggify::disabled(),
            probes: &probes,
            oracle: None,
        };
        let fixed = run_family1_guarded_mrf(&mut ctx_fixed, LatchMode::Fixed).await;
        assert!(fixed.delayed_old_owner_cas_rejected);
        assert!(fixed.no_stale_resurrection_after_crash);
        assert!(fixed.fenced_slot_alternated);

        let cluster_bug = SimCluster::new(TopologyKind::OneByFour.spec(), 10_990);
        let mut ctx_bug = FamilyExecCtx {
            cluster: &cluster_bug,
            coordinator: "n1",
            rng: cluster_bug.rng.fork("unit_f1_bug"),
            buggify: Buggify::disabled(),
            probes: &probes,
            oracle: None,
        };
        let buggy =
            run_family1_guarded_mrf(&mut ctx_bug, LatchMode::MutantPreFenceDeleteA1_10990_01).await;
        assert!(
            !buggy.delayed_old_owner_cas_rejected,
            "pre-fence delete resets to Slot 0 seq=1, allowing delayed seq=2 old-owner CAS on SimDiskIo"
        );
        assert!(!buggy.no_stale_resurrection_after_crash);
    }

    #[tokio::test]
    async fn defects_a2_10990_04_a2_10990_05_and_a1_10990_02_fail_before_and_pass_after() {
        let neg = run_all_negative_controls(TopologyKind::ThreeByTwo.spec(), 2026).await;
        assert!(neg.caught_a1_10990_01_pre_fence_delete);
        assert!(neg.caught_a2_10990_04_root_heal_cancel_race);
        assert!(neg.caught_a2_10990_05_empty_set_gen_clobber);
        assert!(neg.caught_a1_10990_02_lossy_enter_maintenance);
        assert!(neg.all_caught());
    }

    #[tokio::test]
    async fn all_six_topologies_pass_and_produce_distinct_cluster_traces() {
        let mut durable_hashes = BTreeSet::new();
        for topo in [
            TopologyKind::OneByOne,
            TopologyKind::OneByFour,
            TopologyKind::ThreeByOne,
            TopologyKind::ThreeByTwo,
            TopologyKind::FourByTwo,
            TopologyKind::FourByFour,
        ] {
            let cluster = SimCluster::new(topo.spec(), 2026);
            let probes = cluster.probes.clone();
            let mut oracle = ConsistencyOracle::new(probes.clone());
            let mut trace = Vec::new();
            let ops = run_startup_transient_latch_recovery_scenario(
                &cluster,
                2026,
                probes.clone(),
                &mut oracle,
                &mut trace,
            )
            .await;
            assert!(ops > 0);
            assert!(
                oracle.violations().is_empty(),
                "violations on {topo}: {:?}",
                oracle.violations()
            );
            assert!(probes.violations().is_empty());
            let snap = probes.snapshot();
            for id in REQUIRED_ALWAYS_PROBES
                .iter()
                .chain(REQUIRED_REACHABLE_PROBES.iter())
            {
                assert!(snap[*id].pass_count > 0, "probe {id} was not hit on {topo}");
                assert_eq!(snap[*id].fail_count, 0, "probe {id} failed on {topo}");
            }
            durable_hashes.insert((topo.to_string(), trace[0].clone()));
        }
        assert_eq!(durable_hashes.len(), 6);
    }
}
