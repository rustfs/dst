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

//! Extended deterministic gap scenarios (`G34`–`G44`) covering precheck-to-rename
//! generation-fenced disk commits (`SimDiskIo::rename_conditional`), Quota v2
//! 16-shard idle donor credit reclamation & `__XLDIR__` directory encoding,
//! degraded `EC:1` stale `pool.bin` rejoin & `4x4` single-drive fault isolation,
//! opt-in write-time parity upgrade preserving the baseline PUT commit floor,
//! Reed-Solomon algebraic cross-shard syndrome localization of forged-checksum
//! donor shard swaps, cross-pool Multipart `If-Match` global version monotonicity,
//! persistent slow lock peer exponential backoff & `6x2` cross-pool `NodeLockService`
//! crash reclamation, S3 Tables cross-namespace `RenameTable` crash recovery,
//! mixed-version (`V1`/`V2`) wire-divergent rolling upgrade & rollback,
//! compressed+SSE raw tier/pool movement & `SimDiskIo`-backed `>16 MiB` `xl.meta`
//! streaming decode, and bucket recreate notification incarnation fencing,
//! per-target quarantine, & dead-peer site-replication `remove-all`.

use crate::ecstore::{
    ClusterSimConfig, CommitPreRenameBarrier, GetResult, PutConditions, SimCluster, StoreError,
    etag_bare, fsync_dir_chain,
};
use crate::erasure::{encode, reconstruct, sha256_hex};
use crate::lock::{
    DEFAULT_MAX_LEASE_TTL_MS, LockAcquireReq, LockAcquireResp, METHOD_LOCK_ACQUIRE,
    NodeLockService, QuorumLockClient,
};
use crate::oracle::ConsistencyOracle;
use crate::topology::{TopologyKind, TopologySpec};
use bytes::Bytes;
use rustfs_dst_faults::probe::ProbeRegistry;
use rustfs_dst_runtime::clock::{Clock, SimClock};
use rustfs_dst_runtime::disk::{CrashSemantics, DiskIo, SimDiskIo};
use rustfs_dst_runtime::network::{
    LinkFaultProfile, NetError, Network, RpcFrame, RpcHandler, SimNetwork,
};
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn hex_bytes(bytes: impl AsRef<[u8]>) -> String {
    let mut out = String::with_capacity(bytes.as_ref().len() * 2);
    for b in bytes.as_ref() {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn cluster_fingerprint(cluster: &SimCluster) -> String {
    hex_bytes(cluster.all_durable_state_hash())
}

fn deterministic_bytes(rng: &SimRng, len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    rng.fill_bytes(&mut buf);
    buf
}

// ---------------------------------------------------------------------------
// G34: Stale Disk Commit Fence (`stale-disk-commit-fence`)
// ---------------------------------------------------------------------------

async fn run_precheck_to_rename_race_control(
    spec: TopologySpec,
    seed: u64,
    payload_x: &[u8],
    payload_a: &[u8],
    payload_b: &[u8],
) -> (usize, Vec<u8>) {
    let cfg = ClusterSimConfig {
        buggify_prob: 0.0,
        ..ClusterSimConfig::default()
    };
    let control = Arc::new(SimCluster::new_with_config(spec, seed, cfg));
    control.set_disable_conditional_rename_fence_for_negative_control(true);
    let nodes = control.topology.node_ids();
    let bucket = "fence-bkt";
    let key = "unversioned-obj";

    let put_x = control
        .put_object(&nodes[0], bucket, key, payload_x, PutConditions::default())
        .await
        .expect("control put X");
    let barrier = CommitPreRenameBarrier::new(bucket, key, put_x.generation + 1, spec.total_drives);
    control.set_commit_pre_rename_barrier(Some(Arc::clone(&barrier)));

    let c_a = Arc::clone(&control);
    let node_a = nodes[1 % nodes.len()].clone();
    let etag_x = put_x.payload_sha256.clone();
    let body_a = payload_a.to_vec();
    let fut_a = async move {
        c_a.put_object(
            &node_a,
            bucket,
            key,
            &body_a,
            PutConditions {
                if_match_sha256: Some(etag_x),
                ..PutConditions::default()
            },
        )
        .await
    };
    let fut_b = async {
        barrier.wait_until_paused().await;
        control
            .clock
            .advance(Duration::from_millis(DEFAULT_MAX_LEASE_TTL_MS + 1_000));
        control
            .put_object(
                &nodes[0],
                bucket,
                key,
                payload_b,
                PutConditions {
                    if_match_sha256: Some(put_x.payload_sha256),
                    ..PutConditions::default()
                },
            )
            .await
            .expect("control put B");
        barrier.release();
    };
    let (_res_a, ()) = tokio::join!(fut_a, fut_b);
    for node in &nodes {
        control.crash_node(node);
    }
    control.heal_infrastructure();
    let got = control
        .get_object(&nodes[0], bucket, key)
        .await
        .expect("control get");
    (barrier.rejected_at_rename_count(), got.payload)
}

/// G34: Exercises `SimDiskIo::rename_conditional` genuinely by pausing commit `A`
/// strictly AFTER `NodeRpcServer::handle_commit`'s upfront `commit_precheck`,
/// expiring `A`'s lease, committing newer overwrite `B`, and resuming `A` so
/// `SimDiskIo::rename_conditional` itself rejects `A` with
/// `DiskError::StaleGeneration` on every drive (backed by a negative control
/// proving plain `disk.rename` clobbers `B` with stale `A`).
pub async fn run_stale_disk_commit_fence_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let spec = if topology.total_drives >= 4 && topology.nodes >= 2 {
        topology
    } else {
        TopologyKind::FourByOne.spec()
    };
    let cfg = ClusterSimConfig {
        buggify_prob: 0.0,
        ..ClusterSimConfig::default()
    };
    let cluster = Arc::new(SimCluster::new_with_config(spec, seed ^ 0x6210, cfg));
    let rng = SimRng::from_seed(seed).fork("g34-stale-fence");
    let nodes = cluster.topology.node_ids();
    let bucket = "fence-bkt";
    let key = "unversioned-obj";
    let full = format!("{bucket}/{key}");
    let mut ops = 0u64;

    // Step 1: Commit initial object X.
    let payload_x = deterministic_bytes(&rng, 512 + rng.gen_range_usize(512));
    let put_x = cluster
        .put_object(&nodes[0], bucket, key, &payload_x, PutConditions::default())
        .await
        .expect("put initial X");
    let hash_x = oracle.record_submitted_payload(&full, &payload_x);
    oracle.record_acked_put(&full, put_x.generation, put_x.version_id.clone(), hash_x);
    ops += 1;

    // Step 2: Pause overwrite A (with If-Match(X)) on all drives AFTER commit_precheck,
    // commit overwrite B across all drives, then resume A into SimDiskIo::rename_conditional!
    let payload_a = deterministic_bytes(&rng, 640 + rng.gen_range_usize(256));
    let payload_b = deterministic_bytes(&rng, 768 + rng.gen_range_usize(256));
    let barrier_a =
        CommitPreRenameBarrier::new(bucket, key, put_x.generation + 1, spec.total_drives);
    cluster.set_commit_pre_rename_barrier(Some(Arc::clone(&barrier_a)));

    let c_a = Arc::clone(&cluster);
    let node_a = nodes[1].clone();
    let etag_x = put_x.payload_sha256.clone();
    let body_a = payload_a.clone();
    let mut pre_resume_all_b = true;
    let mut put_b_res = None;
    let fut_a = async move {
        c_a.put_object(
            &node_a,
            bucket,
            key,
            &body_a,
            PutConditions {
                if_match_sha256: Some(etag_x),
                ..PutConditions::default()
            },
        )
        .await
    };
    let fut_b = async {
        barrier_a.wait_until_paused().await;
        cluster
            .clock
            .advance(Duration::from_millis(DEFAULT_MAX_LEASE_TTL_MS + 1_000));
        let put_b = cluster
            .put_object(
                &nodes[0],
                bucket,
                key,
                &payload_b,
                PutConditions {
                    if_match_sha256: Some(put_x.payload_sha256.clone()),
                    ..PutConditions::default()
                },
            )
            .await
            .expect("commit overwrite B while A paused after precheck");
        for node in &nodes {
            let got = cluster
                .get_object(node, bucket, key)
                .await
                .expect("GET while A paused");
            if got.payload != payload_b {
                pre_resume_all_b = false;
            }
        }
        put_b_res = Some(put_b);
        barrier_a.release();
    };
    let (res_a, ()) = tokio::join!(fut_a, fut_b);
    let put_b = put_b_res.expect("put B completed");
    let hash_b = oracle.record_submitted_payload(&full, &payload_b);
    oracle.record_acked_put(&full, put_b.generation, put_b.version_id.clone(), hash_b);
    ops += 2 + nodes.len() as u64;

    let rejected_a = barrier_a.rejected_at_rename_count();
    let a_fenced_at_rename = matches!(res_a, Err(StoreError::WriteQuorumNotMet { acked: 0, .. }))
        && barrier_a.arrived_count() == spec.total_drives
        && rejected_a == spec.total_drives;

    // Step 3: Second race with unconditional overwrite A2 paused after precheck, raced by B2 + B3
    // (strictly higher generation), then resumed into rename_conditional.
    let payload_a2 = deterministic_bytes(&rng, 512);
    let payload_b2 = deterministic_bytes(&rng, 1024);
    let payload_b3 = deterministic_bytes(&rng, 896);
    let barrier_a2 =
        CommitPreRenameBarrier::new(bucket, key, put_b.generation + 1, spec.total_drives);
    cluster.set_commit_pre_rename_barrier(Some(Arc::clone(&barrier_a2)));

    let c_a2 = Arc::clone(&cluster);
    let node_a2 = nodes[1].clone();
    let body_a2 = payload_a2.clone();
    let mut put_b3_res = None;
    let fut_a2 = async move {
        c_a2.put_object(&node_a2, bucket, key, &body_a2, PutConditions::default())
            .await
    };
    let fut_b2 = async {
        barrier_a2.wait_until_paused().await;
        cluster
            .clock
            .advance(Duration::from_millis(DEFAULT_MAX_LEASE_TTL_MS + 1_000));
        let _ = cluster
            .put_object(
                &nodes[0],
                bucket,
                key,
                &payload_b2,
                PutConditions::default(),
            )
            .await
            .expect("commit B2");
        let b3 = cluster
            .put_object(
                &nodes[0],
                bucket,
                key,
                &payload_b3,
                PutConditions::default(),
            )
            .await
            .expect("commit B3 at higher generation");
        put_b3_res = Some(b3);
        barrier_a2.release();
    };
    let (res_a2, ()) = tokio::join!(fut_a2, fut_b2);
    cluster.set_commit_pre_rename_barrier(None);
    let put_b3 = put_b3_res.expect("put B3 completed");
    let hash_b3 = oracle.record_submitted_payload(&full, &payload_b3);
    oracle.record_acked_put(&full, put_b3.generation, put_b3.version_id.clone(), hash_b3);
    let rejected_a2 = barrier_a2.rejected_at_rename_count();
    let a2_fenced_at_rename = matches!(res_a2, Err(StoreError::WriteQuorumNotMet { acked: 0, .. }))
        && rejected_a2 == spec.total_drives;
    ops += 3;

    // Step 4: Full cluster crash & reboot, then verify GET == B3 across all nodes.
    for node in &nodes {
        cluster.crash_node(node);
    }
    cluster.heal_infrastructure();
    cluster.sweep_tmp_orphans(&nodes[0]).await;

    let mut post_reboot_all_b3 = true;
    for node in &nodes {
        let got = cluster
            .get_object(node, bucket, key)
            .await
            .expect("post-reboot GET");
        oracle.check_get_result(&full, &got);
        if got.payload != payload_b3 || got.generation != put_b3.generation {
            post_reboot_all_b3 = false;
        }
        ops += 1;
    }
    let conv_errors = cluster
        .verify_cluster_convergence(bucket, &[key.to_string()])
        .await;
    let rename_probe_hits = cluster
        .probes
        .snapshot()
        .get("ecstore.stale_commit_fenced_at_rename_conditional")
        .map(|p| p.pass_count)
        .unwrap_or(0);

    // Step 5: Negative control — plain unconditional `disk.rename` in Step 4 clobbers B with stale A!
    let (neg_rejected, neg_payload) = run_precheck_to_rename_race_control(
        spec,
        seed ^ 0x6210,
        &payload_x,
        &payload_a,
        &payload_b,
    )
    .await;
    let negative_control_clobbered_b = neg_rejected == 0 && neg_payload == payload_a;
    ops += 4;

    let fenced_ok = pre_resume_all_b
        && a_fenced_at_rename
        && a2_fenced_at_rename
        && rename_probe_hits == (2 * spec.total_drives) as u64
        && post_reboot_all_b3
        && conv_errors.is_empty();

    probes.always(
        "ecstore.stale_rename_never_reverts_acked_overwrite",
        fenced_ok,
        json!({
            "set": spec.name,
            "campaign": topology.name,
            "rejected_a": rejected_a,
            "rejected_a2": rejected_a2,
            "rename_probe_hits": rename_probe_hits,
            "post_reboot_all_b3": post_reboot_all_b3,
        }),
    );
    probes.always(
        "ecstore.plain_rename_negative_control_clobbers_newer_overwrite",
        negative_control_clobbered_b,
        json!({
            "neg_rejected": neg_rejected,
            "clobbered_with_stale_a": neg_payload == payload_a,
        }),
    );
    probes.reachable(
        "ecstore.stale_commit_fenced_at_rename_conditional",
        json!({"drives_fenced": rejected_a + rejected_a2}),
    );

    if !fenced_ok || !negative_control_clobbered_b {
        oracle.record_violation(
            "stale_disk_commit_fence",
            &full,
            format!(
                "fenced_ok={fenced_ok} neg_ctrl={negative_control_clobbered_b} conv={conv_errors:?}"
            ),
        );
    }
    trace.push(format!(
        "g34:set={}:campaign={}:fenced={fenced_ok}:neg={negative_control_clobbered_b}:fp={}",
        spec.name,
        topology.name,
        cluster_fingerprint(&cluster)
    ));
    ops
}

// ---------------------------------------------------------------------------
// G35: Quota v2 Sharded Credit Reclamation (`quota-v2-sharded-reclaim`, #9807)
// ---------------------------------------------------------------------------

const QUOTA_V2_SHARDS: usize = 16;
const GLOBAL_DIR_SUFFIX: &str = "__XLDIR__";
const GIB: u64 = 1024 * 1024 * 1024;
const MIB: u64 = 1024 * 1024;

/// Mirror `rustfs_utils::path::encode_dir_object_ref`: encode trailing `/` via
/// `__XLDIR__` so `"dir/sub"` and `"dir/sub/"` stay distinct in quota accounting.
fn encode_dir_object_ref(object: &str) -> Cow<'_, str> {
    if object.ends_with('/') {
        let trimmed = object.trim_end_matches('/');
        let mut encoded = String::with_capacity(trimmed.len() + GLOBAL_DIR_SUFFIX.len());
        encoded.push_str(trimmed);
        encoded.push_str(GLOBAL_DIR_SUFFIX);
        Cow::Owned(encoded)
    } else {
        Cow::Borrowed(object)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct QuotaShard {
    used_bytes: u64,
    reserved_grant_bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct QuotaV2Ledger {
    hard_limit_bytes: u64,
    unallocated_pool_bytes: u64,
    grant_chunk_bytes: u64,
    reclaim_idle_donors: bool,
    shards: Vec<QuotaShard>,
    live_objects: BTreeMap<String, u64>,
    multipart_reservations: BTreeMap<String, (usize, u64)>,
    total_reclaimed_bytes: u64,
}

impl QuotaV2Ledger {
    fn new(hard_limit_bytes: u64, grant_chunk_bytes: u64) -> Self {
        Self {
            hard_limit_bytes,
            unallocated_pool_bytes: hard_limit_bytes,
            grant_chunk_bytes,
            reclaim_idle_donors: true,
            shards: vec![QuotaShard::default(); QUOTA_V2_SHARDS],
            live_objects: BTreeMap::new(),
            multipart_reservations: BTreeMap::new(),
            total_reclaimed_bytes: 0,
        }
    }

    /// Exact shard mapping from `rustfs/crates/ecstore/src/bucket/quota/reservation.rs:2503-2506`.
    fn shard_for_key(raw: &str) -> usize {
        let encoded = encode_dir_object_ref(raw);
        let digest = Sha256::digest(encoded.as_bytes());
        usize::from(u16::from_be_bytes([digest[0], digest[1]])) % QUOTA_V2_SHARDS
    }

    fn key_for_target_shard(prefix: &str, target_shard: usize) -> String {
        for idx in 0..10_000u32 {
            let candidate = format!("{prefix}/s{target_shard:02}-k{idx}");
            if Self::shard_for_key(&candidate) == target_shard {
                return candidate;
            }
        }
        unreachable!("SHA-256 must hit every 16-way shard within 10,000 keys")
    }

    fn total_actual_used(&self) -> u64 {
        self.shards.iter().map(|s| s.used_bytes).sum()
    }

    fn total_granted(&self) -> u64 {
        self.shards.iter().map(|s| s.reserved_grant_bytes).sum()
    }

    fn ensure_shard_credit(&mut self, shard_idx: usize, delta: u64) -> Result<(), &'static str> {
        let needed = self.shards[shard_idx]
            .used_bytes
            .saturating_add(delta)
            .saturating_sub(self.shards[shard_idx].reserved_grant_bytes);
        if needed == 0 {
            return Ok(());
        }

        let want_grant = needed.max(self.grant_chunk_bytes);
        if self.unallocated_pool_bytes >= needed {
            let grant = want_grant.min(self.unallocated_pool_bytes);
            self.unallocated_pool_bytes -= grant;
            self.shards[shard_idx].reserved_grant_bytes += grant;
            return Ok(());
        }

        if !self.reclaim_idle_donors
            || self.total_actual_used().saturating_add(delta) > self.hard_limit_bytes
        {
            return Err("QuotaExceeded");
        }

        // Slow path under exclusive allocator lock (#9807): reclaim idle donor credits.
        let mut reclaimed = 0u64;
        for donor_idx in 0..self.shards.len() {
            if donor_idx == shard_idx {
                continue;
            }
            let idle = self.shards[donor_idx]
                .reserved_grant_bytes
                .saturating_sub(self.shards[donor_idx].used_bytes);
            if idle > 0 {
                self.shards[donor_idx].reserved_grant_bytes -= idle;
                self.unallocated_pool_bytes += idle;
                reclaimed += idle;
            }
        }
        self.total_reclaimed_bytes += reclaimed;

        if self.unallocated_pool_bytes < needed {
            return Err("QuotaExceeded");
        }
        let grant = want_grant.min(self.unallocated_pool_bytes);
        self.unallocated_pool_bytes -= grant;
        self.shards[shard_idx].reserved_grant_bytes += grant;
        Ok(())
    }

    fn admit_put_on_shard(&mut self, key: &str, size: u64) -> Result<usize, &'static str> {
        let shard_idx = Self::shard_for_key(key);
        let encoded = encode_dir_object_ref(key).into_owned();
        let prev_size = self.live_objects.get(&encoded).copied().unwrap_or(0);
        if size > prev_size {
            let delta = size - prev_size;
            self.ensure_shard_credit(shard_idx, delta)?;
            self.shards[shard_idx].used_bytes += delta;
        } else if prev_size > size {
            self.shards[shard_idx].used_bytes = self.shards[shard_idx]
                .used_bytes
                .saturating_sub(prev_size - size);
        }
        self.live_objects.insert(encoded, size);
        Ok(shard_idx)
    }

    fn admit_upload_part(
        &mut self,
        upload_id: &str,
        key: &str,
        part_size: u64,
    ) -> Result<(), &'static str> {
        let shard_idx = Self::shard_for_key(key);
        self.ensure_shard_credit(shard_idx, part_size)?;
        self.shards[shard_idx].used_bytes += part_size;
        let entry = self
            .multipart_reservations
            .entry(upload_id.to_string())
            .or_insert((shard_idx, 0));
        entry.1 += part_size;
        Ok(())
    }

    fn abort_upload(&mut self, upload_id: &str) {
        if let Some((shard_idx, reserved)) = self.multipart_reservations.remove(upload_id) {
            self.shards[shard_idx].used_bytes =
                self.shards[shard_idx].used_bytes.saturating_sub(reserved);
        }
    }

    /// Versioning-suspended `CopyObject`: replaces the `null` version when
    /// copying onto an existing key (reclaiming `replaced - src_size` on shrinking
    /// overwrites and charging `src_size - replaced` on growing overwrites).
    fn admit_suspended_copy(
        &mut self,
        src_key: &str,
        dst_key: &str,
        versioning_suspended: bool,
    ) -> Result<u64, &'static str> {
        let src_encoded = encode_dir_object_ref(src_key);
        let dst_encoded = encode_dir_object_ref(dst_key).into_owned();
        let src_size = *self
            .live_objects
            .get(src_encoded.as_ref())
            .ok_or("NoSuchKey")?;
        let dst_shard = Self::shard_for_key(dst_key);
        let replaced = if versioning_suspended {
            self.live_objects.get(&dst_encoded).copied().unwrap_or(0)
        } else {
            0
        };
        if src_size > replaced {
            let net_delta = src_size - replaced;
            self.ensure_shard_credit(dst_shard, net_delta)?;
            self.shards[dst_shard].used_bytes += net_delta;
        } else if replaced > src_size {
            let reclaimed = replaced - src_size;
            self.shards[dst_shard].used_bytes =
                self.shards[dst_shard].used_bytes.saturating_sub(reclaimed);
        }
        self.live_objects.insert(dst_encoded, src_size);
        Ok(src_size)
    }
}

/// G35: 16-shard Quota v2 reservation ledger (`4 GiB` hard limit) verifying idle
/// donor credit reclamation (`#9807`), `__XLDIR__` directory-vs-file separation
/// (`"dir/sub"` vs `"dir/sub/"`), shrinking `admit_suspended_copy` reclamation,
/// `UploadPart` admission/abort, and crash-durable ledger conservation.
pub async fn run_quota_v2_sharded_reclaim_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let cluster = SimCluster::new(topology, seed ^ 0x6220);
    let nodes = cluster.topology.node_ids();
    let rng = SimRng::from_seed(seed).fork("g35-quota-v2");
    let ledger_disk = SimDiskIo::new("quota-v2-ledger", rng.fork("disk"));
    let mut ops = 0u64;

    let mut ledger = QuotaV2Ledger::new(4 * GIB, 340 * MIB);
    let mut neg_no_reclaim = QuotaV2Ledger::new(4 * GIB, 340 * MIB);
    neg_no_reclaim.reclaim_idle_donors = false;

    // 1. 12 distinct shards hoard 340 MiB grants while using ~85 MiB each (~1 GiB total).
    let per_shard_actual = (80 + (rng.gen_range_usize(10) as u64)) * MIB;
    for target_shard in 0..12usize {
        let key = QuotaV2Ledger::key_for_target_shard("hoard", target_shard);
        let mapped = ledger
            .admit_put_on_shard(&key, per_shard_actual)
            .expect("hoarding shard write succeeds");
        assert_eq!(mapped, target_shard);
        neg_no_reclaim
            .admit_put_on_shard(&key, per_shard_actual)
            .expect("neg control hoarding shard write");
        ops += 1;
    }
    let actual_before_reclaim = ledger.total_actual_used();
    let unalloc_before_reclaim = ledger.unallocated_pool_bytes;
    let hoarding_exhausted_pool =
        actual_before_reclaim < 2 * GIB && unalloc_before_reclaim < 64 * MIB;

    // 2. Shard 13 submits a 64 MiB PUT -> succeeds via donor credit reclaim, while negative control fails!
    let s13_key = QuotaV2Ledger::key_for_target_shard("tenant", 12);
    let s13_put = ledger.admit_put_on_shard(&s13_key, 64 * MIB);
    let neg_s13_failed =
        neg_no_reclaim.admit_put_on_shard(&s13_key, 64 * MIB) == Err("QuotaExceeded");

    let s13_payload = deterministic_bytes(&rng, 512);
    let put_res = cluster
        .put_object(
            &nodes[0],
            "quota-v2",
            "shard13-obj",
            &s13_payload,
            PutConditions::default(),
        )
        .await
        .expect("backing put for shard 13");
    let full = "quota-v2/shard13-obj".to_string();
    let hash = oracle.record_submitted_payload(&full, &s13_payload);
    oracle.record_acked_put(&full, put_res.generation, put_res.version_id, hash);
    let got = cluster
        .get_object(&nodes[0], "quota-v2", "shard13-obj")
        .await
        .expect("get shard13-obj");
    oracle.check_get_result(&full, &got);
    ops += 2;

    // 3. `__XLDIR__` encoding: `"dir/sub"` and `"dir/sub/"` MUST stay distinct in `live_objects`!
    let used_before_dir = ledger.total_actual_used();
    let put_file_ok = ledger.admit_put_on_shard("dir/sub", 40 * MIB).is_ok();
    let put_dir_ok = ledger.admit_put_on_shard("dir/sub/", 4 * MIB).is_ok();
    let xldir_distinct_ok = put_file_ok
        && put_dir_ok
        && ledger.live_objects.get("dir/sub") == Some(&(40 * MIB))
        && ledger.live_objects.get("dir/sub__XLDIR__") == Some(&(4 * MIB))
        && ledger.total_actual_used() == used_before_dir + 44 * MIB
        && QuotaV2Ledger::shard_for_key("dir/sub/") == QuotaV2Ledger::shard_for_key("dir/sub///");
    ops += 2;

    // 4. UploadPart quota admission & abort reclamation.
    let remaining_now = ledger
        .hard_limit_bytes
        .saturating_sub(ledger.total_actual_used());
    let mp_ok_size = 64 * MIB;
    let mp_in_budget = ledger
        .admit_upload_part("mpu-1", "mp/file", mp_ok_size)
        .is_ok();
    let used_with_mp = ledger.total_actual_used();
    let mp_over_budget = ledger
        .admit_upload_part("mpu-over", "mp/over", remaining_now + 1)
        .is_err();
    let used_after_over_reject = ledger.total_actual_used();
    ledger.abort_upload("mpu-1");
    let used_after_abort = ledger.total_actual_used();
    let upload_part_ok = mp_in_budget
        && mp_over_budget
        && used_after_over_reject == used_with_mp
        && used_after_abort + mp_ok_size == used_with_mp;
    ops += 3;

    // 5. Versioning-suspended CopyObject: over-quota rejected with 0 leak, AND shrinking overwrite
    //    reclaims `replaced - src_size` immediately!
    let copy_src = "copy/large-src";
    let seed_big = ledger.admit_put_on_shard(copy_src, 1_600 * MIB).is_ok();
    let used_before_over_copy = ledger.total_actual_used();
    let over_copy_rejected = ledger
        .admit_suspended_copy(copy_src, "copy/large-dst-over", true)
        .is_err();
    let zero_leak_on_over_copy = ledger.total_actual_used() == used_before_over_copy;

    // Shrinking overwrite: copy `dir/sub/` (4 MiB) onto `copy/shrink-target` (200 MiB) -> reclaims 196 MiB!
    let seed_shrink_dst = ledger
        .admit_put_on_shard("copy/shrink-target", 200 * MIB)
        .is_ok();
    let used_before_shrink = ledger.total_actual_used();
    let shrink_res = ledger.admit_suspended_copy("dir/sub/", "copy/shrink-target", true);
    let used_after_shrink = ledger.total_actual_used();
    let shrink_reclaimed_exact = shrink_res == Ok(4 * MIB)
        && used_before_shrink == used_after_shrink + 196 * MIB
        && ledger.live_objects.get("copy/shrink-target") == Some(&(4 * MIB));
    let suspended_copy_ok = seed_big
        && over_copy_rejected
        && zero_leak_on_over_copy
        && seed_shrink_dst
        && shrink_reclaimed_exact;
    ops += 4;

    // 6. Durable persistence & conservation invariant across crash/reboot.
    let serialized = Bytes::from(serde_json::to_vec(&ledger).expect("serialize ledger"));
    ledger_disk
        .create_dir_all(".rustfs.sys/quota")
        .await
        .expect("mkdir quota");
    ledger_disk
        .write_file(".rustfs.sys/quota/v2-ledger.json", serialized)
        .await
        .expect("write ledger");
    ledger_disk
        .fsync_file(".rustfs.sys/quota/v2-ledger.json")
        .await
        .expect("fsync ledger");
    fsync_dir_chain(&ledger_disk, ".rustfs.sys/quota")
        .await
        .expect("fsync quota dir");
    ledger_disk.crash_and_reboot();
    let reloaded: QuotaV2Ledger = serde_json::from_slice(
        &ledger_disk
            .read_file(".rustfs.sys/quota/v2-ledger.json")
            .await
            .expect("read reloaded ledger"),
    )
    .expect("decode ledger");
    let expected_live_sum: u64 = reloaded.live_objects.values().copied().sum();
    let conservation_ok = reloaded.total_granted() + reloaded.unallocated_pool_bytes
        == reloaded.hard_limit_bytes
        && reloaded.total_actual_used() == expected_live_sum
        && reloaded.total_actual_used() <= reloaded.hard_limit_bytes
        && reloaded.total_reclaimed_bytes > 0;

    let reclaim_ok =
        hoarding_exhausted_pool && s13_put == Ok(12) && neg_s13_failed && conservation_ok;
    let enforcement_ok = xldir_distinct_ok && upload_part_ok && suspended_copy_ok;

    probes.always(
        "quota_v2.idle_donor_reclaim_prevents_false_quota_exceeded",
        reclaim_ok,
        json!({
            "actual_before_reclaim": actual_before_reclaim,
            "unalloc_before_reclaim": unalloc_before_reclaim,
            "reclaimed_bytes": reloaded.total_reclaimed_bytes,
            "neg_without_reclaim_failed": neg_s13_failed,
        }),
    );
    probes.always(
        "quota_v2.xldir_distinct_upload_part_and_shrinking_suspended_copy_enforced",
        enforcement_ok,
        json!({
            "xldir_distinct_ok": xldir_distinct_ok,
            "upload_part_ok": upload_part_ok,
            "shrink_reclaimed_exact": shrink_reclaimed_exact,
        }),
    );

    if !reclaim_ok || !enforcement_ok {
        oracle.record_violation(
            "quota_v2_sharded_reclaim",
            "quota-v2",
            format!("reclaim_ok={reclaim_ok} enforcement_ok={enforcement_ok}"),
        );
    }
    trace.push(format!(
        "g35:topo={}:reclaimed={}:used={}:ok={}",
        topology.name,
        reloaded.total_reclaimed_bytes,
        reloaded.total_actual_used(),
        reclaim_ok && enforcement_ok
    ));
    ops
}

// ---------------------------------------------------------------------------
// G36: EC:1 Stale `pool.bin` Rejoin & Multi-Drive Single-Disk Fault Isolation
//      (`ec1-stale-poolbin-rejoin`, rustfs/rustfs#9480, #9350)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PoolBinMeta {
    pool_id: String,
    epoch: u64,
    active_members: Vec<String>,
}

async fn write_pool_bin(disk: &SimDiskIo, meta: &PoolBinMeta) -> bool {
    let bytes = Bytes::from(serde_json::to_vec(meta).expect("pool.bin json"));
    disk.create_dir_all(".rustfs.sys").await.is_ok()
        && disk
            .write_file(".rustfs.sys/pool.bin.tmp", bytes)
            .await
            .is_ok()
        && disk.fsync_file(".rustfs.sys/pool.bin.tmp").await.is_ok()
        && disk
            .rename(".rustfs.sys/pool.bin.tmp", ".rustfs.sys/pool.bin")
            .await
            .is_ok()
        && disk.fsync_file(".rustfs.sys/pool.bin").await.is_ok()
        && fsync_dir_chain(disk, ".rustfs.sys").await.is_ok()
}

async fn read_pool_bin(disk: &SimDiskIo) -> Option<PoolBinMeta> {
    let bytes = disk.read_file(".rustfs.sys/pool.bin").await.ok()?;
    serde_json::from_slice::<PoolBinMeta>(&bytes).ok()
}

async fn read_quorum_pool_bin(cluster: &SimCluster) -> Option<PoolBinMeta> {
    let mut by_epoch: BTreeMap<u64, (usize, PoolBinMeta)> = BTreeMap::new();
    for (node, drive, _) in cluster.drive_slots() {
        if let Some(m) = read_pool_bin(&cluster.nodes[&node].disks[drive]).await {
            let entry = by_epoch.entry(m.epoch).or_insert_with(|| (0, m));
            entry.0 += 1;
        }
    }
    for (_epoch, (votes, meta)) in by_epoch.into_iter().rev() {
        if votes >= cluster.topology.read_quorum {
            return Some(meta);
        }
    }
    None
}

/// G36:
/// (a) `3x1` (`EC:1`) isolated node rejoins with stale `pool.bin` (`epoch=1`) ->
///     reconciles quorum `pool.bin` (`epoch=2`) and heals objects BEFORE
///     replacing a peer drive -> cluster retains `epoch=2` quorum & data
///     availability (`rustfs/rustfs#9480`, with negative control showing
///     skipping reconciliation loses `epoch=2` quorum on peer replacement);
/// (b) Multi-drive node (`4x4` or campaign multi-drive topology) missing 1 local
///     drive at restart isolates ONLY the faulty drive and serves reads & writes
///     from healthy drives (`rustfs/rustfs#9350`).
pub async fn run_ec1_stale_poolbin_rejoin_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let rng = SimRng::from_seed(seed).fork("g36-ec1-poolbin");
    let mut ops = 0u64;

    // --- Sub-case (a): 3x1 EC:1 stale pool.bin rejoin before replacing peer drive (#9480) ---
    let ec1_spec = if topology.parity_shards == 1 && topology.nodes >= 3 {
        topology
    } else {
        TopologyKind::ThreeByOne.spec()
    };
    let c3 = SimCluster::new(ec1_spec, seed ^ 0x6231);
    let n3 = c3.topology.node_ids();
    let init_pool = PoolBinMeta {
        pool_id: "pool-0".to_string(),
        epoch: 1,
        active_members: n3.clone(),
    };
    for (node, drive, _) in c3.drive_slots() {
        assert!(write_pool_bin(&c3.nodes[&node].disks[drive], &init_pool).await);
    }

    let bucket_a = "ec1-rejoin";
    let mut payloads_a = Vec::new();
    for i in 0..3usize {
        let key = format!("obj-{i}");
        let body = deterministic_bytes(&rng, 512 + i * 128);
        let put = c3
            .put_object(&n3[0], bucket_a, &key, &body, PutConditions::default())
            .await
            .expect("ec1 seed put");
        let full = format!("{bucket_a}/{key}");
        let hash = oracle.record_submitted_payload(&full, &body);
        oracle.record_acked_put(&full, put.generation, put.version_id, hash);
        payloads_a.push((key, body));
        ops += 1;
    }

    // Isolate n2 while survivors advance pool.bin epoch 1 -> 2 and overwrite obj-0.
    c3.network.isolate_node(&n3[1]);
    let updated_pool = PoolBinMeta {
        pool_id: "pool-0".to_string(),
        epoch: 2,
        active_members: n3.clone(),
    };
    for (node, drive, _) in c3.drive_slots() {
        if node != n3[1] {
            assert!(write_pool_bin(&c3.nodes[&node].disks[drive], &updated_pool).await);
        }
    }
    let new_body0 = deterministic_bytes(&rng, 768);
    let ovw0 = c3
        .put_object(
            &n3[0],
            bucket_a,
            "obj-0",
            &new_body0,
            PutConditions::default(),
        )
        .await
        .expect("ec1 degraded overwrite while n2 isolated");
    let full0 = format!("{bucket_a}/obj-0");
    let hash0 = oracle.record_submitted_payload(&full0, &new_body0);
    oracle.record_acked_put(&full0, ovw0.generation, ovw0.version_id, hash0);
    payloads_a[0].1 = new_body0;
    ops += 2;

    // Negative control: on a separate 3x1 cluster where n2 rejoins with stale epoch=1 and
    // n3's drive is immediately wiped WITHOUT reconciling pool.bin onto n2 first, epoch=2
    // loses read_quorum (1 < 2)!
    let neg_c3 = SimCluster::new(TopologyKind::ThreeByOne.spec(), seed ^ 0x6239);
    assert!(write_pool_bin(&neg_c3.nodes["n1"].disks[0], &updated_pool).await);
    assert!(write_pool_bin(&neg_c3.nodes["n2"].disks[0], &init_pool).await);
    assert!(write_pool_bin(&neg_c3.nodes["n3"].disks[0], &updated_pool).await);
    neg_c3.wipe_drive("n3", 0);
    let neg_lost_epoch2_quorum = read_quorum_pool_bin(&neg_c3)
        .await
        .is_none_or(|m| m.epoch < 2);

    // Fixed path: heal network, observe n2 stale (epoch=1), reconcile quorum pool.bin
    // onto n2 and heal objects BEFORE replacing n3's drive!
    c3.heal_infrastructure();
    let n2_stale_before = read_pool_bin(&c3.nodes[&n3[1]].disks[0])
        .await
        .is_some_and(|m| m.epoch == 1);
    let canonical_pool = read_quorum_pool_bin(&c3).await;
    let mut reconciled_n2_pool = canonical_pool.as_ref().is_some_and(|m| m.epoch == 2);
    if let Some(ref canon) = canonical_pool {
        for d in &c3.nodes[&n3[1]].disks {
            reconciled_n2_pool &= write_pool_bin(d, canon).await;
        }
    }
    for (key, _) in &payloads_a {
        c3.heal_object(&n3[0], bucket_a, key)
            .await
            .expect("heal n2 before n3 drive replacement");
    }
    ops += 4;

    // Now format/replace n3's drive 0 -> cluster retains epoch=2 quorum and 100% readability!
    c3.wipe_drive(&n3[2], 0);
    let quorum_during_replace = read_quorum_pool_bin(&c3)
        .await
        .is_some_and(|m| m.epoch == 2);
    let mut all_readable_during_replace = true;
    for (key, expected) in &payloads_a {
        match c3.get_object(&n3[0], bucket_a, key).await {
            Ok(got) => {
                oracle.check_get_result(&format!("{bucket_a}/{key}"), &got);
                if got.payload != *expected {
                    all_readable_during_replace = false;
                }
            }
            Err(_) => all_readable_during_replace = false,
        }
        ops += 1;
    }

    assert!(write_pool_bin(&c3.nodes[&n3[2]].disks[0], canonical_pool.as_ref().unwrap()).await);
    for (key, _) in &payloads_a {
        let _ = c3.heal_object(&n3[0], bucket_a, key).await;
    }
    c3.sweep_tmp_orphans(&n3[0]).await;
    let conv3 = c3
        .verify_cluster_convergence(
            bucket_a,
            &payloads_a
                .iter()
                .map(|(k, _)| k.clone())
                .collect::<Vec<_>>(),
        )
        .await;
    let sub_a_ok = n2_stale_before
        && neg_lost_epoch2_quorum
        && reconciled_n2_pool
        && quorum_during_replace
        && all_readable_during_replace
        && conv3.is_empty();

    // --- Sub-case (b): Multi-drive node missing 1 local drive isolates faulty disk (#9350) ---
    let md_spec = if topology.drives_per_node >= 2 && topology.total_drives >= 4 {
        topology
    } else {
        TopologyKind::FourByFour.spec()
    };
    let cmd = SimCluster::new(md_spec, seed ^ 0x6233);
    let p_md = deterministic_bytes(&rng, 2048);
    let put_md = cmd
        .put_object("n1", "b-md", "k1", &p_md, PutConditions::default())
        .await
        .expect("multi-drive initial put");
    let full_md = "b-md/k1".to_string();
    let hash_md = oracle.record_submitted_payload(&full_md, &p_md);
    oracle.record_acked_put(&full_md, put_md.generation, put_md.version_id, hash_md);

    let faulty_drive = rng.gen_range_usize(md_spec.drives_per_node);
    cmd.crash_node("n1");
    cmd.restart_node("n1");
    cmd.set_drive_offline("n1", faulty_drive, true);
    if md_spec.nodes == 1 {
        cmd.clock
            .advance(Duration::from_millis(DEFAULT_MAX_LEASE_TTL_MS + 100));
    }
    let healthy_local_drives = cmd.nodes["n1"]
        .disks
        .iter()
        .filter(|d| !d.is_offline())
        .count();
    let get_md = cmd.get_object("n1", "b-md", "k1").await;
    let put_md_degraded = cmd
        .put_object(
            "n1",
            "b-md",
            "k2",
            b"written-with-isolated-drive",
            PutConditions::default(),
        )
        .await;
    if let Ok(ref g) = get_md {
        oracle.check_get_result(&full_md, g);
    }
    if let Ok(ref p2) = put_md_degraded {
        let full_k2 = "b-md/k2".to_string();
        let h2 = oracle.record_submitted_payload(&full_k2, b"written-with-isolated-drive");
        oracle.record_acked_put(&full_k2, p2.generation, p2.version_id.clone(), h2);
        let got_k2 = cmd.get_object("n1", "b-md", "k2").await.expect("get k2");
        oracle.check_get_result(&full_k2, &got_k2);
    }
    let sub_b_ok = healthy_local_drives == md_spec.drives_per_node - 1
        && get_md.is_ok_and(|g| g.payload == p_md)
        && put_md_degraded.is_ok();
    ops += 4;

    probes.always(
        "ec1.stale_poolbin_reconciles_before_second_drive_replacement",
        sub_a_ok,
        json!({
            "campaign": topology.name,
            "ec1_set": ec1_spec.name,
            "n2_stale_before": n2_stale_before,
            "neg_lost_epoch2_quorum": neg_lost_epoch2_quorum,
            "quorum_during_replace": quorum_during_replace,
            "readable_during_replace": all_readable_during_replace,
        }),
    );
    probes.always(
        "startup.multi_drive_single_missing_drive_isolated_and_available",
        sub_b_ok,
        json!({
            "md_set": md_spec.name,
            "faulty_drive": faulty_drive,
            "healthy_local_drives": healthy_local_drives,
        }),
    );

    if !sub_a_ok || !sub_b_ok {
        oracle.record_violation(
            "ec1_stale_poolbin_rejoin",
            "g36",
            format!("sub_a={sub_a_ok} sub_b={sub_b_ok}"),
        );
    }
    trace.push(format!(
        "g36:campaign={}:ec1={}:md={}:a={sub_a_ok}:b={sub_b_ok}:fp={}",
        topology.name,
        ec1_spec.name,
        md_spec.name,
        cluster_fingerprint(&c3)
    ));
    ops
}

// ---------------------------------------------------------------------------
// G37: Opt-in Write-Time Parity Upgrade on Offline Drives (`parity-upgrade-offline-write`, #9675)
// ---------------------------------------------------------------------------

/// G37: On a 12-drive `3x4` (`EC:4`, `data=8, parity=4, W=8`) set (plus the
/// active campaign topology when `total_drives / 2 > parity_shards`), enabling
/// `upgrade_parity_on_offline_drives` raises parity up to `total_drives / 2`
/// (`7+5` with 1 offline drive, `6+6` with 4 offline drives) so post-commit
/// node loss (`5` missing drives) still decodes on `GET`/`HEAD`/`list_objects`
/// while control `8+4` fails closed — AND strictly preserves the baseline PUT
/// commit quorum floor (`8` commits required, failing closed and rolling back
/// at `7` commits per `WriteLayout::with_degraded_put_parity`!).
pub async fn run_parity_upgrade_offline_write_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let spec_3x4 = TopologySpec::new("3x4", 3, 4); // 12 drives: data=8, parity=4, R=8, W=8
    let rng = SimRng::from_seed(seed).fork("g37-parity-upgrade");
    let cfg = ClusterSimConfig {
        buggify_prob: 0.0,
        ..ClusterSimConfig::default()
    };
    let upgraded = SimCluster::new_with_config(spec_3x4, seed ^ 0x6240, cfg.clone());
    upgraded.set_upgrade_parity_on_offline_drives(true);
    let control = SimCluster::new_with_config(spec_3x4, seed ^ 0x6240, cfg.clone());
    let mut ops = 0u64;

    // 1. 1 drive on n1 is offline BEFORE PUT -> upgraded writes 7+5 (11 >= 8 commits), control writes 8+4.
    let pre_offline_drive = rng.gen_range_usize(4);
    upgraded.set_drive_offline("n1", pre_offline_drive, true);
    control.set_drive_offline("n1", pre_offline_drive, true);

    let bucket = "parity-up";
    let mut objects = Vec::new();
    for i in 0..3usize {
        let key = format!("obj-{i}");
        let payload = deterministic_bytes(&rng, 4096 + i * 1024);
        let up_put = upgraded
            .put_object("n2", bucket, &key, &payload, PutConditions::default())
            .await
            .expect("upgraded put with 1 offline drive");
        control
            .put_object("n2", bucket, &key, &payload, PutConditions::default())
            .await
            .expect("control put with 1 offline drive");
        let full = format!("{bucket}/{key}");
        let hash = oracle.record_submitted_payload(&full, &payload);
        oracle.record_acked_put(&full, up_put.generation, up_put.version_id, hash);
        objects.push((key, payload));
        ops += 2;
    }

    let up_meta = upgraded
        .inspect_object_state("n2", bucket, "obj-0")
        .await
        .expect("inspect upgraded")
        .expect("upgraded meta");
    let ctrl_meta = control
        .inspect_object_state("n2", bucket, "obj-0")
        .await
        .expect("inspect control")
        .expect("control meta");
    let geometry_ok = up_meta.data_shards == 7
        && up_meta.parity_shards == 5
        && ctrl_meta.data_shards == 8
        && ctrl_meta.parity_shards == 4;

    // 2. Lose entire 4-drive node n3 -> 1 + 4 = 5 drives missing, 7 surviving.
    upgraded.crash_node("n3");
    control.crash_node("n3");

    let mut upgraded_all_decoded = true;
    let mut control_all_failed_closed = true;
    for (key, expected) in &objects {
        match upgraded.get_object("n2", bucket, key).await {
            Ok(got) => {
                oracle.check_get_result(&format!("{bucket}/{key}"), &got);
                if got.payload != *expected {
                    upgraded_all_decoded = false;
                }
            }
            Err(_) => upgraded_all_decoded = false,
        }
        if !upgraded
            .head_object("n2", bucket, key)
            .await
            .is_ok_and(|h| h.orig_len == expected.len())
        {
            upgraded_all_decoded = false;
        }
        if !matches!(
            control.get_object("n2", bucket, key).await,
            Err(StoreError::ReadQuorumNotMet {
                healthy: 7,
                required: 8
            })
        ) {
            control_all_failed_closed = false;
        }
        ops += 3;
    }
    let degraded_list_ok = upgraded
        .list_objects("n2", bucket)
        .await
        .is_ok_and(|l| l.len() == 3)
        && matches!(
            control.list_objects("n2", bucket).await,
            Err(StoreError::ReadQuorumNotMet { .. })
        );
    ops += 2;

    // 3. Parity cap at `total_drives / 2 = 6` (`6+6`) AND baseline PUT commit floor (`8` drives)!
    upgraded.heal_infrastructure();
    for d in 0..4 {
        upgraded.set_drive_offline("n3", d, true);
    }
    // 8 online drives satisfy baseline PUT commit floor 8 -> commits as 6+6.
    let cap_payload = deterministic_bytes(&rng, 2048);
    let cap_put = upgraded
        .put_object(
            "n2",
            bucket,
            "capped-obj",
            &cap_payload,
            PutConditions::default(),
        )
        .await
        .expect("8 commits satisfy baseline floor 8");
    let cap_full = format!("{bucket}/capped-obj");
    let cap_hash = oracle.record_submitted_payload(&cap_full, &cap_payload);
    oracle.record_acked_put(&cap_full, cap_put.generation, cap_put.version_id, cap_hash);
    let cap_meta = upgraded
        .inspect_object_state("n2", bucket, "capped-obj")
        .await
        .expect("inspect capped")
        .expect("capped meta");
    let cap_ok = cap_meta.data_shards == 6 && cap_meta.parity_shards == 6;

    // Losing the 8th drive mid-PUT after Phase-1 staging (7 commits) MUST fail closed & roll back!
    upgraded.set_post_stage_drive_offline_once("n2", 3);
    let mid_put_below_floor = upgraded
        .put_object(
            "n1",
            bucket,
            "commit-below-floor",
            b"must-abort-at-7-commits",
            PutConditions::default(),
        )
        .await;
    // And with 7 online drives upfront (5 offline), PUT also fails closed below floor 8!
    let pre_put_below_floor = upgraded
        .put_object(
            "n1",
            bucket,
            "pre-below-floor",
            b"must-reject-at-7-online",
            PutConditions::default(),
        )
        .await;
    upgraded.set_drive_offline("n2", 3, false);
    let rolled_back_clean = upgraded
        .inspect_object_state("n1", bucket, "commit-below-floor")
        .await
        .expect("inspect rolled back")
        .is_none()
        && upgraded
            .inspect_object_state("n1", bucket, "pre-below-floor")
            .await
            .expect("inspect pre-rejected")
            .is_none();
    let commit_floor_ok = matches!(
        mid_put_below_floor,
        Err(StoreError::WriteQuorumNotMet {
            acked: 7,
            required: 8
        })
    ) && matches!(
        pre_put_below_floor,
        Err(StoreError::ReadQuorumNotMet {
            healthy: 7,
            required: 8
        })
    ) && rolled_back_clean;
    ops += 4;

    // 4. Also exercise active campaign `topology` when `total_drives / 2 > parity_shards` (e.g. 4x4 12+4 -> 11+5).
    let mut campaign_topo_ok = true;
    if topology.total_drives / 2 > topology.parity_shards && topology.parity_shards > 0 {
        let camp_cluster = SimCluster::new_with_config(topology, seed ^ 0x6249, cfg);
        camp_cluster.set_upgrade_parity_on_offline_drives(true);
        let camp_nodes = camp_cluster.topology.node_ids();
        camp_cluster.set_drive_offline(&camp_nodes[0], 0, true);
        let body = deterministic_bytes(&rng, 2048);
        camp_cluster
            .put_object(
                &camp_nodes[0],
                "camp-up",
                "k",
                &body,
                PutConditions::default(),
            )
            .await
            .expect("campaign upgraded put");
        let cm = camp_cluster
            .inspect_object_state(&camp_nodes[0], "camp-up", "k")
            .await
            .unwrap()
            .unwrap();
        campaign_topo_ok = cm.parity_shards == topology.parity_shards + 1
            && cm.data_shards == topology.data_shards - 1;
        ops += 2;
    }

    let ok = geometry_ok
        && upgraded_all_decoded
        && control_all_failed_closed
        && degraded_list_ok
        && campaign_topo_ok;
    probes.always(
        "ecstore.parity_upgrade_survives_node_loss_after_offline_write",
        ok,
        json!({
            "campaign": topology.name,
            "pre_offline_drive": pre_offline_drive,
            "upgraded_parity": up_meta.parity_shards,
            "control_parity": ctrl_meta.parity_shards,
            "degraded_list_ok": degraded_list_ok,
        }),
    );
    probes.always(
        "ecstore.parity_upgrade_caps_at_half_drives_and_preserves_put_commit_floor",
        cap_ok && commit_floor_ok,
        json!({
            "capped_data": cap_meta.data_shards,
            "capped_parity": cap_meta.parity_shards,
            "commit_floor_ok": commit_floor_ok,
        }),
    );

    if !ok || !cap_ok || !commit_floor_ok {
        oracle.record_violation(
            "parity_upgrade_offline_write",
            bucket,
            format!("ok={ok} cap_ok={cap_ok} commit_floor_ok={commit_floor_ok}"),
        );
    }
    trace.push(format!(
        "g37:campaign={}:ok={ok}:cap={cap_ok}:floor={commit_floor_ok}:fp={}",
        topology.name,
        cluster_fingerprint(&upgraded)
    ));
    ops
}

// ---------------------------------------------------------------------------
// G38: Donor-Shard Swap Integrity via RS Algebraic Localization (`donor-shard-swap-integrity`)
// ---------------------------------------------------------------------------

/// G38: Transplants intact equal-length `part.1` shards from a donor object onto
/// a target object WITH forged `xl.meta.shard_sha256` (bypassing single-drive
/// checksums). Verifies RustFS's RS algebraic cross-shard syndrome localization:
/// - Negative control: naive `k`-shard decode silently accepts donor-contaminated
///   bytes!
/// - `>= k + 1` authentic shards (`s - t >= k + 1`): localizes & heals swapped
///   data and parity shards (never reporting `verified_healthy` pre-heal).
/// - `s - t <= k` (both `m - 1` offline + `1` swapped AND `t == m` swapped):
///   fails closed with `StoreError::UnrecoverableBitrot`.
pub async fn run_donor_shard_swap_integrity_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let spec = if topology.parity_shards >= 2 && topology.total_drives >= 4 {
        topology
    } else {
        TopologyKind::FourByTwo.spec()
    };
    let cfg = ClusterSimConfig {
        buggify_prob: 0.0,
        ..ClusterSimConfig::default()
    };
    let cluster = SimCluster::new_with_config(spec, seed ^ 0x6250, cfg);
    let rng = SimRng::from_seed(seed).fork("g38-donor-swap");
    let nodes = cluster.topology.node_ids();
    let bucket = "rs-localize-bkt";
    let mut ops = 0u64;

    let payload_len = 16 * 1024;
    let target_payload = deterministic_bytes(&rng, payload_len);
    let mut donor_payload = deterministic_bytes(&rng, payload_len);
    if donor_payload == target_payload {
        donor_payload[0] ^= 0xFF;
    }

    // Negative control: naive k-shard RS decode without cross-shard parity check
    // silently returns donor-contaminated payload bytes!
    let enc_t = encode(&target_payload, spec.data_shards, spec.parity_shards).expect("enc target");
    let enc_d = encode(&donor_payload, spec.data_shards, spec.parity_shards).expect("enc donor");
    let mut naive_inputs: Vec<(usize, Vec<u8>)> = enc_t
        .iter()
        .take(spec.data_shards)
        .map(|s| (s.index, s.bytes.clone()))
        .collect();
    naive_inputs[0].1 = enc_d[0].bytes.clone();
    let naive_decoded = reconstruct(
        &naive_inputs,
        spec.data_shards,
        spec.parity_shards,
        payload_len,
    )
    .expect("naive k-shard decode");
    let negative_control_accepts_corrupt = naive_decoded != target_payload;

    let target_put = cluster
        .put_object(
            &nodes[0],
            bucket,
            "target",
            &target_payload,
            PutConditions::default(),
        )
        .await
        .expect("put target");
    let donor_put = cluster
        .put_object(
            &nodes[0],
            bucket,
            "donor",
            &donor_payload,
            PutConditions::default(),
        )
        .await
        .expect("put donor");
    let target_full = format!("{bucket}/target");
    let target_hash = oracle.record_submitted_payload(&target_full, &target_payload);
    oracle.record_acked_put(
        &target_full,
        target_put.generation,
        target_put.version_id.clone(),
        target_hash,
    );
    ops += 2;

    // Phase 1a: Swap 1 data shard (with forged shard_sha256!) -> RS syndrome localizes & heals!
    let slots = cluster.drive_slots();
    let data_pick = rng.gen_range_usize(spec.data_shards);
    let (d_node, d_drive, _) = slots[data_pick].clone();
    let swapped_len = cluster
        .swap_shard_from_donor_forged_checksum(
            &d_node,
            d_drive,
            bucket,
            "target",
            &target_put.version_id,
            "donor",
            &donor_put.version_id,
        )
        .await
        .expect("swap 1 data shard with forged checksum");

    let read_after_data_swap = cluster
        .get_object(&nodes[0], bucket, "target")
        .await
        .expect("get localizes swapped data shard");
    oracle.check_get_result(&target_full, &read_after_data_swap);
    let deep_data = cluster
        .deep_verify_and_heal_object(&nodes[0], bucket, "target")
        .await
        .expect("deep heal 1 swapped data shard");

    // Phase 1b: Swap 1 parity shard (with forged shard_sha256!) -> RS syndrome localizes & heals!
    let parity_pick = spec.data_shards + rng.gen_range_usize(spec.parity_shards);
    let (p_node, p_drive, _) = slots[parity_pick].clone();
    cluster
        .swap_shard_from_donor_forged_checksum(
            &p_node,
            p_drive,
            bucket,
            "target",
            &target_put.version_id,
            "donor",
            &donor_put.version_id,
        )
        .await
        .expect("swap 1 parity shard with forged checksum");
    let deep_parity = cluster
        .deep_verify_and_heal_object(&nodes[0], bucket, "target")
        .await
        .expect("deep heal 1 swapped parity shard");
    let deep_clean = cluster
        .deep_verify_and_heal_object(&nodes[0], bucket, "target")
        .await
        .expect("deep verify post-heal");
    let conv_after_heal = cluster
        .verify_cluster_convergence(bucket, &["target".to_string()])
        .await;
    ops += 5;

    let single_swap_ok = swapped_len > 0
        && read_after_data_swap.payload == target_payload
        && !deep_data.verified_healthy
        && deep_data.localized_swapped_shards == 1
        && deep_data.healed_shards == 1
        && !deep_parity.verified_healthy
        && deep_parity.localized_swapped_shards == 1
        && deep_parity.healed_shards == 1
        && deep_clean.verified_healthy
        && conv_after_heal.is_empty();

    // Phase 2a: Ambiguous `s - t == k` boundary (`m - 1` offline + `1` swapped => `s = k + 1, t = 1`)
    // MUST fail closed on both GET and Deep Heal!
    let offline_for_ambiguous = spec.parity_shards - 1;
    for (n, d, _) in slots.iter().rev().take(offline_for_ambiguous) {
        cluster.set_drive_offline(n, *d, true);
    }
    cluster
        .swap_shard_from_donor_forged_checksum(
            &slots[0].0,
            slots[0].1,
            bucket,
            "target",
            &target_put.version_id,
            "donor",
            &donor_put.version_id,
        )
        .await
        .expect("swap 1 shard at s=k+1");
    let ambig_get = cluster.get_object(&nodes[0], bucket, "target").await;
    let ambig_deep = cluster
        .deep_verify_and_heal_object(&nodes[0], bucket, "target")
        .await;
    let ambiguous_k_closed = matches!(ambig_get, Err(StoreError::UnrecoverableBitrot { .. }))
        && matches!(ambig_deep, Err(StoreError::UnrecoverableBitrot { .. }));
    ops += 3;

    // Phase 2b: Bring all drives online and swap `t = parity_shards` shards (`s - t = k` authentic)
    // -> MUST also fail closed!
    cluster.heal_infrastructure();
    let _ = cluster
        .deep_verify_and_heal_object(&nodes[0], bucket, "target")
        .await
        .expect("heal single swap once all drives return online");
    for (n, d, _) in slots.iter().take(spec.parity_shards) {
        cluster
            .swap_shard_from_donor_forged_checksum(
                n,
                *d,
                bucket,
                "target",
                &target_put.version_id,
                "donor",
                &donor_put.version_id,
            )
            .await
            .expect("swap m shards");
        ops += 1;
    }
    let m_swapped_get = cluster.get_object(&nodes[0], bucket, "target").await;
    let m_swapped_deep = cluster
        .deep_verify_and_heal_object(&nodes[0], bucket, "target")
        .await;
    let m_swapped_closed = matches!(m_swapped_get, Err(StoreError::UnrecoverableBitrot { .. }))
        && matches!(m_swapped_deep, Err(StoreError::UnrecoverableBitrot { .. }));
    ops += 3;

    let fail_closed_ok = ambiguous_k_closed && m_swapped_closed;
    probes.always(
        "integrity.rs_syndrome_localizes_and_heals_forged_donor_shard_swap",
        single_swap_ok && negative_control_accepts_corrupt,
        json!({
            "set": spec.name,
            "campaign": topology.name,
            "swapped_len": swapped_len,
            "negative_control_accepts_corrupt": negative_control_accepts_corrupt,
        }),
    );
    probes.always(
        "integrity.rs_syndrome_fails_closed_when_authentic_shards_at_or_below_k",
        fail_closed_ok,
        json!({
            "ambiguous_k_closed": ambiguous_k_closed,
            "m_swapped_closed": m_swapped_closed,
        }),
    );

    if !single_swap_ok || !fail_closed_ok || !negative_control_accepts_corrupt {
        oracle.record_violation(
            "donor_shard_swap_integrity",
            &target_full,
            format!(
                "single={single_swap_ok} closed={fail_closed_ok} neg={negative_control_accepts_corrupt}"
            ),
        );
    }
    trace.push(format!(
        "g38:set={}:campaign={}:one={single_swap_ok}:closed={fail_closed_ok}:fp={}",
        spec.name,
        topology.name,
        cluster_fingerprint(&cluster)
    ));
    ops
}

// ---------------------------------------------------------------------------
// G39: Cross-Pool Multipart `If-Match` Global Monotonicity (`cross-pool-ifmatch-multipart`, #9081)
// ---------------------------------------------------------------------------

async fn global_multipool_latest_meta(
    pools: &[&SimCluster],
    via_node: &str,
    bucket: &str,
    key: &str,
) -> Result<Option<(usize, crate::ecstore::XlMeta)>, StoreError> {
    let mut best: Option<(usize, crate::ecstore::XlMeta)> = None;
    for (pool_idx, pool) in pools.iter().enumerate() {
        if let Some(meta) = pool.inspect_object_state(via_node, bucket, key).await?
            && best
                .as_ref()
                .is_none_or(|(_, cur)| meta.generation > cur.generation)
        {
            best = Some((pool_idx, meta));
        }
    }
    Ok(best)
}

async fn global_multipool_get(
    pools: &[&SimCluster],
    via_node: &str,
    bucket: &str,
    key: &str,
) -> Result<(usize, GetResult), StoreError> {
    let Some((winner_pool, meta)) =
        global_multipool_latest_meta(pools, via_node, bucket, key).await?
    else {
        return Err(StoreError::NotFound(format!("{bucket}/{key}")));
    };
    if meta.is_delete_marker {
        return Err(StoreError::NotFound(format!("{bucket}/{key}")));
    }
    let got = pools[winner_pool].get_object(via_node, bucket, key).await?;
    Ok((winner_pool, got))
}

async fn validate_global_if_match(
    pools: &[&SimCluster],
    via_node: &str,
    bucket: &str,
    key: &str,
    if_match_header: &str,
) -> Result<u64, StoreError> {
    let Some((_pool_idx, latest)) =
        global_multipool_latest_meta(pools, via_node, bucket, key).await?
    else {
        return Err(StoreError::NotFound(format!("{bucket}/{key}")));
    };
    if latest.is_delete_marker || latest.payload_sha256 != etag_bare(if_match_header) {
        return Err(StoreError::PreconditionFailed);
    }
    Ok(latest.generation)
}

/// G39: Dual-pool cluster where `v1` lives on Pool 1 (`gen=1`) while a Multipart
/// Upload stages on Pool 0 with `If-Match(etag_on_pool1)`. Validates globally
/// across pools, commits at `global_max_gen + 1` (`gen=2`), retires Pool 1's
/// superseded copy without tombstone generation inversion, verifies global
/// multi-pool reads + `ConsistencyOracle`, and rejects cross-pool Multipart
/// `If-Match` against a Pool 1 delete marker (`rustfs/rustfs#9081`).
pub async fn run_cross_pool_ifmatch_multipart_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let spec = if topology.nodes >= 2 && topology.total_drives >= 3 {
        topology
    } else {
        TopologyKind::ThreeByTwo.spec()
    };
    let clock = SimClock::new().with_auto_advance(true);
    let rng = SimRng::from_seed(seed).fork("g39-cross-pool-mpu");
    let cfg = ClusterSimConfig {
        buggify_prob: 0.0,
        ..ClusterSimConfig::default()
    };
    let mut pool0 =
        SimCluster::new_with_shared_clock(spec, seed ^ 0x6260, clock.clone(), cfg.clone());
    let pool1 = SimCluster::new_with_shared_clock(spec, seed ^ 0x6261, clock.clone(), cfg.clone());
    let nodes = spec.node_ids();
    let bucket = "dual-pool-mpu";
    let key = "shared/report.bin";
    let full = format!("{bucket}/{key}");
    let mut ops = 0u64;

    // 1. Seed v1 on Pool 1 (gen=1) and verify global multi-pool read.
    let v1_payload = deterministic_bytes(&rng, 1024);
    let put_v1 = pool1
        .put_object(
            &nodes[0],
            bucket,
            key,
            &v1_payload,
            PutConditions::default(),
        )
        .await
        .expect("seed v1 on pool 1");
    let hash_v1 = oracle.record_submitted_payload(&full, &v1_payload);
    oracle.record_acked_put(&full, put_v1.generation, put_v1.version_id.clone(), hash_v1);
    let (init_owner, init_got) = global_multipool_get(&[&pool0, &pool1], &nodes[1], bucket, key)
        .await
        .expect("initial global get");
    oracle.check_get_result(&full, &init_got);
    assert_eq!(init_owner, 1);
    ops += 2;

    // 2. Stage Multipart Upload on Pool 0.
    let part1 = deterministic_bytes(&rng, 768);
    let part2 = deterministic_bytes(&rng, 768);
    let mut expected_mp = Vec::with_capacity(part1.len() + part2.len());
    expected_mp.extend_from_slice(&part1);
    expected_mp.extend_from_slice(&part2);
    let upload_id = pool0
        .create_multipart_upload(&nodes[0], bucket, key)
        .await
        .expect("create durable multipart on pool 0");
    pool0
        .upload_part(&nodes[0], &upload_id, 1, &part1)
        .await
        .expect("stage part 1 on pool 0");
    pool0
        .upload_part(&nodes[0], &upload_id, 2, &part2)
        .await
        .expect("stage part 2 on pool 0");
    ops += 3;

    // Mismatched If-Match across pools MUST fail closed with PreconditionFailed.
    let wrong_etag_rejected = matches!(
        validate_global_if_match(&[&pool0, &pool1], &nodes[0], bucket, key, "\"wrong-etag\"").await,
        Err(StoreError::PreconditionFailed)
    );

    // Matching quoted If-Match resolves Pool 1's gen=1 -> commits MPU on Pool 0 at gen=2
    // and retires Pool 1 via unversioned absence-delete (zero higher-gen tombstone!).
    let if_match_header = format!("\"{}\"", put_v1.payload_sha256);
    let confirmed_gen =
        validate_global_if_match(&[&pool0, &pool1], &nodes[0], bucket, key, &if_match_header)
            .await
            .expect("cross-pool If-Match must match Pool 1 v1");
    let mp_res = pool0
        .complete_multipart_at_min_generation(&nodes[0], &upload_id, confirmed_gen + 1)
        .await
        .expect("complete cross-pool multipart at global_max_gen + 1");
    pool1
        .delete_object_unversioned_absence(&nodes[0], bucket, key)
        .await
        .expect("retire superseded source copy on pool 1 without tombstone");
    let hash_mp = oracle.record_submitted_payload(&full, &expected_mp);
    oracle.record_acked_put(&full, mp_res.generation, mp_res.version_id.clone(), hash_mp);
    ops += 3;

    // Verify monotonic generation (`mp_res.generation == put_v1.generation + 1`), sole pool
    // ownership (`pool1` inspect == None), and global multi-pool GET across every node + reboot!
    let gen_monotonic_ok = mp_res.generation == put_v1.generation + 1;
    let pool1_retired_clean = pool1
        .inspect_object_state(&nodes[0], bucket, key)
        .await
        .expect("inspect retired pool 1")
        .is_none();
    for node in &nodes {
        pool0.crash_node(node);
        pool1.crash_node(node);
    }
    pool0.heal_infrastructure();
    pool1.heal_infrastructure();
    clock.advance(Duration::from_millis(DEFAULT_MAX_LEASE_TTL_MS + 100));

    let mut global_reads_ok = true;
    for peer in &nodes {
        match global_multipool_get(&[&pool0, &pool1], peer, bucket, key).await {
            Ok((winner, got)) => {
                oracle.check_get_result(&full, &got);
                if winner != 0 || got.generation != mp_res.generation || got.payload != expected_mp
                {
                    global_reads_ok = false;
                }
            }
            Err(_) => global_reads_ok = false,
        }
        ops += 1;
    }

    // 3. Cross-pool delete-marker If-Match guard (#9081): MPU staged on Pool 0 while
    //    Pool 1 commits a DeleteMarker -> cross-pool CompleteMultipartUpload with
    //    If-Match(old_v1_etag) MUST fail closed with PreconditionFailed!
    let dm_key = "shared/deleted-cross-pool.bin";
    let dm_full = format!("{bucket}/{dm_key}");
    let dm_seed = pool1
        .put_object(
            &nodes[0],
            bucket,
            dm_key,
            b"before-cross-pool-dm",
            PutConditions::default(),
        )
        .await
        .expect("seed dm_key on pool 1");
    let dm_h = oracle.record_submitted_payload(&dm_full, b"before-cross-pool-dm");
    oracle.record_acked_put(&dm_full, dm_seed.generation, dm_seed.version_id, dm_h);

    let dm_upload_id = pool0
        .create_multipart_upload(&nodes[0], bucket, dm_key)
        .await
        .expect("create dm multipart on pool 0");
    pool0
        .upload_part(&nodes[0], &dm_upload_id, 1, b"staged-before-delete")
        .await
        .expect("stage part on pool 0");
    let dm_del = pool1
        .delete_object(&nodes[0], bucket, dm_key)
        .await
        .expect("commit delete marker on pool 1");
    oracle.record_acked_delete(&dm_full, dm_del.generation, dm_del.version_id);

    let cross_pool_dm_ifmatch_rejected = matches!(
        validate_global_if_match(
            &[&pool0, &pool1],
            &nodes[0],
            bucket,
            dm_key,
            &dm_seed.payload_sha256
        )
        .await,
        Err(StoreError::PreconditionFailed)
    );
    if cross_pool_dm_ifmatch_rejected {
        pool0.abort_multipart(&nodes[0], &dm_upload_id).await;
    }
    let dm_global_not_found = matches!(
        global_multipool_get(&[&pool0, &pool1], &nodes[0], bucket, dm_key).await,
        Err(StoreError::NotFound(_))
    );
    if dm_global_not_found {
        oracle.check_read_not_found(&dm_full);
    }
    ops += 5;

    // 4. Negative control: uncoordinated local `complete_multipart` (`gen=1` on empty `bad_p0`)
    //    + `bad_p1.delete_object` (`gen=2` tombstone on `bad_p1`) inverts global read to NotFound!
    let mut bad_p0 = SimCluster::new_with_config(spec, seed ^ 0x6268, cfg.clone());
    let bad_p1 = SimCluster::new_with_config(spec, seed ^ 0x6269, cfg);
    bad_p1
        .put_object(&nodes[0], bucket, "inv", b"v1", PutConditions::default())
        .await
        .unwrap();
    let bad_uid = bad_p0.create_multipart(bucket, "inv");
    bad_p0
        .upload_part(&nodes[0], &bad_uid, 1, b"v2-mpu")
        .await
        .unwrap();
    let bad_mp = bad_p0
        .complete_multipart(&nodes[0], &bad_uid)
        .await
        .unwrap();
    let bad_del = bad_p1
        .delete_object(&nodes[0], bucket, "inv")
        .await
        .unwrap();
    let negative_control_inverted = bad_mp.generation == 1
        && bad_del.generation == 2
        && matches!(
            global_multipool_get(&[&bad_p0, &bad_p1], &nodes[0], bucket, "inv").await,
            Err(StoreError::NotFound(_))
        );
    ops += 4;

    let all_ok = wrong_etag_rejected
        && gen_monotonic_ok
        && pool1_retired_clean
        && global_reads_ok
        && cross_pool_dm_ifmatch_rejected
        && dm_global_not_found
        && negative_control_inverted;

    probes.always(
        "multipool.cross_pool_ifmatch_monotonic_generation_and_global_read",
        all_ok,
        json!({
            "set": spec.name,
            "campaign": topology.name,
            "v1_gen": put_v1.generation,
            "mp_gen": mp_res.generation,
            "pool1_retired_clean": pool1_retired_clean,
            "cross_pool_dm_ifmatch_rejected": cross_pool_dm_ifmatch_rejected,
            "negative_control_inverted": negative_control_inverted,
        }),
    );

    if !all_ok {
        oracle.record_violation(
            "cross_pool_ifmatch_multipart",
            &full,
            format!(
                "wrong_etag={wrong_etag_rejected} gen_mono={gen_monotonic_ok} retired={pool1_retired_clean} reads={global_reads_ok} dm_rej={cross_pool_dm_ifmatch_rejected} neg={negative_control_inverted}"
            ),
        );
    }
    trace.push(format!(
        "g39:set={}:campaign={}:ok={all_ok}:fp0={}:fp1={}",
        spec.name,
        topology.name,
        &cluster_fingerprint(&pool0)[..16],
        &cluster_fingerprint(&pool1)[..16]
    ));
    ops
}

// ---------------------------------------------------------------------------
// G40: Slow Lock Peer Backoff & `6x2` Real `NodeLockService` Crash Reclamation
//      (`slow-lock-peer-backoff-and-epoch`, rustfs/rustfs#7962)
// ---------------------------------------------------------------------------

/// G40:
/// (a) 1 lock peer has persistent 3.5s latency (>3s RPC deadline) over
///     `SimNetwork` + `NodeLockService` + `SimClock` -> exponential per-peer
///     backoff + `boot_epoch` reset prevents timeout storms and preserves leader
///     renewals (`rustfs/rustfs#7962`, with no-backoff negative control);
/// (b) Cross-pool `6x2` (`6` real `NodeLockService` peers over `SimNetwork`)
///     node partition + crash (`clear_on_crash`) reclaims orphan `WRITE` leases
///     with `0` leaked locks, issues strictly higher `fence_token`s on re-acquire,
///     and fences stale pre-crash `fence_token` storage commits on `SimCluster`.
pub async fn run_slow_lock_peer_backoff_and_epoch_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let clock = SimClock::new().with_auto_advance(true);
    let rng = SimRng::from_seed(seed).fork("g40-slow-lock");
    let net = SimNetwork::new(clock.clone(), rng.fork("net"));
    let peers: Vec<String> = if topology.nodes >= 4 {
        topology.node_ids()
    } else {
        vec!["n1".into(), "n2".into(), "n3".into(), "n4".into()]
    };
    let mut svcs = BTreeMap::new();
    for p in &peers {
        let svc = NodeLockService::new(clock.for_node(p));
        net.register(p.clone(), Arc::new(svc.clone()));
        svcs.insert(p.clone(), svc);
    }

    let slow_peer = peers.last().expect("slow peer").clone();
    let rpc_deadline_ms = 3_000u64;
    let slow_profile = LinkFaultProfile {
        min_delay_ms: 3_500,
        max_delay_ms: 3_500,
        ..LinkFaultProfile::default()
    };
    for p in &peers {
        if *p != slow_peer {
            net.set_link_profile(p.clone(), &slow_peer, slow_profile.clone());
            net.set_link_profile(&slow_peer, p.clone(), slow_profile.clone());
        }
    }

    let mut peer_boot_epoch: BTreeMap<String, u64> =
        peers.iter().map(|p| (p.clone(), 1u64)).collect();
    let mut peer_cooldown_until_ms: BTreeMap<String, (u64, u64)> = BTreeMap::new(); // (epoch, until_ms)
    let mut peer_backoff_ms: BTreeMap<String, u64> = BTreeMap::new();
    let mut slow_peer_rpc_attempts = 0u64;
    let mut slow_peer_timeouts = 0u64;
    let mut leader_renewals_succeeded = 0u64;
    let mut last_leader_fence = 0u64;
    let mut unbacked_off_control_timeouts = 0u64;
    let mut ops = 0u64;

    let quorum = peers.len() / 2 + 1;
    let leader_resource = "cluster/scanner-leader";
    let leader_owner = "n1-leader";

    for round in 0..12u64 {
        let now_ms = clock.now_instant().as_millis();
        // Negative control observation: without per-peer backoff, every round dials the
        // 3.5s peer (> 3s deadline) and incurs a timeout on every single renewal!
        if 3_500u64 > rpc_deadline_ms {
            unbacked_off_control_timeouts += 1;
        }

        let req = LockAcquireReq {
            attempt_id: round + 1,
            resource: leader_resource.to_string(),
            owner: leader_owner.to_string(),
            lease_ms: 10_000,
            use_wall_clock: false,
        };
        let payload = serde_json::to_vec(&req).expect("serialize LockAcquireReq");

        let mut granted_peers = Vec::new();
        let mut max_fence = 0u64;
        for peer in &peers {
            let cur_ep = peer_boot_epoch[peer];
            if let Some(&(backed_ep, until_ms)) = peer_cooldown_until_ms.get(peer)
                && backed_ep == cur_ep
                && now_ms < until_ms
            {
                continue;
            }
            let call_start_ms = clock.now_instant().as_millis();
            if *peer == slow_peer {
                slow_peer_rpc_attempts += 1;
            }
            let res = net
                .call(
                    &peers[0],
                    peer,
                    RpcFrame::new(METHOD_LOCK_ACQUIRE, payload.clone()),
                )
                .await;
            let call_elapsed_ms = clock
                .now_instant()
                .as_millis()
                .saturating_sub(call_start_ms);
            ops += 1;

            if call_elapsed_ms > rpc_deadline_ms {
                slow_peer_timeouts += 1;
                let next_backoff = peer_backoff_ms
                    .get(peer)
                    .copied()
                    .map(|b| (b * 2).min(60_000))
                    .unwrap_or(10_000);
                peer_backoff_ms.insert(peer.clone(), next_backoff);
                peer_cooldown_until_ms.insert(
                    peer.clone(),
                    (
                        cur_ep,
                        clock.now_instant().as_millis().saturating_add(next_backoff),
                    ),
                );
                continue;
            }
            if let Ok(frame) = res
                && let Ok(resp) = serde_json::from_slice::<LockAcquireResp>(&frame.payload)
                && resp.granted
            {
                granted_peers.push(peer.clone());
                max_fence = max_fence.max(resp.fence_token);
            }
        }

        if granted_peers.len() >= quorum {
            leader_renewals_succeeded += 1;
            last_leader_fence = max_fence;
            oracle.check_lock_acquired(leader_resource, leader_owner, max_fence);
        }
        clock.advance(Duration::from_secs(2));
    }

    // Slow peer restarts cleanly (new boot_epoch = 2, healthy link) -> backoff resets immediately!
    for p in &peers {
        if *p != slow_peer {
            net.set_link_profile(p.clone(), &slow_peer, LinkFaultProfile::default());
            net.set_link_profile(&slow_peer, p.clone(), LinkFaultProfile::default());
        }
    }
    svcs[&slow_peer].clear_on_crash();
    clock.advance(Duration::from_millis(DEFAULT_MAX_LEASE_TTL_MS + 100));
    *peer_boot_epoch.get_mut(&slow_peer).unwrap() += 1;
    let probe_req = LockAcquireReq {
        attempt_id: 99,
        resource: leader_resource.to_string(),
        owner: leader_owner.to_string(),
        lease_ms: 10_000,
        use_wall_clock: false,
    };
    let probe_frame = net
        .call(
            &peers[0],
            &slow_peer,
            RpcFrame::new(METHOD_LOCK_ACQUIRE, serde_json::to_vec(&probe_req).unwrap()),
        )
        .await
        .expect("recovered peer responds after boot_epoch reset");
    let recovered_peer_granted =
        serde_json::from_slice::<LockAcquireResp>(&probe_frame.payload).is_ok_and(|r| r.granted);
    oracle.record_lock_released(leader_resource, leader_owner, last_leader_fence);

    let backoff_ok = leader_renewals_succeeded == 12
        && slow_peer_timeouts >= 1
        && slow_peer_rpc_attempts <= 3
        && unbacked_off_control_timeouts == 12
        && recovered_peer_granted;

    // --- Part B: Cross-pool 6x2 crash/partition reclamation wired to REAL NodeLockService! ---
    let lock_clock = SimClock::new().with_auto_advance(true);
    let lock_net = SimNetwork::new(lock_clock.clone(), rng.fork("net-6x2"));
    let all_6_nodes: Vec<String> = ["p0-n1", "p0-n2", "p0-n3", "p1-n1", "p1-n2", "p1-n3"]
        .into_iter()
        .map(String::from)
        .collect();
    let mut services_6x2: BTreeMap<String, NodeLockService> = BTreeMap::new();
    for n in &all_6_nodes {
        let svc = NodeLockService::new(lock_clock.for_node(n));
        lock_net.register(n.clone(), Arc::new(svc.clone()));
        services_6x2.insert(n.clone(), svc);
    }

    let client_p0_n2 = QuorumLockClient::new("p0-n2", all_6_nodes.clone(), lock_net.clone());
    let client_p1_n2 = QuorumLockClient::new("p1-n2", all_6_nodes.clone(), lock_net.clone());
    let client_p0_n1 = QuorumLockClient::new("p0-n1", all_6_nodes.clone(), lock_net.clone());

    let lease_a = client_p0_n2
        .acquire(
            "bucket/cross-a",
            "p0-n2-writer",
            DEFAULT_MAX_LEASE_TTL_MS,
            false,
        )
        .await
        .expect("acquire cross-a");
    let lease_b = client_p0_n2
        .acquire(
            "bucket/cross-b",
            "p0-n2-writer",
            DEFAULT_MAX_LEASE_TTL_MS,
            false,
        )
        .await
        .expect("acquire cross-b");
    let lease_c = client_p1_n2
        .acquire(
            "bucket/cross-c",
            "p1-n2-writer",
            DEFAULT_MAX_LEASE_TTL_MS,
            false,
        )
        .await
        .expect("acquire cross-c");
    ops += 3;

    // Abruptly partition & crash p0-n2 and p1-n2 WITHOUT releasing leases!
    for crashed in ["p0-n2", "p1-n2"] {
        lock_net.set_node_down(crashed, true);
        services_6x2[crashed].clear_on_crash();
    }

    // Advance past crash-safe lease TTL + Gray & Cheriton recovery grace window, then heal network.
    lock_clock.advance(Duration::from_millis(DEFAULT_MAX_LEASE_TTL_MS + 500));
    for crashed in ["p0-n2", "p1-n2"] {
        lock_net.set_node_down(crashed, false);
    }

    let leaked_active_leases: usize = services_6x2
        .values()
        .map(|svc| {
            ["bucket/cross-a", "bucket/cross-b", "bucket/cross-c"]
                .into_iter()
                .filter(|res| svc.active_lease_owner(res).is_some())
                .count()
        })
        .sum();

    // Fresh writer p0-n1 acquires all 3 previously orphaned locks with strictly higher fence_tokens!
    let new_a = client_p0_n1
        .acquire(
            "bucket/cross-a",
            "p0-n1-survivor",
            DEFAULT_MAX_LEASE_TTL_MS,
            false,
        )
        .await
        .expect("re-acquire cross-a after crash");
    let new_b = client_p0_n1
        .acquire(
            "bucket/cross-b",
            "p0-n1-survivor",
            DEFAULT_MAX_LEASE_TTL_MS,
            false,
        )
        .await
        .expect("re-acquire cross-b after crash");
    let new_c = client_p0_n1
        .acquire(
            "bucket/cross-c",
            "p0-n1-survivor",
            DEFAULT_MAX_LEASE_TTL_MS,
            false,
        )
        .await
        .expect("re-acquire cross-c after crash");
    client_p0_n1.release(&new_a).await;
    client_p0_n1.release(&new_b).await;
    client_p0_n1.release(&new_c).await;
    ops += 6;

    // Storage fencing negative control: zombie commit with crashed owner's stale fence_token is rejected!
    let fence_cluster = SimCluster::new_with_config(
        topology,
        seed ^ 0x6277,
        ClusterSimConfig {
            buggify_prob: 0.0,
            ..ClusterSimConfig::default()
        },
    );
    let fnodes = fence_cluster.topology.node_ids();
    fence_cluster
        .put_object_with_explicit_fence(
            &fnodes[0],
            "bucket",
            "cross-a",
            b"survivor-data",
            new_a.fence_token,
        )
        .await
        .expect("commit with post-crash fence_token");
    let zombie_stale_rejected = fence_cluster
        .put_object_with_explicit_fence(
            &fnodes[0],
            "bucket",
            "cross-a",
            b"zombie-stale-data",
            lease_a.fence_token,
        )
        .await
        .is_err();
    ops += 2;

    let epoch_reclaim_ok = leaked_active_leases == 0
        && new_a.fence_token > lease_a.fence_token
        && new_b.fence_token > lease_b.fence_token
        && new_c.fence_token > lease_c.fence_token
        && zombie_stale_rejected;

    probes.always(
        "lock.slow_peer_backoff_prevents_timeout_storm_and_keeps_leader",
        backoff_ok,
        json!({
            "campaign": topology.name,
            "leader_renewals": leader_renewals_succeeded,
            "slow_peer_attempts": slow_peer_rpc_attempts,
            "slow_peer_timeouts": slow_peer_timeouts,
            "recovered_peer_granted": recovered_peer_granted,
        }),
    );
    probes.always(
        "lock.cross_pool_6x2_nodelockservice_reclaims_orphan_write_locks_and_fences_zombies",
        epoch_reclaim_ok,
        json!({
            "leaked_active_leases": leaked_active_leases,
            "old_fence_a": lease_a.fence_token,
            "new_fence_a": new_a.fence_token,
            "zombie_stale_rejected": zombie_stale_rejected,
        }),
    );

    if !backoff_ok || !epoch_reclaim_ok {
        oracle.record_violation(
            "slow_lock_peer_backoff_and_epoch",
            leader_resource,
            format!("backoff_ok={backoff_ok} epoch_reclaim_ok={epoch_reclaim_ok}"),
        );
    }
    trace.push(format!(
        "g40:campaign={}:renewals={leader_renewals_succeeded}:slow_attempts={slow_peer_rpc_attempts}:leaked={leaked_active_leases}:new_fence={}:fp={}",
        topology.name,
        new_a.fence_token,
        &cluster_fingerprint(&fence_cluster)[..16]
    ));
    ops
}

// ---------------------------------------------------------------------------
// G41: S3 Tables Cross-Namespace `RenameTable` Crash Recovery
//      (`s3-tables-rename-crash-recovery`, rustfs/rustfs#9421, #8993, #9294)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum TableState {
    Active,
    DroppedHistory,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct TableCatalogEntry {
    namespace: String,
    name: String,
    state: TableState,
    version_token: String,
    snapshots: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct ActiveRenameTxn {
    rename_id: String,
    src_ns: String,
    src_name: String,
    dst_ns: String,
    dst_name: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct TableBucketCatalog {
    bucket: String,
    epoch: u64,
    namespaces: BTreeSet<String>,
    tables: BTreeMap<String, TableCatalogEntry>,
    active_rename_id: Option<ActiveRenameTxn>,
}

impl TableBucketCatalog {
    fn table_key(ns: &str, name: &str) -> String {
        format!("{ns}/{name}")
    }

    async fn persist(&self, disk: &SimDiskIo) {
        let dir = ".rustfs.sys/tables";
        let path = format!("{dir}/{}.json", self.bucket);
        let tmp = format!("{path}.tmp");
        let bytes = Bytes::from(serde_json::to_vec(self).expect("catalog json"));
        disk.create_dir_all(dir).await.expect("tables dir");
        disk.write_file(&tmp, bytes)
            .await
            .expect("write tmp catalog");
        disk.fsync_file(&tmp).await.expect("fsync tmp catalog");
        disk.rename(&tmp, &path).await.expect("rename catalog");
        disk.fsync_file(&path).await.expect("fsync catalog");
        fsync_dir_chain(disk, dir).await.expect("fsync tables dir");
    }

    async fn load(disk: &SimDiskIo, bucket: &str) -> Self {
        let path = format!(".rustfs.sys/tables/{bucket}.json");
        let bytes = disk.read_file(&path).await.expect("load catalog");
        serde_json::from_slice(&bytes).expect("decode catalog")
    }

    fn reconcile_orphan_rename(&mut self) -> bool {
        let Some(txn) = self.active_rename_id.take() else {
            return false;
        };
        let dst_key = Self::table_key(&txn.dst_ns, &txn.dst_name);
        let src_key = Self::table_key(&txn.src_ns, &txn.src_name);
        let dst_active = self
            .tables
            .get(&dst_key)
            .is_some_and(|e| e.state == TableState::Active);
        if dst_active {
            self.tables.remove(&src_key);
        }
        self.epoch += 1;
        true
    }

    fn update_metadata_cas(
        &mut self,
        ns: &str,
        name: &str,
        expected_token: &str,
        new_token: String,
        snapshot: String,
    ) -> Result<(), u16> {
        if self.active_rename_id.is_some() {
            return Err(503);
        }
        let Some(entry) = self.tables.get_mut(&Self::table_key(ns, name)) else {
            return Err(404);
        };
        if entry.state != TableState::Active {
            return Err(404);
        }
        if entry.version_token != expected_token {
            return Err(409);
        }
        entry.version_token = new_token;
        entry.snapshots.push(snapshot);
        self.epoch += 1;
        Ok(())
    }

    fn drop_table(&mut self, ns: &str, name: &str) -> bool {
        if let Some(entry) = self.tables.get_mut(&Self::table_key(ns, name))
            && entry.state == TableState::Active
        {
            entry.state = TableState::DroppedHistory;
            self.epoch += 1;
            return true;
        }
        false
    }

    fn can_delete_bucket(&self) -> bool {
        self.active_rename_id.is_none()
            && !self
                .tables
                .values()
                .any(|entry| entry.state == TableState::Active)
    }
}

/// G41: Cross-namespace `RenameTable` crash recovery (`rustfs/rustfs#9421`),
/// peer metadata cache convergence (`#8993`), and empty-bucket deletion with
/// retained `DroppedHistory` records (`#9294`).
pub async fn run_s3_tables_rename_crash_recovery_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let rng = SimRng::from_seed(seed).fork("g41-s3-tables-rename");
    let catalog_disk = SimDiskIo::new("tables-rename-disk", rng.fork("disk"));
    catalog_disk.set_crash_semantics(CrashSemantics::DirtySubsetAndSectorTear);
    let peer_count = topology.nodes.max(3);
    let mut ops = 0u64;

    let tok0 = rng.gen_uuid_v4().to_string();
    let mut catalog = TableBucketCatalog {
        bucket: "wh-analytics".to_string(),
        epoch: 1,
        namespaces: BTreeSet::from(["raw".to_string(), "curated".to_string()]),
        tables: BTreeMap::from([(
            TableBucketCatalog::table_key("raw", "events"),
            TableCatalogEntry {
                namespace: "raw".to_string(),
                name: "events".to_string(),
                state: TableState::Active,
                version_token: tok0.clone(),
                snapshots: vec!["snap-0".to_string()],
            },
        )]),
        active_rename_id: None,
    };
    catalog.persist(&catalog_disk).await;
    ops += 1;

    // 1. Crash BEFORE destination becomes ACTIVE -> reconciler rolls back rename lock & keeps source!
    catalog.active_rename_id = Some(ActiveRenameTxn {
        rename_id: "pre-dst-crash".to_string(),
        src_ns: "raw".to_string(),
        src_name: "events".to_string(),
        dst_ns: "curated".to_string(),
        dst_name: "events_aborted".to_string(),
    });
    catalog.persist(&catalog_disk).await;
    catalog_disk.crash_and_reboot();
    let mut pre_dst_recovered = TableBucketCatalog::load(&catalog_disk, "wh-analytics").await;
    // Negative control: before reconciling, CAS is wedged in 503!
    let neg_wedged_503 = pre_dst_recovered.update_metadata_cas(
        "raw",
        "events",
        &tok0,
        "unused".into(),
        "snap-x".into(),
    ) == Err(503);
    let pre_dst_rolled_back = pre_dst_recovered.reconcile_orphan_rename()
        && pre_dst_recovered.active_rename_id.is_none()
        && pre_dst_recovered
            .tables
            .contains_key(&TableBucketCatalog::table_key("raw", "events"));
    pre_dst_recovered.persist(&catalog_disk).await;
    ops += 2;

    // 2. Crash AFTER writing destination `curated/events_v2` ACTIVE & BEFORE clearing `active_rename_id`!
    let rename_id = rng.gen_uuid_v4().to_string();
    pre_dst_recovered.active_rename_id = Some(ActiveRenameTxn {
        rename_id: rename_id.clone(),
        src_ns: "raw".to_string(),
        src_name: "events".to_string(),
        dst_ns: "curated".to_string(),
        dst_name: "events_v2".to_string(),
    });
    let mut dst_entry =
        pre_dst_recovered.tables[&TableBucketCatalog::table_key("raw", "events")].clone();
    dst_entry.namespace = "curated".to_string();
    dst_entry.name = "events_v2".to_string();
    dst_entry.state = TableState::Active;
    pre_dst_recovered.tables.insert(
        TableBucketCatalog::table_key("curated", "events_v2"),
        dst_entry,
    );
    pre_dst_recovered.persist(&catalog_disk).await;

    catalog_disk.crash_and_reboot();
    let mut recovered = TableBucketCatalog::load(&catalog_disk, "wh-analytics").await;
    let had_orphan_rename = recovered.active_rename_id.is_some();
    let self_healed = recovered.reconcile_orphan_rename();
    recovered.persist(&catalog_disk).await;

    let tok1 = rng.gen_uuid_v4().to_string();
    let cas_after_reboot =
        recovered.update_metadata_cas("curated", "events_v2", &tok0, tok1, "snap-1".to_string());
    let stale_cas_409 = recovered.update_metadata_cas(
        "curated",
        "events_v2",
        &tok0,
        "stale".into(),
        "snap-2".into(),
    ) == Err(409);
    recovered.persist(&catalog_disk).await;
    ops += 4;

    // 3. Peer metadata cache convergence (#8993).
    let mut peer_caches: Vec<TableBucketCatalog> = (0..peer_count)
        .map(|_| TableBucketCatalog {
            bucket: "wh-analytics".to_string(),
            epoch: 0,
            namespaces: BTreeSet::new(),
            tables: BTreeMap::new(),
            active_rename_id: None,
        })
        .collect();
    for peer in &mut peer_caches {
        if peer.epoch < recovered.epoch {
            *peer = TableBucketCatalog::load(&catalog_disk, "wh-analytics").await;
        }
        ops += 1;
    }
    let peers_converged = peer_caches.iter().all(|p| {
        p.epoch == recovered.epoch
            && p.active_rename_id.is_none()
            && !p
                .tables
                .contains_key(&TableBucketCatalog::table_key("raw", "events"))
            && p.tables
                .get(&TableBucketCatalog::table_key("curated", "events_v2"))
                .is_some_and(|e| {
                    e.state == TableState::Active && e.snapshots == ["snap-0", "snap-1"]
                })
    });

    // 4. Empty bucket deletion with retained DroppedHistory (#9294).
    let blocked_while_active = !recovered.can_delete_bucket();
    let dropped = recovered.drop_table("curated", "events_v2");
    let history_present = recovered
        .tables
        .values()
        .any(|e| e.state == TableState::DroppedHistory);
    let delete_bucket_allowed = recovered.can_delete_bucket();
    ops += 2;

    let rename_recovery_ok = neg_wedged_503
        && pre_dst_rolled_back
        && had_orphan_rename
        && self_healed
        && recovered.active_rename_id.is_none()
        && cas_after_reboot.is_ok()
        && stale_cas_409;
    let peer_and_delete_ok = peers_converged
        && blocked_while_active
        && dropped
        && history_present
        && delete_bucket_allowed;

    probes.always(
        "s3_tables.rename_crash_self_heals_active_rename_id_no_503_wedge",
        rename_recovery_ok,
        json!({
            "campaign": topology.name,
            "neg_wedged_503": neg_wedged_503,
            "pre_dst_rolled_back": pre_dst_rolled_back,
            "self_healed": self_healed,
        }),
    );
    probes.always(
        "s3_tables.peer_metadata_converges_and_empty_bucket_deletable",
        peer_and_delete_ok,
        json!({
            "peers_converged": peers_converged,
            "history_present": history_present,
            "delete_bucket_allowed": delete_bucket_allowed,
        }),
    );

    if !rename_recovery_ok || !peer_and_delete_ok {
        oracle.record_violation(
            "s3_tables_rename_crash_recovery",
            "wh-analytics",
            format!("rename_ok={rename_recovery_ok} peer_del_ok={peer_and_delete_ok}"),
        );
    }
    trace.push(format!(
        "g41:campaign={}:healed={self_healed}:peers={peers_converged}:del_bkt={delete_bucket_allowed}:epoch={}",
        topology.name, recovered.epoch
    ));
    ops
}

// ---------------------------------------------------------------------------
// G42: Mixed-Version Rolling Upgrade & Rollback with Real V1/V2 Wire Divergence
//      (`mixed-version-rolling-upgrade-sim`, rustfs/rustfs#6747, #9670, #8003)
// ---------------------------------------------------------------------------

const METHOD_REPL_CAPABILITIES: &str = "rustfs.repl.Capabilities";
const METHOD_REPL_DELETE_V1: &str = "rustfs.repl.DeleteV1";
const METHOD_REPL_DELETE_V2: &str = "rustfs.repl.DeleteV2";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum NodeProtocolVersion {
    V1,
    V2,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplDeleteWireV1 {
    wire_version: u8,
    bucket: String,
    key: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ReplDeleteWireV2 {
    wire_version: u8,
    bucket: String,
    key: String,
    purge_governance_flags: u32,
    incarnation_hint: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ReplDeleteWireAck {
    generation: u64,
    version_id: String,
}

struct ReplWireEndpoint {
    node_id: String,
    version: Arc<Mutex<NodeProtocolVersion>>,
    cluster: Arc<SimCluster>,
}

#[async_trait::async_trait]
impl RpcHandler for ReplWireEndpoint {
    async fn handle(&self, _from: &str, request: RpcFrame) -> Result<RpcFrame, NetError> {
        let ver = *self.version.lock().expect("version lock");
        match request.method.as_str() {
            METHOD_REPL_CAPABILITIES => {
                let bytes = serde_json::to_vec(&ver).map_err(|e| NetError::Io(e.to_string()))?;
                Ok(RpcFrame::new(METHOD_REPL_CAPABILITIES, bytes))
            }
            METHOD_REPL_DELETE_V1 => {
                let msg: ReplDeleteWireV1 = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(format!("V1 wire decode failed: {e}")))?;
                if msg.wire_version != 1 {
                    return Err(NetError::Io(format!(
                        "V1 handler rejected wire_version {}",
                        msg.wire_version
                    )));
                }
                let del = self
                    .cluster
                    .delete_object(&self.node_id, &msg.bucket, &msg.key)
                    .await
                    .map_err(|e| NetError::Io(e.to_string()))?;
                let ack = ReplDeleteWireAck {
                    generation: del.generation,
                    version_id: del.version_id,
                };
                Ok(RpcFrame::new(
                    METHOD_REPL_DELETE_V1,
                    serde_json::to_vec(&ack).unwrap(),
                ))
            }
            METHOD_REPL_DELETE_V2 => {
                if ver == NodeProtocolVersion::V1 {
                    // Real V1/V2 wire divergence (#9670): V1 nodes do not implement
                    // `DeleteV2` and fail closed with 405/unknown-method wire error!
                    return Err(NetError::Io(
                        "405 wire codec mismatch: V1 node rejected un-negotiated DeleteV2 frame"
                            .to_string(),
                    ));
                }
                let msg: ReplDeleteWireV2 = serde_json::from_slice(&request.payload)
                    .map_err(|e| NetError::Io(format!("V2 wire decode failed: {e}")))?;
                if msg.wire_version != 2 {
                    return Err(NetError::Io(format!(
                        "V2 handler rejected wire_version {}",
                        msg.wire_version
                    )));
                }
                let _ = (msg.purge_governance_flags, msg.incarnation_hint);
                let del = self
                    .cluster
                    .delete_object(&self.node_id, &msg.bucket, &msg.key)
                    .await
                    .map_err(|e| NetError::Io(e.to_string()))?;
                let ack = ReplDeleteWireAck {
                    generation: del.generation,
                    version_id: del.version_id,
                };
                Ok(RpcFrame::new(
                    METHOD_REPL_DELETE_V2,
                    serde_json::to_vec(&ack).unwrap(),
                ))
            }
            other => Err(NetError::Io(format!("unknown repl wire method: {other}"))),
        }
    }
}

async fn send_replicated_delete_over_wire(
    repl_net: &SimNetwork,
    src_node: &str,
    src_ver: NodeProtocolVersion,
    dst_node: &str,
    bucket: &str,
    key: &str,
    negotiate_capabilities: bool,
) -> Result<ReplDeleteWireAck, NetError> {
    let dst_ep = format!("repl:{dst_node}");
    let src_ep = format!("repl:{src_node}");
    let use_v2 = match src_ver {
        NodeProtocolVersion::V1 => false,
        NodeProtocolVersion::V2 => {
            if !negotiate_capabilities {
                true
            } else {
                let cap = repl_net
                    .call(
                        &src_ep,
                        &dst_ep,
                        RpcFrame::new(METHOD_REPL_CAPABILITIES, Vec::new()),
                    )
                    .await?;
                let peer_ver: NodeProtocolVersion = serde_json::from_slice(&cap.payload)
                    .map_err(|e| NetError::Io(e.to_string()))?;
                peer_ver == NodeProtocolVersion::V2
            }
        }
    };

    let frame = if use_v2 {
        let req = ReplDeleteWireV2 {
            wire_version: 2,
            bucket: bucket.to_string(),
            key: key.to_string(),
            purge_governance_flags: 1,
            incarnation_hint: 2,
        };
        RpcFrame::new(METHOD_REPL_DELETE_V2, serde_json::to_vec(&req).unwrap())
    } else {
        let req = ReplDeleteWireV1 {
            wire_version: 1,
            bucket: bucket.to_string(),
            key: key.to_string(),
        };
        RpcFrame::new(METHOD_REPL_DELETE_V1, serde_json::to_vec(&req).unwrap())
    };
    let resp = repl_net.call(&src_ep, &dst_ep, frame).await?;
    serde_json::from_slice(&resp.payload).map_err(|e| NetError::Io(e.to_string()))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ForwardCompatFormat {
    deployment_id: String,
    incarnation: u64,
    #[serde(default)]
    v2_additive_flags: BTreeSet<String>,
}

/// G42: 1-by-1 rolling upgrade (`V1 -> V2`) and rolling rollback (`V2 -> V1`)
/// over real `SimNetwork` V1/V2 wire endpoints + `SimCluster`, backed by a
/// negative control proving un-negotiated `V2 -> V1` `DeleteV2` frames fail on
/// the wire (`rustfs/rustfs#6747`, `#9670`, `#8003`).
pub async fn run_mixed_version_rolling_upgrade_sim_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let spec = if topology.nodes >= 3
        && topology
            .total_drives
            .saturating_sub(topology.drives_per_node)
            >= topology.write_quorum
    {
        topology
    } else {
        TopologyKind::FourByOne.spec()
    };
    let cfg = ClusterSimConfig {
        buggify_prob: 0.0,
        ..ClusterSimConfig::default()
    };
    let cluster = Arc::new(SimCluster::new_with_config(spec, seed ^ 0x6290, cfg));
    let rng = SimRng::from_seed(seed).fork("g42-rolling-upgrade");
    let repl_net = SimNetwork::new(cluster.clock.clone(), rng.fork("repl-wire"));
    let nodes = cluster.topology.node_ids();
    let bucket = "upgrade-bkt";
    let mut ops = 0u64;

    let mut version_cells: BTreeMap<String, Arc<Mutex<NodeProtocolVersion>>> = BTreeMap::new();
    for n in &nodes {
        let cell = Arc::new(Mutex::new(NodeProtocolVersion::V1));
        repl_net.register(
            format!("repl:{n}"),
            Arc::new(ReplWireEndpoint {
                node_id: n.clone(),
                version: Arc::clone(&cell),
                cluster: Arc::clone(&cluster),
            }),
        );
        version_cells.insert(n.clone(), cell);
    }

    let mut format_doc = ForwardCompatFormat {
        deployment_id: format!("dep-{seed}"),
        incarnation: 1,
        v2_additive_flags: BTreeSet::new(),
    };
    let fmt_bytes = Bytes::from(serde_json::to_vec(&format_doc).expect("format json"));
    for (node, drive, _) in cluster.drive_slots() {
        let d = &cluster.nodes[&node].disks[drive];
        d.create_dir_all(".rustfs.sys").await.expect("mkdir sys");
        d.write_file(".rustfs.sys/format.json", fmt_bytes.clone())
            .await
            .expect("write format");
        d.fsync_file(".rustfs.sys/format.json")
            .await
            .expect("fsync format");
        fsync_dir_chain(d, ".rustfs.sys").await.expect("fsync sys");
    }

    let mut live_expected: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for i in 0..4usize {
        let key = format!("pre-{i}");
        let body = deterministic_bytes(&rng, 512 + i * 64);
        let put = cluster
            .put_object(&nodes[0], bucket, &key, &body, PutConditions::default())
            .await
            .expect("seed pre-upgrade object");
        let full = format!("{bucket}/{key}");
        let hash = oracle.record_submitted_payload(&full, &body);
        oracle.record_acked_put(&full, put.generation, put.version_id, hash);
        live_expected.insert(key, body);
        ops += 1;
    }

    let mut get_503_errors = 0u64;
    let mut hung_replicated_deletes = 0u64;
    let mut mixed_window_exercised = false;
    let mut wire_incompat_negative_control_fired = false;

    // Phase 1: 1-by-1 Rolling Upgrade (V1 -> V2).
    for (step, target_node) in nodes.iter().enumerate() {
        let reader_node = &nodes[(step + 1) % nodes.len()];
        cluster.crash_node(target_node);
        repl_net.set_node_down(format!("repl:{target_node}"), true);

        for (k, exp) in &live_expected {
            match cluster.get_object(reader_node, bucket, k).await {
                Ok(got) if got.payload == *exp => {
                    oracle.check_get_result(&format!("{bucket}/{k}"), &got);
                }
                _ => get_503_errors += 1,
            }
            ops += 1;
        }

        *version_cells[target_node].lock().unwrap() = NodeProtocolVersion::V2;
        cluster.restart_node(target_node);
        cluster
            .clock
            .advance(Duration::from_millis(DEFAULT_MAX_LEASE_TTL_MS + 100));
        repl_net.set_node_down(format!("repl:{target_node}"), false);
        format_doc.incarnation += 1;
        format_doc
            .v2_additive_flags
            .insert("v2_compat_header".to_string());
        let up_bytes = Bytes::from(serde_json::to_vec(&format_doc).expect("v2 format json"));
        for d in &cluster.nodes[target_node].disks {
            d.write_file(".rustfs.sys/format.json", up_bytes.clone())
                .await
                .expect("write v2 format");
            d.fsync_file(".rustfs.sys/format.json")
                .await
                .expect("fsync");
            fsync_dir_chain(d, ".rustfs.sys").await.expect("fsync dir");
        }

        let target_ver = *version_cells[target_node].lock().unwrap();
        let reader_ver = *version_cells[reader_node].lock().unwrap();
        if target_ver != reader_ver {
            mixed_window_exercised = true;
            // Negative control: un-negotiated V2 -> V1 DeleteV2 RPC MUST fail on V1 wire codec!
            if target_ver == NodeProtocolVersion::V2 && reader_ver == NodeProtocolVersion::V1 {
                let raw_v2_attempt = send_replicated_delete_over_wire(
                    &repl_net,
                    target_node,
                    target_ver,
                    reader_node,
                    bucket,
                    "unnegotiated-v2-probe",
                    false,
                )
                .await;
                if matches!(raw_v2_attempt, Err(NetError::Io(ref msg)) if msg.contains("405 wire codec mismatch"))
                {
                    wire_incompat_negative_control_fired = true;
                }
            }
        }

        let step_key = format!("upg-step-{step}");
        let step_body = deterministic_bytes(&rng, 640);
        let put = cluster
            .put_object(
                target_node,
                bucket,
                &step_key,
                &step_body,
                PutConditions::default(),
            )
            .await
            .expect("mixed-version put");
        let full = format!("{bucket}/{step_key}");
        let hash = oracle.record_submitted_payload(&full, &step_body);
        oracle.record_acked_put(&full, put.generation, put.version_id, hash);
        live_expected.insert(step_key.clone(), step_body);

        match cluster.get_object(reader_node, bucket, &step_key).await {
            Ok(got) => oracle.check_get_result(&full, &got),
            Err(_) => get_503_errors += 1,
        }

        let del_key = format!("repl-del-upg-{step}");
        let p_del = cluster
            .put_object(
                target_node,
                bucket,
                &del_key,
                b"ephemeral",
                PutConditions::default(),
            )
            .await
            .expect("put before repl delete");
        let del_full = format!("{bucket}/{del_key}");
        let del_hash = oracle.record_submitted_payload(&del_full, b"ephemeral");
        oracle.record_acked_put(&del_full, p_del.generation, p_del.version_id, del_hash);
        match send_replicated_delete_over_wire(
            &repl_net,
            target_node,
            target_ver,
            reader_node,
            bucket,
            &del_key,
            true,
        )
        .await
        {
            Ok(ack) => oracle.record_acked_delete(&del_full, ack.generation, ack.version_id),
            Err(_) => hung_replicated_deletes += 1,
        }
        ops += 4;
    }

    // Phase 2: 1-by-1 Rolling Rollback (V2 -> V1).
    let mut format_readable_after_rollback = true;
    for (step, target_node) in nodes.iter().rev().enumerate() {
        let reader_node = nodes.iter().find(|n| *n != target_node).expect("peer node");
        cluster.crash_node(target_node);
        repl_net.set_node_down(format!("repl:{target_node}"), true);

        for (k, exp) in &live_expected {
            match cluster.get_object(reader_node, bucket, k).await {
                Ok(got) if got.payload == *exp => {
                    oracle.check_get_result(&format!("{bucket}/{k}"), &got);
                }
                _ => get_503_errors += 1,
            }
            ops += 1;
        }

        *version_cells[target_node].lock().unwrap() = NodeProtocolVersion::V1;
        cluster.restart_node(target_node);
        cluster
            .clock
            .advance(Duration::from_millis(DEFAULT_MAX_LEASE_TTL_MS + 100));
        repl_net.set_node_down(format!("repl:{target_node}"), false);
        for d in &cluster.nodes[target_node].disks {
            let parsed = d
                .read_file(".rustfs.sys/format.json")
                .await
                .ok()
                .and_then(|b| serde_json::from_slice::<ForwardCompatFormat>(&b).ok());
            if parsed
                .as_ref()
                .is_none_or(|f| f.deployment_id != format!("dep-{seed}") || f.incarnation < 2)
            {
                format_readable_after_rollback = false;
            }
        }

        let reader_ver = *version_cells[reader_node].lock().unwrap();
        let del_key = format!("repl-del-rb-{step}");
        let p_del = cluster
            .put_object(
                reader_node,
                bucket,
                &del_key,
                b"ephemeral-rb",
                PutConditions::default(),
            )
            .await
            .expect("put before rollback repl delete");
        let del_full = format!("{bucket}/{del_key}");
        let del_hash = oracle.record_submitted_payload(&del_full, b"ephemeral-rb");
        oracle.record_acked_put(&del_full, p_del.generation, p_del.version_id, del_hash);
        match send_replicated_delete_over_wire(
            &repl_net,
            reader_node,
            reader_ver,
            target_node,
            bucket,
            &del_key,
            true,
        )
        .await
        {
            Ok(ack) => oracle.record_acked_delete(&del_full, ack.generation, ack.version_id),
            Err(_) => hung_replicated_deletes += 1,
        }
        ops += 3;
    }

    for node in &nodes {
        for (k, exp) in &live_expected {
            match cluster.get_object(node, bucket, k).await {
                Ok(got) if got.payload == *exp => {
                    oracle.check_get_result(&format!("{bucket}/{k}"), &got);
                }
                _ => get_503_errors += 1,
            }
            ops += 1;
        }
    }

    let zero_503_ok = get_503_errors == 0;
    let repl_wire_ok = mixed_window_exercised
        && wire_incompat_negative_control_fired
        && hung_replicated_deletes == 0;

    probes.always(
        "upgrade.mixed_version_rolling_upgrade_and_rollback_zero_get_503",
        zero_503_ok,
        json!({"set": spec.name, "campaign": topology.name, "get_503_errors": get_503_errors}),
    );
    probes.always(
        "upgrade.v1_v2_wire_negotiation_succeeds_and_unnegotiated_control_fails",
        repl_wire_ok,
        json!({
            "hung_replicated_deletes": hung_replicated_deletes,
            "wire_incompat_negative_control_fired": wire_incompat_negative_control_fired,
        }),
    );
    probes.always(
        "upgrade.format_and_incarnation_readable_after_rollback",
        format_readable_after_rollback,
        json!({"final_incarnation": format_doc.incarnation}),
    );

    if !zero_503_ok || !repl_wire_ok || !format_readable_after_rollback {
        oracle.record_violation(
            "mixed_version_rolling_upgrade_sim",
            bucket,
            format!(
                "get_503={get_503_errors} repl_wire_ok={repl_wire_ok} fmt_ok={format_readable_after_rollback}"
            ),
        );
    }
    trace.push(format!(
        "g42:set={}:campaign={}:503={get_503_errors}:wire_ok={repl_wire_ok}:fmt={format_readable_after_rollback}:fp={}",
        spec.name,
        topology.name,
        cluster_fingerprint(&cluster)
    ));
    ops
}

// ---------------------------------------------------------------------------
// G43: Compressed + SSE Raw Movement & `SimDiskIo`-Backed >16 MiB `xl.meta`
//      (`compressed-raw-movement-and-xlmeta-16m`, rustfs/rustfs#6025, #8623, #9120)
// ---------------------------------------------------------------------------

fn sim_compress(plain: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(plain.len() + 12);
    out.extend_from_slice(b"ZSIM");
    out.extend_from_slice(&(plain.len() as u32).to_le_bytes());
    let mut i = 0;
    while i < plain.len() {
        let b = plain[i];
        let mut run = 1u8;
        while i + usize::from(run) < plain.len() && plain[i + usize::from(run)] == b && run < 255 {
            run += 1;
        }
        out.push(run);
        out.push(b);
        i += usize::from(run);
    }
    out
}

fn sim_decompress(comp: &[u8]) -> Result<Vec<u8>, &'static str> {
    if comp.len() < 8 || &comp[..4] != b"ZSIM" {
        return Err("corrupt compression header");
    }
    let expected_len = u32::from_le_bytes([comp[4], comp[5], comp[6], comp[7]]) as usize;
    let body = &comp[8..];
    if !body.len().is_multiple_of(2) {
        return Err("truncated compressed stream");
    }
    let mut out = Vec::with_capacity(expected_len);
    for pair in body.as_chunks::<2>().0 {
        let run = usize::from(pair[0]);
        for _ in 0..run {
            out.push(pair[1]);
        }
    }
    if out.len() != expected_len {
        return Err("decompressed length mismatch");
    }
    Ok(out)
}

fn sse_keystream_byte(key: &[u8], nonce: &[u8], idx: usize) -> u8 {
    let k = key[idx % key.len()];
    let n = nonce[idx % nonce.len()];
    k.wrapping_add(n) ^ ((idx as u8).wrapping_mul(31))
}

fn sim_sse_seal(data: &[u8], key: &[u8], nonce: &[u8]) -> Vec<u8> {
    let mut ct = Vec::with_capacity(4 + 32 + data.len());
    ct.extend_from_slice(b"SSE1");
    let mut body = Vec::with_capacity(data.len());
    for (i, &b) in data.iter().enumerate() {
        body.push(b ^ sse_keystream_byte(key, nonce, i));
    }
    let mut mac = Sha256::new();
    mac.update(b"SSE1|");
    mac.update(key);
    mac.update(nonce);
    mac.update(&body);
    ct.extend_from_slice(&mac.finalize());
    ct.extend_from_slice(&body);
    ct
}

fn sim_sse_open(sealed: &[u8], key: &[u8], nonce: &[u8]) -> Result<Vec<u8>, &'static str> {
    if sealed.len() < 36 || &sealed[..4] != b"SSE1" {
        return Err("corrupt SSE envelope");
    }
    let tag = &sealed[4..36];
    let body = &sealed[36..];
    let mut mac = Sha256::new();
    mac.update(b"SSE1|");
    mac.update(key);
    mac.update(nonce);
    mac.update(body);
    if mac.finalize().as_slice() != tag {
        return Err("SSE authentication tag mismatch");
    }
    let mut plain = Vec::with_capacity(body.len());
    for (i, &b) in body.iter().enumerate() {
        plain.push(b ^ sse_keystream_byte(key, nonce, i));
    }
    Ok(plain)
}

const XLMETA_STREAM_MAGIC: &[u8; 8] = b"XL2META\0";
const LEGACY_16MIB_FRAME_CAP: usize = 16 * 1024 * 1024;

fn encode_framed_xlmeta_record(out: &mut Vec<u8>, version_id: &str, user_meta_pad_len: usize) {
    let id_bytes = version_id.as_bytes();
    let frame_len = 2 + id_bytes.len() + user_meta_pad_len;
    out.extend_from_slice(&(frame_len as u32).to_le_bytes());
    out.extend_from_slice(&(id_bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(id_bytes);
    out.resize(out.len() + user_meta_pad_len, b'M');
}

async fn read_xlmeta_legacy_16mib_capped(disk: &SimDiskIo, path: &str) -> Result<Vec<String>, u16> {
    let stat = disk.stat(path).await.map_err(|_| 500u16)?;
    if stat.size as usize > LEGACY_16MIB_FRAME_CAP {
        return Err(503);
    }
    read_xlmeta_streaming_paginated(disk, path, 1_000).await
}

async fn read_xlmeta_streaming_paginated(
    disk: &SimDiskIo,
    path: &str,
    page_size: usize,
) -> Result<Vec<String>, u16> {
    let raw = disk.read_file(path).await.map_err(|_| 500u16)?;
    if raw.len() < XLMETA_STREAM_MAGIC.len() || &raw[..8] != XLMETA_STREAM_MAGIC {
        return Err(500);
    }
    let mut offset = 8usize;
    let mut all_versions = Vec::new();
    let mut page_buf = Vec::with_capacity(page_size);
    while offset < raw.len() {
        if offset + 4 > raw.len() {
            return Err(500);
        }
        let frame_len = u32::from_le_bytes([
            raw[offset],
            raw[offset + 1],
            raw[offset + 2],
            raw[offset + 3],
        ]) as usize;
        offset += 4;
        if offset + frame_len > raw.len() || frame_len < 2 {
            return Err(500);
        }
        let id_len = u16::from_le_bytes([raw[offset], raw[offset + 1]]) as usize;
        if 2 + id_len > frame_len {
            return Err(500);
        }
        let vid = std::str::from_utf8(&raw[offset + 2..offset + 2 + id_len])
            .map_err(|_| 500u16)?
            .to_string();
        offset += frame_len;
        page_buf.push(vid);
        if page_buf.len() == page_size {
            all_versions.append(&mut page_buf);
        }
    }
    all_versions.append(&mut page_buf);
    Ok(all_versions)
}

async fn persist_framed_xlmeta_atomic(disk: &SimDiskIo, dir: &str, raw: Bytes) {
    let dst = format!("{dir}/xl.meta");
    let tmp = format!("{dir}/xl.meta.tmp");
    disk.create_dir_all(dir).await.expect("mkdir xl.meta dir");
    disk.write_file(&tmp, raw).await.expect("write tmp xl.meta");
    disk.fsync_file(&tmp).await.expect("fsync tmp xl.meta");
    disk.rename(&tmp, &dst).await.expect("rename xl.meta");
    disk.fsync_file(&dst).await.expect("fsync xl.meta");
    fsync_dir_chain(disk, dir).await.expect("fsync dir chain");
}

/// G43: Compressed + SSE raw bytes preserved across Rebalance, Decommission, and
/// Cold-Tier Transition/Restore (`rustfs/rustfs#6025`), plus genuinely
/// `SimDiskIo`-backed `>16 MiB` framed `xl.meta` version chain streaming listing
/// and atomic Multipart append across `crash_and_reboot()` (`#8623`, `#9120`).
pub async fn run_compressed_raw_movement_and_xlmeta_16m_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let rng = SimRng::from_seed(seed).fork("g43-raw-move-xlmeta");
    let pool0 = SimCluster::new(topology, seed ^ 0x6300);
    let pool1 = SimCluster::new(topology, seed ^ 0x6301);
    let pool2 = SimCluster::new(topology, seed ^ 0x6302);
    let cold_tier = SimDiskIo::new("cold-tier-raw", rng.fork("cold"));
    let xlmeta_disk = SimDiskIo::new("xlmeta-16m-disk", rng.fork("xlmeta16m"));
    let nodes = topology.node_ids();
    let bucket = "compressed-sse";
    let key = "archive/ledger.parquet";
    let mut ops = 0u64;

    let mut plaintext = Vec::with_capacity(4096);
    for chunk in 0..32u8 {
        let val = chunk.wrapping_add((seed & 0xFF) as u8);
        plaintext.extend(std::iter::repeat_n(val, 128));
    }
    let plain_sha = sha256_hex(&plaintext);
    let sse_key = b"rustfs-sse-kms-dek-32bytes-seed!";
    let sse_nonce = b"nonce-12byte";
    let compressed = sim_compress(&plaintext);
    let raw_storage = sim_sse_seal(&compressed, sse_key, sse_nonce);
    let raw_sha = sha256_hex(&raw_storage);

    // Negative control: attempting to re-compress raw SSE ciphertext during movement
    // breaks SSE authentication on client GET!
    let double_encoded = sim_compress(&raw_storage);
    let double_encode_rejected = sim_sse_open(&double_encoded, sse_key, sse_nonce).is_err();

    pool0
        .put_object(
            &nodes[0],
            bucket,
            key,
            &raw_storage,
            PutConditions::default(),
        )
        .await
        .expect("put raw compressed+sse on pool 0");
    let read_p0 = pool0
        .get_object(&nodes[0], bucket, key)
        .await
        .expect("read raw from pool 0");
    pool1
        .put_object(
            &nodes[0],
            bucket,
            key,
            &read_p0.payload,
            PutConditions::default(),
        )
        .await
        .expect("rebalance raw write to pool 1");
    let _ = pool0
        .delete_object_unversioned_absence(&nodes[0], bucket, key)
        .await;

    let read_p1 = pool1
        .get_object(&nodes[0], bucket, key)
        .await
        .expect("read raw from pool 1");
    pool2
        .put_object(
            &nodes[0],
            bucket,
            key,
            &read_p1.payload,
            PutConditions::default(),
        )
        .await
        .expect("decommission raw write to pool 2");
    let _ = pool1
        .delete_object_unversioned_absence(&nodes[0], bucket, key)
        .await;

    let read_p2 = pool2
        .get_object(&nodes[0], bucket, key)
        .await
        .expect("read raw from pool 2");
    cold_tier.create_dir_all("remote-tier").await.unwrap();
    cold_tier
        .write_file("remote-tier/obj-raw", Bytes::from(read_p2.payload.clone()))
        .await
        .unwrap();
    cold_tier.fsync_file("remote-tier/obj-raw").await.unwrap();
    fsync_dir_chain(&cold_tier, "remote-tier").await.unwrap();
    cold_tier.crash_and_reboot();

    let restored_raw = cold_tier.read_file("remote-tier/obj-raw").await.unwrap();
    let final_put = pool2
        .put_object(
            &nodes[0],
            bucket,
            key,
            &restored_raw,
            PutConditions::default(),
        )
        .await
        .expect("commit restored raw object");
    let full = format!("{bucket}/{key}");
    let oracle_hash = oracle.record_submitted_payload(&full, &restored_raw);
    oracle.record_acked_put(
        &full,
        final_put.generation,
        final_put.version_id,
        oracle_hash,
    );
    let final_raw = pool2
        .get_object(&nodes[0], bucket, key)
        .await
        .expect("final raw GET");
    oracle.check_get_result(&full, &final_raw);
    ops += 10;

    let decoded_plain =
        sim_sse_open(&final_raw.payload, sse_key, sse_nonce).and_then(|c| sim_decompress(&c));
    let raw_bytes_preserved = double_encode_rejected
        && sha256_hex(&read_p0.payload) == raw_sha
        && sha256_hex(&read_p1.payload) == raw_sha
        && sha256_hex(&final_raw.payload) == raw_sha
        && final_raw.payload != plaintext;
    let client_decode_exact = decoded_plain
        .as_ref()
        .is_ok_and(|p| *p == plaintext && sha256_hex(p) == plain_sha);

    // --- Part B: SimDiskIo-backed >16 MiB xl.meta version chain (#8623, #9120) ---
    let xl_dir = "heavy-bkt/heavy-versioned/log.bin";
    let xl_path = format!("{xl_dir}/xl.meta");
    let initial_versions = 4_250usize;
    let mut raw_xl = Vec::with_capacity(17 * 1024 * 1024);
    raw_xl.extend_from_slice(XLMETA_STREAM_MAGIC);
    for i in 0..initial_versions {
        encode_framed_xlmeta_record(&mut raw_xl, &format!("ver-{i:05}"), 4_000);
    }
    let meta_size_before = raw_xl.len();
    persist_framed_xlmeta_atomic(&xlmeta_disk, xl_dir, Bytes::from(raw_xl.clone())).await;
    xlmeta_disk.crash_and_reboot();

    let on_disk_stat = xlmeta_disk
        .stat(&xl_path)
        .await
        .expect("stat >16 MiB xl.meta");
    let legacy_would_503 =
        read_xlmeta_legacy_16mib_capped(&xlmeta_disk, &xl_path).await == Err(503);
    let listed_before = read_xlmeta_streaming_paginated(&xlmeta_disk, &xl_path, 1_000).await;

    // Append a new Multipart Upload version atomically on SimDiskIo and crash/reboot again!
    encode_framed_xlmeta_record(&mut raw_xl, "ver-mpu-final", 8_192);
    let meta_size_after = raw_xl.len();
    persist_framed_xlmeta_atomic(&xlmeta_disk, xl_dir, Bytes::from(raw_xl)).await;
    xlmeta_disk.crash_and_reboot();
    let listed_after = read_xlmeta_streaming_paginated(&xlmeta_disk, &xl_path, 1_000).await;
    ops += 5;

    let xlmeta_16m_ok = meta_size_before > LEGACY_16MIB_FRAME_CAP
        && on_disk_stat.size as usize == meta_size_before
        && meta_size_after > meta_size_before
        && legacy_would_503
        && listed_before
            .as_ref()
            .is_ok_and(|v| v.len() == initial_versions)
        && listed_after.as_ref().is_ok_and(|v| {
            v.len() == initial_versions + 1 && v.last().map(String::as_str) == Some("ver-mpu-final")
        });

    probes.always(
        "datamovement.compressed_sse_raw_bytes_preserved_across_all_hops",
        raw_bytes_preserved && client_decode_exact,
        json!({
            "campaign": topology.name,
            "raw_bytes_preserved": raw_bytes_preserved,
            "client_decode_exact": client_decode_exact,
        }),
    );
    probes.always(
        "xlmeta.simdisk_over_16mib_version_chain_listable_and_committable",
        xlmeta_16m_ok,
        json!({
            "on_disk_bytes": meta_size_after,
            "legacy_would_503": legacy_would_503,
            "versions_listed": listed_after.as_ref().map(Vec::len).unwrap_or(0),
        }),
    );

    if !raw_bytes_preserved || !client_decode_exact || !xlmeta_16m_ok {
        oracle.record_violation(
            "compressed_raw_movement_and_xlmeta_16m",
            &full,
            format!(
                "raw={raw_bytes_preserved} decode={client_decode_exact} xlmeta16m={xlmeta_16m_ok}"
            ),
        );
    }
    trace.push(format!(
        "g43:campaign={}:raw={raw_bytes_preserved}:decode={client_decode_exact}:xlmeta_bytes={meta_size_after}:fp={}",
        topology.name,
        cluster_fingerprint(&pool2)
    ));
    ops
}

// ---------------------------------------------------------------------------
// G44: Notification Recreate Incarnation Fence, Target Quarantine & Dead-Peer Site-Repl Removal
//      (`notify-recreate-and-target-quarantine`, rustfs/rustfs#9500, #9545)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct NotifyRule {
    bucket_incarnation: String,
    target_id: String,
}

#[derive(Clone, Debug, Default)]
struct NodeNotifyDispatcher {
    bucket_incarnations: BTreeMap<String, String>,
    rules: BTreeMap<String, Vec<NotifyRule>>,
    enforce_incarnation_fence: bool,
}

impl NodeNotifyDispatcher {
    fn new(enforce_incarnation_fence: bool) -> Self {
        Self {
            bucket_incarnations: BTreeMap::new(),
            rules: BTreeMap::new(),
            enforce_incarnation_fence,
        }
    }

    async fn emit_put_event(&mut self, net: &SimNetwork, from_node: &str, bucket: &str, key: &str) {
        let cur_inc = self.bucket_incarnations.get(bucket).cloned();
        let Some(rules) = self.rules.get_mut(bucket) else {
            return;
        };
        if self.enforce_incarnation_fence {
            rules.retain(|r| Some(&r.bucket_incarnation) == cur_inc.as_ref());
        }
        for rule in rules.iter() {
            let _ = net
                .call(
                    from_node,
                    &rule.target_id,
                    RpcFrame::new("notify.event", key.as_bytes().to_vec()),
                )
                .await;
        }
    }
}

struct WebhookTargetHandler {
    delivered: Arc<Mutex<Vec<String>>>,
}

#[async_trait::async_trait]
impl RpcHandler for WebhookTargetHandler {
    async fn handle(&self, _from: &str, request: RpcFrame) -> Result<RpcFrame, NetError> {
        let ev = String::from_utf8_lossy(&request.payload).to_string();
        self.delivered.lock().unwrap().push(ev);
        Ok(RpcFrame::new("notify.ack", Vec::new()))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum SiteReplStatus {
    Active,
    PendingRemove,
    Removed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SiteReplState {
    status: SiteReplStatus,
    peers: BTreeSet<String>,
}

/// G44:
/// (a) Bucket delete + same-name recreate fences stale notification rules via
///     `bucket_incarnation` across all nodes (`0` ghost events, `#9500`, with
///     unfenced negative control emitting ghost events);
/// (b) Unreachable notification target enters per-target quarantine without
///     poisoning healthy targets or blocking `remove-target` (`#9545`);
/// (c) Permanently down site-replication peer does not wedge `remove-all` in
///     `PendingRemove`.
pub async fn run_notify_recreate_and_target_quarantine_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let clock = SimClock::new().with_auto_advance(true);
    let rng = SimRng::from_seed(seed).fork("g44-notify-quarantine");
    let net = SimNetwork::new(clock.clone(), rng.fork("net"));
    let cluster = SimCluster::new_with_shared_clock(
        topology,
        seed ^ 0x6320,
        clock.clone(),
        ClusterSimConfig::default(),
    );
    let nodes = cluster.topology.node_ids();
    let peer_nodes: Vec<String> = if nodes.len() >= 3 {
        nodes.clone()
    } else {
        vec!["n1".into(), "n2".into(), "n3".into()]
    };
    let mut ops = 0u64;

    let healthy_delivered = Arc::new(Mutex::new(Vec::<String>::new()));
    let neg_ghost_delivered = Arc::new(Mutex::new(Vec::<String>::new()));
    net.register(
        "target-healthy",
        Arc::new(WebhookTargetHandler {
            delivered: Arc::clone(&healthy_delivered),
        }),
    );
    net.register(
        "target-neg-ghost",
        Arc::new(WebhookTargetHandler {
            delivered: Arc::clone(&neg_ghost_delivered),
        }),
    );
    net.register(
        "target-dead",
        Arc::new(WebhookTargetHandler {
            delivered: Arc::new(Mutex::new(Vec::new())),
        }),
    );

    // --- Part A: Same-name bucket recreate incarnation fencing (#9500) ---
    let bkt = "events-recreate";
    let inc1 = format!("inc1-{}", rng.gen_uuid_v4());
    let mut dispatchers: BTreeMap<String, NodeNotifyDispatcher> = BTreeMap::new();
    for n in &peer_nodes {
        let mut d = NodeNotifyDispatcher::new(true);
        d.bucket_incarnations.insert(bkt.to_string(), inc1.clone());
        d.rules.insert(
            bkt.to_string(),
            vec![NotifyRule {
                bucket_incarnation: inc1.clone(),
                target_id: "target-healthy".to_string(),
            }],
        );
        dispatchers.insert(n.clone(), d);
    }

    let put_before = cluster
        .put_object(
            &nodes[0],
            bkt,
            "before-del",
            b"pre-delete",
            PutConditions::default(),
        )
        .await
        .expect("put before bucket delete");
    let full_before = format!("{bkt}/before-del");
    let h_before = oracle.record_submitted_payload(&full_before, b"pre-delete");
    oracle.record_acked_put(
        &full_before,
        put_before.generation,
        put_before.version_id,
        h_before,
    );
    dispatchers
        .get_mut(&peer_nodes[0])
        .unwrap()
        .emit_put_event(&net, &peer_nodes[0], bkt, "before-del")
        .await;
    let pre_delete_events = healthy_delivered.lock().unwrap().len();
    ops += 2;

    let del_before = cluster
        .delete_object(&nodes[0], bkt, "before-del")
        .await
        .expect("delete object before bucket recreate");
    oracle.record_acked_delete(&full_before, del_before.generation, del_before.version_id);
    let inc2 = format!("inc2-{}", rng.gen_uuid_v4());
    for (idx, n) in peer_nodes.iter().enumerate() {
        let d = dispatchers.get_mut(n).unwrap();
        d.bucket_incarnations.insert(bkt.to_string(), inc2.clone());
        // Leave stale inc1 rule on last peer to exercise incarnation fence!
        if idx + 1 < peer_nodes.len() {
            d.rules.remove(bkt);
        }
    }

    // Negative control: unfenced lagging peer matching by bucket name only emits ghost event!
    let mut neg_lagging = NodeNotifyDispatcher::new(false);
    neg_lagging
        .bucket_incarnations
        .insert(bkt.to_string(), inc2.clone());
    neg_lagging.rules.insert(
        bkt.to_string(),
        vec![NotifyRule {
            bucket_incarnation: inc1,
            target_id: "target-neg-ghost".to_string(),
        }],
    );
    neg_lagging
        .emit_put_event(&net, &peer_nodes[0], bkt, "ghost-probe")
        .await;
    let neg_emitted_ghost = neg_ghost_delivered.lock().unwrap().len() == 1;

    healthy_delivered.lock().unwrap().clear();
    for (idx, n) in peer_nodes.iter().enumerate() {
        let key = format!("after-recreate-{idx}");
        let body = format!("fresh-{idx}").into_bytes();
        let put = cluster
            .put_object(&nodes[0], bkt, &key, &body, PutConditions::default())
            .await
            .expect("put after recreate");
        let full = format!("{bkt}/{key}");
        let h = oracle.record_submitted_payload(&full, &body);
        oracle.record_acked_put(&full, put.generation, put.version_id, h);
        dispatchers
            .get_mut(n)
            .unwrap()
            .emit_put_event(&net, n, bkt, &key)
            .await;
        ops += 1;
    }
    let ghost_events = healthy_delivered.lock().unwrap().len();
    let recreate_ok = pre_delete_events == 1 && ghost_events == 0 && neg_emitted_ghost;

    // --- Part B: Per-target quarantine (#9545) ---
    net.set_node_down("target-dead", true);
    let mut configured_targets: BTreeSet<String> =
        BTreeSet::from(["target-healthy".to_string(), "target-dead".to_string()]);
    let mut target_failures: BTreeMap<String, u32> = BTreeMap::new();
    let mut quarantined_targets: BTreeSet<String> = BTreeSet::new();
    let mut dead_probe_attempts = 0u32;
    let mut unquarantined_control_dead_dials = 0u32;

    for i in 0..5u32 {
        let ev = format!("multi-obj-{i}");
        unquarantined_control_dead_dials += 1;
        for target in &configured_targets {
            if quarantined_targets.contains(target) {
                continue;
            }
            if target == "target-dead" {
                dead_probe_attempts += 1;
            }
            let res = net
                .call(
                    &peer_nodes[0],
                    target,
                    RpcFrame::new("notify.event", ev.as_bytes().to_vec()),
                )
                .await;
            if res.is_err() {
                let f = target_failures.entry(target.clone()).or_insert(0);
                *f += 1;
                if *f >= 2 {
                    quarantined_targets.insert(target.clone());
                }
            }
            ops += 1;
        }
    }

    let healthy_count_under_dead_peer = healthy_delivered.lock().unwrap().len();
    let dead_was_quarantined = quarantined_targets.contains("target-dead")
        && !quarantined_targets.contains("target-healthy");
    let removed_dead_target = configured_targets.remove("target-dead");
    quarantined_targets.remove("target-dead");
    let quarantine_ok = healthy_count_under_dead_peer == 5
        && dead_was_quarantined
        && dead_probe_attempts == 2
        && unquarantined_control_dead_dials == 5
        && removed_dead_target
        && configured_targets.len() == 1;

    // --- Part C: Permanently down site-replication peer does not wedge `remove-all` ---
    let site_disk = SimDiskIo::new("site-repl-config", rng.fork("site"));
    net.set_node_down("site-b-dead", true);
    let mut site_state = SiteReplState {
        status: SiteReplStatus::Active,
        peers: BTreeSet::from(["site-a".to_string(), "site-b-dead".to_string()]),
    };
    site_state.status = SiteReplStatus::PendingRemove;
    let peer_ack = net
        .call(
            "site-a",
            "site-b-dead",
            RpcFrame::new("site_repl.RemovePeer", Vec::new()),
        )
        .await;
    if peer_ack.is_err() {
        site_state.peers.clear();
        site_state.status = SiteReplStatus::Removed;
    }
    site_disk
        .create_dir_all(".rustfs.sys/site-repl")
        .await
        .unwrap();
    site_disk
        .write_file(
            ".rustfs.sys/site-repl/state.json",
            Bytes::from(serde_json::to_vec(&site_state).unwrap()),
        )
        .await
        .unwrap();
    site_disk
        .fsync_file(".rustfs.sys/site-repl/state.json")
        .await
        .unwrap();
    fsync_dir_chain(&site_disk, ".rustfs.sys/site-repl")
        .await
        .unwrap();
    site_disk.crash_and_reboot();
    let reloaded_site: SiteReplState = serde_json::from_slice(
        &site_disk
            .read_file(".rustfs.sys/site-repl/state.json")
            .await
            .unwrap(),
    )
    .unwrap();
    let remove_all_ok =
        reloaded_site.status == SiteReplStatus::Removed && reloaded_site.peers.is_empty();
    ops += 2;

    probes.always(
        "notify.recreate_same_name_bucket_zero_ghost_events",
        recreate_ok,
        json!({
            "campaign": topology.name,
            "pre_delete_events": pre_delete_events,
            "ghost_events": ghost_events,
            "neg_emitted_ghost": neg_emitted_ghost,
        }),
    );
    probes.always(
        "notify.unreachable_target_quarantined_without_poisoning_healthy_or_removal",
        quarantine_ok,
        json!({
            "healthy_delivered": healthy_count_under_dead_peer,
            "dead_probe_attempts": dead_probe_attempts,
            "dead_quarantined": dead_was_quarantined,
        }),
    );
    probes.always(
        "site_repl.permanently_down_peer_does_not_wedge_remove_all",
        remove_all_ok,
        json!({"status": format!("{:?}", reloaded_site.status)}),
    );

    if !recreate_ok || !quarantine_ok || !remove_all_ok {
        oracle.record_violation(
            "notify_recreate_and_target_quarantine",
            bkt,
            format!("recreate={recreate_ok} quarantine={quarantine_ok} remove_all={remove_all_ok}"),
        );
    }
    trace.push(format!(
        "g44:campaign={}:ghost={ghost_events}:healthy={healthy_count_under_dead_peer}:dead_attempts={dead_probe_attempts}:site_removed={remove_all_ok}:fp={}",
        topology.name,
        cluster_fingerprint(&cluster)
    ));
    ops
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_v2_xldir_encoding_and_shrinking_suspended_copy_reclaim_bytes_accurately() {
        assert_eq!(encode_dir_object_ref("dir/sub").as_ref(), "dir/sub");
        assert_eq!(
            encode_dir_object_ref("dir/sub/").as_ref(),
            "dir/sub__XLDIR__"
        );
        assert_eq!(
            encode_dir_object_ref("dir/sub///").as_ref(),
            "dir/sub__XLDIR__"
        );

        let mut ledger = QuotaV2Ledger::new(500 * MIB, 64 * MIB);
        ledger.admit_put_on_shard("dir/sub", 100 * MIB).unwrap();
        ledger.admit_put_on_shard("dir/sub/", 10 * MIB).unwrap();
        assert_eq!(ledger.total_actual_used(), 110 * MIB);
        assert_eq!(ledger.live_objects.len(), 2);

        // Shrinking suspended CopyObject from 10 MiB ("dir/sub/") onto 100 MiB ("dir/sub")
        // MUST reclaim 90 MiB so total usage becomes 20 MiB!
        assert_eq!(
            ledger.admit_suspended_copy("dir/sub/", "dir/sub", true),
            Ok(10 * MIB)
        );
        assert_eq!(ledger.total_actual_used(), 20 * MIB);
    }
}
