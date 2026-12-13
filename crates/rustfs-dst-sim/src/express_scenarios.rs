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

//! All 7 mandatory S3 Express One Zone (Directory Buckets) Deterministic
//! Simulation Testing scenarios (`DST-01..DST-07`).
//!
//! Each scenario drives [`ExpressSimCluster`] over real [`SimDiskIo`] drives,
//! [`SimClock`], [`SimRng`], and [`CrashRegistry`], and cross-checks every
//! state transition and observation against the completely independent
//! [`ExpressReferenceOracle`].

use crate::express_model::{
    CAP_EXPRESS_READ_V1, CAP_EXPRESS_WRITE_V1, EXPRESS_INLINE_THRESHOLD_BYTES,
    EXPRESS_SESSION_TTL_MS, ExpressError, ExpressReferenceOracle, ExpressSimCluster,
    RenameConditions, SessionMode, crc64nvme, decode_framed_stream, encode_framed_record,
    key_name_shard, write_durable_atomic,
};
use crate::oracle::ConsistencyOracle;
use crate::topology::TopologySpec;
use bytes::Bytes;
use rustfs_dst_faults::cancel::sweep_all_yield_boundaries;
use rustfs_dst_faults::crash::CrashPoint;
use rustfs_dst_faults::probe::{AssertionKind, ProbeRegistry};
use rustfs_dst_runtime::clock::Clock;
use rustfs_dst_runtime::disk::{ByteRangeTearMode, CrashSemantics, DiskIo};
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde_json::json;
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Required must-hit probes for DST-01 (`express-append-commit`).
pub const DST01_REQUIRED_PROBES: &[&str] = &[
    "express.dst01.crash_segment_write",
    "express.dst01.crash_proof_sync",
    "express.dst01.crash_meta_commit",
    "express.dst01.crash_response_drop",
    "express.dst01.sub_quorum_rejected",
    "express.dst01.exact_quorum_committed",
    "express.dst01.same_offset_single_winner",
    "express.dst01.unreferenced_attempt_gc",
    "express.dst01.live_segment_protected",
    "express.dst01.incremental_crc64nvme_exact",
];

/// Required must-hit probes for DST-02 (`express-rename-decision`).
pub const DST02_REQUIRED_PROBES: &[&str] = &[
    "express.dst02.crash_dual_lock",
    "express.dst02.crash_prepare",
    "express.dst02.crash_index_commit",
    "express.dst02.crash_cache_invalidate",
    "express.dst02.crash_gc_cleanup",
    "express.dst02.crash_during_recovery",
    "express.dst02.pre_commit_old_view",
    "express.dst02.post_commit_new_view_only",
    "express.dst02.replay_idempotent_no_rollback",
    "express.dst02.recreated_source_protected",
    "express.dst02.zero_payload_move",
];

/// Required must-hit probes for DST-03 (`express-auth-epoch`).
pub const DST03_REQUIRED_PROBES: &[&str] = &[
    "express.dst03.crash_auth_epoch_publish",
    "express.dst03.clock_boundary_t_minus_1_allowed",
    "express.dst03.clock_boundary_t_and_t_plus_1_rejected",
    "express.dst03.clock_rollback_no_resurrection",
    "express.dst03.out_of_order_policy_monotonic_epoch",
    "express.dst03.offline_node_fail_closed_and_resync",
    "express.dst03.recreate_incarnation_invalidates_old_session",
    "express.dst03.inflight_rechecked_at_commit",
];

/// Required must-hit probes for DST-04 (`express-zone-fence`).
pub const DST04_REQUIRED_PROBES: &[&str] = &[
    "express.dst04.crash_zone_bind_partial",
    "express.dst04.pool_index_renumbering_b_first_safe",
    "express.dst04.primary_pool_unreachable_no_cross_az",
    "express.dst04.interrupted_decommission_resumes_in_az",
    "express.dst04.last_az_pool_decommission_blocked",
    "express.dst04.stale_holder_delayed_commit_rejected",
    "express.dst04.zero_cross_az_writes",
];

/// Required must-hit probes for DST-05 (`express-capability`).
pub const DST05_REQUIRED_PROBES: &[&str] = &[
    "express.dst05.crash_capability_min_read_persist",
    "express.dst05.mixed_version_blocks_new_format_write",
    "express.dst05.capability_announcement_expiry_fenced",
    "express.dst05.crash_before_min_read_persist_rolls_back",
    "express.dst05.crash_after_min_read_persist_irreversible",
    "express.dst05.old_node_rejoin_blocked_from_replay_and_heal",
    "express.dst05.normal_bucket_control_intact",
];

/// Required must-hit probes for DST-06 (`express-torn-record`).
pub const DST06_REQUIRED_PROBES: &[&str] = &[
    "express.dst06.torn_length_field_rejected",
    "express.dst06.torn_crc_field_rejected",
    "express.dst06.torn_record_tail_rejected",
    "express.dst06.torn_cross_block_boundary_rejected",
    "express.dst06.dropped_file_fsync_recovered_safely",
    "express.dst06.dropped_parent_dir_fsync_recovered_safely",
    "express.dst06.committed_records_digest_preserved",
];

/// Required must-hit probes for DST-07 (`express-maintenance`).
pub const DST07_REQUIRED_PROBES: &[&str] = &[
    "express.dst07.interleaved_ops_cancelled_zero_lock_leaks",
    "express.dst07.generation_bound_gc_protects_live_and_leased",
    "express.dst07.stale_rpc_ignored_after_epoch_advance",
    "express.dst07.bucket_recreate_fences_background_tasks",
    "express.dst07.quiesce_zero_orphans_and_pending_tx",
];

fn register_probes(probes: &ProbeRegistry, list: &[&str]) {
    for &id in list {
        probes.register_must_hit(id, AssertionKind::Reachable);
    }
}

fn seeded_bytes(rng: &SimRng, min_len: usize, max_len: usize) -> Vec<u8> {
    let span = max_len.saturating_sub(min_len) + 1;
    let len = min_len + rng.gen_range_usize(span);
    let mut out = vec![0u8; len];
    rng.fill_bytes(&mut out);
    out
}

fn finalize_express_trace(cluster: &ExpressSimCluster, trace: &mut Vec<String>) {
    trace.extend(cluster.trace_events.iter().cloned());
    trace.extend(cluster.durable_disk_fingerprints());
}

// ===========================================================================
// DST-01: express-append-commit
// ===========================================================================

/// Enumerate segment/proof/metadata sync crash points, quorum-1 vs exact quorum
/// vs response drop, stale attempt & same-offset new payload replay, single
/// generation publish, unreferenced attempt GC, and live/leased segment protection.
pub async fn run_express_append_commit_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    consistency: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    register_probes(&probes, DST01_REQUIRED_PROBES);
    let mut cluster = ExpressSimCluster::new(topology, seed, probes.clone());
    let mut oracle = ExpressReferenceOracle::new(probes.clone());
    let rng = SimRng::from_seed(seed ^ 0xD570_0101);
    let mut ops = 0u64;

    let pool_a1 = cluster.primary_pool_uuid();
    oracle.register_pool_az(pool_a1.clone(), "az-a");
    let bucket_name = "append-dir--aza--x-s3";
    let bkt = cluster
        .create_directory_bucket(bucket_name, "az-a", pool_a1.clone())
        .await
        .expect("create directory bucket");
    oracle.record_bucket_created(bucket_name, bkt.incarnation_id, "az-a", bkt.allowed_pools.clone());
    let sess = cluster
        .issue_session("writer-a", bucket_name, SessionMode::ReadWrite)
        .expect("issue RW session");
    let key = "logs/stream.bin";
    let crash_key = format!("{bucket_name}/{key}");

    // 1. Initial inline PUT at offset=0 (<= inline threshold), followed by segment promotion.
    let base_chunk = seeded_bytes(&rng, 64, EXPRESS_INLINE_THRESHOLD_BYTES.min(256));
    let r0 = cluster
        .put_or_append(
            &pool_a1,
            "n1",
            &sess,
            bucket_name,
            key,
            0,
            &base_chunk,
            None,
            None,
            Some(&pool_a1),
            Some(&mut oracle),
        )
        .await
        .expect("offset=0 inline put");
    ops += 1;
    let mut cur_offset = r0.logical_length;

    let read0 = cluster
        .get_object(&pool_a1, "n1", &sess, bucket_name, key)
        .await
        .expect("read base");
    oracle.check_read_object(bkt.incarnation_id, key, read0.as_ref());
    ops += 1;

    // 2. CrashPoint 1: ExpressAppendSegmentWrite -> verify unchanged, retry with DIFFERENT payload.
    let crashed_delta_1 = seeded_bytes(&rng, 600, 1100);
    cluster
        .crashes
        .arm(CrashPoint::ExpressAppendSegmentWrite, &crash_key);
    let err1 = cluster
        .put_or_append(
            &pool_a1,
            "n1",
            &sess,
            bucket_name,
            key,
            cur_offset,
            &crashed_delta_1,
            None,
            None,
            Some(&pool_a1),
            Some(&mut oracle),
        )
        .await;
    assert_eq!(
        err1,
        Err(ExpressError::CrashInjected(
            CrashPoint::ExpressAppendSegmentWrite
        ))
    );
    cluster.crash_and_recover(false).await.expect("recover 1");
    let after_c1 = cluster
        .get_object(&pool_a1, "n1", &sess, bucket_name, key)
        .await
        .expect("read after segment crash");
    oracle.check_read_object(bkt.incarnation_id, key, after_c1.as_ref());
    ops += 2;

    // Retry at SAME offset with brand-new payload -> must commit cleanly with new delta only.
    let retry_delta_1 = seeded_bytes(&rng, 600, 1100);
    let r1 = cluster
        .put_or_append(
            &pool_a1,
            "n1",
            &sess,
            bucket_name,
            key,
            cur_offset,
            &retry_delta_1,
            None,
            None,
            Some(&pool_a1),
            Some(&mut oracle),
        )
        .await
        .expect("retry after segment crash");
    assert_eq!(r1.object_id, r0.object_id);
    assert_eq!(r1.content_generation, 2);
    cur_offset = r1.logical_length;
    ops += 1;

    // 3. CrashPoint 2: ExpressAppendProofSync -> verify old gen intact & retry commits.
    let crashed_delta_2 = seeded_bytes(&rng, 300, 700);
    cluster
        .crashes
        .arm(CrashPoint::ExpressAppendProofSync, &crash_key);
    let err2 = cluster
        .put_or_append(
            &pool_a1,
            "n1",
            &sess,
            bucket_name,
            key,
            cur_offset,
            &crashed_delta_2,
            None,
            None,
            Some(&pool_a1),
            Some(&mut oracle),
        )
        .await;
    assert_eq!(
        err2,
        Err(ExpressError::CrashInjected(
            CrashPoint::ExpressAppendProofSync
        ))
    );
    cluster.crash_and_recover(false).await.expect("recover 2");
    let after_c2 = cluster
        .get_object(&pool_a1, "n1", &sess, bucket_name, key)
        .await
        .expect("read after proof crash");
    oracle.check_read_object(bkt.incarnation_id, key, after_c2.as_ref());
    ops += 2;

    // 4. CrashPoint 3: ExpressAppendMetaCommit -> verify old gen intact & retry commits.
    let crashed_delta_3 = seeded_bytes(&rng, 250, 500);
    cluster
        .crashes
        .arm(CrashPoint::ExpressAppendMetaCommit, &crash_key);
    let err3 = cluster
        .put_or_append(
            &pool_a1,
            "n1",
            &sess,
            bucket_name,
            key,
            cur_offset,
            &crashed_delta_3,
            None,
            None,
            Some(&pool_a1),
            Some(&mut oracle),
        )
        .await;
    assert_eq!(
        err3,
        Err(ExpressError::CrashInjected(
            CrashPoint::ExpressAppendMetaCommit
        ))
    );
    cluster.crash_and_recover(false).await.expect("recover 3");
    let after_c3 = cluster
        .get_object(&pool_a1, "n1", &sess, bucket_name, key)
        .await
        .expect("read after meta commit crash");
    oracle.check_read_object(bkt.incarnation_id, key, after_c3.as_ref());
    ops += 2;

    // 5. Quorum boundary: write_quorum - 1 healthy drives MUST reject without publishing!
    let total_drives = topology.total_drives;
    let sub_quorum_offline = total_drives - (topology.write_quorum - 1);
    cluster.pools[0].set_offline_drives(sub_quorum_offline);
    let sub_delta = seeded_bytes(&rng, 200, 400);
    let sub_res = cluster
        .put_or_append(
            &pool_a1,
            "n1",
            &sess,
            bucket_name,
            key,
            cur_offset,
            &sub_delta,
            None,
            None,
            Some(&pool_a1),
            Some(&mut oracle),
        )
        .await;
    if matches!(sub_res, Err(ExpressError::QuorumNotMet { .. })) {
        probes.reachable(
            "express.dst01.sub_quorum_rejected",
            json!({"offline": sub_quorum_offline, "write_quorum": topology.write_quorum}),
        );
    } else {
        consistency.record_violation(
            "append_sub_quorum_rejected",
            key,
            format!("expected QuorumNotMet at write_quorum-1, got {sub_res:?}"),
        );
    }
    ops += 1;

    // Exact write_quorum healthy drives MUST succeed!
    let exact_quorum_offline = total_drives - topology.write_quorum;
    cluster.pools[0].set_offline_drives(exact_quorum_offline);
    let exact_delta = seeded_bytes(&rng, 200, 400);
    let exact_res = cluster
        .put_or_append(
            &pool_a1,
            "n1",
            &sess,
            bucket_name,
            key,
            cur_offset,
            &exact_delta,
            None,
            None,
            Some(&pool_a1),
            Some(&mut oracle),
        )
        .await;
    match exact_res {
        Ok(res) => {
            probes.reachable(
                "express.dst01.exact_quorum_committed",
                json!({"offline": exact_quorum_offline, "gen": res.content_generation}),
            );
            cur_offset = res.logical_length;
        }
        Err(err) => {
            consistency.record_violation(
                "append_exact_quorum_committed",
                key,
                format!("exact write_quorum append failed: {err:?}"),
            );
        }
    }
    cluster.pools[0].all_drives_online();
    let healed = cluster
        .heal_object(&pool_a1, "n1", bucket_name, key, bkt.incarnation_id, Some(&mut oracle))
        .await
        .expect("heal after degraded exact-quorum write");
    assert!(healed >= exact_quorum_offline);
    ops += 2;

    // 6. CrashPoint 4: ExpressAppendResponseDrop (committed durably, reply lost!)
    let drop_offset = cur_offset;
    let drop_delta = seeded_bytes(&rng, 333, 666);
    cluster
        .crashes
        .arm(CrashPoint::ExpressAppendResponseDrop, &crash_key);
    let drop_res = cluster
        .put_or_append(
            &pool_a1,
            "n1",
            &sess,
            bucket_name,
            key,
            drop_offset,
            &drop_delta,
            None,
            None,
            Some(&pool_a1),
            Some(&mut oracle),
        )
        .await;
    let dropped_attempt = match drop_res {
        Err(ExpressError::ResponseDroppedIndeterminate { attempt_id, .. }) => attempt_id,
        other => {
            consistency.record_violation(
                "append_response_drop",
                key,
                format!("expected ResponseDroppedIndeterminate, got {other:?}"),
            );
            String::new()
        }
    };
    ops += 1;

    // Replay stale attempt AND new non-empty payload at the SAME old offset -> MUST be rejected!
    let replay_new_delta = seeded_bytes(&rng, 100, 200);
    let replay_err = cluster
        .put_or_append(
            &pool_a1,
            "n1",
            &sess,
            bucket_name,
            key,
            drop_offset,
            &replay_new_delta,
            None,
            None,
            Some(&pool_a1),
            Some(&mut oracle),
        )
        .await;
    let stale_err = cluster
        .put_or_append(
            &pool_a1,
            "n1",
            &sess,
            bucket_name,
            key,
            drop_offset,
            &drop_delta,
            None,
            None,
            Some(&pool_a1),
            Some(&mut oracle),
        )
        .await;
    if matches!(replay_err, Err(ExpressError::OffsetMismatch { .. }))
        && matches!(stale_err, Err(ExpressError::OffsetMismatch { .. }))
    {
        probes.reachable(
            "express.dst01.same_offset_single_winner",
            json!({"offset": drop_offset}),
        );
    } else {
        consistency.record_violation(
            "same_offset_single_winner",
            key,
            format!("expected OffsetMismatch on replay, got {replay_err:?} / {stale_err:?}"),
        );
    }
    ops += 2;

    // Recover & confirm committed generation survived and matches incremental CRC64NVME + SHA-256!
    cluster.crash_and_recover(false).await.expect("recover 4");
    let post_drop = cluster
        .get_object(&pool_a1, "n1", &sess, bucket_name, key)
        .await
        .expect("read after response drop")
        .expect("object exists after response drop");
    oracle.resolve_indeterminate_append_as_committed(
        bkt.incarnation_id,
        key,
        post_drop.manifest.content_generation,
        drop_offset,
        &dropped_attempt,
    );
    oracle.check_read_object(bkt.incarnation_id, key, Some(&post_drop));
    if crc64nvme(&post_drop.payload) == post_drop.manifest.full_crc64nvme {
        probes.reachable(
            "express.dst01.incremental_crc64nvme_exact",
            json!({"len": post_drop.payload.len(), "segments": post_drop.manifest.segments.len()}),
        );
    }
    ops += 1;

    // 7. ReadLease protection + GC reclamation of unreferenced failed attempts!
    let lease = cluster
        .acquire_read_lease(bucket_name, key, 60_000, Some(&mut oracle))
        .expect("acquire read lease");
    let (reclaimed, _deferred) = cluster.run_gc(None, Some(&mut oracle)).await;
    if reclaimed >= 3 {
        probes.reachable(
            "express.dst01.unreferenced_attempt_gc",
            json!({"reclaimed": reclaimed}),
        );
    } else {
        consistency.record_violation(
            "unreferenced_attempt_gc",
            key,
            format!("expected >=3 aborted attempts reclaimed, got {reclaimed}"),
        );
    }
    // Live object MUST remain 100% readable while leased & after GC!
    let still_live = cluster
        .get_object(&pool_a1, "n1", &sess, bucket_name, key)
        .await
        .expect("read live after gc");
    oracle.check_read_object(bkt.incarnation_id, key, still_live.as_ref());
    if still_live.is_some() {
        probes.reachable(
            "express.dst01.live_segment_protected",
            json!({"lease_id": lease.lease_id}),
        );
    }
    cluster.release_read_lease(lease.lease_id, Some(&mut oracle));
    let _ = cluster.run_gc(None, Some(&mut oracle)).await;
    oracle.check_quiesce_hygiene(
        cluster.active_lock_count(),
        cluster.pending_txs.len(),
        cluster.orphan_attempt_count(),
    );
    ops += 3;

    oracle.sync_into(consistency);
    finalize_express_trace(&cluster, trace);
    ops
}

// ===========================================================================
// DST-02: express-rename-decision
// ===========================================================================

/// Enumerate all 5 rename crash points (dual-lock, prepare, atomic zonal index
/// and idempotency commit, cache invalidate, GC cleanup) plus crash-during-recovery,
/// pre-commit old view, post-commit new view only, idempotent replay without
/// rollback or harming recreated source, cross-shard and cross-pool targets, and
/// zero payload bytes moved.
pub async fn run_express_rename_decision_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    consistency: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    register_probes(&probes, DST02_REQUIRED_PROBES);
    let mut cluster = ExpressSimCluster::new(topology, seed, probes.clone());
    let mut oracle = ExpressReferenceOracle::new(probes.clone());
    let rng = SimRng::from_seed(seed ^ 0xD570_0202);
    let mut ops = 0u64;

    let pool_a1 = cluster.primary_pool_uuid();
    oracle.register_pool_az(pool_a1.clone(), "az-a");
    let pool_a2 = cluster
        .register_pool("a2", "az-a", false, Some(&mut oracle))
        .await
        .expect("add same-AZ pool A2");
    let bucket_name = "rename-dir--aza--x-s3";
    let bkt = cluster
        .create_directory_bucket(bucket_name, "az-a", pool_a1.clone())
        .await
        .expect("create bucket");
    oracle.record_bucket_created(bucket_name, bkt.incarnation_id, "az-a", bkt.allowed_pools.clone());
    let sess = cluster
        .issue_session("renamer", bucket_name, SessionMode::ReadWrite)
        .expect("issue RW session");

    // Pick two keys guaranteed to reside on different name shards for cross-shard rename.
    let src_key = "alpha/src-file.dat";
    let mut dst_key = "omega/dst-file.dat".to_string();
    let mut suffix = 0u32;
    while key_name_shard(&dst_key) == key_name_shard(src_key) {
        suffix += 1;
        dst_key = format!("omega/dst-file-{suffix}.dat");
    }

    // Seed src on pool A1 and old dst on pool A2 (cross-pool overwrite target in same AZ!).
    let src_payload = seeded_bytes(&rng, 700, 1500);
    let dst_old_payload = seeded_bytes(&rng, 600, 1200);
    let src_put = cluster
        .put_or_append(
            &pool_a1,
            "n1",
            &sess,
            bucket_name,
            src_key,
            0,
            &src_payload,
            None,
            None,
            Some(&pool_a1),
            Some(&mut oracle),
        )
        .await
        .expect("put src on A1");
    let _dst_put = cluster
        .put_or_append(
            &pool_a1,
            "n1",
            &sess,
            bucket_name,
            &dst_key,
            0,
            &dst_old_payload,
            None,
            None,
            Some(&pool_a2),
            Some(&mut oracle),
        )
        .await
        .expect("put old dst on A2");
    ops += 2;

    // Warm local node read cache on n1 before crash testing!
    let _ = cluster
        .get_object(&pool_a1, "n1", &sess, bucket_name, src_key)
        .await
        .expect("warm cache src");
    let _ = cluster
        .get_object(&pool_a1, "n1", &sess, bucket_name, &dst_key)
        .await
        .expect("warm cache dst");

    let pair = format!("{bucket_name}/{src_key}->{dst_key}");

    // 1. Pre-commit crash points: ExpressRenameDualLock & ExpressRenamePrepare.
    for cp in [
        CrashPoint::ExpressRenameDualLock,
        CrashPoint::ExpressRenamePrepare,
    ] {
        cluster.crashes.arm(cp, &pair);
        let err = cluster
            .rename_object(
                &pool_a1,
                "n1",
                &sess,
                bucket_name,
                src_key,
                &dst_key,
                Some("tok-pre"),
                RenameConditions::default(),
                Some(&mut oracle),
            )
            .await;
        assert_eq!(err, Err(ExpressError::CrashInjected(cp)));
        assert_eq!(cluster.active_lock_count(), 0);
        cluster.crash_and_recover(false).await.expect("recover pre-commit");

        // Pre-commit MUST preserve exact old view on both src and dst!
        let r_src = cluster
            .get_object(&pool_a1, "n1", &sess, bucket_name, src_key)
            .await
            .expect("read src pre-commit");
        let r_dst = cluster
            .get_object(&pool_a1, "n1", &sess, bucket_name, &dst_key)
            .await
            .expect("read dst pre-commit");
        oracle.check_read_object(bkt.incarnation_id, src_key, r_src.as_ref());
        oracle.check_read_object(bkt.incarnation_id, &dst_key, r_dst.as_ref());
        let listed = cluster
            .list_objects_single_page(&pool_a1, "n1", &sess, bucket_name)
            .expect("list pre-commit");
        oracle.check_single_page_list(bkt.incarnation_id, &listed);
        probes.reachable(
            "express.dst02.pre_commit_old_view",
            json!({"crash_point": cp.slug()}),
        );
        ops += 4;
    }

    // 2. Post-commit crash point: ExpressRenameIndexCommit + CRASH-DURING-RECOVERY!
    cluster
        .crashes
        .arm(CrashPoint::ExpressRenameIndexCommit, &pair);
    let err_commit = cluster
        .rename_object(
            &pool_a1,
            "n1",
            &sess,
            bucket_name,
            src_key,
            &dst_key,
            Some("tok-commit"),
            RenameConditions::default(),
            Some(&mut oracle),
        )
        .await;
    assert_eq!(
        err_commit,
        Err(ExpressError::CrashInjected(
            CrashPoint::ExpressRenameIndexCommit
        ))
    );
    // Crash AGAIN during recovery replay!
    cluster
        .crash_and_recover(true)
        .await
        .expect("recover with crash-during-recovery");
    probes.reachable("express.dst02.crash_during_recovery", json!({"pair": pair}));

    // Post-commit MUST expose ONLY the new view (src absent, dst has src's exact object_id & bytes)!
    let post_src = cluster
        .get_object(&pool_a1, "n1", &sess, bucket_name, src_key)
        .await
        .expect("read src post-commit");
    let post_dst = cluster
        .get_object(&pool_a1, "n1", &sess, bucket_name, &dst_key)
        .await
        .expect("read dst post-commit");
    oracle.check_read_object(bkt.incarnation_id, src_key, post_src.as_ref());
    oracle.check_read_object(bkt.incarnation_id, &dst_key, post_dst.as_ref());
    let listed_post = cluster
        .list_objects_single_page(&pool_a1, "n1", &sess, bucket_name)
        .expect("list post-commit");
    oracle.check_single_page_list(bkt.incarnation_id, &listed_post);
    if post_src.is_none()
        && post_dst
            .as_ref()
            .is_some_and(|d| d.manifest.object_id == src_put.object_id)
    {
        probes.reachable(
            "express.dst02.post_commit_new_view_only",
            json!({"object_id": src_put.object_id.0}),
        );
    }
    ops += 4;

    // 3. Recreate `src_key` with a brand-new generation, then REPLAY `tok-commit`!
    let recreated_payload = seeded_bytes(&rng, 400, 900);
    let rec_put = cluster
        .put_or_append(
            &pool_a1,
            "n1",
            &sess,
            bucket_name,
            src_key,
            0,
            &recreated_payload,
            None,
            None,
            Some(&pool_a1),
            Some(&mut oracle),
        )
        .await
        .expect("recreate src");
    assert_ne!(rec_put.object_id, src_put.object_id);

    // Same token + same params -> returns cached committed outcome, NEVER rolls back dst or deletes new src!
    let replay = cluster
        .rename_object(
            &pool_a1,
            "n1",
            &sess,
            bucket_name,
            src_key,
            &dst_key,
            Some("tok-commit"),
            RenameConditions::default(),
            Some(&mut oracle),
        )
        .await
        .expect("idempotent token replay");
    if replay.replayed_from_ledger {
        probes.reachable(
            "express.dst02.replay_idempotent_no_rollback",
            json!({"token": "tok-commit"}),
        );
    }

    // Same token + DIFFERENT parameters -> MUST fail with IdempotencyConflict!
    let conflict = cluster
        .rename_object(
            &pool_a1,
            "n1",
            &sess,
            bucket_name,
            src_key,
            "other/target.dat",
            Some("tok-commit"),
            RenameConditions::default(),
            Some(&mut oracle),
        )
        .await;
    assert!(matches!(conflict, Err(ExpressError::IdempotencyConflict(_))));

    // Verify recreated source was NOT harmed and dst still holds the committed moved object!
    let check_new_src = cluster
        .get_object(&pool_a1, "n1", &sess, bucket_name, src_key)
        .await
        .expect("read recreated src");
    let check_dst = cluster
        .get_object(&pool_a1, "n1", &sess, bucket_name, &dst_key)
        .await
        .expect("read committed dst");
    oracle.check_read_object(bkt.incarnation_id, src_key, check_new_src.as_ref());
    oracle.check_read_object(bkt.incarnation_id, &dst_key, check_dst.as_ref());
    if check_new_src
        .as_ref()
        .is_some_and(|s| s.manifest.object_id == rec_put.object_id)
    {
        probes.reachable(
            "express.dst02.recreated_source_protected",
            json!({"new_src_id": rec_put.object_id.0}),
        );
    }
    ops += 5;

    // 4. Post-commit crash points: ExpressRenameCacheInvalidate & ExpressRenameGcCleanup!
    // Move `dst_key` -> `"gamma/moved-1.dat"` (non-existent target, hitting CacheInvalidate crash).
    let dst2 = "gamma/moved-1.dat";
    let pair2 = format!("{bucket_name}/{dst_key}->{dst2}");
    cluster
        .crashes
        .arm(CrashPoint::ExpressRenameCacheInvalidate, &pair2);
    let err_cache = cluster
        .rename_object(
            &pool_a1,
            "n1",
            &sess,
            bucket_name,
            &dst_key,
            dst2,
            Some("tok-cache"),
            RenameConditions {
                if_none_match_dst: true,
                ..Default::default()
            },
            Some(&mut oracle),
        )
        .await;
    assert_eq!(
        err_cache,
        Err(ExpressError::CrashInjected(
            CrashPoint::ExpressRenameCacheInvalidate
        ))
    );
    // Read BEFORE reboot on n1 (whose cache was NOT invalidated!) -> read barrier MUST evict stale cache!
    let stale_check_old = cluster
        .get_object(&pool_a1, "n1", &sess, bucket_name, &dst_key)
        .await
        .expect("read old key after cache-inv crash");
    let stale_check_new = cluster
        .get_object(&pool_a1, "n1", &sess, bucket_name, dst2)
        .await
        .expect("read new key after cache-inv crash");
    oracle.check_read_object(bkt.incarnation_id, &dst_key, stale_check_old.as_ref());
    oracle.check_read_object(bkt.incarnation_id, dst2, stale_check_new.as_ref());
    ops += 3;

    // Move `src_key` -> `dst2` (overwriting dst2, hitting ExpressRenameGcCleanup crash).
    let pair3 = format!("{bucket_name}/{src_key}->{dst2}");
    cluster
        .crashes
        .arm(CrashPoint::ExpressRenameGcCleanup, &pair3);
    let err_gc = cluster
        .rename_object(
            &pool_a1,
            "n1",
            &sess,
            bucket_name,
            src_key,
            dst2,
            Some("tok-gc"),
            RenameConditions::default(),
            Some(&mut oracle),
        )
        .await;
    assert_eq!(
        err_gc,
        Err(ExpressError::CrashInjected(
            CrashPoint::ExpressRenameGcCleanup
        ))
    );
    cluster.crash_and_recover(false).await.expect("recover gc crash");
    // Self-rename must preserve the sole reference and never enqueue it into GC!
    let _ = cluster
        .rename_object(
            &pool_a1,
            "n1",
            &sess,
            bucket_name,
            dst2,
            dst2,
            Some("tok-self"),
            RenameConditions::default(),
            Some(&mut oracle),
        )
        .await
        .expect("self-rename safe");
    let _ = cluster.run_gc(None, Some(&mut oracle)).await;
    let self_intact = cluster
        .get_object(&pool_a1, "n1", &sess, bucket_name, dst2)
        .await
        .expect("read after self-rename and GC");
    oracle.check_read_object(bkt.incarnation_id, dst2, self_intact.as_ref());
    let final_list = cluster
        .list_objects_single_page(&pool_a1, "n1", &sess, bucket_name)
        .expect("final list");
    oracle.check_single_page_list(bkt.incarnation_id, &final_list);

    if cluster.rename_payload_bytes_moved == 0 {
        probes.reachable("express.dst02.zero_payload_move", json!({"bytes_moved": 0}));
    } else {
        consistency.record_violation(
            "rename_zero_payload_move",
            bucket_name,
            format!("moved {} bytes", cluster.rename_payload_bytes_moved),
        );
    }
    oracle.check_quiesce_hygiene(
        cluster.active_lock_count(),
        cluster.pending_txs.len(),
        cluster.orphan_attempt_count(),
    );
    ops += 3;

    oracle.sync_into(consistency);
    finalize_express_trace(&cluster, trace);
    ops
}

// ===========================================================================
// DST-03: express-auth-epoch
// ===========================================================================

/// Virtual clock boundaries (T-1, T, T+1), wall-clock rollback, out-of-order
/// policy updates, offline node restart fail-closed & resync, bucket delete +
/// recreate incarnation invalidation, revocation epoch crash, and in-flight
/// commit barrier re-check.
pub async fn run_express_auth_epoch_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    consistency: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    register_probes(&probes, DST03_REQUIRED_PROBES);
    let mut cluster = ExpressSimCluster::new(topology, seed, probes.clone());
    let mut oracle = ExpressReferenceOracle::new(probes.clone());
    let rng = SimRng::from_seed(seed ^ 0xD570_0303);
    let mut ops = 0u64;

    let pool_a1 = cluster.primary_pool_uuid();
    oracle.register_pool_az(pool_a1.clone(), "az-a");
    let bucket_name = "auth-dir--aza--x-s3";
    let bkt1 = cluster
        .create_directory_bucket(bucket_name, "az-a", pool_a1.clone())
        .await
        .expect("create inc 1");
    oracle.record_bucket_created(
        bucket_name,
        bkt1.incarnation_id,
        "az-a",
        bkt1.allowed_pools.clone(),
    );
    oracle.record_and_check_auth_epoch(cluster.cluster_revocation_epoch, "init");

    let rw_sess = cluster
        .issue_session("user-rw", bucket_name, SessionMode::ReadWrite)
        .expect("issue RW");
    let ro_sess = cluster
        .issue_session("user-ro", bucket_name, SessionMode::ReadOnly)
        .expect("issue RO");

    // 1. Virtual clock T - 1ms: valid RW succeeds, RO reads ok and rejects writes.
    cluster
        .clock
        .advance(Duration::from_millis((EXPRESS_SESSION_TTL_MS - 1) as u64));
    let t_minus_1 = cluster.clock.now_unix_ms();
    assert_eq!(t_minus_1, rw_sess.expires_at_ms - 1);

    let payload = seeded_bytes(&rng, 128, 300);
    let rw_ok = cluster
        .put_or_append(
            &pool_a1,
            "n1",
            &rw_sess,
            bucket_name,
            "k1",
            0,
            &payload,
            None,
            None,
            Some(&pool_a1),
            Some(&mut oracle),
        )
        .await
        .is_ok();
    oracle.check_auth_decision(&rw_sess, t_minus_1, true, true, rw_ok);

    let ro_read_ok = cluster
        .get_object(&pool_a1, "n1", &ro_sess, bucket_name, "k1")
        .await
        .is_ok();
    oracle.check_auth_decision(&ro_sess, t_minus_1, false, true, ro_read_ok);

    let ro_write_ok = cluster
        .put_or_append(
            &pool_a1,
            "n1",
            &ro_sess,
            bucket_name,
            "k2",
            0,
            b"denied",
            None,
            None,
            Some(&pool_a1),
            Some(&mut oracle),
        )
        .await
        .is_ok();
    oracle.check_auth_decision(&ro_sess, t_minus_1, true, true, ro_write_ok);
    if rw_ok && ro_read_ok && !ro_write_ok {
        probes.reachable(
            "express.dst03.clock_boundary_t_minus_1_allowed",
            json!({"now_ms": t_minus_1}),
        );
    }
    ops += 3;

    // 2. Virtual clock T (exact expiry) and T + 1ms: MUST reject!
    cluster.clock.advance(Duration::from_millis(1));
    let t_exact = cluster.clock.now_unix_ms();
    assert_eq!(t_exact, rw_sess.expires_at_ms);
    let at_t_res = cluster.validate_session(&pool_a1, "n1", &rw_sess, false);
    oracle.check_auth_decision(&rw_sess, t_exact, false, true, at_t_res.is_ok());

    cluster.clock.advance(Duration::from_millis(1));
    let t_plus_1 = cluster.clock.now_unix_ms();
    let at_t1_res = cluster.validate_session(&pool_a1, "n1", &rw_sess, false);
    oracle.check_auth_decision(&rw_sess, t_plus_1, false, true, at_t1_res.is_ok());
    if matches!(at_t_res, Err(ExpressError::AuthExpired(_)))
        && matches!(at_t1_res, Err(ExpressError::AuthExpired(_)))
    {
        probes.reachable(
            "express.dst03.clock_boundary_t_and_t_plus_1_rejected",
            json!({"t": t_exact, "t_plus_1": t_plus_1}),
        );
    }
    ops += 2;

    // 3. Hostile wall-clock rollback (-120s) on n1 -> expired session MUST NOT resurrect!
    cluster.clock.set_node_skew_ms("n1", -120_000);
    let rollback_res = cluster.validate_session(&pool_a1, "n1", &rw_sess, false);
    oracle.check_auth_decision(&rw_sess, t_plus_1, false, true, rollback_res.is_ok());
    if matches!(rollback_res, Err(ExpressError::AuthExpired(_))) {
        probes.reachable(
            "express.dst03.clock_rollback_no_resurrection",
            json!({"skew_ms": -120_000}),
        );
    }
    cluster.clock.clear_faults();
    ops += 1;

    // 4. Out-of-order policy updates + CrashPoint::ExpressAuthEpochPublish!
    let fresh_before_rev = cluster
        .issue_session("user-inflight", bucket_name, SessionMode::ReadWrite)
        .expect("issue fresh pre-revoke");
    cluster
        .crashes
        .arm(CrashPoint::ExpressAuthEpochPublish, bucket_name);
    let crash_ep = cluster
        .publish_revocation_epoch(bucket_name, 5, true)
        .await;
    assert_eq!(
        crash_ep,
        Err(ExpressError::CrashInjected(
            CrashPoint::ExpressAuthEpochPublish
        ))
    );
    cluster.crash_and_recover(false).await.expect("recover auth crash");
    oracle.record_and_check_auth_epoch(cluster.cluster_revocation_epoch, "post_crash");

    // Partition node n2 BEFORE publishing revocation epoch 5 + key rotation!
    cluster.pools[0].nodes[1].partitioned = true;
    let published_ep = cluster
        .publish_revocation_epoch(bucket_name, 5, true)
        .await
        .expect("publish revocation epoch 5 on majority");
    oracle.record_and_check_auth_epoch(published_ep, "published_5");

    // Deliver out-of-order stale epoch 3 to n1 -> monotonic floor must stay at 5!
    let after_ooo = cluster.deliver_policy_epoch_to_node(&pool_a1, "n1", 3);
    oracle.record_and_check_auth_epoch(after_ooo, "out_of_order_3");
    if after_ooo == 5 {
        probes.reachable(
            "express.dst03.out_of_order_policy_monotonic_epoch",
            json!({"delivered": 3, "retained": after_ooo}),
        );
    }
    ops += 4;

    // 5. In-flight op holding pre-revocation credential checked at commit barrier -> REJECTED!
    let inflight_res = cluster
        .put_or_append(
            &pool_a1,
            "n1",
            &fresh_before_rev,
            bucket_name,
            "k-revoked",
            0,
            b"late-inflight",
            None,
            None,
            Some(&pool_a1),
            Some(&mut oracle),
        )
        .await;
    oracle.check_auth_decision(
        &fresh_before_rev,
        cluster.clock.now_unix_ms(),
        true,
        true,
        inflight_res.is_ok(),
    );
    if matches!(inflight_res, Err(ExpressError::AuthRevoked(_))) {
        probes.reachable(
            "express.dst03.inflight_rechecked_at_commit",
            json!({"epoch": published_ep}),
        );
    }
    ops += 1;

    // 6. Offline/partitioned node n2 fails closed on stale session, restarts, resyncs, then accepts new session!
    let stale_on_n2 = cluster.validate_session(&pool_a1, "n2", &fresh_before_rev, false);
    oracle.check_auth_decision(
        &fresh_before_rev,
        cluster.clock.now_unix_ms(),
        false,
        false,
        stale_on_n2.is_ok(),
    );
    // Heal partition & reboot cluster -> n2 catches up to epoch 5.
    cluster.pools[0].nodes[1].partitioned = false;
    cluster.crash_and_recover(false).await.expect("n2 reboot & resync");
    let old_still_denied_n2 = cluster.validate_session(&pool_a1, "n2", &fresh_before_rev, false);
    let post_rev_sess = cluster
        .issue_session("user-post-rev", bucket_name, SessionMode::ReadWrite)
        .expect("issue post-revocation session");
    let new_ok_n2 = cluster.validate_session(&pool_a1, "n2", &post_rev_sess, true);
    if matches!(stale_on_n2, Err(ExpressError::AuthPolicyStaleFailClosed(_)))
        && matches!(old_still_denied_n2, Err(ExpressError::AuthRevoked(_)))
        && new_ok_n2.is_ok()
    {
        probes.reachable(
            "express.dst03.offline_node_fail_closed_and_resync",
            json!({"node": "n2", "synced_epoch": cluster.pools[0].nodes[1].revocation_epoch}),
        );
    }
    ops += 3;

    // 7. Bucket delete + recreate (incarnation 1 -> 2): old-incarnation session permanently invalid!
    cluster
        .delete_object(&pool_a1, "n1", &post_rev_sess, bucket_name, "k1", Some(&mut oracle))
        .await
        .expect("empty bucket");
    let deleted_inc = cluster
        .delete_directory_bucket(bucket_name)
        .await
        .expect("delete bucket inc 1");
    oracle.record_bucket_deleted(bucket_name, deleted_inc);

    let bkt2 = cluster
        .create_directory_bucket(bucket_name, "az-a", pool_a1.clone())
        .await
        .expect("recreate bucket inc 2");
    assert_eq!(bkt2.incarnation_id, bkt1.incarnation_id + 1);
    oracle.record_bucket_created(
        bucket_name,
        bkt2.incarnation_id,
        "az-a",
        bkt2.allowed_pools.clone(),
    );

    // `post_rev_sess` is still within TTL & revocation epoch, yet bound to incarnation 1 -> MUST fail!
    let old_inc_res = cluster.validate_session(&pool_a1, "n1", &post_rev_sess, false);
    oracle.check_auth_decision(
        &post_rev_sess,
        cluster.clock.now_unix_ms(),
        false,
        true,
        old_inc_res.is_ok(),
    );
    if matches!(old_inc_res, Err(ExpressError::AuthWrongIncarnation(_))) {
        probes.reachable(
            "express.dst03.recreate_incarnation_invalidates_old_session",
            json!({"old_inc": bkt1.incarnation_id, "new_inc": bkt2.incarnation_id}),
        );
    }
    ops += 3;

    oracle.sync_into(consistency);
    finalize_express_trace(&cluster, trace);
    ops
}

// ===========================================================================
// DST-04: express-zone-fence
// ===========================================================================

/// Partial A2/B1 registration, B-first pool ordering & pool index renumbering,
/// primary pool unreachable + full AZ refusing cross-AZ fallback, interrupted
/// decommission resuming in-AZ, last-zone-pool decommission blocked, and stale
/// holder delayed commit rejected.
pub async fn run_express_zone_fence_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    consistency: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    register_probes(&probes, DST04_REQUIRED_PROBES);
    let mut cluster = ExpressSimCluster::new(topology, seed, probes.clone());
    let mut oracle = ExpressReferenceOracle::new(probes.clone());
    let rng = SimRng::from_seed(seed ^ 0xD570_0404);
    let mut ops = 0u64;

    let pool_a1 = cluster.primary_pool_uuid();
    oracle.register_pool_az(pool_a1.clone(), "az-a");
    let bucket_name = "zone-dir--aza--x-s3";
    let bkt = cluster
        .create_directory_bucket(bucket_name, "az-a", pool_a1.clone())
        .await
        .expect("create az-a bucket");
    oracle.record_bucket_created(bucket_name, bkt.incarnation_id, "az-a", bkt.allowed_pools.clone());
    let sess = cluster
        .issue_session("zone-user", bucket_name, SessionMode::ReadWrite)
        .expect("issue RW");

    // Seed two objects on A1 before expansion.
    let p1 = seeded_bytes(&rng, 400, 800);
    let p2 = seeded_bytes(&rng, 500, 900);
    let _ = cluster
        .put_or_append(
            &pool_a1,
            "n1",
            &sess,
            bucket_name,
            "z/obj-1",
            0,
            &p1,
            None,
            None,
            Some(&pool_a1),
            Some(&mut oracle),
        )
        .await
        .expect("put z/obj-1");
    let _ = cluster
        .put_or_append(
            &pool_a1,
            "n1",
            &sess,
            bucket_name,
            "z/obj-2",
            0,
            &p2,
            None,
            None,
            Some(&pool_a1),
            Some(&mut oracle),
        )
        .await
        .expect("put z/obj-2");
    ops += 2;

    // 1. Partial registration crash on A2 (`CrashPoint::ExpressZoneBindPartial`).
    cluster
        .crashes
        .arm(CrashPoint::ExpressZoneBindPartial, "a2");
    let partial_err = cluster
        .register_pool("a2", "az-a", false, Some(&mut oracle))
        .await;
    assert_eq!(
        partial_err,
        Err(ExpressError::CrashInjected(
            CrashPoint::ExpressZoneBindPartial
        ))
    );
    cluster
        .crash_and_recover(false)
        .await
        .expect("recover partial zone bind");
    ops += 2;

    // Capture stale coordinator's `(topology_epoch, lock_epoch)` BEFORE clean expansion!
    let stale_topology_epoch = cluster.topology_epoch;
    let stale_lock_epoch = cluster.lock_epoch;

    // 2. Register A2 (az-a) and B1 (az-b) with B-first ordering (`insert_at_front = true` so Pool 0 is in AZ B!).
    let pool_a2 = cluster
        .register_pool("a2", "az-a", false, Some(&mut oracle))
        .await
        .expect("register A2");
    let pool_b1 = cluster
        .register_pool("b1", "az-b", true, Some(&mut oracle))
        .await
        .expect("register B1 at index 0 (B-first)");
    assert_eq!(cluster.pools[0].az, "az-b");

    // Renumber pool array indices and verify UUID-based routing stays strictly inside AZ A!
    cluster.renumber_pool_indices();
    let p3 = seeded_bytes(&rng, 300, 700);
    let _ = cluster
        .put_or_append(
            &pool_a1,
            "n1",
            &sess,
            bucket_name,
            "z/obj-3",
            0,
            &p3,
            Some(cluster.topology_epoch),
            Some(cluster.lock_epoch),
            Some(&pool_a2),
            Some(&mut oracle),
        )
        .await
        .expect("write to A2 after B-first + renumber");
    // Explicit cross-AZ write attempt targeting B1 MUST be rejected!
    let cross_err = cluster
        .put_or_append(
            &pool_a1,
            "n1",
            &sess,
            bucket_name,
            "z/cross-az",
            0,
            b"forbidden",
            None,
            None,
            Some(&pool_b1),
            Some(&mut oracle),
        )
        .await;
    if matches!(cross_err, Err(ExpressError::CrossAzForbidden { .. })) {
        probes.reachable(
            "express.dst04.pool_index_renumbering_b_first_safe",
            json!({"pool0_az": cluster.pools[0].az}),
        );
    }
    ops += 3;

    // 3. Stale holder delayed commit using pre-expansion `(stale_topology_epoch, stale_lock_epoch)` -> REJECTED!
    let stale_res = cluster
        .put_or_append(
            &pool_a1,
            "n1",
            &sess,
            bucket_name,
            "z/obj-1",
            p1.len() as u64,
            b"-stale-append",
            Some(stale_topology_epoch),
            Some(stale_lock_epoch),
            Some(&pool_a1),
            Some(&mut oracle),
        )
        .await;
    if matches!(stale_res, Err(ExpressError::StaleFenceRejected { .. })) {
        probes.reachable(
            "express.dst04.stale_holder_delayed_commit_rejected",
            json!({"stale_top": stale_topology_epoch, "cur_top": cluster.topology_epoch}),
        );
    }
    ops += 1;

    // 4. Primary pool A1 unreachable + A2 full (`capacity = 0`) while B1 has free space ->
    //    MUST fail closed (`ZoneCapacityExhausted`), NEVER spilling into B1!
    cluster
        .find_pool(&pool_a1)
        .unwrap()
        .set_offline_drives(topology.total_drives);
    cluster
        .find_pool(&pool_a2)
        .unwrap()
        .set_all_drives_capacity(Some(0));
    let full_err = cluster
        .put_or_append(
            &pool_a1,
            "n1",
            &sess,
            bucket_name,
            "z/no-spill",
            0,
            b"must-not-hit-b1",
            None,
            None,
            None,
            Some(&mut oracle),
        )
        .await;
    if matches!(full_err, Err(ExpressError::ZoneCapacityExhausted(_))) {
        probes.reachable(
            "express.dst04.primary_pool_unreachable_no_cross_az",
            json!({"a1_offline": true, "a2_full": true, "b1_free": true}),
        );
    }
    // Restore A1 & A2, partition B1 completely -> AZ A continues serving normally!
    cluster.find_pool(&pool_a1).unwrap().all_drives_online();
    cluster
        .find_pool(&pool_a2)
        .unwrap()
        .set_all_drives_capacity(None);
    for n in &mut cluster.find_pool_mut(&pool_b1).unwrap().nodes {
        n.partitioned = true;
    }
    let _ = cluster
        .get_object(&pool_a1, "n1", &sess, bucket_name, "z/obj-3")
        .await
        .expect("AZ A readable while B1 isolated");
    ops += 2;

    // 5. Interrupted decommission of A1 -> A2 (same AZ), crash/recover, then resume to completion!
    let partial_mig = cluster
        .decommission_pool(&pool_a1, true, Some(&mut oracle))
        .await
        .expect("start decommission A1 -> A2");
    assert!(partial_mig >= 1);
    cluster
        .crash_and_recover(false)
        .await
        .expect("recover interrupted decommission");
    let rest_mig = cluster
        .decommission_pool(&pool_a1, false, Some(&mut oracle))
        .await
        .expect("finish decommission A1 -> A2");
    assert!(rest_mig >= 1);
    probes.reachable(
        "express.dst04.interrupted_decommission_resumes_in_az",
        json!({"partial": partial_mig, "resumed": rest_mig}),
    );

    // Verify all 3 objects are readable intact from A2 after A1 retired!
    for k in ["z/obj-1", "z/obj-2", "z/obj-3"] {
        let got = cluster
            .get_object(&pool_a2, "n1", &sess, bucket_name, k)
            .await
            .expect("read from A2 after A1 decommissioned");
        oracle.check_read_object(bkt.incarnation_id, k, got.as_ref());
    }
    ops += 5;

    // 6. Attempt to decommission A2 (last pool in AZ A while B1 exists in AZ B) -> MUST be blocked!
    let last_err = cluster
        .decommission_pool(&pool_a2, false, Some(&mut oracle))
        .await;
    if matches!(last_err, Err(ExpressError::CannotDecommissionLastZonePool(_))) {
        probes.reachable(
            "express.dst04.last_az_pool_decommission_blocked",
            json!({"pool": pool_a2.0}),
        );
    }
    ops += 1;

    // 7. Confirm ZERO cross-AZ RPCs occurred across the entire run!
    let cross_az_count = cluster
        .rpc_events
        .iter()
        .filter(|e| e.bucket_az != e.target_az)
        .count();
    if cross_az_count == 0 && !cluster.rpc_events.is_empty() {
        probes.reachable(
            "express.dst04.zero_cross_az_writes",
            json!({"total_zone_rpcs": cluster.rpc_events.len()}),
        );
    } else {
        consistency.record_violation(
            "zero_cross_az_writes",
            bucket_name,
            format!("observed {cross_az_count} cross-AZ RPCs"),
        );
    }

    oracle.sync_into(consistency);
    finalize_express_trace(&cluster, trace);
    ops
}

// ===========================================================================
// DST-05: express-capability
// ===========================================================================

/// Mixed-version write gating, capability announcement expiry, power loss
/// before vs after `min_read_version` persistence (rollback allowed pre-persist,
/// irreversible post-persist), old-node rejoin blocked from admission/replay/heal,
/// and normal bucket control object preservation.
pub async fn run_express_capability_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    consistency: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    register_probes(&probes, DST05_REQUIRED_PROBES);
    let mut cluster = ExpressSimCluster::new_with_mode(topology, seed, probes.clone(), false);
    let mut oracle = ExpressReferenceOracle::new(probes.clone());
    let rng = SimRng::from_seed(seed ^ 0xD570_0505);
    let mut ops = 0u64;

    let pool_a1 = cluster.primary_pool_uuid();
    oracle.register_pool_az(pool_a1.clone(), "az-a");
    let bucket_name = "cap-dir--aza--x-s3";
    let bkt = cluster
        .create_directory_bucket(bucket_name, "az-a", pool_a1.clone())
        .await
        .expect("create bucket metadata");
    oracle.record_bucket_created(bucket_name, bkt.incarnation_id, "az-a", bkt.allowed_pools.clone());
    let sess = cluster
        .issue_session("upgrade-op", bucket_name, SessionMode::ReadWrite)
        .expect("issue RW");

    // Seed normal bucket control object (must stay byte-identical across entire upgrade!).
    let normal_control = seeded_bytes(&rng, 512, 1024);
    cluster
        .normal_bucket_objects
        .insert(("legacy-normal".into(), "control.bin".into()), normal_control.clone());

    // 1. Mixed-version fleet: upgrade nodes n1..n(N-1) to v2, keep last node on v1!
    let node_ids = topology.node_ids();
    let last_node = node_ids.last().cloned().unwrap();
    for nid in &node_ids[..node_ids.len() - 1] {
        cluster.announce_node_capability(
            &pool_a1,
            nid,
            2,
            CAP_EXPRESS_READ_V1 | CAP_EXPRESS_WRITE_V1,
            60_000,
        );
    }
    let act_mixed = cluster.activate_express_write(Some(&mut oracle)).await;
    let write_mixed = cluster
        .put_or_append(
            &pool_a1,
            "n1",
            &sess,
            bucket_name,
            "should-fail",
            0,
            b"v2-too-early",
            None,
            None,
            Some(&pool_a1),
            Some(&mut oracle),
        )
        .await;
    if matches!(act_mixed, Err(ExpressError::CapabilityNotReady(_)))
        && matches!(write_mixed, Err(ExpressError::CapabilityNotReady(_)))
    {
        probes.reachable(
            "express.dst05.mixed_version_blocks_new_format_write",
            json!({"old_node": last_node}),
        );
    }
    ops += 2;

    // 2. Upgrade last node with short announcement TTL (5s), advance 6s -> announcement expires!
    cluster.announce_node_capability(&pool_a1, &last_node, 2, CAP_EXPRESS_READ_V1, 5_000);
    cluster.clock.advance(Duration::from_millis(6_000));
    let act_expired = cluster.activate_express_write(Some(&mut oracle)).await;
    if matches!(act_expired, Err(ExpressError::CapabilityNotReady(_))) {
        probes.reachable(
            "express.dst05.capability_announcement_expiry_fenced",
            json!({"expired_node": last_node}),
        );
    }
    ops += 1;

    // 3. Refresh all node announcements -> arm CrashPoint BEFORE `min_read_version` persistence!
    for nid in &node_ids {
        cluster.announce_node_capability(
            &pool_a1,
            nid,
            2,
            CAP_EXPRESS_READ_V1 | CAP_EXPRESS_WRITE_V1,
            300_000,
        );
    }
    cluster
        .crashes
        .arm(CrashPoint::ExpressCapabilityMinReadPersist, "pre");
    let pre_err = cluster.activate_express_write(Some(&mut oracle)).await;
    assert_eq!(
        pre_err,
        Err(ExpressError::CrashInjected(
            CrashPoint::ExpressCapabilityMinReadPersist
        ))
    );
    cluster.crash_and_recover(false).await.expect("recover pre-persist");
    let rollback_ok = cluster.attempt_rollback_to_v1().is_ok();
    if cluster.cluster_min_read_version == 1 && !cluster.write_activated && rollback_ok {
        probes.reachable(
            "express.dst05.crash_before_min_read_persist_rolls_back",
            json!({"min_read_version": cluster.cluster_min_read_version}),
        );
    }
    ops += 3;

    // 4. Re-announce all nodes -> arm CrashPoint AFTER `min_read_version = 2` is durably persisted!
    for nid in &node_ids {
        cluster.announce_node_capability(
            &pool_a1,
            nid,
            2,
            CAP_EXPRESS_READ_V1 | CAP_EXPRESS_WRITE_V1,
            300_000,
        );
    }
    cluster
        .crashes
        .arm(CrashPoint::ExpressCapabilityMinReadPersist, "post");
    let post_err = cluster.activate_express_write(Some(&mut oracle)).await;
    assert_eq!(
        post_err,
        Err(ExpressError::CrashInjected(
            CrashPoint::ExpressCapabilityMinReadPersist
        ))
    );
    cluster.crash_and_recover(false).await.expect("recover post-persist");
    let rollback_blocked = matches!(
        cluster.attempt_rollback_to_v1(),
        Err(ExpressError::OldNodeBlocked { .. })
    );
    if cluster.cluster_min_read_version == 2 && cluster.write_activated && rollback_blocked {
        probes.reachable(
            "express.dst05.crash_after_min_read_persist_irreversible",
            json!({"min_read_version": cluster.cluster_min_read_version}),
        );
    }
    ops += 3;

    // Write & read v2 Express object cleanly after activation!
    let v2_payload = seeded_bytes(&rng, 600, 1200);
    let _ = cluster
        .put_or_append(
            &pool_a1,
            "n1",
            &sess,
            bucket_name,
            "v2/obj.bin",
            0,
            &v2_payload,
            None,
            None,
            Some(&pool_a1),
            Some(&mut oracle),
        )
        .await
        .expect("v2 write succeeds after activation");
    cluster.crash_and_recover(false).await.expect("full restart");
    let v2_read = cluster
        .get_object(&pool_a1, "n1", &sess, bucket_name, "v2/obj.bin")
        .await
        .expect("v2 readable after restart");
    oracle.check_read_object(bkt.incarnation_id, "v2/obj.bin", v2_read.as_ref());
    ops += 2;

    // 5. Old v1 node rejoin: MUST be blocked at admission, log replay, AND heal!
    let admit_err = cluster.admit_rejoining_node(1, "rejoin_admission", Some(&mut oracle));
    let replay_err = cluster.admit_rejoining_node(1, "replay_v2_log", Some(&mut oracle));
    // Downgrade last node's in-memory binary_version to 1 to test heal gate directly!
    cluster.announce_node_capability(&pool_a1, &last_node, 1, 0, 60_000);
    let heal_err = cluster
        .heal_object(
            &pool_a1,
            &last_node,
            bucket_name,
            "v2/obj.bin",
            bkt.incarnation_id,
            Some(&mut oracle),
        )
        .await;
    if matches!(admit_err, Err(ExpressError::OldNodeBlocked { .. }))
        && matches!(replay_err, Err(ExpressError::OldNodeBlocked { .. }))
        && matches!(heal_err, Err(ExpressError::OldNodeBlocked { .. }))
    {
        probes.reachable(
            "express.dst05.old_node_rejoin_blocked_from_replay_and_heal",
            json!({"blocked_version": 1, "min_read_version": cluster.cluster_min_read_version}),
        );
    }
    ops += 3;

    // 6. Normal bucket control object intact!
    if cluster
        .normal_bucket_objects
        .get(&("legacy-normal".into(), "control.bin".into()))
        == Some(&normal_control)
    {
        probes.reachable(
            "express.dst05.normal_bucket_control_intact",
            json!({"len": normal_control.len()}),
        );
    }

    oracle.sync_into(consistency);
    finalize_express_trace(&cluster, trace);
    ops
}

// ===========================================================================
// DST-06: express-torn-record
// ===========================================================================

/// ALICE-style crash consistency testing with arbitrary byte-range tears on
/// zonal commit log, sharded name index, and metadata length/CRC/tail/cross-block
/// boundaries plus independent dropped `fsync_file` and dropped parent `fsync_dir`.
pub async fn run_express_torn_record_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    consistency: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    register_probes(&probes, DST06_REQUIRED_PROBES);
    let cluster = ExpressSimCluster::new(topology, seed, probes.clone());
    cluster.set_all_drives_crash_semantics(CrashSemantics::ArbitraryByteRangeTear);
    let mut oracle = ExpressReferenceOracle::new(probes.clone());
    let rng = SimRng::from_seed(seed ^ 0xD570_0606);
    let mut ops = 0u64;

    let streams = [
        ("commit_log", "express/log/commit.wal"),
        ("name_index", "express/index/shard-0.idx"),
        ("manifest_meta", "express/meta/manifest.bin"),
    ];

    // Pick a real SimDiskIo drive per stream from the cluster topology!
    let drives: Vec<_> = cluster.pools[0]
        .nodes
        .iter()
        .flat_map(|n| n.disks.iter())
        .collect();

    for (s_idx, &(stream_name, path)) in streams.iter().enumerate() {
        let disk = drives[s_idx % drives.len()];
        let rec1_body = seeded_bytes(&rng, 300, 600);
        let rec2_body = seeded_bytes(&rng, 400, 700);
        // Record 3 intentionally exceeds 4 KiB so it spans a 4 KiB OS block boundary!
        let rec3_body = seeded_bytes(&rng, 4400, 4800);

        let f1 = encode_framed_record(1, 1, &rec1_body);
        let f2 = encode_framed_record(2, 1, &rec2_body);
        let f3 = encode_framed_record(3, 1, &rec3_body);

        let mut committed_prefix = Vec::with_capacity(f1.len() + f2.len());
        committed_prefix.extend_from_slice(&f1);
        committed_prefix.extend_from_slice(&f2);

        // Commit records 1 and 2 durably (write_tmp -> fsync_file -> rename -> fsync_dir_chain).
        write_durable_atomic(disk, path, Bytes::from(committed_prefix.clone()))
            .await
            .expect("commit durable prefix");
        oracle.record_durable_framed_commit(stream_name, 1, &rec1_body);
        oracle.record_durable_framed_commit(stream_name, 2, &rec2_body);
        ops += 2;

        let r3_off = committed_prefix.len();
        let mut with_r3 = committed_prefix.clone();
        with_r3.extend_from_slice(&f3);

        let mut forbidden = BTreeSet::new();
        forbidden.insert(3u64);

        // Tear 1: Length field [r3_off + 4 .. r3_off + 8].
        write_durable_atomic(disk, path, Bytes::from(with_r3.clone()))
            .await
            .expect("stage r3 for len tear");
        assert!(disk.inject_torn_record(path, r3_off + 4, 4, ByteRangeTearMode::CorruptBytes));
        disk.crash_and_reboot();
        let raw_len = disk.read_file(path).await.expect("read post len tear");
        let dec_len = decode_framed_stream(&raw_len);
        oracle.check_framed_recovery(stream_name, &dec_len.records, &forbidden);
        if dec_len.torn_reason.is_some() && dec_len.records.len() == 2 {
            probes.reachable(
                "express.dst06.torn_length_field_rejected",
                json!({"stream": stream_name, "reason": dec_len.torn_reason}),
            );
        }
        ops += 1;

        // Tear 2: Header CRC [r3_off + 24 .. r3_off + 32] & Payload CRC trailer.
        write_durable_atomic(disk, path, Bytes::from(with_r3.clone()))
            .await
            .expect("stage r3 for crc tear");
        let pay_crc_off = with_r3.len() - 12;
        assert!(disk.inject_torn_record(path, pay_crc_off, 8, ByteRangeTearMode::CorruptBytes));
        disk.crash_and_reboot();
        let raw_crc = disk.read_file(path).await.expect("read post crc tear");
        let dec_crc = decode_framed_stream(&raw_crc);
        oracle.check_framed_recovery(stream_name, &dec_crc.records, &forbidden);
        if dec_crc.torn_reason.is_some() && dec_crc.records.len() == 2 {
            probes.reachable(
                "express.dst06.torn_crc_field_rejected",
                json!({"stream": stream_name, "reason": dec_crc.torn_reason}),
            );
        }
        ops += 1;

        // Tear 3: Record tail truncation & corrupted tail magic.
        write_durable_atomic(disk, path, Bytes::from(with_r3.clone()))
            .await
            .expect("stage r3 for tail tear");
        let tail_cut = with_r3.len() - 17;
        assert!(disk.inject_torn_record(path, tail_cut, 0, ByteRangeTearMode::TruncateAtStart));
        disk.crash_and_reboot();
        let raw_tail = disk.read_file(path).await.expect("read post tail tear");
        let dec_tail = decode_framed_stream(&raw_tail);
        oracle.check_framed_recovery(stream_name, &dec_tail.records, &forbidden);
        if dec_tail.torn_reason.is_some() && dec_tail.records.len() == 2 {
            probes.reachable(
                "express.dst06.torn_record_tail_rejected",
                json!({"stream": stream_name, "reason": dec_tail.torn_reason}),
            );
        }
        ops += 1;

        // Tear 4: Cross-4KiB-block boundary [4090..4106] (straddles page boundary 4096!).
        assert!(with_r3.len() > 4120 && r3_off < 4090);
        write_durable_atomic(disk, path, Bytes::from(with_r3.clone()))
            .await
            .expect("stage r3 for cross-block tear");
        assert!(disk.tear_byte_range(path, 4090, 4106, ByteRangeTearMode::ZeroFill));
        disk.crash_and_reboot();
        let raw_blk = disk.read_file(path).await.expect("read post cross-block tear");
        let dec_blk = decode_framed_stream(&raw_blk);
        oracle.check_framed_recovery(stream_name, &dec_blk.records, &forbidden);
        if dec_blk.torn_reason.is_some() && dec_blk.records.len() == 2 {
            probes.reachable(
                "express.dst06.torn_cross_block_boundary_rejected",
                json!({"stream": stream_name, "boundary": "4090..4106"}),
            );
        }
        ops += 1;

        // Tear 5: Independent dropped `fsync_file` hook + ALICE ArbitraryByteRangeTear crash!
        write_durable_atomic(disk, path, Bytes::from(committed_prefix.clone()))
            .await
            .expect("restore clean prefix");
        let tmp_path = format!("{path}.tmp");
        disk.write_file(&tmp_path, Bytes::from(with_r3.clone()))
            .await
            .expect("write tmp");
        disk.drop_next_file_fsync(&tmp_path);
        disk.fsync_file(&tmp_path).await.expect("dropped fsync_file");
        assert!(disk.dropped_file_fsync_count() >= 1);
        // Crash BEFORE rename publishes tmp -> original durable prefix must stay 100% intact!
        disk.crash_and_reboot();
        let raw_drop_file = disk.read_file(path).await.expect("read after dropped file fsync");
        let dec_drop_file = decode_framed_stream(&raw_drop_file);
        oracle.check_framed_recovery(stream_name, &dec_drop_file.records, &forbidden);
        if dec_drop_file.records.len() == 2 {
            probes.reachable(
                "express.dst06.dropped_file_fsync_recovered_safely",
                json!({"stream": stream_name, "dropped_count": disk.dropped_file_fsync_count()}),
            );
        }
        ops += 1;

        // Tear 6: Independent dropped parent `fsync_dir` hook on atomic rename + CleanUnfsyncedDrop crash!
        disk.set_crash_semantics(CrashSemantics::CleanUnfsyncedDrop);
        disk.write_file(&tmp_path, Bytes::from(with_r3.clone()))
            .await
            .expect("write tmp for dir drop");
        disk.fsync_file(&tmp_path).await.expect("fsync tmp");
        disk.rename(&tmp_path, path).await.expect("rename tmp -> live");
        let parent_dir = path.rfind('/').map(|i| &path[..i]).unwrap_or("");
        disk.drop_next_dir_fsync(parent_dir);
        disk.fsync_dir(parent_dir).await.expect("dropped fsync_dir");
        assert!(disk.dropped_dir_fsync_count() >= 1);
        disk.crash_and_reboot();
        let raw_drop_dir = disk.read_file(path).await.expect("read after dropped dir fsync");
        let dec_drop_dir = decode_framed_stream(&raw_drop_dir);
        oracle.check_framed_recovery(stream_name, &dec_drop_dir.records, &forbidden);
        if dec_drop_dir.records.len() == 2 {
            probes.reachable(
                "express.dst06.dropped_parent_dir_fsync_recovered_safely",
                json!({"stream": stream_name, "dropped_count": disk.dropped_dir_fsync_count()}),
            );
        }
        disk.set_crash_semantics(CrashSemantics::ArbitraryByteRangeTear);
        ops += 1;

        // Final check: commit record 3 cleanly and verify pre/post-recovery digest preservation!
        write_durable_atomic(disk, path, Bytes::from(with_r3))
            .await
            .expect("clean commit r3");
        oracle.record_durable_framed_commit(stream_name, 3, &rec3_body);
        disk.crash_and_reboot();
        let final_raw = disk.read_file(path).await.expect("read final clean stream");
        let final_dec = decode_framed_stream(&final_raw);
        oracle.check_framed_recovery(stream_name, &final_dec.records, &BTreeSet::new());
        if final_dec.records.len() == 3 && final_dec.torn_reason.is_none() {
            probes.reachable(
                "express.dst06.committed_records_digest_preserved",
                json!({"stream": stream_name, "records": 3}),
            );
        }
        ops += 1;
    }

    oracle.sync_into(consistency);
    finalize_express_trace(&cluster, trace);
    ops
}

// ===========================================================================
// DST-07: express-maintenance
// ===========================================================================

/// Interleaved append, rename, lifecycle expiry, heal, auth revocation, and
/// bucket recreate with exhaustive yield-boundary cancellation, zero lock leaks,
/// generation-bound GC, stale RPC rejection, and zero orphan refs after quiesce.
pub async fn run_express_maintenance_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    consistency: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    register_probes(&probes, DST07_REQUIRED_PROBES);
    let mut cluster = ExpressSimCluster::new(topology, seed, probes.clone());
    let mut oracle = ExpressReferenceOracle::new(probes.clone());
    let rng = SimRng::from_seed(seed ^ 0xD570_0707);
    let mut ops = 0u64;

    let pool_a1 = cluster.primary_pool_uuid();
    oracle.register_pool_az(pool_a1.clone(), "az-a");
    let bucket_name = "maint-dir--aza--x-s3";
    let bkt1 = cluster
        .create_directory_bucket(bucket_name, "az-a", pool_a1.clone())
        .await
        .expect("create maint bucket inc 1");
    oracle.record_bucket_created(
        bucket_name,
        bkt1.incarnation_id,
        "az-a",
        bkt1.allowed_pools.clone(),
    );
    let sess1 = cluster
        .issue_session("maint-client", bucket_name, SessionMode::ReadWrite)
        .expect("issue RW inc 1");

    // 1. Exhaustive Poll::Pending yield-boundary cancellation sweep over dual-key locks
    //    and simulated append/rename/heal wait boundaries!
    let shared_locks_check = Arc::new(Mutex::new(0usize));
    let cluster_arc = Arc::new(tokio::sync::Mutex::new(cluster));

    let c_op = Arc::clone(&cluster_arc);
    let c_ver = Arc::clone(&cluster_arc);
    let leaks = Arc::clone(&shared_locks_check);
    let bkt_inc = bkt1.incarnation_id;
    let cancel_report = sweep_all_yield_boundaries(
        16,
        move |cut| {
            let c = Arc::clone(&c_op);
            async move {
                let mut guard = c.lock().await;
                let owner = format!("cancel-sweep-{cut}");
                let _lock = guard
                    .acquire_zonal_locks(bkt_inc, &owner, &["m/b", "m/a"])
                    .await
                    .expect("acquire sorted dual lock");
                // Yield twice while holding the cancel-safe dual-key lock!
                tokio::task::yield_now().await;
                tokio::task::yield_now().await;
            }
        },
        move |_cut, _outcome| {
            let c = Arc::clone(&c_ver);
            let leaks = Arc::clone(&leaks);
            async move {
                let active = c.lock().await.active_lock_count();
                if active > 0 {
                    *leaks.lock().unwrap() += active;
                }
            }
        },
    )
    .await;

    let mut cluster = Arc::try_unwrap(cluster_arc)
        .ok()
        .expect("exclusive cluster unwrap")
        .into_inner();
    let total_leaks = *shared_locks_check.lock().unwrap();
    if cancel_report.completed_on_final_step
        && cancel_report.cancellations_tested >= 2
        && total_leaks == 0
        && cluster.active_lock_count() == 0
    {
        probes.reachable(
            "express.dst07.interleaved_ops_cancelled_zero_lock_leaks",
            json!({"cuts_tested": cancel_report.cancellations_tested}),
        );
    } else {
        consistency.record_violation(
            "cancel_zero_lock_leaks",
            bucket_name,
            format!("leaks={total_leaks}, report={cancel_report:?}"),
        );
    }
    ops += (cancel_report.cancellations_tested as u64) + 1;

    // 2. Interleaved Append -> ReadLease -> Overwrite -> Rename -> Generation-Bound GC!
    let p_g1 = seeded_bytes(&rng, 300, 600);
    let _ = cluster
        .put_or_append(
            &pool_a1,
            "n1",
            &sess1,
            bucket_name,
            "live/doc",
            0,
            &p_g1,
            None,
            None,
            Some(&pool_a1),
            Some(&mut oracle),
        )
        .await
        .expect("put g1");
    let lease_g1 = cluster
        .acquire_read_lease(bucket_name, "live/doc", 120_000, Some(&mut oracle))
        .expect("pin g1 with read lease");

    // Overwrite `live/doc` (gen 2) so g1 enters GC queue while leased!
    let p_g2 = seeded_bytes(&rng, 400, 800);
    let _ = cluster
        .put_or_append(
            &pool_a1,
            "n1",
            &sess1,
            bucket_name,
            "live/doc",
            0,
            &p_g2,
            None,
            None,
            Some(&pool_a1),
            Some(&mut oracle),
        )
        .await
        .expect("overwrite with g2");

    // Run GC while g1 is STILL leased -> g1 MUST be deferred, g2 MUST stay intact!
    let (reclaimed_while_leased, deferred_while_leased) = cluster.run_gc(None, Some(&mut oracle)).await;
    let g2_read = cluster
        .get_object(&pool_a1, "n1", &sess1, bucket_name, "live/doc")
        .await
        .expect("read g2");
    oracle.check_read_object(bkt1.incarnation_id, "live/doc", g2_read.as_ref());
    if deferred_while_leased >= 1 && reclaimed_while_leased == 0 && g2_read.is_some() {
        probes.reachable(
            "express.dst07.generation_bound_gc_protects_live_and_leased",
            json!({"deferred": deferred_while_leased}),
        );
    }

    // Release lease, rename `live/doc` -> `live/renamed`, append to renamed, and heal!
    cluster.release_read_lease(lease_g1.lease_id, Some(&mut oracle));
    let _ = cluster
        .rename_object(
            &pool_a1,
            "n1",
            &sess1,
            bucket_name,
            "live/doc",
            "live/renamed",
            Some("maint-ren-1"),
            RenameConditions::default(),
            Some(&mut oracle),
        )
        .await
        .expect("rename live/doc");
    let p_app = seeded_bytes(&rng, 200, 400);
    let _ = cluster
        .put_or_append(
            &pool_a1,
            "n1",
            &sess1,
            bucket_name,
            "live/renamed",
            p_g2.len() as u64,
            &p_app,
            None,
            None,
            Some(&pool_a1),
            Some(&mut oracle),
        )
        .await
        .expect("append to renamed");
    // Corrupt one drive copy of `live/renamed` and run background heal!
    let _ = cluster.pools[0].nodes[0].disks[0].inject_bitrot(
        &cluster
            .name_index
            .get(&(bkt1.incarnation_id, "live/renamed".into()))
            .unwrap()
            .manifest
            .segments[0]
            .physical_key,
    );
    let _ = cluster
        .heal_object(
            &pool_a1,
            "n1",
            bucket_name,
            "live/renamed",
            bkt1.incarnation_id,
            Some(&mut oracle),
        )
        .await
        .expect("heal bitrot on renamed object");
    ops += 6;

    // 3. Stale RPCs (stale topology/lock epoch + revoked auth epoch) MUST be ignored/rejected!
    let stale_top = cluster.topology_epoch;
    let stale_lock = cluster.lock_epoch;
    cluster.topology_epoch += 1;
    cluster.lock_epoch += 1;
    let stale_rpc_err = cluster
        .put_or_append(
            &pool_a1,
            "n1",
            &sess1,
            bucket_name,
            "live/renamed",
            (p_g2.len() + p_app.len()) as u64,
            b"late-stale-rpc",
            Some(stale_top),
            Some(stale_lock),
            Some(&pool_a1),
            Some(&mut oracle),
        )
        .await;
    let new_ep = cluster
        .publish_revocation_epoch(bucket_name, 3, false)
        .await
        .expect("bump revocation epoch");
    oracle.record_and_check_auth_epoch(new_ep, "maint_revoke");
    let revoked_err = cluster
        .put_or_append(
            &pool_a1,
            "n1",
            &sess1,
            bucket_name,
            "live/after-rev",
            0,
            b"revoked",
            None,
            None,
            Some(&pool_a1),
            Some(&mut oracle),
        )
        .await;
    if matches!(stale_rpc_err, Err(ExpressError::StaleFenceRejected { .. }))
        && matches!(revoked_err, Err(ExpressError::AuthRevoked(_)))
    {
        probes.reachable(
            "express.dst07.stale_rpc_ignored_after_epoch_advance",
            json!({"stale_top": stale_top, "auth_epoch": new_ep}),
        );
    }
    ops += 3;

    // 4. Lifecycle expiry deletes remaining inc-1 object -> delete bucket -> recreate inc-2 ->
    //    stale background heal & GC for inc-1 MUST be fenced and cannot affect inc-2!
    let sess1_fresh = cluster
        .issue_session("maint-lifecycle", bucket_name, SessionMode::ReadWrite)
        .expect("fresh lifecycle session");
    let _ = cluster
        .delete_object(
            &pool_a1,
            "n1",
            &sess1_fresh,
            bucket_name,
            "live/renamed",
            Some(&mut oracle),
        )
        .await
        .expect("lifecycle expire inc-1 object");
    let del_inc = cluster
        .delete_directory_bucket(bucket_name)
        .await
        .expect("delete bucket inc 1");
    oracle.record_bucket_deleted(bucket_name, del_inc);

    let bkt2 = cluster
        .create_directory_bucket(bucket_name, "az-a", pool_a1.clone())
        .await
        .expect("recreate bucket inc 2");
    oracle.record_bucket_created(
        bucket_name,
        bkt2.incarnation_id,
        "az-a",
        bkt2.allowed_pools.clone(),
    );
    let sess2 = cluster
        .issue_session("maint-inc2", bucket_name, SessionMode::ReadWrite)
        .expect("issue inc 2 session");
    let inc2_payload = seeded_bytes(&rng, 350, 750);
    let _ = cluster
        .put_or_append(
            &pool_a1,
            "n1",
            &sess2,
            bucket_name,
            "live/renamed",
            0,
            &inc2_payload,
            None,
            None,
            Some(&pool_a1),
            Some(&mut oracle),
        )
        .await
        .expect("seed inc 2 object with same name");

    // Stale background heal carrying inc-1 MUST be rejected!
    let stale_heal = cluster
        .heal_object(
            &pool_a1,
            "n1",
            bucket_name,
            "live/renamed",
            bkt1.incarnation_id,
            Some(&mut oracle),
        )
        .await;
    // Run GC scoped to inc-1 -> reclaims old inc-1 segments, leaves inc-2 100% untouched!
    let _ = cluster
        .run_gc(Some(bkt1.incarnation_id), Some(&mut oracle))
        .await;
    let inc2_read = cluster
        .get_object(&pool_a1, "n1", &sess2, bucket_name, "live/renamed")
        .await
        .expect("read inc 2 intact");
    oracle.check_read_object(bkt2.incarnation_id, "live/renamed", inc2_read.as_ref());
    if matches!(stale_heal, Err(ExpressError::StaleFenceRejected { .. })) && inc2_read.is_some() {
        probes.reachable(
            "express.dst07.bucket_recreate_fences_background_tasks",
            json!({"old_inc": bkt1.incarnation_id, "new_inc": bkt2.incarnation_id}),
        );
    }
    ops += 5;

    // 5. Quiesce & recover: zero active locks, zero pending txs, zero orphan segments!
    let _ = cluster.run_gc(None, Some(&mut oracle)).await;
    cluster.crash_and_recover(false).await.expect("quiesce reboot");
    let _ = cluster.run_gc(None, Some(&mut oracle)).await;
    let final_read = cluster
        .get_object(&pool_a1, "n1", &sess2, bucket_name, "live/renamed")
        .await
        .expect("read after quiesce");
    oracle.check_read_object(bkt2.incarnation_id, "live/renamed", final_read.as_ref());
    oracle.check_quiesce_hygiene(
        cluster.active_lock_count(),
        cluster.pending_txs.len(),
        cluster.orphan_attempt_count(),
    );
    if cluster.active_lock_count() == 0
        && cluster.pending_txs.is_empty()
        && cluster.orphan_attempt_count() == 0
    {
        probes.reachable(
            "express.dst07.quiesce_zero_orphans_and_pending_tx",
            json!({"locks": 0, "pending_txs": 0, "orphans": 0}),
        );
    }
    ops += 3;

    oracle.sync_into(consistency);
    finalize_express_trace(&cluster, trace);
    ops
}
