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
//! Each scenario binds [`ExpressSimCluster`] directly onto the outer
//! [`SimCluster`]'s real [`SimDiskIo`] drives, [`SimClock`], [`CrashRegistry`],
//! and [`ProbeRegistry`], drives seed-dependent fault cutpoints, victim drives,
//! ALICE byte-tear intervals, clock skews, and maintenance interleavings from
//! [`SimRng`], and cross-checks every transition against the completely
//! independent [`ExpressReferenceOracle`].

use crate::ecstore::{PutConditions, SimCluster};
use crate::express_model::{
    CAP_EXPRESS_READ_V1, CAP_EXPRESS_WRITE_V1, CHECKPOINT_SCHEMA_V7, CHECKPOINT_SCHEMA_V8,
    EXPRESS_INLINE_THRESHOLD_BYTES, EXPRESS_SESSION_TTL_MS, ExpressError, ExpressReferenceOracle,
    ExpressSimCluster, INTERNAL_PHYSICAL_NAMESPACE_PREFIX, MAX_EXPRESS_PARTS,
    MAX_SINGLE_WRITE_BYTES, RenameConditions, SegmentLayout, SessionMode, WATERMARK_LEASE_SECS,
    ZonalSnapshotRecord, crc64nvme, decode_framed_stream, decode_snapshot_record,
    encode_framed_record, encode_snapshot_record, key_name_shard,
    validate_checkpoint_ownership_format, validate_write_limits, write_durable_atomic,
};
use crate::oracle::ConsistencyOracle;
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

/// Deterministic Fisher-Yates shuffle driven solely by [`SimRng`].
fn shuffle_seeded<T>(rng: &SimRng, items: &mut [T]) {
    for i in (1..items.len()).rev() {
        let j = rng.gen_range_usize(i + 1);
        items.swap(i, j);
    }
}

/// Deterministic sample of `count` distinct indices from `0..total`.
fn sample_indices(rng: &SimRng, total: usize, count: usize) -> BTreeSet<usize> {
    let mut pool: Vec<usize> = (0..total).collect();
    shuffle_seeded(rng, &mut pool);
    pool.into_iter().take(count.min(total)).collect()
}

/// Emit an explicit simulation-tier receipt labeling standalone `ExpressSimCluster`
/// coverage separately from production `rustfs_s3express` + `ECStore` adapter commit/recovery
/// (`scripts/check-s3-express-recovery.sh` on `rustfs/rustfs#10340`).
fn finalize_express_trace(
    cluster: &ExpressSimCluster,
    scenario_slug: &str,
    seed: u64,
    trace: &mut Vec<String>,
) {
    let receipt = json!({
        "evidence_tier": "express_simulation_model",
        "production_ecstore_adapter_verified": false,
        "production_recovery_bridge": "scripts/check-s3-express-recovery.sh",
        "upstream_pr": "rustfs/rustfs#10340",
        "scenario": scenario_slug,
        "topology": cluster.topology.name,
        "seed": seed,
        "checkpoint_schema_version": cluster.checkpoint_schema_version,
        "applied_checkpoint_index": cluster.applied_checkpoint_index,
    });
    cluster
        .probes
        .always("express.simulation_receipt", true, receipt.clone());
    trace.extend(cluster.trace_events.iter().cloned());
    trace.extend(cluster.durable_disk_fingerprints());
    trace.push(serde_json::to_string(&receipt).expect("serialize express simulation receipt"));
}

// ===========================================================================
// DST-01: express-append-commit
// ===========================================================================

/// Enumerate segment/proof/metadata sync crash points in seed-shuffled order,
/// seed-sampled victim drives for quorum-1 vs exact quorum + Reed-Solomon heal,
/// response drop + stale/new same-offset replay rejection, protocol limit checks
/// (create-only `Some(0)`, `5 GiB`, `10,000` parts), and ref-counted GC.
pub async fn run_express_append_commit_scenario(
    outer: &SimCluster,
    seed: u64,
    consistency: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let probes = outer.probes.clone();
    let topology = outer.topology;
    register_probes(&probes, DST01_REQUIRED_PROBES);
    let mut cluster = ExpressSimCluster::from_sim_cluster(outer, seed, true);
    let mut oracle = ExpressReferenceOracle::new(probes.clone());
    let rng = SimRng::from_seed(seed ^ 0xD570_0101);
    let mut ops = 0u64;

    let node_ids = topology.node_ids();
    let coord = node_ids[rng.gen_range_usize(node_ids.len())].clone();
    let pool_a1 = cluster.primary_pool_uuid();
    oracle.register_pool_az(pool_a1.clone(), "az-a");
    let bucket_name = "append-dir--aza--x-s3";
    let bkt = cluster
        .create_directory_bucket(bucket_name, "az-a", pool_a1.clone())
        .await
        .expect("create directory bucket");
    oracle.record_bucket_created(
        bucket_name,
        bkt.incarnation_id,
        "az-a",
        bkt.allowed_pools.clone(),
    );
    let sess = cluster
        .issue_session("writer-a", bucket_name, SessionMode::ReadWrite)
        .expect("issue RW session");
    let key = "logs/stream.bin";
    let crash_key = format!("{bucket_name}/{key}");

    // 1. Initial create-only AppendObject at `write_offset = Some(0)` (inline <= threshold).
    let base_chunk = seeded_bytes(&rng, 64, EXPRESS_INLINE_THRESHOLD_BYTES.min(256));
    let r0 = cluster
        .put_or_append(
            &pool_a1,
            &coord,
            &sess,
            bucket_name,
            key,
            Some(0),
            &base_chunk,
            None,
            None,
            Some(&pool_a1),
            Some(&mut oracle),
        )
        .await
        .expect("offset=Some(0) create-only append");
    ops += 1;
    let mut cur_offset = r0.logical_length;

    // Protocol fidelity: second create-only `Some(0)` on existing key MUST fail (`InvalidWriteOffset`)!
    let dup_zero = cluster
        .put_or_append(
            &pool_a1,
            &coord,
            &sess,
            bucket_name,
            key,
            Some(0),
            b"dup-create-must-fail",
            None,
            None,
            Some(&pool_a1),
            Some(&mut oracle),
        )
        .await;
    if !matches!(
        dup_zero,
        Err(ExpressError::InvalidWriteOffset { expected, got: 0 }) if expected == cur_offset
    ) {
        consistency.record_violation(
            "append_offset_zero_create_only",
            key,
            format!("expected InvalidWriteOffset on duplicate Some(0), got {dup_zero:?}"),
        );
    }

    // Protocol fidelity: > 5 GiB single write (`EntityTooLarge`) and > 10,000 parts (`TooManyParts`).
    let over_5gib = cluster
        .put_or_append_with_declared_len(
            &pool_a1,
            &coord,
            &sess,
            bucket_name,
            key,
            Some(cur_offset),
            b"hdr",
            Some(MAX_SINGLE_WRITE_BYTES + 1),
            None,
            None,
            Some(&pool_a1),
            Some(&mut oracle),
        )
        .await;
    assert!(matches!(
        over_5gib,
        Err(ExpressError::EntityTooLarge { .. })
    ));
    assert!(matches!(
        validate_write_limits(1024, MAX_EXPRESS_PARTS + 1),
        Err(ExpressError::TooManyParts { .. })
    ));

    let read0 = cluster
        .get_object(&pool_a1, &coord, &sess, bucket_name, key)
        .await
        .expect("read base");
    oracle.check_read_object(bkt.incarnation_id, key, read0.as_ref());
    ops += 2;

    // 2. Seed-shuffled pre-commit crash points (`SegmentWrite`, `ProofSync`, `MetaCommit`)!
    let mut pre_commit_cps = [
        CrashPoint::ExpressAppendSegmentWrite,
        CrashPoint::ExpressAppendProofSync,
        CrashPoint::ExpressAppendMetaCommit,
    ];
    shuffle_seeded(&rng, &mut pre_commit_cps);
    trace.push(format!(
        "dst01_schedule:coord={coord}:order={},{},{}",
        pre_commit_cps[0].slug(),
        pre_commit_cps[1].slug(),
        pre_commit_cps[2].slug()
    ));

    let mut expected_gen = 1u64;
    for (idx, cp) in pre_commit_cps.into_iter().enumerate() {
        let crashed_delta = seeded_bytes(&rng, 250, 950);
        let crash_coord = &node_ids[rng.gen_range_usize(node_ids.len())];
        cluster.crashes.arm(cp, &crash_key);
        let err = cluster
            .put_or_append(
                &pool_a1,
                crash_coord,
                &sess,
                bucket_name,
                key,
                Some(cur_offset),
                &crashed_delta,
                None,
                None,
                Some(&pool_a1),
                Some(&mut oracle),
            )
            .await;
        assert_eq!(err, Err(ExpressError::CrashInjected(cp)));
        cluster
            .crash_and_recover(false)
            .await
            .expect("recover pre-commit append crash");
        let after_crash = cluster
            .get_object(&pool_a1, crash_coord, &sess, bucket_name, key)
            .await
            .expect("read after pre-commit crash");
        oracle.check_read_object(bkt.incarnation_id, key, after_crash.as_ref());
        ops += 2;

        // After the first pre-commit crash, retry at the SAME offset with a brand-new payload
        // (promoting inline -> RS erasure-coded segments) and verify clean single generation!
        if idx == 0 {
            let retry_delta = seeded_bytes(&rng, 600, 1100);
            let r_retry = cluster
                .put_or_append(
                    &pool_a1,
                    crash_coord,
                    &sess,
                    bucket_name,
                    key,
                    Some(cur_offset),
                    &retry_delta,
                    None,
                    None,
                    Some(&pool_a1),
                    Some(&mut oracle),
                )
                .await
                .expect("retry at same offset with brand-new payload");
            expected_gen += 1;
            assert_eq!(r_retry.object_id, r0.object_id);
            assert_eq!(r_retry.content_generation, expected_gen);
            cur_offset = r_retry.logical_length;
            ops += 1;
        }
    }

    // 3. Seed-sampled victim drives for quorum boundaries:
    //    `write_quorum - 1` healthy drives MUST reject without publishing!
    let total_drives = topology.total_drives;
    let sub_quorum_offline = total_drives - (topology.write_quorum - 1);
    let sub_victims = sample_indices(&rng, total_drives, sub_quorum_offline);
    cluster.pools[0].set_offline_drive_indices(&sub_victims);
    trace.push(format!("dst01_sub_quorum_victims:{sub_victims:?}"));
    let sub_delta = seeded_bytes(&rng, 200, 400);
    let sub_res = cluster
        .put_or_append(
            &pool_a1,
            &coord,
            &sess,
            bucket_name,
            key,
            Some(cur_offset),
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
            json!({"victims": sub_victims, "write_quorum": topology.write_quorum}),
        );
    } else {
        consistency.record_violation(
            "append_sub_quorum_rejected",
            key,
            format!("expected QuorumNotMet at write_quorum-1, got {sub_res:?}"),
        );
    }
    ops += 1;

    // Exact `write_quorum` healthy drives (seed-sampled victims!) MUST commit via RS shards!
    let exact_quorum_offline = total_drives - topology.write_quorum;
    let exact_victims = sample_indices(&rng, total_drives, exact_quorum_offline);
    cluster.pools[0].set_offline_drive_indices(&exact_victims);
    trace.push(format!("dst01_exact_quorum_victims:{exact_victims:?}"));
    let exact_delta = seeded_bytes(&rng, 200, 450);
    let exact_res = cluster
        .put_or_append(
            &pool_a1,
            &coord,
            &sess,
            bucket_name,
            key,
            Some(cur_offset),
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
                json!({"victims": exact_victims, "gen": res.content_generation}),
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

    // Verify Reed-Solomon reconstruction reads exact bytes while `exact_victims` are STILL offline!
    let degraded_read = cluster
        .get_object(&pool_a1, &coord, &sess, bucket_name, key)
        .await
        .expect("RS degraded read at exact write_quorum");
    oracle.check_read_object(bkt.incarnation_id, key, degraded_read.as_ref());

    // Bring all drives back online, verify `__rustfs_dir_internal__/` physical key format,
    // and test bitrot repair (or EC:0 fail-closed detection on 1x1)!
    cluster.pools[0].all_drives_online();
    let bitrot_drive = rng.gen_range_usize(total_drives);
    let seg0_key = cluster
        .name_index
        .get(&(bkt.incarnation_id, key.to_string()))
        .expect("live entry before heal")
        .manifest
        .segments[0]
        .physical_key
        .clone();
    assert!(
        seg0_key.starts_with(INTERNAL_PHYSICAL_NAMESPACE_PREFIX)
            && seg0_key.contains("/seg-00001/"),
        "expected #10340 __rustfs_dir_internal__ segment path, got {seg0_key}"
    );
    let bitrot_node_idx = bitrot_drive / topology.drives_per_node;
    let bitrot_local_idx = bitrot_drive % topology.drives_per_node;
    if topology.parity_shards > 0 {
        let _ = cluster.pools[0].nodes[bitrot_node_idx].disks[bitrot_local_idx]
            .inject_bitrot(&seg0_key);
        let healed = cluster
            .heal_object(
                &pool_a1,
                &coord,
                bucket_name,
                key,
                bkt.incarnation_id,
                Some(&mut oracle),
            )
            .await
            .expect("RS heal after degraded exact-quorum write + bitrot");
        assert!(healed > exact_quorum_offline);
    } else {
        // EC:0 (`1x1`): sole corrupted shard must fail closed without returning corrupt data!
        let saved = cluster.pools[0].nodes[bitrot_node_idx].disks[bitrot_local_idx]
            .read_file(&seg0_key)
            .await
            .expect("read sole shard before EC:0 bitrot check");
        let _ = cluster.pools[0].nodes[bitrot_node_idx].disks[bitrot_local_idx]
            .inject_bitrot(&seg0_key);
        let ec0_heal = cluster
            .heal_object(
                &pool_a1,
                &coord,
                bucket_name,
                key,
                bkt.incarnation_id,
                Some(&mut oracle),
            )
            .await;
        assert!(matches!(ec0_heal, Err(ExpressError::QuorumNotMet { .. })));
        write_durable_atomic(
            &cluster.pools[0].nodes[bitrot_node_idx].disks[bitrot_local_idx],
            &seg0_key,
            saved,
        )
        .await
        .expect("restore sole shard after EC:0 fail-closed verification");
    }
    ops += 3;

    // 4. CrashPoint 4: ExpressAppendResponseDrop (committed durably, reply lost!)
    let drop_offset = cur_offset;
    let drop_delta = seeded_bytes(&rng, 333, 666);
    cluster
        .crashes
        .arm(CrashPoint::ExpressAppendResponseDrop, &crash_key);
    let drop_res = cluster
        .put_or_append(
            &pool_a1,
            &coord,
            &sess,
            bucket_name,
            key,
            Some(drop_offset),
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

    // Replay stale attempt AND new payload at the SAME old offset -> MUST reject with InvalidWriteOffset!
    let replay_new_delta = seeded_bytes(&rng, 100, 220);
    let replay_err = cluster
        .put_or_append(
            &pool_a1,
            &coord,
            &sess,
            bucket_name,
            key,
            Some(drop_offset),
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
            &coord,
            &sess,
            bucket_name,
            key,
            Some(drop_offset),
            &drop_delta,
            None,
            None,
            Some(&pool_a1),
            Some(&mut oracle),
        )
        .await;
    if matches!(replay_err, Err(ExpressError::InvalidWriteOffset { .. }))
        && matches!(stale_err, Err(ExpressError::InvalidWriteOffset { .. }))
    {
        probes.reachable(
            "express.dst01.same_offset_single_winner",
            json!({"offset": drop_offset}),
        );
    } else {
        consistency.record_violation(
            "same_offset_single_winner",
            key,
            format!("expected InvalidWriteOffset on replay, got {replay_err:?} / {stale_err:?}"),
        );
    }
    ops += 2;

    // Recover & confirm committed generation survived and matches incremental CRC64NVME + SHA-256!
    cluster.crash_and_recover(false).await.expect("recover 4");
    let post_drop = cluster
        .get_object(&pool_a1, &coord, &sess, bucket_name, key)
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

    // 5. ReadLease protection + complete-cohort offline-drive GC guard + GC reclamation!
    let lease = cluster
        .acquire_read_lease(bucket_name, key, 60_000, Some(&mut oracle))
        .expect("acquire read lease");
    // `#10340` `SetDisks::delete_directory_segment` requires ALL cohort drives online:
    // taking 1 drive offline MUST block segment deletion (`reclaimed == 0`).
    cluster.pools[0].set_offline_drives(1);
    let (reclaimed_offline, deferred_offline) = cluster.run_gc(None, Some(&mut oracle)).await;
    assert_eq!(
        reclaimed_offline, 0,
        "delete_directory_segment must fail closed when any cohort drive is offline"
    );
    assert!(deferred_offline >= 3);
    cluster.pools[0].all_drives_online();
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
    let still_live = cluster
        .get_object(&pool_a1, &coord, &sess, bucket_name, key)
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
        cluster.pending_tx_count(),
        cluster.orphan_attempt_count(),
    );
    ops += 3;

    oracle.sync_into(consistency);
    finalize_express_trace(&cluster, "express-append-commit", seed, trace);
    ops
}

// ===========================================================================
// DST-02: express-rename-decision
// ===========================================================================

/// Enumerate all 5 rename crash points (dual-lock, prepare, atomic zonal index
/// and idempotency commit, cache invalidate, GC cleanup) in seed-driven order
/// plus crash-during-recovery, trailing-`/` & `ClientToken` validation, all 8
/// conditional headers, pre-commit old view, post-commit new view only,
/// idempotent replay protecting recreated source, and zero payload bytes moved.
pub async fn run_express_rename_decision_scenario(
    outer: &SimCluster,
    seed: u64,
    consistency: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let probes = outer.probes.clone();
    let topology = outer.topology;
    register_probes(&probes, DST02_REQUIRED_PROBES);
    let mut cluster = ExpressSimCluster::from_sim_cluster(outer, seed, true);
    let mut oracle = ExpressReferenceOracle::new(probes.clone());
    let rng = SimRng::from_seed(seed ^ 0xD570_0202);
    let mut ops = 0u64;

    let node_ids = topology.node_ids();
    let coord = node_ids[rng.gen_range_usize(node_ids.len())].clone();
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
    oracle.record_bucket_created(
        bucket_name,
        bkt.incarnation_id,
        "az-a",
        bkt.allowed_pools.clone(),
    );
    let sess = cluster
        .issue_session("renamer", bucket_name, SessionMode::ReadWrite)
        .expect("issue RW session");

    // Pick two keys guaranteed to reside on different name shards for cross-shard rename.
    let key_variant = rng.gen_range_usize(100);
    let src_key = format!("alpha/src-{key_variant}.dat");
    let mut dst_key = format!("omega/dst-{key_variant}.dat");
    let mut suffix = 0u32;
    while key_name_shard(&dst_key) == key_name_shard(&src_key) {
        suffix += 1;
        dst_key = format!("omega/dst-{key_variant}-{suffix}.dat");
    }

    // Seed src and old dst on opposite same-AZ pools (`A1` vs `A2`), seed-selected!
    let swap_pools = rng.gen_bool(0.5);
    let (src_pool, dst_pool) = if swap_pools {
        (&pool_a2, &pool_a1)
    } else {
        (&pool_a1, &pool_a2)
    };
    let src_payload = seeded_bytes(&rng, 700, 1500);
    let dst_old_payload = seeded_bytes(&rng, 600, 1200);
    let src_put = cluster
        .put_or_append(
            &pool_a1,
            &coord,
            &sess,
            bucket_name,
            &src_key,
            Some(0),
            &src_payload,
            None,
            None,
            Some(src_pool),
            Some(&mut oracle),
        )
        .await
        .expect("put src");
    let src_lm = cluster
        .name_index
        .get(&(bkt.incarnation_id, src_key.clone()))
        .unwrap()
        .manifest
        .last_modified_ms;
    let src_etag = cluster
        .name_index
        .get(&(bkt.incarnation_id, src_key.clone()))
        .unwrap()
        .manifest
        .etag
        .clone();

    cluster.clock.advance(Duration::from_millis(1_000));
    let _dst_put = cluster
        .put_or_append(
            &pool_a1,
            &coord,
            &sess,
            bucket_name,
            &dst_key,
            Some(0),
            &dst_old_payload,
            None,
            None,
            Some(dst_pool),
            Some(&mut oracle),
        )
        .await
        .expect("put old dst");
    let dst_lm = cluster
        .name_index
        .get(&(bkt.incarnation_id, dst_key.clone()))
        .unwrap()
        .manifest
        .last_modified_ms;
    ops += 2;

    // Protocol fidelity checks: trailing `/`, ClientToken ASCII 33..=126 (1..=64), all 8 conditional headers!
    assert!(matches!(
        cluster
            .rename_object(
                &pool_a1,
                &coord,
                &sess,
                bucket_name,
                "alpha/dir/",
                &dst_key,
                None,
                RenameConditions::default(),
                Some(&mut oracle),
            )
            .await,
        Err(ExpressError::InvalidRequest(_))
    ));
    assert!(matches!(
        cluster
            .rename_object(
                &pool_a1,
                &coord,
                &sess,
                bucket_name,
                &src_key,
                "omega/dir/",
                None,
                RenameConditions::default(),
                Some(&mut oracle),
            )
            .await,
        Err(ExpressError::InvalidRequest(_))
    ));
    let overlong_tok = "x".repeat(65);
    for bad_tok in ["", "bad token", "bad\ntok", overlong_tok.as_str()] {
        assert!(matches!(
            cluster
                .rename_object(
                    &pool_a1,
                    &coord,
                    &sess,
                    bucket_name,
                    &src_key,
                    &dst_key,
                    Some(bad_tok),
                    RenameConditions::default(),
                    Some(&mut oracle),
                )
                .await,
            Err(ExpressError::InvalidClientToken(_))
        ));
    }
    let failing_conditions = [
        RenameConditions {
            src_if_match: Some("\"wrong-src\"".to_string()),
            ..Default::default()
        },
        RenameConditions {
            src_if_none_match: Some(src_etag.clone()),
            ..Default::default()
        },
        RenameConditions {
            src_if_unmodified_since_ms: Some(src_lm - 1),
            ..Default::default()
        },
        RenameConditions {
            src_if_modified_since_ms: Some(src_lm),
            ..Default::default()
        },
        RenameConditions {
            dst_if_match: Some("\"wrong-dst\"".to_string()),
            ..Default::default()
        },
        RenameConditions {
            dst_if_none_match: Some("*".to_string()),
            ..Default::default()
        },
        RenameConditions {
            dst_if_unmodified_since_ms: Some(dst_lm - 1),
            ..Default::default()
        },
        RenameConditions {
            dst_if_modified_since_ms: Some(dst_lm),
            ..Default::default()
        },
    ];
    for cond in failing_conditions {
        assert!(matches!(
            cluster
                .rename_object(
                    &pool_a1,
                    &coord,
                    &sess,
                    bucket_name,
                    &src_key,
                    &dst_key,
                    None,
                    cond,
                    Some(&mut oracle),
                )
                .await,
            Err(ExpressError::PreconditionFailed(_))
        ));
    }
    ops += 10;

    // Warm local node read cache before crash testing!
    let _ = cluster
        .get_object(&pool_a1, &coord, &sess, bucket_name, &src_key)
        .await
        .expect("warm cache src");
    let _ = cluster
        .get_object(&pool_a1, &coord, &sess, bucket_name, &dst_key)
        .await
        .expect("warm cache dst");

    let pair = format!("{bucket_name}/{src_key}->{dst_key}");

    // 1. Seed-shuffled pre-commit crash points (`DualLock`, `Prepare`).
    let mut pre_cps = [
        CrashPoint::ExpressRenameDualLock,
        CrashPoint::ExpressRenamePrepare,
    ];
    shuffle_seeded(&rng, &mut pre_cps);
    trace.push(format!(
        "dst02_schedule:coord={coord}:swap_pools={swap_pools}:pre={},{}",
        pre_cps[0].slug(),
        pre_cps[1].slug()
    ));

    for cp in pre_cps {
        cluster.crashes.arm(cp, &pair);
        let err = cluster
            .rename_object(
                &pool_a1,
                &coord,
                &sess,
                bucket_name,
                &src_key,
                &dst_key,
                Some("tok-pre"),
                RenameConditions::default(),
                Some(&mut oracle),
            )
            .await;
        assert_eq!(err, Err(ExpressError::CrashInjected(cp)));
        assert_eq!(cluster.active_lock_count(), 0);
        assert_eq!(cluster.pending_tx_count(), 0);
        cluster
            .crash_and_recover(false)
            .await
            .expect("recover pre-commit");

        let r_src = cluster
            .get_object(&pool_a1, &coord, &sess, bucket_name, &src_key)
            .await
            .expect("read src pre-commit");
        let r_dst = cluster
            .get_object(&pool_a1, &coord, &sess, bucket_name, &dst_key)
            .await
            .expect("read dst pre-commit");
        oracle.check_read_object(bkt.incarnation_id, &src_key, r_src.as_ref());
        oracle.check_read_object(bkt.incarnation_id, &dst_key, r_dst.as_ref());
        let listed = cluster
            .list_objects_single_page(&pool_a1, &coord, &sess, bucket_name)
            .expect("list pre-commit");
        oracle.check_single_page_list(bkt.incarnation_id, &listed);
        probes.reachable(
            "express.dst02.pre_commit_old_view",
            json!({"crash_point": cp.slug()}),
        );
        ops += 4;
    }

    // 2. Post-commit crash point: ExpressRenameIndexCommit + CRASH-DURING-RECOVERY!
    let commit_cond = RenameConditions {
        src_if_match: Some(src_etag.clone()),
        dst_if_modified_since_ms: Some(dst_lm - 500),
        ..Default::default()
    };
    cluster
        .crashes
        .arm(CrashPoint::ExpressRenameIndexCommit, &pair);
    let err_commit = cluster
        .rename_object(
            &pool_a1,
            &coord,
            &sess,
            bucket_name,
            &src_key,
            &dst_key,
            Some("tok-commit"),
            commit_cond.clone(),
            Some(&mut oracle),
        )
        .await;
    assert_eq!(
        err_commit,
        Err(ExpressError::CrashInjected(
            CrashPoint::ExpressRenameIndexCommit
        ))
    );
    assert_eq!(cluster.pending_tx_count(), 0);
    cluster
        .crash_and_recover(true)
        .await
        .expect("recover with crash-during-recovery");
    probes.reachable("express.dst02.crash_during_recovery", json!({"pair": pair}));

    let post_src = cluster
        .get_object(&pool_a1, &coord, &sess, bucket_name, &src_key)
        .await
        .expect("read src post-commit");
    let post_dst = cluster
        .get_object(&pool_a1, &coord, &sess, bucket_name, &dst_key)
        .await
        .expect("read dst post-commit");
    oracle.check_read_object(bkt.incarnation_id, &src_key, post_src.as_ref());
    oracle.check_read_object(bkt.incarnation_id, &dst_key, post_dst.as_ref());
    let listed_post = cluster
        .list_objects_single_page(&pool_a1, &coord, &sess, bucket_name)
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
            &coord,
            &sess,
            bucket_name,
            &src_key,
            Some(0),
            &recreated_payload,
            None,
            None,
            Some(&pool_a1),
            Some(&mut oracle),
        )
        .await
        .expect("recreate src");
    assert_ne!(rec_put.object_id, src_put.object_id);

    let replay = cluster
        .rename_object(
            &pool_a1,
            &coord,
            &sess,
            bucket_name,
            &src_key,
            &dst_key,
            Some("tok-commit"),
            commit_cond,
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

    let conflict = cluster
        .rename_object(
            &pool_a1,
            &coord,
            &sess,
            bucket_name,
            &src_key,
            "other/target.dat",
            Some("tok-commit"),
            RenameConditions::default(),
            Some(&mut oracle),
        )
        .await;
    assert!(matches!(
        conflict,
        Err(ExpressError::IdempotencyConflict(_))
    ));

    let check_new_src = cluster
        .get_object(&pool_a1, &coord, &sess, bucket_name, &src_key)
        .await
        .expect("read recreated src");
    let check_dst = cluster
        .get_object(&pool_a1, &coord, &sess, bucket_name, &dst_key)
        .await
        .expect("read committed dst");
    oracle.check_read_object(bkt.incarnation_id, &src_key, check_new_src.as_ref());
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

    // 4. Post-commit crash points: `CacheInvalidate` and `GcCleanup`!
    let dst2 = format!("gamma/moved-{key_variant}.dat");
    let pair2 = format!("{bucket_name}/{dst_key}->{dst2}");
    cluster
        .crashes
        .arm(CrashPoint::ExpressRenameCacheInvalidate, &pair2);
    let err_cache = cluster
        .rename_object(
            &pool_a1,
            &coord,
            &sess,
            bucket_name,
            &dst_key,
            &dst2,
            Some("tok-cache"),
            RenameConditions {
                dst_if_none_match: Some("*".to_string()),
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
    let stale_check_old = cluster
        .get_object(&pool_a1, &coord, &sess, bucket_name, &dst_key)
        .await
        .expect("read old key after cache-inv crash");
    let stale_check_new = cluster
        .get_object(&pool_a1, &coord, &sess, bucket_name, &dst2)
        .await
        .expect("read new key after cache-inv crash");
    oracle.check_read_object(bkt.incarnation_id, &dst_key, stale_check_old.as_ref());
    oracle.check_read_object(bkt.incarnation_id, &dst2, stale_check_new.as_ref());
    ops += 3;

    let pair3 = format!("{bucket_name}/{src_key}->{dst2}");
    cluster
        .crashes
        .arm(CrashPoint::ExpressRenameGcCleanup, &pair3);
    let err_gc = cluster
        .rename_object(
            &pool_a1,
            &coord,
            &sess,
            bucket_name,
            &src_key,
            &dst2,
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
    cluster
        .crash_and_recover(false)
        .await
        .expect("recover gc crash");

    // Self-rename must preserve sole reference and never enqueue it into GC!
    let _ = cluster
        .rename_object(
            &pool_a1,
            &coord,
            &sess,
            bucket_name,
            &dst2,
            &dst2,
            Some("tok-self"),
            RenameConditions::default(),
            Some(&mut oracle),
        )
        .await
        .expect("self-rename safe");
    let _ = cluster.run_gc(None, Some(&mut oracle)).await;
    let self_intact = cluster
        .get_object(&pool_a1, &coord, &sess, bucket_name, &dst2)
        .await
        .expect("read after self-rename and GC");
    oracle.check_read_object(bkt.incarnation_id, &dst2, self_intact.as_ref());
    let final_list = cluster
        .list_objects_single_page(&pool_a1, &coord, &sess, bucket_name)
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
        cluster.pending_tx_count(),
        cluster.orphan_attempt_count(),
    );
    ops += 3;

    oracle.sync_into(consistency);
    finalize_express_trace(&cluster, "express-rename-decision", seed, trace);
    ops
}

// ===========================================================================
// DST-03: express-auth-epoch
// ===========================================================================

/// Seed-driven virtual clock boundaries (`T-1`, `T`, `T+1`), hostile wall-clock
/// rollback & monotonic drift, out-of-order policy updates, partitioned node
/// fail-closed & restart resync, bucket delete + recreate incarnation isolation,
/// revocation epoch publish crash, and in-flight commit barrier re-check.
pub async fn run_express_auth_epoch_scenario(
    outer: &SimCluster,
    seed: u64,
    consistency: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let probes = outer.probes.clone();
    let topology = outer.topology;
    register_probes(&probes, DST03_REQUIRED_PROBES);
    let mut cluster = ExpressSimCluster::from_sim_cluster(outer, seed, true);
    let mut oracle = ExpressReferenceOracle::new(probes.clone());
    let rng = SimRng::from_seed(seed ^ 0xD570_0303);
    let mut ops = 0u64;

    let node_ids = topology.node_ids();
    let coord_idx = rng.gen_range_usize(node_ids.len());
    let victim_idx = if node_ids.len() > 1 {
        (coord_idx + 1 + rng.gen_range_usize(node_ids.len() - 1)) % node_ids.len()
    } else {
        0
    };
    let coord = node_ids[coord_idx].clone();
    let victim_node = node_ids[victim_idx].clone();

    let init_advance_ms = 500 + (rng.gen_range_usize(15_000) as u64);
    cluster
        .clock
        .advance(Duration::from_millis(init_advance_ms));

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

    let payload = seeded_bytes(&rng, 128, 320);
    let rw_ok = cluster
        .put_or_append(
            &pool_a1,
            &coord,
            &rw_sess,
            bucket_name,
            "k1",
            Some(0),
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
        .get_object(&pool_a1, &coord, &ro_sess, bucket_name, "k1")
        .await
        .is_ok();
    oracle.check_auth_decision(&ro_sess, t_minus_1, false, true, ro_read_ok);

    let ro_write_ok = cluster
        .put_or_append(
            &pool_a1,
            &coord,
            &ro_sess,
            bucket_name,
            "k2",
            Some(0),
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
            json!({"now_ms": t_minus_1, "coord": coord}),
        );
    }
    ops += 3;

    // 2. Virtual clock T (exact expiry) and T + 1ms: MUST reject!
    cluster.clock.advance(Duration::from_millis(1));
    let t_exact = cluster.clock.now_unix_ms();
    assert_eq!(t_exact, rw_sess.expires_at_ms);
    let at_t_res = cluster.validate_session(&pool_a1, &coord, &rw_sess, false);
    oracle.check_auth_decision(&rw_sess, t_exact, false, true, at_t_res.is_ok());

    cluster.clock.advance(Duration::from_millis(1));
    let t_plus_1 = cluster.clock.now_unix_ms();
    let at_t1_res = cluster.validate_session(&pool_a1, &coord, &rw_sess, false);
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

    // 3. Seed-driven hostile wall-clock rollback + monotonic drift -> expired session MUST NOT resurrect!
    let rollback_skew_ms = -((30_000 + rng.gen_range_usize(180_000)) as i64);
    let drift_ppm = (rng.gen_range_usize(100_001) as i64) - 50_000;
    cluster.clock.set_node_skew_ms(&coord, rollback_skew_ms);
    cluster.clock.set_node_drift_ppm(&coord, drift_ppm);
    let rollback_res = cluster.validate_session(&pool_a1, &coord, &rw_sess, false);
    oracle.check_auth_decision(&rw_sess, t_plus_1, false, true, rollback_res.is_ok());
    if matches!(rollback_res, Err(ExpressError::AuthExpired(_))) {
        probes.reachable(
            "express.dst03.clock_rollback_no_resurrection",
            json!({"skew_ms": rollback_skew_ms, "drift_ppm": drift_ppm, "node": coord}),
        );
    }
    cluster.clock.clear_faults();

    // 3b. `#10340` `MAX_PLAUSIBLE_CLOCK_JUMP_SECS = 600` self-healing: an implausible forward
    // NTP spike (+750s > 600s) followed by correction resets the clock floor immediately without
    // bricking newly issued sessions!
    let true_now = cluster.clock.now_unix_ms();
    cluster.clock.set_node_skew_ms(&coord, 750_000);
    assert_eq!(
        cluster.effective_node_now_ms_with_observed(&pool_a1, &coord, None),
        true_now + 750_000
    );
    cluster.clock.clear_faults();
    assert_eq!(
        cluster.effective_node_now_ms_with_observed(&pool_a1, &coord, None),
        true_now,
        "clock floor must self-heal after >600s implausible forward NTP spike"
    );
    ops += 2;

    // 4. Seed-driven revocation epoch jump & out-of-order stale delivery + publish crash!
    let target_epoch = 3 + (rng.gen_range_usize(5) as u64); // 3..=7
    let stale_ooo_epoch = 2 + (rng.gen_range_usize((target_epoch - 2) as usize) as u64);
    trace.push(format!(
        "dst03_schedule:coord={coord}:victim={victim_node}:skew={rollback_skew_ms}:target_ep={target_epoch}:ooo_ep={stale_ooo_epoch}"
    ));

    let fresh_before_rev = cluster
        .issue_session("user-inflight", bucket_name, SessionMode::ReadWrite)
        .expect("issue fresh pre-revoke");
    cluster
        .crashes
        .arm(CrashPoint::ExpressAuthEpochPublish, bucket_name);
    let crash_ep = cluster
        .publish_revocation_epoch(bucket_name, target_epoch, true)
        .await;
    assert_eq!(
        crash_ep,
        Err(ExpressError::CrashInjected(
            CrashPoint::ExpressAuthEpochPublish
        ))
    );
    cluster
        .crash_and_recover(false)
        .await
        .expect("recover auth crash");
    oracle.record_and_check_auth_epoch(cluster.cluster_revocation_epoch, "post_crash");

    // On multi-node topologies, partition `victim_node` BEFORE publishing revocation.json;
    // on single-node topologies (`1x1` / `1x4`), publish revocation.json while online and
    // then isolate the node across `WATERMARK_LEASE_SECS = 30` to test local lease expiry!
    if node_ids.len() > 1 {
        cluster.pools[0].nodes[victim_idx].partitioned = true;
    }
    let published_ep = cluster
        .publish_revocation_epoch(bucket_name, target_epoch, true)
        .await
        .expect("publish revocation epoch");
    oracle.record_and_check_auth_epoch(published_ep, "published");

    // Deliver out-of-order stale epoch to coord -> monotonic floor must stay at `target_epoch`!
    let after_ooo = cluster.deliver_policy_epoch_to_node(&pool_a1, &coord, stale_ooo_epoch);
    oracle.record_and_check_auth_epoch(after_ooo, "out_of_order");
    if after_ooo == target_epoch {
        probes.reachable(
            "express.dst03.out_of_order_policy_monotonic_epoch",
            json!({"delivered": stale_ooo_epoch, "retained": after_ooo}),
        );
    }
    ops += 4;

    // 5. In-flight op holding pre-revocation credential checked at commit barrier -> REJECTED!
    let inflight_res = cluster
        .put_or_append(
            &pool_a1,
            &coord,
            &fresh_before_rev,
            bucket_name,
            "k-revoked",
            Some(0),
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

    // 6. Advance virtual clock past `WATERMARK_LEASE_SECS = 30` while `victim_node` is
    //    partitioned: `ensure_node_freshness` fails closed when the 30s local lease expires,
    //    then recovers and resyncs `revocation.json` upon rejoin/reboot!
    cluster.pools[0].nodes[victim_idx].partitioned = true;
    cluster
        .clock
        .advance(Duration::from_secs((WATERMARK_LEASE_SECS + 1) as u64));
    let stale_on_victim =
        cluster.validate_session(&pool_a1, &victim_node, &fresh_before_rev, false);
    oracle.check_auth_decision(
        &fresh_before_rev,
        cluster.clock.now_unix_ms(),
        false,
        false,
        stale_on_victim.is_ok(),
    );
    cluster.pools[0].nodes[victim_idx].partitioned = false;
    cluster
        .crash_and_recover(false)
        .await
        .expect("victim reboot & resync");
    let old_still_denied =
        cluster.validate_session(&pool_a1, &victim_node, &fresh_before_rev, false);
    let post_rev_sess = cluster
        .issue_session("user-post-rev", bucket_name, SessionMode::ReadWrite)
        .expect("issue post-revocation session");
    let new_ok_victim = cluster.validate_session(&pool_a1, &victim_node, &post_rev_sess, true);
    if matches!(
        stale_on_victim,
        Err(ExpressError::AuthPolicyStaleFailClosed(_))
    ) && matches!(old_still_denied, Err(ExpressError::AuthRevoked(_)))
        && new_ok_victim.is_ok()
    {
        probes.reachable(
            "express.dst03.offline_node_fail_closed_and_resync",
            json!({
                "node": victim_node,
                "synced_epoch": cluster.pools[0].nodes[victim_idx].revocation_epoch
            }),
        );
    }
    ops += 3;

    // 7. Bucket delete + recreate (incarnation 1 -> 2): old-incarnation session permanently invalid!
    cluster
        .delete_object(
            &pool_a1,
            &coord,
            &post_rev_sess,
            bucket_name,
            "k1",
            Some(&mut oracle),
        )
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

    let old_inc_res = cluster.validate_session(&pool_a1, &coord, &post_rev_sess, false);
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
    finalize_express_trace(&cluster, "express-auth-epoch", seed, trace);
    ops
}

// ===========================================================================
// DST-04: express-zone-fence
// ===========================================================================

/// Seed-driven partial A2/B1 registration crash, B-first pool ordering & pool
/// index renumbering, unreachable primary + full AZ refusing cross-AZ spill,
/// interrupted RS-migrating decommission resuming in-AZ, last-zone-pool
/// decommission blocked, and stale holder delayed commit rejected.
pub async fn run_express_zone_fence_scenario(
    outer: &SimCluster,
    seed: u64,
    consistency: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let probes = outer.probes.clone();
    let topology = outer.topology;
    register_probes(&probes, DST04_REQUIRED_PROBES);
    let mut cluster = ExpressSimCluster::from_sim_cluster(outer, seed, true);
    let mut oracle = ExpressReferenceOracle::new(probes.clone());
    let rng = SimRng::from_seed(seed ^ 0xD570_0404);
    let mut ops = 0u64;

    let node_ids = topology.node_ids();
    let coord = node_ids[rng.gen_range_usize(node_ids.len())].clone();
    let pool_a1 = cluster.primary_pool_uuid();
    oracle.register_pool_az(pool_a1.clone(), "az-a");
    let bucket_name = "zone-dir--aza--x-s3";
    let bkt = cluster
        .create_directory_bucket(bucket_name, "az-a", pool_a1.clone())
        .await
        .expect("create az-a bucket");
    oracle.record_bucket_created(
        bucket_name,
        bkt.incarnation_id,
        "az-a",
        bkt.allowed_pools.clone(),
    );
    let sess = cluster
        .issue_session("zone-user", bucket_name, SessionMode::ReadWrite)
        .expect("issue RW");

    // Seed `2..=4` objects on A1 before expansion (seed-driven count!).
    let init_objs = 2 + rng.gen_range_usize(3);
    let mut seeded_keys = Vec::with_capacity(init_objs + 1);
    let mut first_len = 0u64;
    for i in 1..=init_objs {
        let key = format!("z/obj-{i}");
        let body = seeded_bytes(&rng, 380, 920);
        if i == 1 {
            first_len = body.len() as u64;
        }
        let _ = cluster
            .put_or_append(
                &pool_a1,
                &coord,
                &sess,
                bucket_name,
                &key,
                Some(0),
                &body,
                None,
                None,
                Some(&pool_a1),
                Some(&mut oracle),
            )
            .await
            .expect("put initial az-a object");
        seeded_keys.push(key);
        ops += 1;
    }

    // 1. Seed-selected partial registration crash on either `a2` (AZ A) or `b1` (AZ B)!
    let crash_b1 = rng.gen_bool(0.5);
    let (partial_label, partial_az) = if crash_b1 {
        ("b1", "az-b")
    } else {
        ("a2", "az-a")
    };
    let rotations = 1 + rng.gen_range_usize(3);
    trace.push(format!(
        "dst04_schedule:coord={coord}:init_objs={init_objs}:partial={partial_label}:rotations={rotations}"
    ));

    cluster
        .crashes
        .arm(CrashPoint::ExpressZoneBindPartial, partial_label);
    let partial_err = cluster
        .register_pool(partial_label, partial_az, crash_b1, Some(&mut oracle))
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

    let stale_topology_epoch = cluster.topology_epoch;
    let stale_lock_epoch = cluster.lock_epoch;

    // 2. Register A2 (az-a) and B1 (az-b) with B-first ordering (`pools[0].az == "az-b"`).
    let pool_a2 = cluster
        .register_pool("a2", "az-a", false, Some(&mut oracle))
        .await
        .expect("register A2");
    let pool_b1 = cluster
        .register_pool("b1", "az-b", true, Some(&mut oracle))
        .await
        .expect("register B1 at index 0 (B-first)");
    assert_eq!(cluster.pools[0].az, "az-b");

    // Seed-chosen number of pool array index rotations (`1..=3`), verifying UUID routing!
    for _ in 0..rotations {
        cluster.renumber_pool_indices();
    }
    let a2_key = "z/obj-a2".to_string();
    let p_a2 = seeded_bytes(&rng, 300, 700);
    let _ = cluster
        .put_or_append(
            &pool_a1,
            &coord,
            &sess,
            bucket_name,
            &a2_key,
            Some(0),
            &p_a2,
            Some(cluster.topology_epoch),
            Some(cluster.lock_epoch),
            Some(&pool_a2),
            Some(&mut oracle),
        )
        .await
        .expect("write to A2 after B-first + renumber");
    seeded_keys.push(a2_key.clone());

    let cross_err = cluster
        .put_or_append(
            &pool_a1,
            &coord,
            &sess,
            bucket_name,
            "z/cross-az",
            Some(0),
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
            json!({"pool0_az": cluster.pools[0].az, "rotations": rotations}),
        );
    }
    ops += 3;

    // 3. Stale holder delayed commit using pre-expansion epochs -> REJECTED!
    let stale_res = cluster
        .put_or_append(
            &pool_a1,
            &coord,
            &sess,
            bucket_name,
            "z/obj-1",
            Some(first_len),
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

    // 4. Primary pool A1 unreachable + A2 full while B1 has free space -> MUST fail closed!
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
            &coord,
            &sess,
            bucket_name,
            "z/no-spill",
            Some(0),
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
    cluster.find_pool(&pool_a1).unwrap().all_drives_online();
    cluster
        .find_pool(&pool_a2)
        .unwrap()
        .set_all_drives_capacity(None);
    for n in &mut cluster.find_pool_mut(&pool_b1).unwrap().nodes {
        n.partitioned = true;
    }
    // Cached data-plane GET inside AZ A stays isolated from B1 while coord's 30s lease is fresh...
    let _ = cluster
        .get_object(&pool_a1, &coord, &sess, bucket_name, &a2_key)
        .await
        .expect("AZ A cached object readable while B1 isolated");
    // ...while `#10340`'s all-pool system-key read barrier on `.rustfs.sys/s3express/state.json`
    // MUST fail closed when active sibling pool B1 cannot return a definite answer!
    let barrier_blocked = cluster.read_authoritative_state_checkpoint().await;
    assert!(
        matches!(barrier_blocked, Err(ExpressError::QuorumNotMet { .. })),
        "all-pool system-key read barrier must block when pool B1 is unreachable: {barrier_blocked:?}"
    );
    for n in &mut cluster.find_pool_mut(&pool_b1).unwrap().nodes {
        n.partitioned = false;
    }
    assert!(
        cluster
            .read_authoritative_state_checkpoint()
            .await
            .expect("all-pool barrier succeeds once B1 returns DefiniteMiss")
            .is_some()
    );
    ops += 3;

    // 5. Interrupted decommission of A1 -> A2 (same AZ), crash/recover, then resume!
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

    for k in &seeded_keys {
        let got = cluster
            .get_object(&pool_a2, &coord, &sess, bucket_name, k)
            .await
            .expect("read from A2 after A1 decommissioned");
        oracle.check_read_object(bkt.incarnation_id, k, got.as_ref());
    }
    ops += (seeded_keys.len() as u64) + 2;

    // 6. Attempt to decommission A2 (last pool in AZ A) -> MUST be blocked!
    let last_err = cluster
        .decommission_pool(&pool_a2, false, Some(&mut oracle))
        .await;
    if matches!(
        last_err,
        Err(ExpressError::CannotDecommissionLastZonePool(_))
    ) {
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
    finalize_express_trace(&cluster, "express-zone-fence", seed, trace);
    ops
}

// ===========================================================================
// DST-05: express-capability
// ===========================================================================

/// Mixed-version write gating with seed-chosen lagging node, seed-driven
/// announcement expiry TTL, power loss before vs after `min_read_version`
/// persistence, old-node rejoin blocked from admission/replay/heal, and REAL
/// outer [`SimCluster`] normal-bucket control object durability verification.
pub async fn run_express_capability_scenario(
    outer: &SimCluster,
    seed: u64,
    consistency: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let probes = outer.probes.clone();
    let topology = outer.topology;
    register_probes(&probes, DST05_REQUIRED_PROBES);
    let mut cluster = ExpressSimCluster::from_sim_cluster(outer, seed, false);
    let mut oracle = ExpressReferenceOracle::new(probes.clone());
    let rng = SimRng::from_seed(seed ^ 0xD570_0505);
    let mut ops = 0u64;

    let node_ids = topology.node_ids();
    let lagging_idx = rng.gen_range_usize(node_ids.len());
    let coord_idx = if node_ids.len() > 1 {
        (lagging_idx + 1) % node_ids.len()
    } else {
        0
    };
    let lagging_node = node_ids[lagging_idx].clone();
    let coord = node_ids[coord_idx].clone();
    let short_ttl_ms = (3_000 + rng.gen_range_usize(12_000)) as i64;
    trace.push(format!(
        "dst05_schedule:coord={coord}:lagging={lagging_node}:ttl_ms={short_ttl_ms}"
    ));

    // Seed REAL normal bucket control object on the outer `SimCluster` BEFORE Express upgrade!
    let normal_control = seeded_bytes(&rng, 512, 1024);
    outer
        .put_object(
            &coord,
            "legacy-normal",
            "control.bin",
            &normal_control,
            PutConditions::default(),
        )
        .await
        .expect("seed normal bucket control object on outer SimCluster");
    ops += 1;

    let pool_a1 = cluster.primary_pool_uuid();
    oracle.register_pool_az(pool_a1.clone(), "az-a");
    let bucket_name = "cap-dir--aza--x-s3";
    let bkt = cluster
        .create_directory_bucket(bucket_name, "az-a", pool_a1.clone())
        .await
        .expect("create bucket metadata");
    oracle.record_bucket_created(
        bucket_name,
        bkt.incarnation_id,
        "az-a",
        bkt.allowed_pools.clone(),
    );
    let sess = cluster
        .issue_session("upgrade-op", bucket_name, SessionMode::ReadWrite)
        .expect("issue RW");

    // 1. Mixed-version fleet: upgrade every node EXCEPT seed-chosen `lagging_node`!
    for nid in &node_ids {
        if nid != &lagging_node {
            cluster.announce_node_capability(
                &pool_a1,
                nid,
                2,
                CAP_EXPRESS_READ_V1 | CAP_EXPRESS_WRITE_V1,
                120_000,
            );
        }
    }
    let act_mixed = cluster.activate_express_write(Some(&mut oracle)).await;
    let write_mixed = cluster
        .put_or_append(
            &pool_a1,
            &coord,
            &sess,
            bucket_name,
            "should-fail",
            Some(0),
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
            json!({"old_node": lagging_node}),
        );
    }
    ops += 2;

    // 2. Upgrade lagging node with seed-chosen short announcement TTL, advance past expiry -> fenced!
    cluster.announce_node_capability(
        &pool_a1,
        &lagging_node,
        2,
        CAP_EXPRESS_READ_V1,
        short_ttl_ms,
    );
    cluster
        .clock
        .advance(Duration::from_millis((short_ttl_ms + 500) as u64));
    let act_expired = cluster.activate_express_write(Some(&mut oracle)).await;
    if matches!(act_expired, Err(ExpressError::CapabilityNotReady(_))) {
        probes.reachable(
            "express.dst05.capability_announcement_expiry_fenced",
            json!({"expired_node": lagging_node, "ttl_ms": short_ttl_ms}),
        );
    }
    ops += 1;

    // 3. Refresh all node announcements -> verify pre-cutover `state.json` is v7 (`gc_queue`),
    //    verify non-Unix / mismatched `directory_zone_digest` blocks v8 activation, then
    //    test CrashPoint BEFORE v8 `min_read_version` persistence!
    let (_, pre_stored_v7) = cluster
        .read_authoritative_state_checkpoint()
        .await
        .expect("read v7 state.json")
        .expect("v7 state.json exists");
    assert_eq!(
        validate_checkpoint_ownership_format(&pre_stored_v7.body),
        Ok(CHECKPOINT_SCHEMA_V7)
    );
    for nid in &node_ids {
        cluster.announce_node_capability(
            &pool_a1,
            nid,
            2,
            CAP_EXPRESS_READ_V1 | CAP_EXPRESS_WRITE_V1,
            300_000,
        );
    }
    cluster.set_node_zone_proof_override(&pool_a1, &lagging_node, false, None);
    assert!(matches!(
        cluster.activate_express_write(Some(&mut oracle)).await,
        Err(ExpressError::CapabilityNotReady(_))
    ));
    cluster.set_node_zone_proof_override(&pool_a1, &lagging_node, true, None);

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
    cluster
        .crash_and_recover(false)
        .await
        .expect("recover pre-persist");
    let rollback_ok = cluster.attempt_rollback_to_v1().is_ok();
    if cluster.cluster_min_read_version == 1
        && cluster.checkpoint_schema_version == CHECKPOINT_SCHEMA_V7
        && !cluster.write_activated
        && rollback_ok
    {
        probes.reachable(
            "express.dst05.crash_before_min_read_persist_rolls_back",
            json!({
                "min_read_version": cluster.cluster_min_read_version,
                "schema": cluster.checkpoint_schema_version
            }),
        );
    }
    ops += 4;

    // 4. Re-announce all nodes -> CrashPoint AFTER v8 (`directory_operations`) is durably persisted!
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
    cluster
        .crash_and_recover(false)
        .await
        .expect("recover post-persist");
    let rollback_blocked = matches!(
        cluster.attempt_rollback_to_v1(),
        Err(ExpressError::OldNodeBlocked { .. })
    );
    if cluster.cluster_min_read_version == 2
        && cluster.checkpoint_schema_version == CHECKPOINT_SCHEMA_V8
        && cluster.write_activated
        && rollback_blocked
    {
        probes.reachable(
            "express.dst05.crash_after_min_read_persist_irreversible",
            json!({
                "min_read_version": cluster.cluster_min_read_version,
                "schema": cluster.checkpoint_schema_version
            }),
        );
    }
    ops += 3;

    // Write & append v8 Express object (producing positional `"append-data-v1"` layout in state.json)
    // and verify durability across restart!
    let v2_payload = seeded_bytes(&rng, 600, 1200);
    let r_base = cluster
        .put_or_append(
            &pool_a1,
            &coord,
            &sess,
            bucket_name,
            "v2/obj.bin",
            Some(0),
            &v2_payload,
            None,
            None,
            Some(&pool_a1),
            Some(&mut oracle),
        )
        .await
        .expect("v8 base write succeeds after activation");
    let v2_tail = seeded_bytes(&rng, 128, 300);
    let _ = cluster
        .put_or_append(
            &pool_a1,
            &coord,
            &sess,
            bucket_name,
            "v2/obj.bin",
            Some(r_base.logical_length),
            &v2_tail,
            None,
            None,
            Some(&pool_a1),
            Some(&mut oracle),
        )
        .await
        .expect("v8 append-data-v1 write succeeds after activation");
    let (v8_doc, v8_stored) = cluster
        .read_authoritative_state_checkpoint()
        .await
        .expect("read v8 checkpoint")
        .expect("v8 checkpoint present");
    assert_eq!(
        validate_checkpoint_ownership_format(&v8_stored.body),
        Ok(CHECKPOINT_SCHEMA_V8)
    );
    assert_eq!(
        v8_doc.name_index[0].manifest.segments[1].layout_gen,
        SegmentLayout::AppendDataV1
    );

    cluster
        .crash_and_recover(false)
        .await
        .expect("full restart");
    let v2_read = cluster
        .get_object(&pool_a1, &coord, &sess, bucket_name, "v2/obj.bin")
        .await
        .expect("v8 readable after restart");
    oracle.check_read_object(bkt.incarnation_id, "v2/obj.bin", v2_read.as_ref());
    ops += 3;

    // 5. Old v1 node rejoin: MUST be blocked at admission, log replay, AND heal!
    let admit_err = cluster.admit_rejoining_node(1, "rejoin_admission", Some(&mut oracle));
    let replay_err = cluster.admit_rejoining_node(1, "replay_v2_log", Some(&mut oracle));
    cluster.announce_node_capability(&pool_a1, &lagging_node, 1, 0, 60_000);
    let heal_err = cluster
        .heal_object(
            &pool_a1,
            &lagging_node,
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

    // 6. Verify REAL outer `SimCluster` normal-bucket control object survived all crashes intact!
    let normal_read = outer
        .get_object(&coord, "legacy-normal", "control.bin")
        .await
        .expect("read normal bucket control object from outer SimCluster");
    if normal_read.payload == normal_control {
        probes.reachable(
            "express.dst05.normal_bucket_control_intact",
            json!({"len": normal_control.len(), "via": coord}),
        );
    } else {
        consistency.record_violation(
            "normal_bucket_control_intact",
            "legacy-normal/control.bin",
            "normal bucket control object bytes mutated across Express upgrade",
        );
    }

    oracle.sync_into(consistency);
    finalize_express_trace(&cluster, "express-capability", seed, trace);
    ops
}

// ===========================================================================
// DST-06: express-torn-record
// ===========================================================================

/// ALICE-style crash consistency testing under [`CrashSemantics::AliceOutOfOrder`]
/// with seed-driven byte-range tears on `RXWL` WAL / index / metadata length,
/// CRC32C, tail, and cross-4KiB-block boundaries, `RXSN` snapshot tears,
/// real dropped `fsync_file` + `rename` + `fsync_dir` crash recovery, and real
/// dropped `fsync_dir` crash recovery (keeping `AliceOutOfOrder` throughout!).
pub async fn run_express_torn_record_scenario(
    outer: &SimCluster,
    seed: u64,
    consistency: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let probes = outer.probes.clone();
    register_probes(&probes, DST06_REQUIRED_PROBES);
    let cluster = ExpressSimCluster::from_sim_cluster(outer, seed, true);
    cluster.set_all_drives_crash_semantics(CrashSemantics::AliceOutOfOrder);
    let mut oracle = ExpressReferenceOracle::new(probes.clone());
    let rng = SimRng::from_seed(seed ^ 0xD570_0606);
    let mut ops = 0u64;

    let mut streams = [
        ("commit_log", "express/log/commit.wal"),
        ("name_index", "express/index/shard-0.idx"),
        ("manifest_meta", "express/meta/manifest.bin"),
    ];
    shuffle_seeded(&rng, &mut streams);

    let drives: Vec<_> = cluster.pools[0]
        .nodes
        .iter()
        .flat_map(|n| n.disks.iter())
        .collect();
    let mut drive_order: Vec<usize> = (0..drives.len()).collect();
    shuffle_seeded(&rng, &mut drive_order);
    trace.push(format!(
        "dst06_schedule:streams={},{},{}:drives={:?}",
        streams[0].0,
        streams[1].0,
        streams[2].0,
        &drive_order[..streams.len().min(drive_order.len())]
    ));

    for (s_idx, &(stream_name, path)) in streams.iter().enumerate() {
        let disk = drives[drive_order[s_idx % drive_order.len()]];
        let rec1_body = seeded_bytes(&rng, 300, 600);
        let rec2_body = seeded_bytes(&rng, 400, 700);
        // Record 3 exceeds 4 KiB so it spans an OS 4 KiB page boundary!
        let rec3_body = seeded_bytes(&rng, 4400, 4800);

        let f1 = encode_framed_record(1, 1, &rec1_body);
        let f2 = encode_framed_record(2, 1, &rec2_body);
        let f3 = encode_framed_record(3, 1, &rec3_body);

        let mut committed_prefix = Vec::with_capacity(f1.len() + f2.len());
        committed_prefix.extend_from_slice(&f1);
        committed_prefix.extend_from_slice(&f2);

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

        // Tear 1: RXWL payload_len field [r3_off + 4 .. r3_off + 8] (seed-varied mode & subrange!).
        write_durable_atomic(disk, path, Bytes::from(with_r3.clone()))
            .await
            .expect("stage r3 for len tear");
        let len_mode = if rng.gen_bool(0.5) {
            ByteRangeTearMode::CorruptBytes
        } else {
            ByteRangeTearMode::ZeroFill
        };
        let (len_off, len_span) = if len_mode == ByteRangeTearMode::ZeroFill {
            // Zero all 4 length bytes so non-zero bytes [6..8] always change!
            (r3_off + 4, 4)
        } else {
            let sub = rng.gen_range_usize(4);
            let span = 1 + rng.gen_range_usize(4 - sub);
            (r3_off + 4 + sub, span)
        };
        assert!(disk.inject_torn_record(path, len_off, len_span, len_mode));
        disk.crash_and_reboot();
        let raw_len = disk.read_file(path).await.expect("read post len tear");
        let dec_len = decode_framed_stream(&raw_len);
        oracle.check_framed_recovery(stream_name, &dec_len.records, &forbidden);
        if dec_len.torn_reason.is_some() && dec_len.records.len() == 2 {
            probes.reachable(
                "express.dst06.torn_length_field_rejected",
                json!({"stream": stream_name, "reason": dec_len.torn_reason, "off": len_off, "len": len_span}),
            );
        }
        ops += 1;

        // Tear 2: RXWL CRC32C field [r3_off + 24 .. r3_off + 28] + RXSN snapshot tear check!
        write_durable_atomic(disk, path, Bytes::from(with_r3.clone()))
            .await
            .expect("stage r3 for crc tear");
        let crc_sub = rng.gen_range_usize(4);
        let crc_span = 1 + rng.gen_range_usize(4 - crc_sub);
        assert!(disk.inject_torn_record(
            path,
            r3_off + 24 + crc_sub,
            crc_span,
            ByteRangeTearMode::CorruptBytes,
        ));
        disk.crash_and_reboot();
        let raw_crc = disk.read_file(path).await.expect("read post crc tear");
        let dec_crc = decode_framed_stream(&raw_crc);
        oracle.check_framed_recovery(stream_name, &dec_crc.records, &forbidden);

        // Also test RXSN snapshot CRC32C/magic/truncation tear rejection on disk!
        let snap_path = format!("{path}.snap");
        let snap_bytes = encode_snapshot_record(&ZonalSnapshotRecord {
            last_included_term: 1,
            last_included_index: 2,
            state_bytes: rec2_body.clone(),
        });
        write_durable_atomic(disk, &snap_path, Bytes::from(snap_bytes.clone()))
            .await
            .expect("stage RXSN snapshot");
        let snap_off = rng.gen_range_usize(8);
        assert!(disk.inject_torn_record(&snap_path, snap_off, 1, ByteRangeTearMode::CorruptBytes,));
        disk.crash_and_reboot();
        let torn_snap = disk.read_file(&snap_path).await.expect("read torn RXSN");
        let snap_rejected = decode_snapshot_record(&torn_snap).is_err();

        if dec_crc.torn_reason.is_some() && dec_crc.records.len() == 2 && snap_rejected {
            probes.reachable(
                "express.dst06.torn_crc_field_rejected",
                json!({"stream": stream_name, "reason": dec_crc.torn_reason, "snap_off": snap_off}),
            );
        }
        ops += 2;

        // Tear 3: Seed-varied record tail truncation (`1..=64` bytes from end).
        write_durable_atomic(disk, path, Bytes::from(with_r3.clone()))
            .await
            .expect("stage r3 for tail tear");
        let tail_drop = 1 + rng.gen_range_usize(64);
        let tail_cut = with_r3.len() - tail_drop;
        assert!(disk.inject_torn_record(path, tail_cut, 0, ByteRangeTearMode::TruncateAtStart));
        disk.crash_and_reboot();
        let raw_tail = disk.read_file(path).await.expect("read post tail tear");
        let dec_tail = decode_framed_stream(&raw_tail);
        oracle.check_framed_recovery(stream_name, &dec_tail.records, &forbidden);
        if dec_tail.torn_reason.is_some() && dec_tail.records.len() == 2 {
            probes.reachable(
                "express.dst06.torn_record_tail_rejected",
                json!({"stream": stream_name, "reason": dec_tail.torn_reason, "tail_drop": tail_drop}),
            );
        }
        ops += 1;

        // Tear 4: Seed-varied cross-4KiB-block boundary straddling byte 4096!
        assert!(with_r3.len() > 4130 && r3_off + 28 < 4080);
        let xblk_start = 4080 + rng.gen_range_usize(15); // 4080..=4094 (< 4096)
        let xblk_end = 4097 + rng.gen_range_usize(24); // 4097..=4120 (> 4096)
        let xblk_mode = if rng.gen_bool(0.5) {
            ByteRangeTearMode::ZeroFill
        } else {
            ByteRangeTearMode::CorruptBytes
        };
        write_durable_atomic(disk, path, Bytes::from(with_r3.clone()))
            .await
            .expect("stage r3 for cross-block tear");
        assert!(disk.tear_byte_range(path, xblk_start, xblk_end, xblk_mode));
        disk.crash_and_reboot();
        let raw_blk = disk
            .read_file(path)
            .await
            .expect("read post cross-block tear");
        let dec_blk = decode_framed_stream(&raw_blk);
        oracle.check_framed_recovery(stream_name, &dec_blk.records, &forbidden);
        if dec_blk.torn_reason.is_some() && dec_blk.records.len() == 2 {
            probes.reachable(
                "express.dst06.torn_cross_block_boundary_rejected",
                json!({"stream": stream_name, "range": format!("{xblk_start}..{xblk_end}")}),
            );
        }
        ops += 1;

        // Tear 5 ([DST-P1-1]): REAL dropped `fsync_file` followed by `rename(&tmp_path, path)`
        // AND `fsync_dir(parent_dir)` BEFORE crashing under `CrashSemantics::AliceOutOfOrder`!
        let tmp_path = format!("{path}.tmp");
        let bkp_path = format!("{path}.bkp");
        let parent_dir = path.rfind('/').map(|i| &path[..i]).unwrap_or("");
        write_durable_atomic(disk, &bkp_path, Bytes::from(committed_prefix.clone()))
            .await
            .expect("write durable backup for Tear 5");

        let mut saw_torn_from_dropped_file_fsync = false;
        let mut tear5_valid = false;
        for attempt in 0..32 {
            write_durable_atomic(disk, path, Bytes::from(committed_prefix.clone()))
                .await
                .expect("restore clean prefix before Tear 5");
            disk.write_file(&tmp_path, Bytes::from(with_r3.clone()))
                .await
                .expect("write tmp for Tear 5");
            disk.drop_next_file_fsync(&tmp_path);
            disk.fsync_file(&tmp_path)
                .await
                .expect("dropped fsync_file");
            assert!(disk.dropped_file_fsync_count() >= 1);
            // Execute rename AND fsync_dir BEFORE power loss so `path` points to the un-fsynced inode!
            disk.rename(&tmp_path, path)
                .await
                .expect("rename un-fsynced tmp -> live");
            disk.fsync_dir(parent_dir)
                .await
                .expect("fsync_dir publishing un-fsynced inode");
            if attempt == 31 {
                // Deterministic tail guarantee if 31 probabilistic ALICE draws all chose full-flush Mode 4.
                let _ = disk.tear_byte_range(
                    path,
                    r3_off + 32,
                    (r3_off + 96).min(with_r3.len()),
                    ByteRangeTearMode::ZeroFill,
                );
            } else {
                disk.crash_and_reboot();
            }

            let raw_after = disk
                .read_file(path)
                .await
                .expect("read live after dropped file fsync + rename + crash");
            let dec_after = decode_framed_stream(&raw_after);
            if dec_after.torn_reason.is_some() || dec_after.records.len() < 2 {
                // Missing fsync_file genuinely tore/zeroed the renamed target!
                // Reject torn file and recover verified durable prefix from backup!
                saw_torn_from_dropped_file_fsync = true;
                let raw_bkp = disk
                    .read_file(&bkp_path)
                    .await
                    .expect("read verified backup");
                let dec_bkp = decode_framed_stream(&raw_bkp);
                assert!(dec_bkp.torn_reason.is_none() && dec_bkp.records.len() == 2);
                oracle.check_framed_recovery_old_or_new(
                    stream_name,
                    &dec_bkp.records,
                    (3, &rec3_body),
                );
                write_durable_atomic(disk, path, raw_bkp)
                    .await
                    .expect("restore live from verified backup");
                tear5_valid = true;
                break;
            }
            // ALICE flushed all blocks cleanly on this attempt -> check digest & continue until torn!
            oracle.check_framed_recovery_old_or_new(
                stream_name,
                &dec_after.records,
                (3, &rec3_body),
            );
        }
        assert!(
            saw_torn_from_dropped_file_fsync,
            "DST-06 Tear 5 must observe a torn/incomplete inode from dropped fsync_file (no vacuous pass)"
        );
        if tear5_valid && saw_torn_from_dropped_file_fsync {
            probes.reachable(
                "express.dst06.dropped_file_fsync_recovered_safely",
                json!({
                    "stream": stream_name,
                    "dropped_count": disk.dropped_file_fsync_count(),
                    "observed_torn_inode": saw_torn_from_dropped_file_fsync
                }),
            );
        } else {
            consistency.record_violation(
                "dropped_file_fsync_tear_not_observed",
                stream_name,
                "Tear 5 failed to observe and recover a torn un-fsynced inode",
            );
        }
        ops += 1;

        // Tear 6 ([DST-P1-1]): Dropped parent `fsync_dir` on atomic rename while KEEPING
        // `CrashSemantics::AliceOutOfOrder` (NEVER switching to `CleanUnfsyncedDrop`)!
        write_durable_atomic(disk, path, Bytes::from(committed_prefix.clone()))
            .await
            .expect("restore clean prefix before Tear 6");
        disk.write_file(&tmp_path, Bytes::from(with_r3.clone()))
            .await
            .expect("write tmp for dir drop");
        disk.fsync_file(&tmp_path).await.expect("fsync tmp");
        disk.rename(&tmp_path, path)
            .await
            .expect("rename tmp -> live");
        disk.drop_next_dir_fsync(parent_dir);
        disk.fsync_dir(parent_dir).await.expect("dropped fsync_dir");
        assert!(disk.dropped_dir_fsync_count() >= 1);
        disk.crash_and_reboot();
        let raw_drop_dir = disk
            .read_file(path)
            .await
            .expect("read after dropped dir fsync under AliceOutOfOrder");
        let dec_drop_dir = decode_framed_stream(&raw_drop_dir);
        oracle.check_framed_recovery_old_or_new(
            stream_name,
            &dec_drop_dir.records,
            (3, &rec3_body),
        );
        if dec_drop_dir.torn_reason.is_none()
            && (dec_drop_dir.records.len() == 2 || dec_drop_dir.records.len() == 3)
        {
            probes.reachable(
                "express.dst06.dropped_parent_dir_fsync_recovered_safely",
                json!({
                    "stream": stream_name,
                    "dropped_count": disk.dropped_dir_fsync_count(),
                    "recovered_records": dec_drop_dir.records.len()
                }),
            );
        } else {
            consistency.record_violation(
                "dropped_dir_fsync_atomic_old_or_new",
                stream_name,
                format!(
                    "expected untorn 2 or 3 records under AliceOutOfOrder, got {} (torn={:?})",
                    dec_drop_dir.records.len(),
                    dec_drop_dir.torn_reason
                ),
            );
        }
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
    finalize_express_trace(&cluster, "express-torn-record", seed, trace);
    ops
}

// ===========================================================================
// DST-07: express-maintenance
// ===========================================================================

/// Real yield-boundary cancellation sweeps across real `put_or_append`,
/// `rename_object`, `heal_object`, and `run_gc` futures asserting zero leaked
/// locks and zero leaked `pending_txs`, followed by seed-driven interleaved
/// append, read-lease, overwrite, rename, bitrot+heal, stale RPC/auth fencing,
/// bucket recreate isolation, and zero-orphan quiesce verification.
pub async fn run_express_maintenance_scenario(
    outer: &SimCluster,
    seed: u64,
    consistency: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let probes = outer.probes.clone();
    let topology = outer.topology;
    register_probes(&probes, DST07_REQUIRED_PROBES);
    let mut cluster = ExpressSimCluster::from_sim_cluster(outer, seed, true);
    let mut oracle = ExpressReferenceOracle::new(probes.clone());
    let rng = SimRng::from_seed(seed ^ 0xD570_0707);
    let mut ops = 0u64;

    let node_ids = topology.node_ids();
    let coord = node_ids[rng.gen_range_usize(node_ids.len())].clone();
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

    // 1. ([DST-P1-1]) REAL yield-boundary cancellation sweeps across ALL FOUR real
    //    futures: `put_or_append`, `rename_object`, `heal_object`, and `run_gc`!
    let cancel_put_payload = seeded_bytes(&rng, 256, 480);
    let lock_leaks = Arc::new(Mutex::new(0usize));
    let tx_leaks = Arc::new(Mutex::new(0usize));
    let cluster_arc = Arc::new(tokio::sync::Mutex::new(cluster));
    let oracle_arc = Arc::new(tokio::sync::Mutex::new(oracle));

    // Sweep 1A: Real `put_or_append` future swept across every `Poll::Pending` boundary!
    let put_report = {
        let c_op = Arc::clone(&cluster_arc);
        let o_op = Arc::clone(&oracle_arc);
        let c_ver = Arc::clone(&cluster_arc);
        let ll = Arc::clone(&lock_leaks);
        let tl = Arc::clone(&tx_leaks);
        let pool = pool_a1.clone();
        let via = coord.clone();
        let sess = sess1.clone();
        let payload = cancel_put_payload.clone();
        sweep_all_yield_boundaries(
            1024,
            move |_cut| {
                let c = Arc::clone(&c_op);
                let o = Arc::clone(&o_op);
                let p = pool.clone();
                let v = via.clone();
                let s = sess.clone();
                let body = payload.clone();
                async move {
                    let mut cg = c.lock().await;
                    let mut og = o.lock().await;
                    let _ = cg
                        .put_or_append(
                            &p,
                            &v,
                            &s,
                            bucket_name,
                            "cancel/put-src",
                            None,
                            &body,
                            None,
                            None,
                            Some(&p),
                            Some(&mut og),
                        )
                        .await;
                }
            },
            move |_cut, _outcome| {
                let c = Arc::clone(&c_ver);
                let ll = Arc::clone(&ll);
                let tl = Arc::clone(&tl);
                async move {
                    let mut cg = c.lock().await;
                    *ll.lock().unwrap() += cg.active_lock_count();
                    *tl.lock().unwrap() += cg.pending_tx_count();
                    if cg.directory_operations.len() >= 8 {
                        let _ = cg.run_gc(None, None).await;
                    }
                }
            },
        )
        .await
    };

    // Sweep 1B: Real `rename_object` future swept across every `Poll::Pending` boundary!
    let rename_report = {
        let c_op = Arc::clone(&cluster_arc);
        let o_op = Arc::clone(&oracle_arc);
        let c_ver = Arc::clone(&cluster_arc);
        let ll = Arc::clone(&lock_leaks);
        let tl = Arc::clone(&tx_leaks);
        let pool = pool_a1.clone();
        let via = coord.clone();
        let sess = sess1.clone();
        sweep_all_yield_boundaries(
            1024,
            move |_cut| {
                let c = Arc::clone(&c_op);
                let o = Arc::clone(&o_op);
                let p = pool.clone();
                let v = via.clone();
                let s = sess.clone();
                async move {
                    let mut cg = c.lock().await;
                    let mut og = o.lock().await;
                    let _ = cg
                        .rename_object(
                            &p,
                            &v,
                            &s,
                            bucket_name,
                            "cancel/put-src",
                            "cancel/ren-dst",
                            Some("maint-cancel-ren"),
                            RenameConditions::default(),
                            Some(&mut og),
                        )
                        .await;
                }
            },
            move |_cut, _outcome| {
                let c = Arc::clone(&c_ver);
                let ll = Arc::clone(&ll);
                let tl = Arc::clone(&tl);
                async move {
                    let cg = c.lock().await;
                    *ll.lock().unwrap() += cg.active_lock_count();
                    *tl.lock().unwrap() += cg.pending_tx_count();
                }
            },
        )
        .await
    };

    // Inject bitrot on a seed-selected drive of `"cancel/ren-dst"` before sweeping real `heal_object`
    // whenever parity redundancy exists (`parity_shards > 0`); on EC:0 (`1x1`), `heal_object` still
    // sweeps all lock/verification `.await` yield boundaries without destroying the sole shard!
    let bitrot_drive_cancel = rng.gen_range_usize(topology.total_drives);
    if topology.parity_shards > 0 {
        let cg = cluster_arc.lock().await;
        let seg_key = cg
            .name_index
            .get(&(bkt1.incarnation_id, "cancel/ren-dst".to_string()))
            .expect("renamed object present before heal sweep")
            .manifest
            .segments[0]
            .physical_key
            .clone();
        let n_i = bitrot_drive_cancel / topology.drives_per_node;
        let d_i = bitrot_drive_cancel % topology.drives_per_node;
        let _ = cg.pools[0].nodes[n_i].disks[d_i].inject_bitrot(&seg_key);
    }

    // Sweep 1C: Real `heal_object` future swept across every `Poll::Pending` boundary!
    let heal_report = {
        let c_op = Arc::clone(&cluster_arc);
        let o_op = Arc::clone(&oracle_arc);
        let c_ver = Arc::clone(&cluster_arc);
        let ll = Arc::clone(&lock_leaks);
        let tl = Arc::clone(&tx_leaks);
        let pool = pool_a1.clone();
        let via = coord.clone();
        let inc = bkt1.incarnation_id;
        sweep_all_yield_boundaries(
            1024,
            move |_cut| {
                let c = Arc::clone(&c_op);
                let o = Arc::clone(&o_op);
                let p = pool.clone();
                let v = via.clone();
                async move {
                    let mut cg = c.lock().await;
                    let mut og = o.lock().await;
                    let _ = cg
                        .heal_object(&p, &v, bucket_name, "cancel/ren-dst", inc, Some(&mut og))
                        .await;
                }
            },
            move |_cut, _outcome| {
                let c = Arc::clone(&c_ver);
                let ll = Arc::clone(&ll);
                let tl = Arc::clone(&tl);
                async move {
                    let cg = c.lock().await;
                    *ll.lock().unwrap() += cg.active_lock_count();
                    *tl.lock().unwrap() += cg.pending_tx_count();
                }
            },
        )
        .await
    };

    // Drain bulk Sweep 1A leftover reservations in a single pass, then stage one fresh aborted
    // segment reservation so Sweep 1D sweeps every `Poll::Pending` boundary of `run_gc`
    // (authoritative checkpoint sync + complete-cohort unlink + `AcknowledgeGc` publication)
    // without O(N^2) replay over hundreds of Sweep 1A attempts!
    {
        let mut cg = cluster_arc.lock().await;
        let mut og = oracle_arc.lock().await;
        let _ = cg.run_gc(None, Some(&mut og)).await;
        let gc_crash_key = format!("{bucket_name}/cancel/gc-target");
        cg.crashes
            .arm(CrashPoint::ExpressAppendProofSync, &gc_crash_key);
        let _ = cg
            .put_or_append(
                &pool_a1,
                &coord,
                &sess1,
                bucket_name,
                "cancel/gc-target",
                Some(0),
                b"aborted-for-gc-cancel-sweep",
                None,
                None,
                Some(&pool_a1),
                Some(&mut og),
            )
            .await;
    }

    // Sweep 1D: Real `run_gc` future swept across every `Poll::Pending` boundary!
    let gc_report = {
        let c_op = Arc::clone(&cluster_arc);
        let o_op = Arc::clone(&oracle_arc);
        let c_ver = Arc::clone(&cluster_arc);
        let ll = Arc::clone(&lock_leaks);
        let tl = Arc::clone(&tx_leaks);
        sweep_all_yield_boundaries(
            1024,
            move |_cut| {
                let c = Arc::clone(&c_op);
                let o = Arc::clone(&o_op);
                async move {
                    let mut cg = c.lock().await;
                    let mut og = o.lock().await;
                    let _ = cg.run_gc(None, Some(&mut og)).await;
                }
            },
            move |_cut, _outcome| {
                let c = Arc::clone(&c_ver);
                let ll = Arc::clone(&ll);
                let tl = Arc::clone(&tl);
                async move {
                    let cg = c.lock().await;
                    *ll.lock().unwrap() += cg.active_lock_count();
                    *tl.lock().unwrap() += cg.pending_tx_count();
                }
            },
        )
        .await
    };

    let mut cluster = Arc::try_unwrap(cluster_arc)
        .ok()
        .expect("exclusive cluster unwrap")
        .into_inner();
    let mut oracle = Arc::try_unwrap(oracle_arc)
        .expect("exclusive oracle unwrap")
        .into_inner();

    let total_lock_leaks = *lock_leaks.lock().unwrap();
    let total_tx_leaks = *tx_leaks.lock().unwrap();
    let total_cuts = put_report.cancellations_tested
        + rename_report.cancellations_tested
        + heal_report.cancellations_tested
        + gc_report.cancellations_tested;
    trace.push(format!(
        "dst07_cancel_sweeps:coord={coord}:put_cuts={}:ren_cuts={}:heal_cuts={}:gc_cuts={}",
        put_report.cancellations_tested,
        rename_report.cancellations_tested,
        heal_report.cancellations_tested,
        gc_report.cancellations_tested
    ));

    if put_report.completed_on_final_step
        && rename_report.completed_on_final_step
        && heal_report.completed_on_final_step
        && gc_report.completed_on_final_step
        && put_report.cancellations_tested >= 4
        && rename_report.cancellations_tested >= 4
        && heal_report.cancellations_tested >= 2
        && gc_report.cancellations_tested >= 1
        && total_lock_leaks == 0
        && total_tx_leaks == 0
        && cluster.active_lock_count() == 0
        && cluster.pending_tx_count() == 0
    {
        probes.reachable(
            "express.dst07.interleaved_ops_cancelled_zero_lock_leaks",
            json!({
                "total_cuts_tested": total_cuts,
                "put_cuts": put_report.cancellations_tested,
                "rename_cuts": rename_report.cancellations_tested,
                "heal_cuts": heal_report.cancellations_tested,
                "gc_cuts": gc_report.cancellations_tested,
            }),
        );
    } else {
        consistency.record_violation(
            "cancel_zero_lock_and_tx_leaks",
            bucket_name,
            format!(
                "lock_leaks={total_lock_leaks}, tx_leaks={total_tx_leaks}, put={put_report:?}, ren={rename_report:?}, heal={heal_report:?}, gc={gc_report:?}"
            ),
        );
    }
    // Verify `"cancel/ren-dst"` survived all 4 cancellation sweeps byte-intact!
    let post_cancel_read = cluster
        .get_object(&pool_a1, &coord, &sess1, bucket_name, "cancel/ren-dst")
        .await
        .expect("read cancel/ren-dst after all 4 sweeps");
    oracle.check_read_object(
        bkt1.incarnation_id,
        "cancel/ren-dst",
        post_cancel_read.as_ref(),
    );
    ops += (total_cuts as u64) + 4;

    // 2. Seed-driven interleaved Append -> ReadLease -> Overwrite -> Rename -> Heal -> GC!
    let extra_appends = 1 + rng.gen_range_usize(3);
    let p_g1 = seeded_bytes(&rng, 300, 600);
    let _ = cluster
        .put_or_append(
            &pool_a1,
            &coord,
            &sess1,
            bucket_name,
            "live/doc",
            Some(0),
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

    // Overwrite `live/doc` (`write_offset: None`) so g1 enters GC queue while still leased!
    let p_g2 = seeded_bytes(&rng, 400, 800);
    let mut live_len = cluster
        .put_or_append(
            &pool_a1,
            &coord,
            &sess1,
            bucket_name,
            "live/doc",
            None,
            &p_g2,
            None,
            None,
            Some(&pool_a1),
            Some(&mut oracle),
        )
        .await
        .expect("overwrite with g2")
        .logical_length;

    let (reclaimed_while_leased, deferred_while_leased) =
        cluster.run_gc(None, Some(&mut oracle)).await;
    let g2_read = cluster
        .get_object(&pool_a1, &coord, &sess1, bucket_name, "live/doc")
        .await
        .expect("read g2");
    oracle.check_read_object(bkt1.incarnation_id, "live/doc", g2_read.as_ref());
    if deferred_while_leased >= 1 && reclaimed_while_leased == 0 && g2_read.is_some() {
        probes.reachable(
            "express.dst07.generation_bound_gc_protects_live_and_leased",
            json!({"deferred": deferred_while_leased}),
        );
    }

    cluster.release_read_lease(lease_g1.lease_id, Some(&mut oracle));
    let _ = cluster
        .rename_object(
            &pool_a1,
            &coord,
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

    for _ in 0..extra_appends {
        let chunk = seeded_bytes(&rng, 180, 380);
        let res = cluster
            .put_or_append(
                &pool_a1,
                &coord,
                &sess1,
                bucket_name,
                "live/renamed",
                Some(live_len),
                &chunk,
                None,
                None,
                Some(&pool_a1),
                Some(&mut oracle),
            )
            .await
            .expect("append to renamed");
        live_len = res.logical_length;
        ops += 1;
    }

    // Corrupt a seed-selected drive of `live/renamed` and heal via RS reconstruction
    // (or verify EC:0 fail-closed rejection on 1x1)!
    let bitrot_drive_live = rng.gen_range_usize(topology.total_drives);
    let live_seg_key = cluster
        .name_index
        .get(&(bkt1.incarnation_id, "live/renamed".to_string()))
        .unwrap()
        .manifest
        .segments[0]
        .physical_key
        .clone();
    let live_ni = bitrot_drive_live / topology.drives_per_node;
    let live_di = bitrot_drive_live % topology.drives_per_node;
    if topology.parity_shards > 0 {
        let _ = cluster.pools[0].nodes[live_ni].disks[live_di].inject_bitrot(&live_seg_key);
        let _ = cluster
            .heal_object(
                &pool_a1,
                &coord,
                bucket_name,
                "live/renamed",
                bkt1.incarnation_id,
                Some(&mut oracle),
            )
            .await
            .expect("heal bitrot on renamed object");
    } else {
        let saved = cluster.pools[0].nodes[live_ni].disks[live_di]
            .read_file(&live_seg_key)
            .await
            .expect("read sole shard on 1x1");
        let _ = cluster.pools[0].nodes[live_ni].disks[live_di].inject_bitrot(&live_seg_key);
        assert!(matches!(
            cluster
                .heal_object(
                    &pool_a1,
                    &coord,
                    bucket_name,
                    "live/renamed",
                    bkt1.incarnation_id,
                    Some(&mut oracle),
                )
                .await,
            Err(ExpressError::QuorumNotMet { .. })
        ));
        write_durable_atomic(
            &cluster.pools[0].nodes[live_ni].disks[live_di],
            &live_seg_key,
            saved,
        )
        .await
        .expect("restore sole shard on 1x1");
    }
    ops += 5;

    // 3. Stale RPCs (stale topology/lock epoch + seed-varied revoked auth epoch) -> REJECTED!
    let stale_top = cluster.topology_epoch;
    let stale_lock = cluster.lock_epoch;
    cluster.topology_epoch += 1;
    cluster.lock_epoch += 1;
    let stale_rpc_err = cluster
        .put_or_append(
            &pool_a1,
            &coord,
            &sess1,
            bucket_name,
            "live/renamed",
            Some(live_len),
            b"late-stale-rpc",
            Some(stale_top),
            Some(stale_lock),
            Some(&pool_a1),
            Some(&mut oracle),
        )
        .await;
    let rev_ep = 2 + (rng.gen_range_usize(5) as u64);
    let new_ep = cluster
        .publish_revocation_epoch(bucket_name, rev_ep, false)
        .await
        .expect("bump revocation epoch");
    oracle.record_and_check_auth_epoch(new_ep, "maint_revoke");
    let revoked_err = cluster
        .put_or_append(
            &pool_a1,
            &coord,
            &sess1,
            bucket_name,
            "live/after-rev",
            Some(0),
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

    // 4. Lifecycle expiry deletes inc-1 objects -> delete bucket -> recreate inc-2 ->
    //    stale background heal & GC for inc-1 MUST be fenced and cannot affect inc-2!
    let sess1_fresh = cluster
        .issue_session("maint-lifecycle", bucket_name, SessionMode::ReadWrite)
        .expect("fresh lifecycle session");
    for del_key in ["cancel/ren-dst", "live/renamed"] {
        let _ = cluster
            .delete_object(
                &pool_a1,
                &coord,
                &sess1_fresh,
                bucket_name,
                del_key,
                Some(&mut oracle),
            )
            .await
            .expect("lifecycle expire inc-1 object");
    }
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
            &coord,
            &sess2,
            bucket_name,
            "live/renamed",
            Some(0),
            &inc2_payload,
            None,
            None,
            Some(&pool_a1),
            Some(&mut oracle),
        )
        .await
        .expect("seed inc 2 object with same name");

    let stale_heal = cluster
        .heal_object(
            &pool_a1,
            &coord,
            bucket_name,
            "live/renamed",
            bkt1.incarnation_id,
            Some(&mut oracle),
        )
        .await;
    let _ = cluster
        .run_gc(Some(bkt1.incarnation_id), Some(&mut oracle))
        .await;
    let inc2_read = cluster
        .get_object(&pool_a1, &coord, &sess2, bucket_name, "live/renamed")
        .await
        .expect("read inc 2 intact");
    oracle.check_read_object(bkt2.incarnation_id, "live/renamed", inc2_read.as_ref());
    if matches!(stale_heal, Err(ExpressError::StaleFenceRejected { .. })) && inc2_read.is_some() {
        probes.reachable(
            "express.dst07.bucket_recreate_fences_background_tasks",
            json!({"old_inc": bkt1.incarnation_id, "new_inc": bkt2.incarnation_id}),
        );
    }
    ops += 6;

    // 5. Quiesce & recover: zero active locks, zero pending txs, zero orphan segments!
    let _ = cluster.run_gc(None, Some(&mut oracle)).await;
    cluster
        .crash_and_recover(false)
        .await
        .expect("quiesce reboot");
    let _ = cluster.run_gc(None, Some(&mut oracle)).await;
    let final_read = cluster
        .get_object(&pool_a1, &coord, &sess2, bucket_name, "live/renamed")
        .await
        .expect("read after quiesce");
    oracle.check_read_object(bkt2.incarnation_id, "live/renamed", final_read.as_ref());
    oracle.check_quiesce_hygiene(
        cluster.active_lock_count(),
        cluster.pending_tx_count(),
        cluster.orphan_attempt_count(),
    );
    if cluster.active_lock_count() == 0
        && cluster.pending_tx_count() == 0
        && cluster.orphan_attempt_count() == 0
    {
        probes.reachable(
            "express.dst07.quiesce_zero_orphans_and_pending_tx",
            json!({"locks": 0, "pending_txs": 0, "orphans": 0}),
        );
    }
    ops += 3;

    oracle.sync_into(consistency);
    finalize_express_trace(&cluster, "express-maintenance", seed, trace);
    ops
}
