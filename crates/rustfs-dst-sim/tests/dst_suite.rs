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

//! Integration test suite proving determinism and invariant preservation across
//! all RustFS DST scenarios
//! and official topologies (`4x4`, `3x2`, `4x2`). Gap scenarios are also run on
//! `1x1`, `1x4`, and `3x1`. Historical scenarios are not campaign-tested on those
//! topologies; several of them index a second node.

use rustfs_dst_sim::advanced::run_oracle_mutation_self_tests;
use rustfs_dst_sim::scenarios::{ScenarioKind, run_scenario};
use rustfs_dst_sim::topology::TopologyKind;

#[test]
fn all_scenarios_pass_across_4x4_3x2_and_4x2() {
    assert_eq!(ScenarioKind::ALL.len(), 98);
    assert_eq!(ScenarioKind::S3_EXPRESS.len(), 7);
    assert_eq!(ScenarioKind::GAPS.len(), 25);
    assert_eq!(ScenarioKind::GAPS_V2.len(), 12);
    assert_eq!(ScenarioKind::CORE.len(), 12);
    assert_eq!(ScenarioKind::ENTERPRISE.len(), 22);
    assert_eq!(ScenarioKind::SCANNER.len(), 15);
    assert_eq!(ScenarioKind::COMPOSITE.len(), 4);

    for topo in [
        TopologyKind::FourByFour,
        TopologyKind::ThreeByTwo,
        TopologyKind::FourByTwo,
    ] {
        for scenario in ScenarioKind::ALL {
            let report = run_scenario(scenario, topo, 2026);
            assert!(
                report.passed,
                "scenario {scenario} on {topo} failed: {:?}",
                report.violations
            );
            assert!(!report.trace_sha256.is_empty());
            if scenario == ScenarioKind::PoolExpansionGates {
                assert!(
                    report.model_trace.iter().any(|event| {
                        event
                            .get("admission_policy")
                            .and_then(|value| value.as_str())
                            == Some("uniform-stripe-width-and-ec-parity")
                            && event.get("hot_execution").and_then(|value| value.as_str())
                                == Some("direct-api-and-file-staged")
                            && event
                                .get("supports_1x1_expansion")
                                .and_then(|value| value.as_bool())
                                == Some(true)
                            && event
                                .get("rejects_mixed_stripe_width")
                                .and_then(|value| value.as_bool())
                                == Some(true)
                    }),
                    "pool expansion evidence missing authoritative uniform-W/M admission policy metadata"
                );
                for must_probe in [
                    "pool_expansion_gates.startup_matrix",
                    "pool_expansion_gates.rejection_matrix",
                    "pool_expansion_gates.direct_and_file_staged_hot_expand",
                    "pool_expansion_gates.persist_failure",
                    "pool_expansion_gates.crash_partial_commit_and_retry",
                    "pool_expansion_gates.generation_fencing",
                    "pool_expansion_gates.zero_conflicting_generation_writes",
                    "pool_expansion_gates.inherited_parity",
                    "pool_expansion_gates.identical_volumes_config_drift",
                    "pool_expansion_gates.rolling_and_full_restart",
                    "pool_expansion_gates.rebalance_safety",
                    "pool_expansion_gates.decommission_safety",
                    "pool_expansion_gates.rsi_bug15_superseded_null_delete_recovery",
                    "pool_expansion_gates.rsi_bug16_heterogeneous_three_pool_w16",
                    "pool_expansion_gates.rsi_bug17_standby_format_init_retryable_preflight",
                    "pool_expansion_gates.rsi_bug18_divergent_rollback_and_absence_delete_bucket",
                    "pool_expansion_gates.rsi_bug19_scanner_leader_hot_reload_rebind",
                    "pool_expansion_gates.rsi_bug21_watchdog_nonblocking_movement_gate",
                    "pool_expansion_gates.rsi_bug22_delete_recovery_runtime_and_delete_bucket",
                    "pool_expansion_gates.snsd-same-host.equal",
                    "pool_expansion_gates.snsd-new-host.equal",
                    "pool_expansion_gates.snmd-path.equal",
                    "pool_expansion_gates.snmd-url.equal",
                    "pool_expansion_gates.snmd-to-2x2.equal",
                    "pool_expansion_gates.3x2.equal",
                    "pool_expansion_gates.4x2.equal",
                    "pool_expansion_gates.4x4-to-4x8.equal",
                    "pool_expansion_gates.multiple-sets.equal",
                ] {
                    assert!(
                        report
                            .probes
                            .get(must_probe)
                            .is_some_and(|st| st.pass_count > 0 && st.fail_count == 0),
                        "pool expansion required probe {must_probe} was not hit cleanly"
                    );
                }
                assert!(
                    report.model_trace.iter().any(|event| {
                        event.get("pool_fingerprint").is_some()
                            && event["pools"].as_array().is_some_and(|pools| {
                                pools.iter().any(|pool| {
                                    pool["sets"].as_array().is_some_and(|sets| {
                                        sets.iter().any(|set| {
                                            set["durable"]
                                                .as_str()
                                                .is_some_and(|hash| hash.len() == 64)
                                                && set["network"].as_array().is_some_and(|events| {
                                                    events.iter().any(|rpc| {
                                                        rpc.get("method").is_some()
                                                            && rpc.get("seq").is_some()
                                                    })
                                                })
                                        })
                                    })
                                })
                            })
                    }),
                    "expansion determinism hash is missing exercised pool durable state and network traces"
                );
            }
        }
    }
}

#[test]
fn pool_expansion_rsi_regressions_bug15_through_bug19_are_deterministic() {
    let rsi_probes = [
        "pool_expansion_gates.rsi_bug15_superseded_null_delete_recovery",
        "pool_expansion_gates.rsi_bug16_heterogeneous_three_pool_w16",
        "pool_expansion_gates.rsi_bug17_standby_format_init_retryable_preflight",
        "pool_expansion_gates.rsi_bug18_divergent_rollback_and_absence_delete_bucket",
        "pool_expansion_gates.rsi_bug19_scanner_leader_hot_reload_rebind",
    ];
    for seed in [2026u64, 2027, 3412] {
        let first = run_scenario(
            ScenarioKind::PoolExpansionGates,
            TopologyKind::FourByFour,
            seed,
        );
        let second = run_scenario(
            ScenarioKind::PoolExpansionGates,
            TopologyKind::FourByFour,
            seed,
        );
        assert!(
            first.passed,
            "PoolExpansionGates seed={seed} failed: {:?}",
            first.violations
        );
        assert_eq!(
            first, second,
            "non-determinism detected in PoolExpansionGates RSI regressions seed={seed}"
        );
        for probe in rsi_probes {
            assert!(
                first
                    .probes
                    .get(probe)
                    .is_some_and(|st| st.pass_count > 0 && st.fail_count == 0),
                "RSI regression probe {probe} not hit cleanly on seed={seed}"
            );
        }
        for bug_num in 15u64..=19 {
            assert!(
                first
                    .model_trace
                    .iter()
                    .any(|ev| ev.get("rsi_bug").and_then(|v| v.as_u64()) == Some(bug_num)),
                "missing model_trace evidence for RSI bug #{bug_num} on seed={seed}"
            );
        }
    }
}

#[test]
fn pool_expansion_rsi_bug21_watchdog_nonblocking_movement_gate_is_deterministic() {
    let probe = "pool_expansion_gates.rsi_bug21_watchdog_nonblocking_movement_gate";
    for seed in [2026u64, 2027, 3412] {
        let first = run_scenario(
            ScenarioKind::PoolExpansionGates,
            TopologyKind::FourByFour,
            seed,
        );
        let second = run_scenario(
            ScenarioKind::PoolExpansionGates,
            TopologyKind::FourByFour,
            seed,
        );
        assert!(
            first.passed,
            "PoolExpansionGates seed={seed} failed: {:?}",
            first.violations
        );
        assert_eq!(
            first, second,
            "non-determinism detected in PoolExpansionGates Bug #21 regression seed={seed}"
        );
        assert!(
            first
                .probes
                .get(probe)
                .is_some_and(|st| st.pass_count > 0 && st.fail_count == 0),
            "RSI regression probe {probe} not hit cleanly on seed={seed}"
        );
        assert!(
            first.model_trace.iter().any(|ev| {
                ev.get("rsi_bug").and_then(|v| v.as_u64()) == Some(21)
                    && ev
                        .get("idle_busy_noop_without_starvation")
                        .and_then(|v| v.as_bool())
                        == Some(true)
                    && ev
                        .get("active_decommission_retryable_deferral")
                        .and_then(|v| v.as_bool())
                        == Some(true)
                    && ev
                        .get("recovery_admitted_after_lease_release")
                        .and_then(|v| v.as_bool())
                        == Some(true)
            }),
            "missing model_trace evidence for RSI bug #21 on seed={seed}"
        );
    }
}

#[test]
fn pool_expansion_rsi_bug22_delete_recovery_runtime_and_delete_bucket_is_deterministic() {
    let probe = "pool_expansion_gates.rsi_bug22_delete_recovery_runtime_and_delete_bucket";
    for seed in [2026u64, 2027, 3412] {
        let first = run_scenario(
            ScenarioKind::PoolExpansionGates,
            TopologyKind::FourByFour,
            seed,
        );
        let second = run_scenario(
            ScenarioKind::PoolExpansionGates,
            TopologyKind::FourByFour,
            seed,
        );
        assert!(
            first.passed,
            "PoolExpansionGates seed={seed} failed: {:?}",
            first.violations
        );
        assert_eq!(
            first, second,
            "non-determinism detected in PoolExpansionGates Bug #22 regression seed={seed}"
        );
        assert!(
            first
                .probes
                .get(probe)
                .is_some_and(|st| st.pass_count > 0 && st.fail_count == 0),
            "RSI regression probe {probe} not hit cleanly on seed={seed}"
        );
        assert!(
            first.model_trace.iter().any(|ev| {
                ev.get("rsi_bug").and_then(|v| v.as_u64()) == Some(22)
                    && ev["bug22a_bucket_not_found_dropped"]["pending_keys"].as_u64() == Some(0)
                    && ev["bug22a_bucket_not_found_dropped"]["failed_spins"].as_u64() == Some(0)
                    && ev["bug22b_remote_peer_return_wakeup"]["woken_on_affected_set"].as_u64()
                        == Some(1)
                    && ev["bug22b_remote_peer_return_wakeup"]["wake_latency_ms"].as_u64() == Some(0)
                    && ev["bug22c_delete_bucket_recovery_settlement"]["immediate_delete_http_status"]
                        .as_u64()
                        == Some(200)
                    && ev["bug22c_delete_bucket_recovery_settlement"]
                        ["raw_residue_preserved_http_status"]
                        .as_u64()
                        == Some(409)
                    && ev["bug22d_multi_receipt_adopt_commit"]
                        ["witness_only_conflict_classified_without_loop"]
                        .as_bool()
                        == Some(true)
            }),
            "missing model_trace evidence for RSI bug #22 on seed={seed}"
        );
    }
}

#[test]
fn if_match_recovers_after_transient_contention_in_nightly_seeds() {
    for (topology, seed) in [
        (TopologyKind::FourByFour, 3584),
        (TopologyKind::FourByFour, 3961),
        (TopologyKind::ThreeByTwo, 3568),
        (TopologyKind::ThreeByTwo, 3611),
        (TopologyKind::ThreeByTwo, 3994),
        (TopologyKind::FourByTwo, 3584),
    ] {
        let report = run_scenario(ScenarioKind::ErasureQuorum, topology, seed);
        assert!(
            report.passed,
            "{topology} seed={seed}: {:?}",
            report.violations
        );
        let retry = &report.probes["ecstore.if_match_retried_after_lock_contention"];
        assert_eq!(retry.pass_count, 1, "{topology} seed={seed}");
    }
}

#[test]
fn if_none_match_recovers_after_transient_contention_in_nightly_seeds() {
    for (topology, seed) in [
        (TopologyKind::ThreeByTwo, 3141),
        (TopologyKind::ThreeByTwo, 4069),
    ] {
        let report = run_scenario(ScenarioKind::ErasureQuorum, topology, seed);
        assert!(
            report.passed,
            "{topology} seed={seed}: {:?}",
            report.violations
        );
        let retry = &report.probes["ecstore.if_none_match_retried_after_lock_contention"];
        assert_eq!(retry.pass_count, 1, "{topology} seed={seed}");
        let rejected = &report.probes["invariant.if_none_match_rejects_after_success"];
        assert_eq!(rejected.pass_count, 1, "{topology} seed={seed}");
        assert_eq!(rejected.fail_count, 0, "{topology} seed={seed}");
    }
}

#[test]
fn gap_scenarios_pass_on_1x1_1x4_and_3x1() {
    for topo in [
        TopologyKind::OneByOne,
        TopologyKind::OneByFour,
        TopologyKind::ThreeByOne,
    ] {
        for scenario in ScenarioKind::GAPS {
            let report = run_scenario(scenario, topo, 2026);
            assert!(
                report.passed,
                "gap scenario {scenario} on {topo} failed: {:?}",
                report.violations
            );
        }
    }
}

#[test]
fn peer_dns_bootstrap_checks_warmup_timeout_expiry_and_quiet_recovery() {
    let report = run_scenario(
        ScenarioKind::PeerDnsBootstrap,
        TopologyKind::ThreeByTwo,
        9811,
    );
    assert!(report.passed, "{:?}", report.violations);
    for (name, count) in [
        ("bootstrap_peer", 1),
        ("bootstrap_timeout", 1),
        ("before_expiry", 2),
        ("expired_peer", 2),
        ("quiet_recovery", 2),
        ("removed_peer", 2),
        ("public_client", 2),
        ("console_peer", 2),
        ("progress", 2),
    ] {
        let probe = &report.probes[&format!("peer_dns.{name}")];
        assert_eq!(probe.pass_count, count, "{name}");
        assert_eq!(probe.fail_count, 0, "{name}");
    }
}

#[tokio::test]
async fn rolling_restart_preserves_reads_after_peer_readmission() {
    use rustfs_dst_sim::ecstore::{PutConditions, SimCluster, StoreError};

    let topology = TopologyKind::ThreeByOne.spec();
    let cluster = SimCluster::new(topology, 3467);
    let bucket = "restart";
    let key = "acknowledged-object";
    let payload = b"acknowledged before restart";
    cluster
        .put_object("n1", bucket, key, payload, PutConditions::default())
        .await
        .expect("seed the erasure set before restarting members");

    cluster.crash_node("n1");
    // Model a survivor still dialing the previous address after n1 starts again.
    cluster.network.partition_one_way("n3", "n1");
    cluster.restart_node("n1");
    assert!(!cluster.network.is_node_down("n1"));
    assert_eq!(
        cluster.get_object("n1", bucket, key).await.unwrap().payload,
        payload,
        "the restarted member can already read using n2"
    );
    assert_eq!(
        cluster.get_object("n3", bucket, key).await.unwrap().payload,
        payload,
        "n2 still carries reads for the survivor that has not re-admitted n1"
    );

    // A rollout advancing on liveness or local read quorum stops n2 too soon.
    cluster.crash_node("n2");
    assert!(matches!(
        cluster.get_object("n3", bucket, key).await,
        Err(StoreError::ReadQuorumNotMet {
            healthy: 1,
            required: 2,
        })
    ));
    cluster.restart_node("n2");

    cluster.network.heal_all();
    cluster.crash_node("n2");
    assert_eq!(
        cluster.get_object("n3", bucket, key).await.unwrap().payload,
        payload,
        "the same next restart preserves the acknowledged bytes after peer readmission"
    );
}

#[tokio::test]
async fn single_disk_range_reads_follow_overwrite_across_restart() {
    use rustfs_dst_sim::ecstore::{PutConditions, SimCluster, StoreError};

    // Model the data contract for rustfs/rustfs#10059. The in-memory disk only
    // models readability and durability, so there is no allocator timing assertion.
    const MIB: usize = 1024 * 1024;
    let cluster = SimCluster::new(TopologyKind::OneByOne.spec(), 10_059);
    let bucket = "range-reads";
    let key = "analytical-object";
    let original_len = 4 * MIB;
    let replacement_len = 3 * MIB;

    for (length, generation) in [(original_len, 1), (replacement_len, 2)] {
        let payload: Vec<u8> = (0..length)
            .map(|offset| (offset % 251 + offset / MIB + generation) as u8)
            .collect();
        cluster
            .put_object("n1", bucket, key, &payload, PutConditions::default())
            .await
            .expect("commit the object before issuing range reads");
        if generation == 2 {
            cluster.crash_node("n1");
            cluster.restart_node("n1");
        }

        let first_range = MIB - 7..2 * MIB + 9;
        for range in [first_range.clone(), 2 * MIB - 11..2 * MIB + 13, first_range] {
            let got = cluster
                .get_object_range("n1", bucket, key, range.start, range.end)
                .await
                .expect("committed partial read");
            assert_eq!(got.status, 206);
            assert_eq!(got.total_len, length);
            assert!(
                got.body == payload[range.clone()],
                "generation {generation}, range {range:?}"
            );
        }
    }

    assert!(matches!(
        cluster.get_object_range("n1", bucket, key, replacement_len + 1, original_len).await,
        Err(StoreError::InvalidRange { len, .. }) if len == replacement_len
    ));
}

#[test]
fn turmoil_tcp_scenario_follows_topology_node_count() {
    let one_by_one = run_scenario(ScenarioKind::TurmoilTcpCluster, TopologyKind::OneByOne, 7);
    let one_by_four = run_scenario(ScenarioKind::TurmoilTcpCluster, TopologyKind::OneByFour, 7);
    let four = run_scenario(ScenarioKind::TurmoilTcpCluster, TopologyKind::FourByFour, 7);
    let three = run_scenario(ScenarioKind::TurmoilTcpCluster, TopologyKind::ThreeByTwo, 7);
    assert!(
        one_by_one.passed,
        "1x1 turmoil failed: {:?}",
        one_by_one.violations
    );
    assert!(
        one_by_four.passed,
        "1x4 turmoil failed: {:?}",
        one_by_four.violations
    );
    assert!(four.passed, "4-node turmoil failed: {:?}", four.violations);
    assert!(
        three.passed,
        "3-node turmoil failed: {:?}",
        three.violations
    );
    assert!(
        !four.probes.is_empty(),
        "turmoil scenario must export CodeProbe coverage metrics"
    );
    assert_ne!(
        one_by_one.trace_sha256, one_by_four.trace_sha256,
        "1x1 and 1x4 turmoil traces collided"
    );
    assert_ne!(
        four.trace_sha256, three.trace_sha256,
        "3x2 turmoil reused the 4-node trace"
    );
}

#[test]
fn oracle_mutation_self_tests_all_pass() {
    let results = run_oracle_mutation_self_tests();
    assert!(results.len() >= 7);
    for r in results {
        assert!(r.passed, "self-test {} failed: {}", r.name, r.detail);
    }
}

#[test]
fn pr17_advanced_scenarios_pass_deterministically_with_seed_diversity_across_topologies() {
    for topo in [
        TopologyKind::OneByOne,
        TopologyKind::OneByFour,
        TopologyKind::ThreeByTwo,
        TopologyKind::FourByTwo,
        TopologyKind::FourByFour,
    ] {
        for scenario in [
            ScenarioKind::ConcurrentLinearizability,
            ScenarioKind::FsCrashMatrix,
            ScenarioKind::GrayFailureFencing,
            ScenarioKind::S3VersioningConsistency,
        ] {
            let a1 = run_scenario(scenario, topo, 2026);
            let a2 = run_scenario(scenario, topo, 2026);
            let b = run_scenario(scenario, topo, 2027);
            assert!(
                a1.passed,
                "{scenario} on {topo} seed=2026 failed: {:?}",
                a1.violations
            );
            assert_eq!(a1, a2, "non-determinism in {scenario} on {topo}");
            assert!(
                b.passed,
                "{scenario} on {topo} seed=2027 failed: {:?}",
                b.violations
            );
            assert_ne!(
                a1.trace_sha256, b.trace_sha256,
                "{scenario} on {topo} produced identical trace across distinct seeds"
            );
        }
    }
}

#[test]
fn identical_seeds_produce_identical_passing_reports() {
    for scenario in ScenarioKind::ALL {
        let a = run_scenario(scenario, TopologyKind::FourByFour, 42_4242);
        let b = run_scenario(scenario, TopologyKind::FourByFour, 42_4242);
        assert!(a.passed, "{scenario} failed: {:?}", a.violations);
        assert_eq!(a, b, "non-determinism detected in scenario {scenario}!");
    }
}

#[test]
fn multi_seed_swizzle_clog_enterprise_and_scanner_chaos_hold_all_invariants() {
    for seed in 1..=15u64 {
        for topo in [TopologyKind::FourByFour, TopologyKind::ThreeByTwo] {
            let chaos = run_scenario(ScenarioKind::SwizzleClogChaos, topo, seed);
            assert!(
                chaos.passed,
                "SwizzleClogChaos failed on {topo} seed={seed}: {:?}",
                chaos.violations
            );
            for scenario in ScenarioKind::SCANNER {
                let rep = run_scenario(scenario, topo, seed);
                assert!(
                    rep.passed,
                    "scanner scenario {scenario} failed on {topo} seed={seed}: {:?}",
                    rep.violations
                );
            }
            for scenario in ScenarioKind::COMPOSITE {
                let rep = run_scenario(scenario, topo, seed);
                assert!(
                    rep.passed,
                    "composite scenario {scenario} failed on {topo} seed={seed}: {:?}",
                    rep.violations
                );
            }
        }
        for scenario in ScenarioKind::ENTERPRISE {
            let rep = run_scenario(scenario, TopologyKind::FourByFour, seed);
            assert!(
                rep.passed,
                "enterprise scenario {scenario} failed on 4x4 seed={seed}: {:?}",
                rep.violations
            );
        }
    }
}

#[test]
fn overwrite_recovery_fencing_verifies_all_pr9892_probes_deterministically() {
    let required = [
        "overwrite.abort_receipt_recovers_committed_predecessor",
        "overwrite.unwitnessed_clock_skew_never_destroys_v2",
        "overwrite.consecutive_failures_never_resurrect_sub_wq_v3",
        "overwrite.delayed_undo_cannot_clobber_newer_put_or_tags",
        "overwrite.mixed_version_and_incarnation_fenced",
        "overwrite.mid_rollback_fence_loss_stops_and_invalidates_cache",
        "ec2.split_2_2_slowtail_waits_for_fourth_reply",
        "tagging.versioned_get_preserves_tag_count_after_restart",
    ];
    for topo in [TopologyKind::ThreeByTwo, TopologyKind::FourByFour] {
        for seed in 1..=5u64 {
            let first = run_scenario(ScenarioKind::OverwriteRecoveryFencing, topo, seed);
            let second = run_scenario(ScenarioKind::OverwriteRecoveryFencing, topo, seed);
            assert!(
                first.passed,
                "OverwriteRecoveryFencing failed on {topo} seed={seed}: {:?}",
                first.violations
            );
            assert_eq!(
                first, second,
                "non-determinism in OverwriteRecoveryFencing ({topo} seed={seed})"
            );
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

#[test]
fn bulk_delete_windowed_io_verifies_all_pr9707_pr9893_pr9892_probes_deterministically() {
    let required = [
        "bulk_delete.lazy_windows_release_early_for_overlapping_puts",
        "bulk_delete.linux_unicode_upper_xldir_split_and_overlaps_grouped",
        "bulk_delete.hotkey_and_alias_coalescing_dedup_cache_inv",
        "bulk_delete.per_row_preconditions_and_degraded_worm_access_denied",
        "bulk_delete.shared_per_set_io_budget_16_reads_32_journals",
        "bulk_delete.s3c1307_deadline_suspended_null_and_post_restart_inventory",
    ];
    for topo in [TopologyKind::FourByFour, TopologyKind::ThreeByTwo] {
        for seed in 1..=5u64 {
            let first = run_scenario(ScenarioKind::BulkDeleteWindowedIoAndCoalescing, topo, seed);
            let second = run_scenario(ScenarioKind::BulkDeleteWindowedIoAndCoalescing, topo, seed);
            assert!(
                first.passed,
                "BulkDeleteWindowedIoAndCoalescing failed on {topo} seed={seed}: {:?}",
                first.violations
            );
            assert_eq!(
                first, second,
                "non-determinism in BulkDeleteWindowedIoAndCoalescing ({topo} seed={seed})"
            );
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

#[test]
fn bucket_replication_cancelled_delete_admission_probe_passes() {
    for topo in [TopologyKind::FourByFour, TopologyKind::ThreeByTwo] {
        let report = run_scenario(ScenarioKind::BucketReplication, topo, 2026);
        assert!(
            report.passed,
            "BucketReplication failed on {topo}: {:?}",
            report.violations
        );
        let probe = report
            .probes
            .get("bucket_replication.cancelled_delete_admission_remains_retryable")
            .expect("missing cancelled delete admission probe");
        assert_eq!(probe.pass_count, 1);
        assert_eq!(probe.fail_count, 0);
    }
}

#[test]
fn reliability_gate_scenarios_pass_deterministically_with_required_probes() {
    let cases: &[(ScenarioKind, &[&str])] = &[
        (
            ScenarioKind::CancelSafety,
            &[
                "cancel_safety.put.drop_guard_fired",
                "cancel_safety.put.zero_orphaned_locks",
                "cancel_safety.put.zero_torn_meta_or_data",
                "cancel_safety.put.old_or_new_exact",
                "cancel_safety.put.subsequent_op_succeeds",
                "cancel_safety.put.swept_to_completion",
                "cancel_safety.lock_acquire.zero_orphaned_locks",
                "cancel_safety.lock_renew.fence_monotonic",
                "cancel_safety.lock_renew.zero_orphaned_locks",
                "cancel_safety.lock_renew.post_cancel_fence_monotonic",
                "cancel_safety.lock.swept_to_completion",
                "cancel_safety.mpu.zero_orphaned_locks",
                "cancel_safety.mpu.zero_leaked_parts",
                "cancel_safety.mpu.zero_torn_meta_or_data",
                "cancel_safety.mpu.old_or_new_exact",
                "cancel_safety.mpu.subsequent_op_succeeds",
                "cancel_safety.mpu.swept_to_completion",
                "cancel_safety.heal.zero_orphaned_locks",
                "cancel_safety.heal.object_intact_after_cancel",
                "cancel_safety.heal.zero_torn_after_retry",
                "cancel_safety.heal.subsequent_op_succeeds",
                "cancel_safety.heal.swept_to_completion",
            ],
        ),
        (
            ScenarioKind::RefinementOracle,
            &[
                "refinement_oracle.all_commands_refined",
                "refinement_oracle.shrinker_minimizes_synthetic_bug",
            ],
        ),
        (
            ScenarioKind::UpgradeScannerUsageDeadlock,
            &[
                "backlog3489.negative_control_reproduces_deadlock",
                "backlog3489.full_rebuild_clears_per_bucket_cache_and_converges",
                "backlog3489.direct_upgrade_auto_migrates_without_deadlock",
                "backlog3489.object_manifests_byte_identical_after_recovery",
            ],
        ),
        (
            ScenarioKind::MultipoolReplLockReentry,
            &[
                "backlog3485.negative_control_reproduces_503_deadlock",
                "backlog3485.same_domain_reuses_held_write_lock_no_503",
                "backlog3485.cross_domain_and_direct_acquire_cleanly",
                "backlog3485.stale_fence_writeback_cannot_clobber_newer_version",
                "backlog3485.end_to_end_target_recovery_and_reads_pass",
            ],
        ),
        (
            ScenarioKind::ReplReadProxyDeleteMarker,
            &[
                "backlog3478.negative_control_reproduces_stale_proxy_200",
                "backlog3478.proxy_respects_local_delete_marker_404_before_and_after_restart",
                "backlog3478.versioned_delete_marker_returns_405",
                "backlog3478.historical_versions_and_truly_missing_proxy_still_work",
                "backlog3478.post_replication_convergence_404",
            ],
        ),
        (
            ScenarioKind::RebalanceMpuIncarnation,
            &[
                "backlog3476.negative_control_reproduces_missing_sidecar_failure",
                "backlog3476.legacy_bucket_rebalances_without_prior_tag_write",
                "backlog3476.bucket_recreate_gets_distinct_incarnation",
                "backlog3475.negative_control_reproduces_false_nosuchupload",
                "backlog3475.list_parts_visible_across_both_pools_during_active_rebalance",
                "backlog3475.list_parts_and_complete_survive_owner_restart",
            ],
        ),
    ];

    for topo in [TopologyKind::FourByFour, TopologyKind::ThreeByTwo] {
        for &(scenario, probes) in cases {
            let first = run_scenario(scenario, topo, 2026);
            let second = run_scenario(scenario, topo, 2026);
            assert!(
                first.passed,
                "{scenario} failed on {topo}: {:?}",
                first.violations
            );
            assert_eq!(first, second, "non-determinism in {scenario} ({topo})");
            for &probe_id in probes {
                let st = first
                    .probes
                    .get(probe_id)
                    .unwrap_or_else(|| panic!("missing probe {probe_id} in {scenario}"));
                assert!(st.pass_count > 0, "{probe_id} was not hit in {scenario}");
                assert_eq!(st.fail_count, 0, "{probe_id} had failures in {scenario}");
            }
        }
    }
}

#[test]
fn delete_legacy_ambiguous_verifies_issue_9669_probes_deterministically() {
    let required = [
        "delete_legacy_ambiguous.txa_receipts_and_txb_backup_preserved",
        "delete_legacy_ambiguous.exact_recovery_surfaces_legacy_ambiguous_and_stops_requeue",
        "delete_legacy_ambiguous.keyed_heal_storage_repair_op_emitted_and_deduplicated",
        "delete_legacy_ambiguous.mrf_parked_rejects_risk_acceptance_and_stops_redispatch",
        "delete_legacy_ambiguous.restart_reinspect_and_post_resolution_recheck_converge",
        "delete_legacy_ambiguous.mutants_unparked_loop_and_backup_loss_rejected",
    ];
    let mut traces = std::collections::BTreeSet::new();
    for topo in [
        TopologyKind::FourByFour,
        TopologyKind::ThreeByTwo,
        TopologyKind::FourByTwo,
    ] {
        for seed in 1..=5u64 {
            let first = run_scenario(ScenarioKind::DeleteLegacyAmbiguous, topo, seed);
            let second = run_scenario(ScenarioKind::DeleteLegacyAmbiguous, topo, seed);
            assert!(
                first.passed,
                "DeleteLegacyAmbiguous failed on {topo} seed={seed}: {:?}",
                first.violations
            );
            assert_eq!(
                first, second,
                "non-determinism in DeleteLegacyAmbiguous ({topo} seed={seed})"
            );
            if seed == 1 {
                traces.insert(first.trace_sha256.clone());
            }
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
    assert_eq!(
        traces.len(),
        3,
        "each topology must drive a distinct cluster execution trace"
    );
}

#[test]
fn scanner_continuous_write_observation_verifies_issue_10641_probes_deterministically() {
    let required = [
        "scanner_continuous_write.phase1_initial_certified_baseline",
        "scanner_continuous_write.phase2_post_eof_root_mutation_downgrades_to_observation",
        "scanner_continuous_write.phase2_multi_quantum_handoff_and_debt_state_machine",
        "scanner_continuous_write.phase2_compacted_child_isolates_without_hard_abort",
        "scanner_continuous_write.phase2_multisource_snapshot_advances_monotonically",
        "scanner_continuous_write.phase3_quiescent_recertification_and_restart_converge",
        "scanner_continuous_write.mutants_detected_and_rejected",
    ];
    let mut traces = std::collections::BTreeSet::new();
    for topo in [
        TopologyKind::FourByFour,
        TopologyKind::ThreeByTwo,
        TopologyKind::FourByTwo,
    ] {
        for seed in [10_641u64, 2026] {
            let first = run_scenario(ScenarioKind::ScannerContinuousWriteObservation, topo, seed);
            let second = run_scenario(ScenarioKind::ScannerContinuousWriteObservation, topo, seed);
            assert!(
                first.passed,
                "ScannerContinuousWriteObservation failed on {topo} seed={seed}: {:?}",
                first.violations
            );
            assert_eq!(
                first, second,
                "non-determinism in ScannerContinuousWriteObservation ({topo} seed={seed})"
            );
            if seed == 10_641 {
                traces.insert(first.trace_sha256.clone());
            }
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
    assert_eq!(
        traces.len(),
        3,
        "each topology must drive a distinct cluster execution trace"
    );
}

#[test]
fn mrf_startup_checkpoint_retry_verifies_issue_10949_probes_deterministically() {
    let required = [
        "mrf_startup_checkpoint_retry.startup_fault_fails_closed",
        "mrf_startup_checkpoint_retry.backoff_recovers_without_restart",
        "mrf_startup_checkpoint_retry.physical_shards_converge_to_full_parity",
        "mrf_startup_checkpoint_retry.legacy_journal_fails_closed_and_recovers",
        "mrf_startup_checkpoint_retry.permanent_corruption_retained_untouched",
        "mrf_startup_checkpoint_retry.mutants_10949_and_legacy_swallow_rejected",
    ];
    let mut traces = std::collections::BTreeSet::new();
    for topo in [
        TopologyKind::FourByFour,
        TopologyKind::ThreeByTwo,
        TopologyKind::FourByTwo,
    ] {
        for seed in 1..=5u64 {
            let first = run_scenario(ScenarioKind::MrfStartupCheckpointRetry, topo, seed);
            let second = run_scenario(ScenarioKind::MrfStartupCheckpointRetry, topo, seed);
            assert!(
                first.passed,
                "MrfStartupCheckpointRetry failed on {topo} seed={seed}: {:?}",
                first.violations
            );
            assert_eq!(
                first, second,
                "non-determinism in MrfStartupCheckpointRetry ({topo} seed={seed})"
            );
            if seed == 1 {
                traces.insert(first.trace_sha256.clone());
            }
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
    assert_eq!(
        traces.len(),
        3,
        "each topology must drive a distinct cluster execution trace"
    );
}

#[test]
fn degraded_empty_list_parts_verifies_issue_10678_probes_deterministically() {
    let required = [
        "degraded_empty_list_parts.xl_meta_quorum_enforced",
        "degraded_empty_list_parts.degraded_empty_and_part_lifecycle",
        "degraded_empty_list_parts.all_online_reduced_vs_strict",
        "degraded_empty_list_parts.ambiguous_artifacts_and_trailing_slash_fail_closed",
        "degraded_empty_list_parts.minority_attempts_and_error_reduction_fail_closed",
        "degraded_empty_list_parts.subquorum_crash_fails_closed",
        "degraded_empty_list_parts.partition_crash_reboot_and_negative_controls",
        "ecstore.list_parts_quorum_absence_proven",
        "ecstore.list_parts_fail_closed_rejected",
    ];
    let mut traces = std::collections::BTreeSet::new();
    for topo in [
        TopologyKind::FourByFour,
        TopologyKind::ThreeByTwo,
        TopologyKind::FourByTwo,
    ] {
        for seed in [10678u64, 2026] {
            let first = run_scenario(ScenarioKind::DegradedEmptyListParts, topo, seed);
            let second = run_scenario(ScenarioKind::DegradedEmptyListParts, topo, seed);
            assert!(
                first.passed,
                "DegradedEmptyListParts failed on {topo} seed={seed}: {:?}",
                first.violations
            );
            assert_eq!(
                first, second,
                "non-determinism in DegradedEmptyListParts ({topo} seed={seed})"
            );
            if seed == 2026 {
                traces.insert(first.trace_sha256.clone());
            }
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
    assert_eq!(
        traces.len(),
        3,
        "each topology must drive a distinct cluster execution trace"
    );
}

#[test]
fn scanner_continuous_write_usage_convergence_verifies_issue_10810_probes_deterministically() {
    let required = [
        "continuous_usage.cycle1_initial_partial_before_full_eof",
        "continuous_usage.dirty_sweep_publishes_observed_only_never_certified",
        "continuous_usage.transient_metadata_timeout_retries_with_progressive_backoff",
        "continuous_usage.leader_handoff_quorum_load_skips_crashed_node_and_fences_epoch_under_clock_skew",
        "continuous_usage.post_baseline_dirty_sweep_retains_carried_baseline_alongside_newer_observed_usage",
        "continuous_usage.bucket_recreate_new_incarnation_fences_old_and_restarts_unknown_until_quiet_certify",
    ];
    let mut traces = std::collections::BTreeSet::new();
    for topo in [
        TopologyKind::FourByFour,
        TopologyKind::ThreeByTwo,
        TopologyKind::FourByTwo,
    ] {
        for seed in 1..=5u64 {
            let first = run_scenario(
                ScenarioKind::ScannerContinuousWriteUsageConvergence,
                topo,
                seed,
            );
            let second = run_scenario(
                ScenarioKind::ScannerContinuousWriteUsageConvergence,
                topo,
                seed,
            );
            assert!(
                first.passed,
                "ScannerContinuousWriteUsageConvergence failed on {topo} seed={seed}: {:?}",
                first.violations
            );
            assert_eq!(
                first, second,
                "non-determinism in ScannerContinuousWriteUsageConvergence ({topo} seed={seed})"
            );
            if seed == 1 {
                traces.insert(first.trace_sha256.clone());
            }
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
    assert_eq!(
        traces.len(),
        3,
        "each topology must drive a distinct cluster execution trace"
    );
}

#[test]
fn scanner_hdd_issue_10746_scenarios_pass_deterministically_across_topologies() {
    use rustfs_dst_sim::scanner_hdd::{
        SCENARIO_1_ALWAYS_PROBES, SCENARIO_1_REACHABLE_PROBES, SCENARIO_2_ALWAYS_PROBES,
        SCENARIO_2_REACHABLE_PROBES,
    };

    let topologies = [
        TopologyKind::OneByOne,
        TopologyKind::OneByFour,
        TopologyKind::ThreeByOne,
        TopologyKind::ThreeByTwo,
        TopologyKind::FourByTwo,
        TopologyKind::FourByFour,
    ];

    for (scenario, always_probes, reachable_probes) in [
        (
            ScenarioKind::ScannerPagedCacheSlowHddBackup,
            SCENARIO_1_ALWAYS_PROBES.as_slice(),
            SCENARIO_1_REACHABLE_PROBES.as_slice(),
        ),
        (
            ScenarioKind::ScannerOrphanPayloadMissingXlmeta,
            SCENARIO_2_ALWAYS_PROBES.as_slice(),
            SCENARIO_2_REACHABLE_PROBES.as_slice(),
        ),
    ] {
        let mut distinct_traces = std::collections::BTreeSet::new();
        for topo in topologies {
            for seed in [10_746u64, 2026] {
                let first = run_scenario(scenario, topo, seed);
                let second = run_scenario(scenario, topo, seed);
                assert!(
                    first.passed,
                    "{scenario} failed on {topo} seed={seed}: {:?}",
                    first.violations
                );
                assert_eq!(
                    first, second,
                    "non-determinism in {scenario} ({topo} seed={seed})"
                );
                if seed == 10_746 {
                    distinct_traces.insert(first.trace_sha256.clone());
                }
                for probe_id in always_probes.iter().chain(reachable_probes.iter()) {
                    let stats = first
                        .probes
                        .get(*probe_id)
                        .unwrap_or_else(|| panic!("missing probe {probe_id} in {scenario}"));
                    assert!(stats.pass_count > 0, "{probe_id} was not hit in {scenario}");
                    assert_eq!(stats.fail_count, 0, "{probe_id} had failures in {scenario}");
                }
            }
        }
        assert!(
            distinct_traces.len() >= 4,
            "expected topology-distinct execution traces for {scenario}"
        );
    }
}

#[test]
fn list_objects_v1_marker_verifies_issue_10053_and_10256_probes_deterministically() {
    let required = [
        "list_v1.issue_10053_resumes_and_terminates_with_expected_prefixes",
        "list_v1.scan_cursor_advances_strictly_without_nesting_and_stays_bounded",
        "list_v1.all_delete_marker_prefix_omitted_across_cursor_pages",
        "list_v1.dash_delimiter_resumes_and_preserves_direct_keys",
        "list_v1.literal_cache_and_scan_shaped_keys_and_10256_scope_routing",
        "list_v1.cache_shaped_prefix_with_2000_delete_markers_no_false_positive",
        "list_v1.pending_prefix_preserves_dir_entry_and_clears_at_fallback_boundary",
        "list_v1.v1_passthrough_disabled_reproduces_exact_10053_rewrap_bug",
        "list_v1.sim_cluster_quorum_degraded_listing_and_subquorum_floor",
    ];
    let mut traces = std::collections::BTreeSet::new();
    for topo in [
        TopologyKind::OneByOne,
        TopologyKind::OneByFour,
        TopologyKind::ThreeByOne,
        TopologyKind::ThreeByTwo,
        TopologyKind::FourByTwo,
        TopologyKind::FourByFour,
    ] {
        for seed in [2026u64, 10053, 4242] {
            let first = run_scenario(ScenarioKind::ListObjectsV1Marker, topo, seed);
            let second = run_scenario(ScenarioKind::ListObjectsV1Marker, topo, seed);
            assert!(
                first.passed,
                "ListObjectsV1Marker on {topo} seed={seed} failed: {:?}",
                first.violations
            );
            assert_eq!(
                first, second,
                "non-determinism detected in ListObjectsV1Marker on {topo} seed={seed}"
            );
            if seed == 10053 {
                traces.insert(first.trace_sha256.clone());
            }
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
    assert_eq!(
        traces.len(),
        6,
        "each of 1x1, 1x4, 3x1, 3x2, 4x2, and 4x4 must produce a distinct execution trace"
    );
}

#[test]
fn fleet_capability_protocol_pr9973_and_10050_probes_are_deterministic() {
    use rustfs_dst_sim::gaps::fleet_capability::{
        FLEET_CAPABILITY_ALWAYS_PROBES, FLEET_CAPABILITY_REACHABLE_PROBES,
    };

    let mut traces = std::collections::BTreeSet::new();
    for topo in [
        TopologyKind::OneByOne,
        TopologyKind::OneByFour,
        TopologyKind::ThreeByOne,
        TopologyKind::ThreeByTwo,
        TopologyKind::FourByTwo,
        TopologyKind::FourByFour,
    ] {
        for seed in [1u64, 2026, 9973] {
            let first = run_scenario(ScenarioKind::FleetCapabilityProtocol, topo, seed);
            let second = run_scenario(ScenarioKind::FleetCapabilityProtocol, topo, seed);
            assert!(
                first.passed,
                "FleetCapabilityProtocol failed on {topo} seed={seed}: {:?}",
                first.violations
            );
            assert_eq!(
                first, second,
                "non-determinism in FleetCapabilityProtocol ({topo} seed={seed})"
            );
            if seed == 2026 {
                traces.insert(first.trace_sha256.clone());
            }
            for &probe_id in FLEET_CAPABILITY_ALWAYS_PROBES
                .iter()
                .chain(FLEET_CAPABILITY_REACHABLE_PROBES.iter())
            {
                let stats = first
                    .probes
                    .get(probe_id)
                    .unwrap_or_else(|| panic!("missing probe {probe_id}"));
                assert!(stats.pass_count > 0, "{probe_id} was not hit");
                assert_eq!(stats.fail_count, 0, "{probe_id} had failures");
            }
        }
    }
    assert_eq!(
        traces.len(),
        6,
        "each of 1x1, 1x4, 3x1, 3x2, 4x2, and 4x4 must drive a distinct cluster execution trace"
    );
}

#[test]
fn startup_transient_latch_recovery_verifies_all_seven_sibling_families_deterministically() {
    let required = [
        "startup_transient_latch_recovery.guarded_mrf_recovers_and_fences",
        "startup_transient_latch_recovery.root_heal_retries_and_recovers",
        "startup_transient_latch_recovery.replication_resync_and_force_delete_recover",
        "startup_transient_latch_recovery.scanner_dirty_journal_deferred_replay_recovers",
        "startup_transient_latch_recovery.scanner_cleanup_pending_enabled_and_disabled_recover",
        "startup_transient_latch_recovery.audit_and_kms_recover_and_yield_to_admin",
        "startup_transient_latch_recovery.pool_cutover_fence_fails_closed_and_recovers",
        "startup_transient_latch_recovery.negative_controls_catch_all_sibling_and_10990_defects",
        "startup_transient_latch_recovery.delayed_old_owner_mrf_cas_rejected",
        "startup_transient_latch_recovery.quorum_lock_already_locked_vs_transient_classified",
        "startup_transient_latch_recovery.cutover_fence_http_503_write_rejected",
    ];
    let mut traces_by_topo = std::collections::BTreeSet::new();
    for topo in [
        TopologyKind::OneByOne,
        TopologyKind::OneByFour,
        TopologyKind::ThreeByOne,
        TopologyKind::ThreeByTwo,
        TopologyKind::FourByTwo,
        TopologyKind::FourByFour,
    ] {
        let mut traces_by_seed = std::collections::BTreeSet::new();
        for seed in 1..=5u64 {
            let first = run_scenario(ScenarioKind::StartupTransientLatchRecovery, topo, seed);
            let second = run_scenario(ScenarioKind::StartupTransientLatchRecovery, topo, seed);
            assert!(
                first.passed,
                "StartupTransientLatchRecovery failed on {topo} seed={seed}: {:?}",
                first.violations
            );
            assert_eq!(
                first, second,
                "non-determinism in StartupTransientLatchRecovery ({topo} seed={seed})"
            );
            traces_by_seed.insert(first.trace_sha256.clone());
            if seed == 1 {
                traces_by_topo.insert(first.trace_sha256.clone());
            }
            for probe_id in required {
                let stats = first
                    .probes
                    .get(probe_id)
                    .unwrap_or_else(|| panic!("missing probe {probe_id}"));
                assert!(stats.pass_count > 0, "{probe_id} was not hit");
                assert_eq!(stats.fail_count, 0, "{probe_id} had failures");
            }
        }
        assert_eq!(
            traces_by_seed.len(),
            5,
            "each seed must drive a genuinely distinct execution trace on {topo}"
        );
    }
    assert_eq!(
        traces_by_topo.len(),
        6,
        "each of 1x1, 1x4, 3x1, 3x2, 4x2, and 4x4 must drive a distinct cluster execution trace"
    );
}

#[test]
fn peer_health_progress_exercises_quorum_boundaries_clock_and_controls_across_topologies() {
    use rustfs_dst_sim::peer_health::{PEER_HEALTH_ALWAYS_PROBES, PEER_HEALTH_REACHABLE_PROBES};

    assert!(ScenarioKind::GAPS.contains(&ScenarioKind::PeerHealthProgress));
    assert!(!ScenarioKind::CORE.contains(&ScenarioKind::PeerHealthProgress));

    let mut topology_traces = std::collections::BTreeSet::new();
    for topology in [
        TopologyKind::OneByOne,
        TopologyKind::OneByFour,
        TopologyKind::ThreeByOne,
        TopologyKind::ThreeByTwo,
        TopologyKind::FourByTwo,
        TopologyKind::FourByFour,
    ] {
        let mut seed_traces = std::collections::BTreeSet::new();
        for seed in [2026u64, 9857, 42, 77] {
            let first = run_scenario(ScenarioKind::PeerHealthProgress, topology, seed);
            let second = run_scenario(ScenarioKind::PeerHealthProgress, topology, seed);
            assert!(
                first.passed,
                "{topology} seed={seed}: {:?}",
                first.violations
            );
            assert_eq!(
                first, second,
                "non-determinism in PeerHealthProgress on {topology} seed={seed}"
            );
            seed_traces.insert(first.trace_sha256.clone());
            if seed == 2026 {
                topology_traces.insert(first.trace_sha256.clone());
            }
            for invariant in PEER_HEALTH_ALWAYS_PROBES
                .iter()
                .chain(PEER_HEALTH_REACHABLE_PROBES.iter())
            {
                let stats = first
                    .probes
                    .get(*invariant)
                    .unwrap_or_else(|| panic!("missing probe {invariant} on {topology}"));
                assert!(
                    stats.pass_count >= 1,
                    "{topology} seed={seed}: {invariant} was not hit"
                );
                assert_eq!(
                    stats.fail_count, 0,
                    "{topology} seed={seed}: {invariant} failed"
                );
            }
        }
        assert_eq!(
            seed_traces.len(),
            4,
            "multi-seed runs on {topology} must explore distinct schedules"
        );
    }
    assert_eq!(
        topology_traces.len(),
        6,
        "each topology must drive a distinct cluster execution trace"
    );
}

#[test]
fn encrypted_storage_and_oidc_cache_faults_are_exercised_deterministically() {
    let scenarios: &[(ScenarioKind, &[(&str, u64)])] = &[
        (
            ScenarioKind::OidcStsAuth,
            &[
                ("oidc.invalid_forged_expired_tokens_fail_closed", 1),
                ("oidc.jwks_cache_survives_idp_outage", 1),
                ("oidc.sim_clock_nbf_and_exp_boundaries_enforced", 1),
                ("oidc.jwks_rotation_accepts_new_rejects_retired", 1),
                ("oidc.revoked_subject_immediately_denied", 1),
                ("oidc.minimal_issuer_jwks_discovery_allows_assume_role", 1),
                ("oidc.jwks_verifiers_refresh_independently", 1),
                ("oidc.jwks_refresh_cooldown_enforced", 1),
                ("oidc.jwks_stale_cache_survives_outage", 1),
                ("oidc.jwks_verifiers_converge_after_outage", 1),
            ],
        ),
        (
            ScenarioKind::EncryptedObjectCommit,
            &[
                ("encrypted.commit_crash_is_old_or_new", 6),
                ("encrypted.ack_survives_reboot", 1),
                ("encrypted.body_without_envelope_stays_hidden", 1),
                ("encrypted.version_and_range_match_plaintext", 6),
                ("encrypted.cold_kms_failure_returns_no_plaintext", 6),
            ],
        ),
        (
            ScenarioKind::EncryptedLifecycleTransition,
            &[
                ("encrypted_ilm.crash_preserves_readable_version", 6),
                ("encrypted_ilm.cold_copy_matches_envelope", 6),
                ("encrypted_ilm.kms_outage_and_recovery", 1),
                ("encrypted_ilm.stale_transition_preserves_current", 1),
                ("encrypted_ilm.versioned_reads_after_rotation", 1),
                ("encrypted_ilm.failed_archive_keeps_hot", 1),
                ("encrypted_ilm.rotation_during_transition_recovers", 1),
                ("encrypted_ilm.mid_move_rotation_outage_exercised", 1),
                ("encrypted_ilm.superseded_publish_fenced", 1),
            ],
        ),
    ];

    for topo in [
        TopologyKind::OneByOne,
        TopologyKind::ThreeByTwo,
        TopologyKind::FourByTwo,
        TopologyKind::FourByFour,
    ] {
        for &(scenario, expected) in scenarios {
            let first = run_scenario(scenario, topo, 2026);
            let second = run_scenario(scenario, topo, 2026);
            assert!(first.passed, "{scenario} on {topo}: {:?}", first.violations);
            assert_eq!(first, second, "non-determinism in {scenario} on {topo}");
            for &(id, minimum_hits) in expected {
                let probe = first
                    .probes
                    .get(id)
                    .unwrap_or_else(|| panic!("{scenario} skipped {id}"));
                assert!(
                    probe.pass_count >= minimum_hits && probe.fail_count == 0,
                    "{scenario}: {id} had pass={} fail={} (expected >= {minimum_hits}, 0)",
                    probe.pass_count,
                    probe.fail_count
                );
            }
        }
    }
}

#[test]
fn s3_express_dst01_through_dst07_are_deterministic_and_topology_distinct() {
    for scenario in ScenarioKind::S3_EXPRESS {
        let mut topo_traces = std::collections::BTreeSet::new();
        for topo in [
            TopologyKind::FourByFour,
            TopologyKind::ThreeByTwo,
            TopologyKind::FourByTwo,
        ] {
            let r1 = run_scenario(scenario, topo, 2026);
            let r2 = run_scenario(scenario, topo, 2026);
            assert!(
                r1.passed,
                "S3 Express scenario {scenario} on {topo} failed: {:?}",
                r1.violations
            );
            assert_eq!(r1, r2, "non-determinism detected in {scenario} on {topo}");
            assert!(!r1.trace_sha256.is_empty());
            assert!(
                r1.model_trace.iter().any(|ev| {
                    ev.get("evidence_tier").and_then(|v| v.as_str())
                        == Some("express_simulation_model")
                        && ev
                            .get("production_ecstore_adapter_verified")
                            .and_then(|v| v.as_bool())
                            == Some(false)
                        && ev.get("topology").and_then(|v| v.as_str()) == Some(topo.spec().name)
                        && ev.get("seed").and_then(|v| v.as_u64()) == Some(2026)
                }),
                "missing express_simulation_model receipt for {scenario} on {topo}"
            );
            topo_traces.insert(r1.trace_sha256.clone());
        }
        assert_eq!(
            topo_traces.len(),
            3,
            "scenario {scenario} must produce distinct traces across 4x4, 3x2, and 4x2"
        );
    }
}

#[test]
fn s3_express_scenarios_pass_on_1x1_1x4_and_3x1_without_panicking() {
    for scenario in ScenarioKind::S3_EXPRESS {
        let mut single_and_ec1_traces = std::collections::BTreeSet::new();
        for topo in [
            TopologyKind::OneByOne,
            TopologyKind::OneByFour,
            TopologyKind::ThreeByOne,
        ] {
            let r1 = run_scenario(scenario, topo, 2026);
            let r2 = run_scenario(scenario, topo, 2026);
            assert!(
                r1.passed,
                "S3 Express scenario {scenario} on {topo} failed: {:?}",
                r1.violations
            );
            assert_eq!(r1, r2, "non-determinism detected in {scenario} on {topo}");
            assert!(
                r1.model_trace.iter().any(|ev| {
                    ev.get("evidence_tier").and_then(|v| v.as_str())
                        == Some("express_simulation_model")
                        && ev.get("topology").and_then(|v| v.as_str()) == Some(topo.spec().name)
                        && ev.get("seed").and_then(|v| v.as_u64()) == Some(2026)
                }),
                "missing express_simulation_model receipt for {scenario} on {topo}"
            );
            single_and_ec1_traces.insert(r1.trace_sha256);
        }
        assert_eq!(
            single_and_ec1_traces.len(),
            3,
            "scenario {scenario} must produce distinct traces across 1x1, 1x4, and 3x1"
        );
    }
}

#[test]
fn s3_express_distinct_seeds_produce_distinct_fault_schedules() {
    for scenario in ScenarioKind::S3_EXPRESS {
        let mut seed_traces = std::collections::BTreeSet::new();
        for seed in [1u64, 2, 3, 2026] {
            let r1 = run_scenario(scenario, TopologyKind::ThreeByTwo, seed);
            let r2 = run_scenario(scenario, TopologyKind::ThreeByTwo, seed);
            assert!(
                r1.passed,
                "S3 Express scenario {scenario} failed on seed={seed}: {:?}",
                r1.violations
            );
            assert_eq!(
                r1, r2,
                "non-determinism detected in {scenario} on seed={seed}"
            );
            seed_traces.insert(r1.trace_sha256);
        }
        assert_eq!(
            seed_traces.len(),
            4,
            "scenario {scenario} must produce distinct fault schedules & traces for distinct seeds"
        );
    }
}

#[test]
fn gaps_v2_and_scanner_bkp_pass_across_1x1_1x2_1x4_3x1_4x1_with_determinism_and_probes() {
    let cases: &[(ScenarioKind, &[&str])] = &[
        (
            ScenarioKind::StaleDiskCommitFence,
            &[
                "ecstore.stale_rename_never_reverts_acked_overwrite",
                "ecstore.plain_rename_negative_control_clobbers_newer_overwrite",
                "ecstore.stale_commit_fenced_at_rename_conditional",
            ],
        ),
        (
            ScenarioKind::QuotaV2ShardedReclaim,
            &[
                "quota_v2.idle_donor_reclaim_prevents_false_quota_exceeded",
                "quota_v2.xldir_distinct_upload_part_and_shrinking_suspended_copy_enforced",
            ],
        ),
        (
            ScenarioKind::Ec1StalePoolbinRejoin,
            &[
                "ec1.stale_poolbin_reconciles_before_second_drive_replacement",
                "startup.multi_drive_single_missing_drive_isolated_and_available",
            ],
        ),
        (
            ScenarioKind::ParityUpgradeOfflineWrite,
            &[
                "ecstore.parity_upgrade_survives_node_loss_after_offline_write",
                "ecstore.parity_upgrade_caps_at_half_drives_and_preserves_put_commit_floor",
            ],
        ),
        (
            ScenarioKind::DonorShardSwapIntegrity,
            &[
                "integrity.rs_syndrome_localizes_and_heals_forged_donor_shard_swap",
                "integrity.rs_syndrome_fails_closed_when_authentic_shards_at_or_below_k",
            ],
        ),
        (
            ScenarioKind::CrossPoolIfMatchMultipart,
            &["multipool.cross_pool_ifmatch_monotonic_generation_and_global_read"],
        ),
        (
            ScenarioKind::SlowLockPeerBackoffAndEpoch,
            &[
                "lock.slow_peer_backoff_prevents_timeout_storm_and_keeps_leader",
                "lock.cross_pool_6x2_nodelockservice_reclaims_orphan_write_locks_and_fences_zombies",
            ],
        ),
        (
            ScenarioKind::S3TablesRenameCrashRecovery,
            &[
                "s3_tables.rename_crash_self_heals_active_rename_id_no_503_wedge",
                "s3_tables.peer_metadata_converges_and_empty_bucket_deletable",
            ],
        ),
        (
            ScenarioKind::MixedVersionRollingUpgradeSim,
            &[
                "upgrade.mixed_version_rolling_upgrade_and_rollback_zero_get_503",
                "upgrade.v1_v2_wire_negotiation_succeeds_and_unnegotiated_control_fails",
                "upgrade.format_and_incarnation_readable_after_rollback",
            ],
        ),
        (
            ScenarioKind::CompressedRawMovementAndXlMeta16m,
            &[
                "datamovement.compressed_sse_raw_bytes_preserved_across_all_hops",
                "xlmeta.simdisk_over_16mib_version_chain_listable_and_committable",
            ],
        ),
        (
            ScenarioKind::NotifyRecreateAndTargetQuarantine,
            &[
                "notify.recreate_same_name_bucket_zero_ghost_events",
                "notify.unreachable_target_quarantined_without_poisoning_healthy_or_removal",
                "site_repl.permanently_down_peer_does_not_wedge_remove_all",
            ],
        ),
        (
            ScenarioKind::HttpHttpsProtocolSwitch,
            rustfs_dst_sim::protocol_switch::PROTOCOL_SWITCH_REQUIRED_PROBES,
        ),
        (
            ScenarioKind::ScannerBkpCheckpointQuorumLoss,
            &[
                "invariant.scanner_bkp_quorum_loss_no_retry_bucket_abort",
                "invariant.scanner_bkp_cycle_quorum_rejects_mixed_cycle_orphan",
                "scanner.bkp_quorum_loss_skipped_without_retry_bucket",
                "scanner.bkp_writes_skipped_while_unknown",
                "scanner.bkp_writes_resumed_after_recovery",
            ],
        ),
    ];

    // 1. Exercise all 12 new scenarios across all 5 small/edge topologies including new 1x2 and 4x1.
    for topo in [
        TopologyKind::OneByOne,
        TopologyKind::OneByTwo,
        TopologyKind::OneByFour,
        TopologyKind::ThreeByOne,
        TopologyKind::FourByOne,
    ] {
        for &(scenario, required_probes) in cases {
            let r1 = run_scenario(scenario, topo, 2026);
            let r2 = run_scenario(scenario, topo, 2026);
            assert!(
                r1.passed,
                "{scenario} failed on {topo}: {:?}",
                r1.violations
            );
            assert_eq!(r1, r2, "non-determinism in {scenario} on {topo}");
            for &probe_id in required_probes {
                let st = r1
                    .probes
                    .get(probe_id)
                    .unwrap_or_else(|| panic!("missing probe {probe_id} in {scenario} on {topo}"));
                assert!(
                    st.pass_count > 0,
                    "{probe_id} was not hit in {scenario} on {topo}"
                );
                assert_eq!(
                    st.fail_count, 0,
                    "{probe_id} had failures in {scenario} on {topo}"
                );
            }
        }
    }

    // 2. Multi-seed replay across official multi-node topologies.
    for seed in [1u64, 9675, 9807] {
        for &(scenario, required_probes) in cases {
            let r1 = run_scenario(scenario, TopologyKind::FourByTwo, seed);
            let r2 = run_scenario(scenario, TopologyKind::FourByTwo, seed);
            assert!(
                r1.passed,
                "{scenario} failed on 4x2 seed={seed}: {:?}",
                r1.violations
            );
            assert_eq!(r1, r2, "non-determinism in {scenario} on 4x2 seed={seed}");
            for &probe_id in required_probes {
                let st = &r1.probes[probe_id];
                assert!(st.pass_count > 0 && st.fail_count == 0, "{probe_id}");
            }
        }
    }
}

#[test]
fn http_https_protocol_switch_verifies_multipool_topologies_and_determinism() {
    use rustfs_dst_sim::protocol_switch::PROTOCOL_SWITCH_REQUIRED_PROBES;

    assert!(ScenarioKind::GAPS_V2.contains(&ScenarioKind::HttpHttpsProtocolSwitch));
    let mut topo_traces = std::collections::BTreeSet::new();
    for topo in [
        TopologyKind::OneByOne,
        TopologyKind::ThreeByTwo,
        TopologyKind::FourByTwo,
        TopologyKind::FourByFour,
    ] {
        let mut seed_traces = std::collections::BTreeSet::new();
        for seed in [2026u64, 2027, 3412] {
            let r1 = run_scenario(ScenarioKind::HttpHttpsProtocolSwitch, topo, seed);
            let r2 = run_scenario(ScenarioKind::HttpHttpsProtocolSwitch, topo, seed);
            assert!(
                r1.passed,
                "HttpHttpsProtocolSwitch failed on {topo} seed={seed}: {:?}",
                r1.violations
            );
            assert_eq!(r1, r2, "non-determinism on {topo} seed={seed}");
            for &probe_id in PROTOCOL_SWITCH_REQUIRED_PROBES {
                let st = r1
                    .probes
                    .get(probe_id)
                    .unwrap_or_else(|| panic!("missing probe {probe_id}"));
                assert!(st.pass_count > 0 && st.fail_count == 0, "{probe_id}");
            }
            seed_traces.insert(r1.trace_sha256.clone());
            if seed == 2027 {
                topo_traces.insert(r1.trace_sha256);
            }
        }
        assert_eq!(
            seed_traces.len(),
            3,
            "distinct seeds must produce distinct protocol-switch traces on {topo}"
        );
    }
    assert_eq!(
        topo_traces.len(),
        4,
        "distinct topologies must produce distinct protocol-switch traces"
    );
}
