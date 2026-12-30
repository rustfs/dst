#!/usr/bin/env bash
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

rustfs=$(cd -- "${1:?Usage: check-mrf-checkpoint.sh /path/to/rustfs}" && pwd -P)
cases=(
  heal::manager::tests::heal_quorum_cooldown_excludes_online_subquorum_objects
  heal::manager::tests::heal_quorum_cooldown_reserves_last_normal_slot_for_healthy_set
  heal::manager::tests::heal_quorum_cooldown_recovers_ec_12_4_alongside_four_shard_residue
  heal::manager::tests::heal_quorum_cooldown_hands_first_slot_to_waiting_mrf
  heal::manager::tests::heal_quorum_cooldown_limits_delayed_mrf_retries
  heal::mrf_queue::partial_write::tests::heal_quorum_cooldown_stages_one_durable_repair_without_discharge
  heal::mrf_queue::tests::dst_admission_tests::dst_mrf_checkpoint_recovers_acknowledged_intents_after_restart
  heal::mrf_queue::tests::dst_admission_tests::dst_mrf_startup_checkpoint_retry_recovers_on_simulated_clock_advance
  heal::mrf_queue::tests::owned_shutdown_tests::owned_mrf_startup_checkpoint_failure_recovers_on_backoff_without_restart
  heal::mrf_queue::tests::owned_shutdown_tests::owned_mrf_legacy_journal_transient_read_error_fails_closed_and_recovers
  heal::mrf_queue::tests::owned_shutdown_tests::incomplete_legacy_scan_overrides_stale_journal_in_both_orders
  heal::mrf_queue::tests::owned_shutdown_tests::owned_mrf_permanent_checkpoint_corruption_stays_closed_and_untouched_across_retries
)
result=$(mktemp)
trap 'rm -f -- "$result"' EXIT

cd -- "$rustfs"
# Native workers can print diagnostics between a test name and its verdict.
# Verify every exact name separately from the runner's final pass count.
runner=(cargo test --locked -p rustfs-heal --lib --features dst -- --exact)
"${runner[@]}" --list "${cases[@]}" | tee "$result"
for test_name in "${cases[@]}"; do
  if ! grep -Fxq "$test_name: test" "$result"; then
    echo "Missing native MRF checkpoint test $test_name" >&2
    exit 1
  fi
done
"${runner[@]}" --test-threads=1 "${cases[@]}" | tee "$result"
grep -Fq "test result: ok. ${#cases[@]} passed; 0 failed; 0 ignored;" "$result"
for case in requires_complete_object_evidence keeps_version_probe_timeouts_unknown; do
  name="set_disk::ops::heal::heal_result_report_tests::read_quorum_failure_scope_$case"
  cargo test --locked -p rustfs-ecstore --lib -- --exact "$name" | tee "$result"
  grep -Fq "test result: ok. 1 passed; 0 failed; 0 ignored;" "$result"
done
