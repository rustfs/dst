#!/usr/bin/env bash
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

rustfs=$(cd -- "${1:?Usage: check-mrf-checkpoint.sh /path/to/rustfs}" && pwd -P)
cases=(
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
cargo test --locked -p rustfs-heal --lib --features dst -- --exact --test-threads=1 "${cases[@]}" | tee "$result"
for test_name in "${cases[@]}"; do
  if ! grep -Fxq "test $test_name ... ok" "$result"; then
    echo "Expected native MRF checkpoint test $test_name to run and pass" >&2
    exit 1
  fi
done
