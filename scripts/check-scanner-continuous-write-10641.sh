#!/usr/bin/env bash
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

rustfs=$(cd -- "${1:?Usage: check-scanner-continuous-write-10641.sh /path/to/rustfs}" && pwd -P)
result=$(mktemp)
trap 'rm -f -- "$result"' EXIT

run_case() {
  local pkg=$1
  local test_name=$2
  cargo test --locked -p "$pkg" --lib "$test_name" -- --exact | tee "$result"
  if ! grep -Fxq "test $test_name ... ok" "$result"; then
    echo "Expected native scanner continuous-write case $pkg::$test_name to run and pass" >&2
    exit 1
  fi
}

cd -- "$rustfs"
for case in \
  data_usage_define::source_tree::handoff_tests::dormant_source_downgrade_after_mutation_rebinds_valid_receipt_and_drops_corrupt_tree \
  scanner_folder::tests::fair_prefix_quantum::live_root_mutation_during_traversal_records_uncertified_observation \
  scanner_folder::tests::fair_prefix_quantum::compacted_child_directory_mutation_isolates_without_hard_bucket_failure \
  scanner_folder::tests::fair_prefix_quantum::multi_quantum_resume_preserves_live_directory_mutation_taint_across_budget_split \
  scanner_folder::tests::fair_prefix_quantum::live_directory_mutation_preserves_unseen_failed_objects_and_size_reconciliation_debt \
  scanner_folder::tests::fair_prefix_quantum::typed_directory_changed_error_distinguishes_raw_interrupted \
  scanner_folder::tests::fair_prefix_quantum::live_mutation::mutated_prefix_stays_uncertified_across_replica_handoff_and_compacted_resume \
  scanner_folder::tests::fair_prefix_quantum::live_mutation::cross_cycle_mutation_preserves_durable_progress_under_a_new_requested_plan \
  scanner_folder::tests::fair_prefix_quantum::live_mutation::first_live_mutation_after_clean_replica_handoff_preserves_dormant_source_and_progress \
  scanner_io::tests::cold_bucket_service::cold_bucket_service_current_cycle_observation_adds_no_debt_while_stale_observation_does; do
  run_case rustfs-scanner "$case"
done

for case in \
  data_usage::tests::companion_projection::strict_snapshot_observations_require_visible_current_all_source_traversals \
  data_usage::tests::companion_projection::strict_snapshot_exposes_newer_companion_observation_beside_carried_certificate \
  data_usage::tests::companion_projection::strict_snapshot_multisource_observation_requires_source_newer_than_certificate; do
  run_case rustfs-ecstore "$case"
done

for case in \
  admin::handlers::account_info::tests::accountinfo_snapshot_exposes_newer_observation_as_completed_progress \
  admin::handlers::account_info::tests::accountinfo_snapshot_applies_observation_without_replacing_carried_totals; do
  run_case rustfs "$case"
done
