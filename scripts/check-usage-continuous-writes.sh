#!/usr/bin/env bash
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

rustfs_arg="${1:-${RUSTFS_DIR:-}}"
if [[ -z "$rustfs_arg" ]]; then
  echo "Usage: check-usage-continuous-writes.sh /path/to/rustfs  (or set RUSTFS_DIR)" >&2
  exit 2
fi
rustfs=$(cd -- "$rustfs_arg" && pwd -P)
result=$(mktemp)
trap 'rm -f -- "$result"' EXIT

run_case() {
  local pkg=$1
  local test_name=$2
  cargo test --locked -p "$pkg" --lib "$test_name" -- --exact | tee "$result"
  if ! grep -Fxq "test $test_name ... ok" "$result"; then
    echo "Expected native continuous-write usage / #10961 retry case $pkg::$test_name to run and pass" >&2
    exit 1
  fi
}

cd -- "$rustfs"
for case in \
  scanner_io::tests::get_size_retries_transient_background_metadata_timeout_on_healthy_drive \
  scanner_io::tests::get_size_metadata_timeout_retry_aborts_on_backoff_cancellation_without_retrying \
  scanner_io::tests::get_size_metadata_timeout_retry_aborts_when_drive_becomes_ineligible_between_attempts \
  scanner_io::tests::get_size_marks_corrupt_metadata_for_heal \
  scanner_io::tests::get_size_treats_missing_metadata_as_skip_file; do
  run_case rustfs-scanner "$case"
done

for case in \
  data_usage::tests::companion_projection::post_baseline_observation_only_companion_retains_certified_buckets_and_full_source_observations \
  data_usage::tests::companion_projection::strict_snapshot_retains_bootstrap_observation_across_leader_epoch_fence \
  data_usage::tests::companion_projection::observation_only_fallback_preserves_canonical_baseline_embedded_observations_and_walk_starts \
  data_usage::tests::companion_projection::default_admin_usage_on_bootstrap_retains_prior_and_new_certified_buckets_alongside_mixed_observation \
  data_usage::tests::companion_projection::companion_cannot_backfill_quota_and_projection_is_rejected_at_storage_boundaries \
  data_usage::tests::companion_projection::companion_only_observed_snapshot_does_not_create_a_legacy_quota_baseline \
  data_usage::tests::snapshot_projection::predating_admin_companion_cannot_poison_newer_converged_cache_entry; do
  run_case rustfs-ecstore "$case"
done

for case in \
  admin::handlers::account_info::tests::accountinfo_snapshot_exposes_newer_observation_as_completed_progress \
  admin::handlers::account_info::tests::accountinfo_snapshot_applies_observation_without_replacing_carried_totals \
  admin::handlers::account_info::tests::accountinfo_snapshot_projects_observed_usage_for_unmeasured_buckets_across_progress_states; do
  run_case rustfs "$case"
done
