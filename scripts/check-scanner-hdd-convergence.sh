#!/usr/bin/env bash
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
# Production RustFS verifier bridge for rustfs/rustfs#10746 & #10816:
# verifies primary-first paged checkpoint persistence, 5s backup budget +
# 60s retry cooldown + final-save bypass, cold-reload VerifiedBackupPages
# integrity repair/rotation despite warm process Staging, and fail-closed
# non-destructive orphan erasure payload classification + cross-disk resumed
# debt clearing in rustfs-scanner.
set -euo pipefail

rustfs=$(cd -- "${1:?Usage: check-scanner-hdd-convergence.sh /path/to/rustfs}" && pwd -P)
result=$(mktemp)
trap 'rm -f -- "$result"' EXIT

run_case() {
  local pkg=$1
  local test_name=$2
  CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" cargo test --locked -p "$pkg" --lib "$test_name" -- --exact | tee "$result"
  if ! grep -Fxq "test $test_name ... ok" "$result"; then
    echo "Expected native scanner HDD convergence case $pkg::$test_name (#10746/#10816) to run and pass" >&2
    exit 1
  fi
}

cd -- "$rustfs"
for case in \
  scanner::tests::paged_checkpoint::save_review::paged_backup_preparation_stays_inside_the_backup_budget \
  scanner::tests::paged_checkpoint::save_review::incremental_checkpoint_skips_verified_backup_page_rereads_and_converges_on_slow_hdd \
  scanner::tests::paged_checkpoint::save_review::final_save_bypasses_backup_retry_cooldown_after_midwalk_backup_timeout \
  scanner::tests::paged_checkpoint::save_review::stalled_backup_probe_on_shutdown_final_save_preserves_primary_checkpoint \
  scanner::tests::paged_checkpoint::save_review::cold_reload_verifies_and_repairs_corrupted_backup_leaf_despite_process_staging_cache \
  scanner::tests::paged_checkpoint::save_review::incremental_save_repairs_corrupt_backup_leaf \
  scanner::tests::paged_checkpoint::save_review::incremental_save_repairs_missing_backup_leaf \
  scanner::tests::paged_checkpoint::save_review::incremental_save_rebuilds_backup_with_unreadable_page_metadata \
  scanner_folder::tests::single_drive_dist_erasure_set_classifies_missing_xl_meta_as_unhealable_orphan \
  scanner_folder::tests::resumed_scan_clears_orphan_failed_object_debt_after_grace_without_24h_deadlock \
  scanner_folder::tests::cross_disk_resumed_scan_clears_orphan_failed_object_debt_across_set_disks; do
  run_case rustfs-scanner "$case"
done
