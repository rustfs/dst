#!/usr/bin/env bash
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
#
# Production-backed S3 Express One Zone commit & crash-recovery verification bridge
# against `rustfs/rustfs#10340` (default candidate commit `1e51020a9bf1ef3ed4f0d8c6ee162b7f7463d0ce`).
# Complements the standalone `express_simulation_model` scenarios in `express_scenarios.rs`
# by invoking exact native `rustfs-s3express`, `rustfs-ecstore`, and `rustfs` tests proving:
#   1. Acknowledged checkpoints, paged appends, and segment publications survive recovery/restart.
#   2. Rejected, cancelled, stale-parent, or uncommitted reservations never appear as live objects.
#   3. Multi-pool `s3express/state.json` & `s3express/revocation.json` reads enforce a definite
#      answer from every pool, `delete_directory_segment` requires a complete online cohort, and
#      `WATERMARK_LEASE_SECS = 30` + `MAX_PLAUSIBLE_CLOCK_JUMP_SECS = 600` self-heal cleanly.
set -euo pipefail

rustfs=$(cd -- "${1:?Usage: check-s3-express-recovery.sh /path/to/rustfs}" && pwd -P)
result=$(mktemp)
trap 'rm -f -- "$result"' EXIT

run_case() {
  local pkg=$1
  local test_name=$2
  cargo test --locked -p "$pkg" --lib "$test_name" -- --exact --test-threads=1 | tee "$result"
  if ! grep -Fxq "test $test_name ... ok" "$result"; then
    echo "Expected native S3 Express production case $pkg::$test_name to run and pass" >&2
    exit 1
  fi
}

cd -- "$rustfs"

# 1. Zonal state machine (`rustfs-s3express`): v7/v8 checkpoint roundtrip, uncommitted reservation
#    exclusion on recovery, rejected append preservation, restart GC retry, and session clock guard.
for case in \
  state::tests::data_page_checkpoint_preserves_tag_order_and_legacy_records \
  state::tests::legacy_reservation_and_directory_alias_exclude_each_other_after_recovery \
  state::tests::append_limit_preserves_all_committed_parts_on_rejection \
  state::tests::bounded_gc_retries_only_unconfirmed_segments_across_restart \
  session::tests::ntp_forward_clock_jump_and_correction_never_bricks_session_freshness_or_peers; do
  run_case rustfs-s3express "$case"
done

# 2. ECStore adapter (`rustfs-ecstore`): conditional `s3express/state.json` predecessor binding,
#    late-rename/stale-undo rejection, all-pool system-key read barrier, and complete-cohort deletion.
ecstore_cases=(
  disk::local::express_checkpoint::tests::directory_checkpoint_scope_and_per_member_parent_evidence
  disk::local::express_checkpoint::tests::directory_checkpoint_late_rename_and_undo_cannot_replace_a_newer_head
  disk::local::express_checkpoint::tests::directory_checkpoint_conditional_updates_cross_inline_storage_boundary
  set_disk::express::tests::directory_segment_deletion_requires_a_complete_distinct_cohort
  set_disk::express::tests::directory_segment_deletion_rejects_offline_slot
  store::rebalance::support::tests::directory_authority_requires_a_definite_answer_from_each_pool
)
if [[ "$(uname -s)" == "Linux" ]]; then
  ecstore_cases+=(
    disk::local::express_checkpoint::tests::directory_checkpoint_inline_guard_checks_exact_file_before_publication
  )
fi
for case in "${ecstore_cases[@]}"; do
  run_case rustfs-ecstore "$case"
done

# 3. Application transaction & manifest layer (`rustfs`): v7/v8 ownership marker gate, durable
#    policy/scope session revocation floors, cancel-safe publication (rejected/cancelled mutations
#    never appear), separate reservation vs publication recovery boundaries, and sealed data pages.
for case in \
  app::express_usecase::directory_storage_tests::directory_checkpoint_requires_one_unambiguous_ownership_marker \
  app::express_usecase::directory_storage_tests::durable_policy_and_scope_floors_in_state_revoke_sessions_even_without_watermark_update \
  app::express_usecase::transaction::tests::publication_requires_durable_success_and_is_cancellation_safe \
  app::express_usecase::transaction::tests::pending_segment_and_publication_survive_separate_recovery_boundaries \
  app::express_usecase::transaction::tests::append_reservations::directory_transaction_recovery_preserves_decision_and_isolates_only_affected_keys \
  app::express_usecase::transaction::tests::append_reservations::directory_prepared_append_consumed_exactly_once_and_never_speculated \
  app::express_usecase::manifest::tests::sealed::data_page_roundtrips_original_ciphertexts_and_returns_only_displaced_leaves \
  app::express_usecase::manifest::tests::sealed::expired_proof_or_stale_tail_never_displaces_a_leaf; do
  run_case rustfs "$case"
done

if [[ "${RUSTFS_EXPRESS_RUN_E2E:-0}" == "1" ]]; then
  cargo build --locked --bin rustfs
  run_case e2e_test s3_express_test::test_s3_express_paged_append_rename_restart_e2e
fi
