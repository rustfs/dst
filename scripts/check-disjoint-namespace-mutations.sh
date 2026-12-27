#!/usr/bin/env bash
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
# Production RustFS verifier bridge for rustfs/rustfs#10775 & #10809:
# verifies disjoint leased namespace operations progress after waiter
# cancellation and DiskBlockingQueue bounds LeasedMutation concurrency
# and recovers from worker panics in rustfs-ecstore.
set -euo pipefail

rustfs=$(cd -- "${1:?Usage: check-disjoint-namespace-mutations.sh /path/to/rustfs}" && pwd -P)
disjoint_result=$(mktemp)
bounds_result=$(mktemp)
trap 'rm -f -- "$disjoint_result" "$bounds_result"' EXIT

cd -- "$rustfs"
cargo test --locked -p rustfs-ecstore --lib \
  disk::os::tests::disjoint_namespace_mutations_progress_after_waiter_cancellation \
  -- --exact | tee "$disjoint_result"
if ! grep -Fxq 'test disk::os::tests::disjoint_namespace_mutations_progress_after_waiter_cancellation ... ok' "$disjoint_result"; then
  echo "Expected disjoint_namespace_mutations_progress_after_waiter_cancellation (#10775/#10809) to run and pass" >&2
  exit 1
fi

cargo test --locked -p rustfs-ecstore --lib \
  disk::os::tests::disk_blocking_queue_bounds_concurrency_and_recovers_from_panic \
  -- --exact | tee "$bounds_result"
if ! grep -Fxq 'test disk::os::tests::disk_blocking_queue_bounds_concurrency_and_recovers_from_panic ... ok' "$bounds_result"; then
  echo "Expected disk_blocking_queue_bounds_concurrency_and_recovers_from_panic (#10809) to run and pass" >&2
  exit 1
fi
