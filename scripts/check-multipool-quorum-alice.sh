#!/usr/bin/env bash
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

rustfs_arg="${1:-${RUSTFS_DIR:-}}"
if [[ -z "$rustfs_arg" ]]; then
  echo "Usage: check-multipool-quorum-alice.sh /path/to/rustfs  (or set RUSTFS_DIR)" >&2
  exit 2
fi
rustfs=$(cd -- "$rustfs_arg" && pwd -P)

cases=(
  "dst_multipool_scenario1_concurrent_put_overwrite_delete_alice_crash_atomicity"
  "dst_multipool_scenario2_degraded_read_stale_resurrection_and_delete_marker_quorum"
  "dst_multipool_scenario3_virtual_clock_lease_expiry_and_alice_strict_fsync_probe"
)

result=$(mktemp)
trap 'rm -f -- "$result"' EXIT

cd -- "$rustfs"
cargo test --locked -p rustfs-ecstore --test dst_multipool_quorum_lease_alice --features dst -- --nocapture \
  | tee "$result"

for test_name in "${cases[@]}"; do
  if ! grep -Fxq "test $test_name ... ok" "$result"; then
    echo "Expected native multi-pool DST case $test_name to run and pass" >&2
    exit 1
  fi
done

if ! grep -q '^DST_SUMMARY:' "$result"; then
  echo "Expected deterministic multi-seed DST_SUMMARY report lines in test output" >&2
  exit 1
fi

echo ""
echo "=== Multi-Pool Quorum / Lease / ALICE DST Multi-Seed Summary ==="
grep '^DST_SUMMARY:' "$result"
