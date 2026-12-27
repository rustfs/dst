#!/usr/bin/env bash
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

rustfs_arg="${1:-${RUSTFS_DIR:-}}"
if [[ -z "$rustfs_arg" ]]; then
  echo "Usage: check-multipool-quorum-alice.sh /path/to/rustfs  (or set RUSTFS_DIR)" >&2
  exit 2
fi
if [[ ! -d "$rustfs_arg" ]]; then
  echo "RustFS directory does not exist: $rustfs_arg" >&2
  exit 2
fi
rustfs=$(cd -- "$rustfs_arg" && pwd -P)

export RUSTFS_VERIFY_TRACK1_FIXES="${RUSTFS_VERIFY_TRACK1_FIXES:-1}"

cases=(
  "dst_multipool_scenario1_concurrent_put_overwrite_delete_alice_crash_atomicity"
  "dst_multipool_scenario2_degraded_read_stale_resurrection_and_delete_marker_quorum"
  "dst_multipool_scenario3_virtual_clock_lease_expiry_and_alice_strict_fsync_probe"
)

summaries=(
  "scenario=1_multipool_alice_atomicity"
  "scenario=2_multipool_degraded_read"
  "scenario=3_vclock_lease_and_alice_fsync"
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

for scenario in "${summaries[@]}"; do
  if ! grep -Eq "^DST_SUMMARY: ${scenario} (.* )?status=PASS$" "$result"; then
    echo "Expected passing DST_SUMMARY line for ${scenario}" >&2
    exit 1
  fi
done

if [[ "$RUSTFS_VERIFY_TRACK1_FIXES" == "1" ]]; then
  if ! grep -Eq '^DST_SUMMARY: scenario=2_multipool_degraded_read (.* )?verify_track1=true (.* )?p0_1_stale_overwrite_observed=0 p0_1_zombie_delete_marker_observed=0 status=PASS$' "$result"; then
    echo "Expected strict Track-1 fail-closed DST_SUMMARY line for scenario=2_multipool_degraded_read" >&2
    exit 1
  fi
fi

echo ""
echo "=== Multi-Pool Quorum / Lease / ALICE DST Multi-Seed Summary ==="
grep '^DST_SUMMARY:' "$result"
