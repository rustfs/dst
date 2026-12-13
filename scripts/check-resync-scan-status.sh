#!/usr/bin/env bash
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

rustfs=$(cd -- "${1:?Usage: check-resync-scan-status.sh /path/to/rustfs}" && pwd -P)
prefix=bucket::replication::replication_resyncer::tests
result=$(mktemp)
trap 'rm -f -- "$result"' EXIT

cd -- "$rustfs"
for case in resync_dispatch_persists_scan_outcome \
  resync_dispatch_stops_stalled_workers_and_persists_collected_progress \
  resync_dispatch_cancels_stalled_deferred_head; do
  test_name="$prefix::$case"
  cargo test --locked -p rustfs-ecstore --lib "$test_name" -- --exact | tee "$result"
  if ! grep -Fxq "test $test_name ... ok" "$result"; then
    echo "Expected native resync case $test_name to run and pass" >&2
    exit 1
  fi
done
