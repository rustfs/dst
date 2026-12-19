#!/usr/bin/env bash
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

rustfs=$(cd -- "${1:?Usage: check-replacement-handoff.sh /path/to/rustfs}" && pwd -P)
prefix=heal::resume::handoff::tests::legacy_replacement_timeout
cases=("${prefix}_hands_off_remounted_target_once" "${prefix}_rejects_unsafe_remounts")
result=$(mktemp)
trap 'rm -f -- "$result"' EXIT

cd -- "$rustfs"
cargo test --locked -p rustfs-heal --lib --features dst -- --exact --test-threads=1 "${cases[@]}" | tee "$result"
for test_name in "${cases[@]}"; do
  if ! grep -Fxq "test $test_name ... ok" "$result"; then
    echo "Expected native replacement case $test_name to run and pass" >&2
    exit 1
  fi
done
