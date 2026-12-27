#!/usr/bin/env bash
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
# Live RustFS gateway verifier wrapper (distinct from DST's standalone protocol model):
# builds the target RustFS checkout and verifies sec_signature_matrix_post_policy passes.
set -euo pipefail

rustfs=$(cd -- "${1:?Usage: check-post-object-policy-lifetime.sh /path/to/rustfs}" && pwd -P)
result=$(mktemp)
trap 'rm -f -- "$result"' EXIT

cd -- "$rustfs"
python3 scripts/e2e_binary.py build
python3 scripts/e2e_binary.py run -- cargo test --locked -p e2e_test --lib \
  sec_signature_matrix_test::sec_signature_matrix_post_policy \
  -- --exact | tee "$result"
if ! grep -Fxq 'test sec_signature_matrix_test::sec_signature_matrix_post_policy ... ok' "$result"; then
  echo "Expected sec_signature_matrix_post_policy regression test (#10856) to run and pass" >&2
  exit 1
fi
