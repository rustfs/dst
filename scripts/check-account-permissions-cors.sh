#!/usr/bin/env bash
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

rustfs=$(cd -- "${1:?Usage: check-account-permissions-cors.sh /path/to/rustfs}" && pwd -P)
policy_result=$(mktemp)
handler_result=$(mktemp)
trap 'rm -f -- "$policy_result" "$handler_result"' EXIT

cd -- "$rustfs"
cargo test --locked -p rustfs-policy \
  policy::policy::test::cors_action_aliases_preserve_policy_semantics \
  -- --exact | tee "$policy_result"
if ! grep -Fxq 'test policy::policy::test::cors_action_aliases_preserve_policy_semantics ... ok' "$policy_result"; then
  echo "Expected the CORS action alias policy test to run and pass" >&2
  exit 1
fi

cargo test --locked -p rustfs --lib \
  admin::handlers::account_permissions::tests::console_bucket_settings_batch_allows_owner_and_scoped_cors_callers \
  -- --exact | tee "$handler_result"
if ! grep -Fxq 'test admin::handlers::account_permissions::tests::console_bucket_settings_batch_allows_owner_and_scoped_cors_callers ... ok' "$handler_result"; then
  echo "Expected the Console Bucket Settings batch permission test to run and pass" >&2
  exit 1
fi
