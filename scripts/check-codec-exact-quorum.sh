#!/usr/bin/env bash
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

cd -- "${1:?Usage: check-codec-exact-quorum.sh /path/to/rustfs}"
# A combined filter would still pass if one of the two cases disappeared.
for case in \
  codec_streaming_auto_rejects_stale_frames_at_late_exact_quorum \
  codec_streaming_lockstep_requires_surplus_or_proof_before_emitting_reconstructed_data; do
  cargo nextest run --locked -p rustfs-ecstore --lib --no-tests fail \
    -E "test(=set_disk::prepared_get_object_metadata_tests::$case)"
done
