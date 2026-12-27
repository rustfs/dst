// Copyright 2026 RustFS Team
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Mathematically exact systematic Reed-Solomon erasure coding over `GF(2^8)`.
//!
//! Uses a systematic Cauchy generator matrix (`I_k` stacked above `C_{m x k}`
//! with `C[i][j] = 1 / (i ^ (m + j))` in `GF(2^8)` modulo `0x11d`). Every
//! `k x k` submatrix is guaranteed invertible, allowing exact reconstruction
//! of the original payload from **any `k` surviving shards** out of `k + m`
//! drives (up to `k + m <= 256`).

use sha2::{Digest, Sha256};
use thiserror::Error;

/// Primitive polynomial for `GF(2^8)`: `x^8 + x^4 + x^3 + x^2 + 1` (`0x11d`).
const GF_POLY: u16 = 0x11d;

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum ErasureError {
    #[error("invalid erasure parameters: data={data}, parity={parity}")]
    InvalidParams { data: usize, parity: usize },
    #[error("insufficient healthy shards: need at least {needed}, got {available}")]
    InsufficientShards { needed: usize, available: usize },
    #[error("shard length mismatch")]
    ShardLengthMismatch,
    #[error("singular decoding matrix")]
    SingularMatrix,
    #[error("inconsistent erasure stripe (ambiguous or unlocalizable corrupt shards)")]
    InconsistentStripe,
}

/// Encoded erasure shard accompanied by its SHA-256 bitrot checksum.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodedShard {
    pub index: usize,
    pub bytes: Vec<u8>,
    pub sha256_hex: String,
}

pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut acc: u8 = 0;
    while b != 0 {
        if (b & 1) != 0 {
            acc ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= (GF_POLY & 0xff) as u8;
        }
        b >>= 1;
    }
    acc
}

fn gf_pow(mut base: u8, mut exp: u8) -> u8 {
    let mut acc: u8 = 1;
    while exp > 0 {
        if (exp & 1) != 0 {
            acc = gf_mul(acc, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    acc
}

fn gf_inv(a: u8) -> u8 {
    assert_ne!(a, 0, "division by zero in GF(2^8)");
    // Fermat's little theorem in GF(2^8): a^(255 - 1) = a^254 = a^-1.
    gf_pow(a, 254)
}

/// Systematic generator row `row_idx` (`0..k+m`) of width `k`.
fn generator_row(row_idx: usize, k: usize, m: usize) -> Vec<u8> {
    let mut row = vec![0u8; k];
    if row_idx < k {
        row[row_idx] = 1;
    } else {
        let p = (row_idx - k) as u8;
        for (col, cell) in row.iter_mut().enumerate() {
            let y = (m + col) as u8;
            *cell = gf_inv(p ^ y);
        }
    }
    row
}

/// Invert a `k x k` matrix over `GF(2^8)` via Gauss-Jordan elimination.
fn invert_matrix(mut mat: Vec<Vec<u8>>) -> Result<Vec<Vec<u8>>, ErasureError> {
    let k = mat.len();
    let mut inv = vec![vec![0u8; k]; k];
    for (i, row) in inv.iter_mut().enumerate() {
        row[i] = 1;
    }

    for col in 0..k {
        let pivot = (col..k)
            .find(|&r| mat[r][col] != 0)
            .ok_or(ErasureError::SingularMatrix)?;
        if pivot != col {
            mat.swap(col, pivot);
            inv.swap(col, pivot);
        }
        let scale = gf_inv(mat[col][col]);
        for c in 0..k {
            mat[col][c] = gf_mul(mat[col][c], scale);
            inv[col][c] = gf_mul(inv[col][c], scale);
        }
        for r in 0..k {
            if r == col {
                continue;
            }
            let factor = mat[r][col];
            if factor == 0 {
                continue;
            }
            for c in 0..k {
                mat[r][c] ^= gf_mul(factor, mat[col][c]);
                inv[r][c] ^= gf_mul(factor, inv[col][c]);
            }
        }
    }
    Ok(inv)
}

/// Encode `payload` into `data_shards + parity_shards` erasure-coded shards.
pub fn encode(
    payload: &[u8],
    data_shards: usize,
    parity_shards: usize,
) -> Result<Vec<EncodedShard>, ErasureError> {
    if data_shards == 0 || data_shards + parity_shards > 255 {
        return Err(ErasureError::InvalidParams {
            data: data_shards,
            parity: parity_shards,
        });
    }
    let shard_len = payload.len().div_ceil(data_shards).max(1);
    let mut data_blocks = vec![vec![0u8; shard_len]; data_shards];
    for (i, chunk) in payload.chunks(shard_len).enumerate() {
        data_blocks[i][..chunk.len()].copy_from_slice(chunk);
    }

    let total = data_shards + parity_shards;
    let mut shards = Vec::with_capacity(total);
    for idx in 0..total {
        let bytes = if idx < data_shards {
            data_blocks[idx].clone()
        } else {
            let row = generator_row(idx, data_shards, parity_shards);
            let mut parity = vec![0u8; shard_len];
            for (c, &coeff) in row.iter().enumerate() {
                if coeff == 0 {
                    continue;
                }
                for (dst, &src) in parity.iter_mut().zip(&data_blocks[c]) {
                    *dst ^= gf_mul(coeff, src);
                }
            }
            parity
        };
        let digest = sha256_hex(&bytes);
        shards.push(EncodedShard {
            index: idx,
            bytes,
            sha256_hex: digest,
        });
    }
    Ok(shards)
}

/// Reconstruct the exact original `orig_len` bytes from any `data_shards`
/// surviving `(shard_index, shard_bytes)` pairs.
pub fn reconstruct(
    available: &[(usize, Vec<u8>)],
    data_shards: usize,
    parity_shards: usize,
    orig_len: usize,
) -> Result<Vec<u8>, ErasureError> {
    if data_shards == 0 || data_shards + parity_shards > 255 {
        return Err(ErasureError::InvalidParams {
            data: data_shards,
            parity: parity_shards,
        });
    }
    if available.len() < data_shards {
        return Err(ErasureError::InsufficientShards {
            needed: data_shards,
            available: available.len(),
        });
    }
    let total = data_shards + parity_shards;
    let mut chosen: Vec<&(usize, Vec<u8>)> = Vec::with_capacity(data_shards);
    let mut seen_indices = std::collections::BTreeSet::new();
    for entry in available {
        if entry.0 >= total {
            return Err(ErasureError::InvalidParams {
                data: data_shards,
                parity: parity_shards,
            });
        }
        if seen_indices.insert(entry.0) {
            chosen.push(entry);
            if chosen.len() == data_shards {
                break;
            }
        }
    }
    if chosen.len() < data_shards {
        return Err(ErasureError::InsufficientShards {
            needed: data_shards,
            available: chosen.len(),
        });
    }
    let shard_len = chosen[0].1.len();
    if chosen.iter().any(|(_, b)| b.len() != shard_len) {
        return Err(ErasureError::ShardLengthMismatch);
    }

    let submatrix: Vec<Vec<u8>> = chosen
        .iter()
        .map(|(idx, _)| generator_row(*idx, data_shards, parity_shards))
        .collect();
    let inv = invert_matrix(submatrix)?;

    let mut out = Vec::with_capacity(data_shards * shard_len);
    for row in &inv {
        let mut block = vec![0u8; shard_len];
        for (col, &coeff) in row.iter().enumerate() {
            if coeff == 0 {
                continue;
            }
            for (dst, &src) in block.iter_mut().zip(&chosen[col].1) {
                *dst ^= gf_mul(coeff, src);
            }
        }
        out.extend_from_slice(&block);
    }
    out.truncate(orig_len);
    Ok(out)
}

/// Successful byte-range read. `status` is 200 for the full object and 206 only
/// after reconstruction has already succeeded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedRange {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Decode `data_shards + parity_shards` optional shard slots.
///
/// A `None` slot is a missing shard. When `parity_shards == 0` every data shard
/// is required: a missing slot is an error. Callers must not substitute zeros
/// and return `Ok` (the failure mode tracked as rustfs/rustfs#9764).
pub fn decode_data(
    shards: &[Option<Vec<u8>>],
    data_shards: usize,
    parity_shards: usize,
    orig_len: usize,
) -> Result<Vec<u8>, ErasureError> {
    if data_shards == 0 || shards.len() < data_shards + parity_shards {
        return Err(ErasureError::InsufficientShards {
            needed: data_shards + parity_shards,
            available: shards.len(),
        });
    }
    if parity_shards == 0 {
        let missing = shards
            .iter()
            .take(data_shards)
            .filter(|s| s.is_none())
            .count();
        if missing > 0 {
            return Err(ErasureError::InsufficientShards {
                needed: data_shards,
                available: data_shards - missing,
            });
        }
    }
    let available: Vec<(usize, Vec<u8>)> = shards
        .iter()
        .enumerate()
        .filter_map(|(idx, shard)| shard.as_ref().map(|bytes| (idx, bytes.clone())))
        .collect();
    reconstruct(&available, data_shards, parity_shards, orig_len)
}

/// Reconstruct then slice. A missing shard that cannot be rebuilt returns
/// `Err` and never a 206 body.
pub fn read_range(
    shards: &[Option<Vec<u8>>],
    data_shards: usize,
    parity_shards: usize,
    orig_len: usize,
    start: usize,
    end: usize,
) -> Result<DecodedRange, ErasureError> {
    let full = decode_data(shards, data_shards, parity_shards, orig_len)?;
    if start > end || end > full.len() {
        return Err(ErasureError::InsufficientShards {
            needed: end,
            available: full.len(),
        });
    }
    let body = full[start..end].to_vec();
    let status = if start == 0 && end == full.len() {
        200
    } else {
        206
    };
    Ok(DecodedRange { status, body })
}

/// HTTP status for a range read. Errors are 500, never 206.
pub fn range_http_status(result: &Result<DecodedRange, ErasureError>) -> u16 {
    match result {
        Ok(decoded) => decoded.status,
        Err(_) => 500,
    }
}

/// Find the first byte offset in `[window_off .. window_off + window_len)` where
/// the present shards selected by `active_mask` violate the `GF(2^8)` Cauchy RS
/// parity equations (`k = data_shards`, `m = parity_shards`).
fn find_first_slice_inconsistency(
    shards: &[Option<Vec<u8>>],
    active_mask: &[bool],
    data_shards: usize,
    parity_shards: usize,
    window_off: usize,
    window_len: usize,
) -> Result<Option<usize>, ErasureError> {
    let mut active_indices = Vec::with_capacity(shards.len());
    for (idx, (&is_active, slot)) in active_mask.iter().zip(shards.iter()).enumerate() {
        if is_active && slot.is_some() {
            active_indices.push(idx);
        }
    }
    if active_indices.len() <= data_shards {
        return Ok(None);
    }

    let basis = &active_indices[..data_shards];
    let checks = &active_indices[data_shards..];
    let submatrix: Vec<Vec<u8>> = basis
        .iter()
        .map(|&idx| generator_row(idx, data_shards, parity_shards))
        .collect();
    let inv = invert_matrix(submatrix)?;

    let mut data_window = vec![vec![0u8; window_len]; data_shards];
    for (d_idx, row) in inv.iter().enumerate() {
        let dst_block = &mut data_window[d_idx];
        for (col, &coeff) in row.iter().enumerate() {
            if coeff == 0 {
                continue;
            }
            let src_shard = shards[basis[col]].as_ref().expect("basis shard present");
            let src_slice = &src_shard[window_off..window_off + window_len];
            for (dst, &src) in dst_block.iter_mut().zip(src_slice) {
                *dst ^= gf_mul(coeff, src);
            }
        }
    }

    for &check_idx in checks {
        let actual_shard = shards[check_idx].as_ref().expect("check shard present");
        let actual_slice = &actual_shard[window_off..window_off + window_len];
        if check_idx < data_shards {
            let expected_slice = &data_window[check_idx];
            for (pos, (&a, &e)) in actual_slice.iter().zip(expected_slice.iter()).enumerate() {
                if a != e {
                    return Ok(Some(window_off + pos));
                }
            }
        } else {
            let gen_row = generator_row(check_idx, data_shards, parity_shards);
            for (pos, &actual_byte) in actual_slice.iter().enumerate() {
                let mut expected_byte = 0u8;
                for (c, &coeff) in gen_row.iter().enumerate() {
                    if coeff != 0 {
                        expected_byte ^= gf_mul(coeff, data_window[c][pos]);
                    }
                }
                if actual_byte != expected_byte {
                    return Ok(Some(window_off + pos));
                }
            }
        }
    }
    Ok(None)
}

fn rebuild_full_stripe_from_mask(
    shards: &[Option<Vec<u8>>],
    active_mask: &[bool],
    data_shards: usize,
    parity_shards: usize,
    shard_len: usize,
) -> Result<Vec<Vec<u8>>, ErasureError> {
    let available: Vec<(usize, Vec<u8>)> = shards
        .iter()
        .enumerate()
        .filter(|(idx, slot)| active_mask[*idx] && slot.is_some())
        .take(data_shards)
        .map(|(idx, slot)| (idx, slot.as_ref().expect("present").clone()))
        .collect();
    let full_data_len = data_shards * shard_len;
    let recovered = reconstruct(&available, data_shards, parity_shards, full_data_len)?;
    let encoded = encode(&recovered, data_shards, parity_shards)?;
    Ok(encoded.into_iter().map(|s| s.bytes).collect())
}

/// Algebraic Reed-Solomon cross-shard verification and corrupt-shard localization,
/// modeling `Erasure::verify_and_localize_corrupt_shards` in `rustfs/rustfs`
/// (`crates/ecstore/src/erasure/coding/erasure.rs`).
///
/// Requires `>= data_shards + 1` authentic shards (`s - t >= data_shards + 1`)
/// to uniquely localize `t` swapped/corrupt shards, and fails closed with
/// [`ErasureError::InconsistentStripe`] whenever `s - t <= data_shards` or
/// candidate localization is ambiguous.
pub fn verify_and_localize_corrupt_shards(
    shards: &mut [Option<Vec<u8>>],
    data_shards: usize,
    parity_shards: usize,
) -> Result<Vec<usize>, ErasureError> {
    let total = data_shards + parity_shards;
    if data_shards == 0 || total > 255 || shards.len() != total {
        return Err(ErasureError::InvalidParams {
            data: data_shards,
            parity: parity_shards,
        });
    }

    let mut present = Vec::with_capacity(total);
    let mut active_mask = vec![false; total];
    let mut shard_len_opt = None;
    for (idx, slot) in shards.iter().enumerate() {
        if let Some(bytes) = slot {
            match shard_len_opt {
                None => shard_len_opt = Some(bytes.len()),
                Some(expected) if bytes.len() != expected => {
                    return Err(ErasureError::ShardLengthMismatch);
                }
                Some(_) => {}
            }
            present.push(idx);
            active_mask[idx] = true;
        }
    }

    let Some(shard_len) = shard_len_opt else {
        return Err(ErasureError::InsufficientShards {
            needed: data_shards,
            available: 0,
        });
    };
    if present.len() < data_shards {
        return Err(ErasureError::InsufficientShards {
            needed: data_shards,
            available: present.len(),
        });
    }
    if parity_shards == 0 || shard_len == 0 || present.len() <= data_shards {
        return Ok(Vec::new());
    }

    let Some(initial_mismatch) = find_first_slice_inconsistency(
        shards,
        &active_mask,
        data_shards,
        parity_shards,
        0,
        shard_len,
    )?
    else {
        if present.len() < total {
            let rebuilt = rebuild_full_stripe_from_mask(
                shards,
                &active_mask,
                data_shards,
                parity_shards,
                shard_len,
            )?;
            for (slot, shard) in shards.iter_mut().zip(rebuilt) {
                if slot.is_none() {
                    *slot = Some(shard);
                }
            }
        }
        return Ok(Vec::new());
    };

    let max_t = parity_shards
        .min(present.len().saturating_sub(data_shards + 1))
        .min(3);
    if max_t == 0 {
        return Err(ErasureError::InconsistentStripe);
    }

    let probe_window_for = |off: usize| -> (usize, usize) {
        let w_len = 64.min(shard_len);
        let max_start = shard_len - w_len;
        let aligned_start = (off & !63).min(max_start);
        (aligned_start, w_len)
    };
    let mut probe_windows: Vec<(usize, usize)> = Vec::new();
    let init_w = probe_window_for(initial_mismatch);
    if init_w.1 < shard_len {
        probe_windows.push(init_w);
    }

    for t in 1..=max_t {
        let mut matched: Option<Vec<usize>> = None;
        let mut ambiguous = false;

        let mut test_candidate = |mask: &mut [bool],
                                  candidate: &[usize]|
         -> Result<bool, ErasureError> {
            for &idx in candidate {
                mask[idx] = false;
            }
            let mut consistent = true;
            for &(w_off, w_len) in &probe_windows {
                if find_first_slice_inconsistency(
                    shards,
                    mask,
                    data_shards,
                    parity_shards,
                    w_off,
                    w_len,
                )?
                .is_some()
                {
                    consistent = false;
                    break;
                }
            }
            if consistent
                && let Some(full_mismatch) = find_first_slice_inconsistency(
                    shards,
                    mask,
                    data_shards,
                    parity_shards,
                    0,
                    shard_len,
                )?
            {
                consistent = false;
                let new_w = probe_window_for(full_mismatch);
                if new_w.1 < shard_len && probe_windows.len() < 4 && !probe_windows.contains(&new_w)
                {
                    probe_windows.push(new_w);
                }
            }
            for &idx in candidate {
                mask[idx] = true;
            }
            if consistent {
                if matched.is_some() {
                    return Ok(true);
                }
                matched = Some(candidate.to_vec());
            }
            Ok(false)
        };

        match t {
            1 => {
                for &b0 in &present {
                    if test_candidate(&mut active_mask, &[b0])? {
                        ambiguous = true;
                        break;
                    }
                }
            }
            2 => {
                'outer2: for (i0, &b0) in present.iter().enumerate() {
                    for &b1 in &present[(i0 + 1)..] {
                        if test_candidate(&mut active_mask, &[b0, b1])? {
                            ambiguous = true;
                            break 'outer2;
                        }
                    }
                }
            }
            3 => {
                'outer3: for (i0, &b0) in present.iter().enumerate() {
                    for (off1, &b1) in present[(i0 + 1)..].iter().enumerate() {
                        for &b2 in &present[(i0 + 1 + off1 + 1)..] {
                            if test_candidate(&mut active_mask, &[b0, b1, b2])? {
                                ambiguous = true;
                                break 'outer3;
                            }
                        }
                    }
                }
            }
            _ => unreachable!(),
        }

        if ambiguous {
            return Err(ErasureError::InconsistentStripe);
        }
        if let Some(bad_indices) = matched {
            for &idx in &bad_indices {
                active_mask[idx] = false;
                shards[idx] = None;
            }
            let rebuilt = rebuild_full_stripe_from_mask(
                shards,
                &active_mask,
                data_shards,
                parity_shards,
                shard_len,
            )?;
            for (slot, shard) in shards.iter_mut().zip(rebuilt) {
                if slot.is_none() {
                    *slot = Some(shard);
                }
            }
            return Ok(bad_indices);
        }
    }

    Err(ErasureError::InconsistentStripe)
}

/// Errors returned while parsing or resolving an HTTP `Range` specification (`PR #10056`).
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum RangeError {
    #[error("invalid range header: {0}")]
    InvalidSyntax(String),
    #[error("requested range is not satisfiable")]
    NotSatisfiable,
    #[error("range offset arithmetic overflow")]
    Overflow,
}

/// HTTP `Range` byte specification (`bytes=start-end`, `bytes=start-`, or `bytes=-suffix`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum RangeSpec {
    ByteRange { start: u64, end: Option<u64> },
    Suffix { length: u64 },
}

/// Resolved inclusive byte range `[start, end_inclusive]` with exact `length`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResolvedRange {
    pub start: u64,
    pub end_inclusive: u64,
    pub length: u64,
}

impl RangeSpec {
    /// Parse a single HTTP `Range: bytes=...` header value.
    pub fn parse(header: &str) -> Result<Self, RangeError> {
        let trimmed = header.trim();
        let spec = trimmed
            .strip_prefix("bytes=")
            .ok_or_else(|| RangeError::InvalidSyntax(trimmed.to_string()))?;
        if spec.contains(',') {
            return Err(RangeError::InvalidSyntax(
                "multipart byte ranges are not supported".to_string(),
            ));
        }
        let (raw_start, raw_end) = spec
            .split_once('-')
            .ok_or_else(|| RangeError::InvalidSyntax(trimmed.to_string()))?;
        if raw_start.is_empty() {
            if raw_end.is_empty() {
                return Err(RangeError::InvalidSyntax(trimmed.to_string()));
            }
            let length = raw_end.parse::<u64>().map_err(|_| RangeError::Overflow)?;
            return Ok(Self::Suffix { length });
        }
        let start = raw_start.parse::<u64>().map_err(|_| RangeError::Overflow)?;
        let end = if raw_end.is_empty() {
            None
        } else {
            let parsed_end = raw_end.parse::<u64>().map_err(|_| RangeError::Overflow)?;
            if parsed_end < start {
                return Err(RangeError::InvalidSyntax(format!(
                    "start ({start}) > end ({parsed_end})"
                )));
            }
            Some(parsed_end)
        };
        Ok(Self::ByteRange { start, end })
    }

    /// Resolve against an object of size `object_len` using overflow-safe arithmetic.
    ///
    /// Per RFC 9110 and `rustfs/rustfs#10056`, any range (including suffix ranges
    /// `bytes=-N`) on a 0-byte object returns `Err(RangeError::NotSatisfiable)` (`416`).
    pub fn resolve(&self, object_len: u64) -> Result<ResolvedRange, RangeError> {
        if object_len == 0 {
            return Err(RangeError::NotSatisfiable);
        }
        match *self {
            Self::Suffix { length } => {
                if length == 0 {
                    return Err(RangeError::NotSatisfiable);
                }
                let len = length.min(object_len);
                let start = object_len.checked_sub(len).ok_or(RangeError::Overflow)?;
                let end_inclusive = object_len
                    .checked_sub(1)
                    .ok_or(RangeError::NotSatisfiable)?;
                Ok(ResolvedRange {
                    start,
                    end_inclusive,
                    length: len,
                })
            }
            Self::ByteRange { start, end } => {
                if start >= object_len {
                    return Err(RangeError::NotSatisfiable);
                }
                let max_end = object_len - 1;
                let end_inclusive = match end {
                    Some(e) => {
                        if e < start {
                            return Err(RangeError::InvalidSyntax(format!(
                                "start ({start}) > end ({e})"
                            )));
                        }
                        e.min(max_end)
                    }
                    None => max_end,
                };
                let length = end_inclusive
                    .checked_sub(start)
                    .and_then(|d| d.checked_add(1))
                    .ok_or(RangeError::Overflow)?;
                Ok(ResolvedRange {
                    start,
                    end_inclusive,
                    length,
                })
            }
        }
    }

    /// Signed `i64` validation mirror of `HTTPRangeSpec::resolve_i64` (`#10056`),
    /// guarding `i64::MIN` negation and offset addition overflows.
    pub fn resolve_signed_i64(
        is_suffix_length: bool,
        start: i64,
        end: i64,
        res_size: i64,
    ) -> Result<ResolvedRange, RangeError> {
        if res_size <= 0 {
            return Err(RangeError::NotSatisfiable);
        }
        if is_suffix_length {
            let suffix_len = if start < 0 {
                start.checked_neg().ok_or(RangeError::Overflow)?
            } else {
                start
            };
            if suffix_len <= 0 {
                return Err(RangeError::NotSatisfiable);
            }
            let len = suffix_len.min(res_size);
            let resolved_start = res_size.checked_sub(len).ok_or(RangeError::Overflow)?;
            let start_u = u64::try_from(resolved_start).map_err(|_| RangeError::Overflow)?;
            let len_u = u64::try_from(len).map_err(|_| RangeError::Overflow)?;
            let end_inclusive = start_u
                .checked_add(len_u)
                .and_then(|v| v.checked_sub(1))
                .ok_or(RangeError::Overflow)?;
            return Ok(ResolvedRange {
                start: start_u,
                end_inclusive,
                length: len_u,
            });
        }
        if start < 0 || end < -1 || (end > -1 && start > end) {
            return Err(RangeError::InvalidSyntax(format!(
                "invalid signed range start={start}, end={end}"
            )));
        }
        if start >= res_size {
            return Err(RangeError::NotSatisfiable);
        }
        let len = if end == -1 {
            res_size.checked_sub(start).ok_or(RangeError::Overflow)?
        } else {
            let clamped = end.min(res_size - 1);
            clamped
                .checked_sub(start)
                .and_then(|d| d.checked_add(1))
                .ok_or(RangeError::Overflow)?
        };
        let start_u = u64::try_from(start).map_err(|_| RangeError::Overflow)?;
        let len_u = u64::try_from(len).map_err(|_| RangeError::Overflow)?;
        let end_inclusive = start_u
            .checked_add(len_u)
            .and_then(|v| v.checked_sub(1))
            .ok_or(RangeError::Overflow)?;
        Ok(ResolvedRange {
            start: start_u,
            end_inclusive,
            length: len_u,
        })
    }

    /// Slice an in-memory payload according to this `RangeSpec`.
    pub fn slice_bytes<'a>(&self, payload: &'a [u8]) -> Result<(u16, &'a [u8]), RangeError> {
        let resolved = self.resolve(payload.len() as u64)?;
        let start = usize::try_from(resolved.start).map_err(|_| RangeError::Overflow)?;
        let end = usize::try_from(resolved.end_inclusive).map_err(|_| RangeError::Overflow)?;
        Ok((206, &payload[start..=end]))
    }

    /// Map a resolved range outcome to an HTTP status code (`206`, `416`, or `400`).
    pub fn http_status(result: &Result<ResolvedRange, RangeError>) -> u16 {
        match result {
            Ok(_) => 206,
            Err(RangeError::NotSatisfiable) => 416,
            Err(RangeError::InvalidSyntax(_) | RangeError::Overflow) => 400,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rs_recovers_exact_bytes_across_4x4_and_3x2_erasure_combinations() {
        let payload: Vec<u8> = (0..1337).map(|i| ((i * 37 + 13) % 251) as u8).collect();

        // 4x4: k=12, m=4 -> drop 4 data shards, recover using all 4 parity shards.
        let shards = encode(&payload, 12, 4).unwrap();
        let surviving: Vec<(usize, Vec<u8>)> = shards
            .iter()
            .filter(|s| ![0, 3, 7, 11].contains(&s.index))
            .map(|s| (s.index, s.bytes.clone()))
            .collect();
        let recovered = reconstruct(&surviving, 12, 4, payload.len()).unwrap();
        assert_eq!(recovered, payload);

        // 3x2: k=3, m=3 -> drop ALL 3 data shards, recover solely from 3 parity shards!
        let shards3x2 = encode(&payload, 3, 3).unwrap();
        let parity_only: Vec<(usize, Vec<u8>)> = shards3x2[3..]
            .iter()
            .map(|s| (s.index, s.bytes.clone()))
            .collect();
        let recovered3x2 = reconstruct(&parity_only, 3, 3, payload.len()).unwrap();
        assert_eq!(recovered3x2, payload);
    }

    #[test]
    fn ec0_missing_data_shard_fails_closed_and_range_is_not_206() {
        let payload = b"ec0-range-body-0123456789".to_vec();
        let encoded = encode(&payload, 4, 0).unwrap();
        let mut slots: Vec<Option<Vec<u8>>> = encoded.into_iter().map(|s| Some(s.bytes)).collect();
        let intact = read_range(&slots, 4, 0, payload.len(), 4, 9).unwrap();
        assert_eq!(intact.status, 206);
        assert_eq!(intact.body, payload[4..9]);

        slots[2] = None;
        let decoded = decode_data(&slots, 4, 0, payload.len());
        assert!(decoded.is_err());
        let ranged = read_range(&slots, 4, 0, payload.len(), 0, 4);
        assert!(ranged.is_err());
        assert_ne!(range_http_status(&ranged), 206);
        assert_eq!(range_http_status(&ranged), 500);
    }

    #[test]
    fn ec1_rebuilds_one_missing_shard_and_fails_closed_past_parity() {
        let payload: Vec<u8> = (0..64u8).map(|i| i.wrapping_mul(9)).collect();
        let encoded = encode(&payload, 2, 1).unwrap();
        let mut slots: Vec<Option<Vec<u8>>> = encoded.into_iter().map(|s| Some(s.bytes)).collect();
        slots[0] = None;
        let recovered = decode_data(&slots, 2, 1, payload.len()).unwrap();
        assert_eq!(recovered, payload);
        slots[1] = None;
        assert!(decode_data(&slots, 2, 1, payload.len()).is_err());
        let ranged = read_range(&slots, 2, 1, payload.len(), 0, 8);
        assert_ne!(range_http_status(&ranged), 206);
    }

    #[test]
    fn reconstruct_rejects_out_of_bounds_and_duplicate_shard_indices() {
        let payload = b"erasure-bounds-and-dedup-check-payload".to_vec();
        let shards = encode(&payload, 3, 2).unwrap();

        let oob = vec![
            (0, shards[0].bytes.clone()),
            (5, shards[1].bytes.clone()),
            (2, shards[2].bytes.clone()),
        ];
        assert_eq!(
            reconstruct(&oob, 3, 2, payload.len()),
            Err(ErasureError::InvalidParams { data: 3, parity: 2 })
        );

        let dup_insufficient = vec![
            (0, shards[0].bytes.clone()),
            (0, shards[0].bytes.clone()),
            (1, shards[1].bytes.clone()),
        ];
        assert_eq!(
            reconstruct(&dup_insufficient, 3, 2, payload.len()),
            Err(ErasureError::InsufficientShards {
                needed: 3,
                available: 2,
            })
        );

        let dup_recoverable = vec![
            (0, shards[0].bytes.clone()),
            (0, shards[0].bytes.clone()),
            (3, shards[3].bytes.clone()),
            (4, shards[4].bytes.clone()),
        ];
        assert_eq!(
            reconstruct(&dup_recoverable, 3, 2, payload.len()).unwrap(),
            payload
        );
    }

    #[test]
    fn verify_and_localize_corrupt_shards_matches_rustfs_k_plus_1_and_fail_closed_rules() {
        let target: Vec<u8> = (0..3072).map(|i| ((i * 41 + 19) % 251) as u8).collect();
        let donor: Vec<u8> = (0..3072).map(|i| ((i * 73 + 97) % 251) as u8).collect();
        let target_shards = encode(&target, 12, 4).unwrap();
        let donor_shards = encode(&donor, 12, 4).unwrap();

        // 1. Negative control: naive k-shard decode on a swapped data shard with forged
        //    per-shard checksum silently accepts donor-contaminated bytes!
        let mut forged_available: Vec<(usize, Vec<u8>)> = target_shards
            .iter()
            .map(|s| (s.index, s.bytes.clone()))
            .collect();
        forged_available[0].1 = donor_shards[0].bytes.clone();
        let naive_decoded = reconstruct(&forged_available, 12, 4, target.len()).unwrap();
        assert_ne!(
            naive_decoded, target,
            "naive k-shard decode must accept donor-contaminated data without cross-shard parity verification"
        );

        // 2. Single swapped data OR parity shard on 12+4 -> uniquely localized and repaired.
        for swapped_idx in [0usize, 5, 11, 12, 15] {
            let mut stripe: Vec<Option<Vec<u8>>> = target_shards
                .iter()
                .map(|s| Some(s.bytes.clone()))
                .collect();
            stripe[swapped_idx] = Some(donor_shards[swapped_idx].bytes.clone());
            let bad = verify_and_localize_corrupt_shards(&mut stripe, 12, 4).unwrap();
            assert_eq!(bad, vec![swapped_idx]);
            for (idx, expected) in target_shards.iter().enumerate() {
                assert_eq!(stripe[idx].as_ref(), Some(&expected.bytes));
            }
        }

        // 3. Two and three swapped shards on 12+4 (s - t = 14 >= 13 and 13 >= 13) -> localized.
        let mut two_swapped: Vec<Option<Vec<u8>>> = target_shards
            .iter()
            .map(|s| Some(s.bytes.clone()))
            .collect();
        two_swapped[2] = Some(donor_shards[2].bytes.clone());
        two_swapped[14] = Some(donor_shards[14].bytes.clone());
        assert_eq!(
            verify_and_localize_corrupt_shards(&mut two_swapped, 12, 4).unwrap(),
            vec![2, 14]
        );

        let mut three_swapped: Vec<Option<Vec<u8>>> = target_shards
            .iter()
            .map(|s| Some(s.bytes.clone()))
            .collect();
        for idx in [1, 7, 13] {
            three_swapped[idx] = Some(donor_shards[idx].bytes.clone());
        }
        assert_eq!(
            verify_and_localize_corrupt_shards(&mut three_swapped, 12, 4).unwrap(),
            vec![1, 7, 13]
        );
        for (idx, expected) in target_shards.iter().enumerate() {
            assert_eq!(three_swapped[idx].as_ref(), Some(&expected.bytes));
        }

        // 4. Fail closed when s - t <= k:
        //    (a) 4 swapped shards on 12+4 leaves only 12 == k authentic shards.
        let mut four_swapped: Vec<Option<Vec<u8>>> = target_shards
            .iter()
            .map(|s| Some(s.bytes.clone()))
            .collect();
        for idx in [0, 3, 7, 13] {
            four_swapped[idx] = Some(donor_shards[idx].bytes.clone());
        }
        assert_eq!(
            verify_and_localize_corrupt_shards(&mut four_swapped, 12, 4),
            Err(ErasureError::InconsistentStripe)
        );

        //    (b) Ambiguous s - t == k: 3 offline + 1 swapped (13 present) on 12+4.
        let mut ambiguous: Vec<Option<Vec<u8>>> = target_shards
            .iter()
            .map(|s| Some(s.bytes.clone()))
            .collect();
        ambiguous[13] = None;
        ambiguous[14] = None;
        ambiguous[15] = None;
        ambiguous[0] = Some(donor_shards[0].bytes.clone());
        assert_eq!(
            verify_and_localize_corrupt_shards(&mut ambiguous, 12, 4),
            Err(ErasureError::InconsistentStripe)
        );
    }
}
