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

//! Independent S3 Express One Zone (Directory Buckets) reference oracle and
//! deterministic simulated cluster model (`DST-01..DST-07`).
//!
//! Architecture separation:
//! - [`ExpressSimCluster`] models the distributed RustFS S3 Express storage
//!   cluster aligned with `rustfs/rustfs#10340`: conditional ECStore
//!   `PutObject` persistence of `.rustfs.sys/s3express/state.json` and
//!   `.rustfs.sys/s3express/revocation.json` serialized under namespace lock
//!   `s3express/zonal-log.lock`, the all-pool system-key read barrier,
//!   `WATERMARK_LEASE_SECS = 30` local node freshness leases +
//!   `MAX_PLAUSIBLE_CLOCK_JUMP_SECS = 600` / `DEFAULT_SESSION_TTL_SECS = 300`
//!   clock-spike self-healing, `__rustfs_dir_internal__/` physical segment keys
//!   with `SetDisks::delete_directory_segment` complete-cohort deletion,
//!   checkpoint schema `v7` (`gc_queue`) -> `v8` (`directory_operations`,
//!   `append-page-v1`/`append-data-v1`, Unix `directory_zone_digest`), GF(2^8)
//!   Reed-Solomon erasure-coded segment shards over real [`SimDiskIo`] drives
//!   shared with [`SimCluster`], and cancel-safe RAII lock/tx guards.
//! - [`ExpressReferenceOracle`] is a completely independent mathematical
//!   specification ledger that shares ZERO decision functions with
//!   [`ExpressSimCluster`] and checks every S3 Express invariant independently.

use crate::ecstore::SimCluster;
use crate::erasure::{encode as rs_encode, reconstruct as rs_reconstruct, sha256_hex};
use crate::oracle::{ConsistencyOracle, InvariantViolation};
use crate::topology::TopologySpec;
use bytes::Bytes;
use rustfs_dst_faults::crash::{CrashPoint, CrashRegistry};
use rustfs_dst_faults::probe::ProbeRegistry;
use rustfs_dst_runtime::clock::{Clock, SimClock};
use rustfs_dst_runtime::disk::{CrashSemantics, DiskError, DiskIo, SimDiskIo};
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

// ===========================================================================
// 1. CRC-64/NVME (0x9A6C_9329_AC4B_C9B5) + Incremental Combine + CRC-32C
// ===========================================================================

/// Reflected CRC-64/NVME polynomial defined by NVM Express.
pub const CRC64_NVME_POLY: u64 = 0x9A6C_9329_AC4B_C9B5;

/// Reflected CRC-32C (Castagnoli / iSCSI) polynomial matching RustFS `RXWL`/`RXSN`.
pub const CRC32C_POLY: u32 = 0x82F6_3B78;

const fn build_crc64_nvme_table() -> [u64; 256] {
    let mut table = [0u64; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u64;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC64_NVME_POLY;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const fn build_crc32c_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC64_NVME_TABLE: [u64; 256] = build_crc64_nvme_table();
const CRC32C_TABLE: [u32; 256] = build_crc32c_table();

/// Compute standard CRC-64/NVME checksum (init = `!0`, xorout = `!0`).
pub fn crc64nvme(data: &[u8]) -> u64 {
    let mut crc = !0u64;
    for &byte in data {
        let idx = ((crc ^ u64::from(byte)) & 0xFF) as usize;
        crc = CRC64_NVME_TABLE[idx] ^ (crc >> 8);
    }
    !crc
}

/// Compute standard CRC-32C (Castagnoli / iSCSI) checksum matching RustFS `consensus.rs`.
pub fn crc32c(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in data {
        let idx = ((crc ^ u32::from(byte)) & 0xFF) as usize;
        crc = CRC32C_TABLE[idx] ^ (crc >> 8);
    }
    !crc
}

fn gf2_matrix_times_64(mat: &[u64; 64], mut vec: u64) -> u64 {
    let mut sum = 0u64;
    let mut idx = 0usize;
    while vec != 0 {
        if (vec & 1) != 0 {
            sum ^= mat[idx];
        }
        vec >>= 1;
        idx += 1;
    }
    sum
}

fn gf2_matrix_square_64(square: &mut [u64; 64], mat: &[u64; 64]) {
    for n in 0..64 {
        square[n] = gf2_matrix_times_64(mat, mat[n]);
    }
}

/// Incrementally combine two CRC-64/NVME checksums `crc1 = crc64nvme(A)` and
/// `crc2 = crc64nvme(B)` where `len2 = B.len()`, producing `crc64nvme(A || B)`
/// without re-reading `A`.
pub fn crc64nvme_combine(mut crc1: u64, crc2: u64, mut len2: u64) -> u64 {
    if len2 == 0 {
        return crc1;
    }
    let mut even = [0u64; 64];
    let mut odd = [0u64; 64];

    odd[0] = CRC64_NVME_POLY;
    let mut row = 1u64;
    for slot in odd.iter_mut().skip(1) {
        *slot = row;
        row <<= 1;
    }

    gf2_matrix_square_64(&mut even, &odd);
    gf2_matrix_square_64(&mut odd, &even);

    loop {
        gf2_matrix_square_64(&mut even, &odd);
        if (len2 & 1) != 0 {
            crc1 = gf2_matrix_times_64(&even, crc1);
        }
        len2 >>= 1;
        if len2 == 0 {
            break;
        }

        gf2_matrix_square_64(&mut odd, &even);
        if (len2 & 1) != 0 {
            crc1 = gf2_matrix_times_64(&odd, crc1);
        }
        len2 >>= 1;
        if len2 == 0 {
            break;
        }
    }

    crc1 ^ crc2
}

// ===========================================================================
// 2. RustFS-Aligned RXWL (WAL) & RXSN (Snapshot) Framing Codec
// ===========================================================================

/// WAL record magic matching `rustfs/crates/s3express/src/consensus.rs`.
pub const WAL_MAGIC: [u8; 4] = *b"RXWL";
/// WAL record header: `magic(4) + payload_len(4 BE) + term(8 BE) + index(8 BE) + crc32c(4 BE)`.
pub const WAL_HEADER_LEN: usize = 28;
/// Snapshot magic matching `rustfs/crates/s3express/src/consensus.rs`.
pub const SNAP_MAGIC: [u8; 4] = *b"RXSN";
/// Snapshot header: `magic(4) + crc32c(4 BE)`.
pub const SNAP_HEADER_LEN: usize = 8;
/// Upper bound rejecting corrupt length fields without unbounded allocation.
pub const FRAMED_MAX_RECORD_LEN: usize = 4 * 1024 * 1024;

/// Decoded valid `RXWL` WAL record from a durable disk file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FramedRecord {
    pub index: u64,
    pub term: u64,
    pub payload: Vec<u8>,
    pub payload_crc64: u64,
    pub payload_sha256: String,
    pub start_offset: usize,
    pub encoded_len: usize,
}

/// Decoded verified `RXSN` snapshot payload matching RustFS `ZonalSnapshot`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZonalSnapshotRecord {
    pub last_included_term: u64,
    pub last_included_index: u64,
    pub state_bytes: Vec<u8>,
}

/// Diagnostic reason an `RXWL` WAL or `RXSN` snapshot record was rejected on recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TornRecordReason {
    TruncatedHeader,
    BadMagic,
    LengthOutOfBounds,
    TruncatedPayload,
    Crc32cMismatch,
    InvalidSnapshotBody,
    NonMonotonicIndex,
}

/// Result of decoding a stream of `RXWL` WAL records on recovery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FramedDecodeResult {
    pub records: Vec<FramedRecord>,
    pub valid_prefix_bytes: usize,
    pub torn_at_offset: Option<usize>,
    pub torn_reason: Option<TornRecordReason>,
}

fn wal_crc32c(payload_len: u32, term: u64, index: u64, payload: &[u8]) -> u32 {
    let mut input = Vec::with_capacity(20 + payload.len());
    input.extend_from_slice(&payload_len.to_be_bytes());
    input.extend_from_slice(&term.to_be_bytes());
    input.extend_from_slice(&index.to_be_bytes());
    input.extend_from_slice(payload);
    crc32c(&input)
}

/// Encode a single `RXWL` WAL record matching RustFS `consensus::encode_wal_record`:
/// `[RXWL: 4B][payload_len: 4B BE][term: 8B BE][index: 8B BE][crc32c: 4B BE][payload: N]`.
pub fn encode_framed_record(index: u64, term: u64, payload: &[u8]) -> Vec<u8> {
    let len_u32 = u32::try_from(payload.len()).expect("WAL payload fits in u32");
    let crc = wal_crc32c(len_u32, term, index, payload);
    let mut out = Vec::with_capacity(WAL_HEADER_LEN + payload.len());
    out.extend_from_slice(&WAL_MAGIC);
    out.extend_from_slice(&len_u32.to_be_bytes());
    out.extend_from_slice(&term.to_be_bytes());
    out.extend_from_slice(&index.to_be_bytes());
    out.extend_from_slice(&crc.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Decode a contiguous stream of `RXWL` WAL records, stopping at the first torn,
/// truncated, zeroed, corrupted, or non-monotonic record without panicking.
pub fn decode_framed_stream(raw: &[u8]) -> FramedDecodeResult {
    let mut records = Vec::new();
    let mut pos = 0usize;
    let mut last_index = 0u64;

    while pos < raw.len() {
        let remaining = raw.len() - pos;
        if remaining < WAL_HEADER_LEN {
            return FramedDecodeResult {
                records,
                valid_prefix_bytes: pos,
                torn_at_offset: Some(pos),
                torn_reason: Some(TornRecordReason::TruncatedHeader),
            };
        }
        let hdr = &raw[pos..pos + WAL_HEADER_LEN];
        if hdr[0..4] != WAL_MAGIC {
            return FramedDecodeResult {
                records,
                valid_prefix_bytes: pos,
                torn_at_offset: Some(pos),
                torn_reason: Some(TornRecordReason::BadMagic),
            };
        }
        let payload_len = u32::from_be_bytes(hdr[4..8].try_into().unwrap()) as usize;
        let term = u64::from_be_bytes(hdr[8..16].try_into().unwrap());
        let index = u64::from_be_bytes(hdr[16..24].try_into().unwrap());
        let stored_crc = u32::from_be_bytes(hdr[24..28].try_into().unwrap());

        if payload_len > FRAMED_MAX_RECORD_LEN {
            return FramedDecodeResult {
                records,
                valid_prefix_bytes: pos,
                torn_at_offset: Some(pos),
                torn_reason: Some(TornRecordReason::LengthOutOfBounds),
            };
        }
        let Some(record_total) = payload_len.checked_add(WAL_HEADER_LEN) else {
            return FramedDecodeResult {
                records,
                valid_prefix_bytes: pos,
                torn_at_offset: Some(pos),
                torn_reason: Some(TornRecordReason::LengthOutOfBounds),
            };
        };
        if remaining < record_total {
            return FramedDecodeResult {
                records,
                valid_prefix_bytes: pos,
                torn_at_offset: Some(pos),
                torn_reason: Some(TornRecordReason::TruncatedPayload),
            };
        }
        let payload = &raw[pos + WAL_HEADER_LEN..pos + record_total];
        let actual_crc = wal_crc32c(payload_len as u32, term, index, payload);
        if actual_crc != stored_crc {
            return FramedDecodeResult {
                records,
                valid_prefix_bytes: pos,
                torn_at_offset: Some(pos),
                torn_reason: Some(TornRecordReason::Crc32cMismatch),
            };
        }
        if index <= last_index {
            return FramedDecodeResult {
                records,
                valid_prefix_bytes: pos,
                torn_at_offset: Some(pos),
                torn_reason: Some(TornRecordReason::NonMonotonicIndex),
            };
        }
        last_index = index;
        records.push(FramedRecord {
            index,
            term,
            payload: payload.to_vec(),
            payload_crc64: crc64nvme(payload),
            payload_sha256: sha256_hex(payload),
            start_offset: pos,
            encoded_len: record_total,
        });
        pos += record_total;
    }

    FramedDecodeResult {
        records,
        valid_prefix_bytes: pos,
        torn_at_offset: None,
        torn_reason: None,
    }
}

/// Encode an `RXSN` snapshot matching RustFS `consensus::encode_snapshot`:
/// `[RXSN: 4B][crc32c: 4B BE][json_body: N]`.
pub fn encode_snapshot_record(snap: &ZonalSnapshotRecord) -> Vec<u8> {
    let body = serde_json::to_vec(snap).expect("serialize ZonalSnapshotRecord");
    let crc = crc32c(&body);
    let mut out = Vec::with_capacity(SNAP_HEADER_LEN + body.len());
    out.extend_from_slice(&SNAP_MAGIC);
    out.extend_from_slice(&crc.to_be_bytes());
    out.extend_from_slice(&body);
    out
}

/// Decode and CRC32C-verify an `RXSN` snapshot without panicking on torn/corrupt bytes.
pub fn decode_snapshot_record(raw: &[u8]) -> Result<ZonalSnapshotRecord, TornRecordReason> {
    if raw.len() < SNAP_HEADER_LEN {
        return Err(TornRecordReason::TruncatedHeader);
    }
    if raw[0..4] != SNAP_MAGIC {
        return Err(TornRecordReason::BadMagic);
    }
    let stored_crc = u32::from_be_bytes(raw[4..8].try_into().unwrap());
    let body = &raw[SNAP_HEADER_LEN..];
    if crc32c(body) != stored_crc {
        return Err(TornRecordReason::Crc32cMismatch);
    }
    serde_json::from_slice(body).map_err(|_| TornRecordReason::InvalidSnapshotBody)
}

// ===========================================================================
// 3. Domain Types & Protocol Limits for S3 Express One Zone
// ===========================================================================

/// Capability flags mirroring `cluster/fleet_capabilities.rs`.
pub const CAP_EXPRESS_READ_V1: u32 = 1 << 0;
pub const CAP_EXPRESS_WRITE_V1: u32 = 1 << 1;

/// Default S3 Express session TTL in seconds (`crates/s3express/src/session.rs`).
pub const DEFAULT_SESSION_TTL_SECS: i64 = 300;

/// Default S3 Express session TTL (5 minutes = 300,000 ms).
pub const EXPRESS_SESSION_TTL_MS: i64 = DEFAULT_SESSION_TTL_SECS * 1_000;

/// Local node revocation watermark freshness lease (`crates/s3express/src/session.rs`).
pub const WATERMARK_LEASE_SECS: i64 = 30;
pub const WATERMARK_LEASE_MS: i64 = WATERMARK_LEASE_SECS * 1_000;

/// Maximum forward wall-clock jump (seconds) treated as plausible drift before immediate reset on step-back.
pub const MAX_PLAUSIBLE_CLOCK_JUMP_SECS: u64 = 600;
pub const MAX_PLAUSIBLE_CLOCK_JUMP_MS: u64 = MAX_PLAUSIBLE_CLOCK_JUMP_SECS * 1_000;

/// System metadata bucket & authoritative S3 Express keys (`docs/architecture/s3-express-persistence.md`).
pub const EXPRESS_SYS_BUCKET: &str = ".rustfs.sys";
pub const EXPRESS_STATE_OBJECT_KEY: &str = "s3express/state.json";
pub const EXPRESS_STATE_DISK_PATH: &str = ".rustfs.sys/s3express/state.json";
pub const EXPRESS_REVOCATION_OBJECT_KEY: &str = "s3express/revocation.json";
pub const EXPRESS_REVOCATION_DISK_PATH: &str = ".rustfs.sys/s3express/revocation.json";
/// Shared namespace publication lock (contains no replayable log).
pub const EXPRESS_ZONAL_LOCK_KEY: &str = "s3express/zonal-log.lock";
/// Internal physical storage namespace prefix (`crates/s3express/src/naming.rs`).
pub const INTERNAL_PHYSICAL_NAMESPACE_PREFIX: &str = "__rustfs_dir_internal__";

/// Checkpoint schema versions (`v7` carries `gc_queue`; `v8` carries `directory_operations`).
pub const CHECKPOINT_SCHEMA_V7: u32 = 7;
pub const CHECKPOINT_SCHEMA_V8: u32 = 8;

/// Inline storage threshold used to exercise inline -> immutable-segment promotion.
pub const EXPRESS_INLINE_THRESHOLD_BYTES: usize = 512;

/// Cumulative part/append segment limit enforced by AWS S3 Express (`TooManyParts`).
pub const MAX_EXPRESS_PARTS: usize = 10_000;

/// Single-write payload limit enforced by AWS S3 Express (`EntityTooLarge`, 5 GiB).
pub const MAX_SINGLE_WRITE_BYTES: u64 = 5 * 1024 * 1024 * 1024;

/// Number of key-range shards in the per-bucket zonal name index.
pub const NAME_INDEX_SHARDS: usize = 4;

/// Build the canonical internal physical storage key for a directory object segment
/// matching `rustfs_s3express::naming::internal_physical_key`:
/// `__rustfs_dir_internal__/<bucket-instance>/<object-id>/seg-<id:05>/<attempt-id>`.
pub fn internal_physical_key(
    bucket_instance_id: &str,
    object_id: &str,
    segment_id: u64,
    attempt_id: &str,
) -> String {
    format!(
        "{INTERNAL_PHYSICAL_NAMESPACE_PREFIX}/{bucket_instance_id}/{object_id}/seg-{segment_id:05}/{attempt_id}"
    )
}

/// Bind the v8 directory writer probe to the ordered pool-to-AZ assignments
/// matching `rustfs_s3express::zones::directory_zone_digest`.
/// Returns `None` on non-Unix platforms or when the zone mapping is empty.
pub fn compute_directory_zone_digest(
    is_unix: bool,
    pool_count: usize,
    zones: &BTreeMap<usize, String>,
) -> Option<[u8; 32]> {
    if !is_unix || zones.is_empty() {
        return None;
    }
    let mut hash = Sha256::new();
    hash.update(b"rustfs-directory-zones-v1");
    hash.update((pool_count as u64).to_be_bytes());
    for (idx, zone) in zones {
        hash.update((*idx as u64).to_be_bytes());
        hash.update((zone.len() as u64).to_be_bytes());
        hash.update(zone.as_bytes());
    }
    Some(hash.finalize().into())
}

/// Persistent pool UUID independent of array order / index renumbering.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PoolUuid(pub String);

/// Stable physical object identifier preserved across Append and Rename.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ObjectId(pub String);

/// Bucket lifecycle states.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BucketLifecycleState {
    Creating,
    Active,
    Deleting,
    Tombstone,
}

/// Directory bucket incarnation & AZ placement binding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BucketIncarnation {
    pub bucket_name: String,
    pub incarnation_id: u64,
    pub incarnation_uuid: String,
    pub az: String,
    pub primary_pool: PoolUuid,
    pub allowed_pools: BTreeSet<PoolUuid>,
    pub binding_epoch: u64,
    pub state: BucketLifecycleState,
    #[serde(default)]
    pub min_policy_epoch: u64,
}

/// Session permission mode (`CreateSession`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionMode {
    ReadOnly,
    ReadWrite,
}

/// S3 Express session credential bound to a concrete bucket incarnation & auth epoch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionCredential {
    pub session_id: String,
    pub principal: String,
    pub bucket_name: String,
    pub bucket_incarnation: u64,
    pub mode: SessionMode,
    pub issued_at_ms: i64,
    pub expires_at_ms: i64,
    pub issued_revocation_epoch: u64,
    pub signing_key_epoch: u64,
}

/// Segment layout wire tag matching `crates/s3express/src/state.rs` (`1`, `2`,
/// `"append-page-v1"`, `"append-data-v1"`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SegmentLayout {
    LegacyV1,
    #[default]
    DirectV2,
    AppendPageV1,
    AppendDataV1,
}

impl Serialize for SegmentLayout {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::LegacyV1 => serializer.serialize_u64(1),
            Self::DirectV2 => serializer.serialize_u64(2),
            Self::AppendPageV1 => serializer.serialize_str("append-page-v1"),
            Self::AppendDataV1 => serializer.serialize_str("append-data-v1"),
        }
    }
}

impl<'de> Deserialize<'de> for SegmentLayout {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Wire {
            Num(u64),
            Tag(String),
        }
        match Wire::deserialize(deserializer)? {
            Wire::Num(1) => Ok(Self::LegacyV1),
            Wire::Num(2) => Ok(Self::DirectV2),
            Wire::Tag(s) if s == "append-page-v1" => Ok(Self::AppendPageV1),
            Wire::Tag(s) if s == "append-data-v1" => Ok(Self::AppendDataV1),
            _ => Err(serde::de::Error::custom("unknown directory segment layout")),
        }
    }
}

/// Serialize object segments using positional tuple encoding for v8 `"append-data-v1"`
/// entries and standard struct maps for direct/legacy/index-page descriptors, matching
/// `serialize_object_segments` in `crates/s3express/src/state.rs`.
fn serialize_manifest_segments<S: serde::Serializer>(
    segments: &[SegmentDescriptor],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeSeq;
    let positional = serializer.is_human_readable();
    let mut seq = serializer.serialize_seq(Some(segments.len()))?;
    for s in segments {
        if positional && s.layout_gen == SegmentLayout::AppendDataV1 {
            seq.serialize_element(&(
                s.segment_id,
                &s.attempt_id,
                s.offset,
                s.length,
                s.crc64nvme,
                &s.sha256,
                &s.pool_uuid,
                s.set_index,
                &s.physical_key,
                s.layout_gen,
                &s.encryption_nonce,
                s.inline,
                s.data_shards,
                s.parity_shards,
                &s.shard_hashes,
            ))?;
        } else {
            seq.serialize_element(s)?;
        }
    }
    seq.end()
}

type PositionalSegmentTuple = (
    u64,
    String,
    u64,
    u64,
    u64,
    String,
    PoolUuid,
    usize,
    String,
    SegmentLayout,
    String,
    bool,
    usize,
    usize,
    Vec<String>,
);

fn deserialize_manifest_segments<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<SegmentDescriptor>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Elem {
        Map(SegmentDescriptor),
        Positional(PositionalSegmentTuple),
    }
    let raw = Vec::<Elem>::deserialize(deserializer)?;
    Ok(raw
        .into_iter()
        .map(|elem| match elem {
            Elem::Map(seg) => seg,
            Elem::Positional((
                segment_id,
                attempt_id,
                offset,
                length,
                crc64nvme,
                sha256,
                pool_uuid,
                set_index,
                physical_key,
                layout_gen,
                encryption_nonce,
                inline,
                data_shards,
                parity_shards,
                shard_hashes,
            )) => SegmentDescriptor {
                segment_id,
                attempt_id,
                offset,
                length,
                crc64nvme,
                sha256,
                pool_uuid,
                set_index,
                physical_key,
                layout_gen,
                encryption_nonce,
                inline,
                data_shards,
                parity_shards,
                shard_hashes,
            },
        })
        .collect())
}

/// Immutable physical erasure-coded segment descriptor inside an object's manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SegmentDescriptor {
    pub segment_id: u64,
    pub attempt_id: String,
    pub offset: u64,
    pub length: u64,
    pub crc64nvme: u64,
    pub sha256: String,
    pub pool_uuid: PoolUuid,
    pub set_index: usize,
    pub physical_key: String,
    #[serde(default)]
    pub layout_gen: SegmentLayout,
    pub encryption_nonce: String,
    pub inline: bool,
    pub data_shards: usize,
    pub parity_shards: usize,
    /// Per-drive Reed-Solomon shard SHA-256 digests (`len == data_shards + parity_shards`).
    pub shard_hashes: Vec<String>,
}

/// Complete manifest for a directory bucket object generation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectManifest {
    pub object_id: ObjectId,
    pub bucket_incarnation: u64,
    pub content_generation: u64,
    pub logical_length: u64,
    pub cumulative_parts: usize,
    #[serde(
        serialize_with = "serialize_manifest_segments",
        deserialize_with = "deserialize_manifest_segments"
    )]
    pub segments: Vec<SegmentDescriptor>,
    pub full_crc64nvme: u64,
    pub full_sha256: String,
    pub etag: String,
    pub last_modified_ms: i64,
    pub encryption_key_id: String,
    pub format_version: u32,
}

/// One entry in the sharded zonal name index.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NameIndexEntry {
    pub key: String,
    pub shard_id: usize,
    pub name_revision: u64,
    pub manifest: ObjectManifest,
}

/// Outcome recorded atomically in the zonal idempotency ledger for RenameObject.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RenameDecisionOutcome {
    Committed {
        src_object_id: ObjectId,
        replaced_object_id: Option<ObjectId>,
        content_generation: u64,
        dst_name_revision: u64,
    },
    Rejected(String),
}

/// Durable idempotency token record committed in the same zonal log entry as Rename.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdempotencyRecord {
    pub client_token: String,
    pub caller: String,
    pub bucket_incarnation: u64,
    pub request_fingerprint: String,
    pub decision_log_index: u64,
    pub outcome: RenameDecisionOutcome,
}

/// All 8 AWS S3 Express `RenameObject` conditional headers (4 destination + 4 source).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenameConditions {
    // Destination preconditions (4):
    pub dst_if_match: Option<String>,
    pub dst_if_none_match: Option<String>,
    pub dst_if_modified_since_ms: Option<i64>,
    pub dst_if_unmodified_since_ms: Option<i64>,
    // Source preconditions (4):
    pub src_if_match: Option<String>,
    pub src_if_none_match: Option<String>,
    pub src_if_modified_since_ms: Option<i64>,
    pub src_if_unmodified_since_ms: Option<i64>,
}

/// Validate AWS S3 Express `ClientToken`: 1..=64 bytes, visible ASCII `33..=126`.
pub fn validate_client_token(token: &str) -> Result<(), ExpressError> {
    let bytes = token.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return Err(ExpressError::InvalidClientToken(format!(
            "ClientToken length {} must be in 1..=64",
            bytes.len()
        )));
    }
    if !bytes.iter().all(|&b| (33..=126).contains(&b)) {
        return Err(ExpressError::InvalidClientToken(
            "ClientToken must contain only visible ASCII bytes 33..=126".to_string(),
        ));
    }
    Ok(())
}

/// Normalize quoted or unquoted ETag strings for comparison.
fn normalize_etag(raw: &str) -> &str {
    raw.trim().trim_matches('"')
}

/// Validate single-write byte length (`<= 5 GiB`) and cumulative part count (`<= 10,000`).
pub fn validate_write_limits(
    declared_write_bytes: u64,
    resulting_parts: usize,
) -> Result<(), ExpressError> {
    if declared_write_bytes > MAX_SINGLE_WRITE_BYTES {
        return Err(ExpressError::EntityTooLarge {
            size: declared_write_bytes,
            max: MAX_SINGLE_WRITE_BYTES,
        });
    }
    if resulting_parts > MAX_EXPRESS_PARTS {
        return Err(ExpressError::TooManyParts {
            parts: resulting_parts,
            max: MAX_EXPRESS_PARTS,
        });
    }
    Ok(())
}

/// Active read lease pinning a specific object generation and its physical segments.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadLease {
    pub lease_id: u64,
    pub bucket_incarnation: u64,
    pub object_id: ObjectId,
    pub content_generation: u64,
    pub segment_attempts: BTreeSet<String>,
    pub expires_at_ms: i64,
    pub active: bool,
}

/// Generation-bound GC reclamation task deduplicated by `tx_id`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcReclaimEntry {
    pub tx_id: String,
    pub bucket_incarnation: u64,
    pub object_id: ObjectId,
    pub content_generation: u64,
    pub attempt_id: String,
    pub physical_key: String,
    pub pool_uuid: PoolUuid,
    pub enqueued_at_ms: i64,
}

/// Telemetry record emitted for every data/index/lock/heal RPC to verify AZ isolation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneRpcEvent {
    pub op: String,
    pub bucket_name: String,
    pub bucket_az: String,
    pub target_pool: PoolUuid,
    pub target_az: String,
}

/// Operation decision state stored in v8 `directory_operations` (`crates/s3express/src/state.rs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DirectoryDecision {
    Prepared,
    Commit,
    Abort,
}

/// Operation-owned physical address table entry in a v8 `s3express/state.json` checkpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryOperationRecord {
    pub tx_id: String,
    pub decision: DirectoryDecision,
    pub affected_keys: Vec<String>,
    pub bucket_incarnation: u64,
    pub bucket_instance_uuid: String,
    pub object_id: ObjectId,
    pub content_gen: u64,
    pub segments: Vec<GcReclaimEntry>,
}

/// Authoritative JSON document persisted at `.rustfs.sys/s3express/state.json`
/// via conditional ECStore `PutObject` (`If-None-Match: "*"` / `If-Match: <etag>`)
/// serialized under `s3express/zonal-log.lock`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpressStateCheckpointDoc {
    pub applied_index: u64,
    #[serde(default)]
    pub append_checksums_sanitized: bool,
    pub min_read_version: u32,
    pub activation_epoch: u64,
    #[serde(default)]
    pub pool_identities: BTreeMap<PoolUuid, String>,
    pub buckets: BTreeMap<String, BucketIncarnation>,
    #[serde(default)]
    pub deleted_instances: BTreeSet<String>,
    pub name_index: Vec<NameIndexEntry>,
    pub idempotency_ledger: Vec<IdempotencyRecord>,
    /// Present ONLY on v7 checkpoints (`None` omitted on v8 checkpoints to fence old writers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gc_queue: Option<Vec<GcReclaimEntry>>,
    /// Present ONLY on v8 checkpoints (even when empty `{}`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory_operations: Option<BTreeMap<String, DirectoryOperationRecord>>,
}

/// Validate that a serialized `s3express/state.json` checkpoint carries strictly one
/// top-level ownership marker (`"gc_queue"` for v7 or `"directory_operations"` for v8),
/// matching `validate_checkpoint_format` in `rustfs/src/app/express_usecase.rs`.
pub fn validate_checkpoint_ownership_format(raw_json: &[u8]) -> Result<u32, ExpressError> {
    let val: serde_json::Value = serde_json::from_slice(raw_json)
        .map_err(|e| ExpressError::CorruptedPayload(format!("invalid state.json JSON: {e}")))?;
    let Some(obj) = val.as_object() else {
        return Err(ExpressError::CorruptedPayload(
            "state.json root must be a JSON object".to_string(),
        ));
    };
    let has_v7 = obj.contains_key("gc_queue");
    let has_v8 = obj.contains_key("directory_operations");
    match (has_v7, has_v8) {
        (true, false) => Ok(CHECKPOINT_SCHEMA_V7),
        (false, true) => Ok(CHECKPOINT_SCHEMA_V8),
        (true, true) => Err(ExpressError::CorruptedPayload(
            "state.json must not contain both v7 gc_queue and v8 directory_operations".to_string(),
        )),
        (false, false) => Err(ExpressError::CorruptedPayload(
            "state.json missing required ownership marker (gc_queue or directory_operations)"
                .to_string(),
        )),
    }
}

/// Authoritative revocation watermark persisted at `.rustfs.sys/s3express/revocation.json`
/// via conditional ECStore `PutObject`. Local freshness lease deadlines are process-local
/// and never stored in this document.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationWatermarkDoc {
    pub global_epoch: u64,
    pub signing_key_epoch: u64,
    #[serde(default)]
    pub revoked_bucket_incarnations: BTreeSet<u64>,
    #[serde(default)]
    pub bucket_min_policy_epoch: BTreeMap<u64, u64>,
}

/// Per-disk physical predecessor precondition (`express-checkpoint-parent-v1`)
/// matching `crates/ecstore/src/disk/local/express_checkpoint.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CheckpointParentPrecondition {
    Absent,
    Present { etag: String, mod_time_ms: i64 },
    Unconfirmed,
}

/// Stored ECStore system object envelope on `SimDiskIo` for `.rustfs.sys/s3express/*`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredSystemObject {
    pub key: String,
    pub revision: u64,
    pub etag: String,
    pub mod_time_ms: i64,
    pub body_sha256: String,
    pub body: Vec<u8>,
}

/// Per-pool lookup outcome supplied to the all-pool system-key read barrier
/// (`resolve_latest_object_info_candidates_with_pool_state` in `#10340`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PoolSystemReadCandidate {
    Present(StoredSystemObject),
    DefiniteMiss,
    Failed(String),
}

/// Enforce `#10340`'s all-pool system-key read barrier for `.rustfs.sys/s3express/state.json`
/// and `.rustfs.sys/s3express/revocation.json`:
/// - Every active pool in the topology MUST supply a definite answer (`Present` or `DefiniteMiss`).
/// - An omitted pool (`candidates.len() != total_active_pools`) or any `Failed` pool blocks
///   the read even when another pool returns a readable revision.
/// - Equal-revision divergent documents fail closed (`CorruptedPayload`).
pub fn resolve_system_key_candidates(
    total_active_pools: usize,
    candidates: &[PoolSystemReadCandidate],
) -> Result<Option<StoredSystemObject>, ExpressError> {
    if candidates.len() != total_active_pools {
        return Err(ExpressError::QuorumNotMet {
            healthy: candidates.len(),
            required: total_active_pools,
        });
    }
    let mut present: Vec<&StoredSystemObject> = Vec::new();
    for cand in candidates {
        match cand {
            PoolSystemReadCandidate::Present(obj) => present.push(obj),
            PoolSystemReadCandidate::DefiniteMiss => {}
            PoolSystemReadCandidate::Failed(_) => {
                return Err(ExpressError::QuorumNotMet {
                    healthy: 0,
                    required: total_active_pools.max(1),
                });
            }
        }
    }
    let Some(max_rev) = present.iter().map(|o| o.revision).max() else {
        return Ok(None);
    };
    let winners: Vec<&StoredSystemObject> = present
        .into_iter()
        .filter(|o| o.revision == max_rev)
        .collect();
    let first = winners[0];
    if winners
        .iter()
        .skip(1)
        .any(|o| o.etag != first.etag || o.body_sha256 != first.body_sha256)
    {
        return Err(ExpressError::CorruptedPayload(
            "equal-index divergent system checkpoint detected across pools".to_string(),
        ));
    }
    Ok(Some(first.clone()))
}

/// Zonal state-machine mutation persisted atomically into `.rustfs.sys/s3express/state.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ZonalCommand {
    CreateBucket(BucketIncarnation),
    DeleteBucket {
        bucket_name: String,
        incarnation_id: u64,
    },
    ReserveAppendPrepared {
        tx_id: String,
        bucket_incarnation: u64,
        bucket_instance_uuid: String,
        object_id: ObjectId,
        proposed_gc: GcReclaimEntry,
    },
    AppendCommit {
        bucket_name: String,
        bucket_incarnation: u64,
        key: String,
        name_revision: u64,
        manifest: ObjectManifest,
        attempt_id: String,
        write_offset: Option<u64>,
        replaced_attempts: Vec<GcReclaimEntry>,
    },
    RenameCommit {
        tx_id: String,
        bucket_name: String,
        bucket_incarnation: u64,
        src_key: String,
        dst_key: String,
        dst_name_revision: u64,
        moved_manifest: ObjectManifest,
        replaced_target_gc: Vec<GcReclaimEntry>,
        idempotency: Option<IdempotencyRecord>,
    },
    DeleteObject {
        tx_id: String,
        bucket_name: String,
        bucket_incarnation: u64,
        key: String,
        gc_entries: Vec<GcReclaimEntry>,
    },
    AcknowledgeGc {
        completed_tx_ids: Vec<String>,
    },
    UpdateAuthEpoch {
        revocation_epoch: u64,
        signing_key_epoch: u64,
    },
    UpdateZoneBinding {
        bucket_name: String,
        incarnation_id: u64,
        primary_pool: PoolUuid,
        allowed_pools: BTreeSet<PoolUuid>,
        binding_epoch: u64,
        topology_epoch: u64,
    },
    MigrateManifestPool {
        bucket_incarnation: u64,
        key: String,
        manifest: ObjectManifest,
    },
    PersistMinReadVersion {
        min_read_version: u32,
        activation_epoch: u64,
    },
}

/// Errors returned by [`ExpressSimCluster`] operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExpressError {
    AuthExpired(String),
    AuthRevoked(String),
    AuthWrongIncarnation(String),
    AuthReadOnlyDenied(String),
    AuthPolicyStaleFailClosed(String),
    InvalidWriteOffset {
        expected: u64,
        got: u64,
    },
    TooManyParts {
        parts: usize,
        max: usize,
    },
    EntityTooLarge {
        size: u64,
        max: u64,
    },
    InvalidRequest(String),
    InvalidClientToken(String),
    QuorumNotMet {
        healthy: usize,
        required: usize,
    },
    ResponseDroppedIndeterminate {
        attempt_id: String,
        log_index: u64,
    },
    CrashInjected(CrashPoint),
    PreconditionFailed(String),
    IdempotencyConflict(String),
    NotFound(String),
    BucketNotEmpty(String),
    CrossAzForbidden {
        bucket_az: String,
        target_az: String,
    },
    ZoneCapacityExhausted(String),
    CannotDecommissionLastZonePool(String),
    StaleFenceRejected {
        expected_epoch: u64,
        got_epoch: u64,
    },
    CapabilityNotReady(String),
    OldNodeBlocked {
        node_version: u32,
        min_read_version: u32,
    },
    CohortIncomplete(String),
    CorruptedPayload(String),
    LockContention(String),
}

/// Result returned by a successful `put_or_append`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppendResult {
    pub object_id: ObjectId,
    pub content_generation: u64,
    pub logical_length: u64,
    pub full_crc64nvme: u64,
    pub full_sha256: String,
    pub attempt_id: String,
    pub log_index: u64,
    pub name_revision: u64,
}

/// Result returned by a successful `rename_object`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenameResult {
    pub outcome: RenameDecisionOutcome,
    pub replayed_from_ledger: bool,
    pub log_index: u64,
}

/// Result returned by `get_object`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpressReadResult {
    pub manifest: ObjectManifest,
    pub name_revision: u64,
    pub payload: Vec<u8>,
}

/// Entry in a single-page consistent LIST snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpressListedItem {
    pub key: String,
    pub object_id: ObjectId,
    pub content_generation: u64,
    pub logical_length: u64,
    pub full_crc64nvme: u64,
    pub full_sha256: String,
}

// ===========================================================================
// 4. Independent S3 Express Reference Oracle (Zero Shared Decision Logic)
// ===========================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleObjectState {
    pub object_id: ObjectId,
    pub bucket_incarnation: u64,
    pub content_generation: u64,
    pub payload: Vec<u8>,
    pub full_crc64nvme: u64,
    pub full_sha256: String,
    pub etag: String,
    pub last_modified_ms: i64,
    pub encryption_key_id: String,
    pub live_attempts: BTreeSet<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct OracleIdempotencyEntry {
    fingerprint: String,
    src_object_id: ObjectId,
    dst_key: String,
}

/// Independent mathematical reference oracle for S3 Express One Zone invariants.
///
/// Tracks committed ground-truth objects, indeterminate operations, per-offset
/// append uniqueness keyed on `(bucket_incarnation, key, generation, offset)`,
/// atomic rename dual-key transitions, revocation/incarnation auth intervals,
/// AZ isolation, capability monotonicity, framed record digests, and GC safety.
#[derive(Clone, Debug)]
pub struct ExpressReferenceOracle {
    /// Active bucket incarnations: `bucket_name -> (incarnation_id, az, allowed_pools)`.
    buckets: BTreeMap<String, (u64, String, BTreeSet<PoolUuid>)>,
    /// Retired/tombstoned bucket incarnations: `(bucket_name, incarnation_id)`.
    retired_incarnations: BTreeSet<(String, u64)>,
    /// Ground-truth committed objects keyed by `(bucket_incarnation, key)`.
    committed_objects: BTreeMap<(u64, String), OracleObjectState>,
    /// Base object creation generation per `(bucket_incarnation, key)` incremented
    /// ONLY on explicit overwrite (`write_offset: None`), delete, or rename-out, so
    /// concurrent `write_offset: Some(0)` creates share the exact same key tuple!
    key_object_generation: BTreeMap<(u64, String), u64>,
    /// Committed offset winners indexed by `(bucket_incarnation, key, generation, offset) -> attempt_id`.
    committed_offsets: BTreeMap<(u64, String, u64, u64), String>,
    /// Indeterminate pending mutations that may or may not have committed before crash/reply drop.
    indeterminate_objects: BTreeMap<(u64, String), Vec<OracleObjectState>>,
    /// Idempotency token ledger: `(bucket_incarnation, caller, token) -> entry`.
    idempotency: BTreeMap<(u64, String, String), OracleIdempotencyEntry>,
    /// Highest committed revocation epoch ever acknowledged.
    max_revocation_epoch: u64,
    /// Authoritative pool -> AZ mapping.
    pool_az: BTreeMap<PoolUuid, String>,
    /// Highest `min_read_version` durably persisted.
    persisted_min_read_version: u32,
    /// Whether `CAP_EXPRESS_WRITE_V1` is legitimately activated.
    write_gate_activated: bool,
    /// Active read leases protecting `(bucket_incarnation, attempt_id)`.
    leased_attempts: BTreeMap<u64, BTreeSet<(u64, String)>>,
    /// Durable framed record digests keyed by `(stream_name, record_index) -> (sha256, crc64)`.
    durable_framed_records: BTreeMap<(String, u64), (String, u64)>,
    /// Seen encryption nonces (must never repeat across write attempts!).
    seen_nonces: BTreeSet<String>,
    /// Accumulated invariant violations.
    violations: Vec<InvariantViolation>,
    /// CodeProbe registry.
    probes: ProbeRegistry,
}

impl ExpressReferenceOracle {
    pub fn new(probes: ProbeRegistry) -> Self {
        Self {
            buckets: BTreeMap::new(),
            retired_incarnations: BTreeSet::new(),
            committed_objects: BTreeMap::new(),
            key_object_generation: BTreeMap::new(),
            committed_offsets: BTreeMap::new(),
            indeterminate_objects: BTreeMap::new(),
            idempotency: BTreeMap::new(),
            max_revocation_epoch: 0,
            pool_az: BTreeMap::new(),
            persisted_min_read_version: 1,
            write_gate_activated: false,
            leased_attempts: BTreeMap::new(),
            durable_framed_records: BTreeMap::new(),
            seen_nonces: BTreeSet::new(),
            violations: Vec::new(),
            probes,
        }
    }

    pub fn violations(&self) -> &[InvariantViolation] {
        &self.violations
    }

    pub fn is_valid(&self) -> bool {
        self.violations.is_empty()
    }

    /// Forward any violations recorded by this independent oracle into the
    /// scenario's [`ConsistencyOracle`] so they appear in [`crate::scenarios::ScenarioReport`].
    pub fn sync_into(&self, dst: &mut ConsistencyOracle) {
        for v in &self.violations {
            dst.record_violation(&v.invariant, &v.key, &v.detail);
        }
    }

    fn fail(&mut self, invariant: &str, key: impl Into<String>, detail: impl Into<String>) {
        let k = key.into();
        let d = detail.into();
        self.probes.always(
            &format!("express.invariant.{invariant}"),
            false,
            json!({"key": k, "detail": d}),
        );
        self.violations.push(InvariantViolation {
            invariant: invariant.to_string(),
            key: k,
            detail: d,
        });
    }

    fn pass(&self, invariant: &str, details: serde_json::Value) {
        self.probes
            .always(&format!("express.invariant.{invariant}"), true, details);
    }

    pub fn register_pool_az(&mut self, pool_uuid: PoolUuid, az: impl Into<String>) {
        let az = az.into();
        if let Some(prev) = self.pool_az.get(&pool_uuid)
            && prev != &az
        {
            self.fail(
                "pool_az_immutable",
                &pool_uuid.0,
                format!("pool changed AZ from {prev} to {az}"),
            );
            return;
        }
        self.pool_az.insert(pool_uuid, az);
    }

    pub fn record_bucket_created(
        &mut self,
        bucket_name: &str,
        incarnation_id: u64,
        az: &str,
        allowed_pools: BTreeSet<PoolUuid>,
    ) {
        if let Some((prev_inc, _, _)) = self.buckets.get(bucket_name)
            && incarnation_id <= *prev_inc
        {
            self.fail(
                "bucket_incarnation_monotonic",
                bucket_name,
                format!("non-monotonic incarnation {incarnation_id} <= {prev_inc}"),
            );
        }
        if self
            .retired_incarnations
            .contains(&(bucket_name.to_string(), incarnation_id))
        {
            self.fail(
                "bucket_incarnation_no_reuse",
                bucket_name,
                format!("reused tombstoned incarnation {incarnation_id}"),
            );
        }
        self.buckets.insert(
            bucket_name.to_string(),
            (incarnation_id, az.to_string(), allowed_pools),
        );
    }

    pub fn record_bucket_deleted(&mut self, bucket_name: &str, incarnation_id: u64) {
        self.retired_incarnations
            .insert((bucket_name.to_string(), incarnation_id));
        if let Some((cur, _, _)) = self.buckets.get(bucket_name)
            && *cur == incarnation_id
        {
            self.buckets.remove(bucket_name);
        }
        self.committed_objects
            .retain(|(inc, _), _| *inc != incarnation_id);
        self.indeterminate_objects
            .retain(|(inc, _), _| *inc != incarnation_id);
        self.key_object_generation
            .retain(|(inc, _), _| *inc != incarnation_id);
    }

    pub fn record_encryption_nonce(&mut self, attempt_id: &str, nonce: &str) {
        let unique = self.seen_nonces.insert(nonce.to_string());
        if !unique {
            self.fail(
                "unique_encryption_nonce",
                attempt_id,
                format!("encryption nonce {nonce} reused across write attempts"),
            );
        } else {
            self.pass("unique_encryption_nonce", json!({"attempt_id": attempt_id}));
        }
    }

    fn current_key_generation(&self, bucket_incarnation: u64, key: &str) -> u64 {
        self.key_object_generation
            .get(&(bucket_incarnation, key.to_string()))
            .copied()
            .unwrap_or(0)
    }

    fn bump_key_generation(&mut self, bucket_incarnation: u64, key: &str) -> u64 {
        let next = self.current_key_generation(bucket_incarnation, key) + 1;
        self.key_object_generation
            .insert((bucket_incarnation, key.to_string()), next);
        next
    }

    /// Record a committed overwrite `PutObject` (`write_offset == None`) or
    /// offset-checked `AppendObject` (`write_offset == Some(offset)`), enforcing:
    /// - Single winner per `(bucket_incarnation, key, generation, offset)` including
    ///   concurrent `Some(0)` create-only appends (even with different `ObjectId`s!)
    /// - Strict offset continuity (`offset == prev.payload.len()`)
    /// - Exact incremental `crc64nvme_combine` and full `sha256` match
    #[allow(clippy::too_many_arguments)]
    pub fn record_append_committed(
        &mut self,
        bucket_incarnation: u64,
        key: &str,
        object_id: ObjectId,
        content_generation: u64,
        write_offset: Option<u64>,
        delta: &[u8],
        attempt_id: &str,
        reported_crc64: u64,
        reported_sha256: &str,
        etag: &str,
        last_modified_ms: i64,
        encryption_key_id: &str,
    ) {
        let map_key = (bucket_incarnation, key.to_string());

        let is_overwrite_put = write_offset.is_none();
        if is_overwrite_put {
            self.bump_key_generation(bucket_incarnation, key);
        } else if let Some(offset) = write_offset {
            let key_gen = self.current_key_generation(bucket_incarnation, key);
            if offset == 0 || !delta.is_empty() {
                let off_key = (bucket_incarnation, key.to_string(), key_gen, offset);
                if let Some(prev_attempt) = self.committed_offsets.get(&off_key) {
                    self.fail(
                        "single_append_winner_per_offset",
                        format!("{bucket_incarnation}/{key}@gen{key_gen}:{offset}"),
                        format!(
                            "double-append detected at offset {offset} for ({bucket_incarnation}, {key}, gen={key_gen}): prior attempt {prev_attempt}, new attempt {attempt_id}"
                        ),
                    );
                    return;
                }
                self.committed_offsets
                    .insert(off_key, attempt_id.to_string());
            }
        }

        let offset_val = write_offset.unwrap_or(0);
        let mut next_payload = if is_overwrite_put {
            Vec::new()
        } else if offset_val == 0 {
            if self.committed_objects.contains_key(&map_key) {
                self.fail(
                    "append_offset_zero_create_only",
                    key,
                    "write_offset=Some(0) committed over an already-existing key",
                );
                return;
            }
            Vec::new()
        } else {
            let prev_opt = self.committed_objects.get(&map_key).cloned();
            match prev_opt {
                Some(prev) => {
                    if prev.object_id != object_id {
                        self.fail(
                            "append_preserves_object_id",
                            key,
                            format!(
                                "append changed object_id from {} to {}",
                                prev.object_id.0, object_id.0
                            ),
                        );
                    }
                    if prev.payload.len() as u64 != offset_val {
                        self.fail(
                            "append_offset_continuity",
                            key,
                            format!(
                                "committed append at offset {offset_val} != current length {}",
                                prev.payload.len()
                            ),
                        );
                    }
                    prev.payload
                }
                None => {
                    self.fail(
                        "append_offset_continuity",
                        key,
                        format!("committed non-zero append offset {offset_val} on missing key"),
                    );
                    Vec::new()
                }
            }
        };

        let prev_crc = crc64nvme(&next_payload);
        let delta_crc = crc64nvme(delta);
        let expected_combined_crc = crc64nvme_combine(prev_crc, delta_crc, delta.len() as u64);
        next_payload.extend_from_slice(delta);
        let expected_full_crc = crc64nvme(&next_payload);
        let expected_full_sha = sha256_hex(&next_payload);

        if expected_combined_crc != expected_full_crc || reported_crc64 != expected_full_crc {
            self.fail(
                "append_crc64nvme_exact",
                key,
                format!(
                    "CRC64NVME mismatch: reported={reported_crc64:#x}, combined={expected_combined_crc:#x}, full={expected_full_crc:#x}"
                ),
            );
        } else {
            self.pass(
                "append_crc64nvme_exact",
                json!({"key": key, "offset": write_offset, "len": next_payload.len()}),
            );
        }
        if reported_sha256 != expected_full_sha {
            self.fail(
                "append_sha256_exact",
                key,
                format!(
                    "SHA-256 mismatch: reported={reported_sha256}, expected={expected_full_sha}"
                ),
            );
        }

        let mut live_attempts = if is_overwrite_put || offset_val == 0 {
            BTreeSet::new()
        } else {
            self.committed_objects
                .get(&map_key)
                .map(|s| s.live_attempts.clone())
                .unwrap_or_default()
        };
        live_attempts.insert(attempt_id.to_string());

        self.committed_objects.insert(
            map_key.clone(),
            OracleObjectState {
                object_id,
                bucket_incarnation,
                content_generation,
                payload: next_payload,
                full_crc64nvme: expected_full_crc,
                full_sha256: expected_full_sha,
                etag: etag.to_string(),
                last_modified_ms,
                encryption_key_id: encryption_key_id.to_string(),
                live_attempts,
            },
        );
        self.indeterminate_objects.remove(&map_key);
    }

    /// Record an indeterminate append (e.g., response dropped after commit or
    /// mid-commit crash) where either pre-state or post-state is linearizable.
    #[allow(clippy::too_many_arguments)]
    pub fn record_append_indeterminate(
        &mut self,
        bucket_incarnation: u64,
        key: &str,
        object_id: ObjectId,
        content_generation: u64,
        write_offset: Option<u64>,
        delta: &[u8],
        attempt_id: &str,
        etag: &str,
        last_modified_ms: i64,
        encryption_key_id: &str,
    ) {
        let map_key = (bucket_incarnation, key.to_string());
        let mut next_payload = if write_offset.is_none() || write_offset == Some(0) {
            Vec::new()
        } else {
            self.committed_objects
                .get(&map_key)
                .map(|s| s.payload.clone())
                .unwrap_or_default()
        };
        next_payload.extend_from_slice(delta);
        let full_crc = crc64nvme(&next_payload);
        let full_sha = sha256_hex(&next_payload);
        let mut live_attempts = if write_offset.is_none() || write_offset == Some(0) {
            BTreeSet::new()
        } else {
            self.committed_objects
                .get(&map_key)
                .map(|s| s.live_attempts.clone())
                .unwrap_or_default()
        };
        live_attempts.insert(attempt_id.to_string());
        self.indeterminate_objects
            .entry(map_key)
            .or_default()
            .push(OracleObjectState {
                object_id,
                bucket_incarnation,
                content_generation,
                payload: next_payload,
                full_crc64nvme: full_crc,
                full_sha256: full_sha,
                etag: etag.to_string(),
                last_modified_ms,
                encryption_key_id: encryption_key_id.to_string(),
                live_attempts,
            });
    }

    /// Settle an indeterminate append once observed via post-recovery read.
    pub fn resolve_indeterminate_append_as_committed(
        &mut self,
        bucket_incarnation: u64,
        key: &str,
        observed_generation: u64,
        offset: u64,
        attempt_id: &str,
    ) {
        let map_key = (bucket_incarnation, key.to_string());
        if let Some(candidates) = self.indeterminate_objects.remove(&map_key)
            && let Some(matched) = candidates
                .into_iter()
                .find(|c| c.content_generation == observed_generation)
        {
            let key_gen = self.current_key_generation(bucket_incarnation, key);
            self.committed_offsets.insert(
                (bucket_incarnation, key.to_string(), key_gen, offset),
                attempt_id.to_string(),
            );
            self.committed_objects.insert(map_key, matched);
        }
    }

    /// Record an atomic Rename commit (`src -> dst`) and verify:
    /// - Zero payload bytes moved
    /// - Exact preservation of `object_id`, `content_generation`, `etag`,
    ///   `last_modified_ms`, `encryption_key_id`, CRC64NVME, SHA-256
    /// - Idempotency ledger consistency (never rolls back a committed rename)
    #[allow(clippy::too_many_arguments)]
    pub fn record_rename_committed(
        &mut self,
        bucket_incarnation: u64,
        caller: &str,
        client_token: Option<&str>,
        fingerprint: &str,
        src_key: &str,
        dst_key: &str,
        payload_bytes_moved: u64,
    ) {
        if payload_bytes_moved != 0 {
            self.fail(
                "rename_zero_payload_move",
                format!("{src_key}->{dst_key}"),
                format!("rename moved {payload_bytes_moved} payload bytes (must be 0)"),
            );
        } else {
            self.pass(
                "rename_zero_payload_move",
                json!({"src": src_key, "dst": dst_key}),
            );
        }

        if let Some(token) = client_token {
            let tk = (bucket_incarnation, caller.to_string(), token.to_string());
            if let Some(existing) = self.idempotency.get(&tk) {
                if existing.fingerprint != fingerprint {
                    self.fail(
                        "rename_idempotency_conflict_not_rejected",
                        token,
                        format!(
                            "replayed token {token} with changed fingerprint {} != {}",
                            fingerprint, existing.fingerprint
                        ),
                    );
                }
                return;
            }
        }

        let src_map = (bucket_incarnation, src_key.to_string());
        let dst_map = (bucket_incarnation, dst_key.to_string());
        let Some(moved) = self.committed_objects.remove(&src_map) else {
            self.fail(
                "rename_missing_source",
                src_key,
                "rename committed without committed source in reference oracle",
            );
            return;
        };
        if let Some(token) = client_token {
            self.idempotency.insert(
                (bucket_incarnation, caller.to_string(), token.to_string()),
                OracleIdempotencyEntry {
                    fingerprint: fingerprint.to_string(),
                    src_object_id: moved.object_id.clone(),
                    dst_key: dst_key.to_string(),
                },
            );
        }
        if src_key != dst_key {
            self.bump_key_generation(bucket_incarnation, src_key);
            self.bump_key_generation(bucket_incarnation, dst_key);
        }
        self.committed_objects.insert(dst_map, moved);
    }

    pub fn record_object_deleted(&mut self, bucket_incarnation: u64, key: &str) {
        self.committed_objects
            .remove(&(bucket_incarnation, key.to_string()));
        self.indeterminate_objects
            .remove(&(bucket_incarnation, key.to_string()));
        self.bump_key_generation(bucket_incarnation, key);
    }

    /// Independently verify a `GetObject` observation against committed ground truth.
    pub fn check_read_object(
        &mut self,
        bucket_incarnation: u64,
        key: &str,
        observed: Option<&ExpressReadResult>,
    ) {
        let map_key = (bucket_incarnation, key.to_string());
        let expected = self.committed_objects.get(&map_key).cloned();
        let indet = self.indeterminate_objects.get(&map_key).cloned();

        match (expected, observed) {
            (None, None) => {
                self.pass(
                    "read_matches_reference",
                    json!({"key": key, "state": "absent"}),
                );
            }
            (Some(exp), Some(got)) => {
                let actual_crc = crc64nvme(&got.payload);
                let actual_sha = sha256_hex(&got.payload);
                let matches_expected = got.manifest.object_id == exp.object_id
                    && got.manifest.content_generation == exp.content_generation
                    && got.payload == exp.payload
                    && got.manifest.full_crc64nvme == exp.full_crc64nvme
                    && actual_crc == exp.full_crc64nvme
                    && got.manifest.full_sha256 == exp.full_sha256
                    && actual_sha == exp.full_sha256
                    && got.manifest.etag == exp.etag
                    && got.manifest.last_modified_ms == exp.last_modified_ms
                    && got.manifest.encryption_key_id == exp.encryption_key_id;
                let matches_indet = indet.as_ref().is_some_and(|list| {
                    list.iter().any(|cand| {
                        got.manifest.object_id == cand.object_id
                            && got.manifest.content_generation == cand.content_generation
                            && got.payload == cand.payload
                            && actual_crc == cand.full_crc64nvme
                            && actual_sha == cand.full_sha256
                    })
                });
                if matches_expected || matches_indet {
                    self.pass(
                        "read_matches_reference",
                        json!({"key": key, "object_id": got.manifest.object_id.0, "gen": got.manifest.content_generation}),
                    );
                } else {
                    self.fail(
                        "read_matches_reference",
                        key,
                        format!(
                            "read mismatch: got id={} gen={} len={} crc={:#x} sha={} vs expected id={} gen={} len={} crc={:#x} sha={}",
                            got.manifest.object_id.0,
                            got.manifest.content_generation,
                            got.payload.len(),
                            actual_crc,
                            actual_sha,
                            exp.object_id.0,
                            exp.content_generation,
                            exp.payload.len(),
                            exp.full_crc64nvme,
                            exp.full_sha256
                        ),
                    );
                }
            }
            (None, Some(got)) => {
                let matches_indet = indet.as_ref().is_some_and(|list| {
                    list.iter().any(|cand| {
                        got.manifest.object_id == cand.object_id
                            && got.manifest.content_generation == cand.content_generation
                            && got.payload == cand.payload
                    })
                });
                if !matches_indet {
                    self.fail(
                        "no_phantom_object",
                        key,
                        format!(
                            "phantom object visible for uncommitted key: id={} gen={}",
                            got.manifest.object_id.0, got.manifest.content_generation
                        ),
                    );
                }
            }
            (Some(exp), None) => {
                self.fail(
                    "no_lost_committed_object",
                    key,
                    format!(
                        "committed object vanished: expected id={} gen={} len={}",
                        exp.object_id.0,
                        exp.content_generation,
                        exp.payload.len()
                    ),
                );
            }
        }
    }

    /// Verify a single-page LIST snapshot has zero split-view duplicates and
    /// matches the committed reference view exactly.
    pub fn check_single_page_list(
        &mut self,
        bucket_incarnation: u64,
        listed: &[ExpressListedItem],
    ) {
        let mut seen_object_ids = BTreeSet::new();
        for item in listed {
            if !seen_object_ids.insert(item.object_id.clone()) {
                self.fail(
                    "rename_no_split_view_duplicate",
                    &item.key,
                    format!(
                        "object_id {} visible under multiple keys in single-page LIST",
                        item.object_id.0
                    ),
                );
            }
        }

        let expected: BTreeMap<String, OracleObjectState> = self
            .committed_objects
            .iter()
            .filter(|&((inc, _), _)| *inc == bucket_incarnation)
            .map(|((_, k), st)| (k.clone(), st.clone()))
            .collect();

        if listed.len() != expected.len() {
            self.fail(
                "single_page_list_exact",
                format!("incarnation:{bucket_incarnation}"),
                format!(
                    "LIST count mismatch: got {} items, expected {}",
                    listed.len(),
                    expected.len()
                ),
            );
            return;
        }
        for item in listed {
            match expected.get(&item.key) {
                Some(exp)
                    if exp.object_id == item.object_id
                        && exp.content_generation == item.content_generation
                        && exp.payload.len() as u64 == item.logical_length
                        && exp.full_crc64nvme == item.full_crc64nvme
                        && exp.full_sha256 == item.full_sha256 => {}
                other => {
                    self.fail(
                        "single_page_list_exact",
                        &item.key,
                        format!("LIST item {:?} mismatches expected {:?}", item, other),
                    );
                }
            }
        }
        self.pass(
            "single_page_list_exact",
            json!({"incarnation": bucket_incarnation, "count": listed.len()}),
        );
    }

    /// Verify revocation epoch never regresses.
    pub fn record_and_check_auth_epoch(&mut self, observed_epoch: u64, context: &str) {
        if observed_epoch < self.max_revocation_epoch {
            self.fail(
                "auth_epoch_monotonic",
                context,
                format!(
                    "revocation epoch regressed from {} to {observed_epoch}",
                    self.max_revocation_epoch
                ),
            );
        } else {
            self.max_revocation_epoch = observed_epoch;
            self.pass(
                "auth_epoch_monotonic",
                json!({"context": context, "epoch": observed_epoch}),
            );
        }
    }

    /// Independently validate an auth decision made by the cluster at `now_ms`.
    pub fn check_auth_decision(
        &mut self,
        cred: &SessionCredential,
        authoritative_now_ms: i64,
        requires_write: bool,
        node_policy_fresh: bool,
        cluster_allowed: bool,
    ) {
        let bucket_active_same_inc = self
            .buckets
            .get(&cred.bucket_name)
            .is_some_and(|(inc, _, _)| *inc == cred.bucket_incarnation);
        let expired = authoritative_now_ms >= cred.expires_at_ms;
        let revoked = cred.issued_revocation_epoch < self.max_revocation_epoch;
        let mode_denied = requires_write && cred.mode == SessionMode::ReadOnly;
        let must_reject =
            !bucket_active_same_inc || expired || revoked || mode_denied || !node_policy_fresh;

        if must_reject && cluster_allowed {
            self.fail(
                "auth_no_false_allow",
                &cred.session_id,
                format!(
                    "unauthorized session allowed: active_same_inc={bucket_active_same_inc}, expired={expired} (now={authoritative_now_ms}, exp={}), revoked={revoked} (cred_ep={}, max_ep={}), mode_denied={mode_denied}, fresh={node_policy_fresh}",
                    cred.expires_at_ms, cred.issued_revocation_epoch, self.max_revocation_epoch
                ),
            );
        } else {
            self.pass(
                "auth_no_false_allow",
                json!({"session_id": cred.session_id, "allowed": cluster_allowed}),
            );
        }
    }

    /// Independently verify ZERO cross-AZ writes/locks/index/heal RPCs.
    pub fn check_zone_rpc(&mut self, ev: &ZoneRpcEvent) {
        let authoritative_target_az = self
            .pool_az
            .get(&ev.target_pool)
            .cloned()
            .unwrap_or_else(|| ev.target_az.clone());
        let same_az = ev.bucket_az == ev.target_az && ev.bucket_az == authoritative_target_az;
        if !same_az {
            self.fail(
                "zero_cross_az_access",
                format!("{}:{}", ev.bucket_name, ev.op),
                format!(
                    "forbidden cross-AZ RPC: bucket AZ={} targeted pool {} in AZ={} (auth AZ={})",
                    ev.bucket_az, ev.target_pool.0, ev.target_az, authoritative_target_az
                ),
            );
        } else {
            self.pass(
                "zero_cross_az_access",
                json!({"bucket": ev.bucket_name, "op": ev.op, "az": ev.bucket_az, "pool": ev.target_pool.0}),
            );
        }
    }

    /// Independently check capability gate monotonicity and mixed-version write safety.
    pub fn check_capability_transition(
        &mut self,
        all_nodes_have_unexpired_read_v1: bool,
        persisted_min_read_version: u32,
        write_v2_allowed: bool,
    ) {
        if persisted_min_read_version < self.persisted_min_read_version {
            self.fail(
                "capability_min_read_monotonic",
                "cluster",
                format!(
                    "min_read_version regressed from {} to {persisted_min_read_version}",
                    self.persisted_min_read_version
                ),
            );
        } else {
            self.persisted_min_read_version = persisted_min_read_version;
        }

        if write_v2_allowed && (!all_nodes_have_unexpired_read_v1 || persisted_min_read_version < 2)
        {
            self.fail(
                "capability_no_mixed_version_v2_write",
                "cluster",
                format!(
                    "v2 Express write allowed prematurely: all_read_v1={all_nodes_have_unexpired_read_v1}, min_read_version={persisted_min_read_version}"
                ),
            );
        } else {
            if write_v2_allowed {
                self.write_gate_activated = true;
            }
            self.pass(
                "capability_no_mixed_version_v2_write",
                json!({"min_read_version": persisted_min_read_version, "write_v2": write_v2_allowed}),
            );
        }
    }

    /// Verify old node cannot replay/heal/write new-format data once activated.
    pub fn check_old_node_access_blocked(&mut self, node_version: u32, op: &str, allowed: bool) {
        if self.persisted_min_read_version > node_version && allowed {
            self.fail(
                "capability_old_node_blocked",
                op,
                format!(
                    "old node v{node_version} allowed to perform '{op}' after min_read_version={}",
                    self.persisted_min_read_version
                ),
            );
        } else {
            self.pass(
                "capability_old_node_blocked",
                json!({"node_version": node_version, "op": op, "blocked": !allowed}),
            );
        }
    }

    /// Record a durably committed framed record (`fsync_file` + `fsync_dir` completed).
    pub fn record_durable_framed_commit(&mut self, stream: &str, index: u64, payload: &[u8]) {
        self.durable_framed_records.insert(
            (stream.to_string(), index),
            (sha256_hex(payload), crc64nvme(payload)),
        );
    }

    /// Independently verify ALICE crash recovery of a framed stream:
    /// 1. Every previously durably committed record MUST survive bit-identically.
    /// 2. No torn/corrupted record (`forbidden_indices`) may appear in recovered records.
    pub fn check_framed_recovery(
        &mut self,
        stream: &str,
        recovered: &[FramedRecord],
        forbidden_torn_indices: &BTreeSet<u64>,
    ) {
        let mut by_idx = BTreeMap::new();
        for rec in recovered {
            if forbidden_torn_indices.contains(&rec.index) {
                self.fail(
                    "torn_record_rejected",
                    format!("{stream}#{}", rec.index),
                    format!(
                        "torn/un-fsynced record index {} was accepted as committed",
                        rec.index
                    ),
                );
            }
            by_idx.insert(rec.index, (&rec.payload_sha256, rec.payload_crc64));
        }

        let expected: Vec<(u64, String, u64)> = self
            .durable_framed_records
            .iter()
            .filter(|&((s, _), _)| s == stream)
            .map(|((_, idx), (sha, crc))| (*idx, sha.clone(), *crc))
            .collect();

        for (idx, exp_sha, exp_crc) in expected {
            match by_idx.get(&idx) {
                Some((got_sha, got_crc)) if *got_sha == &exp_sha && *got_crc == exp_crc => {}
                other => {
                    self.fail(
                        "durable_record_preserved",
                        format!("{stream}#{idx}"),
                        format!(
                            "committed record #{idx} lost or corrupted: expected ({exp_sha}, {exp_crc:#x}), got {other:?}"
                        ),
                    );
                }
            }
        }

        self.pass(
            "torn_record_recovery_exact",
            json!({"stream": stream, "recovered_count": recovered.len()}),
        );
    }

    /// Independently verify ALICE atomic old-or-new recovery (for dropped `fsync_file`
    /// or dropped `fsync_dir` under `AliceOutOfOrder`): recovered records must either
    /// match the committed prefix OR include the complete uncorrupted `allowed_new` record.
    pub fn check_framed_recovery_old_or_new(
        &mut self,
        stream: &str,
        recovered: &[FramedRecord],
        allowed_new: (u64, &[u8]),
    ) {
        let (new_idx, new_body) = allowed_new;
        let new_sha = sha256_hex(new_body);
        let new_crc = crc64nvme(new_body);

        for rec in recovered {
            if rec.index == new_idx
                && (rec.payload_sha256 != new_sha || rec.payload_crc64 != new_crc)
            {
                self.fail(
                    "torn_record_rejected",
                    format!("{stream}#{new_idx}"),
                    format!(
                        "corrupted/torn record #{new_idx} accepted: got ({}, {:#x}) != ({new_sha}, {new_crc:#x})",
                        rec.payload_sha256, rec.payload_crc64
                    ),
                );
            }
        }
        self.check_framed_recovery(stream, recovered, &BTreeSet::new());
    }

    pub fn record_read_lease_acquired(
        &mut self,
        lease_id: u64,
        bucket_incarnation: u64,
        attempts: &BTreeSet<String>,
    ) {
        let set = attempts
            .iter()
            .map(|a| (bucket_incarnation, a.clone()))
            .collect();
        self.leased_attempts.insert(lease_id, set);
    }

    pub fn record_read_lease_released(&mut self, lease_id: u64) {
        self.leased_attempts.remove(&lease_id);
    }

    /// Independently verify GC never deletes any live or read-leased segment attempt.
    pub fn check_gc_deletion(&mut self, bucket_incarnation: u64, deleted_attempt_id: &str) {
        let is_live = self.committed_objects.values().any(|st| {
            st.bucket_incarnation == bucket_incarnation
                && st.live_attempts.contains(deleted_attempt_id)
        });
        let is_leased = self
            .leased_attempts
            .values()
            .any(|set| set.contains(&(bucket_incarnation, deleted_attempt_id.to_string())));
        if is_live || is_leased {
            self.fail(
                "gc_never_deletes_live_or_leased",
                deleted_attempt_id,
                format!(
                    "GC deleted protected segment attempt {deleted_attempt_id} (live={is_live}, leased={is_leased})"
                ),
            );
        } else {
            self.pass(
                "gc_never_deletes_live_or_leased",
                json!({"attempt_id": deleted_attempt_id}),
            );
        }
    }

    /// Verify zero leaked locks, zero pending transactions, and zero orphan segments at quiesce.
    pub fn check_quiesce_hygiene(
        &mut self,
        active_locks: usize,
        pending_txs: usize,
        orphan_attempts: usize,
    ) {
        if active_locks != 0 {
            self.fail(
                "zero_leaked_locks",
                "quiesce",
                format!("{active_locks} active locks leaked after quiesce"),
            );
        } else {
            self.pass("zero_leaked_locks", json!({"active_locks": 0}));
        }
        if pending_txs != 0 {
            self.fail(
                "zero_dangling_tx",
                "quiesce",
                format!("{pending_txs} pending transactions remained after quiesce"),
            );
        } else {
            self.pass("zero_dangling_tx", json!({"pending_txs": 0}));
        }
        if orphan_attempts != 0 {
            self.fail(
                "zero_orphan_segments",
                "quiesce",
                format!(
                    "{orphan_attempts} unreferenced orphan segment attempts remained after GC quiesce"
                ),
            );
        } else {
            self.pass("zero_orphan_segments", json!({"orphan_attempts": 0}));
        }
    }
}

// ===========================================================================
// 5. Simulated S3 Express Cluster (Quorum RXWL/RXSN, Reed-Solomon EC, Guards)
// ===========================================================================

type ActiveZonalLocks = Arc<Mutex<BTreeMap<(u64, String), (String, u64)>>>;
type PendingTxSet = Arc<Mutex<BTreeSet<String>>>;

/// Cancel-safe RAII lock guard for zonal locks; dropping the future at ANY
/// `.await` yield boundary synchronously releases every acquired key lock!
pub struct ExpressLockGuard {
    locks: ActiveZonalLocks,
    held: Vec<((u64, String), String, u64)>,
}

impl Drop for ExpressLockGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.locks.lock() {
            for (k, owner, fence) in self.held.drain(..) {
                if map.get(&k).is_some_and(|(o, f)| o == &owner && *f == fence) {
                    map.remove(&k);
                }
            }
        }
    }
}

/// Cancel-safe RAII transaction guard; dropping an in-flight `put_or_append` or
/// `rename_object` future at ANY `.await` boundary synchronously removes `tx_id`
/// from `pending_txs`, preventing transaction leaks on async cancellation!
struct PendingTxGuard {
    pending: PendingTxSet,
    tx_id: String,
}

impl PendingTxGuard {
    fn enter(pending: PendingTxSet, tx_id: String) -> Self {
        pending
            .lock()
            .expect("pending_txs lock poisoned")
            .insert(tx_id.clone());
        Self { pending, tx_id }
    }
}

impl Drop for PendingTxGuard {
    fn drop(&mut self) {
        if let Ok(mut set) = self.pending.lock() {
            set.remove(&self.tx_id);
        }
    }
}

/// Simulated node inside a pool, owning real [`SimDiskIo`] drives and local state.
#[derive(Clone, Debug)]
pub struct ExpressNode {
    pub node_id: String,
    pub pool_uuid: PoolUuid,
    pub az: String,
    pub disks: Vec<SimDiskIo>,
    pub online: bool,
    pub partitioned: bool,
    pub is_unix: bool,
    pub binary_version: u32,
    pub policy_version: u32,
    pub zone_digest: Option<[u8; 32]>,
    pub capabilities: u32,
    pub cap_announced_at_ms: i64,
    pub cap_expires_at_ms: i64,
    pub revocation_epoch: u64,
    pub signing_key_epoch: u64,
    /// Highest persisted revocation watermark epoch confirmed by this node (`None` before first revocation).
    pub confirmed_revocation_epoch: Option<u64>,
    /// Process-local 30-second (`WATERMARK_LEASE_SECS`) deadline for session freshness admission.
    pub freshness_lease_until_ms: Option<i64>,
    pub persisted_min_read_version: u32,
    pub applied_log_index: u64,
    /// Monotonic-anchored clock floor guarding against rollback within `DEFAULT_SESSION_TTL_SECS`
    /// while self-healing after `MAX_PLAUSIBLE_CLOCK_JUMP_SECS` forward NTP spikes.
    pub clock_floor_ms: i64,
    pub clock_floor_set_mono_ms: u64,
    pub high_water_now_ms: i64,
    pub session_verify_cache: BTreeSet<String>,
    /// Local read cache keyed by `(bucket_incarnation, key) -> (name_revision, ObjectManifest)`.
    pub read_cache: BTreeMap<(u64, String), (u64, ObjectManifest)>,
}

impl ExpressNode {
    #[allow(clippy::too_many_arguments)]
    fn from_disks(
        node_id: String,
        pool_uuid: PoolUuid,
        az: String,
        disks: Vec<SimDiskIo>,
        now_ms: i64,
        binary_version: u32,
        capabilities: u32,
    ) -> Self {
        let policy_version = if binary_version >= 2 {
            CHECKPOINT_SCHEMA_V8
        } else {
            CHECKPOINT_SCHEMA_V7
        };
        Self {
            node_id,
            pool_uuid,
            az,
            disks,
            online: true,
            partitioned: false,
            is_unix: true,
            binary_version,
            policy_version,
            zone_digest: None,
            capabilities,
            cap_announced_at_ms: now_ms,
            cap_expires_at_ms: now_ms + 600_000,
            revocation_epoch: 0,
            signing_key_epoch: 1,
            confirmed_revocation_epoch: None,
            freshness_lease_until_ms: Some(now_ms.saturating_add(WATERMARK_LEASE_MS)),
            persisted_min_read_version: 1,
            applied_log_index: 0,
            clock_floor_ms: now_ms,
            clock_floor_set_mono_ms: 0,
            high_water_now_ms: now_ms,
            session_verify_cache: BTreeSet::new(),
            read_cache: BTreeMap::new(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn new(
        node_id: String,
        pool_uuid: PoolUuid,
        az: String,
        drives_per_node: usize,
        rng: &SimRng,
        now_ms: i64,
        binary_version: u32,
        capabilities: u32,
    ) -> Self {
        let mut disks = Vec::with_capacity(drives_per_node);
        for d in 0..drives_per_node {
            let disk_id = format!("{}:{}:d{d}", pool_uuid.0, node_id);
            let disk = SimDiskIo::new(disk_id.clone(), rng.fork(&disk_id));
            disks.push(disk);
        }
        Self::from_disks(
            node_id,
            pool_uuid,
            az,
            disks,
            now_ms,
            binary_version,
            capabilities,
        )
    }
}

/// Simulated AZ-scoped storage pool with persistent [`PoolUuid`].
#[derive(Clone, Debug)]
pub struct ExpressPool {
    pub pool_uuid: PoolUuid,
    pub az: String,
    pub topology: TopologySpec,
    pub nodes: Vec<ExpressNode>,
    pub decommissioning: bool,
    pub decommissioned: bool,
}

impl ExpressPool {
    /// Take offline the exact global drive indices in `offline_indices` (`0..total_drives`),
    /// bringing all other drives in this pool online.
    pub fn set_offline_drive_indices(&self, offline_indices: &BTreeSet<usize>) {
        let mut global_idx = 0usize;
        for node in &self.nodes {
            for disk in &node.disks {
                disk.set_offline(offline_indices.contains(&global_idx));
                global_idx += 1;
            }
        }
    }

    pub fn set_offline_drives(&self, offline_count: usize) {
        let indices: BTreeSet<usize> = (0..offline_count).collect();
        self.set_offline_drive_indices(&indices);
    }

    pub fn set_all_drives_capacity(&self, capacity_bytes: Option<u64>) {
        for node in &self.nodes {
            for disk in &node.disks {
                disk.set_capacity_bytes(capacity_bytes);
            }
        }
    }

    pub fn all_drives_online(&self) {
        for node in &self.nodes {
            for disk in &node.disks {
                disk.set_offline(false);
            }
        }
    }
}

/// Deterministic shard assignment for logical object keys within a bucket.
pub fn key_name_shard(key: &str) -> usize {
    (crc64nvme(key.as_bytes()) as usize) % NAME_INDEX_SHARDS
}

async fn fsync_dir_chain(
    disk: &SimDiskIo,
    dir: &str,
) -> Result<(), rustfs_dst_runtime::disk::DiskError> {
    let mut cur = dir;
    loop {
        disk.fsync_dir(cur).await?;
        if cur.is_empty() {
            break;
        }
        cur = match cur.rfind('/') {
            Some(idx) => &cur[..idx],
            None => "",
        };
    }
    Ok(())
}

/// Write a file durably via POSIX atomic protocol:
/// `write_file(tmp) -> fsync_file(tmp) -> rename(tmp, dst) -> fsync_dir_chain(parent)`.
pub async fn write_durable_atomic(
    disk: &SimDiskIo,
    path: &str,
    data: Bytes,
) -> Result<(), rustfs_dst_runtime::disk::DiskError> {
    let parent = match path.rfind('/') {
        Some(idx) => &path[..idx],
        None => "",
    };
    if !parent.is_empty() {
        disk.create_dir_all(parent).await?;
    }
    let tmp = format!("{path}.tmp");
    disk.write_file(&tmp, data).await?;
    disk.fsync_file(&tmp).await?;
    disk.rename(&tmp, path).await?;
    fsync_dir_chain(disk, parent).await?;
    Ok(())
}

/// Evaluate all 8 AWS S3 Express `RenameObject` conditional headers (4 source + 4 destination).
fn check_rename_conditions(
    src_entry: &NameIndexEntry,
    dst_entry: Option<&NameIndexEntry>,
    conditions: &RenameConditions,
) -> Result<(), ExpressError> {
    let src_etag = normalize_etag(&src_entry.manifest.etag);
    let src_lm = src_entry.manifest.last_modified_ms;

    // 1. Source If-Match
    if let Some(ref want_src) = conditions.src_if_match {
        let norm = normalize_etag(want_src);
        if norm != "*" && norm != src_etag {
            return Err(ExpressError::PreconditionFailed(
                "src If-Match mismatch".to_string(),
            ));
        }
    } else if let Some(unmod_ms) = conditions.src_if_unmodified_since_ms {
        // 2. Source If-Unmodified-Since (evaluated when src_if_match is absent)
        if src_lm > unmod_ms {
            return Err(ExpressError::PreconditionFailed(
                "src modified after If-Unmodified-Since".to_string(),
            ));
        }
    }

    // 3. Source If-None-Match
    if let Some(ref forbid_src) = conditions.src_if_none_match {
        let norm = normalize_etag(forbid_src);
        if norm == "*" || norm == src_etag {
            return Err(ExpressError::PreconditionFailed(
                "src If-None-Match matched".to_string(),
            ));
        }
    } else if let Some(mod_ms) = conditions.src_if_modified_since_ms {
        // 4. Source If-Modified-Since (evaluated when src_if_none_match is absent)
        if src_lm <= mod_ms {
            return Err(ExpressError::PreconditionFailed(
                "src not modified since If-Modified-Since".to_string(),
            ));
        }
    }

    // 5. Destination If-Match
    if let Some(ref want_dst) = conditions.dst_if_match {
        let Some(dst) = dst_entry else {
            return Err(ExpressError::PreconditionFailed(
                "dst absent for If-Match".to_string(),
            ));
        };
        let norm = normalize_etag(want_dst);
        if norm != "*" && norm != normalize_etag(&dst.manifest.etag) {
            return Err(ExpressError::PreconditionFailed(
                "dst If-Match mismatch".to_string(),
            ));
        }
    } else if let Some(unmod_ms) = conditions.dst_if_unmodified_since_ms {
        // 6. Destination If-Unmodified-Since
        if let Some(dst) = dst_entry
            && dst.manifest.last_modified_ms > unmod_ms
        {
            return Err(ExpressError::PreconditionFailed(
                "dst modified after If-Unmodified-Since".to_string(),
            ));
        }
    }

    // 7. Destination If-None-Match
    if let Some(ref forbid_dst) = conditions.dst_if_none_match {
        let norm = normalize_etag(forbid_dst);
        if let Some(dst) = dst_entry
            && (norm == "*" || norm == normalize_etag(&dst.manifest.etag))
        {
            return Err(ExpressError::PreconditionFailed(
                "dst If-None-Match matched".to_string(),
            ));
        }
    } else if let Some(mod_ms) = conditions.dst_if_modified_since_ms {
        // 8. Destination If-Modified-Since
        let Some(dst) = dst_entry else {
            return Err(ExpressError::PreconditionFailed(
                "dst absent for If-Modified-Since".to_string(),
            ));
        };
        if dst.manifest.last_modified_ms <= mod_ms {
            return Err(ExpressError::PreconditionFailed(
                "dst not modified since If-Modified-Since".to_string(),
            ));
        }
    }

    Ok(())
}

/// Simulated S3 Express One Zone distributed cluster backed by `SimDiskIo`
/// drives shared with [`SimCluster`], `SimClock`, `SimRng`, `CrashRegistry`,
/// and `ProbeRegistry`.
pub struct ExpressSimCluster {
    pub topology: TopologySpec,
    pub clock: SimClock,
    pub rng: SimRng,
    pub crashes: CrashRegistry,
    pub probes: ProbeRegistry,
    /// Pools in current configured array order (can be renumbered/permuted!).
    pub pools: Vec<ExpressPool>,
    /// Authoritative persistent pool UUID -> AZ registry.
    pub persisted_pool_az: BTreeMap<PoolUuid, String>,
    /// Authoritative buckets by name (active or tombstoned).
    pub buckets: BTreeMap<String, BucketIncarnation>,
    /// Tombstoned bucket instance UUIDs persisted in `state.json`.
    pub deleted_instances: BTreeSet<String>,
    /// Next bucket incarnation ID per bucket name.
    pub next_incarnation: BTreeMap<String, u64>,
    /// Sharded name index: `(bucket_incarnation, key) -> NameIndexEntry`.
    pub name_index: BTreeMap<(u64, String), NameIndexEntry>,
    /// Durable idempotency token ledger: `(bucket_incarnation, caller, token) -> IdempotencyRecord`.
    pub idempotency_ledger: BTreeMap<(u64, String, String), IdempotencyRecord>,
    /// Checkpoint publication generation & last observed ETag of `.rustfs.sys/s3express/state.json`.
    pub checkpoint_schema_version: u32,
    pub applied_checkpoint_index: u64,
    pub last_state_etag: Option<String>,
    /// Monotonic term & committed mutation history.
    pub raft_term: u64,
    pub commit_log: Vec<(u64, u64, ZonalCommand)>,
    /// Topology and lock epochs for fencing stale coordinators/holders.
    pub topology_epoch: u64,
    pub lock_epoch: u64,
    pub next_fence_token: u64,
    pub next_name_revision: u64,
    pub next_lease_id: u64,
    /// Shared active zonal lock table (cleared on node crash or RAII guard Drop).
    active_locks: ActiveZonalLocks,
    /// Cancel-safe pending transaction table (cleared on RAII [`PendingTxGuard`] Drop).
    pending_txs: PendingTxSet,
    /// Last published cluster revocation & signing-key epochs (`revocation.json` authority;
    /// `validate_session` NEVER reads these omnisciently!).
    pub cluster_revocation_epoch: u64,
    pub cluster_signing_key_epoch: u64,
    /// Revoked bucket incarnations recorded in `revocation.json`.
    pub revoked_bucket_incarnations: BTreeSet<u64>,
    /// Fleet capability & v7->v8 upgrade gate state.
    pub cluster_min_read_version: u32,
    pub write_activated: bool,
    pub activation_epoch: u64,
    /// Active read leases.
    pub read_leases: BTreeMap<u64, ReadLease>,
    /// Legacy v7 pending GC queue (`gc_queue` in v7 `state.json`; must be empty before v8 cutover).
    pub gc_queue: BTreeMap<String, GcReclaimEntry>,
    /// Active v8 operation ownership table (`directory_operations` in v8 `state.json`).
    pub directory_operations: BTreeMap<String, DirectoryOperationRecord>,
    /// Tracked physical attempts stored on disk: `(bucket_incarnation, attempt_id) -> (pool_uuid, physical_key)`.
    pub stored_attempts: BTreeMap<(u64, String), (PoolUuid, String)>,
    /// Observed zone RPC telemetry events (checked by independent oracle).
    pub rpc_events: Vec<ZoneRpcEvent>,
    /// Total payload bytes copied during Rename (MUST ALWAYS REMAIN 0!).
    pub rename_payload_bytes_moved: u64,
    /// Execution trace events hashed into `ScenarioReport.trace_sha256`.
    pub trace_events: Vec<String>,
}

impl ExpressSimCluster {
    /// Construct a standalone S3 Express cluster (primarily for unit tests).
    pub fn new(topology: TopologySpec, seed: u64, probes: ProbeRegistry) -> Self {
        Self::new_with_mode(topology, seed, probes, true)
    }

    /// Construct a standalone cluster either pre-activated (`v8` / `v2`) or pre-upgrade (`v7` / `v1`).
    pub fn new_with_mode(
        topology: TopologySpec,
        seed: u64,
        probes: ProbeRegistry,
        pre_activated: bool,
    ) -> Self {
        let clock = SimClock::new();
        let rng = SimRng::from_seed(seed ^ 0xE530_2026);
        let now_ms = clock.now_unix_ms();
        let pool_a1 = PoolUuid(format!("pool-a1-{:08x}", rng.next_u64() as u32));
        let (ver, caps) = if pre_activated {
            (2u32, CAP_EXPRESS_READ_V1 | CAP_EXPRESS_WRITE_V1)
        } else {
            (1u32, 0u32)
        };
        let nodes = topology
            .node_ids()
            .into_iter()
            .map(|id| {
                ExpressNode::new(
                    id,
                    pool_a1.clone(),
                    "az-a".to_string(),
                    topology.drives_per_node,
                    &rng,
                    now_ms,
                    ver,
                    caps,
                )
            })
            .collect();
        Self::build_initial(
            topology,
            clock,
            rng,
            CrashRegistry::new(),
            probes,
            pool_a1,
            nodes,
            pre_activated,
        )
    }

    /// Construct an S3 Express cluster backed directly by the outer [`SimCluster`]'s
    /// real [`SimDiskIo`] drives, [`SimClock`], [`CrashRegistry`], and [`ProbeRegistry`],
    /// ensuring `scenarios::hash_trace(&outer, &trace)` hashes real `.rustfs.sys/s3express/*`
    /// conditional checkpoints and Reed-Solomon EC shard durability state!
    pub fn from_sim_cluster(outer: &SimCluster, seed: u64, pre_activated: bool) -> Self {
        let topology = outer.topology;
        let clock = outer.clock.clone();
        let rng = SimRng::from_seed(seed ^ 0xE530_2026);
        let now_ms = clock.now_unix_ms();
        let pool_a1 = PoolUuid(format!("pool-a1-{:08x}", rng.next_u64() as u32));
        let (ver, caps) = if pre_activated {
            (2u32, CAP_EXPRESS_READ_V1 | CAP_EXPRESS_WRITE_V1)
        } else {
            (1u32, 0u32)
        };
        let nodes = topology
            .node_ids()
            .into_iter()
            .map(|id| {
                let disks: Vec<SimDiskIo> = outer
                    .nodes
                    .get(&id)
                    .expect("outer SimCluster node")
                    .disks
                    .iter()
                    .map(|d| (**d).clone())
                    .collect();
                ExpressNode::from_disks(
                    id,
                    pool_a1.clone(),
                    "az-a".to_string(),
                    disks,
                    now_ms,
                    ver,
                    caps,
                )
            })
            .collect();
        Self::build_initial(
            topology,
            clock,
            rng,
            outer.crashes.clone(),
            outer.probes.clone(),
            pool_a1,
            nodes,
            pre_activated,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_initial(
        topology: TopologySpec,
        clock: SimClock,
        rng: SimRng,
        crashes: CrashRegistry,
        probes: ProbeRegistry,
        pool_a1: PoolUuid,
        nodes: Vec<ExpressNode>,
        pre_activated: bool,
    ) -> Self {
        let mut persisted_pool_az = BTreeMap::new();
        persisted_pool_az.insert(pool_a1.clone(), "az-a".to_string());

        let mut cluster = Self {
            topology,
            clock,
            rng,
            crashes,
            probes,
            pools: vec![ExpressPool {
                pool_uuid: pool_a1,
                az: "az-a".to_string(),
                topology,
                nodes,
                decommissioning: false,
                decommissioned: false,
            }],
            persisted_pool_az,
            buckets: BTreeMap::new(),
            deleted_instances: BTreeSet::new(),
            next_incarnation: BTreeMap::new(),
            name_index: BTreeMap::new(),
            idempotency_ledger: BTreeMap::new(),
            checkpoint_schema_version: if pre_activated {
                CHECKPOINT_SCHEMA_V8
            } else {
                CHECKPOINT_SCHEMA_V7
            },
            applied_checkpoint_index: 0,
            last_state_etag: None,
            raft_term: 1,
            commit_log: Vec::new(),
            topology_epoch: 1,
            lock_epoch: 1,
            next_fence_token: 1,
            next_name_revision: 1,
            next_lease_id: 1,
            active_locks: Arc::new(Mutex::new(BTreeMap::new())),
            pending_txs: Arc::new(Mutex::new(BTreeSet::new())),
            cluster_revocation_epoch: 1,
            cluster_signing_key_epoch: 1,
            revoked_bucket_incarnations: BTreeSet::new(),
            cluster_min_read_version: if pre_activated { 2 } else { 1 },
            write_activated: pre_activated,
            activation_epoch: if pre_activated { 1 } else { 0 },
            read_leases: BTreeMap::new(),
            gc_queue: BTreeMap::new(),
            directory_operations: BTreeMap::new(),
            stored_attempts: BTreeMap::new(),
            rpc_events: Vec::new(),
            rename_payload_bytes_moved: 0,
            trace_events: Vec::new(),
        };

        let digest = cluster.expected_directory_zone_digest();
        for node in &mut cluster.pools[0].nodes {
            node.revocation_epoch = 1;
            node.persisted_min_read_version = cluster.cluster_min_read_version;
            node.zone_digest = digest;
        }
        cluster.trace_events.push(format!(
            "init:topo={}:pre_act={pre_activated}:schema=v{}",
            topology.name, cluster.checkpoint_schema_version
        ));
        cluster
    }

    pub fn primary_pool_uuid(&self) -> PoolUuid {
        self.pools[0].pool_uuid.clone()
    }

    pub fn active_lock_count(&self) -> usize {
        self.active_locks
            .lock()
            .expect("active_locks poisoned")
            .len()
    }

    pub fn pending_tx_count(&self) -> usize {
        self.pending_txs.lock().expect("pending_txs poisoned").len()
    }

    pub fn find_pool(&self, uuid: &PoolUuid) -> Option<&ExpressPool> {
        self.pools.iter().find(|p| &p.pool_uuid == uuid)
    }

    pub fn find_pool_mut(&mut self, uuid: &PoolUuid) -> Option<&mut ExpressPool> {
        self.pools.iter_mut().find(|p| &p.pool_uuid == uuid)
    }

    fn find_node(&self, pool_uuid: &PoolUuid, node_id: &str) -> Option<&ExpressNode> {
        self.find_pool(pool_uuid)?
            .nodes
            .iter()
            .find(|n| n.node_id == node_id)
    }

    fn find_node_mut(&mut self, pool_uuid: &PoolUuid, node_id: &str) -> Option<&mut ExpressNode> {
        self.find_pool_mut(pool_uuid)?
            .nodes
            .iter_mut()
            .find(|n| n.node_id == node_id)
    }

    /// Compute the authoritative cluster `directory_zone_digest` over active pool indices -> AZs.
    pub fn expected_directory_zone_digest(&self) -> Option<[u8; 32]> {
        let mut zones = BTreeMap::new();
        for (idx, pool) in self.pools.iter().enumerate() {
            if !pool.decommissioned {
                zones.insert(idx, pool.az.clone());
            }
        }
        compute_directory_zone_digest(true, self.pools.len(), &zones)
    }

    fn refresh_all_node_zone_digests(&mut self) {
        let mut zones = BTreeMap::new();
        for (idx, pool) in self.pools.iter().enumerate() {
            if !pool.decommissioned {
                zones.insert(idx, pool.az.clone());
            }
        }
        let pool_count = self.pools.len();
        for pool in &mut self.pools {
            for node in &mut pool.nodes {
                node.zone_digest = compute_directory_zone_digest(node.is_unix, pool_count, &zones);
            }
        }
    }

    /// Effective node clock matching `SessionManager::effective_now_unix` (`#10340`):
    /// clamps against OS clock rollback within `DEFAULT_SESSION_TTL_SECS` (`300s`) while
    /// self-healing immediately on `> MAX_PLAUSIBLE_CLOCK_JUMP_SECS` (`600s`) step-back
    /// or once `DEFAULT_SESSION_TTL_SECS` of monotonic time has elapsed since the floor was set.
    pub fn effective_node_now_ms_with_observed(
        &mut self,
        pool_uuid: &PoolUuid,
        node_id: &str,
        observed_wall_ms: Option<i64>,
    ) -> i64 {
        let node_clock = self.clock.for_node(node_id);
        let wall_ms = observed_wall_ms.unwrap_or_else(|| node_clock.now_unix_ms());
        let mono_elapsed_ms = node_clock.now_instant().as_millis();
        if let Some(node) = self.find_node_mut(pool_uuid, node_id) {
            if wall_ms >= node.clock_floor_ms {
                node.clock_floor_ms = wall_ms;
                node.clock_floor_set_mono_ms = mono_elapsed_ms;
                node.high_water_now_ms = wall_ms;
                wall_ms
            } else {
                let rollback_ms =
                    u64::try_from(node.clock_floor_ms.saturating_sub(wall_ms)).unwrap_or(u64::MAX);
                let mono_since_floor_ms =
                    mono_elapsed_ms.saturating_sub(node.clock_floor_set_mono_ms);
                if rollback_ms > MAX_PLAUSIBLE_CLOCK_JUMP_MS
                    || mono_since_floor_ms >= (EXPRESS_SESSION_TTL_MS as u64)
                {
                    node.clock_floor_ms = wall_ms;
                    node.clock_floor_set_mono_ms = mono_elapsed_ms;
                    node.high_water_now_ms = wall_ms;
                    node.session_verify_cache.clear();
                    wall_ms
                } else {
                    node.clock_floor_ms
                }
            }
        } else {
            wall_ms
        }
    }

    fn current_node_now_ms(&mut self, pool_uuid: &PoolUuid, node_id: &str) -> i64 {
        self.effective_node_now_ms_with_observed(pool_uuid, node_id, None)
    }

    /// Confirm an authoritative revocation watermark read or write on a specific node,
    /// enforcing monotonic `confirmed_revocation_epoch` and renewing its process-local
    /// `WATERMARK_LEASE_SECS = 30` freshness lease (`crates/s3express/src/session.rs`).
    pub fn confirm_node_revocation_watermark(
        &mut self,
        pool_uuid: &PoolUuid,
        node_id: &str,
        incoming: Option<&RevocationWatermarkDoc>,
        started_at_ms: i64,
    ) -> Result<(), ExpressError> {
        let effective_start =
            self.effective_node_now_ms_with_observed(pool_uuid, node_id, Some(started_at_ms));
        let node = self
            .find_node_mut(pool_uuid, node_id)
            .ok_or_else(|| ExpressError::NotFound(node_id.to_string()))?;
        let observed = incoming.map(|wm| wm.global_epoch);
        if observed < node.confirmed_revocation_epoch {
            return Err(ExpressError::AuthPolicyStaleFailClosed(
                "Express revocation watermark missing or regressed".to_string(),
            ));
        }
        if let Some(wm) = incoming {
            if wm.global_epoch > node.revocation_epoch
                || wm.signing_key_epoch > node.signing_key_epoch
            {
                node.session_verify_cache.clear();
            }
            node.revocation_epoch = node.revocation_epoch.max(wm.global_epoch);
            node.signing_key_epoch = node.signing_key_epoch.max(wm.signing_key_epoch);
        }
        node.confirmed_revocation_epoch = observed;
        let until = effective_start.saturating_add(WATERMARK_LEASE_MS);
        let prev = node.freshness_lease_until_ms.unwrap_or_default();
        node.freshness_lease_until_ms =
            if prev > until.saturating_add(MAX_PLAUSIBLE_CLOCK_JUMP_MS as i64) {
                Some(until)
            } else {
                Some(until.max(prev))
            };
        Ok(())
    }

    /// Enforce local `WATERMARK_LEASE_SECS = 30` freshness admission (`SessionManager::ensure_freshness`)
    /// without reading omniscient cluster globals. When the 30s local lease has expired, attempts
    /// an authoritative all-pool ECStore read of `.rustfs.sys/s3express/revocation.json`; if the
    /// node is partitioned or the all-pool read barrier fails, admission fails closed.
    pub fn ensure_node_freshness(
        &mut self,
        pool_uuid: &PoolUuid,
        node_id: &str,
        now_ms: i64,
    ) -> Result<(), ExpressError> {
        let (online, partitioned, lease_valid) = {
            let node = self
                .find_node(pool_uuid, node_id)
                .ok_or_else(|| ExpressError::NotFound(node_id.to_string()))?;
            let valid = node
                .freshness_lease_until_ms
                .is_some_and(|until| now_ms < until);
            (node.online, node.partitioned, valid)
        };
        if !online {
            return Err(ExpressError::AuthPolicyStaleFailClosed(format!(
                "node {node_id} is offline"
            )));
        }
        if lease_valid {
            return Ok(());
        }
        if !partitioned
            && let Ok(opt_stored) =
                self.read_system_object_all_pools_sync(EXPRESS_REVOCATION_DISK_PATH)
        {
            let parsed = match opt_stored {
                Some(obj) => Some(
                    serde_json::from_slice::<RevocationWatermarkDoc>(&obj.body).map_err(|e| {
                        ExpressError::CorruptedPayload(format!("revocation.json: {e}"))
                    })?,
                ),
                None => None,
            };
            self.confirm_node_revocation_watermark(pool_uuid, node_id, parsed.as_ref(), now_ms)?;
        }
        let refreshed_valid = self
            .find_node(pool_uuid, node_id)
            .and_then(|n| n.freshness_lease_until_ms)
            .is_some_and(|until| now_ms < until);
        if !refreshed_valid {
            return Err(ExpressError::AuthPolicyStaleFailClosed(format!(
                "node {node_id} Express revocation watermark lease expired"
            )));
        }
        Ok(())
    }

    /// Acquire cancel-safe exclusive locks over `keys` in sorted lexicographical order.
    pub async fn acquire_zonal_locks(
        &mut self,
        bucket_incarnation: u64,
        owner: &str,
        keys: &[&str],
    ) -> Result<ExpressLockGuard, ExpressError> {
        let mut sorted: Vec<String> = keys.iter().map(|k| (*k).to_string()).collect();
        sorted.sort();
        sorted.dedup();

        let fence = self.next_fence_token;
        self.next_fence_token += 1;

        let mut guard = ExpressLockGuard {
            locks: Arc::clone(&self.active_locks),
            held: Vec::with_capacity(sorted.len()),
        };

        for key in sorted {
            tokio::task::yield_now().await;
            let lock_key = (bucket_incarnation, key.clone());
            let mut map = self.active_locks.lock().expect("active_locks poisoned");
            if let Some((existing, _)) = map.get(&lock_key)
                && existing != owner
            {
                return Err(ExpressError::LockContention(format!(
                    "key {key} locked by {existing}"
                )));
            }
            map.insert(lock_key.clone(), (owner.to_string(), fence));
            drop(map);
            guard.held.push((lock_key, owner.to_string(), fence));
        }
        Ok(guard)
    }

    fn decode_stored_system_object(raw: &[u8]) -> Option<StoredSystemObject> {
        let obj: StoredSystemObject = serde_json::from_slice(raw).ok()?;
        if sha256_hex(&obj.body) == obj.body_sha256 {
            Some(obj)
        } else {
            None
        }
    }

    fn evaluate_pool_system_slots(
        pool: &ExpressPool,
        unreachable_drives: usize,
        online_drives: usize,
        online_nodes: &BTreeSet<usize>,
        corrupt_drives: usize,
        slots: &[(
            usize,
            Option<StoredSystemObject>,
            Option<StoredSystemObject>,
        )],
    ) -> PoolSystemReadCandidate {
        let read_quorum = pool.topology.read_quorum;
        let write_quorum = pool.topology.write_quorum;
        let node_quorum = pool.topology.lock_quorum();
        if online_drives < read_quorum || online_nodes.len() < node_quorum {
            return PoolSystemReadCandidate::Failed(format!(
                "pool {} below read/lock quorum (online_drives={online_drives}/{read_quorum}, online_nodes={}/{node_quorum})",
                pool.pool_uuid.0,
                online_nodes.len()
            ));
        }

        // Iteratively demote any strictly newest revision (`max_rev`) that is provably
        // sub-write-quorum (`votes + unreachable_drives < write_quorum`) back to its `.bkp`
        // predecessor without disturbing older committed baseline drives!
        let mut current: Vec<(
            usize,
            Option<StoredSystemObject>,
            Option<StoredSystemObject>,
        )> = slots.to_vec();
        while let Some(max_rev) = current
            .iter()
            .filter_map(|(_, pri, _)| pri.as_ref().map(|o| o.revision))
            .max()
        {
            let mut tally_at_max: BTreeMap<String, (usize, BTreeSet<usize>, StoredSystemObject)> =
                BTreeMap::new();
            for (n_idx, pri, _) in &current {
                if let Some(obj) = pri
                    && obj.revision == max_rev
                {
                    let entry = tally_at_max
                        .entry(obj.etag.clone())
                        .or_insert_with(|| (0, BTreeSet::new(), obj.clone()));
                    entry.0 += 1;
                    entry.1.insert(*n_idx);
                }
            }
            let viable: Vec<(usize, StoredSystemObject)> = tally_at_max
                .into_values()
                .filter(|(votes, nodes, _)| {
                    *votes >= read_quorum
                        && *votes + unreachable_drives >= write_quorum
                        && (unreachable_drives > 0 || nodes.len() >= node_quorum)
                })
                .map(|(votes, _, obj)| (votes, obj))
                .collect();
            if !viable.is_empty() {
                if viable.len() > 1 {
                    return PoolSystemReadCandidate::Failed(format!(
                        "pool {} has split-brain equal-revision candidates at rev {max_rev}",
                        pool.pool_uuid.0
                    ));
                }
                return PoolSystemReadCandidate::Present(viable.into_iter().next().unwrap().1);
            }
            for (_, pri, bkp) in &mut current {
                if pri.as_ref().is_some_and(|o| o.revision == max_rev) {
                    *pri = bkp.take();
                }
            }
        }

        let effective_absent = current.iter().filter(|(_, pri, _)| pri.is_none()).count();
        if effective_absent >= read_quorum
            && effective_absent.saturating_sub(corrupt_drives) >= read_quorum
        {
            return PoolSystemReadCandidate::DefiniteMiss;
        }
        PoolSystemReadCandidate::Failed(format!(
            "pool {} has ambiguous or corrupt system object state",
            pool.pool_uuid.0
        ))
    }

    fn decode_cached_system_bytes(
        raw: &Bytes,
        cache: &mut Option<(Bytes, Option<StoredSystemObject>)>,
    ) -> Option<StoredSystemObject> {
        if let Some((cached_raw, cached_obj)) = cache
            && cached_raw == raw
        {
            return cached_obj.clone();
        }
        let decoded = Self::decode_stored_system_object(raw);
        *cache = Some((raw.clone(), decoded.clone()));
        decoded
    }

    fn inspect_pool_system_object_sync(
        pool: &ExpressPool,
        disk_path: &str,
    ) -> PoolSystemReadCandidate {
        let bkp_path = format!("{disk_path}.bkp");
        let mut unreachable = 0usize;
        let mut online_drives = 0usize;
        let mut online_nodes = BTreeSet::new();
        let mut corrupt = 0usize;
        let mut slots = Vec::new();
        let mut pri_cache: Option<(Bytes, Option<StoredSystemObject>)> = None;
        let mut bkp_cache: Option<(Bytes, Option<StoredSystemObject>)> = None;

        for (n_idx, node) in pool.nodes.iter().enumerate() {
            for disk in &node.disks {
                if !node.online || node.partitioned || disk.is_offline() {
                    unreachable += 1;
                    continue;
                }
                online_drives += 1;
                online_nodes.insert(n_idx);
                let bkp = disk
                    .read_volatile_file_sync(&bkp_path)
                    .and_then(|raw| Self::decode_cached_system_bytes(&raw, &mut bkp_cache));
                match disk.read_volatile_file_sync(disk_path) {
                    Some(raw) => match Self::decode_cached_system_bytes(&raw, &mut pri_cache) {
                        Some(obj) => slots.push((n_idx, Some(obj), bkp)),
                        None => {
                            corrupt += 1;
                            slots.push((n_idx, None, bkp));
                        }
                    },
                    None => slots.push((n_idx, None, bkp)),
                }
            }
        }
        Self::evaluate_pool_system_slots(
            pool,
            unreachable,
            online_drives,
            &online_nodes,
            corrupt,
            &slots,
        )
    }

    async fn inspect_pool_system_object(
        pool: &ExpressPool,
        disk_path: &str,
    ) -> PoolSystemReadCandidate {
        let bkp_path = format!("{disk_path}.bkp");
        let mut unreachable = 0usize;
        let mut online_drives = 0usize;
        let mut online_nodes = BTreeSet::new();
        let mut corrupt = 0usize;
        let mut slots = Vec::new();
        let mut pri_cache: Option<(Bytes, Option<StoredSystemObject>)> = None;
        let mut bkp_cache: Option<(Bytes, Option<StoredSystemObject>)> = None;

        for (n_idx, node) in pool.nodes.iter().enumerate() {
            for disk in &node.disks {
                if !node.online || node.partitioned || disk.is_offline() {
                    unreachable += 1;
                    continue;
                }
                online_drives += 1;
                online_nodes.insert(n_idx);
                let bkp = disk
                    .read_volatile_file_sync(&bkp_path)
                    .and_then(|raw| Self::decode_cached_system_bytes(&raw, &mut bkp_cache));
                match disk.read_file(disk_path).await {
                    Ok(raw) => match Self::decode_cached_system_bytes(&raw, &mut pri_cache) {
                        Some(obj) => slots.push((n_idx, Some(obj), bkp)),
                        None => {
                            corrupt += 1;
                            slots.push((n_idx, None, bkp));
                        }
                    },
                    Err(DiskError::NotFound(_)) => slots.push((n_idx, None, bkp)),
                    Err(_) => {
                        unreachable += 1;
                        online_drives = online_drives.saturating_sub(1);
                    }
                }
            }
        }
        Self::evaluate_pool_system_slots(
            pool,
            unreachable,
            online_drives,
            &online_nodes,
            corrupt,
            &slots,
        )
    }

    /// Synchronous all-pool system-key read barrier used during local lease refresh.
    pub fn read_system_object_all_pools_sync(
        &self,
        disk_path: &str,
    ) -> Result<Option<StoredSystemObject>, ExpressError> {
        let active_pools: Vec<&ExpressPool> =
            self.pools.iter().filter(|p| !p.decommissioned).collect();
        let candidates: Vec<PoolSystemReadCandidate> = active_pools
            .iter()
            .map(|p| Self::inspect_pool_system_object_sync(p, disk_path))
            .collect();
        resolve_system_key_candidates(active_pools.len(), &candidates)
    }

    /// Asynchronous all-pool system-key read barrier for `.rustfs.sys/s3express/state.json`
    /// and `.rustfs.sys/s3express/revocation.json`. Every active pool MUST return either a
    /// quorum-verified candidate or a definite miss; any failed pool blocks the read.
    pub async fn read_system_object_all_pools(
        &self,
        disk_path: &str,
    ) -> Result<Option<StoredSystemObject>, ExpressError> {
        let active_pools: Vec<&ExpressPool> =
            self.pools.iter().filter(|p| !p.decommissioned).collect();
        let mut candidates = Vec::with_capacity(active_pools.len());
        for pool in &active_pools {
            candidates.push(Self::inspect_pool_system_object(pool, disk_path).await);
        }
        resolve_system_key_candidates(active_pools.len(), &candidates)
    }

    /// Read and validate the authoritative `.rustfs.sys/s3express/state.json` checkpoint
    /// across all active pools via the all-pool system-key read barrier.
    pub async fn read_authoritative_state_checkpoint(
        &self,
    ) -> Result<Option<(ExpressStateCheckpointDoc, StoredSystemObject)>, ExpressError> {
        let Some(stored) = self
            .read_system_object_all_pools(EXPRESS_STATE_DISK_PATH)
            .await?
        else {
            return Ok(None);
        };
        let _ = validate_checkpoint_ownership_format(&stored.body)?;
        let doc: ExpressStateCheckpointDoc = serde_json::from_slice(&stored.body)
            .map_err(|e| ExpressError::CorruptedPayload(format!("decode state.json: {e}")))?;
        Ok(Some((doc, stored)))
    }

    /// Conditional ECStore `PutObject` (`If-None-Match: "*"` / `If-Match: <etag>`) for
    /// `.rustfs.sys/s3express/state.json` or `.rustfs.sys/s3express/revocation.json`.
    /// Caller holds `s3express/zonal-log.lock`. Enforces the all-pool read barrier,
    /// per-disk predecessor binding (`express_checkpoint.rs`), `.bkp` rollback preservation,
    /// and `write_quorum` + `lock_quorum()` durability.
    async fn put_system_object_conditional(
        &mut self,
        disk_path: &str,
        logical_key: &str,
        expected_etag: Option<&str>,
        preferred_az: Option<&str>,
        body: Vec<u8>,
    ) -> Result<StoredSystemObject, ExpressError> {
        let current = self.read_system_object_all_pools(disk_path).await?;
        match (expected_etag, current.as_ref()) {
            (None, Some(existing)) => {
                return Err(ExpressError::PreconditionFailed(format!(
                    "If-None-Match: * failed for {logical_key} (existing etag={})",
                    existing.etag
                )));
            }
            (Some(want), None) => {
                return Err(ExpressError::PreconditionFailed(format!(
                    "If-Match {want} failed for {logical_key}: object absent"
                )));
            }
            (Some(want), Some(existing))
                if normalize_etag(want) != normalize_etag(&existing.etag) =>
            {
                return Err(ExpressError::PreconditionFailed(format!(
                    "If-Match mismatch for {logical_key}: want={want}, got={}",
                    existing.etag
                )));
            }
            _ => {}
        }

        let current_committed_rev = current.as_ref().map_or(0, |c| c.revision);
        let next_rev = current_committed_rev + 1;
        let body_sha256 = sha256_hex(&body);
        let new_etag = format!("\"sys-r{next_rev}-{}\"", &body_sha256[..16]);
        let mod_time_ms = self.clock.now_unix_ms();
        let next_obj = StoredSystemObject {
            key: logical_key.to_string(),
            revision: next_rev,
            etag: new_etag,
            mod_time_ms,
            body_sha256,
            body,
        };
        let encoded =
            Bytes::from(serde_json::to_vec(&next_obj).expect("serialize StoredSystemObject"));
        let bkp_path = format!("{disk_path}.bkp");

        // Select writable placement pool: prefer pool already holding the live revision if
        // active & not decommissioning, else an active non-decommissioning pool in preferred_az,
        // else any active non-decommissioning pool meeting write_quorum + lock_quorum().
        let min_read_ver = self.cluster_min_read_version;
        let mut pool_order: Vec<usize> = Vec::new();
        for (idx, p) in self.pools.iter().enumerate() {
            if p.decommissioned || p.decommissioning {
                continue;
            }
            if matches!(
                Self::inspect_pool_system_object_sync(p, disk_path),
                PoolSystemReadCandidate::Present(_)
            ) {
                pool_order.push(idx);
            }
        }
        if let Some(az) = preferred_az {
            for (idx, p) in self.pools.iter().enumerate() {
                if !p.decommissioned
                    && !p.decommissioning
                    && p.az == az
                    && !pool_order.contains(&idx)
                {
                    pool_order.push(idx);
                }
            }
        }
        for (idx, p) in self.pools.iter().enumerate() {
            if !p.decommissioned && !p.decommissioning && !pool_order.contains(&idx) {
                pool_order.push(idx);
            }
        }

        let mut best_disk_acks = 0usize;
        let mut req_disks = self.topology.write_quorum;

        for p_idx in pool_order {
            let pool = &mut self.pools[p_idx];
            let pool_node_req = pool.topology.lock_quorum();
            let pool_disk_req = pool.topology.write_quorum;
            req_disks = pool_disk_req;

            // Phase 1 (`express_checkpoint::bind`): Observe each online member's exact physical
            // parent (`Absent` or `Present { etag, mod_time_ms }`) before staging.
            let mut eligible_online = 0usize;
            let mut bound_parents: BTreeMap<String, CheckpointParentPrecondition> = BTreeMap::new();
            let mut p1_cache: Option<(Bytes, Option<StoredSystemObject>)> = None;
            let mut p2_cache: Option<(Bytes, Option<StoredSystemObject>)> = None;
            for node in &pool.nodes {
                if !node.online || node.partitioned || min_read_ver > node.binary_version {
                    continue;
                }
                for disk in &node.disks {
                    if disk.is_offline() {
                        continue;
                    }
                    let parent = match disk.read_volatile_file_sync(disk_path) {
                        None => CheckpointParentPrecondition::Absent,
                        Some(raw) => match Self::decode_cached_system_bytes(&raw, &mut p1_cache) {
                            Some(obj) => CheckpointParentPrecondition::Present {
                                etag: obj.etag,
                                mod_time_ms: obj.mod_time_ms,
                            },
                            None => CheckpointParentPrecondition::Unconfirmed,
                        },
                    };
                    if parent == CheckpointParentPrecondition::Unconfirmed {
                        continue;
                    }
                    bound_parents.insert(disk.id(), parent);
                    eligible_online += 1;
                }
            }
            if eligible_online < pool_disk_req {
                best_disk_acks = best_disk_acks.max(eligible_online);
                continue;
            }

            // Phase 2: Verify each disk's physical parent still matches its bound precondition,
            // preserve the last committed revision in `.bkp` (never clobbering `.bkp` with an
            // uncommitted sub-quorum residue), and atomically publish `next_obj`!
            let mut pool_node_acks = 0usize;
            let mut pool_disk_acks = 0usize;
            for node in &mut pool.nodes {
                if !node.online || node.partitioned || min_read_ver > node.binary_version {
                    continue;
                }
                let mut node_acked = false;
                for disk in &node.disks {
                    if disk.is_offline() {
                        continue;
                    }
                    let Some(expected_parent) = bound_parents.get(&disk.id()) else {
                        continue;
                    };
                    let current_disk_raw = disk.read_volatile_file_sync(disk_path);
                    let decoded_cur = current_disk_raw
                        .as_ref()
                        .and_then(|raw| Self::decode_cached_system_bytes(raw, &mut p2_cache));
                    let actual_parent = match (&current_disk_raw, &decoded_cur) {
                        (None, _) => CheckpointParentPrecondition::Absent,
                        (Some(_), Some(obj)) => CheckpointParentPrecondition::Present {
                            etag: obj.etag.clone(),
                            mod_time_ms: obj.mod_time_ms,
                        },
                        (Some(_), None) => CheckpointParentPrecondition::Unconfirmed,
                    };
                    if &actual_parent != expected_parent {
                        return Err(ExpressError::PreconditionFailed(format!(
                            "physical checkpoint parent changed on disk {} during commit",
                            disk.id()
                        )));
                    }
                    if let Some(prev_raw) = current_disk_raw
                        && decoded_cur.is_some_and(|o| o.revision <= current_committed_rev)
                    {
                        let _ = disk.write_file(&bkp_path, prev_raw).await;
                        let _ = disk.fsync_file(&bkp_path).await;
                    }
                    if write_durable_atomic(disk, disk_path, encoded.clone())
                        .await
                        .is_ok()
                    {
                        node_acked = true;
                        pool_disk_acks += 1;
                    }
                }
                if node_acked {
                    node.applied_log_index = next_rev;
                    pool_node_acks += 1;
                }
            }
            best_disk_acks = best_disk_acks.max(pool_disk_acks);
            if pool_node_acks >= pool_node_req && pool_disk_acks >= pool_disk_req {
                return Ok(next_obj);
            }
        }

        Err(ExpressError::QuorumNotMet {
            healthy: best_disk_acks,
            required: req_disks,
        })
    }

    fn snapshot_current_checkpoint_doc(&self) -> ExpressStateCheckpointDoc {
        let (gc_queue, directory_operations) =
            if self.checkpoint_schema_version >= CHECKPOINT_SCHEMA_V8 {
                (None, Some(self.directory_operations.clone()))
            } else {
                (Some(self.gc_queue.values().cloned().collect()), None)
            };
        ExpressStateCheckpointDoc {
            applied_index: self.applied_checkpoint_index,
            append_checksums_sanitized: true,
            min_read_version: self.cluster_min_read_version,
            activation_epoch: self.activation_epoch,
            pool_identities: self.persisted_pool_az.clone(),
            buckets: self.buckets.clone(),
            deleted_instances: self.deleted_instances.clone(),
            name_index: self.name_index.values().cloned().collect(),
            idempotency_ledger: self.idempotency_ledger.values().cloned().collect(),
            gc_queue,
            directory_operations,
        }
    }

    fn apply_command_to_checkpoint_doc(
        doc: &mut ExpressStateCheckpointDoc,
        schema_version: u32,
        cmd: &ZonalCommand,
    ) -> Result<u32, ExpressError> {
        let mut target_schema = schema_version;
        doc.applied_index += 1;

        let mut name_map: BTreeMap<(u64, String), NameIndexEntry> = doc
            .name_index
            .drain(..)
            .map(|e| ((e.manifest.bucket_incarnation, e.key.clone()), e))
            .collect();
        let mut idem_map: BTreeMap<(u64, String, String), IdempotencyRecord> = doc
            .idempotency_ledger
            .drain(..)
            .map(|r| {
                (
                    (
                        r.bucket_incarnation,
                        r.caller.clone(),
                        r.client_token.clone(),
                    ),
                    r,
                )
            })
            .collect();
        let mut v7_gc: BTreeMap<String, GcReclaimEntry> = doc
            .gc_queue
            .take()
            .unwrap_or_default()
            .into_iter()
            .map(|g| (g.tx_id.clone(), g))
            .collect();
        let mut v8_ops: BTreeMap<String, DirectoryOperationRecord> =
            doc.directory_operations.take().unwrap_or_default();

        match cmd {
            ZonalCommand::CreateBucket(b) => {
                doc.buckets.insert(b.bucket_name.clone(), b.clone());
            }
            ZonalCommand::DeleteBucket {
                bucket_name,
                incarnation_id,
            } => {
                if let Some(b) = doc.buckets.get_mut(bucket_name)
                    && b.incarnation_id == *incarnation_id
                {
                    b.state = BucketLifecycleState::Tombstone;
                    doc.deleted_instances.insert(b.incarnation_uuid.clone());
                }
                idem_map.retain(|(inc, _, _), _| *inc != *incarnation_id);
            }
            ZonalCommand::ReserveAppendPrepared {
                tx_id,
                bucket_incarnation,
                bucket_instance_uuid,
                object_id,
                proposed_gc,
            } => {
                if target_schema >= CHECKPOINT_SCHEMA_V8 {
                    v8_ops.insert(
                        tx_id.clone(),
                        DirectoryOperationRecord {
                            tx_id: tx_id.clone(),
                            decision: DirectoryDecision::Prepared,
                            affected_keys: Vec::new(),
                            bucket_incarnation: *bucket_incarnation,
                            bucket_instance_uuid: bucket_instance_uuid.clone(),
                            object_id: object_id.clone(),
                            content_gen: 0,
                            segments: vec![proposed_gc.clone()],
                        },
                    );
                } else {
                    v7_gc.insert(proposed_gc.tx_id.clone(), proposed_gc.clone());
                }
            }
            ZonalCommand::AppendCommit {
                bucket_name,
                bucket_incarnation,
                key,
                name_revision,
                manifest,
                attempt_id,
                write_offset,
                replaced_attempts,
            } => {
                let staged_key = format!("gc-staged-{attempt_id}");
                v8_ops.remove(&staged_key);
                v7_gc.remove(&staged_key);
                let mut effective_replaced = replaced_attempts.clone();
                if write_offset.is_none()
                    && let Some(prior) = name_map.get(&(*bucket_incarnation, key.clone()))
                {
                    for s in &prior.manifest.segments {
                        if &s.attempt_id != attempt_id
                            && !effective_replaced
                                .iter()
                                .any(|r| r.attempt_id == s.attempt_id)
                        {
                            effective_replaced.push(GcReclaimEntry {
                                tx_id: format!(
                                    "gc-overwrite-{}-{}",
                                    prior.manifest.object_id.0, s.attempt_id
                                ),
                                bucket_incarnation: *bucket_incarnation,
                                object_id: prior.manifest.object_id.clone(),
                                content_generation: prior.manifest.content_generation,
                                attempt_id: s.attempt_id.clone(),
                                physical_key: s.physical_key.clone(),
                                pool_uuid: s.pool_uuid.clone(),
                                enqueued_at_ms: manifest.last_modified_ms,
                            });
                        }
                    }
                }
                name_map.insert(
                    (*bucket_incarnation, key.clone()),
                    NameIndexEntry {
                        key: key.clone(),
                        shard_id: key_name_shard(key),
                        name_revision: *name_revision,
                        manifest: manifest.clone(),
                    },
                );
                if !effective_replaced.is_empty() {
                    if target_schema >= CHECKPOINT_SCHEMA_V8 {
                        let b_uuid = doc
                            .buckets
                            .get(bucket_name)
                            .map(|b| b.incarnation_uuid.clone())
                            .unwrap_or_default();
                        let op_id = format!("op-overwrite-{attempt_id}");
                        v8_ops.insert(
                            op_id.clone(),
                            DirectoryOperationRecord {
                                tx_id: op_id,
                                decision: DirectoryDecision::Commit,
                                affected_keys: Vec::new(),
                                bucket_incarnation: *bucket_incarnation,
                                bucket_instance_uuid: b_uuid,
                                object_id: effective_replaced[0].object_id.clone(),
                                content_gen: effective_replaced[0].content_generation,
                                segments: effective_replaced,
                            },
                        );
                    } else {
                        for gc in effective_replaced {
                            v7_gc.entry(gc.tx_id.clone()).or_insert(gc);
                        }
                    }
                }
            }
            ZonalCommand::RenameCommit {
                tx_id,
                bucket_name,
                bucket_incarnation,
                src_key,
                dst_key,
                dst_name_revision,
                moved_manifest,
                replaced_target_gc,
                idempotency,
            } => {
                if src_key != dst_key {
                    name_map.remove(&(*bucket_incarnation, src_key.clone()));
                }
                name_map.insert(
                    (*bucket_incarnation, dst_key.clone()),
                    NameIndexEntry {
                        key: dst_key.clone(),
                        shard_id: key_name_shard(dst_key),
                        name_revision: *dst_name_revision,
                        manifest: moved_manifest.clone(),
                    },
                );
                if let Some(idem) = idempotency {
                    let mut fixed = idem.clone();
                    fixed.decision_log_index = doc.applied_index;
                    idem_map.insert(
                        (
                            *bucket_incarnation,
                            fixed.caller.clone(),
                            fixed.client_token.clone(),
                        ),
                        fixed,
                    );
                }
                if !replaced_target_gc.is_empty() {
                    if target_schema >= CHECKPOINT_SCHEMA_V8 {
                        let b_uuid = doc
                            .buckets
                            .get(bucket_name)
                            .map(|b| b.incarnation_uuid.clone())
                            .unwrap_or_default();
                        v8_ops.insert(
                            tx_id.clone(),
                            DirectoryOperationRecord {
                                tx_id: tx_id.clone(),
                                decision: DirectoryDecision::Commit,
                                affected_keys: vec![src_key.clone(), dst_key.clone()],
                                bucket_incarnation: *bucket_incarnation,
                                bucket_instance_uuid: b_uuid,
                                object_id: replaced_target_gc[0].object_id.clone(),
                                content_gen: replaced_target_gc[0].content_generation,
                                segments: replaced_target_gc.clone(),
                            },
                        );
                    } else {
                        for gc in replaced_target_gc {
                            v7_gc.entry(gc.tx_id.clone()).or_insert_with(|| gc.clone());
                        }
                    }
                }
            }
            ZonalCommand::DeleteObject {
                tx_id,
                bucket_name,
                bucket_incarnation,
                key,
                gc_entries,
            } => {
                name_map.remove(&(*bucket_incarnation, key.clone()));
                if !gc_entries.is_empty() {
                    if target_schema >= CHECKPOINT_SCHEMA_V8 {
                        let b_uuid = doc
                            .buckets
                            .get(bucket_name)
                            .map(|b| b.incarnation_uuid.clone())
                            .unwrap_or_default();
                        v8_ops.insert(
                            tx_id.clone(),
                            DirectoryOperationRecord {
                                tx_id: tx_id.clone(),
                                decision: DirectoryDecision::Commit,
                                affected_keys: vec![key.clone()],
                                bucket_incarnation: *bucket_incarnation,
                                bucket_instance_uuid: b_uuid,
                                object_id: gc_entries[0].object_id.clone(),
                                content_gen: gc_entries[0].content_generation,
                                segments: gc_entries.clone(),
                            },
                        );
                    } else {
                        for gc in gc_entries {
                            v7_gc.entry(gc.tx_id.clone()).or_insert_with(|| gc.clone());
                        }
                    }
                }
            }
            ZonalCommand::AcknowledgeGc { completed_tx_ids } => {
                for id in completed_tx_ids {
                    v8_ops.remove(id);
                    v7_gc.remove(id);
                }
            }
            ZonalCommand::UpdateAuthEpoch {
                revocation_epoch, ..
            } => {
                for b in doc.buckets.values_mut() {
                    if b.state == BucketLifecycleState::Active {
                        b.min_policy_epoch = b.min_policy_epoch.max(*revocation_epoch);
                    }
                }
            }
            ZonalCommand::UpdateZoneBinding {
                bucket_name,
                incarnation_id,
                primary_pool,
                allowed_pools,
                binding_epoch,
                ..
            } => {
                if let Some(b) = doc.buckets.get_mut(bucket_name)
                    && b.incarnation_id == *incarnation_id
                {
                    b.primary_pool = primary_pool.clone();
                    b.allowed_pools = allowed_pools.clone();
                    b.binding_epoch = *binding_epoch;
                }
            }
            ZonalCommand::MigrateManifestPool {
                bucket_incarnation,
                key,
                manifest,
            } => {
                if let Some(entry) = name_map.get_mut(&(*bucket_incarnation, key.clone())) {
                    entry.manifest = manifest.clone();
                }
            }
            ZonalCommand::PersistMinReadVersion {
                min_read_version,
                activation_epoch,
            } => {
                if *min_read_version >= 2 {
                    if !v7_gc.is_empty() {
                        return Err(ExpressError::CapabilityNotReady(format!(
                            "cannot publish v8 checkpoint with {} unresolved legacy v7 gc_queue entries",
                            v7_gc.len()
                        )));
                    }
                    target_schema = CHECKPOINT_SCHEMA_V8;
                }
                doc.min_read_version = doc.min_read_version.max(*min_read_version);
                doc.activation_epoch = doc.activation_epoch.max(*activation_epoch);
            }
        }

        doc.name_index = name_map.into_values().collect();
        doc.idempotency_ledger = idem_map.into_values().collect();
        if target_schema >= CHECKPOINT_SCHEMA_V8 {
            if !v7_gc.is_empty() {
                return Err(ExpressError::CapabilityNotReady(
                    "refusing to publish v8 checkpoint with unresolved legacy v7 entries"
                        .to_string(),
                ));
            }
            doc.gc_queue = None;
            doc.directory_operations = Some(v8_ops);
        } else {
            doc.gc_queue = Some(v7_gc.into_values().collect());
            doc.directory_operations = None;
        }
        Ok(target_schema)
    }

    fn install_published_checkpoint_in_memory(
        &mut self,
        doc: ExpressStateCheckpointDoc,
        schema_version: u32,
        etag: String,
    ) {
        self.checkpoint_schema_version = schema_version;
        self.applied_checkpoint_index = doc.applied_index;
        self.last_state_etag = Some(etag);
        self.cluster_min_read_version = doc.min_read_version;
        self.activation_epoch = doc.activation_epoch;
        if self.cluster_min_read_version >= 2 {
            self.write_activated = true;
        }
        for (pool, az) in doc.pool_identities {
            self.persisted_pool_az.entry(pool).or_insert(az);
        }
        self.buckets = doc.buckets;
        self.deleted_instances = doc.deleted_instances;
        self.name_index = doc
            .name_index
            .into_iter()
            .map(|e| ((e.manifest.bucket_incarnation, e.key.clone()), e))
            .collect();
        self.idempotency_ledger = doc
            .idempotency_ledger
            .into_iter()
            .map(|r| {
                (
                    (
                        r.bucket_incarnation,
                        r.caller.clone(),
                        r.client_token.clone(),
                    ),
                    r,
                )
            })
            .collect();
        self.gc_queue = doc
            .gc_queue
            .unwrap_or_default()
            .into_iter()
            .map(|g| (g.tx_id.clone(), g))
            .collect();
        self.directory_operations = doc.directory_operations.unwrap_or_default();
        let max_rev = self
            .name_index
            .values()
            .map(|e| e.name_revision)
            .max()
            .unwrap_or(0);
        self.next_name_revision = self.next_name_revision.max(max_rev + 1);
    }

    /// Serialize checkpoint mutation under `s3express/zonal-log.lock`, enforce the
    /// all-pool system-key read barrier on `.rustfs.sys/s3express/state.json`, persist
    /// via conditional ECStore `PutObject` (`If-None-Match: "*"` / `If-Match: <etag>`),
    /// and publish in memory only after durable quorum success (`#10340` `persist_candidate`).
    async fn commit_zonal_log(&mut self, az: &str, cmd: ZonalCommand) -> Result<u64, ExpressError> {
        tokio::task::yield_now().await;
        let lock_owner = format!("zonal-pub-{}", self.rng.next_u64());
        let _pub_lock = self
            .acquire_zonal_locks(0, &lock_owner, &[EXPRESS_ZONAL_LOCK_KEY])
            .await?;

        // Check target AZ has at least one active writable pool before mutating global state.json!
        let mut az_writable_disks = 0usize;
        let mut az_node_acks = 0usize;
        let mut az_req_disks = self.topology.write_quorum;
        let mut az_pool_ok = false;
        for pool in &self.pools {
            if pool.az != az || pool.decommissioned || pool.decommissioning {
                continue;
            }
            az_req_disks = pool.topology.write_quorum;
            let mut p_disks = 0usize;
            let mut p_nodes = 0usize;
            for node in &pool.nodes {
                if !node.online
                    || node.partitioned
                    || self.cluster_min_read_version > node.binary_version
                {
                    continue;
                }
                let online_d = node.disks.iter().filter(|d| !d.is_offline()).count();
                if online_d > 0 {
                    p_nodes += 1;
                    p_disks += online_d;
                }
            }
            az_writable_disks = az_writable_disks.max(p_disks);
            az_node_acks = az_node_acks.max(p_nodes);
            if p_disks >= pool.topology.write_quorum && p_nodes >= pool.topology.lock_quorum() {
                az_pool_ok = true;
            }
        }
        if !az_pool_ok {
            return Err(ExpressError::QuorumNotMet {
                healthy: az_writable_disks,
                required: az_req_disks,
            });
        }

        let authoritative = self.read_authoritative_state_checkpoint().await?;
        let (mut candidate, expected_etag, base_schema) = match authoritative {
            Some((doc, stored)) => {
                let schema = validate_checkpoint_ownership_format(&stored.body)?;
                if doc.applied_index < self.applied_checkpoint_index {
                    return Err(ExpressError::PreconditionFailed(format!(
                        "checkpoint index regression: stored {} < local {}",
                        doc.applied_index, self.applied_checkpoint_index
                    )));
                }
                (doc, Some(stored.etag), schema)
            }
            None => (
                self.snapshot_current_checkpoint_doc(),
                None,
                self.checkpoint_schema_version,
            ),
        };
        candidate.pool_identities = self.persisted_pool_az.clone();

        let next_schema = Self::apply_command_to_checkpoint_doc(&mut candidate, base_schema, &cmd)?;
        let body = serde_json::to_vec(&candidate).expect("serialize ExpressStateCheckpointDoc");
        let verified_schema = validate_checkpoint_ownership_format(&body)?;
        debug_assert_eq!(verified_schema, next_schema);

        let stored = self
            .put_system_object_conditional(
                EXPRESS_STATE_DISK_PATH,
                EXPRESS_STATE_OBJECT_KEY,
                expected_etag.as_deref(),
                Some(az),
                body,
            )
            .await?;

        let committed_index = candidate.applied_index;
        let term = self.raft_term;
        self.install_published_checkpoint_in_memory(
            candidate,
            verified_schema,
            stored.etag.clone(),
        );
        self.commit_log.push((committed_index, term, cmd));
        self.trace_events.push(format!(
            "state_checkpoint_put:idx={committed_index}:schema=v{verified_schema}:etag={}",
            stored.etag
        ));
        Ok(committed_index)
    }

    /// Persist a bucket's sharded name index page using `RXSN` snapshot framing.
    async fn persist_name_shard(&self, az: &str, shard_id: usize, index_seq: u64) {
        let entries: Vec<&NameIndexEntry> = self
            .name_index
            .values()
            .filter(|e| e.shard_id == shard_id)
            .collect();
        let state_bytes = serde_json::to_vec(&entries).expect("serialize name shard");
        let snap = encode_snapshot_record(&ZonalSnapshotRecord {
            last_included_term: self.raft_term,
            last_included_index: index_seq.max(1),
            state_bytes,
        });
        let path = format!("express/index/shard-{shard_id}.idx");
        for pool in &self.pools {
            if pool.az != az || pool.decommissioned {
                continue;
            }
            for node in &pool.nodes {
                if !node.online || node.partitioned {
                    continue;
                }
                if let Some(disk) = node.disks.iter().find(|d| !d.is_offline()) {
                    let _ = write_durable_atomic(disk, &path, Bytes::from(snap.clone())).await;
                }
            }
        }
    }

    /// Create a directory bucket bound to `az` and `primary_pool`.
    pub async fn create_directory_bucket(
        &mut self,
        bucket_name: &str,
        az: &str,
        primary_pool: PoolUuid,
    ) -> Result<BucketIncarnation, ExpressError> {
        let pool_az = self
            .persisted_pool_az
            .get(&primary_pool)
            .cloned()
            .ok_or_else(|| ExpressError::NotFound(primary_pool.0.clone()))?;
        if pool_az != az {
            return Err(ExpressError::CrossAzForbidden {
                bucket_az: az.to_string(),
                target_az: pool_az,
            });
        }
        let inc_id = self.next_incarnation.get(bucket_name).copied().unwrap_or(0) + 1;
        self.next_incarnation
            .insert(bucket_name.to_string(), inc_id);
        let allowed_pools: BTreeSet<PoolUuid> = self
            .pools
            .iter()
            .filter(|p| p.az == az && !p.decommissioned && !p.decommissioning)
            .map(|p| p.pool_uuid.clone())
            .collect();
        let inc = BucketIncarnation {
            bucket_name: bucket_name.to_string(),
            incarnation_id: inc_id,
            incarnation_uuid: self.rng.gen_uuid_v4().to_string(),
            az: az.to_string(),
            primary_pool,
            allowed_pools,
            binding_epoch: self.topology_epoch,
            state: BucketLifecycleState::Active,
            min_policy_epoch: 0,
        };
        let _ = self
            .commit_zonal_log(az, ZonalCommand::CreateBucket(inc.clone()))
            .await?;
        self.trace_events
            .push(format!("create_bucket:{bucket_name}:inc={inc_id}:az={az}"));
        Ok(inc)
    }

    /// Delete an empty directory bucket (publishing Tombstone in `state.json` first,
    /// then revoking its bucket incarnation in `revocation.json`).
    pub async fn delete_directory_bucket(
        &mut self,
        bucket_name: &str,
    ) -> Result<u64, ExpressError> {
        let bucket = self
            .buckets
            .get(bucket_name)
            .cloned()
            .ok_or_else(|| ExpressError::NotFound(bucket_name.to_string()))?;
        let has_live = self
            .name_index
            .keys()
            .any(|(inc, _)| *inc == bucket.incarnation_id);
        if has_live {
            return Err(ExpressError::BucketNotEmpty(bucket_name.to_string()));
        }
        let _ = self
            .commit_zonal_log(
                &bucket.az,
                ZonalCommand::DeleteBucket {
                    bucket_name: bucket_name.to_string(),
                    incarnation_id: bucket.incarnation_id,
                },
            )
            .await?;
        self.revoked_bucket_incarnations
            .insert(bucket.incarnation_id);
        for pool in &mut self.pools {
            for node in &mut pool.nodes {
                node.read_cache
                    .retain(|(inc, _), _| *inc != bucket.incarnation_id);
            }
        }
        self.trace_events.push(format!(
            "delete_bucket:{bucket_name}:inc={}",
            bucket.incarnation_id
        ));
        Ok(bucket.incarnation_id)
    }

    /// Issue an S3 Express session credential bound to the active bucket incarnation.
    pub fn issue_session(
        &mut self,
        principal: &str,
        bucket_name: &str,
        mode: SessionMode,
    ) -> Result<SessionCredential, ExpressError> {
        let bucket = self
            .buckets
            .get(bucket_name)
            .filter(|b| b.state == BucketLifecycleState::Active)
            .cloned()
            .ok_or_else(|| ExpressError::NotFound(bucket_name.to_string()))?;
        let now_ms = self.clock.now_unix_ms();
        let cred = SessionCredential {
            session_id: format!("sess-{}", self.rng.gen_uuid_v4()),
            principal: principal.to_string(),
            bucket_name: bucket_name.to_string(),
            bucket_incarnation: bucket.incarnation_id,
            mode,
            issued_at_ms: now_ms,
            expires_at_ms: now_ms + EXPRESS_SESSION_TTL_MS,
            issued_revocation_epoch: self.cluster_revocation_epoch,
            signing_key_epoch: self.cluster_signing_key_epoch,
        };
        self.trace_events.push(format!(
            "issue_session:{}:inc={}:ep={}",
            principal, bucket.incarnation_id, cred.issued_revocation_epoch
        ));
        Ok(cred)
    }

    /// Publish a revocation watermark update to `.rustfs.sys/s3express/revocation.json`
    /// via conditional ECStore `PutObject` serialized under `s3express/zonal-log.lock`,
    /// merging the latest stored watermark across all active pools and confirming
    /// `WATERMARK_LEASE_SECS = 30` leases on online unpartitioned nodes.
    pub async fn publish_revocation_epoch(
        &mut self,
        bucket_name: &str,
        proposed_epoch: u64,
        rotate_signing_key: bool,
    ) -> Result<u64, ExpressError> {
        let az = self
            .buckets
            .get(bucket_name)
            .map(|b| b.az.clone())
            .unwrap_or_else(|| "az-a".to_string());

        if self
            .crashes
            .take_if_armed(CrashPoint::ExpressAuthEpochPublish, bucket_name)
        {
            self.probes.reachable(
                CrashPoint::ExpressAuthEpochPublish
                    .express_probe_id()
                    .unwrap(),
                json!({"bucket": bucket_name, "proposed_epoch": proposed_epoch}),
            );
            self.trace_events.push(format!(
                "crash:auth_epoch_publish:{bucket_name}:ep={proposed_epoch}"
            ));
            return Err(ExpressError::CrashInjected(
                CrashPoint::ExpressAuthEpochPublish,
            ));
        }

        // Update durable policy floor in `state.json` first, then publish `revocation.json`!
        let next_key_candidate = if rotate_signing_key {
            self.cluster_signing_key_epoch + 1
        } else {
            self.cluster_signing_key_epoch
        };
        let tentative_ep = self.cluster_revocation_epoch.max(proposed_epoch);
        let _ = self
            .commit_zonal_log(
                &az,
                ZonalCommand::UpdateAuthEpoch {
                    revocation_epoch: tentative_ep,
                    signing_key_epoch: next_key_candidate,
                },
            )
            .await?;

        let lock_owner = format!("rev-pub-{}", self.rng.next_u64());
        let _pub_lock = self
            .acquire_zonal_locks(0, &lock_owner, &[EXPRESS_ZONAL_LOCK_KEY])
            .await?;

        let stored_rev = self
            .read_system_object_all_pools(EXPRESS_REVOCATION_DISK_PATH)
            .await?;
        let (mut wm, expected_etag) = match stored_rev {
            Some(obj) => {
                let decoded: RevocationWatermarkDoc = serde_json::from_slice(&obj.body)
                    .map_err(|e| ExpressError::CorruptedPayload(format!("revocation.json: {e}")))?;
                (decoded, Some(obj.etag))
            }
            None => (RevocationWatermarkDoc::default(), None),
        };
        let effective_epoch = wm
            .global_epoch
            .max(self.cluster_revocation_epoch)
            .max(proposed_epoch);
        let effective_key_epoch = wm.signing_key_epoch.max(next_key_candidate);
        wm.global_epoch = effective_epoch;
        wm.signing_key_epoch = effective_key_epoch;
        for &rev_inc in &self.revoked_bucket_incarnations {
            wm.revoked_bucket_incarnations.insert(rev_inc);
        }
        if let Some(b) = self.buckets.get(bucket_name) {
            wm.bucket_min_policy_epoch
                .insert(b.incarnation_id, effective_epoch);
        }

        let wm_bytes = serde_json::to_vec(&wm).expect("serialize RevocationWatermarkDoc");
        let _ = self
            .put_system_object_conditional(
                EXPRESS_REVOCATION_DISK_PATH,
                EXPRESS_REVOCATION_OBJECT_KEY,
                expected_etag.as_deref(),
                Some(&az),
                wm_bytes,
            )
            .await?;

        self.cluster_revocation_epoch = effective_epoch;
        self.cluster_signing_key_epoch = effective_key_epoch;

        let started_at_ms = self.clock.now_unix_ms();
        let node_targets: Vec<(PoolUuid, String)> = self
            .pools
            .iter()
            .filter(|p| !p.decommissioned)
            .flat_map(|p| {
                p.nodes
                    .iter()
                    .filter(|n| n.online && !n.partitioned)
                    .map(move |n| (p.pool_uuid.clone(), n.node_id.clone()))
            })
            .collect();
        for (p_uuid, n_id) in node_targets {
            let _ =
                self.confirm_node_revocation_watermark(&p_uuid, &n_id, Some(&wm), started_at_ms);
        }

        self.trace_events.push(format!(
            "auth_epoch_published:ep={effective_epoch}:key_ep={effective_key_epoch}"
        ));
        Ok(effective_epoch)
    }

    /// Deliver a potentially out-of-order policy/epoch update to a single node
    /// (monotonic merge matching `SessionManager::merge_revocation_watermark`).
    pub fn deliver_policy_epoch_to_node(
        &mut self,
        pool_uuid: &PoolUuid,
        node_id: &str,
        delivered_epoch: u64,
    ) -> u64 {
        if let Some(node) = self.find_node_mut(pool_uuid, node_id) {
            if delivered_epoch > node.revocation_epoch {
                node.revocation_epoch = delivered_epoch;
                node.session_verify_cache.clear();
            }
            return node.revocation_epoch;
        }
        0
    }

    /// Validate a session on a specific node using ONLY local node state & its
    /// `WATERMARK_LEASE_SECS = 30` freshness lease (`ensure_node_freshness`),
    /// durable `state.json` floors, strict expiry `now < expires_at`, monotonic
    /// revocation/key epochs, and session mode (NEVER reading `self.cluster_revocation_epoch`!).
    pub fn validate_session(
        &mut self,
        pool_uuid: &PoolUuid,
        node_id: &str,
        cred: &SessionCredential,
        requires_write: bool,
    ) -> Result<(), ExpressError> {
        let now_ms = self.current_node_now_ms(pool_uuid, node_id);
        self.ensure_node_freshness(pool_uuid, node_id, now_ms)?;

        let (node_rev_ep, node_key_ep) = {
            let node = self
                .find_node(pool_uuid, node_id)
                .ok_or_else(|| ExpressError::NotFound(node_id.to_string()))?;
            (node.revocation_epoch, node.signing_key_epoch)
        };

        let bucket = self
            .buckets
            .get(&cred.bucket_name)
            .filter(|b| {
                b.state == BucketLifecycleState::Active
                    && !self.deleted_instances.contains(&b.incarnation_uuid)
            })
            .ok_or_else(|| ExpressError::AuthWrongIncarnation(cred.bucket_name.clone()))?;
        if bucket.incarnation_id != cred.bucket_incarnation {
            return Err(ExpressError::AuthWrongIncarnation(format!(
                "cred incarnation {} != active {}",
                cred.bucket_incarnation, bucket.incarnation_id
            )));
        }
        if now_ms >= cred.expires_at_ms {
            return Err(ExpressError::AuthExpired(format!(
                "now={now_ms} >= expires_at={}",
                cred.expires_at_ms
            )));
        }
        let min_policy_floor = bucket.min_policy_epoch;
        if cred.issued_revocation_epoch < node_rev_ep
            || cred.issued_revocation_epoch < min_policy_floor
            || cred.signing_key_epoch < node_key_ep
        {
            return Err(ExpressError::AuthRevoked(format!(
                "cred (ep={}, key={}) < node (ep={}, floor={min_policy_floor}, key={})",
                cred.issued_revocation_epoch, cred.signing_key_epoch, node_rev_ep, node_key_ep
            )));
        }
        if requires_write && cred.mode == SessionMode::ReadOnly {
            return Err(ExpressError::AuthReadOnlyDenied(cred.session_id.clone()));
        }
        if let Some(node) = self.find_node_mut(pool_uuid, node_id) {
            node.session_verify_cache.insert(cred.session_id.clone());
        }
        Ok(())
    }

    /// Select an eligible target pool STRICTLY inside the bucket's AZ.
    fn select_allowed_az_pool(
        &self,
        bucket: &BucketIncarnation,
        preferred_pool: Option<&PoolUuid>,
        required_bytes: u64,
    ) -> Result<PoolUuid, ExpressError> {
        let mut candidates: Vec<&ExpressPool> = Vec::new();
        if let Some(pref) = preferred_pool
            && let Some(p) = self.find_pool(pref)
        {
            if p.az != bucket.az {
                return Err(ExpressError::CrossAzForbidden {
                    bucket_az: bucket.az.clone(),
                    target_az: p.az.clone(),
                });
            }
            if !p.decommissioned
                && !p.decommissioning
                && bucket.allowed_pools.contains(&p.pool_uuid)
            {
                candidates.push(p);
            }
        }
        for p in &self.pools {
            if p.az != bucket.az
                || p.decommissioned
                || p.decommissioning
                || !bucket.allowed_pools.contains(&p.pool_uuid)
            {
                continue;
            }
            if !candidates.iter().any(|c| c.pool_uuid == p.pool_uuid) {
                candidates.push(p);
            }
        }

        let mut saw_capacity_full = false;
        let mut best_healthy = 0usize;
        let mut best_required = self.topology.write_quorum;

        for pool in candidates {
            let mut writable_drives = 0usize;
            for node in &pool.nodes {
                if !node.online || node.partitioned {
                    continue;
                }
                for disk in &node.disks {
                    if disk.is_offline() {
                        continue;
                    }
                    if let Some(avail) = disk.available_capacity_bytes()
                        && avail < required_bytes
                    {
                        saw_capacity_full = true;
                        continue;
                    }
                    writable_drives += 1;
                }
            }
            if writable_drives >= pool.topology.write_quorum {
                return Ok(pool.pool_uuid.clone());
            }
            if writable_drives > best_healthy {
                best_healthy = writable_drives;
                best_required = pool.topology.write_quorum;
            }
        }

        if saw_capacity_full {
            Err(ExpressError::ZoneCapacityExhausted(format!(
                "no pool in AZ {} has capacity for {required_bytes} bytes",
                bucket.az
            )))
        } else {
            Err(ExpressError::QuorumNotMet {
                healthy: best_healthy,
                required: best_required,
            })
        }
    }

    /// Execute an S3 Express overwrite `PutObject` (`write_offset: None`),
    /// create-only `AppendObject` (`write_offset: Some(0)` — fails with
    /// [`ExpressError::InvalidWriteOffset`] if key already exists!), or
    /// streaming `AppendObject` (`write_offset: Some(n)`) using `#10340`'s
    /// 2-phase `Prepared` reservation + publication checkpoints in `state.json`,
    /// `__rustfs_dir_internal__/` physical keys, GF(2^8) Reed-Solomon shards,
    /// cancel-safe locks & `PendingTxGuard`, and incremental CRC-64/NVME.
    #[allow(clippy::too_many_arguments)]
    pub async fn put_or_append(
        &mut self,
        pool_uuid: &PoolUuid,
        node_id: &str,
        session: &SessionCredential,
        bucket_name: &str,
        key: &str,
        write_offset: Option<u64>,
        delta: &[u8],
        expected_topology_epoch: Option<u64>,
        expected_lock_epoch: Option<u64>,
        preferred_data_pool: Option<&PoolUuid>,
        oracle: Option<&mut ExpressReferenceOracle>,
    ) -> Result<AppendResult, ExpressError> {
        self.put_or_append_with_declared_len(
            pool_uuid,
            node_id,
            session,
            bucket_name,
            key,
            write_offset,
            delta,
            None,
            expected_topology_epoch,
            expected_lock_epoch,
            preferred_data_pool,
            oracle,
        )
        .await
    }

    /// Variant of [`ExpressSimCluster::put_or_append`] allowing callers to supply
    /// a `declared_write_len` (e.g., `5 GiB + 1`) to test `EntityTooLarge` without
    /// allocating multi-gigabyte buffers in memory.
    #[allow(clippy::too_many_arguments)]
    pub async fn put_or_append_with_declared_len(
        &mut self,
        pool_uuid: &PoolUuid,
        node_id: &str,
        session: &SessionCredential,
        bucket_name: &str,
        key: &str,
        write_offset: Option<u64>,
        delta: &[u8],
        declared_write_len: Option<u64>,
        expected_topology_epoch: Option<u64>,
        expected_lock_epoch: Option<u64>,
        preferred_data_pool: Option<&PoolUuid>,
        oracle: Option<&mut ExpressReferenceOracle>,
    ) -> Result<AppendResult, ExpressError> {
        let mut oracle = oracle;
        let effective_write_len = declared_write_len.unwrap_or(delta.len() as u64);
        validate_write_limits(effective_write_len, 1)?;

        let local_v8_capable = self
            .find_node(pool_uuid, node_id)
            .is_some_and(|n| n.is_unix && n.policy_version >= CHECKPOINT_SCHEMA_V8);
        if !self.write_activated
            || self.cluster_min_read_version < 2
            || self.checkpoint_schema_version < CHECKPOINT_SCHEMA_V8
            || !local_v8_capable
        {
            return Err(ExpressError::CapabilityNotReady(format!(
                "write_activated={}, min_read_version={}, schema=v{}",
                self.write_activated, self.cluster_min_read_version, self.checkpoint_schema_version
            )));
        }
        self.validate_session(pool_uuid, node_id, session, true)?;

        if let Some(exp_top) = expected_topology_epoch
            && exp_top != self.topology_epoch
        {
            return Err(ExpressError::StaleFenceRejected {
                expected_epoch: self.topology_epoch,
                got_epoch: exp_top,
            });
        }
        if let Some(exp_lock) = expected_lock_epoch
            && exp_lock != self.lock_epoch
        {
            return Err(ExpressError::StaleFenceRejected {
                expected_epoch: self.lock_epoch,
                got_epoch: exp_lock,
            });
        }

        let bucket = self
            .buckets
            .get(bucket_name)
            .filter(|b| b.state == BucketLifecycleState::Active)
            .cloned()
            .ok_or_else(|| ExpressError::NotFound(bucket_name.to_string()))?;

        let attempt_id = self.rng.gen_uuid_v4().to_string();
        let staged_gc_key = format!("gc-staged-{attempt_id}");
        let _tx_guard = PendingTxGuard::enter(Arc::clone(&self.pending_txs), staged_gc_key.clone());
        let _lock_guard = self
            .acquire_zonal_locks(bucket.incarnation_id, &staged_gc_key, &[key])
            .await?;

        let existing = self
            .name_index
            .get(&(bucket.incarnation_id, key.to_string()))
            .cloned();

        let (
            object_id,
            next_gen,
            mut segments,
            prev_parts,
            prev_crc,
            prev_len,
            prev_etag,
            enc_key_id,
            seg_offset,
            is_overwrite_put,
        ) = match write_offset {
            None => {
                let obj_id = ObjectId(self.rng.gen_uuid_v4().to_string());
                (
                    obj_id,
                    1u64,
                    Vec::new(),
                    0usize,
                    crc64nvme(&[]),
                    0u64,
                    format!("\"{}\"", sha256_hex(delta)),
                    format!("kms-key-inc-{}", bucket.incarnation_id),
                    0u64,
                    true,
                )
            }
            Some(0) => {
                if let Some(entry) = existing.as_ref() {
                    return Err(ExpressError::InvalidWriteOffset {
                        expected: entry.manifest.logical_length,
                        got: 0,
                    });
                }
                let obj_id = ObjectId(self.rng.gen_uuid_v4().to_string());
                (
                    obj_id,
                    1u64,
                    Vec::new(),
                    0usize,
                    crc64nvme(&[]),
                    0u64,
                    format!("\"{}\"", sha256_hex(delta)),
                    format!("kms-key-inc-{}", bucket.incarnation_id),
                    0u64,
                    false,
                )
            }
            Some(offset) => {
                let Some(entry) = existing.as_ref() else {
                    return Err(ExpressError::InvalidWriteOffset {
                        expected: 0,
                        got: offset,
                    });
                };
                if entry.manifest.logical_length != offset {
                    return Err(ExpressError::InvalidWriteOffset {
                        expected: entry.manifest.logical_length,
                        got: offset,
                    });
                }
                (
                    entry.manifest.object_id.clone(),
                    entry.manifest.content_generation + 1,
                    entry.manifest.segments.clone(),
                    entry.manifest.cumulative_parts,
                    entry.manifest.full_crc64nvme,
                    entry.manifest.logical_length,
                    entry.manifest.etag.clone(),
                    entry.manifest.encryption_key_id.clone(),
                    offset,
                    false,
                )
            }
        };

        let next_parts = prev_parts + 1;
        validate_write_limits(effective_write_len, next_parts)?;

        let target_pool_uuid =
            self.select_allowed_az_pool(&bucket, preferred_data_pool, (delta.len() as u64).max(1))?;
        let (target_az, data_shards, parity_shards, write_quorum) = self
            .find_pool(&target_pool_uuid)
            .map(|p| {
                (
                    p.az.clone(),
                    p.topology.data_shards,
                    p.topology.parity_shards,
                    p.topology.write_quorum,
                )
            })
            .ok_or_else(|| ExpressError::NotFound(target_pool_uuid.0.clone()))?;

        let rpc_ev = ZoneRpcEvent {
            op: "append_segment".to_string(),
            bucket_name: bucket_name.to_string(),
            bucket_az: bucket.az.clone(),
            target_pool: target_pool_uuid.clone(),
            target_az,
        };
        if let Some(o) = oracle.as_deref_mut() {
            o.check_zone_rpc(&rpc_ev);
        }
        self.rpc_events.push(rpc_ev);

        let nonce = format!("nonce-{}", self.rng.gen_uuid_v4());
        if let Some(o) = oracle.as_deref_mut() {
            o.record_encryption_nonce(&attempt_id, &nonce);
        }
        let seg_id = (segments.len() as u64) + 1;
        let physical_key =
            internal_physical_key(&bucket.incarnation_uuid, &object_id.0, seg_id, &attempt_id);
        let crash_key = format!("{bucket_name}/{key}");

        // Phase 1 (`#10340` Reservation Checkpoint): publish a `Prepared` record with
        // `content_gen = 0` and the exact proposed physical address BEFORE writing shards!
        let proposed_gc = GcReclaimEntry {
            tx_id: staged_gc_key.clone(),
            bucket_incarnation: bucket.incarnation_id,
            object_id: object_id.clone(),
            content_generation: next_gen,
            attempt_id: attempt_id.clone(),
            physical_key: physical_key.clone(),
            pool_uuid: target_pool_uuid.clone(),
            enqueued_at_ms: self.clock.now_unix_ms(),
        };
        let _ = self
            .commit_zonal_log(
                &bucket.az,
                ZonalCommand::ReserveAppendPrepared {
                    tx_id: staged_gc_key.clone(),
                    bucket_incarnation: bucket.incarnation_id,
                    bucket_instance_uuid: bucket.incarnation_uuid.clone(),
                    object_id: object_id.clone(),
                    proposed_gc,
                },
            )
            .await?;

        // Phase 2: Reed-Solomon encode `delta` into `data_shards + parity_shards` distinct shards!
        let encoded_shards = rs_encode(delta, data_shards, parity_shards)
            .map_err(|e| ExpressError::CorruptedPayload(e.to_string()))?;
        let shard_hashes: Vec<String> = encoded_shards
            .iter()
            .map(|s| s.sha256_hex.clone())
            .collect();

        tokio::task::yield_now().await;

        self.stored_attempts.insert(
            (bucket.incarnation_id, attempt_id.clone()),
            (target_pool_uuid.clone(), physical_key.clone()),
        );
        let mut written_drives = 0usize;
        if let Some(pool) = self.find_pool(&target_pool_uuid) {
            let mut global_drive_idx = 0usize;
            for node in &pool.nodes {
                for disk in &node.disks {
                    let shard = &encoded_shards[global_drive_idx];
                    global_drive_idx += 1;
                    if !node.online || node.partitioned || disk.is_offline() {
                        continue;
                    }
                    if self
                        .crashes
                        .take_if_armed(CrashPoint::ExpressAppendSegmentWrite, &crash_key)
                    {
                        self.probes.reachable(
                            CrashPoint::ExpressAppendSegmentWrite
                                .express_probe_id()
                                .unwrap(),
                            json!({"key": crash_key, "attempt_id": attempt_id}),
                        );
                        let _ = write_durable_atomic(
                            disk,
                            &physical_key,
                            Bytes::copy_from_slice(&shard.bytes),
                        )
                        .await;
                        self.stored_attempts.insert(
                            (bucket.incarnation_id, attempt_id.clone()),
                            (target_pool_uuid.clone(), physical_key.clone()),
                        );
                        self.trace_events.push(format!(
                            "crash:append_segment_write:{crash_key}:{attempt_id}"
                        ));
                        return Err(ExpressError::CrashInjected(
                            CrashPoint::ExpressAppendSegmentWrite,
                        ));
                    }
                    if write_durable_atomic(
                        disk,
                        &physical_key,
                        Bytes::copy_from_slice(&shard.bytes),
                    )
                    .await
                    .is_ok()
                    {
                        written_drives += 1;
                    }
                }
            }
        }

        if written_drives < write_quorum {
            return Err(ExpressError::QuorumNotMet {
                healthy: written_drives,
                required: write_quorum,
            });
        }

        if self
            .crashes
            .take_if_armed(CrashPoint::ExpressAppendProofSync, &crash_key)
        {
            self.probes.reachable(
                CrashPoint::ExpressAppendProofSync
                    .express_probe_id()
                    .unwrap(),
                json!({"key": crash_key, "attempt_id": attempt_id}),
            );
            self.trace_events
                .push(format!("crash:append_proof_sync:{crash_key}:{attempt_id}"));
            return Err(ExpressError::CrashInjected(
                CrashPoint::ExpressAppendProofSync,
            ));
        }

        let is_inline = seg_offset == 0 && delta.len() <= EXPRESS_INLINE_THRESHOLD_BYTES;
        let layout_gen = if self.checkpoint_schema_version >= CHECKPOINT_SCHEMA_V8 && seg_offset > 0
        {
            SegmentLayout::AppendDataV1
        } else {
            SegmentLayout::DirectV2
        };
        let delta_crc = crc64nvme(delta);
        let delta_sha = sha256_hex(delta);
        let seg = SegmentDescriptor {
            segment_id: seg_id,
            attempt_id: attempt_id.clone(),
            offset: seg_offset,
            length: delta.len() as u64,
            crc64nvme: delta_crc,
            sha256: delta_sha,
            pool_uuid: target_pool_uuid.clone(),
            set_index: 0,
            physical_key: physical_key.clone(),
            layout_gen,
            encryption_nonce: nonce,
            inline: is_inline,
            data_shards,
            parity_shards,
            shard_hashes,
        };
        segments.push(seg);

        let full_crc = crc64nvme_combine(prev_crc, delta_crc, delta.len() as u64);
        let mut full_bytes = Vec::with_capacity((prev_len as usize) + delta.len());
        if let Some(prev_entry) = existing.as_ref()
            && !is_overwrite_put
            && seg_offset > 0
        {
            full_bytes = self.read_manifest_bytes(&prev_entry.manifest).await?;
        }
        full_bytes.extend_from_slice(delta);
        let full_sha = sha256_hex(&full_bytes);
        let new_etag = if seg_offset == 0 {
            prev_etag
        } else {
            format!("\"{}-{}\"", &full_sha[..16], segments.len())
        };
        let now_ms = self.current_node_now_ms(pool_uuid, node_id);
        let manifest = ObjectManifest {
            object_id: object_id.clone(),
            bucket_incarnation: bucket.incarnation_id,
            content_generation: next_gen,
            logical_length: prev_len + (delta.len() as u64),
            cumulative_parts: next_parts,
            segments,
            full_crc64nvme: full_crc,
            full_sha256: full_sha.clone(),
            etag: new_etag.clone(),
            last_modified_ms: now_ms,
            encryption_key_id: enc_key_id.clone(),
            format_version: self.checkpoint_schema_version,
        };

        // Re-verify auth epoch and topology fence at commit barrier!
        tokio::task::yield_now().await;
        self.validate_session(pool_uuid, node_id, session, true)?;
        if let Some(exp_top) = expected_topology_epoch
            && exp_top != self.topology_epoch
        {
            return Err(ExpressError::StaleFenceRejected {
                expected_epoch: self.topology_epoch,
                got_epoch: exp_top,
            });
        }

        if self
            .crashes
            .take_if_armed(CrashPoint::ExpressAppendMetaCommit, &crash_key)
        {
            self.probes.reachable(
                CrashPoint::ExpressAppendMetaCommit
                    .express_probe_id()
                    .unwrap(),
                json!({"key": crash_key, "attempt_id": attempt_id}),
            );
            self.trace_events
                .push(format!("crash:append_meta_commit:{crash_key}:{attempt_id}"));
            return Err(ExpressError::CrashInjected(
                CrashPoint::ExpressAppendMetaCommit,
            ));
        }

        let replaced_attempts = if is_overwrite_put {
            existing
                .as_ref()
                .map(|old| {
                    old.manifest
                        .segments
                        .iter()
                        .map(|s| GcReclaimEntry {
                            tx_id: format!(
                                "gc-overwrite-{}-{}",
                                old.manifest.object_id.0, s.attempt_id
                            ),
                            bucket_incarnation: bucket.incarnation_id,
                            object_id: old.manifest.object_id.clone(),
                            content_generation: old.manifest.content_generation,
                            attempt_id: s.attempt_id.clone(),
                            physical_key: s.physical_key.clone(),
                            pool_uuid: s.pool_uuid.clone(),
                            enqueued_at_ms: now_ms,
                        })
                        .collect()
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        let name_rev = self.next_name_revision;
        let shard_id = key_name_shard(key);

        // Phase 3 (`#10340` Publication Checkpoint): atomically remove the `Prepared`
        // reservation, publish the new references, and record superseded segments!
        let log_index = self
            .commit_zonal_log(
                &bucket.az,
                ZonalCommand::AppendCommit {
                    bucket_name: bucket_name.to_string(),
                    bucket_incarnation: bucket.incarnation_id,
                    key: key.to_string(),
                    name_revision: name_rev,
                    manifest: manifest.clone(),
                    attempt_id: attempt_id.clone(),
                    write_offset,
                    replaced_attempts,
                },
            )
            .await?;

        let response_dropped = self
            .crashes
            .take_if_armed(CrashPoint::ExpressAppendResponseDrop, &crash_key);
        if response_dropped {
            self.probes.reachable(
                CrashPoint::ExpressAppendResponseDrop
                    .express_probe_id()
                    .unwrap(),
                json!({"key": crash_key, "attempt_id": attempt_id, "log_index": log_index}),
            );
            if let Some(o) = oracle.as_deref_mut() {
                o.record_append_indeterminate(
                    bucket.incarnation_id,
                    key,
                    object_id.clone(),
                    next_gen,
                    write_offset,
                    delta,
                    &attempt_id,
                    &new_etag,
                    now_ms,
                    &enc_key_id,
                );
            }
            self.persist_name_shard(&bucket.az, shard_id, log_index)
                .await;
            self.trace_events.push(format!(
                "crash:append_response_drop:{crash_key}:{attempt_id}:idx={log_index}"
            ));
            return Err(ExpressError::ResponseDroppedIndeterminate {
                attempt_id,
                log_index,
            });
        }

        if let Some(o) = oracle {
            o.record_append_committed(
                bucket.incarnation_id,
                key,
                object_id.clone(),
                next_gen,
                write_offset,
                delta,
                &attempt_id,
                full_crc,
                &full_sha,
                &new_etag,
                now_ms,
                &enc_key_id,
            );
        }

        self.persist_name_shard(&bucket.az, shard_id, log_index)
            .await;

        Ok(AppendResult {
            object_id,
            content_generation: next_gen,
            logical_length: manifest.logical_length,
            full_crc64nvme: full_crc,
            full_sha256: full_sha,
            attempt_id,
            log_index,
            name_revision: name_rev,
        })
    }

    /// Execute atomic S3 Express `RenameObject(src -> dst)` serialized into
    /// `.rustfs.sys/s3express/state.json` under `s3express/zonal-log.lock`.
    #[allow(clippy::too_many_arguments)]
    pub async fn rename_object(
        &mut self,
        pool_uuid: &PoolUuid,
        node_id: &str,
        session: &SessionCredential,
        bucket_name: &str,
        src_key: &str,
        dst_key: &str,
        client_token: Option<&str>,
        conditions: RenameConditions,
        oracle: Option<&mut ExpressReferenceOracle>,
    ) -> Result<RenameResult, ExpressError> {
        if src_key.is_empty()
            || dst_key.is_empty()
            || src_key.ends_with('/')
            || dst_key.ends_with('/')
        {
            return Err(ExpressError::InvalidRequest(
                "RenameObject rejects empty or trailing-slash directory keys".to_string(),
            ));
        }
        if let Some(token) = client_token {
            validate_client_token(token)?;
        }
        let local_v8_capable = self
            .find_node(pool_uuid, node_id)
            .is_some_and(|n| n.is_unix && n.policy_version >= CHECKPOINT_SCHEMA_V8);
        if !self.write_activated
            || self.cluster_min_read_version < 2
            || self.checkpoint_schema_version < CHECKPOINT_SCHEMA_V8
            || !local_v8_capable
        {
            return Err(ExpressError::CapabilityNotReady(
                "express write gate not active".to_string(),
            ));
        }
        self.validate_session(pool_uuid, node_id, session, true)?;
        let bucket = self
            .buckets
            .get(bucket_name)
            .filter(|b| b.state == BucketLifecycleState::Active)
            .cloned()
            .ok_or_else(|| ExpressError::NotFound(bucket_name.to_string()))?;

        if let Ok(Some(stored)) = self.read_system_object_all_pools_sync(EXPRESS_STATE_DISK_PATH)
            && let Ok(schema) = validate_checkpoint_ownership_format(&stored.body)
            && let Ok(doc) = serde_json::from_slice::<ExpressStateCheckpointDoc>(&stored.body)
            && doc.applied_index > self.applied_checkpoint_index
        {
            self.install_published_checkpoint_in_memory(doc, schema, stored.etag);
        }

        let fingerprint = sha256_hex(
            serde_json::to_string(&(src_key, dst_key, &conditions))
                .expect("serialize rename fingerprint")
                .as_bytes(),
        );

        // 1. Check durable idempotency ledger BEFORE acquiring locks or mutating anything!
        if let Some(token) = client_token {
            let tk = (
                bucket.incarnation_id,
                session.principal.clone(),
                token.to_string(),
            );
            if let Some(rec) = self.idempotency_ledger.get(&tk).cloned() {
                if rec.request_fingerprint != fingerprint {
                    return Err(ExpressError::IdempotencyConflict(format!(
                        "token {token} reused with different parameters"
                    )));
                }
                if let Some(o) = oracle {
                    o.record_rename_committed(
                        bucket.incarnation_id,
                        &session.principal,
                        Some(token),
                        &fingerprint,
                        src_key,
                        dst_key,
                        self.rename_payload_bytes_moved,
                    );
                }
                self.trace_events.push(format!(
                    "rename_replay:{src_key}->{dst_key}:token={token}:idx={}",
                    rec.decision_log_index
                ));
                return Ok(RenameResult {
                    outcome: rec.outcome,
                    replayed_from_ledger: true,
                    log_index: rec.decision_log_index,
                });
            }
        }

        let crash_key = format!("{bucket_name}/{src_key}->{dst_key}");
        let tx_id = format!("ren-{}", self.rng.gen_uuid_v4());
        let _tx_guard = PendingTxGuard::enter(Arc::clone(&self.pending_txs), tx_id.clone());
        let _lock_guard = self
            .acquire_zonal_locks(bucket.incarnation_id, &tx_id, &[src_key, dst_key])
            .await?;

        if self
            .crashes
            .take_if_armed(CrashPoint::ExpressRenameDualLock, &crash_key)
        {
            self.probes.reachable(
                CrashPoint::ExpressRenameDualLock
                    .express_probe_id()
                    .unwrap(),
                json!({"pair": crash_key}),
            );
            self.trace_events
                .push(format!("crash:rename_dual_lock:{crash_key}"));
            return Err(ExpressError::CrashInjected(
                CrashPoint::ExpressRenameDualLock,
            ));
        }

        let src_entry = self
            .name_index
            .get(&(bucket.incarnation_id, src_key.to_string()))
            .cloned()
            .ok_or_else(|| ExpressError::NotFound(src_key.to_string()))?;
        let dst_entry = self
            .name_index
            .get(&(bucket.incarnation_id, dst_key.to_string()))
            .cloned();
        check_rename_conditions(&src_entry, dst_entry.as_ref(), &conditions)?;

        tokio::task::yield_now().await;

        if self
            .crashes
            .take_if_armed(CrashPoint::ExpressRenamePrepare, &crash_key)
        {
            self.probes.reachable(
                CrashPoint::ExpressRenamePrepare.express_probe_id().unwrap(),
                json!({"pair": crash_key}),
            );
            self.trace_events
                .push(format!("crash:rename_prepare:{crash_key}"));
            return Err(ExpressError::CrashInjected(
                CrashPoint::ExpressRenamePrepare,
            ));
        }

        let replaced_target_gc: Vec<GcReclaimEntry> = if src_key != dst_key {
            dst_entry
                .as_ref()
                .map(|old| {
                    old.manifest
                        .segments
                        .iter()
                        .map(|s| GcReclaimEntry {
                            tx_id: format!("{tx_id}:{}", s.attempt_id),
                            bucket_incarnation: bucket.incarnation_id,
                            object_id: old.manifest.object_id.clone(),
                            content_generation: old.manifest.content_generation,
                            attempt_id: s.attempt_id.clone(),
                            physical_key: s.physical_key.clone(),
                            pool_uuid: s.pool_uuid.clone(),
                            enqueued_at_ms: self.clock.now_unix_ms(),
                        })
                        .collect()
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        let dst_name_rev = self.next_name_revision;
        let outcome = RenameDecisionOutcome::Committed {
            src_object_id: src_entry.manifest.object_id.clone(),
            replaced_object_id: dst_entry.as_ref().map(|d| d.manifest.object_id.clone()),
            content_generation: src_entry.manifest.content_generation,
            dst_name_revision: dst_name_rev,
        };
        let planned_log_index = self.applied_checkpoint_index + 1;
        let idem_record = client_token.map(|t| IdempotencyRecord {
            client_token: t.to_string(),
            caller: session.principal.clone(),
            bucket_incarnation: bucket.incarnation_id,
            request_fingerprint: fingerprint.clone(),
            decision_log_index: planned_log_index,
            outcome: outcome.clone(),
        });

        let log_index = self
            .commit_zonal_log(
                &bucket.az,
                ZonalCommand::RenameCommit {
                    tx_id: tx_id.clone(),
                    bucket_name: bucket_name.to_string(),
                    bucket_incarnation: bucket.incarnation_id,
                    src_key: src_key.to_string(),
                    dst_key: dst_key.to_string(),
                    dst_name_revision: dst_name_rev,
                    moved_manifest: src_entry.manifest.clone(),
                    replaced_target_gc,
                    idempotency: idem_record,
                },
            )
            .await?;

        if let Some(o) = oracle {
            o.record_rename_committed(
                bucket.incarnation_id,
                &session.principal,
                client_token,
                &fingerprint,
                src_key,
                dst_key,
                self.rename_payload_bytes_moved,
            );
        }

        let src_shard = key_name_shard(src_key);
        let dst_shard = key_name_shard(dst_key);
        self.persist_name_shard(&bucket.az, src_shard, log_index)
            .await;
        if dst_shard != src_shard {
            self.persist_name_shard(&bucket.az, dst_shard, log_index)
                .await;
        }

        if self
            .crashes
            .take_if_armed(CrashPoint::ExpressRenameIndexCommit, &crash_key)
        {
            self.probes.reachable(
                CrashPoint::ExpressRenameIndexCommit
                    .express_probe_id()
                    .unwrap(),
                json!({"pair": crash_key, "log_index": log_index}),
            );
            self.trace_events.push(format!(
                "crash:rename_index_commit:{crash_key}:idx={log_index}"
            ));
            return Err(ExpressError::CrashInjected(
                CrashPoint::ExpressRenameIndexCommit,
            ));
        }

        if self
            .crashes
            .take_if_armed(CrashPoint::ExpressRenameCacheInvalidate, &crash_key)
        {
            self.probes.reachable(
                CrashPoint::ExpressRenameCacheInvalidate
                    .express_probe_id()
                    .unwrap(),
                json!({"pair": crash_key, "log_index": log_index}),
            );
            self.trace_events.push(format!(
                "crash:rename_cache_invalidate:{crash_key}:idx={log_index}"
            ));
            return Err(ExpressError::CrashInjected(
                CrashPoint::ExpressRenameCacheInvalidate,
            ));
        }

        for pool in &mut self.pools {
            for node in &mut pool.nodes {
                node.read_cache
                    .remove(&(bucket.incarnation_id, src_key.to_string()));
                node.read_cache
                    .remove(&(bucket.incarnation_id, dst_key.to_string()));
            }
        }

        if self
            .crashes
            .take_if_armed(CrashPoint::ExpressRenameGcCleanup, &crash_key)
        {
            self.probes.reachable(
                CrashPoint::ExpressRenameGcCleanup
                    .express_probe_id()
                    .unwrap(),
                json!({"pair": crash_key, "log_index": log_index}),
            );
            self.trace_events.push(format!(
                "crash:rename_gc_cleanup:{crash_key}:idx={log_index}"
            ));
            return Err(ExpressError::CrashInjected(
                CrashPoint::ExpressRenameGcCleanup,
            ));
        }

        Ok(RenameResult {
            outcome,
            replayed_from_ledger: false,
            log_index,
        })
    }

    /// Reconstruct full object bytes via GF(2^8) Reed-Solomon decoding from
    /// verified surviving shards strictly inside each segment's recorded `PoolUuid`.
    async fn read_manifest_bytes(
        &self,
        manifest: &ObjectManifest,
    ) -> Result<Vec<u8>, ExpressError> {
        let mut out = Vec::with_capacity(manifest.logical_length as usize);
        for seg in &manifest.segments {
            let pool = self
                .find_pool(&seg.pool_uuid)
                .ok_or_else(|| ExpressError::NotFound(seg.pool_uuid.0.clone()))?;
            let mut surviving: Vec<(usize, Vec<u8>)> = Vec::new();
            let mut global_idx = 0usize;
            for node in &pool.nodes {
                for disk in &node.disks {
                    let shard_idx = global_idx;
                    global_idx += 1;
                    if !node.online || node.partitioned || disk.is_offline() {
                        continue;
                    }
                    let Some(expected_hash) = seg.shard_hashes.get(shard_idx) else {
                        continue;
                    };
                    if let Ok(bytes) = disk.read_file(&seg.physical_key).await
                        && &sha256_hex(&bytes) == expected_hash
                    {
                        surviving.push((shard_idx, bytes.to_vec()));
                    }
                }
            }
            if surviving.len() < seg.data_shards {
                return Err(ExpressError::QuorumNotMet {
                    healthy: surviving.len(),
                    required: seg.data_shards,
                });
            }
            let reconstructed = rs_reconstruct(
                &surviving,
                seg.data_shards,
                seg.parity_shards,
                seg.length as usize,
            )
            .map_err(|e| ExpressError::CorruptedPayload(e.to_string()))?;
            if crc64nvme(&reconstructed) != seg.crc64nvme
                || sha256_hex(&reconstructed) != seg.sha256
            {
                return Err(ExpressError::CorruptedPayload(seg.physical_key.clone()));
            }
            out.extend_from_slice(&reconstructed);
        }
        if out.len() as u64 != manifest.logical_length
            || crc64nvme(&out) != manifest.full_crc64nvme
            || sha256_hex(&out) != manifest.full_sha256
        {
            return Err(ExpressError::CorruptedPayload(manifest.object_id.0.clone()));
        }
        Ok(out)
    }

    /// Linearizable `GetObject` through local `SingleNodeFunctional` read barrier + cache revision verification.
    pub async fn get_object(
        &mut self,
        pool_uuid: &PoolUuid,
        node_id: &str,
        session: &SessionCredential,
        bucket_name: &str,
        key: &str,
    ) -> Result<Option<ExpressReadResult>, ExpressError> {
        self.validate_session(pool_uuid, node_id, session, false)?;
        let bucket = self
            .buckets
            .get(bucket_name)
            .filter(|b| b.state == BucketLifecycleState::Active)
            .cloned()
            .ok_or_else(|| ExpressError::NotFound(bucket_name.to_string()))?;

        let auth_entry = self
            .name_index
            .get(&(bucket.incarnation_id, key.to_string()))
            .cloned();

        if let Some(node) = self.find_node_mut(pool_uuid, node_id) {
            match &auth_entry {
                Some(entry) => {
                    let cache_valid = node
                        .read_cache
                        .get(&(bucket.incarnation_id, key.to_string()))
                        .is_some_and(|(rev, _)| *rev == entry.name_revision);
                    if !cache_valid {
                        node.read_cache.insert(
                            (bucket.incarnation_id, key.to_string()),
                            (entry.name_revision, entry.manifest.clone()),
                        );
                    }
                }
                None => {
                    node.read_cache
                        .remove(&(bucket.incarnation_id, key.to_string()));
                }
            }
        }

        let Some(entry) = auth_entry else {
            return Ok(None);
        };
        let payload = self.read_manifest_bytes(&entry.manifest).await?;
        Ok(Some(ExpressReadResult {
            manifest: entry.manifest,
            name_revision: entry.name_revision,
            payload,
        }))
    }

    /// Single-page consistent LIST snapshot over the committed name index.
    pub fn list_objects_single_page(
        &mut self,
        pool_uuid: &PoolUuid,
        node_id: &str,
        session: &SessionCredential,
        bucket_name: &str,
    ) -> Result<Vec<ExpressListedItem>, ExpressError> {
        self.validate_session(pool_uuid, node_id, session, false)?;
        let bucket = self
            .buckets
            .get(bucket_name)
            .filter(|b| b.state == BucketLifecycleState::Active)
            .cloned()
            .ok_or_else(|| ExpressError::NotFound(bucket_name.to_string()))?;

        let items = self
            .name_index
            .iter()
            .filter(|&((inc, _), _)| *inc == bucket.incarnation_id)
            .map(|(_, entry)| ExpressListedItem {
                key: entry.key.clone(),
                object_id: entry.manifest.object_id.clone(),
                content_generation: entry.manifest.content_generation,
                logical_length: entry.manifest.logical_length,
                full_crc64nvme: entry.manifest.full_crc64nvme,
                full_sha256: entry.manifest.full_sha256.clone(),
            })
            .collect();
        Ok(items)
    }

    /// Delete a single object and record its physical segments in `directory_operations` / `gc_queue`.
    pub async fn delete_object(
        &mut self,
        pool_uuid: &PoolUuid,
        node_id: &str,
        session: &SessionCredential,
        bucket_name: &str,
        key: &str,
        oracle: Option<&mut ExpressReferenceOracle>,
    ) -> Result<bool, ExpressError> {
        self.validate_session(pool_uuid, node_id, session, true)?;
        let bucket = self
            .buckets
            .get(bucket_name)
            .filter(|b| b.state == BucketLifecycleState::Active)
            .cloned()
            .ok_or_else(|| ExpressError::NotFound(bucket_name.to_string()))?;
        let owner = format!("del:{node_id}:{}", self.rng.next_u64());
        let _lock = self
            .acquire_zonal_locks(bucket.incarnation_id, &owner, &[key])
            .await?;
        let Some(old) = self
            .name_index
            .get(&(bucket.incarnation_id, key.to_string()))
            .cloned()
        else {
            return Ok(false);
        };
        let tx_id = format!("del-{}", self.rng.gen_uuid_v4());
        let now_ms = self.clock.now_unix_ms();
        let gc_entries: Vec<GcReclaimEntry> = old
            .manifest
            .segments
            .iter()
            .map(|s| GcReclaimEntry {
                tx_id: format!("{tx_id}:{}", s.attempt_id),
                bucket_incarnation: bucket.incarnation_id,
                object_id: old.manifest.object_id.clone(),
                content_generation: old.manifest.content_generation,
                attempt_id: s.attempt_id.clone(),
                physical_key: s.physical_key.clone(),
                pool_uuid: s.pool_uuid.clone(),
                enqueued_at_ms: now_ms,
            })
            .collect();
        let log_index = self
            .commit_zonal_log(
                &bucket.az,
                ZonalCommand::DeleteObject {
                    tx_id,
                    bucket_name: bucket_name.to_string(),
                    bucket_incarnation: bucket.incarnation_id,
                    key: key.to_string(),
                    gc_entries,
                },
            )
            .await?;
        self.persist_name_shard(&bucket.az, key_name_shard(key), log_index)
            .await;
        if let Some(o) = oracle {
            o.record_object_deleted(bucket.incarnation_id, key);
        }
        Ok(true)
    }

    /// Pin an object's current generation & segment attempts with a ReadLease.
    pub fn acquire_read_lease(
        &mut self,
        bucket_name: &str,
        key: &str,
        ttl_ms: i64,
        oracle: Option<&mut ExpressReferenceOracle>,
    ) -> Option<ReadLease> {
        let bucket = self
            .buckets
            .get(bucket_name)
            .filter(|b| b.state == BucketLifecycleState::Active)?;
        let entry = self
            .name_index
            .get(&(bucket.incarnation_id, key.to_string()))?;
        let lease_id = self.next_lease_id;
        self.next_lease_id += 1;
        let attempts: BTreeSet<String> = entry
            .manifest
            .segments
            .iter()
            .map(|s| s.attempt_id.clone())
            .collect();
        let lease = ReadLease {
            lease_id,
            bucket_incarnation: bucket.incarnation_id,
            object_id: entry.manifest.object_id.clone(),
            content_generation: entry.manifest.content_generation,
            segment_attempts: attempts.clone(),
            expires_at_ms: self.clock.now_unix_ms() + ttl_ms,
            active: true,
        };
        self.read_leases.insert(lease_id, lease.clone());
        if let Some(o) = oracle {
            o.record_read_lease_acquired(lease_id, bucket.incarnation_id, &attempts);
        }
        Some(lease)
    }

    pub fn release_read_lease(
        &mut self,
        lease_id: u64,
        oracle: Option<&mut ExpressReferenceOracle>,
    ) {
        self.read_leases.remove(&lease_id);
        if let Some(o) = oracle {
            o.record_read_lease_released(lease_id);
        }
    }

    fn protected_attempts(&self) -> BTreeSet<(u64, String)> {
        let mut protected = BTreeSet::new();
        for entry in self.name_index.values() {
            for seg in &entry.manifest.segments {
                protected.insert((entry.manifest.bucket_incarnation, seg.attempt_id.clone()));
            }
        }
        let now_ms = self.clock.now_unix_ms();
        for lease in self.read_leases.values() {
            if lease.active && now_ms < lease.expires_at_ms {
                for att in &lease.segment_attempts {
                    protected.insert((lease.bucket_incarnation, att.clone()));
                }
            }
        }
        protected
    }

    /// Delete a physical directory segment across `pool_uuid` enforcing `#10340`'s
    /// `SetDisks::delete_directory_segment` complete-cohort guard (`crates/ecstore/src/set_disk/express.rs`):
    /// - Validates a complete, distinct, non-empty disk cohort (`len == total_drives`).
    /// - Fails closed (`ExpressError::CohortIncomplete`) if ANY cohort member node or drive is
    ///   offline/partitioned (never skipping offline drives!).
    /// - Deletes the physical segment on every cohort disk and verifies definitive `FileNotFound`
    ///   absence + unchanged disk membership across every member before returning `Ok(())`.
    pub async fn delete_directory_segment(
        &self,
        pool_uuid: &PoolUuid,
        physical_key: &str,
    ) -> Result<(), ExpressError> {
        let pool = self
            .find_pool(pool_uuid)
            .ok_or_else(|| ExpressError::NotFound(pool_uuid.0.clone()))?;
        let expected_width = pool.topology.total_drives;
        if expected_width == 0 {
            return Err(ExpressError::CohortIncomplete(
                "zero-width directory segment cohort".to_string(),
            ));
        }

        let mut before_ids = Vec::with_capacity(expected_width);
        let mut distinct_ids = BTreeSet::new();
        let mut members: Vec<&SimDiskIo> = Vec::with_capacity(expected_width);

        for node in &pool.nodes {
            for disk in &node.disks {
                if !node.online || node.partitioned || disk.is_offline() {
                    return Err(ExpressError::CohortIncomplete(format!(
                        "directory segment cohort member {}:{} is offline or partitioned",
                        node.node_id,
                        disk.id()
                    )));
                }
                let id = disk.id().to_string();
                if id.is_empty() || !distinct_ids.insert(id.clone()) {
                    return Err(ExpressError::CohortIncomplete(format!(
                        "duplicate or invalid cohort disk id '{id}'"
                    )));
                }
                before_ids.push(id);
                members.push(disk);
            }
        }
        if members.len() != expected_width {
            return Err(ExpressError::CohortIncomplete(format!(
                "cohort inventory {} != expected width {expected_width}",
                members.len()
            )));
        }

        let parent_dir = physical_key
            .rfind('/')
            .map(|i| &physical_key[..i])
            .unwrap_or("");
        for disk in &members {
            match disk.remove_file(physical_key).await {
                Ok(()) | Err(DiskError::NotFound(_)) => {}
                Err(err) => {
                    return Err(ExpressError::CohortIncomplete(format!(
                        "segment unlink failed on {}: {err}",
                        disk.id()
                    )));
                }
            }
            if !parent_dir.is_empty() {
                let _ = disk.fsync_dir(parent_dir).await;
            }
            // Require verified file absence on every member!
            match disk.read_file(physical_key).await {
                Err(DiskError::NotFound(_)) => {}
                Ok(_) => {
                    return Err(ExpressError::CohortIncomplete(format!(
                        "directory segment '{physical_key}' still present on {}",
                        disk.id()
                    )));
                }
                Err(err) => {
                    return Err(ExpressError::CohortIncomplete(format!(
                        "absence check failed on {}: {err}",
                        disk.id()
                    )));
                }
            }
        }

        // Re-verify cohort membership after deletion (`after` check in `SetDisks::delete_directory_segment`).
        let mut idx = 0usize;
        for node in &pool.nodes {
            for disk in &node.disks {
                if !node.online
                    || node.partitioned
                    || disk.is_offline()
                    || before_ids.get(idx) != Some(&disk.id())
                {
                    return Err(ExpressError::CohortIncomplete(
                        "directory segment disk membership changed during deletion".to_string(),
                    ));
                }
                idx += 1;
            }
        }
        Ok(())
    }

    /// Run ref-counted, generation-bound GC over `directory_operations` (v8) and
    /// `gc_queue` (v7), enforcing `delete_directory_segment`'s complete-cohort guard
    /// and acknowledging completed operations in `.rustfs.sys/s3express/state.json`.
    pub async fn run_gc(
        &mut self,
        only_incarnation: Option<u64>,
        mut oracle: Option<&mut ExpressReferenceOracle>,
    ) -> (usize, usize) {
        tokio::task::yield_now().await;
        // Sync any durable `state.json` operations/entries whose writer future was cancelled
        // right after quorum PUT completed on disk but before in-memory cache installation!
        if let Ok(Some((doc, stored))) = self.read_authoritative_state_checkpoint().await
            && doc.applied_index > self.applied_checkpoint_index
            && let Ok(schema) = validate_checkpoint_ownership_format(&stored.body)
        {
            self.install_published_checkpoint_in_memory(doc, schema, stored.etag);
        }
        let protected = self.protected_attempts();
        let active_pending: BTreeSet<String> = self
            .pending_txs
            .lock()
            .expect("pending_txs poisoned")
            .clone();

        let mut reclaimed = 0usize;
        let mut deferred = 0usize;
        let mut completed_tx_ids = Vec::new();

        // 1. Drive v8 `directory_operations`.
        let op_keys: Vec<String> = self.directory_operations.keys().cloned().collect();
        for op_id in op_keys {
            let Some(mut op) = self.directory_operations.get(&op_id).cloned() else {
                continue;
            };
            if let Some(want_inc) = only_incarnation
                && op.bucket_incarnation != want_inc
            {
                continue;
            }
            if op.decision == DirectoryDecision::Prepared {
                if active_pending.contains(&op_id) {
                    deferred += op.segments.len();
                    continue;
                }
                // Unfinished `Prepared` reservation without an active owner transitions to `Abort`.
                op.decision = DirectoryDecision::Abort;
                if let Some(slot) = self.directory_operations.get_mut(&op_id) {
                    slot.decision = DirectoryDecision::Abort;
                }
            }

            let mut remaining_segments = Vec::new();
            for seg in op.segments {
                if protected.contains(&(seg.bucket_incarnation, seg.attempt_id.clone())) {
                    deferred += 1;
                    remaining_segments.push(seg);
                    continue;
                }
                match self
                    .delete_directory_segment(&seg.pool_uuid, &seg.physical_key)
                    .await
                {
                    Ok(()) => {
                        self.stored_attempts
                            .remove(&(seg.bucket_incarnation, seg.attempt_id.clone()));
                        if let Some(o) = oracle.as_deref_mut() {
                            o.check_gc_deletion(seg.bucket_incarnation, &seg.attempt_id);
                        }
                        reclaimed += 1;
                    }
                    Err(ExpressError::CohortIncomplete(_)) | Err(ExpressError::NotFound(_)) => {
                        // Fail closed when any cohort member drive is offline!
                        deferred += 1;
                        remaining_segments.push(seg);
                    }
                    Err(_) => {
                        deferred += 1;
                        remaining_segments.push(seg);
                    }
                }
            }

            if remaining_segments.is_empty() {
                completed_tx_ids.push(op_id);
            } else if let Some(slot) = self.directory_operations.get_mut(&op_id) {
                slot.segments = remaining_segments;
            }
        }

        // 2. Drive legacy v7 `gc_queue` (if any).
        let v7_keys: Vec<String> = self.gc_queue.keys().cloned().collect();
        for tx_id in v7_keys {
            let Some(entry) = self.gc_queue.get(&tx_id).cloned() else {
                continue;
            };
            if let Some(want_inc) = only_incarnation
                && entry.bucket_incarnation != want_inc
            {
                continue;
            }
            if active_pending.contains(&tx_id)
                || protected.contains(&(entry.bucket_incarnation, entry.attempt_id.clone()))
            {
                deferred += 1;
                continue;
            }
            if self
                .delete_directory_segment(&entry.pool_uuid, &entry.physical_key)
                .await
                .is_ok()
            {
                self.stored_attempts
                    .remove(&(entry.bucket_incarnation, entry.attempt_id.clone()));
                if let Some(o) = oracle.as_deref_mut() {
                    o.check_gc_deletion(entry.bucket_incarnation, &entry.attempt_id);
                }
                completed_tx_ids.push(tx_id);
                reclaimed += 1;
            } else {
                deferred += 1;
            }
        }

        if !completed_tx_ids.is_empty() {
            let ack_az = self
                .pools
                .iter()
                .find(|p| !p.decommissioned && !p.decommissioning)
                .map(|p| p.az.clone())
                .unwrap_or_else(|| "az-a".to_string());
            if self
                .commit_zonal_log(
                    &ack_az,
                    ZonalCommand::AcknowledgeGc {
                        completed_tx_ids: completed_tx_ids.clone(),
                    },
                )
                .await
                .is_err()
            {
                for id in &completed_tx_ids {
                    self.directory_operations.remove(id);
                    self.gc_queue.remove(id);
                }
            }
        }

        self.trace_events
            .push(format!("gc:reclaimed={reclaimed}:deferred={deferred}"));
        (reclaimed, deferred)
    }

    pub fn orphan_attempt_count(&self) -> usize {
        let protected = self.protected_attempts();
        self.stored_attempts
            .keys()
            .filter(|k| !protected.contains(*k))
            .count()
    }

    /// Background Reed-Solomon shard heal bound to `(bucket_incarnation, object_id)`
    /// and gated by node capability version & AZ boundary!
    pub async fn heal_object(
        &mut self,
        healer_pool: &PoolUuid,
        healer_node_id: &str,
        bucket_name: &str,
        key: &str,
        expected_incarnation: u64,
        oracle: Option<&mut ExpressReferenceOracle>,
    ) -> Result<usize, ExpressError> {
        let mut oracle = oracle;
        tokio::task::yield_now().await;
        let node_ver = self
            .find_node(healer_pool, healer_node_id)
            .map(|n| n.binary_version)
            .ok_or_else(|| ExpressError::NotFound(healer_node_id.to_string()))?;
        if self.cluster_min_read_version > node_ver {
            if let Some(o) = oracle.as_deref_mut() {
                o.check_old_node_access_blocked(node_ver, "heal_v2_object", false);
            }
            return Err(ExpressError::OldNodeBlocked {
                node_version: node_ver,
                min_read_version: self.cluster_min_read_version,
            });
        }
        let bucket = self
            .buckets
            .get(bucket_name)
            .filter(|b| b.state == BucketLifecycleState::Active)
            .cloned()
            .ok_or_else(|| ExpressError::NotFound(bucket_name.to_string()))?;
        if bucket.incarnation_id != expected_incarnation {
            return Err(ExpressError::StaleFenceRejected {
                expected_epoch: bucket.incarnation_id,
                got_epoch: expected_incarnation,
            });
        }

        let owner = format!("heal:{healer_node_id}:{}", self.rng.next_u64());
        let _lock = self
            .acquire_zonal_locks(bucket.incarnation_id, &owner, &[key])
            .await?;

        let Some(entry) = self
            .name_index
            .get(&(bucket.incarnation_id, key.to_string()))
            .cloned()
        else {
            return Ok(0);
        };

        let mut healed_shards = 0usize;
        for seg in &entry.manifest.segments {
            let pool_az = self
                .find_pool(&seg.pool_uuid)
                .map(|p| p.az.clone())
                .unwrap_or_default();
            let rpc_ev = ZoneRpcEvent {
                op: "heal_segment".to_string(),
                bucket_name: bucket_name.to_string(),
                bucket_az: bucket.az.clone(),
                target_pool: seg.pool_uuid.clone(),
                target_az: pool_az,
            };
            if let Some(o) = oracle.as_deref_mut() {
                o.check_zone_rpc(&rpc_ev);
            }
            self.rpc_events.push(rpc_ev);

            let mut surviving = Vec::new();
            if let Some(pool) = self.find_pool(&seg.pool_uuid) {
                let mut global_idx = 0usize;
                for node in &pool.nodes {
                    for disk in &node.disks {
                        let s_idx = global_idx;
                        global_idx += 1;
                        if !node.online || node.partitioned || disk.is_offline() {
                            continue;
                        }
                        if let Some(exp_hash) = seg.shard_hashes.get(s_idx)
                            && let Ok(b) = disk.read_file(&seg.physical_key).await
                            && &sha256_hex(&b) == exp_hash
                        {
                            surviving.push((s_idx, b.to_vec()));
                        }
                    }
                }
            }
            if surviving.len() < seg.data_shards {
                return Err(ExpressError::QuorumNotMet {
                    healthy: surviving.len(),
                    required: seg.data_shards,
                });
            }
            let full_seg = rs_reconstruct(
                &surviving,
                seg.data_shards,
                seg.parity_shards,
                seg.length as usize,
            )
            .map_err(|e| ExpressError::CorruptedPayload(e.to_string()))?;
            let reencoded = rs_encode(&full_seg, seg.data_shards, seg.parity_shards)
                .map_err(|e| ExpressError::CorruptedPayload(e.to_string()))?;

            if let Some(pool) = self.find_pool(&seg.pool_uuid) {
                let mut global_idx = 0usize;
                for node in &pool.nodes {
                    for disk in &node.disks {
                        let s_idx = global_idx;
                        global_idx += 1;
                        if !node.online || node.partitioned || disk.is_offline() {
                            continue;
                        }
                        let expected_shard = &reencoded[s_idx];
                        let needs_heal = match disk.read_file(&seg.physical_key).await {
                            Ok(b) => sha256_hex(&b) != expected_shard.sha256_hex,
                            Err(_) => true,
                        };
                        if needs_heal
                            && write_durable_atomic(
                                disk,
                                &seg.physical_key,
                                Bytes::copy_from_slice(&expected_shard.bytes),
                            )
                            .await
                            .is_ok()
                        {
                            healed_shards += 1;
                        }
                    }
                }
            }
        }
        Ok(healed_shards)
    }

    /// Add a new storage pool in `az` (honoring `CrashPoint::ExpressZoneBindPartial`).
    pub async fn register_pool(
        &mut self,
        label: &str,
        az: &str,
        insert_at_front: bool,
        oracle: Option<&mut ExpressReferenceOracle>,
    ) -> Result<PoolUuid, ExpressError> {
        let pool_uuid = PoolUuid(format!("pool-{label}-{:08x}", self.rng.next_u64() as u32));
        if self
            .crashes
            .take_if_armed(CrashPoint::ExpressZoneBindPartial, label)
        {
            self.probes.reachable(
                CrashPoint::ExpressZoneBindPartial
                    .express_probe_id()
                    .unwrap(),
                json!({"label": label, "az": az}),
            );
            if let Some(first_node) = self.pools[0].nodes.first()
                && let Some(disk) = first_node.disks.first()
            {
                let _ = disk
                    .write_file(
                        "express/sys/zone_bindings.partial",
                        Bytes::from(format!("partial:{}:{az}", pool_uuid.0)),
                    )
                    .await;
            }
            self.trace_events
                .push(format!("crash:zone_bind_partial:{label}:{az}"));
            return Err(ExpressError::CrashInjected(
                CrashPoint::ExpressZoneBindPartial,
            ));
        }

        let now_ms = self.clock.now_unix_ms();
        let ver = if self.write_activated { 2 } else { 1 };
        let caps = if self.write_activated {
            CAP_EXPRESS_READ_V1 | CAP_EXPRESS_WRITE_V1
        } else {
            0
        };
        let nodes: Vec<ExpressNode> = self
            .topology
            .node_ids()
            .into_iter()
            .map(|id| {
                let mut n = ExpressNode::new(
                    id,
                    pool_uuid.clone(),
                    az.to_string(),
                    self.topology.drives_per_node,
                    &self.rng,
                    now_ms,
                    ver,
                    caps,
                );
                n.revocation_epoch = self.cluster_revocation_epoch;
                n.signing_key_epoch = self.cluster_signing_key_epoch;
                n.persisted_min_read_version = self.cluster_min_read_version;
                n
            })
            .collect();

        let new_pool = ExpressPool {
            pool_uuid: pool_uuid.clone(),
            az: az.to_string(),
            topology: self.topology,
            nodes,
            decommissioning: false,
            decommissioned: false,
        };
        if insert_at_front {
            self.pools.insert(0, new_pool);
        } else {
            self.pools.push(new_pool);
        }
        self.persisted_pool_az
            .insert(pool_uuid.clone(), az.to_string());
        self.refresh_all_node_zone_digests();
        self.topology_epoch += 1;
        self.lock_epoch += 1;

        if let Some(o) = oracle {
            o.register_pool_az(pool_uuid.clone(), az);
        }

        let updates: Vec<(String, u64, PoolUuid, BTreeSet<PoolUuid>)> = self
            .buckets
            .values()
            .filter(|b| b.state == BucketLifecycleState::Active && b.az == az)
            .map(|b| {
                let mut allowed = b.allowed_pools.clone();
                allowed.insert(pool_uuid.clone());
                (
                    b.bucket_name.clone(),
                    b.incarnation_id,
                    b.primary_pool.clone(),
                    allowed,
                )
            })
            .collect();
        for (bname, inc_id, primary, allowed) in updates {
            let _ = self
                .commit_zonal_log(
                    az,
                    ZonalCommand::UpdateZoneBinding {
                        bucket_name: bname,
                        incarnation_id: inc_id,
                        primary_pool: primary,
                        allowed_pools: allowed,
                        binding_epoch: self.topology_epoch,
                        topology_epoch: self.topology_epoch,
                    },
                )
                .await?;
        }
        self.trace_events.push(format!(
            "register_pool:{}:{az}:front={insert_at_front}:top_ep={}",
            pool_uuid.0, self.topology_epoch
        ));
        Ok(pool_uuid)
    }

    /// Renumber pool array indices without altering persistent `PoolUuid` bindings.
    pub fn renumber_pool_indices(&mut self) {
        if self.pools.len() >= 2 {
            self.pools.rotate_right(1);
            self.refresh_all_node_zone_digests();
            self.topology_epoch += 1;
            self.lock_epoch += 1;
            let order: Vec<&str> = self.pools.iter().map(|p| p.az.as_str()).collect();
            self.trace_events.push(format!(
                "renumber_pools:order={order:?}:top_ep={}",
                self.topology_epoch
            ));
        }
    }

    async fn migrate_system_objects_off_pool(&mut self, source_pool_uuid: &PoolUuid, dst_az: &str) {
        for (disk_path, logical_key) in [
            (EXPRESS_STATE_DISK_PATH, EXPRESS_STATE_OBJECT_KEY),
            (EXPRESS_REVOCATION_DISK_PATH, EXPRESS_REVOCATION_OBJECT_KEY),
        ] {
            let on_source = self
                .find_pool(source_pool_uuid)
                .map(|p| Self::inspect_pool_system_object_sync(p, disk_path));
            let Some(PoolSystemReadCandidate::Present(obj)) = on_source else {
                continue;
            };
            let encoded =
                Bytes::from(serde_json::to_vec(&obj).expect("serialize StoredSystemObject"));
            if let Some(dst_pool) = self.pools.iter().find(|p| {
                &p.pool_uuid != source_pool_uuid
                    && p.az == dst_az
                    && !p.decommissioned
                    && !p.decommissioning
            }) {
                for node in &dst_pool.nodes {
                    if !node.online || node.partitioned {
                        continue;
                    }
                    for disk in &node.disks {
                        if !disk.is_offline() {
                            let _ = write_durable_atomic(disk, disk_path, encoded.clone()).await;
                        }
                    }
                }
                self.trace_events.push(format!(
                    "decommission_sys_migrated:{logical_key}:{}->{}",
                    source_pool_uuid.0, dst_pool.pool_uuid.0
                ));
            }
        }
    }

    /// Decommission `source_pool_uuid` by reconstructing RS segments and re-encoding
    /// strictly to another active pool in the SAME AZ. Blocks decommissioning the last AZ pool!
    pub async fn decommission_pool(
        &mut self,
        source_pool_uuid: &PoolUuid,
        interrupt_after_first: bool,
        mut oracle: Option<&mut ExpressReferenceOracle>,
    ) -> Result<usize, ExpressError> {
        let src_az = self
            .find_pool(source_pool_uuid)
            .map(|p| p.az.clone())
            .ok_or_else(|| ExpressError::NotFound(source_pool_uuid.0.clone()))?;

        let (dst_pool_uuid, dst_data, dst_parity) = self
            .pools
            .iter()
            .find(|p| {
                p.az == src_az
                    && &p.pool_uuid != source_pool_uuid
                    && !p.decommissioned
                    && !p.decommissioning
            })
            .map(|p| {
                (
                    p.pool_uuid.clone(),
                    p.topology.data_shards,
                    p.topology.parity_shards,
                )
            })
            .ok_or_else(|| {
                ExpressError::CannotDecommissionLastZonePool(format!(
                    "pool {} is the last active pool in AZ {src_az}",
                    source_pool_uuid.0
                ))
            })?;

        if let Some(p) = self.find_pool_mut(source_pool_uuid) {
            p.decommissioning = true;
        }
        self.migrate_system_objects_off_pool(source_pool_uuid, &src_az)
            .await;
        self.topology_epoch += 1;
        self.lock_epoch += 1;

        let keys: Vec<(u64, String)> = self.name_index.keys().cloned().collect();
        let mut migrated = 0usize;

        for map_key in keys {
            let Some(mut entry) = self.name_index.get(&map_key).cloned() else {
                continue;
            };
            let mut changed = false;
            for seg in &mut entry.manifest.segments {
                if &seg.pool_uuid != source_pool_uuid {
                    continue;
                }
                let bname = self
                    .buckets
                    .values()
                    .find(|b| b.incarnation_id == entry.manifest.bucket_incarnation)
                    .map(|b| b.bucket_name.clone())
                    .unwrap_or_default();
                let rpc_ev = ZoneRpcEvent {
                    op: "decommission_migrate".to_string(),
                    bucket_name: bname,
                    bucket_az: src_az.clone(),
                    target_pool: dst_pool_uuid.clone(),
                    target_az: src_az.clone(),
                };
                if let Some(o) = oracle.as_deref_mut() {
                    o.check_zone_rpc(&rpc_ev);
                }
                self.rpc_events.push(rpc_ev);

                let mut surviving = Vec::new();
                if let Some(src_pool) = self.find_pool(source_pool_uuid) {
                    let mut g_idx = 0usize;
                    for node in &src_pool.nodes {
                        for disk in &node.disks {
                            let s_idx = g_idx;
                            g_idx += 1;
                            if disk.is_offline() {
                                continue;
                            }
                            if let Some(exp_hash) = seg.shard_hashes.get(s_idx)
                                && let Ok(b) = disk.read_file(&seg.physical_key).await
                                && &sha256_hex(&b) == exp_hash
                            {
                                surviving.push((s_idx, b.to_vec()));
                            }
                        }
                    }
                }
                let payload = rs_reconstruct(
                    &surviving,
                    seg.data_shards,
                    seg.parity_shards,
                    seg.length as usize,
                )
                .map_err(|e| ExpressError::CorruptedPayload(e.to_string()))?;

                let dst_shards = rs_encode(&payload, dst_data, dst_parity)
                    .map_err(|e| ExpressError::CorruptedPayload(e.to_string()))?;
                if let Some(dst_pool) = self.find_pool(&dst_pool_uuid) {
                    let mut g_idx = 0usize;
                    for node in &dst_pool.nodes {
                        for disk in &node.disks {
                            let shard = &dst_shards[g_idx];
                            g_idx += 1;
                            if !disk.is_offline() {
                                let _ = write_durable_atomic(
                                    disk,
                                    &seg.physical_key,
                                    Bytes::copy_from_slice(&shard.bytes),
                                )
                                .await;
                            }
                        }
                    }
                }
                seg.pool_uuid = dst_pool_uuid.clone();
                seg.data_shards = dst_data;
                seg.parity_shards = dst_parity;
                seg.shard_hashes = dst_shards.iter().map(|s| s.sha256_hex.clone()).collect();
                self.stored_attempts.insert(
                    (entry.manifest.bucket_incarnation, seg.attempt_id.clone()),
                    (dst_pool_uuid.clone(), seg.physical_key.clone()),
                );
                changed = true;
                migrated += 1;
            }
            if changed {
                let _ = self
                    .commit_zonal_log(
                        &src_az,
                        ZonalCommand::MigrateManifestPool {
                            bucket_incarnation: entry.manifest.bucket_incarnation,
                            key: entry.key.clone(),
                            manifest: entry.manifest.clone(),
                        },
                    )
                    .await?;
                if interrupt_after_first {
                    self.trace_events.push(format!(
                        "decommission_interrupted:{}:migrated={migrated}",
                        source_pool_uuid.0
                    ));
                    return Ok(migrated);
                }
            }
        }

        let binding_updates: Vec<(String, u64, PoolUuid, BTreeSet<PoolUuid>)> = self
            .buckets
            .values()
            .filter(|b| b.az == src_az)
            .map(|b| {
                let mut allowed = b.allowed_pools.clone();
                allowed.remove(source_pool_uuid);
                let primary = if &b.primary_pool == source_pool_uuid {
                    dst_pool_uuid.clone()
                } else {
                    b.primary_pool.clone()
                };
                (b.bucket_name.clone(), b.incarnation_id, primary, allowed)
            })
            .collect();
        for (bname, inc_id, primary, allowed) in binding_updates {
            let _ = self
                .commit_zonal_log(
                    &src_az,
                    ZonalCommand::UpdateZoneBinding {
                        bucket_name: bname,
                        incarnation_id: inc_id,
                        primary_pool: primary,
                        allowed_pools: allowed,
                        binding_epoch: self.topology_epoch,
                        topology_epoch: self.topology_epoch,
                    },
                )
                .await?;
        }
        self.migrate_system_objects_off_pool(source_pool_uuid, &src_az)
            .await;

        if let Some(p) = self.find_pool_mut(source_pool_uuid) {
            p.decommissioning = false;
            p.decommissioned = true;
        }
        self.refresh_all_node_zone_digests();
        self.trace_events.push(format!(
            "decommission_complete:{}:migrated={migrated}",
            source_pool_uuid.0
        ));
        Ok(migrated)
    }

    pub fn announce_node_capability(
        &mut self,
        pool_uuid: &PoolUuid,
        node_id: &str,
        binary_version: u32,
        capabilities: u32,
        ttl_ms: i64,
    ) {
        let now_ms = self.clock.now_unix_ms();
        let expected_digest = self.expected_directory_zone_digest();
        if let Some(node) = self.find_node_mut(pool_uuid, node_id) {
            node.binary_version = binary_version;
            node.policy_version = if binary_version >= 2 {
                CHECKPOINT_SCHEMA_V8
            } else {
                CHECKPOINT_SCHEMA_V7
            };
            if node.is_unix {
                node.zone_digest = expected_digest;
            } else {
                node.zone_digest = None;
            }
            node.capabilities = capabilities;
            node.cap_announced_at_ms = now_ms;
            node.cap_expires_at_ms = now_ms + ttl_ms;
        }
    }

    /// Override a node's Unix platform flag or zone mapping digest (for testing `#10340`'s
    /// Unix-only `directory_zone_digest` v8 writer proof gate).
    pub fn set_node_zone_proof_override(
        &mut self,
        pool_uuid: &PoolUuid,
        node_id: &str,
        is_unix: bool,
        custom_zone_digest: Option<[u8; 32]>,
    ) {
        let default_digest = if is_unix {
            self.expected_directory_zone_digest()
        } else {
            None
        };
        if let Some(node) = self.find_node_mut(pool_uuid, node_id) {
            node.is_unix = is_unix;
            node.zone_digest = if is_unix {
                custom_zone_digest.or(default_digest)
            } else {
                None
            };
        }
    }

    pub fn all_nodes_have_unexpired_read_v1(&self) -> bool {
        let now_ms = self.clock.now_unix_ms();
        self.pools.iter().filter(|p| !p.decommissioned).all(|p| {
            p.nodes.iter().all(|n| {
                n.online
                    && !n.partitioned
                    && (n.capabilities & CAP_EXPRESS_READ_V1) != 0
                    && now_ms < n.cap_expires_at_ms
            })
        })
    }

    /// Verify `#10340` v8 directory writer proof:
    /// requires Unix (`is_unix`), policy version >= 8 (`binary_version >= 2`),
    /// unexpired `CAP_EXPRESS_READ_V1`, and matching `directory_zone_digest` across
    /// all active servers (on a single-server deployment, no remote peer proof is needed,
    /// only the local server's Unix v8 capability & non-empty zone digest).
    pub fn has_valid_v8_directory_writer_proof(&self) -> bool {
        let Some(expected_digest) = self.expected_directory_zone_digest() else {
            return false;
        };
        let now_ms = self.clock.now_unix_ms();
        let active_nodes: Vec<&ExpressNode> = self
            .pools
            .iter()
            .filter(|p| !p.decommissioned)
            .flat_map(|p| p.nodes.iter())
            .collect();
        if active_nodes.is_empty() {
            return false;
        }
        if active_nodes.len() == 1 {
            let local = active_nodes[0];
            return local.online
                && local.is_unix
                && local.policy_version >= CHECKPOINT_SCHEMA_V8
                && (local.capabilities & CAP_EXPRESS_READ_V1) != 0
                && now_ms < local.cap_expires_at_ms
                && local.zone_digest == Some(expected_digest);
        }
        active_nodes.into_iter().all(|n| {
            n.online
                && !n.partitioned
                && n.is_unix
                && n.policy_version >= CHECKPOINT_SCHEMA_V8
                && (n.capabilities & CAP_EXPRESS_READ_V1) != 0
                && now_ms < n.cap_expires_at_ms
                && n.zone_digest == Some(expected_digest)
        })
    }

    /// Cut over cluster checkpoint schema from `v7` (`gc_queue`) to `v8`
    /// (`directory_operations` + `append-page-v1`/`append-data-v1`), gated on:
    /// 1. Unexpired `CAP_EXPRESS_READ_V1` + valid Unix `directory_zone_digest` v8 writer proof.
    /// 2. Zero unresolved legacy `v7` `gc_queue` entries.
    pub async fn activate_express_write(
        &mut self,
        oracle: Option<&mut ExpressReferenceOracle>,
    ) -> Result<(), ExpressError> {
        let proof_ready =
            self.all_nodes_have_unexpired_read_v1() && self.has_valid_v8_directory_writer_proof();
        if !proof_ready {
            if let Some(o) = oracle {
                o.check_capability_transition(false, self.cluster_min_read_version, false);
            }
            return Err(ExpressError::CapabilityNotReady(
                "not all nodes hold unexpired v8 directory_zone_digest writer proof".to_string(),
            ));
        }
        if !self.gc_queue.is_empty() {
            if let Some(o) = oracle {
                o.check_capability_transition(true, self.cluster_min_read_version, false);
            }
            return Err(ExpressError::CapabilityNotReady(format!(
                "v7 gc_queue still holds {} unresolved legacy entries before v8 cutover",
                self.gc_queue.len()
            )));
        }

        if self
            .crashes
            .take_if_armed(CrashPoint::ExpressCapabilityMinReadPersist, "pre")
        {
            self.probes.reachable(
                CrashPoint::ExpressCapabilityMinReadPersist
                    .express_probe_id()
                    .unwrap(),
                json!({"phase": "before_persist"}),
            );
            if let Some(o) = oracle {
                o.check_capability_transition(true, self.cluster_min_read_version, false);
            }
            self.trace_events
                .push("crash:capability_min_read_before_persist".to_string());
            return Err(ExpressError::CrashInjected(
                CrashPoint::ExpressCapabilityMinReadPersist,
            ));
        }

        let next_act = self.activation_epoch + 1;
        let _ = self
            .commit_zonal_log(
                "az-a",
                ZonalCommand::PersistMinReadVersion {
                    min_read_version: 2,
                    activation_epoch: next_act,
                },
            )
            .await?;

        for pool in &mut self.pools {
            for node in &mut pool.nodes {
                node.persisted_min_read_version = 2;
            }
        }
        self.checkpoint_schema_version = CHECKPOINT_SCHEMA_V8;
        self.cluster_min_read_version = 2;
        self.activation_epoch = next_act;
        self.write_activated = true;

        if let Some(o) = oracle {
            o.check_capability_transition(true, self.cluster_min_read_version, true);
        }

        if self
            .crashes
            .take_if_armed(CrashPoint::ExpressCapabilityMinReadPersist, "post")
        {
            self.probes.reachable(
                CrashPoint::ExpressCapabilityMinReadPersist
                    .express_probe_id()
                    .unwrap(),
                json!({"phase": "after_persist"}),
            );
            self.trace_events
                .push("crash:capability_min_read_after_persist".to_string());
            return Err(ExpressError::CrashInjected(
                CrashPoint::ExpressCapabilityMinReadPersist,
            ));
        }

        self.trace_events.push(format!(
            "capability_activated:schema=v8:min_read=2:ep={next_act}"
        ));
        Ok(())
    }

    pub fn admit_rejoining_node(
        &mut self,
        node_version: u32,
        op: &str,
        oracle: Option<&mut ExpressReferenceOracle>,
    ) -> Result<(), ExpressError> {
        let allowed = node_version >= self.cluster_min_read_version;
        if let Some(o) = oracle {
            o.check_old_node_access_blocked(node_version, op, allowed);
        }
        if !allowed {
            return Err(ExpressError::OldNodeBlocked {
                node_version,
                min_read_version: self.cluster_min_read_version,
            });
        }
        Ok(())
    }

    pub fn attempt_rollback_to_v1(&mut self) -> Result<(), ExpressError> {
        if self.cluster_min_read_version >= 2
            || self.checkpoint_schema_version >= CHECKPOINT_SCHEMA_V8
        {
            return Err(ExpressError::OldNodeBlocked {
                node_version: 1,
                min_read_version: self.cluster_min_read_version.max(2),
            });
        }
        self.write_activated = false;
        self.trace_events.push("rollback_to_v1:allowed".to_string());
        Ok(())
    }

    async fn scrub_uncommitted_system_files(
        &self,
        disk_path: &str,
        winner: Option<&StoredSystemObject>,
    ) {
        let bkp_path = format!("{disk_path}.bkp");
        let encoded = winner.map(|w| {
            Bytes::from(serde_json::to_vec(w).expect("serialize winner StoredSystemObject"))
        });
        for pool in &self.pools {
            if pool.decommissioned {
                continue;
            }
            let pool_has_winner = matches!(
                Self::inspect_pool_system_object_sync(pool, disk_path),
                PoolSystemReadCandidate::Present(_)
            );
            for node in &pool.nodes {
                if !node.online || node.partitioned {
                    continue;
                }
                for disk in &node.disks {
                    if disk.is_offline() {
                        continue;
                    }
                    match (&encoded, pool_has_winner) {
                        (Some(bytes), true) => {
                            let _ = write_durable_atomic(disk, disk_path, bytes.clone()).await;
                        }
                        (None, _) => {
                            let _ = disk.remove_file(disk_path).await;
                            let _ = disk.remove_file(&bkp_path).await;
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    /// Crash all disks & volatile node state, reboot, and recover authoritative
    /// directory state strictly from ECStore `.rustfs.sys/s3express/state.json` and
    /// `.rustfs.sys/s3express/revocation.json` across ALL active pools via the
    /// all-pool system-key read barrier (`#10340` `get_or_init_express_engine`):
    /// - Any `< write_quorum` uncommitted partial conditional PUT rolls back to its
    ///   quorum-committed `.bkp` predecessor and is discarded.
    /// - Any unfinished `Prepared` operation in `directory_operations` transitions
    ///   to `Abort` for physical reclamation by `run_gc`.
    /// - Process-local `WATERMARK_LEASE_SECS = 30` leases are wiped on crash and
    ///   re-confirmed only on online unpartitioned nodes from `revocation.json`.
    pub async fn crash_and_recover(
        &mut self,
        crash_during_recovery: bool,
    ) -> Result<usize, ExpressError> {
        for pool in &mut self.pools {
            for node in &mut pool.nodes {
                for disk in &node.disks {
                    disk.crash_and_reboot();
                }
                node.read_cache.clear();
                node.session_verify_cache.clear();
                node.freshness_lease_until_ms = None;
                node.applied_log_index = 0;
            }
        }
        self.active_locks
            .lock()
            .expect("active_locks poisoned")
            .clear();
        self.pending_txs
            .lock()
            .expect("pending_txs poisoned")
            .clear();
        self.raft_term += 1;
        self.lock_epoch += 1;

        if crash_during_recovery {
            for pool in &mut self.pools {
                for node in &mut pool.nodes {
                    for disk in &node.disks {
                        disk.crash_and_reboot();
                    }
                    node.read_cache.clear();
                    node.freshness_lease_until_ms = None;
                }
            }
            self.raft_term += 1;
            self.trace_events
                .push("crash_during_recovery:rebooted_mid_replay".to_string());
        }

        let auth_state = self.read_authoritative_state_checkpoint().await?;
        let auth_rev = self
            .read_system_object_all_pools(EXPRESS_REVOCATION_DISK_PATH)
            .await?;

        let replayed = match auth_state {
            Some((mut doc, stored)) => {
                let schema = validate_checkpoint_ownership_format(&stored.body)?;
                self.scrub_uncommitted_system_files(EXPRESS_STATE_DISK_PATH, Some(&stored))
                    .await;
                if let Some(ops) = doc.directory_operations.as_mut() {
                    for op in ops.values_mut() {
                        if op.decision == DirectoryDecision::Prepared {
                            op.decision = DirectoryDecision::Abort;
                        }
                    }
                }
                let applied = doc.applied_index as usize;
                self.install_published_checkpoint_in_memory(doc, schema, stored.etag);
                self.commit_log
                    .retain(|(idx, _, _)| *idx <= self.applied_checkpoint_index);
                applied
            }
            None => {
                self.scrub_uncommitted_system_files(EXPRESS_STATE_DISK_PATH, None)
                    .await;
                self.buckets.clear();
                self.deleted_instances.clear();
                self.name_index.clear();
                self.idempotency_ledger.clear();
                self.gc_queue.clear();
                self.directory_operations.clear();
                self.applied_checkpoint_index = 0;
                self.last_state_etag = None;
                self.commit_log.clear();
                0
            }
        };

        let parsed_wm = match auth_rev {
            Some(ref stored_wm) => {
                self.scrub_uncommitted_system_files(EXPRESS_REVOCATION_DISK_PATH, Some(stored_wm))
                    .await;
                let wm: RevocationWatermarkDoc = serde_json::from_slice(&stored_wm.body)
                    .map_err(|e| ExpressError::CorruptedPayload(format!("revocation.json: {e}")))?;
                self.cluster_revocation_epoch = self.cluster_revocation_epoch.max(wm.global_epoch);
                self.cluster_signing_key_epoch =
                    self.cluster_signing_key_epoch.max(wm.signing_key_epoch);
                self.revoked_bucket_incarnations = wm.revoked_bucket_incarnations.clone();
                Some(wm)
            }
            None => {
                self.scrub_uncommitted_system_files(EXPRESS_REVOCATION_DISK_PATH, None)
                    .await;
                None
            }
        };

        let now_ms = self.clock.now_unix_ms();
        let online_nodes: Vec<(PoolUuid, String)> = self
            .pools
            .iter()
            .filter(|p| !p.decommissioned)
            .flat_map(|p| {
                p.nodes
                    .iter()
                    .filter(|n| n.online && !n.partitioned)
                    .map(move |n| (p.pool_uuid.clone(), n.node_id.clone()))
            })
            .collect();
        let applied_idx = self.applied_checkpoint_index;
        for (p_uuid, n_id) in online_nodes {
            self.confirm_node_revocation_watermark(&p_uuid, &n_id, parsed_wm.as_ref(), now_ms)?;
            if let Some(node) = self.find_node_mut(&p_uuid, &n_id) {
                node.applied_log_index = applied_idx;
            }
        }
        self.refresh_all_node_zone_digests();

        self.trace_events.push(format!(
            "recover:applied_idx={replayed}:schema=v{}:term={}:min_read={}",
            self.checkpoint_schema_version, self.raft_term, self.cluster_min_read_version
        ));
        Ok(replayed)
    }

    pub fn durable_disk_fingerprints(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (p_idx, pool) in self.pools.iter().enumerate() {
            for node in &pool.nodes {
                for (d_idx, disk) in node.disks.iter().enumerate() {
                    let h = disk.durable_state_hash();
                    let mut hex = String::with_capacity(16);
                    for b in &h[..8] {
                        use std::fmt::Write;
                        let _ = write!(&mut hex, "{b:02x}");
                    }
                    out.push(format!(
                        "p{p_idx}:{}:{}:d{d_idx}={hex}",
                        pool.az, node.node_id
                    ));
                }
            }
        }
        out
    }

    pub fn set_all_drives_crash_semantics(&self, semantics: CrashSemantics) {
        for pool in &self.pools {
            for node in &pool.nodes {
                for disk in &node.disks {
                    disk.set_crash_semantics(semantics);
                }
            }
        }
    }
}

// ===========================================================================
// 6. Unit Tests, Quorum Recovery Regressions & Negative Counterexample Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::topology::TopologyKind;
    use rustfs_dst_faults::cancel::sweep_all_yield_boundaries;
    use std::time::Duration;

    #[test]
    fn crc64nvme_and_crc32c_match_official_check_values_and_combine() {
        assert_eq!(crc64nvme(b"123456789"), 0xAE8B_1486_0A79_9888);
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);

        let rng = SimRng::from_seed(2026);
        for &(len_a, len_b) in &[
            (0usize, 0usize),
            (0, 17),
            (17, 0),
            (1, 1),
            (7, 13),
            (511, 513),
            (4096, 4097),
            (9999, 12345),
        ] {
            let mut a = vec![0u8; len_a];
            let mut b = vec![0u8; len_b];
            rng.fill_bytes(&mut a);
            rng.fill_bytes(&mut b);
            let mut full = Vec::with_capacity(len_a + len_b);
            full.extend_from_slice(&a);
            full.extend_from_slice(&b);

            let combined = crc64nvme_combine(crc64nvme(&a), crc64nvme(&b), len_b as u64);
            assert_eq!(
                combined,
                crc64nvme(&full),
                "crc64nvme_combine mismatch for split ({len_a}, {len_b})"
            );
        }
    }

    #[test]
    fn rxwl_wal_and_rxsn_snapshot_reject_every_torn_boundary() {
        let r1 = encode_framed_record(1, 1, b"committed-record-one");
        let r2 = encode_framed_record(2, 1, &vec![0x5Au8; 5000]);
        assert_eq!(&r1[0..4], b"RXWL");

        let mut stream = Vec::new();
        stream.extend_from_slice(&r1);
        stream.extend_from_slice(&r2);

        let clean = decode_framed_stream(&stream);
        assert_eq!(clean.records.len(), 2);
        assert_eq!(clean.torn_reason, None);

        // 1. Corrupt length field of record 2 -> caught by CRC32C or LengthOutOfBounds/TruncatedPayload.
        let mut bad_len = stream.clone();
        bad_len[r1.len() + 7] ^= 0x05;
        let d_len = decode_framed_stream(&bad_len);
        assert_eq!(d_len.records.len(), 1);
        assert!(d_len.torn_reason.is_some());

        // 2. Corrupt payload across 4 KiB boundary -> caught by CRC32C mismatch.
        let mut bad_pay = stream.clone();
        bad_pay[4096] ^= 0x01;
        let d_pay = decode_framed_stream(&bad_pay);
        assert_eq!(d_pay.records.len(), 1);
        assert_eq!(d_pay.torn_reason, Some(TornRecordReason::Crc32cMismatch));

        // 3. Corrupt CRC32C field -> caught by Crc32cMismatch.
        let mut bad_crc = stream.clone();
        bad_crc[r1.len() + 24] ^= 0xFF;
        let d_crc = decode_framed_stream(&bad_crc);
        assert_eq!(d_crc.records.len(), 1);
        assert_eq!(d_crc.torn_reason, Some(TornRecordReason::Crc32cMismatch));

        // 4. Truncate tail mid-record -> caught by TruncatedPayload.
        let truncated = &stream[..stream.len() - 7];
        let d_trunc = decode_framed_stream(truncated);
        assert_eq!(d_trunc.records.len(), 1);
        assert_eq!(
            d_trunc.torn_reason,
            Some(TornRecordReason::TruncatedPayload)
        );

        // 5. RXSN snapshot framing verification & tear rejection.
        let snap = ZonalSnapshotRecord {
            last_included_term: 2,
            last_included_index: 9,
            state_bytes: vec![0x42; 4500],
        };
        let encoded_snap = encode_snapshot_record(&snap);
        assert_eq!(&encoded_snap[0..4], b"RXSN");
        assert_eq!(decode_snapshot_record(&encoded_snap), Ok(snap));

        let mut bad_snap_magic = encoded_snap.clone();
        bad_snap_magic[0] ^= 0xFF;
        assert_eq!(
            decode_snapshot_record(&bad_snap_magic),
            Err(TornRecordReason::BadMagic)
        );

        let mut bad_snap_cross_blk = encoded_snap.clone();
        bad_snap_cross_blk[4096] ^= 0xAA;
        assert_eq!(
            decode_snapshot_record(&bad_snap_cross_blk),
            Err(TornRecordReason::Crc32cMismatch)
        );
    }

    #[tokio::test]
    async fn crash_recovery_discards_sub_quorum_single_disk_and_minority_checkpoint_writes() {
        for topo in [
            TopologyKind::OneByFour,
            TopologyKind::FourByFour,
            TopologyKind::ThreeByTwo,
            TopologyKind::FourByTwo,
        ] {
            let spec = topo.spec();
            let mut cluster = ExpressSimCluster::new(spec, 2026, ProbeRegistry::new());
            let pool_a1 = cluster.primary_pool_uuid();
            let bkt = cluster
                .create_directory_bucket("quorum-dir--aza--x-s3", "az-a", pool_a1.clone())
                .await
                .expect("create bucket");
            let sess = cluster
                .issue_session("u1", "quorum-dir--aza--x-s3", SessionMode::ReadWrite)
                .expect("session");
            let _ = cluster
                .put_or_append(
                    &pool_a1,
                    "n1",
                    &sess,
                    "quorum-dir--aza--x-s3",
                    "committed",
                    None,
                    b"durable-quorum-data",
                    None,
                    None,
                    Some(&pool_a1),
                    None,
                )
                .await
                .expect("committed put");
            let committed_idx = cluster.applied_checkpoint_index as usize;

            // Craft a valid-checksum uncommitted `.rustfs.sys/s3express/state.json` candidate
            // containing phantom key `"uncommitted-phantom"` and stage it on `< write_quorum` disks!
            let mut phantom_doc = cluster.snapshot_current_checkpoint_doc();
            phantom_doc.applied_index += 1;
            phantom_doc.name_index.push(NameIndexEntry {
                key: "uncommitted-phantom".into(),
                shard_id: key_name_shard("uncommitted-phantom"),
                name_revision: 999,
                manifest: ObjectManifest {
                    object_id: ObjectId("obj-phantom".into()),
                    bucket_incarnation: bkt.incarnation_id,
                    content_generation: 1,
                    logical_length: 7,
                    cumulative_parts: 1,
                    segments: Vec::new(),
                    full_crc64nvme: crc64nvme(b"phantom"),
                    full_sha256: sha256_hex(b"phantom"),
                    etag: "\"phantom\"".into(),
                    last_modified_ms: 1000,
                    encryption_key_id: "kms-1".into(),
                    format_version: CHECKPOINT_SCHEMA_V8,
                },
            });
            let phantom_body = serde_json::to_vec(&phantom_doc).unwrap();
            let phantom_sha = sha256_hex(&phantom_body);
            let phantom_stored = StoredSystemObject {
                key: EXPRESS_STATE_OBJECT_KEY.into(),
                revision: phantom_doc.applied_index,
                etag: format!(
                    "\"sys-r{}-{}\"",
                    phantom_doc.applied_index,
                    &phantom_sha[..16]
                ),
                mod_time_ms: 9999,
                body_sha256: phantom_sha,
                body: phantom_body,
            };
            let phantom_bytes = Bytes::from(serde_json::to_vec(&phantom_stored).unwrap());
            let bkp_path = format!("{EXPRESS_STATE_DISK_PATH}.bkp");

            // Case A: 1 single disk holds the uncommitted checkpoint (< write_quorum).
            let single_disk = &cluster.pools[0].nodes[0].disks[0];
            let prev = single_disk
                .read_file(EXPRESS_STATE_DISK_PATH)
                .await
                .unwrap();
            write_durable_atomic(single_disk, &bkp_path, prev)
                .await
                .unwrap();
            write_durable_atomic(single_disk, EXPRESS_STATE_DISK_PATH, phantom_bytes.clone())
                .await
                .unwrap();

            let replayed = cluster.crash_and_recover(false).await.unwrap();
            assert_eq!(
                replayed, committed_idx,
                "{topo}: single-disk uncommitted state.json MUST roll back to committed predecessor"
            );
            assert!(
                !cluster
                    .name_index
                    .contains_key(&(bkt.incarnation_id, "uncommitted-phantom".into()))
            );

            // Case B: `write_quorum - 1` disks hold the uncommitted checkpoint -> STILL discarded!
            let mut injected = 0usize;
            for node in &cluster.pools[0].nodes {
                for disk in &node.disks {
                    if injected >= spec.write_quorum - 1 {
                        break;
                    }
                    let prev = disk.read_file(EXPRESS_STATE_DISK_PATH).await.unwrap();
                    write_durable_atomic(disk, &bkp_path, prev).await.unwrap();
                    write_durable_atomic(disk, EXPRESS_STATE_DISK_PATH, phantom_bytes.clone())
                        .await
                        .unwrap();
                    injected += 1;
                }
            }
            let replayed2 = cluster.crash_and_recover(false).await.unwrap();
            assert_eq!(
                replayed2, committed_idx,
                "{topo}: write_quorum-1 uncommitted state.json entries MUST roll back on recovery"
            );
            assert!(
                !cluster
                    .name_index
                    .contains_key(&(bkt.incarnation_id, "uncommitted-phantom".into()))
            );
            assert!(
                cluster
                    .name_index
                    .contains_key(&(bkt.incarnation_id, "committed".into()))
            );
        }
    }

    #[tokio::test]
    async fn all_pool_system_key_read_barrier_blocks_failed_or_omitted_pools_and_conditional_conflict()
     {
        let mut cluster =
            ExpressSimCluster::new(TopologyKind::ThreeByTwo.spec(), 10340, ProbeRegistry::new());
        let pool_a1 = cluster.primary_pool_uuid();
        let _ = cluster
            .create_directory_bucket("barrier-dir--aza--x-s3", "az-a", pool_a1.clone())
            .await
            .unwrap();
        let pool_b1 = cluster
            .register_pool("b1", "az-b", false, None)
            .await
            .unwrap();

        // Healthy multi-pool read: pool_a1 has Present(state.json), pool_b1 has DefiniteMiss -> OK!
        let (doc_ok, stored_ok) = cluster
            .read_authoritative_state_checkpoint()
            .await
            .expect("healthy all-pool read")
            .expect("state.json present");
        assert!(doc_ok.applied_index >= 1);

        // Negative control 1: Omitted pool candidate MUST fail closed even when pool 0 has a valid copy!
        let omitted = resolve_system_key_candidates(
            2,
            &[PoolSystemReadCandidate::Present(stored_ok.clone())],
        );
        assert!(matches!(omitted, Err(ExpressError::QuorumNotMet { .. })));

        // Negative control 2: Equal-index divergent checkpoint fork across pools MUST fail closed!
        let mut forked = stored_ok.clone();
        forked.etag = "\"sys-forked\"".into();
        let divergent = resolve_system_key_candidates(
            2,
            &[
                PoolSystemReadCandidate::Present(stored_ok.clone()),
                PoolSystemReadCandidate::Present(forked),
            ],
        );
        assert!(matches!(divergent, Err(ExpressError::CorruptedPayload(_))));

        // Negative control 3: Partitioning/failing pool_b1 blocks authoritative state.json & revocation.json reads!
        cluster.find_pool(&pool_b1).unwrap().set_offline_drives(4); // 2 online < read_quorum=3 on 3x2
        let blocked = cluster.read_authoritative_state_checkpoint().await;
        assert!(
            matches!(blocked, Err(ExpressError::QuorumNotMet { .. })),
            "unreadable sibling pool must block state.json read: {blocked:?}"
        );
        cluster.find_pool(&pool_b1).unwrap().all_drives_online();

        // Conditional PUT conflict checks (`If-None-Match: *` and stale `If-Match`)!
        let inm_conflict = cluster
            .put_system_object_conditional(
                EXPRESS_STATE_DISK_PATH,
                EXPRESS_STATE_OBJECT_KEY,
                None,
                Some("az-a"),
                stored_ok.body.clone(),
            )
            .await;
        assert!(matches!(
            inm_conflict,
            Err(ExpressError::PreconditionFailed(_))
        ));
        let stale_ifm = cluster
            .put_system_object_conditional(
                EXPRESS_STATE_DISK_PATH,
                EXPRESS_STATE_OBJECT_KEY,
                Some("\"stale-etag\""),
                Some("az-a"),
                stored_ok.body,
            )
            .await;
        assert!(matches!(
            stale_ifm,
            Err(ExpressError::PreconditionFailed(_))
        ));
    }

    #[tokio::test]
    async fn watermark_30s_lease_and_clock_spike_floor_self_heal_match_10340() {
        let mut cluster =
            ExpressSimCluster::new(TopologyKind::ThreeByTwo.spec(), 3030, ProbeRegistry::new());
        let pool_a1 = cluster.primary_pool_uuid();
        let _ = cluster
            .create_directory_bucket("lease-dir--aza--x-s3", "az-a", pool_a1.clone())
            .await
            .unwrap();
        let sess = cluster
            .issue_session("alice", "lease-dir--aza--x-s3", SessionMode::ReadWrite)
            .unwrap();

        // Partition n2 BEFORE publishing revocation epoch 2.
        cluster.pools[0].nodes[1].partitioned = true;
        let _ = cluster
            .publish_revocation_epoch("lease-dir--aza--x-s3", 2, false)
            .await
            .unwrap();

        // Advance virtual clock by 31s (> WATERMARK_LEASE_SECS = 30s):
        // n2's local freshness lease expires and cannot refresh while partitioned -> fails closed!
        cluster
            .clock
            .advance(Duration::from_secs((WATERMARK_LEASE_SECS + 1) as u64));
        let expired_on_partitioned = cluster.validate_session(&pool_a1, "n2", &sess, false);
        assert!(matches!(
            expired_on_partitioned,
            Err(ExpressError::AuthPolicyStaleFailClosed(_))
        ));

        // Unpartition n2 -> refreshes revocation.json from ECStore, renews 30s lease, and rejects revoked sess!
        cluster.pools[0].nodes[1].partitioned = false;
        let revoked_after_refresh = cluster.validate_session(&pool_a1, "n2", &sess, false);
        assert!(matches!(
            revoked_after_refresh,
            Err(ExpressError::AuthRevoked(_))
        ));

        // Clock-spike self-healing 1: +900s (> MAX_PLAUSIBLE_CLOCK_JUMP_SECS = 600s) jump then correction!
        let base_now = cluster.clock.now_unix_ms();
        cluster.clock.set_node_skew_ms("n1", 900_000);
        let spiked = cluster.current_node_now_ms(&pool_a1, "n1");
        assert_eq!(spiked, base_now + 900_000);
        cluster.clock.set_node_skew_ms("n1", 0);
        let healed_immediate = cluster.current_node_now_ms(&pool_a1, "n1");
        assert_eq!(
            healed_immediate, base_now,
            ">600s implausible forward clock spike must reset floor immediately on step-back"
        );

        // Clock-spike self-healing 2: +450s (<= 600s, > 300s) forward jump clamps at +1s, then resets after 300s TTL!
        cluster.clock.set_node_skew_ms("n1", 450_000);
        let floor_450 = cluster.current_node_now_ms(&pool_a1, "n1");
        assert_eq!(floor_450, base_now + 450_000);
        cluster.clock.set_node_skew_ms("n1", 0);
        cluster.clock.advance(Duration::from_secs(1));
        assert_eq!(
            cluster.current_node_now_ms(&pool_a1, "n1"),
            floor_450,
            "plausible rollback within 300s session TTL must stay clamped to floor"
        );
        cluster
            .clock
            .advance(Duration::from_secs(DEFAULT_SESSION_TTL_SECS as u64));
        let expected_true_ms = base_now + 301_000;
        assert_eq!(
            cluster.current_node_now_ms(&pool_a1, "n1"),
            expected_true_ms,
            "floor must self-heal to true clock once DEFAULT_SESSION_TTL_SECS=300s monotonic time elapses"
        );
    }

    #[tokio::test]
    async fn internal_physical_key_cohort_delete_and_v7_to_v8_upgrade_gates_match_10340() {
        // 1. Verify v7 -> v8 upgrade gates (`gc_queue` drain, Unix `directory_zone_digest`, ownership marker).
        let mut cluster = ExpressSimCluster::new_with_mode(
            TopologyKind::ThreeByTwo.spec(),
            8080,
            ProbeRegistry::new(),
            false,
        );
        assert_eq!(cluster.checkpoint_schema_version, CHECKPOINT_SCHEMA_V7);
        let pool_a1 = cluster.primary_pool_uuid();
        let bkt = cluster
            .create_directory_bucket("upg-dir--aza--x-s3", "az-a", pool_a1.clone())
            .await
            .unwrap();

        // Check on-disk state.json is currently v7 (`gc_queue` present, `directory_operations` omitted).
        let (_, stored_v7) = cluster
            .read_authoritative_state_checkpoint()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            validate_checkpoint_ownership_format(&stored_v7.body),
            Ok(CHECKPOINT_SCHEMA_V7)
        );
        assert!(
            validate_checkpoint_ownership_format(br#"{"gc_queue":[],"directory_operations":{}}"#)
                .is_err()
        );
        assert!(validate_checkpoint_ownership_format(br#"{}"#).is_err());

        for nid in ["n1", "n2", "n3"] {
            cluster.announce_node_capability(
                &pool_a1,
                nid,
                2,
                CAP_EXPRESS_READ_V1 | CAP_EXPRESS_WRITE_V1,
                300_000,
            );
        }

        // Non-Unix peer (`directory_zone_digest == None`) blocks v8 cutover!
        cluster.set_node_zone_proof_override(&pool_a1, "n3", false, None);
        assert!(matches!(
            cluster.activate_express_write(None).await,
            Err(ExpressError::CapabilityNotReady(_))
        ));

        // Mismatched zone digest on peer blocks v8 cutover!
        cluster.set_node_zone_proof_override(&pool_a1, "n3", true, Some([0xEE; 32]));
        assert!(matches!(
            cluster.activate_express_write(None).await,
            Err(ExpressError::CapabilityNotReady(_))
        ));
        cluster.set_node_zone_proof_override(&pool_a1, "n3", true, None);

        // Unresolved legacy v7 `gc_queue` entry blocks v8 cutover until drained!
        let legacy_key =
            internal_physical_key(&bkt.incarnation_uuid, "legacy-obj", 1, "legacy-att");
        assert!(legacy_key.starts_with("__rustfs_dir_internal__/"));
        assert!(legacy_key.contains("/seg-00001/"));
        cluster.gc_queue.insert(
            "legacy-v7-tx".into(),
            GcReclaimEntry {
                tx_id: "legacy-v7-tx".into(),
                bucket_incarnation: bkt.incarnation_id,
                object_id: ObjectId("legacy-obj".into()),
                content_generation: 1,
                attempt_id: "legacy-att".into(),
                physical_key: legacy_key.clone(),
                pool_uuid: pool_a1.clone(),
                enqueued_at_ms: 1000,
            },
        );
        assert!(matches!(
            cluster.activate_express_write(None).await,
            Err(ExpressError::CapabilityNotReady(_))
        ));

        // Offline drive in cohort blocks `delete_directory_segment` & `run_gc` (fail-closed)!
        cluster.pools[0].set_offline_drives(1);
        assert!(matches!(
            cluster
                .delete_directory_segment(&pool_a1, &legacy_key)
                .await,
            Err(ExpressError::CohortIncomplete(_))
        ));
        let (rec_off, def_off) = cluster.run_gc(None, None).await;
        assert_eq!(rec_off, 0);
        assert_eq!(def_off, 1);
        assert!(cluster.gc_queue.contains_key("legacy-v7-tx"));

        // Bring all cohort drives online -> GC drains legacy v7 queue -> v8 cutover succeeds!
        cluster.pools[0].all_drives_online();
        let (rec_on, def_on) = cluster.run_gc(None, None).await;
        assert_eq!(rec_on, 1);
        assert_eq!(def_on, 0);
        cluster
            .activate_express_write(None)
            .await
            .expect("v8 cutover");
        assert_eq!(cluster.checkpoint_schema_version, CHECKPOINT_SCHEMA_V8);

        // Verify v8 append writes positional `"append-data-v1"` layout into `state.json` without `gc_queue`!
        let sess = cluster
            .issue_session("u1", "upg-dir--aza--x-s3", SessionMode::ReadWrite)
            .unwrap();
        let _ = cluster
            .put_or_append(
                &pool_a1,
                "n1",
                &sess,
                "upg-dir--aza--x-s3",
                "paged.bin",
                Some(0),
                b"head-",
                None,
                None,
                Some(&pool_a1),
                None,
            )
            .await
            .unwrap();
        let _ = cluster
            .put_or_append(
                &pool_a1,
                "n1",
                &sess,
                "upg-dir--aza--x-s3",
                "paged.bin",
                Some(5),
                b"tail",
                None,
                None,
                Some(&pool_a1),
                None,
            )
            .await
            .unwrap();

        let (doc_v8, stored_v8) = cluster
            .read_authoritative_state_checkpoint()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            validate_checkpoint_ownership_format(&stored_v8.body),
            Ok(CHECKPOINT_SCHEMA_V8)
        );
        let raw_str = String::from_utf8_lossy(&stored_v8.body);
        assert!(!raw_str.contains("\"gc_queue\""));
        assert!(raw_str.contains("\"directory_operations\""));
        assert!(raw_str.contains("\"append-data-v1\""));
        assert_eq!(
            doc_v8.name_index[0].manifest.segments[1].layout_gen,
            SegmentLayout::AppendDataV1
        );
        assert!(
            doc_v8.name_index[0].manifest.segments[0]
                .physical_key
                .starts_with("__rustfs_dir_internal__/")
        );
    }

    #[tokio::test]
    async fn reed_solomon_segment_parity_reconstructs_and_fails_closed_past_parity() {
        let spec = TopologyKind::ThreeByTwo.spec(); // 6 drives: 3 data + 3 parity
        let mut cluster = ExpressSimCluster::new(spec, 99, ProbeRegistry::new());
        let pool_a1 = cluster.primary_pool_uuid();
        let _ = cluster
            .create_directory_bucket("rs-dir--aza--x-s3", "az-a", pool_a1.clone())
            .await
            .unwrap();
        let sess = cluster
            .issue_session("u1", "rs-dir--aza--x-s3", SessionMode::ReadWrite)
            .unwrap();
        let payload: Vec<u8> = (0..1500).map(|i| ((i * 29 + 7) % 251) as u8).collect();
        let _ = cluster
            .put_or_append(
                &pool_a1,
                "n1",
                &sess,
                "rs-dir--aza--x-s3",
                "rs-obj",
                Some(0),
                &payload,
                None,
                None,
                Some(&pool_a1),
                None,
            )
            .await
            .unwrap();

        // Confirm shards stored on disks are distinct RS shards (not identical full copies!).
        let seg = &cluster
            .name_index
            .values()
            .next()
            .unwrap()
            .manifest
            .segments[0];
        assert_eq!(seg.data_shards, 3);
        assert_eq!(seg.parity_shards, 3);
        let d0 = cluster.pools[0].nodes[0].disks[0]
            .read_file(&seg.physical_key)
            .await
            .unwrap();
        let d3 = cluster.pools[0].nodes[1].disks[1]
            .read_file(&seg.physical_key)
            .await
            .unwrap();
        assert_ne!(d0, d3, "data shard and parity shard must differ");
        assert!(
            d0.len() < payload.len(),
            "each RS shard is ~payload/k bytes"
        );

        // Drop ALL 3 data drives (indices 0, 1, 2) -> reconstruct solely from 3 parity shards!
        cluster.pools[0].set_offline_drive_indices(&BTreeSet::from([0, 1, 2]));
        let got = cluster
            .get_object(&pool_a1, "n2", &sess, "rs-dir--aza--x-s3", "rs-obj")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got.payload, payload);

        // Drop 4 drives (> parity_shards=3) -> MUST fail closed with QuorumNotMet!
        cluster.pools[0].set_offline_drive_indices(&BTreeSet::from([0, 1, 2, 3]));
        let err = cluster
            .get_object(&pool_a1, "n3", &sess, "rs-dir--aza--x-s3", "rs-obj")
            .await;
        assert!(matches!(err, Err(ExpressError::QuorumNotMet { .. })));
    }

    #[tokio::test]
    async fn protocol_fidelity_offsets_limits_client_token_trailing_slash_and_8_conditions() {
        let mut cluster =
            ExpressSimCluster::new(TopologyKind::ThreeByTwo.spec(), 404, ProbeRegistry::new());
        let pool_a1 = cluster.primary_pool_uuid();
        let bkt = cluster
            .create_directory_bucket("proto-dir--aza--x-s3", "az-a", pool_a1.clone())
            .await
            .unwrap();
        let sess = cluster
            .issue_session("u1", "proto-dir--aza--x-s3", SessionMode::ReadWrite)
            .unwrap();

        // 1. write_offset: Some(0) creates new object; second Some(0) fails with InvalidWriteOffset!
        let r0 = cluster
            .put_or_append(
                &pool_a1,
                "n1",
                &sess,
                "proto-dir--aza--x-s3",
                "k",
                Some(0),
                b"hello",
                None,
                None,
                Some(&pool_a1),
                None,
            )
            .await
            .unwrap();
        let dup_zero = cluster
            .put_or_append(
                &pool_a1,
                "n1",
                &sess,
                "proto-dir--aza--x-s3",
                "k",
                Some(0),
                b"other",
                None,
                None,
                Some(&pool_a1),
                None,
            )
            .await;
        assert_eq!(
            dup_zero,
            Err(ExpressError::InvalidWriteOffset {
                expected: 5,
                got: 0
            })
        );

        // write_offset: None overwrites cleanly with a new ObjectId!
        let ov = cluster
            .put_or_append(
                &pool_a1,
                "n1",
                &sess,
                "proto-dir--aza--x-s3",
                "k",
                None,
                b"overwritten",
                None,
                None,
                Some(&pool_a1),
                None,
            )
            .await
            .unwrap();
        assert_ne!(ov.object_id, r0.object_id);

        // 2. 5 GiB limit & 10,000 cumulative part limit!
        assert!(validate_write_limits(MAX_SINGLE_WRITE_BYTES, MAX_EXPRESS_PARTS).is_ok());
        let too_big = cluster
            .put_or_append_with_declared_len(
                &pool_a1,
                "n1",
                &sess,
                "proto-dir--aza--x-s3",
                "big",
                None,
                b"x",
                Some(MAX_SINGLE_WRITE_BYTES + 1),
                None,
                None,
                Some(&pool_a1),
                None,
            )
            .await;
        assert!(matches!(too_big, Err(ExpressError::EntityTooLarge { .. })));

        // Set cumulative_parts to 9,999 -> append 10,000 succeeds -> 10,001 fails TooManyParts!
        cluster
            .name_index
            .get_mut(&(bkt.incarnation_id, "k".into()))
            .unwrap()
            .manifest
            .cumulative_parts = MAX_EXPRESS_PARTS - 1;
        let p10k = cluster
            .put_or_append(
                &pool_a1,
                "n1",
                &sess,
                "proto-dir--aza--x-s3",
                "k",
                Some(11),
                b"!",
                None,
                None,
                Some(&pool_a1),
                None,
            )
            .await
            .unwrap();
        assert_eq!(p10k.logical_length, 12);
        let p10001 = cluster
            .put_or_append(
                &pool_a1,
                "n1",
                &sess,
                "proto-dir--aza--x-s3",
                "k",
                Some(12),
                b"!",
                None,
                None,
                Some(&pool_a1),
                None,
            )
            .await;
        assert!(matches!(p10001, Err(ExpressError::TooManyParts { .. })));

        // 3. Trailing-slash rejection & ClientToken visible ASCII 33..=126 (1..=64) checks!
        assert!(matches!(
            cluster
                .rename_object(
                    &pool_a1,
                    "n1",
                    &sess,
                    "proto-dir--aza--x-s3",
                    "k/",
                    "dst",
                    None,
                    RenameConditions::default(),
                    None,
                )
                .await,
            Err(ExpressError::InvalidRequest(_))
        ));
        assert!(matches!(
            cluster
                .rename_object(
                    &pool_a1,
                    "n1",
                    &sess,
                    "proto-dir--aza--x-s3",
                    "k",
                    "dir/",
                    None,
                    RenameConditions::default(),
                    None,
                )
                .await,
            Err(ExpressError::InvalidRequest(_))
        ));
        for bad_tok in ["", "has space", "ctrl\x1f", "del\x7f", &"a".repeat(65)] {
            assert!(
                matches!(
                    validate_client_token(bad_tok),
                    Err(ExpressError::InvalidClientToken(_))
                ),
                "expected InvalidClientToken for {bad_tok:?}"
            );
        }
        assert!(validate_client_token("!").is_ok());
        assert!(validate_client_token(&"~".repeat(64)).is_ok());

        // 4. All 8 RenameObject conditional headers!
        cluster.clock.advance(Duration::from_secs(10));
        let _ = cluster
            .put_or_append(
                &pool_a1,
                "n1",
                &sess,
                "proto-dir--aza--x-s3",
                "dst",
                None,
                b"target",
                None,
                None,
                Some(&pool_a1),
                None,
            )
            .await
            .unwrap();
        let src_entry = cluster
            .name_index
            .get(&(bkt.incarnation_id, "k".into()))
            .unwrap()
            .clone();
        let dst_entry = cluster
            .name_index
            .get(&(bkt.incarnation_id, "dst".into()))
            .unwrap()
            .clone();

        // Failing branches for all 8 headers:
        let bad_conds = [
            RenameConditions {
                src_if_match: Some("\"wrong\"".into()),
                ..Default::default()
            },
            RenameConditions {
                src_if_none_match: Some(src_entry.manifest.etag.clone()),
                ..Default::default()
            },
            RenameConditions {
                src_if_modified_since_ms: Some(src_entry.manifest.last_modified_ms),
                ..Default::default()
            },
            RenameConditions {
                src_if_unmodified_since_ms: Some(src_entry.manifest.last_modified_ms - 1),
                ..Default::default()
            },
            RenameConditions {
                dst_if_match: Some("\"wrong-dst\"".into()),
                ..Default::default()
            },
            RenameConditions {
                dst_if_none_match: Some("*".into()),
                ..Default::default()
            },
            RenameConditions {
                dst_if_modified_since_ms: Some(dst_entry.manifest.last_modified_ms),
                ..Default::default()
            },
            RenameConditions {
                dst_if_unmodified_since_ms: Some(dst_entry.manifest.last_modified_ms - 1),
                ..Default::default()
            },
        ];
        for (i, cond) in bad_conds.into_iter().enumerate() {
            let res = cluster
                .rename_object(
                    &pool_a1,
                    "n1",
                    &sess,
                    "proto-dir--aza--x-s3",
                    "k",
                    "dst",
                    None,
                    cond,
                    None,
                )
                .await;
            assert!(
                matches!(res, Err(ExpressError::PreconditionFailed(_))),
                "condition #{i} should have failed PreconditionFailed, got {res:?}"
            );
        }

        // Passing combination of source + destination conditions!
        let ok_cond = RenameConditions {
            src_if_match: Some(src_entry.manifest.etag.clone()),
            src_if_none_match: Some("\"other\"".into()),
            dst_if_match: Some(dst_entry.manifest.etag.clone()),
            dst_if_none_match: Some("\"other-dst\"".into()),
            ..Default::default()
        };
        let ok_res = cluster
            .rename_object(
                &pool_a1,
                "n1",
                &sess,
                "proto-dir--aza--x-s3",
                "k",
                "dst",
                Some("valid-tok-1"),
                ok_cond,
                None,
            )
            .await;
        assert!(
            ok_res.is_ok(),
            "matching conditions must commit: {ok_res:?}"
        );
    }

    #[tokio::test]
    async fn rename_object_cancel_never_leaks_pending_txs_or_locks() {
        let cluster =
            ExpressSimCluster::new(TopologyKind::ThreeByTwo.spec(), 77, ProbeRegistry::new());
        let pool_a1 = cluster.primary_pool_uuid();
        let cluster_arc = Arc::new(tokio::sync::Mutex::new(cluster));
        let sess = {
            let mut g = cluster_arc.lock().await;
            g.create_directory_bucket("cancel-dir--aza--x-s3", "az-a", pool_a1.clone())
                .await
                .unwrap();
            g.issue_session("u1", "cancel-dir--aza--x-s3", SessionMode::ReadWrite)
                .unwrap()
        };

        {
            let mut g = cluster_arc.lock().await;
            g.put_or_append(
                &pool_a1,
                "n1",
                &sess,
                "cancel-dir--aza--x-s3",
                "src-cancel",
                None,
                b"payload",
                None,
                None,
                Some(&pool_a1),
                None,
            )
            .await
            .unwrap();
        }

        let c_op = Arc::clone(&cluster_arc);
        let c_ver = Arc::clone(&cluster_arc);
        let pool_op = pool_a1.clone();
        let sess_op = sess.clone();
        let rep = sweep_all_yield_boundaries(
            256,
            move |_cut| {
                let c = Arc::clone(&c_op);
                let pool = pool_op.clone();
                let s = sess_op.clone();
                async move {
                    let mut g = c.lock().await;
                    let _ = g
                        .rename_object(
                            &pool,
                            "n1",
                            &s,
                            "cancel-dir--aza--x-s3",
                            "src-cancel",
                            "dst-cancel",
                            Some("tok-cancel-sweep"),
                            RenameConditions::default(),
                            None,
                        )
                        .await;
                }
            },
            move |_cut, _outcome| {
                let c = Arc::clone(&c_ver);
                async move {
                    let g = c.lock().await;
                    assert_eq!(g.active_lock_count(), 0, "leaked zonal lock on cancel");
                    assert_eq!(g.pending_tx_count(), 0, "leaked pending_tx on cancel");
                }
            },
        )
        .await;
        assert!(rep.completed_on_final_step);
        assert!(rep.cancellations_tested >= 5);
    }

    #[test]
    fn negative_counterexample_oracle_rejects_concurrent_offset_zero_and_double_append() {
        let mut oracle = ExpressReferenceOracle::new(ProbeRegistry::new());
        let p0 = b"first-winner";
        oracle.record_append_committed(
            1,
            "k",
            ObjectId("obj-a".into()),
            1,
            Some(0),
            p0,
            "att-a",
            crc64nvme(p0),
            &sha256_hex(p0),
            "\"ea\"",
            1000,
            "kms-1",
        );
        assert!(oracle.is_valid());

        // Broken history: a second concurrent offset=0 append commits with a DIFFERENT ObjectId!
        let p0_dup = b"second-winner";
        oracle.record_append_committed(
            1,
            "k",
            ObjectId("obj-b".into()),
            1,
            Some(0),
            p0_dup,
            "att-b",
            crc64nvme(p0_dup),
            &sha256_hex(p0_dup),
            "\"eb\"",
            1001,
            "kms-1",
        );
        assert!(!oracle.is_valid());
        assert_eq!(
            oracle.violations()[0].invariant,
            "single_append_winner_per_offset"
        );

        // Also reject double-append at non-zero offset!
        let mut oracle2 = ExpressReferenceOracle::new(ProbeRegistry::new());
        let obj = ObjectId("obj-1".into());
        oracle2.record_append_committed(
            1,
            "k",
            obj.clone(),
            1,
            Some(0),
            b"hello",
            "att-0",
            crc64nvme(b"hello"),
            &sha256_hex(b"hello"),
            "\"e0\"",
            1000,
            "kms-1",
        );
        oracle2.record_append_committed(
            1,
            "k",
            obj.clone(),
            2,
            Some(5),
            b"-world",
            "att-1",
            crc64nvme(b"hello-world"),
            &sha256_hex(b"hello-world"),
            "\"e1\"",
            1001,
            "kms-1",
        );
        assert!(oracle2.is_valid());
        oracle2.record_append_committed(
            1,
            "k",
            obj,
            3,
            Some(5),
            b"-dup",
            "att-2",
            crc64nvme(b"hello-dup"),
            &sha256_hex(b"hello-dup"),
            "\"e2\"",
            1002,
            "kms-1",
        );
        assert!(!oracle2.is_valid());
        assert_eq!(
            oracle2.violations()[0].invariant,
            "single_append_winner_per_offset"
        );
    }

    #[test]
    fn negative_counterexample_oracle_rejects_torn_commit_acceptance() {
        let mut oracle = ExpressReferenceOracle::new(ProbeRegistry::new());
        oracle.record_durable_framed_commit("wal", 1, b"durable-v1");

        let mut forbidden = BTreeSet::new();
        forbidden.insert(2);
        let bogus_recovered = vec![
            FramedRecord {
                index: 1,
                term: 1,
                payload: b"durable-v1".to_vec(),
                payload_crc64: crc64nvme(b"durable-v1"),
                payload_sha256: sha256_hex(b"durable-v1"),
                start_offset: 0,
                encoded_len: 38,
            },
            FramedRecord {
                index: 2,
                term: 1,
                payload: b"torn-garbage".to_vec(),
                payload_crc64: crc64nvme(b"torn-garbage"),
                payload_sha256: sha256_hex(b"torn-garbage"),
                start_offset: 38,
                encoded_len: 40,
            },
        ];
        oracle.check_framed_recovery("wal", &bogus_recovered, &forbidden);
        assert!(!oracle.is_valid());
        assert_eq!(oracle.violations()[0].invariant, "torn_record_rejected");
    }

    #[test]
    fn negative_counterexample_oracle_rejects_cross_az_write() {
        let mut oracle = ExpressReferenceOracle::new(ProbeRegistry::new());
        let pool_b1 = PoolUuid("pool-b1".into());
        oracle.register_pool_az(pool_b1.clone(), "az-b");
        oracle.check_zone_rpc(&ZoneRpcEvent {
            op: "append_segment".into(),
            bucket_name: "dir--aza--x-s3".into(),
            bucket_az: "az-a".into(),
            target_pool: pool_b1,
            target_az: "az-b".into(),
        });
        assert!(!oracle.is_valid());
        assert_eq!(oracle.violations()[0].invariant, "zero_cross_az_access");
    }

    #[test]
    fn negative_counterexample_oracle_rejects_rename_split_view_and_payload_move() {
        let mut oracle = ExpressReferenceOracle::new(ProbeRegistry::new());
        let obj = ObjectId("obj-src".into());
        let data = b"immutable-bytes";
        oracle.record_append_committed(
            1,
            "src",
            obj.clone(),
            1,
            Some(0),
            data,
            "att-src",
            crc64nvme(data),
            &sha256_hex(data),
            "\"e\"",
            1000,
            "kms-1",
        );

        oracle.record_rename_committed(1, "alice", Some("tok-1"), "fp1", "src", "dst", 4096);
        assert!(
            oracle
                .violations()
                .iter()
                .any(|v| v.invariant == "rename_zero_payload_move")
        );

        let mut oracle2 = ExpressReferenceOracle::new(ProbeRegistry::new());
        oracle2.record_append_committed(
            1,
            "src",
            obj.clone(),
            1,
            Some(0),
            data,
            "att-src",
            crc64nvme(data),
            &sha256_hex(data),
            "\"e\"",
            1000,
            "kms-1",
        );
        oracle2.record_rename_committed(1, "alice", Some("tok-1"), "fp1", "src", "dst", 0);
        let dup_list = vec![
            ExpressListedItem {
                key: "src".into(),
                object_id: obj.clone(),
                content_generation: 1,
                logical_length: data.len() as u64,
                full_crc64nvme: crc64nvme(data),
                full_sha256: sha256_hex(data),
            },
            ExpressListedItem {
                key: "dst".into(),
                object_id: obj,
                content_generation: 1,
                logical_length: data.len() as u64,
                full_crc64nvme: crc64nvme(data),
                full_sha256: sha256_hex(data),
            },
        ];
        oracle2.check_single_page_list(1, &dup_list);
        assert!(
            oracle2
                .violations()
                .iter()
                .any(|v| v.invariant == "rename_no_split_view_duplicate")
        );
    }

    #[test]
    fn negative_counterexample_oracle_rejects_auth_regression_mixed_v2_and_live_gc() {
        let mut oracle = ExpressReferenceOracle::new(ProbeRegistry::new());
        let mut pools = BTreeSet::new();
        pools.insert(PoolUuid("pool-a1".into()));
        oracle.record_bucket_created("b--aza--x-s3", 1, "az-a", pools);
        oracle.record_and_check_auth_epoch(5, "step-1");
        oracle.record_and_check_auth_epoch(4, "regression");
        assert!(
            oracle
                .violations()
                .iter()
                .any(|v| v.invariant == "auth_epoch_monotonic")
        );

        let cred = SessionCredential {
            session_id: "s1".into(),
            principal: "u1".into(),
            bucket_name: "b--aza--x-s3".into(),
            bucket_incarnation: 1,
            mode: SessionMode::ReadWrite,
            issued_at_ms: 1000,
            expires_at_ms: 2000,
            issued_revocation_epoch: 5,
            signing_key_epoch: 1,
        };
        oracle.check_auth_decision(&cred, 2000, false, true, true);
        assert!(
            oracle
                .violations()
                .iter()
                .any(|v| v.invariant == "auth_no_false_allow")
        );

        let mut cap_oracle = ExpressReferenceOracle::new(ProbeRegistry::new());
        cap_oracle.check_capability_transition(false, 1, true);
        assert!(
            cap_oracle
                .violations()
                .iter()
                .any(|v| v.invariant == "capability_no_mixed_version_v2_write")
        );

        let mut gc_oracle = ExpressReferenceOracle::new(ProbeRegistry::new());
        gc_oracle.record_append_committed(
            1,
            "live",
            ObjectId("obj-live".into()),
            1,
            Some(0),
            b"abc",
            "att-live",
            crc64nvme(b"abc"),
            &sha256_hex(b"abc"),
            "\"e\"",
            1000,
            "kms-1",
        );
        gc_oracle.check_gc_deletion(1, "att-live");
        assert!(
            gc_oracle
                .violations()
                .iter()
                .any(|v| v.invariant == "gc_never_deletes_live_or_leased")
        );
    }
}
