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
//!   cluster (zonal quorum `RXWL` WAL + `RXSN` snapshot log, quorum-verified
//!   crash recovery, GF(2^8) Reed-Solomon erasure-coded segment shards over real
//!   [`SimDiskIo`] drives shared with [`SimCluster`], cancel-safe sorted
//!   dual-key locks and `pending_txs` RAII guards, monotonic revocation epochs,
//!   AZ-scoped pool bindings, fleet capability gates, read leases, and
//!   generation-bound GC).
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
use rustfs_dst_runtime::disk::{CrashSemantics, DiskIo, SimDiskIo};
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde::{Deserialize, Serialize};
use serde_json::json;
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

/// Default S3 Express session TTL (5 minutes = 300,000 ms).
pub const EXPRESS_SESSION_TTL_MS: i64 = 300_000;

/// Inline storage threshold used to exercise inline -> immutable-segment promotion.
pub const EXPRESS_INLINE_THRESHOLD_BYTES: usize = 512;

/// Cumulative part/append segment limit enforced by AWS S3 Express (`TooManyParts`).
pub const MAX_EXPRESS_PARTS: usize = 10_000;

/// Single-write payload limit enforced by AWS S3 Express (`EntityTooLarge`, 5 GiB).
pub const MAX_SINGLE_WRITE_BYTES: u64 = 5 * 1024 * 1024 * 1024;

/// Number of key-range shards in the per-bucket zonal name index.
pub const NAME_INDEX_SHARDS: usize = 4;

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

/// Zonal Raft/quorum log command committed atomically across AZ voters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ZonalCommand {
    CreateBucket(BucketIncarnation),
    DeleteBucket {
        bucket_name: String,
        incarnation_id: u64,
    },
    AppendCommit {
        bucket_name: String,
        bucket_incarnation: u64,
        key: String,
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
    pub binary_version: u32,
    pub capabilities: u32,
    pub cap_announced_at_ms: i64,
    pub cap_expires_at_ms: i64,
    pub revocation_epoch: u64,
    pub signing_key_epoch: u64,
    pub persisted_min_read_version: u32,
    pub applied_log_index: u64,
    /// Monotonic high-water time observed by this node (guards against wall-clock rollback!).
    pub high_water_now_ms: i64,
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
        Self {
            node_id,
            pool_uuid,
            az,
            disks,
            online: true,
            partitioned: false,
            binary_version,
            capabilities,
            cap_announced_at_ms: now_ms,
            cap_expires_at_ms: now_ms + 600_000,
            revocation_epoch: 0,
            signing_key_epoch: 1,
            persisted_min_read_version: 1,
            applied_log_index: 0,
            high_water_now_ms: now_ms,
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
    /// Next bucket incarnation ID per bucket name.
    pub next_incarnation: BTreeMap<String, u64>,
    /// Sharded name index: `(bucket_incarnation, key) -> NameIndexEntry`.
    pub name_index: BTreeMap<(u64, String), NameIndexEntry>,
    /// Durable idempotency token ledger: `(bucket_incarnation, caller, token) -> IdempotencyRecord`.
    pub idempotency_ledger: BTreeMap<(u64, String, String), IdempotencyRecord>,
    /// Zonal Raft/quorum term and committed log entries.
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
    /// Cluster-wide monotonic revocation & signing-key epochs.
    pub cluster_revocation_epoch: u64,
    pub cluster_signing_key_epoch: u64,
    /// Fleet capability state.
    pub cluster_min_read_version: u32,
    pub write_activated: bool,
    pub activation_epoch: u64,
    /// Active read leases.
    pub read_leases: BTreeMap<u64, ReadLease>,
    /// Pending GC queue (deduplicated by `tx_id`).
    pub gc_queue: BTreeMap<String, GcReclaimEntry>,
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

    /// Construct a standalone cluster either pre-activated (`v2`) or mixed/pre-upgrade (`v1`).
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
    /// ensuring `scenarios::hash_trace(&outer, &trace)` hashes real Express WAL,
    /// `RXSN` snapshot, and Reed-Solomon EC shard durability state!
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
            next_incarnation: BTreeMap::new(),
            name_index: BTreeMap::new(),
            idempotency_ledger: BTreeMap::new(),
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
            cluster_min_read_version: if pre_activated { 2 } else { 1 },
            write_activated: pre_activated,
            activation_epoch: if pre_activated { 1 } else { 0 },
            read_leases: BTreeMap::new(),
            gc_queue: BTreeMap::new(),
            stored_attempts: BTreeMap::new(),
            rpc_events: Vec::new(),
            rename_payload_bytes_moved: 0,
            trace_events: Vec::new(),
        };

        for node in &mut cluster.pools[0].nodes {
            node.revocation_epoch = 1;
            node.persisted_min_read_version = cluster.cluster_min_read_version;
        }
        cluster.trace_events.push(format!(
            "init:topo={}:pre_act={pre_activated}",
            topology.name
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

    fn current_node_now_ms(&mut self, pool_uuid: &PoolUuid, node_id: &str) -> i64 {
        let node_clock = self.clock.for_node(node_id);
        let wall_ms = node_clock.now_unix_ms();
        let mono_ms = SimClock::DEFAULT_EPOCH_MS
            .saturating_add(i64::try_from(node_clock.now_instant().as_millis()).unwrap_or(0));
        if let Some(node) = self.find_node_mut(pool_uuid, node_id) {
            let effective = wall_ms.max(mono_ms).max(node.high_water_now_ms);
            node.high_water_now_ms = effective;
            effective
        } else {
            wall_ms.max(mono_ms)
        }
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

    /// Replicate and durably persist an `RXWL` zonal WAL record across AZ voter pools,
    /// requiring BOTH `>= lock_quorum()` voter nodes AND `>= write_quorum` voter disks!
    async fn commit_zonal_log(&mut self, az: &str, cmd: ZonalCommand) -> Result<u64, ExpressError> {
        tokio::task::yield_now().await;
        let next_index = (self.commit_log.len() as u64) + 1;
        let term = self.raft_term;
        let encoded_cmd = serde_json::to_vec(&cmd).expect("serialize ZonalCommand");
        let frame = encode_framed_record(next_index, term, &encoded_cmd);

        let mut any_pool_met_quorum = false;
        let mut best_disk_acks = 0usize;
        let mut req_disks = self.topology.write_quorum;

        for pool in &mut self.pools {
            if pool.az != az || pool.decommissioned {
                continue;
            }
            let pool_node_req = pool.topology.lock_quorum();
            let pool_disk_req = pool.topology.write_quorum;
            req_disks = pool_disk_req;

            let mut pool_node_acks = 0usize;
            let mut pool_disk_acks = 0usize;
            for node in &mut pool.nodes {
                if !node.online || node.partitioned {
                    continue;
                }
                if self.cluster_min_read_version > node.binary_version {
                    continue;
                }
                let mut node_acked = false;
                for disk in &node.disks {
                    if disk.is_offline() {
                        continue;
                    }
                    let mut existing = match disk.read_file("express/log/zonal_commit.wal").await {
                        Ok(raw) => {
                            let dec = decode_framed_stream(&raw);
                            let keep_bytes = dec
                                .records
                                .iter()
                                .take_while(|r| r.index < next_index)
                                .last()
                                .map(|r| r.start_offset + r.encoded_len)
                                .unwrap_or(0);
                            raw[..keep_bytes].to_vec()
                        }
                        Err(_) => Vec::new(),
                    };
                    existing.extend_from_slice(&frame);
                    if write_durable_atomic(
                        disk,
                        "express/log/zonal_commit.wal",
                        Bytes::from(existing),
                    )
                    .await
                    .is_ok()
                    {
                        node_acked = true;
                        pool_disk_acks += 1;
                    }
                }
                if node_acked {
                    node.applied_log_index = next_index;
                    pool_node_acks += 1;
                }
            }
            best_disk_acks = best_disk_acks.max(pool_disk_acks);
            if pool_node_acks >= pool_node_req && pool_disk_acks >= pool_disk_req {
                any_pool_met_quorum = true;
            }
        }

        if !any_pool_met_quorum {
            return Err(ExpressError::QuorumNotMet {
                healthy: best_disk_acks,
                required: req_disks,
            });
        }

        self.commit_log.push((next_index, term, cmd));
        self.trace_events.push(format!(
            "wal_commit:idx={next_index}:term={term}:disk_acks={best_disk_acks}"
        ));
        Ok(next_index)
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
        };
        let _ = self
            .commit_zonal_log(az, ZonalCommand::CreateBucket(inc.clone()))
            .await?;
        self.buckets.insert(bucket_name.to_string(), inc.clone());
        self.trace_events
            .push(format!("create_bucket:{bucket_name}:inc={inc_id}:az={az}"));
        Ok(inc)
    }

    /// Delete an empty directory bucket (marking its incarnation as Tombstone).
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
        if let Some(b) = self.buckets.get_mut(bucket_name) {
            b.state = BucketLifecycleState::Tombstone;
        }
        self.idempotency_ledger
            .retain(|(inc, _, _), _| *inc != bucket.incarnation_id);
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

    /// Publish a revocation epoch update (optionally rotating signing key).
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
        let effective_epoch = self.cluster_revocation_epoch.max(proposed_epoch);
        let next_key_epoch = if rotate_signing_key {
            self.cluster_signing_key_epoch + 1
        } else {
            self.cluster_signing_key_epoch
        };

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

        let _ = self
            .commit_zonal_log(
                &az,
                ZonalCommand::UpdateAuthEpoch {
                    revocation_epoch: effective_epoch,
                    signing_key_epoch: next_key_epoch,
                },
            )
            .await?;

        self.cluster_revocation_epoch = effective_epoch;
        self.cluster_signing_key_epoch = next_key_epoch;

        let payload = serde_json::to_vec(&(effective_epoch, next_key_epoch)).unwrap();
        for pool in &mut self.pools {
            for node in &mut pool.nodes {
                if !node.online || node.partitioned {
                    continue;
                }
                node.revocation_epoch = node.revocation_epoch.max(effective_epoch);
                node.signing_key_epoch = node.signing_key_epoch.max(next_key_epoch);
                if let Some(disk) = node.disks.iter().find(|d| !d.is_offline()) {
                    let _ = write_durable_atomic(
                        disk,
                        "express/sys/auth_epoch.bin",
                        Bytes::from(payload.clone()),
                    )
                    .await;
                }
            }
        }
        self.trace_events.push(format!(
            "auth_epoch_published:ep={effective_epoch}:key_ep={next_key_epoch}"
        ));
        Ok(effective_epoch)
    }

    /// Deliver a potentially out-of-order policy/epoch update to a single node.
    pub fn deliver_policy_epoch_to_node(
        &mut self,
        pool_uuid: &PoolUuid,
        node_id: &str,
        delivered_epoch: u64,
    ) -> u64 {
        if let Some(node) = self.find_node_mut(pool_uuid, node_id) {
            node.revocation_epoch = node.revocation_epoch.max(delivered_epoch);
            return node.revocation_epoch;
        }
        0
    }

    /// Validate a session on a specific node (checking freshness, incarnation,
    /// strict expiry `now < expires_at`, revocation epoch, signing key, and mode).
    pub fn validate_session(
        &mut self,
        pool_uuid: &PoolUuid,
        node_id: &str,
        cred: &SessionCredential,
        requires_write: bool,
    ) -> Result<(), ExpressError> {
        let now_ms = self.current_node_now_ms(pool_uuid, node_id);
        let node = self
            .find_node(pool_uuid, node_id)
            .ok_or_else(|| ExpressError::NotFound(node_id.to_string()))?;
        if !node.online || node.partitioned {
            return Err(ExpressError::AuthPolicyStaleFailClosed(format!(
                "node {node_id} cannot prove policy freshness"
            )));
        }
        if node.revocation_epoch < self.cluster_revocation_epoch {
            return Err(ExpressError::AuthPolicyStaleFailClosed(format!(
                "node {node_id} epoch {} behind cluster {}",
                node.revocation_epoch, self.cluster_revocation_epoch
            )));
        }
        let bucket = self
            .buckets
            .get(&cred.bucket_name)
            .filter(|b| b.state == BucketLifecycleState::Active)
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
        if cred.issued_revocation_epoch < node.revocation_epoch
            || cred.signing_key_epoch < node.signing_key_epoch
        {
            return Err(ExpressError::AuthRevoked(format!(
                "cred (ep={}, key={}) < node (ep={}, key={})",
                cred.issued_revocation_epoch,
                cred.signing_key_epoch,
                node.revocation_epoch,
                node.signing_key_epoch
            )));
        }
        if requires_write && cred.mode == SessionMode::ReadOnly {
            return Err(ExpressError::AuthReadOnlyDenied(cred.session_id.clone()));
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
    /// streaming `AppendObject` (`write_offset: Some(n)`) using real GF(2^8)
    /// Reed-Solomon erasure coding across pool drives, cancel-safe locks &
    /// `PendingTxGuard`, `10,000`-part and `5 GiB` limits, and incremental CRC-64/NVME.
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

        if !self.write_activated || self.cluster_min_read_version < 2 {
            return Err(ExpressError::CapabilityNotReady(format!(
                "write_activated={}, min_read_version={}",
                self.write_activated, self.cluster_min_read_version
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

        let tx_id = format!("put-{node_id}-{}", self.rng.next_u64());
        let _tx_guard = PendingTxGuard::enter(Arc::clone(&self.pending_txs), tx_id.clone());
        let _lock_guard = self
            .acquire_zonal_locks(bucket.incarnation_id, &tx_id, &[key])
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
                // Overwrite PutObject: always allocates a brand-new ObjectId.
                let obj_id = ObjectId(format!("obj-{}", self.rng.gen_uuid_v4()));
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
                // Create-only AppendObject at offset=0: MUST fail if key already exists!
                if let Some(entry) = existing.as_ref() {
                    return Err(ExpressError::InvalidWriteOffset {
                        expected: entry.manifest.logical_length,
                        got: 0,
                    });
                }
                let obj_id = ObjectId(format!("obj-{}", self.rng.gen_uuid_v4()));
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

        let attempt_id = format!("att-{}", self.rng.gen_uuid_v4());
        let nonce = format!("nonce-{}", self.rng.gen_uuid_v4());
        if let Some(o) = oracle.as_deref_mut() {
            o.record_encryption_nonce(&attempt_id, &nonce);
        }
        let seg_id = (segments.len() as u64) + 1;
        let physical_key = format!(
            ".__express/{}/{}/seg-{}-{}",
            bucket.incarnation_id, object_id.0, seg_id, attempt_id
        );
        let crash_key = format!("{bucket_name}/{key}");

        // Reed-Solomon encode `delta` into `data_shards + parity_shards` distinct shards!
        let encoded_shards = rs_encode(delta, data_shards, parity_shards)
            .map_err(|e| ExpressError::CorruptedPayload(e.to_string()))?;
        let shard_hashes: Vec<String> = encoded_shards
            .iter()
            .map(|s| s.sha256_hex.clone())
            .collect();

        tokio::task::yield_now().await;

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
                        let _ = disk
                            .write_file(&physical_key, Bytes::copy_from_slice(&shard.bytes))
                            .await;
                        self.stored_attempts.insert(
                            (bucket.incarnation_id, attempt_id.clone()),
                            (target_pool_uuid.clone(), physical_key.clone()),
                        );
                        self.gc_queue.insert(
                            format!("gc-abort-{attempt_id}"),
                            GcReclaimEntry {
                                tx_id: format!("gc-abort-{attempt_id}"),
                                bucket_incarnation: bucket.incarnation_id,
                                object_id: object_id.clone(),
                                content_generation: next_gen,
                                attempt_id: attempt_id.clone(),
                                physical_key: physical_key.clone(),
                                pool_uuid: target_pool_uuid.clone(),
                                enqueued_at_ms: self.clock.now_unix_ms(),
                            },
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

        self.stored_attempts.insert(
            (bucket.incarnation_id, attempt_id.clone()),
            (target_pool_uuid.clone(), physical_key.clone()),
        );
        // Register a cancel-safe staged GC intent BEFORE any subsequent `.await`
        // yield boundary so dropping this future mid-flight never leaks orphan shards!
        let staged_gc_key = format!("gc-staged-{attempt_id}");
        self.gc_queue.insert(
            staged_gc_key.clone(),
            GcReclaimEntry {
                tx_id: staged_gc_key.clone(),
                bucket_incarnation: bucket.incarnation_id,
                object_id: object_id.clone(),
                content_generation: next_gen,
                attempt_id: attempt_id.clone(),
                physical_key: physical_key.clone(),
                pool_uuid: target_pool_uuid.clone(),
                enqueued_at_ms: self.clock.now_unix_ms(),
            },
        );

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
            format_version: 2,
        };

        // Persist RXSN-framed manifest proof onto online pool drives.
        let meta_path = format!(
            "express/meta/{}/{}-g{}.bin",
            bucket.incarnation_id, object_id.0, next_gen
        );
        let meta_bytes = serde_json::to_vec(&manifest).expect("serialize manifest");
        let meta_snap = encode_snapshot_record(&ZonalSnapshotRecord {
            last_included_term: self.raft_term,
            last_included_index: next_gen,
            state_bytes: meta_bytes,
        });
        if let Some(pool) = self.find_pool(&target_pool_uuid) {
            for node in &pool.nodes {
                if !node.online || node.partitioned {
                    continue;
                }
                if let Some(disk) = node.disks.iter().find(|d| !d.is_offline()) {
                    let _ = write_durable_atomic(disk, &meta_path, Bytes::from(meta_snap.clone()))
                        .await;
                }
            }
        }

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

        let log_index = self
            .commit_zonal_log(
                &bucket.az,
                ZonalCommand::AppendCommit {
                    bucket_name: bucket_name.to_string(),
                    bucket_incarnation: bucket.incarnation_id,
                    key: key.to_string(),
                    manifest: manifest.clone(),
                    attempt_id: attempt_id.clone(),
                    write_offset,
                    replaced_attempts: replaced_attempts.clone(),
                },
            )
            .await?;

        let name_rev = self.next_name_revision;
        self.next_name_revision += 1;
        let shard_id = key_name_shard(key);
        self.name_index.insert(
            (bucket.incarnation_id, key.to_string()),
            NameIndexEntry {
                key: key.to_string(),
                shard_id,
                name_revision: name_rev,
                manifest: manifest.clone(),
            },
        );
        self.gc_queue.remove(&staged_gc_key);
        for gc in replaced_attempts {
            self.gc_queue.entry(gc.tx_id.clone()).or_insert(gc);
        }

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

        // Notify independent oracle immediately at the atomic commit linearization point
        // (before secondary shard snapshot persistence) so post-commit cancellation stays linearizable!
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

    /// Execute atomic S3 Express `RenameObject(src -> dst)` with:
    /// - Trailing-`/` key rejection
    /// - `ClientToken` visible ASCII `33..=126` (`1..=64`) validation
    /// - All 8 conditional headers (source & destination)
    /// - Cancel-safe sorted dual-key locks AND RAII [`PendingTxGuard`]
    /// - Idempotency token ledger, zero payload movement, and all 5 rename crash points.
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
        if !self.write_activated || self.cluster_min_read_version < 2 {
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

        // Cancel-safe RAII transaction guard — clears `tx_id` even on future drop!
        let _tx_guard = PendingTxGuard::enter(Arc::clone(&self.pending_txs), tx_id.clone());

        // 2. Acquire sorted dual locks (cancel-safe RAII guard).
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

        // 3. Evaluate all 8 conditional headers at the same consistent read point.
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

        // Yield at prepare stage (cancellation boundary).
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

        // Self-rename guard: never enqueue own unique reference into GC!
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
        self.next_name_revision += 1;
        let outcome = RenameDecisionOutcome::Committed {
            src_object_id: src_entry.manifest.object_id.clone(),
            replaced_object_id: dst_entry.as_ref().map(|d| d.manifest.object_id.clone()),
            content_generation: src_entry.manifest.content_generation,
            dst_name_revision: dst_name_rev,
        };
        let planned_log_index = (self.commit_log.len() as u64) + 1;
        let idem_record = client_token.map(|t| IdempotencyRecord {
            client_token: t.to_string(),
            caller: session.principal.clone(),
            bucket_incarnation: bucket.incarnation_id,
            request_fingerprint: fingerprint.clone(),
            decision_log_index: planned_log_index,
            outcome: outcome.clone(),
        });

        // 4. Single atomic zonal log commit (index switch + idempotency + GC intent)!
        let log_index = self
            .commit_zonal_log(
                &bucket.az,
                ZonalCommand::RenameCommit {
                    tx_id: tx_id.clone(),
                    bucket_name: bucket_name.to_string(),
                    bucket_incarnation: bucket.incarnation_id,
                    src_key: src_key.to_string(),
                    dst_key: dst_key.to_string(),
                    moved_manifest: src_entry.manifest.clone(),
                    replaced_target_gc: replaced_target_gc.clone(),
                    idempotency: idem_record.clone(),
                },
            )
            .await?;

        let src_shard = key_name_shard(src_key);
        let dst_shard = key_name_shard(dst_key);
        if src_key != dst_key {
            self.name_index
                .remove(&(bucket.incarnation_id, src_key.to_string()));
        }
        self.name_index.insert(
            (bucket.incarnation_id, dst_key.to_string()),
            NameIndexEntry {
                key: dst_key.to_string(),
                shard_id: dst_shard,
                name_revision: dst_name_rev,
                manifest: src_entry.manifest.clone(),
            },
        );
        if let Some(mut rec) = idem_record {
            rec.decision_log_index = log_index;
            self.idempotency_ledger.insert(
                (
                    bucket.incarnation_id,
                    rec.caller.clone(),
                    rec.client_token.clone(),
                ),
                rec,
            );
        }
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
            for gc in replaced_target_gc {
                self.gc_queue.entry(gc.tx_id.clone()).or_insert(gc);
            }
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

        for gc in replaced_target_gc {
            self.gc_queue.entry(gc.tx_id.clone()).or_insert(gc);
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

    /// Linearizable `GetObject` through read barrier + cache revision verification.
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

    /// Delete a single object and enqueue its physical segments for ref-counted GC.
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
                    gc_entries: gc_entries.clone(),
                },
            )
            .await?;
        self.name_index
            .remove(&(bucket.incarnation_id, key.to_string()));
        self.persist_name_shard(&bucket.az, key_name_shard(key), log_index)
            .await;
        for gc in gc_entries {
            self.gc_queue.entry(gc.tx_id.clone()).or_insert(gc);
        }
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

    /// Run ref-counted, generation-bound GC. Deletes ONLY unreferenced attempts,
    /// protecting every live manifest segment and active read lease!
    pub async fn run_gc(
        &mut self,
        only_incarnation: Option<u64>,
        mut oracle: Option<&mut ExpressReferenceOracle>,
    ) -> (usize, usize) {
        tokio::task::yield_now().await;
        let protected = self.protected_attempts();
        let keys: Vec<String> = self.gc_queue.keys().cloned().collect();
        let mut reclaimed = 0usize;
        let mut deferred = 0usize;

        for tx_id in keys {
            let Some(entry) = self.gc_queue.get(&tx_id).cloned() else {
                continue;
            };
            if let Some(want_inc) = only_incarnation
                && entry.bucket_incarnation != want_inc
            {
                continue;
            }
            if protected.contains(&(entry.bucket_incarnation, entry.attempt_id.clone())) {
                deferred += 1;
                continue;
            }
            if let Some(pool) = self.find_pool(&entry.pool_uuid) {
                for node in &pool.nodes {
                    if !node.online {
                        continue;
                    }
                    for disk in &node.disks {
                        if !disk.is_offline() {
                            let _ = disk.remove_file(&entry.physical_key).await;
                        }
                    }
                }
            }
            self.stored_attempts
                .remove(&(entry.bucket_incarnation, entry.attempt_id.clone()));
            self.gc_queue.remove(&tx_id);
            if let Some(o) = oracle.as_deref_mut() {
                o.check_gc_deletion(entry.bucket_incarnation, &entry.attempt_id);
            }
            reclaimed += 1;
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

            // Reconstruct segment via RS from surviving verified shards, then re-encode
            // and write back ONLY missing or bitrot-corrupted shards!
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
        let mut nodes: Vec<ExpressNode> = self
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

        // Joint-consensus catch-up: replicate full committed `RXWL` WAL to joining same-AZ pool.
        if az == "az-a" && !self.commit_log.is_empty() {
            let mut snapshot_wal = Vec::new();
            for (idx, term, cmd) in &self.commit_log {
                let encoded = serde_json::to_vec(cmd).expect("serialize ZonalCommand");
                snapshot_wal.extend_from_slice(&encode_framed_record(*idx, *term, &encoded));
            }
            let wal_bytes = Bytes::from(snapshot_wal);
            for node in &mut nodes {
                for disk in &node.disks {
                    let _ = write_durable_atomic(
                        disk,
                        "express/log/zonal_commit.wal",
                        wal_bytes.clone(),
                    )
                    .await;
                }
                node.applied_log_index = self.commit_log.len() as u64;
            }
        }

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
        self.topology_epoch += 1;
        self.lock_epoch += 1;

        if let Some(o) = oracle {
            o.register_pool_az(pool_uuid.clone(), az);
        }

        let bucket_names: Vec<String> = self.buckets.keys().cloned().collect();
        for bname in bucket_names {
            if let Some(b) = self.buckets.get_mut(&bname)
                && b.state == BucketLifecycleState::Active
                && b.az == az
            {
                b.allowed_pools.insert(pool_uuid.clone());
                b.binding_epoch = self.topology_epoch;
            }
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
            self.topology_epoch += 1;
            self.lock_epoch += 1;
            let order: Vec<&str> = self.pools.iter().map(|p| p.az.as_str()).collect();
            self.trace_events.push(format!(
                "renumber_pools:order={order:?}:top_ep={}",
                self.topology_epoch
            ));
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

                // Reconstruct segment from RS shards on source pool.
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
                self.name_index.insert(map_key, entry);
                if interrupt_after_first {
                    self.trace_events.push(format!(
                        "decommission_interrupted:{}:migrated={migrated}",
                        source_pool_uuid.0
                    ));
                    return Ok(migrated);
                }
            }
        }

        if let Some(p) = self.find_pool_mut(source_pool_uuid) {
            p.decommissioning = false;
            p.decommissioned = true;
        }
        for b in self.buckets.values_mut() {
            if b.az == src_az {
                b.allowed_pools.remove(source_pool_uuid);
                if &b.primary_pool == source_pool_uuid {
                    b.primary_pool = dst_pool_uuid.clone();
                }
                b.binding_epoch = self.topology_epoch;
            }
        }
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
        if let Some(node) = self.find_node_mut(pool_uuid, node_id) {
            node.binary_version = binary_version;
            node.capabilities = capabilities;
            node.cap_announced_at_ms = now_ms;
            node.cap_expires_at_ms = now_ms + ttl_ms;
        }
    }

    pub fn all_nodes_have_unexpired_read_v1(&self) -> bool {
        let now_ms = self.clock.now_unix_ms();
        self.pools.iter().all(|p| {
            p.nodes.iter().all(|n| {
                n.online
                    && !n.partitioned
                    && (n.capabilities & CAP_EXPRESS_READ_V1) != 0
                    && now_ms < n.cap_expires_at_ms
            })
        })
    }

    pub async fn activate_express_write(
        &mut self,
        oracle: Option<&mut ExpressReferenceOracle>,
    ) -> Result<(), ExpressError> {
        let all_read = self.all_nodes_have_unexpired_read_v1();
        if !all_read {
            if let Some(o) = oracle {
                o.check_capability_transition(false, self.cluster_min_read_version, false);
            }
            return Err(ExpressError::CapabilityNotReady(
                "not all nodes hold unexpired CAP_EXPRESS_READ_V1".to_string(),
            ));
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

        let cap_bytes = serde_json::to_vec(&(2u32, next_act)).unwrap();
        for pool in &mut self.pools {
            for node in &mut pool.nodes {
                node.persisted_min_read_version = 2;
                if let Some(disk) = node.disks.iter().find(|d| !d.is_offline()) {
                    let _ = write_durable_atomic(
                        disk,
                        "express/sys/capability.bin",
                        Bytes::from(cap_bytes.clone()),
                    )
                    .await;
                }
            }
        }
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

        self.trace_events
            .push(format!("capability_activated:min_read=2:ep={next_act}"));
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
        if self.cluster_min_read_version >= 2 {
            return Err(ExpressError::OldNodeBlocked {
                node_version: 1,
                min_read_version: self.cluster_min_read_version,
            });
        }
        self.write_activated = false;
        self.trace_events.push("rollback_to_v1:allowed".to_string());
        Ok(())
    }

    /// Crash all disks & volatile node state, reboot, and perform **strict
    /// quorum-verified WAL recovery**:
    ///
    /// Log index `L` is replayed ONLY if `>= write_quorum` voter disks AND
    /// `>= lock_quorum()` voter nodes in an active AZ pool hold valid,
    /// CRC32C-verified, matching `(term, index, payload_sha256)` records
    /// contiguously through `L`. Any single-disk or `< write_quorum` uncommitted
    /// tail is DISCARDED and scrubbed back to the committed prefix!
    pub async fn crash_and_recover(
        &mut self,
        crash_during_recovery: bool,
    ) -> Result<usize, ExpressError> {
        // 1. Power-loss reboot on every disk and wipe volatile locks/caches/pending txs.
        for pool in &mut self.pools {
            for node in &mut pool.nodes {
                for disk in &node.disks {
                    disk.crash_and_reboot();
                }
                node.read_cache.clear();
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

        // 2. Quorum-verified recovery across all active AZ-A voter pools!
        //    NEVER pick whichever single disk has the longest record list!
        let mut quorum_records: Vec<FramedRecord> = Vec::new();
        for pool in &self.pools {
            if pool.az != "az-a" || pool.decommissioned {
                continue;
            }
            let disk_quorum = pool.topology.write_quorum;
            let node_quorum = pool.topology.lock_quorum();

            // Collect decoded valid RXWL prefixes per `(node_idx, disk_idx)`.
            let mut per_disk_logs: Vec<(usize, Vec<FramedRecord>)> = Vec::new();
            for (n_idx, node) in pool.nodes.iter().enumerate() {
                if !node.online {
                    continue;
                }
                for disk in &node.disks {
                    if disk.is_offline() {
                        continue;
                    }
                    let recs = match disk.read_file("express/log/zonal_commit.wal").await {
                        Ok(raw) => decode_framed_stream(&raw).records,
                        Err(_) => Vec::new(),
                    };
                    per_disk_logs.push((n_idx, recs));
                }
            }

            let mut pool_committed: Vec<FramedRecord> = Vec::new();
            let mut pos = 0usize;
            loop {
                let expected_index = (pos as u64) + 1;
                // Group matching candidates at `pos` by `(term, payload_sha256)`.
                let mut tally: BTreeMap<(u64, String), (usize, BTreeSet<usize>, FramedRecord)> =
                    BTreeMap::new();
                for (n_idx, log) in &per_disk_logs {
                    if let Some(rec) = log.get(pos)
                        && rec.index == expected_index
                    {
                        let key = (rec.term, rec.payload_sha256.clone());
                        let entry = tally
                            .entry(key)
                            .or_insert_with(|| (0, BTreeSet::new(), rec.clone()));
                        entry.0 += 1;
                        entry.1.insert(*n_idx);
                    }
                }
                let best_quorum_rec = tally
                    .into_values()
                    .filter(|(disk_cnt, nodes, _)| {
                        *disk_cnt >= disk_quorum && nodes.len() >= node_quorum
                    })
                    .max_by_key(|(disk_cnt, _, rec)| (*disk_cnt, rec.term))
                    .map(|(_, _, rec)| rec);

                match best_quorum_rec {
                    Some(rec) => {
                        pool_committed.push(rec);
                        pos += 1;
                    }
                    None => break,
                }
            }

            if pool_committed.len() > quorum_records.len() {
                quorum_records = pool_committed;
            }
        }

        // Scrub/align all online AZ-A voter disks to the exact quorum-verified prefix
        // so any uncommitted `< write_quorum` tail is permanently discarded!
        let mut scrubbed_wal = Vec::new();
        for rec in &quorum_records {
            scrubbed_wal.extend_from_slice(&encode_framed_record(
                rec.index,
                rec.term,
                &rec.payload,
            ));
        }
        let scrubbed_bytes = Bytes::from(scrubbed_wal);
        for pool in &self.pools {
            if pool.az != "az-a" || pool.decommissioned {
                continue;
            }
            for node in &pool.nodes {
                if !node.online {
                    continue;
                }
                for disk in &node.disks {
                    if !disk.is_offline() {
                        let _ = write_durable_atomic(
                            disk,
                            "express/log/zonal_commit.wal",
                            scrubbed_bytes.clone(),
                        )
                        .await;
                    }
                }
            }
        }

        // Optional crash-during-recovery: reboot a second time mid-replay!
        if crash_during_recovery {
            for pool in &mut self.pools {
                for node in &mut pool.nodes {
                    for disk in &node.disks {
                        disk.crash_and_reboot();
                    }
                    node.read_cache.clear();
                }
            }
            self.raft_term += 1;
            self.trace_events
                .push("crash_during_recovery:rebooted_mid_replay".to_string());
        }

        // 3. Reconstruct authoritative in-memory state purely from quorum-verified log.
        self.name_index.clear();
        self.idempotency_ledger.clear();
        let mut replayed = 0usize;
        let mut rebuilt_log = Vec::new();
        let mut persisted_min_read = 1u32;
        let mut persisted_auth_ep = 1u64;
        let mut persisted_key_ep = 1u64;

        for rec in &quorum_records {
            let cmd: ZonalCommand = serde_json::from_slice(&rec.payload)
                .map_err(|e| ExpressError::CorruptedPayload(e.to_string()))?;
            match &cmd {
                ZonalCommand::CreateBucket(b) => {
                    self.buckets.insert(b.bucket_name.clone(), b.clone());
                }
                ZonalCommand::DeleteBucket {
                    bucket_name,
                    incarnation_id,
                } => {
                    if let Some(b) = self.buckets.get_mut(bucket_name)
                        && b.incarnation_id == *incarnation_id
                    {
                        b.state = BucketLifecycleState::Tombstone;
                    }
                }
                ZonalCommand::AppendCommit {
                    bucket_incarnation,
                    key,
                    manifest,
                    replaced_attempts,
                    ..
                } => {
                    let rev = self.next_name_revision;
                    self.next_name_revision += 1;
                    self.name_index.insert(
                        (*bucket_incarnation, key.clone()),
                        NameIndexEntry {
                            key: key.clone(),
                            shard_id: key_name_shard(key),
                            name_revision: rev,
                            manifest: manifest.clone(),
                        },
                    );
                    for gc in replaced_attempts {
                        self.gc_queue
                            .entry(gc.tx_id.clone())
                            .or_insert_with(|| gc.clone());
                    }
                }
                ZonalCommand::RenameCommit {
                    bucket_incarnation,
                    src_key,
                    dst_key,
                    moved_manifest,
                    replaced_target_gc,
                    idempotency,
                    ..
                } => {
                    if src_key != dst_key {
                        self.name_index
                            .remove(&(*bucket_incarnation, src_key.clone()));
                    }
                    let rev = self.next_name_revision;
                    self.next_name_revision += 1;
                    self.name_index.insert(
                        (*bucket_incarnation, dst_key.clone()),
                        NameIndexEntry {
                            key: dst_key.clone(),
                            shard_id: key_name_shard(dst_key),
                            name_revision: rev,
                            manifest: moved_manifest.clone(),
                        },
                    );
                    if let Some(idem) = idempotency {
                        let mut fixed = idem.clone();
                        fixed.decision_log_index = rec.index;
                        self.idempotency_ledger.insert(
                            (
                                *bucket_incarnation,
                                fixed.caller.clone(),
                                fixed.client_token.clone(),
                            ),
                            fixed,
                        );
                    }
                    for gc in replaced_target_gc {
                        self.gc_queue
                            .entry(gc.tx_id.clone())
                            .or_insert_with(|| gc.clone());
                    }
                }
                ZonalCommand::DeleteObject {
                    bucket_incarnation,
                    key,
                    gc_entries,
                    ..
                } => {
                    self.name_index.remove(&(*bucket_incarnation, key.clone()));
                    for gc in gc_entries {
                        self.gc_queue
                            .entry(gc.tx_id.clone())
                            .or_insert_with(|| gc.clone());
                    }
                }
                ZonalCommand::UpdateAuthEpoch {
                    revocation_epoch,
                    signing_key_epoch,
                } => {
                    persisted_auth_ep = persisted_auth_ep.max(*revocation_epoch);
                    persisted_key_ep = persisted_key_ep.max(*signing_key_epoch);
                }
                ZonalCommand::UpdateZoneBinding {
                    bucket_name,
                    incarnation_id,
                    primary_pool,
                    allowed_pools,
                    binding_epoch,
                    ..
                } => {
                    if let Some(b) = self.buckets.get_mut(bucket_name)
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
                    if let Some(entry) =
                        self.name_index.get_mut(&(*bucket_incarnation, key.clone()))
                    {
                        entry.manifest = manifest.clone();
                    }
                }
                ZonalCommand::PersistMinReadVersion {
                    min_read_version,
                    activation_epoch,
                } => {
                    persisted_min_read = persisted_min_read.max(*min_read_version);
                    self.activation_epoch = self.activation_epoch.max(*activation_epoch);
                }
            }
            rebuilt_log.push((rec.index, rec.term, cmd));
            replayed += 1;
        }

        self.cluster_min_read_version = persisted_min_read;
        if self.cluster_min_read_version >= 2 {
            self.write_activated = true;
        } else {
            let any_durable_v2 = self
                .pools
                .iter()
                .flat_map(|p| p.nodes.iter())
                .any(|n| n.persisted_min_read_version >= 2);
            if any_durable_v2 {
                self.cluster_min_read_version = 2;
                self.write_activated = true;
            }
        }
        self.cluster_revocation_epoch = self.cluster_revocation_epoch.max(persisted_auth_ep);
        self.cluster_signing_key_epoch = self.cluster_signing_key_epoch.max(persisted_key_ep);

        for pool in &mut self.pools {
            for node in &mut pool.nodes {
                if node.online && !node.partitioned {
                    node.revocation_epoch =
                        node.revocation_epoch.max(self.cluster_revocation_epoch);
                    node.signing_key_epoch =
                        node.signing_key_epoch.max(self.cluster_signing_key_epoch);
                    node.applied_log_index = replayed as u64;
                }
            }
        }
        self.commit_log = rebuilt_log;
        self.trace_events.push(format!(
            "recover:replayed={replayed}:term={}:min_read={}",
            self.raft_term, self.cluster_min_read_version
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
    async fn crash_recovery_discards_sub_quorum_single_disk_and_minority_wal_entries() {
        for topo in [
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
            let committed_len = cluster.commit_log.len();
            let next_idx = (committed_len as u64) + 1;

            // Craft a valid-CRC uncommitted WAL record for phantom key "uncommitted-phantom"
            // and write it onto ONLY 1 disk (and then `write_quorum - 1` disks!).
            let phantom_manifest = ObjectManifest {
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
                format_version: 2,
            };
            let phantom_cmd = ZonalCommand::AppendCommit {
                bucket_name: "quorum-dir--aza--x-s3".into(),
                bucket_incarnation: bkt.incarnation_id,
                key: "uncommitted-phantom".into(),
                manifest: phantom_manifest,
                attempt_id: "att-phantom".into(),
                write_offset: Some(0),
                replaced_attempts: Vec::new(),
            };
            let phantom_frame = encode_framed_record(
                next_idx,
                cluster.raft_term,
                &serde_json::to_vec(&phantom_cmd).unwrap(),
            );

            // Case A: 1 single disk holds the uncommitted entry (< write_quorum).
            let single_disk = &cluster.pools[0].nodes[0].disks[0];
            let mut raw = single_disk
                .read_file("express/log/zonal_commit.wal")
                .await
                .unwrap()
                .to_vec();
            raw.extend_from_slice(&phantom_frame);
            write_durable_atomic(
                single_disk,
                "express/log/zonal_commit.wal",
                Bytes::from(raw),
            )
            .await
            .unwrap();

            let replayed = cluster.crash_and_recover(false).await.unwrap();
            assert_eq!(
                replayed, committed_len,
                "{topo}: single-disk uncommitted WAL entry MUST be discarded on recovery"
            );
            assert!(
                !cluster
                    .name_index
                    .contains_key(&(bkt.incarnation_id, "uncommitted-phantom".into()))
            );

            // Case B: `write_quorum - 1` disks hold the uncommitted entry -> STILL discarded!
            let mut injected = 0usize;
            for node in &cluster.pools[0].nodes {
                for disk in &node.disks {
                    if injected >= spec.write_quorum - 1 {
                        break;
                    }
                    let mut raw = disk
                        .read_file("express/log/zonal_commit.wal")
                        .await
                        .unwrap()
                        .to_vec();
                    raw.extend_from_slice(&phantom_frame);
                    write_durable_atomic(disk, "express/log/zonal_commit.wal", Bytes::from(raw))
                        .await
                        .unwrap();
                    injected += 1;
                }
            }
            let replayed2 = cluster.crash_and_recover(false).await.unwrap();
            assert_eq!(
                replayed2, committed_len,
                "{topo}: write_quorum-1 uncommitted WAL entries MUST be discarded on recovery"
            );
            assert!(
                !cluster
                    .name_index
                    .contains_key(&(bkt.incarnation_id, "uncommitted-phantom".into()))
            );
        }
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
