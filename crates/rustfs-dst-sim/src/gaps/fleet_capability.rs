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

//! Deterministic simulation model for the Fleet Capability Protocol
//! (`rustfs/rustfs#9973`, `rustfs/rustfs#10050`, `rustfs/backlog#3444`):
//!
//! - [`ClusterCapabilityManifest`] schema v1 fail-closed decoding, provenance
//!   validation (`cluster_id`, [`BootstrapOrigin`], `converged_topology_fingerprint`,
//!   contiguous `1..=generation` [`CapabilityHistoryEntry`] with
//!   [`CapabilityActivationTrigger`], unknown-bit masks, phantom-watermark checks,
//!   `checked_add(1)` overflow checks, and `LocalReaderBelowFloor`), [`SimDiskIo`]
//!   crash-atomic write-temp -> fsync -> rename -> fsync_dir persistence across
//!   all drives in [`TopologySpec`], and [`TriStateOverride`] operator precedence.
//! - Fence-hardened lock-free [`FleetCapabilityRuntime`] seqlock enforcing
//!   monotonic manifest reloads with zero `(generation, activated_bits)` tearing.
//! - Observe-only authenticated RPC capability bitset exchange over [`SimNetwork`]:
//!   `#3201` `boot_epoch` HMAC verification prior to capability header inspection,
//!   strict lowercase hex (`0-9` / `a-f`), HMAC-authenticated topology binding
//!   (no plaintext topology pre-check), stale-epoch fencing (`resp.boot_epoch < prev`
//!   and `sent_boot_epoch != current_boot_epoch`), same-epoch reordering suppression,
//!   live multi-pool topology cutover invalidation, mutating `RenameData` RPC &
//!   msgpack capability isolation under `SimNetwork` partitions/drops/delays, and
//!   adversarial negative controls.

use crate::ecstore::fsync_dir_chain;
use crate::oracle::ConsistencyOracle;
use crate::topology::TopologySpec;
use async_trait::async_trait;
use bytes::Bytes;
use rustfs_dst_faults::probe::{AssertionKind, ProbeRegistry};
use rustfs_dst_runtime::clock::{Clock, SimClock};
use rustfs_dst_runtime::disk::{DiskError, DiskIo, SimDiskIo};
use rustfs_dst_runtime::network::{
    LinkFaultProfile, NetError, Network, RpcFrame, RpcHandler, SimNetwork,
};
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering, fence};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

/// Durable manifest path relative to drive root.
pub const CLUSTER_CAPABILITIES_PATH: &str = ".rustfs.sys/cluster-capabilities.json";
/// Expected schema version for `.rustfs.sys/cluster-capabilities.json`.
pub const MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Group A reader bit for A1 (`CAP_SHARD_INTEGRITY_READ_REPAIR_V1`).
pub const CAP_A1_READER: u64 = 1 << 0;
/// Group A persistent format writer bit for A1 (`CAP_SHARD_INTEGRITY_WRITE_V1`).
pub const CAP_A1_WRITER: u64 = 1 << 1;
/// Group A reader bit for A2 (`CAP_MULTIPART_SEGMENT_NONCE_READ_V1`).
pub const CAP_A2_READER: u64 = 1 << 2;
/// Group A persistent format writer bit for A2 (`CAP_MULTIPART_SEGMENT_NONCE_WRITE_V1`).
pub const CAP_A2_WRITER: u64 = 1 << 3;
/// Group A reader bit for A3 (`CAP_KMS_ENVELOPE_AAD_READ_V1`).
pub const CAP_A3_READER: u64 = 1 << 4;
/// Group A persistent format writer bit for A3 (`CAP_KMS_ENVELOPE_AAD_WRITE_V1`).
pub const CAP_A3_WRITER: u64 = 1 << 5;
/// Group A reader/signer bit for A4 (`CAP_RPC_BODY_DIGEST_SIGN_V1`).
pub const CAP_A4_READER: u64 = 1 << 6;
/// Reversible A4 transport-strictness bit (`CAP_RPC_BODY_DIGEST_STRICT_V1`).
pub const CAP_RPC_BODY_DIGEST_STRICT_V1: u64 = 1 << 7;
/// Group B fresh-cluster security posture bit B2 (`CAP_POLICY_DISABLE_LEGACY_NONCE_FALLBACK`).
pub const CAP_POLICY_DISABLE_LEGACY_NONCE_FALLBACK: u64 = 1 << 16;
/// Group B fresh-cluster security posture bit B3 (`CAP_POLICY_BUCKET_CONFIG_PARSE_STRICT`).
pub const CAP_POLICY_BUCKET_CONFIG_PARSE_STRICT: u64 = 1 << 17;
/// Group B reserved opt-in security posture bit B1 (`CAP_POLICY_KMS_ENFORCE_SSE_KEY_POLICY`).
pub const CAP_POLICY_KMS_ENFORCE_SSE_KEY_POLICY: u64 = 1 << 18;

/// Persistent format write mask pinned by `rustfs/rustfs#9973` (`42`).
pub const PERSISTENT_FORMAT_WRITE_MASK: u64 = CAP_A1_WRITER | CAP_A2_WRITER | CAP_A3_WRITER;
/// Required reader floor for all persistent format writer bits (`21`).
pub const REQUIRED_READER_FLOOR_MASK: u64 = CAP_A1_READER | CAP_A2_READER | CAP_A3_READER;
/// Locally supported Group A reader/signer mask (`85`).
pub const LOCAL_SUPPORTED_READER_MASK: u64 =
    CAP_A1_READER | CAP_A2_READER | CAP_A3_READER | CAP_A4_READER;
/// Fresh-cluster default activated bitmask (`196_778` / `0x300aa`).
pub const FRESH_DEFAULT_ACTIVATED_MASK: u64 = PERSISTENT_FORMAT_WRITE_MASK
    | CAP_RPC_BODY_DIGEST_STRICT_V1
    | CAP_POLICY_DISABLE_LEGACY_NONCE_FALLBACK
    | CAP_POLICY_BUCKET_CONFIG_PARSE_STRICT;
/// Mask of all schema-v1 bits valid inside `activated_bits` and `history.added_bits`.
pub const ACTIVATABLE_V1_MASK: u64 = PERSISTENT_FORMAT_WRITE_MASK
    | CAP_RPC_BODY_DIGEST_STRICT_V1
    | CAP_POLICY_DISABLE_LEGACY_NONCE_FALLBACK
    | CAP_POLICY_BUCKET_CONFIG_PARSE_STRICT
    | CAP_POLICY_KMS_ENFORCE_SSE_KEY_POLICY;
/// Mask of all defined schema-v1 capability bits.
pub const KNOWN_V1_MASK: u64 = LOCAL_SUPPORTED_READER_MASK | ACTIVATABLE_V1_MASK;

const HEADER_BOOT_EPOCH: &str = "x-rustfs-rpc-boot-epoch";
const HEADER_BOOT_EPOCH_PROOF: &str = "x-rustfs-rpc-boot-epoch-proof";
const HEADER_MSGPACK_CAPABILITY_REQ: &str = "x-rustfs-rpc-msgpack-manifest-capability-request";
const HEADER_MSGPACK_CAPABILITY: &str = "x-rustfs-rpc-msgpack-manifest-capability";
const HEADER_MSGPACK_CAPABILITY_PROOF: &str = "x-rustfs-rpc-msgpack-manifest-capability-proof";
const HEADER_CAPABILITY_BITSET: &str = "x-rustfs-rpc-capability-bitset";
const HEADER_CAPABILITY_BITSET_PROOF: &str = "x-rustfs-rpc-capability-bitset-proof";

const METHOD_CAPABILITY_PROBE_RPC: &str = "/node_service.NodeService/Ping";
const METHOD_RENAME_DATA_RPC: &str = "/node_service.NodeService/RenameData";

/// Required `Always` probes emitted by `fleet-capability-protocol`.
pub const FLEET_CAPABILITY_ALWAYS_PROBES: &[&str] = &[
    "fleet_cap.schema_v1_fail_closed_decode_and_provenance",
    "fleet_cap.topology_simdiskio_crash_atomic_persistence",
    "fleet_cap.cas_rejects_missing_historical_watermark_and_overflow",
    "fleet_cap.cas_rejects_deleted_truncated_rewritten_or_inconsistent_history",
    "fleet_cap.a4_reversible_and_tri_state_override_precedence",
    "fleet_cap.runtime_seqlock_monotonic_concurrent_reloads_zero_tear",
    "fleet_cap.rpc_supported_across_topology_peers",
    "fleet_cap.rpc_10x_omitted_verifies_authenticated_boot_epoch",
    "fleet_cap.rpc_rejected_lowercase_hex_hmac_topo_and_mutating_rpc_isolated",
    "fleet_cap.rpc_simnet_faults_cutover_reordering_and_stale_epoch_fenced",
    "fleet_cap.negative_controls_detect_protocol_mutants",
];

/// Required `Reachable` probes emitted by `fleet-capability-protocol`.
pub const FLEET_CAPABILITY_REACHABLE_PROBES: &[&str] = &[
    "fleet_cap.simnet_fault_recovery_and_rename_data_committed",
    "fleet_cap.stale_boot_epoch_and_pre_cutover_fenced",
];

const _: () = {
    assert!(PERSISTENT_FORMAT_WRITE_MASK == 42);
    assert!(REQUIRED_READER_FLOOR_MASK == 21);
    assert!(LOCAL_SUPPORTED_READER_MASK == 85);
    assert!(FRESH_DEFAULT_ACTIVATED_MASK == 196_778);
    assert!((CAP_RPC_BODY_DIGEST_STRICT_V1 & PERSISTENT_FORMAT_WRITE_MASK) == 0);
    assert!((CAP_POLICY_KMS_ENFORCE_SSE_KEY_POLICY & FRESH_DEFAULT_ACTIVATED_MASK) == 0);
    assert!((LOCAL_SUPPORTED_READER_MASK & ACTIVATABLE_V1_MASK) == 0);
    assert!(KNOWN_V1_MASK == (LOCAL_SUPPORTED_READER_MASK | ACTIVATABLE_V1_MASK));
};

/// Compute the required reader floor bits corresponding to any persistent format write bits.
pub const fn required_readers_for_writers(writer_bits: u64) -> u64 {
    (writer_bits & PERSISTENT_FORMAT_WRITE_MASK) >> 1
}

/// Provenance of how the cluster initialized its capability ledger (`#10050`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BootstrapOrigin {
    /// Formatted cleanly on `1.1.0+` under `PoolMetaBootstrapAuthority::Fresh`.
    Fresh,
    /// Upgraded from a pre-ledger release (`1.0.x` or legacy adoption).
    Upgraded,
}

/// Audit trigger recorded for each committed capability manifest generation (`#10050`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityActivationTrigger {
    FreshBootstrap,
    FleetConverged,
    ManualEnv,
    KillSwitch,
}

/// Errors produced by manifest decoding, validation, CAS transitions, overrides, or persistence.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ManifestError {
    #[error("unsupported manifest schema_version: {0}")]
    UnsupportedSchemaVersion(u64),
    #[error("failed to decode manifest fail-closed: {0}")]
    DecodeFailed(String),
    #[error("manifest cluster_id must not be empty")]
    EmptyClusterId,
    #[error("manifest converged_topology_fingerprint must not be empty")]
    EmptyTopologyFingerprint,
    #[error("manifest generation must be >= 1, found {0}")]
    InvalidGeneration(u64),
    #[error("manifest activated_bits 0x{0:x} contains unknown or non-activatable bits")]
    InvalidActivatedBits(u64),
    #[error("manifest ever_activated_format_bits 0x{0:x} contains non-persistent or unknown bits")]
    InvalidEverActivatedFormatBits(u64),
    #[error("activated persistent format bits missing from ever_activated_format_bits")]
    MissingFormatWatermark,
    #[error("manifest min_reader_floor_bits 0x{0:x} contains non-reader or unknown bits")]
    InvalidMinReaderFloorBits(u64),
    #[error("min_reader_floor_bits missing required reader floor for persistent format bits")]
    MissingReaderFloor,
    #[error("manifest history length {actual} does not match generation {expected}")]
    InvalidHistoryLength { expected: u64, actual: usize },
    #[error(
        "manifest history entry generation {entry_generation} does not match contiguous 1..={manifest_generation}"
    )]
    InvalidHistoryGeneration {
        entry_generation: u64,
        manifest_generation: u64,
    },
    #[error("manifest history entry added_bits 0x{0:x} contains unknown or non-activatable bits")]
    InvalidHistoryAddedBits(u64),
    #[error("manifest history entry topology_fingerprint must not be empty")]
    EmptyHistoryTopologyFingerprint,
    #[error("manifest history bootstrap entry violates bootstrap_origin provenance")]
    InvalidHistoryBootstrapEntry,
    #[error(
        "historical persistent-format additions missing from ever_activated_format_bits (r4812502933)"
    )]
    HistoricalFormatWatermarkMissing,
    #[error(
        "ever_activated_format_bits 0x{ever_activated_format_bits:x} contains phantom bits absent from history 0x{historical_format_bits:x}"
    )]
    EverActivatedFormatBitsNotInHistory {
        ever_activated_format_bits: u64,
        historical_format_bits: u64,
    },
    #[error(
        "activated_bits 0x{activated_bits:x} contains bits absent from history 0x{historical_added_bits:x}"
    )]
    ActivatedBitsNotInHistory {
        activated_bits: u64,
        historical_added_bits: u64,
    },
    #[error(
        "latest history entry added_bits 0x{latest_added_bits:x} are not active in activated_bits 0x{activated_bits:x}"
    )]
    LatestHistoryAddedBitsNotActive {
        latest_added_bits: u64,
        activated_bits: u64,
    },
    #[error("CAS transition cluster_id mismatch")]
    ClusterIdMismatch,
    #[error("CAS transition bootstrap_origin changed from {expected:?} to {actual:?}")]
    BootstrapOriginMismatch {
        expected: BootstrapOrigin,
        actual: BootstrapOrigin,
    },
    #[error("CAS generation must increment by exactly 1 (expected={expected}, actual={actual})")]
    GenerationNotMonotonic { expected: u64, actual: u64 },
    #[error("manifest generation overflow")]
    GenerationOverflow,
    #[error("persistent format watermark regressed across CAS transition")]
    WatermarkRegressed,
    #[error(
        "CAS transition ever_activated_format_bits mismatch (expected=0x{expected:x}, actual=0x{actual:x})"
    )]
    EverActivatedFormatBitsMismatch { expected: u64, actual: u64 },
    #[error("min_reader_floor_bits regressed across CAS transition")]
    MinReaderFloorRegressed,
    #[error("CAS transition deleted, truncated, or rewrote prior history (r4812502980)")]
    HistoryDeletedOrRewritten,
    #[error(
        "CAS transition history added_bits mismatch (expected=0x{expected:x}, actual=0x{actual:x})"
    )]
    HistoryAddedBitsMismatch { expected: u64, actual: u64 },
    #[error(
        "local supported reader bits 0x{local_reader_bits:x} below cluster min_reader_floor_bits 0x{min_reader_floor_bits:x}"
    )]
    LocalReaderBelowFloor {
        local_reader_bits: u64,
        min_reader_floor_bits: u64,
    },
    #[error("invalid tri-state capability override value")]
    InvalidTriStateOverride,
    #[error("disk persistence failed: {0}")]
    Disk(String),
}

/// Crash injection point during atomic `.rustfs.sys/cluster-capabilities.json` commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManifestCrashWindow {
    BeforeTempFsync,
    BeforeRename,
    AfterRenameBeforeDirFsync,
}

/// Immutable provenance entry appended for each committed CAS generation (`#9973` / `#10050`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityHistoryEntry {
    pub generation: u64,
    pub trigger: CapabilityActivationTrigger,
    pub added_bits: u64,
    pub topology_fingerprint: String,
    pub timestamp_unix: u64,
}

/// Durable cluster capability ledger (`schema_version = 1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterCapabilityManifest {
    pub schema_version: u32,
    pub cluster_id: String,
    pub generation: u64,
    pub bootstrap_origin: BootstrapOrigin,
    pub activated_bits: u64,
    pub ever_activated_format_bits: u64,
    pub min_reader_floor_bits: u64,
    pub converged_topology_fingerprint: String,
    pub activated_at_unix: u64,
    pub history: Vec<CapabilityHistoryEntry>,
}

#[derive(Deserialize)]
struct SchemaVersionProbe {
    schema_version: u64,
}

impl ClusterCapabilityManifest {
    /// Construct a generation-1 manifest for a fresh cluster bootstrap (`BootstrapOrigin::Fresh`).
    pub fn new_fresh(
        cluster_id: impl Into<String>,
        converged_topology_fingerprint: impl Into<String>,
        activated_at_unix: u64,
    ) -> Result<Self, ManifestError> {
        let cluster_id = cluster_id.into();
        let converged_topology_fingerprint = converged_topology_fingerprint.into();
        let activated_bits = FRESH_DEFAULT_ACTIVATED_MASK;
        let ever_activated_format_bits = activated_bits & PERSISTENT_FORMAT_WRITE_MASK;
        let min_reader_floor_bits = required_readers_for_writers(ever_activated_format_bits);
        let manifest = Self {
            schema_version: MANIFEST_SCHEMA_VERSION,
            cluster_id,
            generation: 1,
            bootstrap_origin: BootstrapOrigin::Fresh,
            activated_bits,
            ever_activated_format_bits,
            min_reader_floor_bits,
            converged_topology_fingerprint: converged_topology_fingerprint.clone(),
            activated_at_unix,
            history: vec![CapabilityHistoryEntry {
                generation: 1,
                trigger: CapabilityActivationTrigger::FreshBootstrap,
                added_bits: activated_bits,
                topology_fingerprint: converged_topology_fingerprint,
                timestamp_unix: activated_at_unix,
            }],
        };
        manifest.validate()?;
        Ok(manifest)
    }

    /// Construct a generation-1 manifest for an upgraded `1.0.x` cluster (`BootstrapOrigin::Upgraded`).
    pub fn new_upgraded(
        cluster_id: impl Into<String>,
        converged_topology_fingerprint: impl Into<String>,
        activated_bits: u64,
        trigger: CapabilityActivationTrigger,
        activated_at_unix: u64,
    ) -> Result<Self, ManifestError> {
        let cluster_id = cluster_id.into();
        let converged_topology_fingerprint = converged_topology_fingerprint.into();
        let ever_activated_format_bits = activated_bits & PERSISTENT_FORMAT_WRITE_MASK;
        let min_reader_floor_bits = required_readers_for_writers(ever_activated_format_bits);
        let manifest = Self {
            schema_version: MANIFEST_SCHEMA_VERSION,
            cluster_id,
            generation: 1,
            bootstrap_origin: BootstrapOrigin::Upgraded,
            activated_bits,
            ever_activated_format_bits,
            min_reader_floor_bits,
            converged_topology_fingerprint: converged_topology_fingerprint.clone(),
            activated_at_unix,
            history: vec![CapabilityHistoryEntry {
                generation: 1,
                trigger,
                added_bits: activated_bits,
                topology_fingerprint: converged_topology_fingerprint,
                timestamp_unix: activated_at_unix,
            }],
        };
        manifest.validate()?;
        Ok(manifest)
    }

    /// Fail-closed JSON decoding: probes `schema_version` upfront and rejects unknown fields.
    pub fn decode_v1(raw: &[u8]) -> Result<Self, ManifestError> {
        let probe: SchemaVersionProbe =
            serde_json::from_slice(raw).map_err(|e| ManifestError::DecodeFailed(e.to_string()))?;
        if probe.schema_version != u64::from(MANIFEST_SCHEMA_VERSION) {
            return Err(ManifestError::UnsupportedSchemaVersion(
                probe.schema_version,
            ));
        }

        let manifest: Self =
            serde_json::from_slice(raw).map_err(|e| ManifestError::DecodeFailed(e.to_string()))?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Validate all structural, identity, bitmask, watermark, reader-floor, and provenance invariants.
    pub fn validate(&self) -> Result<(), ManifestError> {
        if self.schema_version != MANIFEST_SCHEMA_VERSION {
            return Err(ManifestError::UnsupportedSchemaVersion(u64::from(
                self.schema_version,
            )));
        }
        if self.cluster_id.trim().is_empty() {
            return Err(ManifestError::EmptyClusterId);
        }
        if self.converged_topology_fingerprint.trim().is_empty() {
            return Err(ManifestError::EmptyTopologyFingerprint);
        }
        if self.generation == 0 {
            return Err(ManifestError::InvalidGeneration(0));
        }
        if (self.activated_bits & !ACTIVATABLE_V1_MASK) != 0 {
            return Err(ManifestError::InvalidActivatedBits(self.activated_bits));
        }
        if (self.ever_activated_format_bits & !PERSISTENT_FORMAT_WRITE_MASK) != 0 {
            return Err(ManifestError::InvalidEverActivatedFormatBits(
                self.ever_activated_format_bits,
            ));
        }

        let active_format_bits = self.activated_bits & PERSISTENT_FORMAT_WRITE_MASK;
        if (active_format_bits & !self.ever_activated_format_bits) != 0 {
            return Err(ManifestError::MissingFormatWatermark);
        }

        if (self.min_reader_floor_bits & !LOCAL_SUPPORTED_READER_MASK) != 0 {
            return Err(ManifestError::InvalidMinReaderFloorBits(
                self.min_reader_floor_bits,
            ));
        }
        let needed_readers = required_readers_for_writers(self.ever_activated_format_bits);
        if (needed_readers & !self.min_reader_floor_bits) != 0 {
            return Err(ManifestError::MissingReaderFloor);
        }

        if u64::try_from(self.history.len()).ok() != Some(self.generation) {
            return Err(ManifestError::InvalidHistoryLength {
                expected: self.generation,
                actual: self.history.len(),
            });
        }

        let mut historical_added_bits = 0u64;
        for (idx, entry) in self.history.iter().enumerate() {
            let expected_entry_gen = u64::try_from(idx)
                .ok()
                .and_then(|n| n.checked_add(1))
                .ok_or(ManifestError::GenerationOverflow)?;
            if entry.generation != expected_entry_gen {
                return Err(ManifestError::InvalidHistoryGeneration {
                    entry_generation: entry.generation,
                    manifest_generation: self.generation,
                });
            }
            if (entry.added_bits & !ACTIVATABLE_V1_MASK) != 0 {
                return Err(ManifestError::InvalidHistoryAddedBits(entry.added_bits));
            }
            if entry.topology_fingerprint.trim().is_empty() {
                return Err(ManifestError::EmptyHistoryTopologyFingerprint);
            }
            if idx == 0 {
                match self.bootstrap_origin {
                    BootstrapOrigin::Fresh => {
                        if entry.trigger != CapabilityActivationTrigger::FreshBootstrap
                            || entry.added_bits != FRESH_DEFAULT_ACTIVATED_MASK
                        {
                            return Err(ManifestError::InvalidHistoryBootstrapEntry);
                        }
                    }
                    BootstrapOrigin::Upgraded => {
                        if entry.trigger == CapabilityActivationTrigger::FreshBootstrap {
                            return Err(ManifestError::InvalidHistoryBootstrapEntry);
                        }
                    }
                }
            } else if entry.trigger == CapabilityActivationTrigger::FreshBootstrap {
                return Err(ManifestError::InvalidHistoryBootstrapEntry);
            }

            // Copilot #discussion_r4812502933: reject historical persistent-format additions
            // absent from `ever_activated_format_bits`.
            let entry_format_bits = entry.added_bits & PERSISTENT_FORMAT_WRITE_MASK;
            if (entry_format_bits & !self.ever_activated_format_bits) != 0 {
                return Err(ManifestError::HistoricalFormatWatermarkMissing);
            }
            historical_added_bits |= entry.added_bits;
        }

        let historical_format_bits = historical_added_bits & PERSISTENT_FORMAT_WRITE_MASK;
        if (self.ever_activated_format_bits & !historical_format_bits) != 0 {
            return Err(ManifestError::EverActivatedFormatBitsNotInHistory {
                ever_activated_format_bits: self.ever_activated_format_bits,
                historical_format_bits,
            });
        }
        if (self.activated_bits & !historical_added_bits) != 0 {
            return Err(ManifestError::ActivatedBitsNotInHistory {
                activated_bits: self.activated_bits,
                historical_added_bits,
            });
        }
        if let Some(last) = self.history.last()
            && (last.added_bits & !self.activated_bits) != 0
        {
            return Err(ManifestError::LatestHistoryAddedBitsNotActive {
                latest_added_bits: last.added_bits,
                activated_bits: self.activated_bits,
            });
        }

        Ok(())
    }

    /// Return `true` when `local_reader_bits` satisfies every bit in `min_reader_floor_bits`.
    #[must_use]
    pub const fn local_reader_satisfies_floor(&self, local_reader_bits: u64) -> bool {
        (self.min_reader_floor_bits & !local_reader_bits) == 0
    }

    /// Fail closed with [`ManifestError::LocalReaderBelowFloor`] when `local_reader_bits`
    /// lacks any reader capability required by `min_reader_floor_bits`.
    pub const fn ensure_local_reader_floor(
        &self,
        local_reader_bits: u64,
    ) -> Result<(), ManifestError> {
        if self.local_reader_satisfies_floor(local_reader_bits) {
            Ok(())
        } else {
            Err(ManifestError::LocalReaderBelowFloor {
                local_reader_bits,
                min_reader_floor_bits: self.min_reader_floor_bits,
            })
        }
    }

    /// Construct and validate the canonical next CAS generation state for `next_activated_bits`.
    pub fn next_transition(
        &self,
        next_activated_bits: u64,
        trigger: CapabilityActivationTrigger,
        topology_fingerprint: impl Into<String>,
        timestamp_unix: u64,
    ) -> Result<Self, ManifestError> {
        let next_gen = self
            .generation
            .checked_add(1)
            .ok_or(ManifestError::GenerationOverflow)?;
        let topology_fingerprint = topology_fingerprint.into();
        let ever_activated_format_bits =
            self.ever_activated_format_bits | (next_activated_bits & PERSISTENT_FORMAT_WRITE_MASK);
        let min_reader_floor_bits =
            self.min_reader_floor_bits | required_readers_for_writers(ever_activated_format_bits);
        let mut history = self.history.clone();
        history.push(CapabilityHistoryEntry {
            generation: next_gen,
            trigger,
            added_bits: next_activated_bits & !self.activated_bits,
            topology_fingerprint: topology_fingerprint.clone(),
            timestamp_unix,
        });
        let next = Self {
            schema_version: MANIFEST_SCHEMA_VERSION,
            cluster_id: self.cluster_id.clone(),
            generation: next_gen,
            bootstrap_origin: self.bootstrap_origin,
            activated_bits: next_activated_bits,
            ever_activated_format_bits,
            min_reader_floor_bits,
            converged_topology_fingerprint: topology_fingerprint,
            activated_at_unix: timestamp_unix,
            history,
        };
        Self::validate_transition(self, &next)?;
        Ok(next)
    }

    /// Validate a monotonic CAS transition from `prev` to `next`.
    pub fn validate_transition(prev: &Self, next: &Self) -> Result<(), ManifestError> {
        let expected_generation = prev
            .generation
            .checked_add(1)
            .ok_or(ManifestError::GenerationOverflow)?;
        prev.validate()?;
        next.validate()?;

        if prev.cluster_id != next.cluster_id {
            return Err(ManifestError::ClusterIdMismatch);
        }
        if prev.bootstrap_origin != next.bootstrap_origin {
            return Err(ManifestError::BootstrapOriginMismatch {
                expected: prev.bootstrap_origin,
                actual: next.bootstrap_origin,
            });
        }
        if next.generation != expected_generation {
            return Err(ManifestError::GenerationNotMonotonic {
                expected: expected_generation,
                actual: next.generation,
            });
        }

        if (next.ever_activated_format_bits & prev.ever_activated_format_bits)
            != prev.ever_activated_format_bits
        {
            return Err(ManifestError::WatermarkRegressed);
        }
        if (next.min_reader_floor_bits & prev.min_reader_floor_bits) != prev.min_reader_floor_bits {
            return Err(ManifestError::MinReaderFloorRegressed);
        }
        let expected_ever_format =
            prev.ever_activated_format_bits | (next.activated_bits & PERSISTENT_FORMAT_WRITE_MASK);
        if next.ever_activated_format_bits != expected_ever_format {
            return Err(ManifestError::EverActivatedFormatBitsMismatch {
                expected: expected_ever_format,
                actual: next.ever_activated_format_bits,
            });
        }

        // Copilot #discussion_r4812502980: preserve `prev.history` unchanged and
        // require a single appended entry for `next.generation` matching the bit delta.
        let Some((appended, prefix)) = next.history.split_last() else {
            return Err(ManifestError::HistoryDeletedOrRewritten);
        };
        if prefix != prev.history.as_slice() {
            return Err(ManifestError::HistoryDeletedOrRewritten);
        }
        if appended.generation != next.generation {
            return Err(ManifestError::InvalidHistoryGeneration {
                entry_generation: appended.generation,
                manifest_generation: next.generation,
            });
        }
        if appended.trigger == CapabilityActivationTrigger::FreshBootstrap {
            return Err(ManifestError::InvalidHistoryBootstrapEntry);
        }
        let expected_added = next.activated_bits & !prev.activated_bits;
        if appended.added_bits != expected_added {
            return Err(ManifestError::HistoryAddedBitsMismatch {
                expected: expected_added,
                actual: appended.added_bits,
            });
        }

        Ok(())
    }
}

/// Tri-state operator environment override for fleet-managed capability switches (`#9973`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub enum TriStateOverride {
    /// Unset or `auto`: follow the fleet runtime capability bit (or `legacy_default`).
    #[default]
    Auto,
    /// Explicit kill-switch / disable (`false`, `0`, `off`, `no`, etc.): highest precedence.
    ForceFalse,
    /// Explicit manual opt-in / enable (`true`, `1`, `on`, `yes`, etc.).
    ForceTrue,
}

impl TriStateOverride {
    /// Parse a boolean tri-state override string (`None`, `""`, or `"auto"` => `Auto`).
    pub fn parse_str(raw: Option<&str>) -> Result<Self, ManifestError> {
        let Some(raw) = raw else {
            return Ok(Self::Auto);
        };
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Ok(Self::Auto),
            "1" | "t" | "true" | "on" | "yes" | "ok" | "success" | "active" | "enabled" => {
                Ok(Self::ForceTrue)
            }
            "0" | "f" | "false" | "off" | "no" | "not_ok" | "failure" | "inactive" | "disabled" => {
                Ok(Self::ForceFalse)
            }
            _ => Err(ManifestError::InvalidTriStateOverride),
        }
    }

    /// Parse a tri-state override string using domain-specific tokens (e.g. `"strict"` / `"permissive"`).
    pub fn parse_named_str(
        raw: Option<&str>,
        true_token: &str,
        false_token: &str,
    ) -> Result<Self, ManifestError> {
        let Some(raw) = raw else {
            return Ok(Self::Auto);
        };
        let normalized = raw.trim();
        if normalized.is_empty() || normalized.eq_ignore_ascii_case("auto") {
            return Ok(Self::Auto);
        }
        if normalized.eq_ignore_ascii_case(true_token) {
            return Ok(Self::ForceTrue);
        }
        if normalized.eq_ignore_ascii_case(false_token) {
            return Ok(Self::ForceFalse);
        }
        Err(ManifestError::InvalidTriStateOverride)
    }

    /// Invert an explicit override while preserving `Auto` (for inverted-polarity flags
    /// such as `RUSTFS_ENCRYPTION_LEGACY_NONCE_FALLBACK`).
    #[must_use]
    pub const fn invert(self) -> Self {
        match self {
            Self::Auto => Self::Auto,
            Self::ForceFalse => Self::ForceTrue,
            Self::ForceTrue => Self::ForceFalse,
        }
    }

    /// Resolve the effective boolean decision given the operator override, the cluster runtime
    /// capability bit, and the legacy fallback default when unset.
    #[must_use]
    pub const fn resolve_effective(self, runtime_bit: bool, legacy_default: bool) -> bool {
        match self {
            Self::ForceFalse => false,
            Self::ForceTrue => true,
            Self::Auto => runtime_bit || legacy_default,
        }
    }
}

/// Persist `next` to `SimDiskIo` using write-temp -> `fsync_file` -> `rename` -> `fsync_dir`,
/// optionally injecting an abrupt `crash_and_reboot()` at `crash_window`.
pub async fn persist_manifest_atomic(
    disk: &SimDiskIo,
    prev: Option<&ClusterCapabilityManifest>,
    next: &ClusterCapabilityManifest,
    crash_window: Option<ManifestCrashWindow>,
    tmp_seq: u64,
) -> Result<(), ManifestError> {
    if let Some(prev_manifest) = prev {
        ClusterCapabilityManifest::validate_transition(prev_manifest, next)?;
    } else {
        next.validate()?;
    }

    let payload =
        serde_json::to_vec_pretty(next).map_err(|e| ManifestError::DecodeFailed(e.to_string()))?;
    disk.create_dir_all(".rustfs.sys")
        .await
        .map_err(|e| ManifestError::Disk(e.to_string()))?;
    let tmp_path = format!("{CLUSTER_CAPABILITIES_PATH}.tmp.{tmp_seq}");
    disk.write_file(&tmp_path, Bytes::from(payload))
        .await
        .map_err(|e| ManifestError::Disk(e.to_string()))?;

    if crash_window == Some(ManifestCrashWindow::BeforeTempFsync) {
        disk.crash_and_reboot();
        return Err(ManifestError::Disk(
            "injected crash before temp fsync".to_string(),
        ));
    }

    disk.fsync_file(&tmp_path)
        .await
        .map_err(|e| ManifestError::Disk(e.to_string()))?;

    if crash_window == Some(ManifestCrashWindow::BeforeRename) {
        disk.crash_and_reboot();
        return Err(ManifestError::Disk(
            "injected crash before atomic rename".to_string(),
        ));
    }

    disk.rename(&tmp_path, CLUSTER_CAPABILITIES_PATH)
        .await
        .map_err(|e| ManifestError::Disk(e.to_string()))?;

    if crash_window == Some(ManifestCrashWindow::AfterRenameBeforeDirFsync) {
        disk.crash_and_reboot();
        return Err(ManifestError::Disk(
            "injected crash before directory fsync".to_string(),
        ));
    }

    disk.fsync_dir(".rustfs.sys")
        .await
        .map_err(|e| ManifestError::Disk(e.to_string()))?;
    fsync_dir_chain(disk, ".rustfs.sys")
        .await
        .map_err(|e| ManifestError::Disk(e.to_string()))?;
    Ok(())
}

/// Load and fail-closed validate `.rustfs.sys/cluster-capabilities.json` from `SimDiskIo`.
pub async fn load_manifest_from_disk(
    disk: &SimDiskIo,
) -> Result<Option<ClusterCapabilityManifest>, ManifestError> {
    match disk.read_file(CLUSTER_CAPABILITIES_PATH).await {
        Ok(bytes) => ClusterCapabilityManifest::decode_v1(&bytes).map(Some),
        Err(DiskError::NotFound(_)) => Ok(None),
        Err(err) => Err(ManifestError::Disk(err.to_string())),
    }
}

/// Coherent `(generation, activated_bits)` snapshot read from [`FleetCapabilityRuntime`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuntimeCapabilitySnapshot {
    pub generation: u64,
    pub activated_bits: u64,
}

/// Lock-free runtime capability view backed by a fence-hardened seqlock over `AtomicU64`
/// with writer-serialized monotonic generation reloads and reader-floor checks.
pub struct FleetCapabilityRuntime {
    seq: AtomicU64,
    generation: AtomicU64,
    activated_bits: AtomicU64,
    reload_lock: Mutex<()>,
}

impl Default for FleetCapabilityRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl FleetCapabilityRuntime {
    /// Construct a fresh runtime initialized to empty (`generation = 0`, `bits = 0`).
    pub const fn new() -> Self {
        Self {
            seq: AtomicU64::new(0),
            generation: AtomicU64::new(0),
            activated_bits: AtomicU64::new(0),
            reload_lock: Mutex::new(()),
        }
    }

    /// Lock-free atomic snapshot using a fence-hardened seqlock so `(generation, activated_bits)`
    /// can never tear even on weakly-ordered architectures (e.g. ARM64).
    pub fn snapshot(&self) -> RuntimeCapabilitySnapshot {
        loop {
            let s1 = self.seq.load(Ordering::Acquire);
            if (s1 & 1) == 1 {
                std::hint::spin_loop();
                continue;
            }
            let generation = self.generation.load(Ordering::Relaxed);
            let activated_bits = self.activated_bits.load(Ordering::Relaxed);
            // Prevent `s2` load from reordering ahead of the payload loads.
            fence(Ordering::Acquire);
            let s2 = self.seq.load(Ordering::Relaxed);
            if s1 == s2 {
                return RuntimeCapabilitySnapshot {
                    generation,
                    activated_bits,
                };
            }
            std::hint::spin_loop();
        }
    }

    /// Monotonically reload `manifest` into the runtime using [`LOCAL_SUPPORTED_READER_MASK`].
    pub fn reload(&self, manifest: &ClusterCapabilityManifest) -> Result<bool, ManifestError> {
        self.reload_for_local_reader(manifest, LOCAL_SUPPORTED_READER_MASK)
    }

    /// Monotonically reload `manifest` after verifying `local_reader_bits` satisfies
    /// `manifest.min_reader_floor_bits`.
    pub fn reload_for_local_reader(
        &self,
        manifest: &ClusterCapabilityManifest,
        local_reader_bits: u64,
    ) -> Result<bool, ManifestError> {
        manifest.validate()?;
        manifest.ensure_local_reader_floor(local_reader_bits)?;
        let _guard = self
            .reload_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let current_gen = self.generation.load(Ordering::Acquire);
        if manifest.generation <= current_gen {
            return Ok(false);
        }

        let seq = self.seq.load(Ordering::Relaxed);
        self.seq.store(seq + 1, Ordering::Relaxed);
        // Prevent payload stores from floating before the odd `seq + 1` transition.
        fence(Ordering::Release);
        self.generation
            .store(manifest.generation, Ordering::Release);
        self.activated_bits
            .store(manifest.activated_bits, Ordering::Release);
        self.seq.store(seq + 2, Ordering::Release);
        Ok(true)
    }
}

/// Standard RFC 2104 HMAC-SHA256 without external dependencies.
fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_LEN: usize = 64;
    let mut key_block = [0u8; BLOCK_LEN];
    if key.len() > BLOCK_LEN {
        let digest: [u8; 32] = Sha256::digest(key).into();
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_LEN];
    let mut opad = [0x5cu8; BLOCK_LEN];
    for i in 0..BLOCK_LEN {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    hex_encode(&digest)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn is_lower_hex_byte(byte: u8) -> bool {
    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
}

/// Format `v1:<16-lower-hex-reader>:<16-lower-hex-writer>` capability header.
pub fn format_bitset_header(reader_bits: u64, writer_bits: u64) -> String {
    format!("v1:{reader_bits:016x}:{writer_bits:016x}")
}

/// Fail-closed parser for `x-rustfs-rpc-capability-bitset` matching production
/// `parse_fixed_lower_hex_u64` (`0-9` and lowercase `a-f` only; uppercase `A-F` rejected).
pub fn parse_bitset_header(raw: &str) -> Result<(u64, u64), &'static str> {
    let mut parts = raw.split(':');
    let Some(version) = parts.next() else {
        return Err("empty-bitset");
    };
    if version != "v1" {
        return Err("unsupported-bitset-version");
    }
    let Some(reader_hex) = parts.next() else {
        return Err("missing-reader-hex");
    };
    let Some(writer_hex) = parts.next() else {
        return Err("missing-writer-hex");
    };
    if parts.next().is_some() {
        return Err("trailing-bitset-segments");
    }
    if reader_hex.len() != 16 || writer_hex.len() != 16 {
        return Err("invalid-hex-width");
    }
    if !reader_hex.bytes().all(is_lower_hex_byte) || !writer_hex.bytes().all(is_lower_hex_byte) {
        return Err("non-lowercase-hex-bitset");
    }
    let reader = u64::from_str_radix(reader_hex, 16).map_err(|_| "reader-parse")?;
    let writer = u64::from_str_radix(writer_hex, 16).map_err(|_| "writer-parse")?;
    Ok((reader, writer))
}

fn push_len_prefixed(buf: &mut Vec<u8>, field: &[u8]) {
    buf.extend_from_slice(&(field.len() as u64).to_be_bytes());
    buf.extend_from_slice(field);
}

/// Compute `#3201` HMAC-SHA256 proof authenticating a peer's `boot_epoch` for `(audience, challenge)`.
pub fn compute_boot_epoch_proof(
    hmac_key: &[u8],
    audience: &str,
    challenge: &str,
    boot_epoch: u64,
) -> String {
    let mut input = Vec::with_capacity(96);
    push_len_prefixed(&mut input, b"rustfs-rpc-boot-epoch-proof-v1");
    push_len_prefixed(&mut input, audience.as_bytes());
    push_len_prefixed(&mut input, challenge.as_bytes());
    input.extend_from_slice(&boot_epoch.to_be_bytes());
    hex_encode(&hmac_sha256(hmac_key, &input))
}

/// Compute HMAC-SHA256 proof authenticating msgpack manifest capability for `(audience, challenge, boot_epoch)`.
pub fn compute_msgpack_capability_proof(
    hmac_key: &[u8],
    audience: &str,
    challenge: &str,
    boot_epoch: u64,
) -> String {
    let mut input = Vec::with_capacity(96);
    push_len_prefixed(&mut input, b"rustfs-rpc-msgpack-cap-proof-v1");
    push_len_prefixed(&mut input, audience.as_bytes());
    push_len_prefixed(&mut input, challenge.as_bytes());
    input.extend_from_slice(&boot_epoch.to_be_bytes());
    hex_encode(&hmac_sha256(hmac_key, &input))
}

/// Compute length-prefixed HMAC-SHA256 proof binding capability bitset to
/// `(audience, challenge, boot_epoch, bitset_version=1, reader_bits, writer_bits, topology_fingerprint)`,
/// matching production `update_capability_bitset_proof_body`.
pub fn compute_capability_proof(
    hmac_key: &[u8],
    audience: &str,
    challenge: &str,
    boot_epoch: u64,
    reader_bits: u64,
    writer_bits: u64,
    topology_fingerprint: &str,
) -> String {
    let mut input = Vec::with_capacity(128);
    push_len_prefixed(&mut input, b"rustfs-rpc-cap-proof-v1");
    push_len_prefixed(&mut input, audience.as_bytes());
    push_len_prefixed(&mut input, challenge.as_bytes());
    input.extend_from_slice(&boot_epoch.to_be_bytes());
    input.extend_from_slice(&1u32.to_be_bytes());
    input.extend_from_slice(&reader_bits.to_be_bytes());
    input.extend_from_slice(&writer_bits.to_be_bytes());
    push_len_prefixed(&mut input, topology_fingerprint.as_bytes());
    hex_encode(&hmac_sha256(hmac_key, &input))
}

fn compute_request_auth(
    hmac_key: &[u8],
    audience: &str,
    method: &str,
    challenge: &str,
    content_sha256: &str,
) -> String {
    let mut input = Vec::with_capacity(128);
    push_len_prefixed(&mut input, b"rustfs-rpc-req-v2");
    push_len_prefixed(&mut input, audience.as_bytes());
    push_len_prefixed(&mut input, method.as_bytes());
    push_len_prefixed(&mut input, challenge.as_bytes());
    push_len_prefixed(&mut input, content_sha256.as_bytes());
    hex_encode(&hmac_sha256(hmac_key, &input))
}

/// Peer capability observation state recorded in observe-only mode (`#9973` / `#10050`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeerFleetCapabilityObservation {
    Supported {
        boot_epoch: u64,
        reader_bits: u64,
        writer_bits: u64,
    },
    Unsupported {
        boot_epoch: u64,
    },
    Rejected {
        boot_epoch: u64,
        reason: String,
    },
}

impl PeerFleetCapabilityObservation {
    #[must_use]
    pub const fn boot_epoch(&self) -> u64 {
        match self {
            Self::Supported { boot_epoch, .. }
            | Self::Unsupported { boot_epoch }
            | Self::Rejected { boot_epoch, .. } => *boot_epoch,
        }
    }
}

/// Per-connection msgpack manifest capability tracked independently of fleet capability bitsets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerMsgpackCapability {
    Capable { boot_epoch: u64 },
    Unsupported { boot_epoch: u64 },
    Revoked,
}

/// Fault/compatibility behavior injected on a simulated RPC peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeerCapabilityBehavior {
    Normal,
    Legacy10xOmitted,
    ForgedBootEpochProofOmittedCaps(u64),
    UppercaseHexBitset,
    TamperedBitset,
    TamperedProof,
    WrongTopology(String),
    WrongAudience(String),
    WrongChallenge(String),
    WrongBootEpoch(u64),
    PartialBitsetOnly,
    PartialProofOnly,
    UnknownVersion,
    DuplicateBitsetHeaders,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CapabilityRpcRequest {
    audience: String,
    challenge: String,
    content_sha256: String,
    request_hmac: String,
    headers: Vec<(String, String)>,
    payload: Vec<u8>,
}

/// Wire RPC response containing only HTTP/gRPC response headers and body
/// (zero unauthenticated plaintext `boot_epoch` or `topology_fingerprint` fields).
#[derive(Clone, Debug, Serialize, Deserialize)]
struct CapabilityRpcResponse {
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

/// Payload for simulated mutating `RenameData` internode disk RPCs.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RenameDataRpcPayload {
    pub disk_index: usize,
    pub staging_path: String,
    pub committed_path: String,
    pub data: Vec<u8>,
}

/// Configurable simulated RPC peer server implementing authenticated `#3201` boot-epoch,
/// msgpack capability, fleet capability response emission, and mutating `RenameData` I/O.
#[derive(Clone)]
pub struct CapabilityRpcPeer {
    state: Arc<Mutex<CapabilityRpcPeerState>>,
    disks: Vec<Arc<SimDiskIo>>,
    clock: SimClock,
}

struct CapabilityRpcPeerState {
    hmac_key: Vec<u8>,
    audience: String,
    boot_epoch: u64,
    topology_fingerprint: String,
    reader_bits: u64,
    writer_bits: u64,
    msgpack_capable: bool,
    behavior: PeerCapabilityBehavior,
    delay_ms: u64,
}

impl CapabilityRpcPeer {
    pub fn new(
        clock: SimClock,
        disks: Vec<Arc<SimDiskIo>>,
        hmac_key: Vec<u8>,
        audience: impl Into<String>,
        boot_epoch: u64,
        topology_fingerprint: impl Into<String>,
        advertised_bits: (u64, u64),
    ) -> Self {
        Self {
            state: Arc::new(Mutex::new(CapabilityRpcPeerState {
                hmac_key,
                audience: audience.into(),
                boot_epoch,
                topology_fingerprint: topology_fingerprint.into(),
                reader_bits: advertised_bits.0,
                writer_bits: advertised_bits.1,
                msgpack_capable: true,
                behavior: PeerCapabilityBehavior::Normal,
                delay_ms: 0,
            })),
            disks,
            clock,
        }
    }

    pub fn set_behavior(&self, behavior: PeerCapabilityBehavior) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .behavior = behavior;
    }

    pub fn set_delay_ms(&self, delay_ms: u64) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .delay_ms = delay_ms;
    }

    pub fn set_writer_bits(&self, writer_bits: u64) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .writer_bits = writer_bits;
    }

    pub fn set_topology_fingerprint(&self, fp: impl Into<String>) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .topology_fingerprint = fp.into();
    }

    pub fn bump_boot_epoch(&self, new_epoch: u64) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .boot_epoch = new_epoch;
    }

    pub fn boot_epoch(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .boot_epoch
    }
}

#[async_trait]
impl RpcHandler for CapabilityRpcPeer {
    async fn handle(&self, _from: &str, request: RpcFrame) -> Result<RpcFrame, NetError> {
        if request.method != METHOD_CAPABILITY_PROBE_RPC && request.method != METHOD_RENAME_DATA_RPC
        {
            return Err(NetError::Io(format!("unknown method {}", request.method)));
        }
        let req: CapabilityRpcRequest = serde_json::from_slice(&request.payload)
            .map_err(|e| NetError::Io(format!("bad rpc request: {e}")))?;

        let actual_sha = sha256_hex(&req.payload);
        if !constant_time_eq(req.content_sha256.as_bytes(), actual_sha.as_bytes()) {
            return Err(NetError::Io("request body sha256 mismatch".to_string()));
        }

        let (delay_ms, headers) = {
            let st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let expected_req_hmac = compute_request_auth(
                &st.hmac_key,
                &st.audience,
                &request.method,
                &req.challenge,
                &req.content_sha256,
            );
            if req.audience != st.audience
                || !constant_time_eq(req.request_hmac.as_bytes(), expected_req_hmac.as_bytes())
            {
                return Err(NetError::Io(
                    "request HMAC authentication failed".to_string(),
                ));
            }

            let mut headers = Vec::with_capacity(6);

            // Emit `#3201` authenticated boot-epoch headers unless testing a forged boot-epoch proof.
            if let PeerCapabilityBehavior::ForgedBootEpochProofOmittedCaps(forged_epoch) =
                &st.behavior
            {
                let forged_proof = compute_boot_epoch_proof(
                    b"forged-untrusted-hmac-secret",
                    &st.audience,
                    &req.challenge,
                    *forged_epoch,
                );
                headers.push((HEADER_BOOT_EPOCH.to_string(), forged_epoch.to_string()));
                headers.push((HEADER_BOOT_EPOCH_PROOF.to_string(), forged_proof));
            } else {
                let boot_proof = compute_boot_epoch_proof(
                    &st.hmac_key,
                    &st.audience,
                    &req.challenge,
                    st.boot_epoch,
                );
                headers.push((HEADER_BOOT_EPOCH.to_string(), st.boot_epoch.to_string()));
                headers.push((HEADER_BOOT_EPOCH_PROOF.to_string(), boot_proof));
            }

            // Optional msgpack manifest capability negotiation (orthogonal to fleet capability bitset).
            let msgpack_requested = req
                .headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case(HEADER_MSGPACK_CAPABILITY_REQ) && v == "v1");
            if msgpack_requested
                && st.msgpack_capable
                && !matches!(
                    st.behavior,
                    PeerCapabilityBehavior::ForgedBootEpochProofOmittedCaps(_)
                )
            {
                let msgpack_proof = compute_msgpack_capability_proof(
                    &st.hmac_key,
                    &st.audience,
                    &req.challenge,
                    st.boot_epoch,
                );
                headers.push((HEADER_MSGPACK_CAPABILITY.to_string(), "v1".to_string()));
                headers.push((HEADER_MSGPACK_CAPABILITY_PROOF.to_string(), msgpack_proof));
            }

            // Emit fleet capability bitset headers only after request HMAC auth succeeds and when
            // configured topology_fingerprint is non-whitespace.
            if !st.topology_fingerprint.trim().is_empty() {
                let normal_bitset = format_bitset_header(st.reader_bits, st.writer_bits);
                let normal_proof = compute_capability_proof(
                    &st.hmac_key,
                    &st.audience,
                    &req.challenge,
                    st.boot_epoch,
                    st.reader_bits,
                    st.writer_bits,
                    &st.topology_fingerprint,
                );
                match &st.behavior {
                    PeerCapabilityBehavior::Normal => {
                        headers.push((HEADER_CAPABILITY_BITSET.to_string(), normal_bitset));
                        headers.push((HEADER_CAPABILITY_BITSET_PROOF.to_string(), normal_proof));
                    }
                    PeerCapabilityBehavior::Legacy10xOmitted
                    | PeerCapabilityBehavior::ForgedBootEpochProofOmittedCaps(_) => {}
                    PeerCapabilityBehavior::UppercaseHexBitset => {
                        let upper = format!("v1:{:016X}:{:016X}", st.reader_bits, st.writer_bits);
                        headers.push((HEADER_CAPABILITY_BITSET.to_string(), upper));
                        headers.push((HEADER_CAPABILITY_BITSET_PROOF.to_string(), normal_proof));
                    }
                    PeerCapabilityBehavior::TamperedBitset => {
                        let tampered = format_bitset_header(st.reader_bits, st.writer_bits ^ 2);
                        headers.push((HEADER_CAPABILITY_BITSET.to_string(), tampered));
                        headers.push((HEADER_CAPABILITY_BITSET_PROOF.to_string(), normal_proof));
                    }
                    PeerCapabilityBehavior::TamperedProof => {
                        let mut bad_proof = normal_proof;
                        let replacement = if bad_proof.starts_with('0') { "f" } else { "0" };
                        bad_proof.replace_range(0..1, replacement);
                        headers.push((HEADER_CAPABILITY_BITSET.to_string(), normal_bitset));
                        headers.push((HEADER_CAPABILITY_BITSET_PROOF.to_string(), bad_proof));
                    }
                    PeerCapabilityBehavior::WrongTopology(wrong_fp) => {
                        let proof = compute_capability_proof(
                            &st.hmac_key,
                            &st.audience,
                            &req.challenge,
                            st.boot_epoch,
                            st.reader_bits,
                            st.writer_bits,
                            wrong_fp,
                        );
                        headers.push((HEADER_CAPABILITY_BITSET.to_string(), normal_bitset));
                        headers.push((HEADER_CAPABILITY_BITSET_PROOF.to_string(), proof));
                    }
                    PeerCapabilityBehavior::WrongAudience(wrong_aud) => {
                        let proof = compute_capability_proof(
                            &st.hmac_key,
                            wrong_aud,
                            &req.challenge,
                            st.boot_epoch,
                            st.reader_bits,
                            st.writer_bits,
                            &st.topology_fingerprint,
                        );
                        headers.push((HEADER_CAPABILITY_BITSET.to_string(), normal_bitset));
                        headers.push((HEADER_CAPABILITY_BITSET_PROOF.to_string(), proof));
                    }
                    PeerCapabilityBehavior::WrongChallenge(wrong_chal) => {
                        let proof = compute_capability_proof(
                            &st.hmac_key,
                            &st.audience,
                            wrong_chal,
                            st.boot_epoch,
                            st.reader_bits,
                            st.writer_bits,
                            &st.topology_fingerprint,
                        );
                        headers.push((HEADER_CAPABILITY_BITSET.to_string(), normal_bitset));
                        headers.push((HEADER_CAPABILITY_BITSET_PROOF.to_string(), proof));
                    }
                    PeerCapabilityBehavior::WrongBootEpoch(wrong_epoch) => {
                        let proof = compute_capability_proof(
                            &st.hmac_key,
                            &st.audience,
                            &req.challenge,
                            *wrong_epoch,
                            st.reader_bits,
                            st.writer_bits,
                            &st.topology_fingerprint,
                        );
                        headers.push((HEADER_CAPABILITY_BITSET.to_string(), normal_bitset));
                        headers.push((HEADER_CAPABILITY_BITSET_PROOF.to_string(), proof));
                    }
                    PeerCapabilityBehavior::PartialBitsetOnly => {
                        headers.push((HEADER_CAPABILITY_BITSET.to_string(), normal_bitset));
                    }
                    PeerCapabilityBehavior::PartialProofOnly => {
                        headers.push((HEADER_CAPABILITY_BITSET_PROOF.to_string(), normal_proof));
                    }
                    PeerCapabilityBehavior::UnknownVersion => {
                        let v2 = format!("v2:{:016x}:{:016x}", st.reader_bits, st.writer_bits);
                        headers.push((HEADER_CAPABILITY_BITSET.to_string(), v2));
                        headers.push((HEADER_CAPABILITY_BITSET_PROOF.to_string(), normal_proof));
                    }
                    PeerCapabilityBehavior::DuplicateBitsetHeaders => {
                        headers.push((HEADER_CAPABILITY_BITSET.to_string(), normal_bitset.clone()));
                        headers.push((HEADER_CAPABILITY_BITSET.to_string(), normal_bitset));
                        headers.push((HEADER_CAPABILITY_BITSET_PROOF.to_string(), normal_proof));
                    }
                }
            }

            (st.delay_ms, headers)
        };

        if delay_ms > 0 {
            self.clock.sleep(Duration::from_millis(delay_ms)).await;
        }

        let response_body = if request.method == METHOD_RENAME_DATA_RPC {
            let mutation: RenameDataRpcPayload = serde_json::from_slice(&req.payload)
                .map_err(|e| NetError::Io(format!("decode RenameData payload: {e}")))?;
            let Some(disk) = self.disks.get(mutation.disk_index) else {
                return Err(NetError::Io(format!(
                    "invalid peer disk index {}",
                    mutation.disk_index
                )));
            };
            if let Some((parent, _)) = mutation.staging_path.rsplit_once('/') {
                disk.create_dir_all(parent)
                    .await
                    .map_err(|e| NetError::Io(e.to_string()))?;
            }
            if let Some((parent, _)) = mutation.committed_path.rsplit_once('/') {
                disk.create_dir_all(parent)
                    .await
                    .map_err(|e| NetError::Io(e.to_string()))?;
            }
            disk.write_file(&mutation.staging_path, Bytes::from(mutation.data))
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
            disk.fsync_file(&mutation.staging_path)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
            disk.rename(&mutation.staging_path, &mutation.committed_path)
                .await
                .map_err(|e| NetError::Io(e.to_string()))?;
            if let Some((parent, _)) = mutation.committed_path.rsplit_once('/') {
                disk.fsync_dir(parent)
                    .await
                    .map_err(|e| NetError::Io(e.to_string()))?;
                fsync_dir_chain(disk, parent)
                    .await
                    .map_err(|e| NetError::Io(e.to_string()))?;
            }
            b"rename-committed".to_vec()
        } else {
            req.payload
        };

        let response = CapabilityRpcResponse {
            headers,
            body: response_body,
        };
        let encoded =
            serde_json::to_vec(&response).map_err(|e| NetError::Io(format!("encode: {e}")))?;
        Ok(RpcFrame::new(request.method, encoded))
    }
}

/// Cached per-peer observation stamped with authenticated boot epoch, topology & dispatch sequence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachedPeerObservation {
    pub observation: PeerFleetCapabilityObservation,
    pub boot_epoch: u64,
    pub response_seq: u64,
    pub topology_generation: u64,
    pub topology_fingerprint: String,
}

/// Prepared outgoing RPC token capturing pre-flight challenge, `sent_boot_epoch`, and topology epoch.
#[derive(Clone, Debug)]
pub struct PreparedCapabilityRpc {
    pub seq: u64,
    pub challenge: String,
    pub sent_boot_epoch: Option<u64>,
    pub request_msgpack_capability: bool,
    pub topology_generation: u64,
    pub topology_fingerprint: String,
    pub frame: RpcFrame,
}

/// Outcome of an observe-only capability or mutating RPC call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpcCallOutcome {
    pub body: Vec<u8>,
    pub discarded_pre_cutover: bool,
    pub fenced_stale_epoch: bool,
    pub ignored_reordered_older: bool,
    pub unauthenticated_boot_epoch: bool,
    pub connection_handle_id: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClientVerificationPolicy {
    ProductionHardened,
    MutantAllowStaleBootEpochOverwrite,
    MutantAllowPreCutoverInflight,
    MutantTrustUnauthenticatedLegacyBootEpoch,
}

/// Simulated `ReplayScopeChannel` client performing observe-only authenticated
/// capability bitset exchange with `#3201` boot-epoch authentication, stale-epoch
/// fencing, same-epoch reordering suppression, and live multi-pool cutover fences.
#[derive(Clone)]
pub struct ReplayScopeChannel {
    state: Arc<Mutex<ChannelState>>,
    policy: ClientVerificationPolicy,
}

struct ChannelState {
    local_node: String,
    hmac_key: Vec<u8>,
    audience: String,
    active_topology_generation: u64,
    active_topology_fingerprint: String,
    next_seq: u64,
    next_conn_id: u64,
    connections: BTreeMap<String, u64>,
    peer_boot_epochs: BTreeMap<String, u64>,
    msgpack_by_conn: BTreeMap<(String, u64), PeerMsgpackCapability>,
    observations: BTreeMap<String, CachedPeerObservation>,
    discarded_pre_cutover_count: u64,
    fenced_stale_epoch_count: u64,
    ignored_reordered_count: u64,
    unauthenticated_boot_epoch_count: u64,
}

fn single_optional_header<'a>(
    headers: &'a [(String, String)],
    target_name: &str,
) -> Result<Option<&'a str>, &'static str> {
    let mut matches = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case(target_name))
        .map(|(_, val)| val.as_str());
    match (matches.next(), matches.next()) {
        (None, None) => Ok(None),
        (Some(val), None) => Ok(Some(val)),
        _ => Err("duplicate-header"),
    }
}

fn verify_boot_epoch_headers(
    hmac_key: &[u8],
    audience: &str,
    challenge: &str,
    headers: &[(String, String)],
) -> Result<u64, &'static str> {
    let epoch_raw =
        single_optional_header(headers, HEADER_BOOT_EPOCH)?.ok_or("missing-boot-epoch")?;
    let boot_epoch = epoch_raw
        .parse::<u64>()
        .ok()
        .filter(|&e| e != 0)
        .ok_or("invalid-boot-epoch")?;
    let proof_raw = single_optional_header(headers, HEADER_BOOT_EPOCH_PROOF)?
        .ok_or("missing-boot-epoch-proof")?;
    let expected = compute_boot_epoch_proof(hmac_key, audience, challenge, boot_epoch);
    if constant_time_eq(proof_raw.as_bytes(), expected.as_bytes()) {
        Ok(boot_epoch)
    } else {
        Err("boot-epoch-hmac-mismatch")
    }
}

fn verify_msgpack_headers_for_epoch(
    hmac_key: &[u8],
    audience: &str,
    challenge: &str,
    boot_epoch: u64,
    headers: &[(String, String)],
) -> Result<bool, &'static str> {
    let cap = single_optional_header(headers, HEADER_MSGPACK_CAPABILITY)?;
    let proof = single_optional_header(headers, HEADER_MSGPACK_CAPABILITY_PROOF)?;
    match (cap, proof) {
        (None, None) => Ok(false),
        (Some("v1"), Some(proof_raw)) => {
            let expected =
                compute_msgpack_capability_proof(hmac_key, audience, challenge, boot_epoch);
            if constant_time_eq(proof_raw.as_bytes(), expected.as_bytes()) {
                Ok(true)
            } else {
                Err("msgpack-hmac-mismatch")
            }
        }
        _ => Err("invalid-msgpack-capability-headers"),
    }
}

impl ReplayScopeChannel {
    pub fn new(
        local_node: impl Into<String>,
        hmac_key: Vec<u8>,
        audience: impl Into<String>,
        topology_generation: u64,
        topology_fingerprint: impl Into<String>,
    ) -> Self {
        Self::with_policy(
            local_node,
            hmac_key,
            audience,
            topology_generation,
            topology_fingerprint,
            ClientVerificationPolicy::ProductionHardened,
        )
    }

    fn with_policy(
        local_node: impl Into<String>,
        hmac_key: Vec<u8>,
        audience: impl Into<String>,
        topology_generation: u64,
        topology_fingerprint: impl Into<String>,
        policy: ClientVerificationPolicy,
    ) -> Self {
        Self {
            state: Arc::new(Mutex::new(ChannelState {
                local_node: local_node.into(),
                hmac_key,
                audience: audience.into(),
                active_topology_generation: topology_generation,
                active_topology_fingerprint: topology_fingerprint.into(),
                next_seq: 1,
                next_conn_id: 100,
                connections: BTreeMap::new(),
                peer_boot_epochs: BTreeMap::new(),
                msgpack_by_conn: BTreeMap::new(),
                observations: BTreeMap::new(),
                discarded_pre_cutover_count: 0,
                fenced_stale_epoch_count: 0,
                ignored_reordered_count: 0,
                unauthenticated_boot_epoch_count: 0,
            })),
            policy,
        }
    }

    pub fn local_node(&self) -> String {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .local_node
            .clone()
    }

    /// Perform a live multi-pool topology replacement cutover (`clear_all_peer_fleet_capabilities`),
    /// invalidating all cached peer capability observations bound to prior topologies while
    /// preserving authenticated `#3201` peer boot epochs and active transport connections.
    pub fn cutover_topology(&self, new_generation: u64, new_fingerprint: impl Into<String>) {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        st.active_topology_generation = new_generation;
        st.active_topology_fingerprint = new_fingerprint.into();
        st.observations.clear();
    }

    /// Snapshot the current cached observation for `peer`.
    pub fn observation(&self, peer: &str) -> Option<PeerFleetCapabilityObservation> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .observations
            .get(peer)
            .map(|c| c.observation.clone())
    }

    /// Return the authenticated `#3201` boot epoch currently recorded for `peer`.
    pub fn peer_boot_epoch(&self, peer: &str) -> Option<u64> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .peer_boot_epochs
            .get(peer)
            .copied()
    }

    /// Return the active connection handle ID for `peer` (verifies zero eviction on Rejected/Unsupported).
    pub fn connection_handle(&self, peer: &str) -> Option<u64> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .connections
            .get(peer)
            .copied()
    }

    /// Return the negotiated msgpack manifest capability for `peer`'s active connection.
    pub fn msgpack_capability(&self, peer: &str) -> Option<PeerMsgpackCapability> {
        let st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let conn_id = st.connections.get(peer).copied()?;
        st.msgpack_by_conn
            .get(&(peer.to_string(), conn_id))
            .copied()
    }

    pub fn discarded_pre_cutover_count(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .discarded_pre_cutover_count
    }

    pub fn fenced_stale_epoch_count(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .fenced_stale_epoch_count
    }

    pub fn ignored_reordered_count(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .ignored_reordered_count
    }

    pub fn unauthenticated_boot_epoch_count(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .unauthenticated_boot_epoch_count
    }

    /// Prepare an authenticated `CapabilityProbeRpc` frame bound to current topology,
    /// `sent_boot_epoch`, and unique challenge.
    pub fn prepare_request(&self, peer: &str, payload: &[u8]) -> PreparedCapabilityRpc {
        self.prepare_method_request(peer, METHOD_CAPABILITY_PROBE_RPC, payload, false)
    }

    /// Prepare an authenticated RPC frame for `method` with optional msgpack capability negotiation.
    pub fn prepare_method_request(
        &self,
        peer: &str,
        method: &str,
        payload: &[u8],
        request_msgpack_capability: bool,
    ) -> PreparedCapabilityRpc {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if !st.connections.contains_key(peer) {
            let cid = st.next_conn_id;
            st.next_conn_id = st.next_conn_id.saturating_add(1);
            st.connections.insert(peer.to_string(), cid);
        }
        let seq = st.next_seq;
        st.next_seq = st.next_seq.saturating_add(1);
        let sent_boot_epoch = st.peer_boot_epochs.get(peer).copied();
        let challenge = format!("chal-{seq}-g{}", st.active_topology_generation);
        let content_sha256 = sha256_hex(payload);
        let request_hmac = compute_request_auth(
            &st.hmac_key,
            &st.audience,
            method,
            &challenge,
            &content_sha256,
        );
        let mut headers = Vec::new();
        if request_msgpack_capability {
            headers.push((HEADER_MSGPACK_CAPABILITY_REQ.to_string(), "v1".to_string()));
        }
        let req = CapabilityRpcRequest {
            audience: st.audience.clone(),
            challenge: challenge.clone(),
            content_sha256,
            request_hmac,
            headers,
            payload: payload.to_vec(),
        };
        let encoded = serde_json::to_vec(&req).unwrap_or_default();
        PreparedCapabilityRpc {
            seq,
            challenge,
            sent_boot_epoch,
            request_msgpack_capability,
            topology_generation: st.active_topology_generation,
            topology_fingerprint: st.active_topology_fingerprint.clone(),
            frame: RpcFrame::new(method, encoded),
        }
    }

    /// Process an RPC response in strictly observe-only mode without `.expect` panics:
    /// 1. Fences pre-cutover in-flight responses across topology cutover.
    /// 2. Authenticates `#3201` `boot_epoch` HMAC proof BEFORE inspecting capability headers.
    /// 3. Fences stale boot-epoch responses (`resp.boot_epoch < prev.boot_epoch` OR
    ///    `prepared.sent_boot_epoch != current_boot_epoch`).
    /// 4. Verifies msgpack capability independently and parses/verifies lowercase-hex capability
    ///    bitset proof against `st.active_topology_fingerprint` (no plaintext topology pre-check).
    /// 5. Fences same-epoch reordered older responses (`prepared.seq < prev.response_seq`).
    pub fn complete_response(
        &self,
        peer: &str,
        prepared: &PreparedCapabilityRpc,
        response_frame: RpcFrame,
    ) -> Result<RpcCallOutcome, NetError> {
        let resp: CapabilityRpcResponse = serde_json::from_slice(&response_frame.payload)
            .map_err(|e| NetError::Io(format!("decode rpc response: {e}")))?;

        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let conn_id = match st.connections.get(peer).copied() {
            Some(id) => id,
            None => {
                let cid = st.next_conn_id;
                st.next_conn_id = st.next_conn_id.saturating_add(1);
                st.connections.insert(peer.to_string(), cid);
                cid
            }
        };

        // 1. Discard in-flight pre-cutover response observations across topology cutover.
        if self.policy != ClientVerificationPolicy::MutantAllowPreCutoverInflight
            && (prepared.topology_generation != st.active_topology_generation
                || prepared.topology_fingerprint != st.active_topology_fingerprint)
        {
            st.discarded_pre_cutover_count = st.discarded_pre_cutover_count.saturating_add(1);
            return Ok(RpcCallOutcome {
                body: resp.body,
                discarded_pre_cutover: true,
                fenced_stale_epoch: false,
                ignored_reordered_older: false,
                unauthenticated_boot_epoch: false,
                connection_handle_id: conn_id,
            });
        }

        // 2. Authenticate `#3201` boot_epoch HMAC proof BEFORE inspecting capability headers.
        let auth_boot_epoch = match verify_boot_epoch_headers(
            &st.hmac_key,
            &st.audience,
            &prepared.challenge,
            &resp.headers,
        ) {
            Ok(epoch) => epoch,
            Err(_) => {
                if self.policy
                    == ClientVerificationPolicy::MutantTrustUnauthenticatedLegacyBootEpoch
                    && let Ok(Some(raw_epoch)) =
                        single_optional_header(&resp.headers, HEADER_BOOT_EPOCH)
                    && let Ok(unverified_epoch) = raw_epoch.parse::<u64>()
                {
                    unverified_epoch
                } else {
                    st.unauthenticated_boot_epoch_count =
                        st.unauthenticated_boot_epoch_count.saturating_add(1);
                    return Ok(RpcCallOutcome {
                        body: resp.body,
                        discarded_pre_cutover: false,
                        fenced_stale_epoch: false,
                        ignored_reordered_older: false,
                        unauthenticated_boot_epoch: true,
                        connection_handle_id: conn_id,
                    });
                }
            }
        };

        // 3. Stale boot-epoch fencing (`apply_peer_capabilities_response_for_connection_inner`).
        let current_boot_epoch = st.peer_boot_epochs.get(peer).copied();
        let below_prev_obs_epoch = st
            .observations
            .get(peer)
            .is_some_and(|prev| auth_boot_epoch < prev.boot_epoch);
        let below_current_epoch = current_boot_epoch.is_some_and(|cur| auth_boot_epoch < cur);
        let stale_sent_epoch = prepared.sent_boot_epoch != current_boot_epoch;
        if self.policy != ClientVerificationPolicy::MutantAllowStaleBootEpochOverwrite
            && (below_prev_obs_epoch || below_current_epoch || stale_sent_epoch)
        {
            st.fenced_stale_epoch_count = st.fenced_stale_epoch_count.saturating_add(1);
            return Ok(RpcCallOutcome {
                body: resp.body,
                discarded_pre_cutover: false,
                fenced_stale_epoch: true,
                ignored_reordered_older: false,
                unauthenticated_boot_epoch: false,
                connection_handle_id: conn_id,
            });
        }

        if current_boot_epoch != Some(auth_boot_epoch) {
            st.peer_boot_epochs
                .insert(peer.to_string(), auth_boot_epoch);
            if self.policy != ClientVerificationPolicy::MutantAllowStaleBootEpochOverwrite {
                st.observations.remove(peer);
                st.msgpack_by_conn.remove(&(peer.to_string(), conn_id));
            }
        }

        // 4. Optional msgpack capability recording (completely unaffected by fleet capability bitset).
        if prepared.request_msgpack_capability {
            let msgpack_cap = match verify_msgpack_headers_for_epoch(
                &st.hmac_key,
                &st.audience,
                &prepared.challenge,
                auth_boot_epoch,
                &resp.headers,
            ) {
                Ok(true) => PeerMsgpackCapability::Capable {
                    boot_epoch: auth_boot_epoch,
                },
                Ok(false) => PeerMsgpackCapability::Unsupported {
                    boot_epoch: auth_boot_epoch,
                },
                Err(_) => PeerMsgpackCapability::Revoked,
            };
            st.msgpack_by_conn
                .insert((peer.to_string(), conn_id), msgpack_cap);
        }

        if st.active_topology_fingerprint.trim().is_empty() {
            return Ok(RpcCallOutcome {
                body: resp.body,
                discarded_pre_cutover: false,
                fenced_stale_epoch: false,
                ignored_reordered_older: false,
                unauthenticated_boot_epoch: false,
                connection_handle_id: conn_id,
            });
        }

        // 5. Verify fleet capability bitset headers strictly in observe-only mode
        // against `st.active_topology_fingerprint` directly inside the HMAC proof.
        let bitset_opt = single_optional_header(&resp.headers, HEADER_CAPABILITY_BITSET);
        let proof_opt = single_optional_header(&resp.headers, HEADER_CAPABILITY_BITSET_PROOF);
        let observation = match (bitset_opt, proof_opt) {
            (Ok(None), Ok(None)) => PeerFleetCapabilityObservation::Unsupported {
                boot_epoch: auth_boot_epoch,
            },
            (Ok(Some(bitset_raw)), Ok(Some(proof_raw))) => match parse_bitset_header(bitset_raw) {
                Err(reason) => PeerFleetCapabilityObservation::Rejected {
                    boot_epoch: auth_boot_epoch,
                    reason: reason.to_string(),
                },
                Ok((reader_bits, writer_bits)) => {
                    let expected_proof = compute_capability_proof(
                        &st.hmac_key,
                        &st.audience,
                        &prepared.challenge,
                        auth_boot_epoch,
                        reader_bits,
                        writer_bits,
                        &st.active_topology_fingerprint,
                    );
                    if constant_time_eq(proof_raw.as_bytes(), expected_proof.as_bytes()) {
                        PeerFleetCapabilityObservation::Supported {
                            boot_epoch: auth_boot_epoch,
                            reader_bits,
                            writer_bits,
                        }
                    } else {
                        PeerFleetCapabilityObservation::Rejected {
                            boot_epoch: auth_boot_epoch,
                            reason: "hmac-proof-mismatch".to_string(),
                        }
                    }
                }
            },
            _ => PeerFleetCapabilityObservation::Rejected {
                boot_epoch: auth_boot_epoch,
                reason: "partial-or-duplicate-capability-headers".to_string(),
            },
        };

        // 6. Same-epoch reordered older response suppression (`prepared.seq < prev.response_seq`).
        if let Some(prev) = st.observations.get(peer) {
            let same_topo = prev.topology_generation == st.active_topology_generation
                && prev.topology_fingerprint == st.active_topology_fingerprint;
            if same_topo && auth_boot_epoch == prev.boot_epoch && prepared.seq < prev.response_seq {
                st.ignored_reordered_count = st.ignored_reordered_count.saturating_add(1);
                return Ok(RpcCallOutcome {
                    body: resp.body,
                    discarded_pre_cutover: false,
                    fenced_stale_epoch: false,
                    ignored_reordered_older: true,
                    unauthenticated_boot_epoch: false,
                    connection_handle_id: conn_id,
                });
            }
        }

        let active_topo_gen = st.active_topology_generation;
        let active_topo_fp = st.active_topology_fingerprint.clone();
        st.observations.insert(
            peer.to_string(),
            CachedPeerObservation {
                observation,
                boot_epoch: auth_boot_epoch,
                response_seq: prepared.seq,
                topology_generation: active_topo_gen,
                topology_fingerprint: active_topo_fp,
            },
        );

        Ok(RpcCallOutcome {
            body: resp.body,
            discarded_pre_cutover: false,
            fenced_stale_epoch: false,
            ignored_reordered_older: false,
            unauthenticated_boot_epoch: false,
            connection_handle_id: conn_id,
        })
    }

    /// Execute a sequential observe-only `CapabilityProbeRpc` call against `peer`.
    pub async fn call_peer(
        &self,
        net: &SimNetwork,
        peer: &str,
        payload: &[u8],
    ) -> Result<RpcCallOutcome, NetError> {
        let prepared = self.prepare_request(peer, payload);
        let from = self.local_node();
        let resp = net.call(&from, peer, prepared.frame.clone()).await?;
        self.complete_response(peer, &prepared, resp)
    }

    /// Execute a mutating `RenameData` disk RPC against `peer` alongside msgpack + fleet
    /// capability header inspection, proving data-path mutations never fail on `Rejected`/`Unsupported`.
    pub async fn call_rename_data(
        &self,
        net: &SimNetwork,
        peer: &str,
        mutation: &RenameDataRpcPayload,
        request_msgpack_capability: bool,
    ) -> Result<RpcCallOutcome, NetError> {
        let payload = serde_json::to_vec(mutation)
            .map_err(|e| NetError::Io(format!("encode RenameData request: {e}")))?;
        let prepared = self.prepare_method_request(
            peer,
            METHOD_RENAME_DATA_RPC,
            &payload,
            request_msgpack_capability,
        );
        let from = self.local_node();
        let resp = net.call(&from, peer, prepared.frame.clone()).await?;
        self.complete_response(peer, &prepared, resp)
    }
}

async fn drive_call<T: Send + 'static>(
    clock: &SimClock,
    budget: Duration,
    fut: impl std::future::Future<Output = T> + Send + 'static,
) -> T {
    let handle = tokio::spawn(fut);
    let finished = clock.drive_until(budget, || handle.is_finished()).await;
    assert!(
        finished,
        "virtual clock budget exhausted waiting for future"
    );
    handle.await.expect("driven task must not panic")
}

async fn run_negative_protocol_controls(clock: &SimClock, rng: &SimRng) -> bool {
    // Mutant 1: Unpatched validator ignoring phantom `ever_activated_format_bits` vs history
    // and ignoring rewritten history entries.
    let phantom = ClusterCapabilityManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        cluster_id: "neg-ctrl-cluster".to_string(),
        generation: 1,
        bootstrap_origin: BootstrapOrigin::Upgraded,
        activated_bits: 0,
        ever_activated_format_bits: CAP_A1_WRITER,
        min_reader_floor_bits: CAP_A1_READER,
        converged_topology_fingerprint: "topo-neg-v1".to_string(),
        activated_at_unix: 1_765_000_000,
        history: vec![CapabilityHistoryEntry {
            generation: 1,
            trigger: CapabilityActivationTrigger::ManualEnv,
            added_bits: 0,
            topology_fingerprint: "topo-neg-v1".to_string(),
            timestamp_unix: 1_765_000_000,
        }],
    };
    let mutant1_naive_watermark_accepts = (phantom.activated_bits
        & PERSISTENT_FORMAT_WRITE_MASK
        & !phantom.ever_activated_format_bits)
        == 0
        && (required_readers_for_writers(phantom.ever_activated_format_bits)
            & !phantom.min_reader_floor_bits)
            == 0;
    let fixed1_rejects_phantom = matches!(
        phantom.validate(),
        Err(ManifestError::EverActivatedFormatBitsNotInHistory { .. })
    );

    // Mutant 2: Unpatched hex parser (`is_ascii_hexdigit()`) accepting uppercase `A-F`.
    let upper_raw = "v1:0000000000000055:00000000000300AA";
    let mutant2_accepts_upper = upper_raw
        .split(':')
        .skip(1)
        .all(|seg| seg.len() == 16 && seg.bytes().all(|b| b.is_ascii_hexdigit()));
    let fixed2_rejects_upper = parse_bitset_header(upper_raw) == Err("non-lowercase-hex-bitset");

    // Mutant 3: Unpatched `ReplayScopeChannel` allowing delayed stale `boot_epoch = 10`
    // response to overwrite newer `boot_epoch = 11` observation.
    let net = SimNetwork::new(clock.clone(), rng.fork("neg-net"));
    let key = b"neg-ctrl-hmac-key".to_vec();
    let aud = "rustfs-neg-rpc";
    let peer = CapabilityRpcPeer::new(
        clock.clone(),
        Vec::new(),
        key.clone(),
        aud,
        10,
        "topo-neg-v1",
        (LOCAL_SUPPORTED_READER_MASK, CAP_A1_WRITER),
    );
    net.register("n2", Arc::new(peer.clone()));

    let fixed_ch = ReplayScopeChannel::new("n1", key.clone(), aud, 1, "topo-neg-v1");
    let mutant_stale_ch = ReplayScopeChannel::with_policy(
        "n1",
        key.clone(),
        aud,
        1,
        "topo-neg-v1",
        ClientVerificationPolicy::MutantAllowStaleBootEpochOverwrite,
    );

    let _ = fixed_ch.call_peer(&net, "n2", b"seed").await;
    let _ = mutant_stale_ch.call_peer(&net, "n2", b"seed").await;

    let prep_fixed_e10 = fixed_ch.prepare_request("n2", b"stale-e10");
    let prep_mutant_e10 = mutant_stale_ch.prepare_request("n2", b"stale-e10");
    let resp_fixed_e10 = match net.call("n1", "n2", prep_fixed_e10.frame.clone()).await {
        Ok(r) => r,
        Err(_) => return false,
    };
    let resp_mutant_e10 = match net.call("n1", "n2", prep_mutant_e10.frame.clone()).await {
        Ok(r) => r,
        Err(_) => return false,
    };

    // Peer restarts at boot_epoch = 11 with upgraded writer bits BEFORE delayed e10 responses complete.
    peer.bump_boot_epoch(11);
    peer.set_writer_bits(FRESH_DEFAULT_ACTIVATED_MASK);
    let _ = fixed_ch.call_peer(&net, "n2", b"fresh-e11").await;
    let _ = mutant_stale_ch.call_peer(&net, "n2", b"fresh-e11").await;

    let _ = fixed_ch.complete_response("n2", &prep_fixed_e10, resp_fixed_e10);
    let _ = mutant_stale_ch.complete_response("n2", &prep_mutant_e10, resp_mutant_e10);

    let fixed3_kept_e11 = fixed_ch.observation("n2")
        == Some(PeerFleetCapabilityObservation::Supported {
            boot_epoch: 11,
            reader_bits: LOCAL_SUPPORTED_READER_MASK,
            writer_bits: FRESH_DEFAULT_ACTIVATED_MASK,
        });
    let mutant3_clobbered_by_e10 = mutant_stale_ch.observation("n2")
        == Some(PeerFleetCapabilityObservation::Supported {
            boot_epoch: 10,
            reader_bits: LOCAL_SUPPORTED_READER_MASK,
            writer_bits: CAP_A1_WRITER,
        });

    // Mutant 4: Missing pre-cutover topology epoch fence pollutes post-cutover cache.
    let mutant_cutover_ch = ReplayScopeChannel::with_policy(
        "n1",
        key.clone(),
        aud,
        1,
        "topo-neg-v1",
        ClientVerificationPolicy::MutantAllowPreCutoverInflight,
    );
    let prep_pre_fixed = fixed_ch.prepare_request("n2", b"pre-cut");
    let prep_pre_mutant = mutant_cutover_ch.prepare_request("n2", b"pre-cut");
    let resp_pre_fixed = match net.call("n1", "n2", prep_pre_fixed.frame.clone()).await {
        Ok(r) => r,
        Err(_) => return false,
    };
    let resp_pre_mutant = match net.call("n1", "n2", prep_pre_mutant.frame.clone()).await {
        Ok(r) => r,
        Err(_) => return false,
    };
    fixed_ch.cutover_topology(2, "topo-neg-v2");
    mutant_cutover_ch.cutover_topology(2, "topo-neg-v2");
    let _ = fixed_ch.complete_response("n2", &prep_pre_fixed, resp_pre_fixed);
    let _ = mutant_cutover_ch.complete_response("n2", &prep_pre_mutant, resp_pre_mutant);
    let fixed4_clean = fixed_ch.observation("n2").is_none();
    let mutant4_polluted = mutant_cutover_ch.observation("n2").is_some();

    // Mutant 5: Unauthenticated `boot_epoch` trusted on `Legacy10xOmitted` `(0, 0)` capability headers.
    let mutant_unauth_ch = ReplayScopeChannel::with_policy(
        "n1",
        key,
        aud,
        2,
        "topo-neg-v2",
        ClientVerificationPolicy::MutantTrustUnauthenticatedLegacyBootEpoch,
    );
    peer.set_topology_fingerprint("topo-neg-v2");
    peer.set_behavior(PeerCapabilityBehavior::ForgedBootEpochProofOmittedCaps(999));
    let _ = fixed_ch.call_peer(&net, "n2", b"forged-legacy").await;
    let _ = mutant_unauth_ch
        .call_peer(&net, "n2", b"forged-legacy")
        .await;
    let fixed5_rejected_forged =
        fixed_ch.observation("n2").is_none() && fixed_ch.unauthenticated_boot_epoch_count() == 1;
    let mutant5_trusted_forged = mutant_unauth_ch.observation("n2")
        == Some(PeerFleetCapabilityObservation::Unsupported { boot_epoch: 999 });

    mutant1_naive_watermark_accepts
        && fixed1_rejects_phantom
        && mutant2_accepts_upper
        && fixed2_rejects_upper
        && fixed3_kept_e11
        && mutant3_clobbered_by_e10
        && fixed4_clean
        && mutant4_polluted
        && fixed5_rejected_forged
        && mutant5_trusted_forged
}

/// Deterministic simulation scenario modeling RustFS `#9973` + `#10050` (`backlog#3444`).
pub(crate) async fn run_fleet_capability_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    for &probe_id in FLEET_CAPABILITY_ALWAYS_PROBES {
        probes.register_must_hit(probe_id, AssertionKind::Always);
    }
    for &probe_id in FLEET_CAPABILITY_REACHABLE_PROBES {
        probes.register_must_hit(probe_id, AssertionKind::Reachable);
    }

    let rng = SimRng::from_seed(seed).fork("fleet-capability-protocol");
    let mut ops = 0u64;

    let cluster_id = format!("cluster-{}-{seed}", topology.name);
    let topo_fp_v1 = format!(
        "topo-{}-n{}-d{}-v1",
        topology.name, topology.nodes, topology.drives_per_node
    );
    let topo_fp_v2 = format!(
        "topo-{}-n{}-d{}-v2-expanded",
        topology.name, topology.nodes, topology.drives_per_node
    );
    let topo_fp_conflict = format!("topo-{}-foreign", topology.name);
    let ts_base = 1_764_920_000u64;

    // -------------------------------------------------------------------------
    // Part 1: Schema v1 fail-closed decoding, provenance & topology-wide SimDiskIo atomicity
    // -------------------------------------------------------------------------
    let upgraded_g1 = ClusterCapabilityManifest::new_upgraded(
        &cluster_id,
        &topo_fp_v1,
        0,
        CapabilityActivationTrigger::ManualEnv,
        ts_base,
    );
    let upgraded_ok = match &upgraded_g1 {
        Ok(g1) => {
            let encoded = serde_json::to_vec(g1).unwrap_or_default();
            let decoded_ok = ClusterCapabilityManifest::decode_v1(&encoded).as_ref() == Ok(g1);
            let g2_res = g1.next_transition(
                CAP_A1_WRITER,
                CapabilityActivationTrigger::FleetConverged,
                &topo_fp_v1,
                ts_base + 30,
            );
            decoded_ok
                && g2_res.is_ok_and(|g2| {
                    g2.ever_activated_format_bits == CAP_A1_WRITER
                        && g2.min_reader_floor_bits == CAP_A1_READER
                })
        }
        Err(_) => false,
    };

    let fresh = match ClusterCapabilityManifest::new_fresh(&cluster_id, &topo_fp_v1, ts_base) {
        Ok(m) => m,
        Err(err) => {
            oracle.record_violation(
                "fleet_cap_fresh_bootstrap",
                CLUSTER_CAPABILITIES_PATH,
                format!("new_fresh failed unexpectedly: {err}"),
            );
            return ops;
        }
    };
    let fresh_encoded = serde_json::to_vec(&fresh).unwrap_or_default();
    let fresh_roundtrip_ok =
        ClusterCapabilityManifest::decode_v1(&fresh_encoded).as_ref() == Ok(&fresh);

    let bad_schema = serde_json::to_vec(&json!({
        "schema_version": 2,
        "cluster_id": cluster_id,
        "future_field": true,
    }))
    .unwrap_or_default();
    let bad_unknown_field = serde_json::to_vec(&json!({
        "schema_version": 1,
        "cluster_id": cluster_id,
        "generation": 1,
        "bootstrap_origin": "fresh",
        "activated_bits": FRESH_DEFAULT_ACTIVATED_MASK,
        "ever_activated_format_bits": PERSISTENT_FORMAT_WRITE_MASK,
        "min_reader_floor_bits": REQUIRED_READER_FLOOR_MASK,
        "converged_topology_fingerprint": topo_fp_v1,
        "activated_at_unix": ts_base,
        "history": fresh.history,
        "unexpected_extra_field": true,
    }))
    .unwrap_or_default();

    let mut zero_gen = fresh.clone();
    zero_gen.generation = 0;
    zero_gen.history.clear();

    let mut blank_cluster = fresh.clone();
    blank_cluster.cluster_id = "   ".to_string();

    let mut blank_topo = fresh.clone();
    blank_topo.converged_topology_fingerprint = " ".to_string();

    let mut unknown_active_bit = fresh.clone();
    unknown_active_bit.activated_bits |= 1 << 63;

    let mut a4_in_format = fresh.clone();
    a4_in_format.ever_activated_format_bits |= CAP_RPC_BODY_DIGEST_STRICT_V1;

    let mut non_reader_in_floor = fresh.clone();
    non_reader_in_floor.min_reader_floor_bits |= CAP_A1_WRITER;

    let mut bad_origin_trigger = fresh.clone();
    bad_origin_trigger.bootstrap_origin = BootstrapOrigin::Upgraded;

    let phantom_watermark = ClusterCapabilityManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        cluster_id: cluster_id.clone(),
        generation: 1,
        bootstrap_origin: BootstrapOrigin::Upgraded,
        activated_bits: 0,
        ever_activated_format_bits: CAP_A2_WRITER,
        min_reader_floor_bits: CAP_A2_READER,
        converged_topology_fingerprint: topo_fp_v1.clone(),
        activated_at_unix: ts_base,
        history: vec![CapabilityHistoryEntry {
            generation: 1,
            trigger: CapabilityActivationTrigger::ManualEnv,
            added_bits: 0,
            topology_fingerprint: topo_fp_v1.clone(),
            timestamp_unix: ts_base,
        }],
    };

    let reader_floor_checks_ok = fresh.local_reader_satisfies_floor(LOCAL_SUPPORTED_READER_MASK)
        && matches!(
            fresh.ensure_local_reader_floor(CAP_A1_READER),
            Err(ManifestError::LocalReaderBelowFloor { .. })
        );

    let decode_and_provenance_ok = upgraded_ok
        && fresh_roundtrip_ok
        && matches!(
            ClusterCapabilityManifest::decode_v1(&bad_schema),
            Err(ManifestError::UnsupportedSchemaVersion(2))
        )
        && matches!(
            ClusterCapabilityManifest::decode_v1(&bad_unknown_field),
            Err(ManifestError::DecodeFailed(_))
        )
        && ClusterCapabilityManifest::decode_v1(b"{corrupt-json").is_err()
        && matches!(
            zero_gen.validate(),
            Err(ManifestError::InvalidGeneration(0))
        )
        && matches!(blank_cluster.validate(), Err(ManifestError::EmptyClusterId))
        && matches!(
            blank_topo.validate(),
            Err(ManifestError::EmptyTopologyFingerprint)
        )
        && matches!(
            unknown_active_bit.validate(),
            Err(ManifestError::InvalidActivatedBits(_))
        )
        && matches!(
            a4_in_format.validate(),
            Err(ManifestError::InvalidEverActivatedFormatBits(_))
        )
        && matches!(
            non_reader_in_floor.validate(),
            Err(ManifestError::InvalidMinReaderFloorBits(_))
        )
        && matches!(
            bad_origin_trigger.validate(),
            Err(ManifestError::InvalidHistoryBootstrapEntry)
        )
        && matches!(
            phantom_watermark.validate(),
            Err(ManifestError::EverActivatedFormatBitsNotInHistory { .. })
        )
        && reader_floor_checks_ok;
    probes.always(
        "fleet_cap.schema_v1_fail_closed_decode_and_provenance",
        decode_and_provenance_ok,
        json!({ "topology": topology.name, "seed": seed }),
    );
    if !decode_and_provenance_ok {
        oracle.record_violation(
            "fleet_cap_schema_decode",
            CLUSTER_CAPABILITIES_PATH,
            "schema v1 manifest decode/provenance checks failed",
        );
    }
    ops += 8;

    // Instantiate per-node × per-drive `SimDiskIo` ledgers across the entire `TopologySpec`.
    let node_ids = topology.node_ids();
    let mut node_disks: BTreeMap<String, Vec<Arc<SimDiskIo>>> = BTreeMap::new();
    let mut flat_disks: Vec<(String, usize, Arc<SimDiskIo>)> =
        Vec::with_capacity(topology.total_drives);
    for node_id in &node_ids {
        let mut drives = Vec::with_capacity(topology.drives_per_node);
        for d_idx in 0..topology.drives_per_node {
            let disk_label = format!("{node_id}-d{d_idx}");
            let disk = Arc::new(SimDiskIo::new(
                disk_label.clone(),
                rng.fork(&format!("disk-{disk_label}")),
            ));
            drives.push(Arc::clone(&disk));
            flat_disks.push((node_id.clone(), d_idx, disk));
        }
        node_disks.insert(node_id.clone(), drives);
    }

    // Seed generation-1 fresh manifest across every drive in the topology.
    for (_, _, disk) in &flat_disks {
        if let Err(err) = persist_manifest_atomic(disk, None, &fresh, None, 1).await {
            oracle.record_violation(
                "fleet_cap_seed_ledger",
                disk.id(),
                format!("initial manifest commit failed: {err}"),
            );
        }
        ops += 1;
    }

    let gen2_disable_a4 = match fresh.next_transition(
        fresh.activated_bits & !CAP_RPC_BODY_DIGEST_STRICT_V1,
        CapabilityActivationTrigger::KillSwitch,
        &topo_fp_v1,
        ts_base + 60,
    ) {
        Ok(m) => m,
        Err(err) => {
            oracle.record_violation(
                "fleet_cap_gen2_transition",
                CLUSTER_CAPABILITIES_PATH,
                format!("gen2 transition failed: {err}"),
            );
            return ops;
        }
    };

    let crash_windows = [
        ManifestCrashWindow::BeforeTempFsync,
        ManifestCrashWindow::BeforeRename,
        ManifestCrashWindow::AfterRenameBeforeDirFsync,
    ];
    let crash_slot = (rng.next_u64() as usize) % flat_disks.len();
    let chosen_window = crash_windows[(rng.next_u64() as usize) % crash_windows.len()];
    let bitrot_slot = if topology.parity_shards >= 1 && flat_disks.len() >= 2 {
        Some((crash_slot + 1) % flat_disks.len())
    } else {
        None
    };
    let enospc_slot = if topology.parity_shards >= 2 && flat_disks.len() >= 3 {
        Some((crash_slot + 2) % flat_disks.len())
    } else {
        None
    };

    if let Some(es) = enospc_slot {
        flat_disks[es].2.set_capacity_bytes(Some(1));
    }

    let mut disk_atomic_ok = true;
    let mut gen2_committed_count = 0usize;
    for (slot_idx, (_, _, disk)) in flat_disks.iter().enumerate() {
        let window = (slot_idx == crash_slot).then_some(chosen_window);
        let res = persist_manifest_atomic(disk, Some(&fresh), &gen2_disable_a4, window, 2).await;
        if slot_idx == crash_slot || Some(slot_idx) == enospc_slot {
            if res.is_ok() {
                disk_atomic_ok = false;
            }
        } else if res.is_ok() {
            gen2_committed_count += 1;
        } else {
            disk_atomic_ok = false;
        }
        ops += 1;
    }

    // Verify crash-interrupted drive holds strictly `fresh` or `gen2_disable_a4` (never torn/corrupt).
    let recovered_crash_slot = load_manifest_from_disk(&flat_disks[crash_slot].2).await;
    match &recovered_crash_slot {
        Ok(Some(m)) => {
            let valid_window_state = match chosen_window {
                ManifestCrashWindow::BeforeTempFsync | ManifestCrashWindow::BeforeRename => {
                    m == &fresh
                }
                ManifestCrashWindow::AfterRenameBeforeDirFsync => {
                    m == &fresh || m == &gen2_disable_a4
                }
            };
            if !valid_window_state {
                disk_atomic_ok = false;
            }
        }
        _ => disk_atomic_ok = false,
    }

    // Inject silent bitrot onto one minority drive when parity >= 1 and verify fail-closed decode.
    if let Some(bs) = bitrot_slot {
        let injected = flat_disks[bs].2.inject_bitrot(CLUSTER_CAPABILITIES_PATH);
        let corrupted_load = load_manifest_from_disk(&flat_disks[bs].2).await;
        if !injected || corrupted_load.is_ok() {
            disk_atomic_ok = false;
        }
    }

    // On multi-drive erasure sets, surviving drives still hold committed gen2 replicas.
    if flat_disks.len() > 1 && gen2_committed_count == 0 {
        disk_atomic_ok = false;
    }

    // Clear transient ENOSPC, heal/converge all drives in the topology to `gen2_disable_a4`, and reboot.
    if let Some(es) = enospc_slot {
        flat_disks[es].2.set_capacity_bytes(None);
    }
    for (_, _, disk) in &flat_disks {
        let need_heal = !matches!(load_manifest_from_disk(disk).await, Ok(Some(ref m)) if m == &gen2_disable_a4);
        if need_heal
            && persist_manifest_atomic(disk, None, &gen2_disable_a4, None, 3)
                .await
                .is_err()
        {
            disk_atomic_ok = false;
        }
        disk.crash_and_reboot();
        if load_manifest_from_disk(disk).await.as_ref() != Ok(&Some(gen2_disable_a4.clone())) {
            disk_atomic_ok = false;
        }
        ops += 1;
    }

    probes.always(
        "fleet_cap.topology_simdiskio_crash_atomic_persistence",
        disk_atomic_ok,
        json!({
            "topology": topology.name,
            "total_drives": flat_disks.len(),
            "crash_slot": crash_slot,
            "window": format!("{chosen_window:?}"),
            "bitrot_slot": bitrot_slot,
            "enospc_slot": enospc_slot,
        }),
    );
    if !disk_atomic_ok {
        oracle.record_violation(
            "fleet_cap_crash_atomic",
            CLUSTER_CAPABILITIES_PATH,
            "topology-wide SimDiskIo crash/bitrot/ENOSPC persistence broke manifest atomicity",
        );
    }

    // -------------------------------------------------------------------------
    // Part 2: CAS validation invariants (#9973 + #10050 + overflow + TriStateOverride)
    // -------------------------------------------------------------------------
    let mut forgot_watermarks = fresh.clone();
    forgot_watermarks.activated_bits = 0;
    forgot_watermarks.ever_activated_format_bits = 0;
    forgot_watermarks.min_reader_floor_bits = 0;

    let mut forgot_readers_only = fresh.clone();
    forgot_readers_only.min_reader_floor_bits = 0;

    let mut max_gen_manifest = fresh.clone();
    max_gen_manifest.generation = u64::MAX;
    let overflow_next_rejected = matches!(
        max_gen_manifest.next_transition(
            fresh.activated_bits,
            CapabilityActivationTrigger::ManualEnv,
            &topo_fp_v1,
            ts_base + 90,
        ),
        Err(ManifestError::GenerationOverflow)
    );
    let overflow_validate_rejected = matches!(
        ClusterCapabilityManifest::validate_transition(&max_gen_manifest, &fresh),
        Err(ManifestError::GenerationOverflow)
    );

    let r4812502933_and_overflow_ok = matches!(
        forgot_watermarks.validate(),
        Err(ManifestError::HistoricalFormatWatermarkMissing)
    ) && matches!(
        forgot_readers_only.validate(),
        Err(ManifestError::MissingReaderFloor)
    ) && overflow_next_rejected
        && overflow_validate_rejected;
    probes.always(
        "fleet_cap.cas_rejects_missing_historical_watermark_and_overflow",
        r4812502933_and_overflow_ok,
        json!({ "seed": seed }),
    );
    if !r4812502933_and_overflow_ok {
        oracle.record_violation(
            "fleet_cap_watermark_or_overflow",
            CLUSTER_CAPABILITIES_PATH,
            "manifest missing historical format watermark/reader floor or u64::MAX overflow was accepted",
        );
    }

    let mut deleted_history = gen2_disable_a4.clone();
    deleted_history.history.clear();
    let mut truncated_history = gen2_disable_a4.clone();
    truncated_history.history.pop();
    let mut rewritten_history = gen2_disable_a4.clone();
    rewritten_history.history[0].topology_fingerprint = "rewritten-provenance".to_string();
    let mut wrong_cluster_transition = gen2_disable_a4.clone();
    wrong_cluster_transition.cluster_id = "foreign-cluster-id".to_string();

    let gen3_enable_a4 = match gen2_disable_a4.next_transition(
        gen2_disable_a4.activated_bits | CAP_RPC_BODY_DIGEST_STRICT_V1,
        CapabilityActivationTrigger::FleetConverged,
        &topo_fp_v1,
        ts_base + 120,
    ) {
        Ok(m) => m,
        Err(err) => {
            oracle.record_violation(
                "fleet_cap_gen3_transition",
                CLUSTER_CAPABILITIES_PATH,
                format!("gen3 transition failed: {err}"),
            );
            return ops;
        }
    };
    let mut inconsistent_added_entry = gen3_enable_a4.clone();
    inconsistent_added_entry.history[2].added_bits = CAP_RPC_BODY_DIGEST_STRICT_V1 | CAP_A1_WRITER;

    let r4812502980_ok = matches!(
        ClusterCapabilityManifest::validate_transition(&fresh, &deleted_history),
        Err(ManifestError::InvalidHistoryLength {
            expected: 2,
            actual: 0
        })
    ) && matches!(
        ClusterCapabilityManifest::validate_transition(&fresh, &truncated_history),
        Err(ManifestError::InvalidHistoryLength {
            expected: 2,
            actual: 1
        })
    ) && matches!(
        ClusterCapabilityManifest::validate_transition(&fresh, &rewritten_history),
        Err(ManifestError::HistoryDeletedOrRewritten)
    ) && matches!(
        ClusterCapabilityManifest::validate_transition(&fresh, &wrong_cluster_transition),
        Err(ManifestError::ClusterIdMismatch)
    ) && matches!(
        ClusterCapabilityManifest::validate_transition(&gen2_disable_a4, &inconsistent_added_entry),
        Err(ManifestError::HistoryAddedBitsMismatch { .. })
    );
    probes.always(
        "fleet_cap.cas_rejects_deleted_truncated_rewritten_or_inconsistent_history",
        r4812502980_ok,
        json!({ "seed": seed }),
    );
    if !r4812502980_ok {
        oracle.record_violation(
            "fleet_cap_r4812502980",
            CLUSTER_CAPABILITIES_PATH,
            "CAS transition allowed deleted, truncated, rewritten, or inconsistent history",
        );
    }

    // A4 reversibility + TriStateOverride kill-switch & inverted-polarity resolution.
    let a4_reversible_ok = gen2_disable_a4.ever_activated_format_bits
        == fresh.ever_activated_format_bits
        && gen2_disable_a4.min_reader_floor_bits == fresh.min_reader_floor_bits
        && gen3_enable_a4.ever_activated_format_bits == fresh.ever_activated_format_bits
        && gen3_enable_a4.min_reader_floor_bits == fresh.min_reader_floor_bits
        && (gen2_disable_a4.activated_bits & CAP_RPC_BODY_DIGEST_STRICT_V1) == 0
        && (gen3_enable_a4.activated_bits & CAP_RPC_BODY_DIGEST_STRICT_V1) != 0;

    let tri_state_ok = TriStateOverride::parse_str(None) == Ok(TriStateOverride::Auto)
        && TriStateOverride::parse_str(Some("  auto ")) == Ok(TriStateOverride::Auto)
        && TriStateOverride::parse_str(Some("enabled")) == Ok(TriStateOverride::ForceTrue)
        && TriStateOverride::parse_str(Some("disabled")) == Ok(TriStateOverride::ForceFalse)
        && TriStateOverride::parse_str(Some("bogus")).is_err()
        && TriStateOverride::parse_named_str(Some("strict"), "strict", "permissive")
            == Ok(TriStateOverride::ForceTrue)
        && TriStateOverride::parse_named_str(Some("permissive"), "strict", "permissive")
            == Ok(TriStateOverride::ForceFalse)
        && !TriStateOverride::ForceFalse.resolve_effective(true, true)
        && TriStateOverride::ForceTrue.resolve_effective(false, false)
        && TriStateOverride::Auto.resolve_effective(true, false)
        && !TriStateOverride::Auto.resolve_effective(false, false)
        // Inverted polarity (`RUSTFS_ENCRYPTION_LEGACY_NONCE_FALLBACK` vs `CAP_POLICY_DISABLE_LEGACY_NONCE_FALLBACK`):
        && TriStateOverride::Auto.invert().resolve_effective(true, false)
        && !TriStateOverride::Auto.invert().resolve_effective(false, false)
        && !TriStateOverride::ForceTrue.invert().resolve_effective(true, false)
        && TriStateOverride::ForceFalse.invert().resolve_effective(false, false);

    probes.always(
        "fleet_cap.a4_reversible_and_tri_state_override_precedence",
        a4_reversible_ok && tri_state_ok,
        json!({ "ever_format_bits": gen3_enable_a4.ever_activated_format_bits }),
    );
    if !(a4_reversible_ok && tri_state_ok) {
        oracle.record_violation(
            "fleet_cap_a4_or_tristate",
            CLUSTER_CAPABILITIES_PATH,
            "A4 reversibility or TriStateOverride resolution violated invariants",
        );
    }
    ops += 8;

    // -------------------------------------------------------------------------
    // Part 3: Fence-hardened seqlock runtime monotonic reloads & tear-freedom
    // -------------------------------------------------------------------------
    let clock = SimClock::new();
    let runtime = Arc::new(FleetCapabilityRuntime::new());
    let gen4 = match gen3_enable_a4.next_transition(
        gen3_enable_a4.activated_bits | CAP_POLICY_KMS_ENFORCE_SSE_KEY_POLICY,
        CapabilityActivationTrigger::ManualEnv,
        &topo_fp_v1,
        ts_base + 180,
    ) {
        Ok(m) => m,
        Err(err) => {
            oracle.record_violation(
                "fleet_cap_gen4_transition",
                CLUSTER_CAPABILITIES_PATH,
                format!("gen4 transition failed: {err}"),
            );
            return ops;
        }
    };

    // Distinct `activated_bits` for every generation `1..=4` so torn `(generation, activated_bits)` pairs are detectable.
    let gen3_distinct = match gen2_disable_a4.next_transition(
        (gen2_disable_a4.activated_bits | CAP_RPC_BODY_DIGEST_STRICT_V1)
            & !CAP_POLICY_BUCKET_CONFIG_PARSE_STRICT,
        CapabilityActivationTrigger::ManualEnv,
        &topo_fp_v1,
        ts_base + 150,
    ) {
        Ok(m) => m,
        Err(err) => {
            oracle.record_violation(
                "fleet_cap_gen3_distinct",
                CLUSTER_CAPABILITIES_PATH,
                format!("gen3_distinct failed: {err}"),
            );
            return ops;
        }
    };
    let gen4_distinct = match gen3_distinct.next_transition(
        gen3_distinct.activated_bits
            | CAP_POLICY_BUCKET_CONFIG_PARSE_STRICT
            | CAP_POLICY_KMS_ENFORCE_SSE_KEY_POLICY,
        CapabilityActivationTrigger::ManualEnv,
        &topo_fp_v1,
        ts_base + 210,
    ) {
        Ok(m) => m,
        Err(err) => {
            oracle.record_violation(
                "fleet_cap_gen4_distinct",
                CLUSTER_CAPABILITIES_PATH,
                format!("gen4_distinct failed: {err}"),
            );
            return ops;
        }
    };

    let expected_bits_by_gen: BTreeMap<u64, u64> = BTreeMap::from([
        (0, 0),
        (1, fresh.activated_bits),
        (2, gen2_disable_a4.activated_bits),
        (3, gen3_distinct.activated_bits),
        (4, gen4_distinct.activated_bits),
    ]);
    let below_floor_rejected = matches!(
        runtime.reload_for_local_reader(&fresh, CAP_A1_READER),
        Err(ManifestError::LocalReaderBelowFloor { .. })
    ) && runtime.snapshot().generation == 0;

    let manifests = [
        fresh.clone(),
        gen2_disable_a4.clone(),
        gen3_distinct.clone(),
        gen4_distinct.clone(),
    ];
    let delays_ms = [
        12 + (rng.next_u64() % 35),
        4 + (rng.next_u64() % 35),
        1 + (rng.next_u64() % 15),
        3 + (rng.next_u64() % 20),
    ];
    let observed_snaps = Arc::new(Mutex::new(Vec::<RuntimeCapabilitySnapshot>::new()));
    let mut reload_tasks = Vec::with_capacity(5);
    for (m, d) in manifests.into_iter().zip(delays_ms) {
        let rt = Arc::clone(&runtime);
        let clk = clock.clone();
        let obs = Arc::clone(&observed_snaps);
        reload_tasks.push(tokio::spawn(async move {
            clk.sleep(Duration::from_millis(d)).await;
            let res = rt.reload(&m);
            assert!(res.is_ok(), "valid manifest reload failed: {res:?}");
            obs.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(rt.snapshot());
        }));
    }
    {
        let rt = Arc::clone(&runtime);
        let clk = clock.clone();
        let obs = Arc::clone(&observed_snaps);
        reload_tasks.push(tokio::spawn(async move {
            for _ in 0..25 {
                clk.sleep(Duration::from_millis(2)).await;
                obs.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(rt.snapshot());
            }
        }));
    }
    let reloads_finished = clock
        .drive_until(Duration::from_secs(5), || {
            reload_tasks.iter().all(|h| h.is_finished())
        })
        .await;
    for h in reload_tasks {
        h.await.expect("runtime reload task must not panic");
    }
    let snaps_vec = observed_snaps
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let monotonic_observed = snaps_vec
        .windows(2)
        .all(|w| w[0].generation <= w[1].generation);
    let zero_pair_tear = snaps_vec
        .iter()
        .all(|s| expected_bits_by_gen.get(&s.generation) == Some(&s.activated_bits));
    let final_snap = runtime.snapshot();
    let runtime_ok = below_floor_rejected
        && reloads_finished
        && monotonic_observed
        && zero_pair_tear
        && final_snap.generation == 4
        && final_snap.activated_bits == gen4.activated_bits;
    probes.always(
        "fleet_cap.runtime_seqlock_monotonic_concurrent_reloads_zero_tear",
        runtime_ok,
        json!({ "samples": snaps_vec.len(), "final_gen": final_snap.generation }),
    );
    if !runtime_ok {
        oracle.record_violation(
            "fleet_cap_runtime_seqlock",
            "FleetCapabilityRuntime",
            "concurrent reload regressed generation, tore (gen, bits), or failed to converge",
        );
    }
    ops += 6;

    // -------------------------------------------------------------------------
    // Part 4: Observe-only authenticated RPC capability exchange, mutating RPC
    // isolation, SimNetwork fault schedule, stale-epoch & topology cutover fencing
    // -------------------------------------------------------------------------
    let net = SimNetwork::new(clock.clone(), rng.fork("net"));
    let hmac_key = b"rustfs-dst-fleet-cap-hmac-key-v1".to_vec();
    let audience = "rustfs-internode-rpc";
    let local_id = node_ids[0].clone();

    let mut remote_cap_peers: Vec<(String, CapabilityRpcPeer, Vec<Arc<SimDiskIo>>)> = Vec::new();
    for (idx, peer_node_id) in node_ids.iter().enumerate() {
        let peer_disks = node_disks.get(peer_node_id).cloned().unwrap_or_default();
        let peer = CapabilityRpcPeer::new(
            clock.clone(),
            peer_disks.clone(),
            hmac_key.clone(),
            audience,
            10 + (idx as u64),
            topo_fp_v1.clone(),
            (LOCAL_SUPPORTED_READER_MASK, gen4.activated_bits),
        );
        net.register(peer_node_id.clone(), Arc::new(peer.clone()));
        if peer_node_id != &local_id {
            remote_cap_peers.push((peer_node_id.clone(), peer, peer_disks));
        }
    }
    // On single-node topologies (`1x1`, `1x4`), register an expansion/rolling-upgrade peer `"n2-joining"`
    // so `from != to` exercises `SimNetwork` link faults identically to multi-node topologies.
    if remote_cap_peers.is_empty() {
        let join_disk = Arc::new(SimDiskIo::new("n2-joining-d0", rng.fork("disk-n2-joining")));
        let join_disks = vec![join_disk];
        let join_peer = CapabilityRpcPeer::new(
            clock.clone(),
            join_disks.clone(),
            hmac_key.clone(),
            audience,
            10,
            topo_fp_v1.clone(),
            (LOCAL_SUPPORTED_READER_MASK, gen4.activated_bits),
        );
        net.register("n2-joining", Arc::new(join_peer.clone()));
        remote_cap_peers.push(("n2-joining".to_string(), join_peer, join_disks));
    }

    let peer_legacy_id = "peer-legacy-10x";
    let legacy_disk = Arc::new(SimDiskIo::new("peer-legacy-d0", rng.fork("disk-legacy")));
    let peer_legacy = CapabilityRpcPeer::new(
        clock.clone(),
        vec![Arc::clone(&legacy_disk)],
        hmac_key.clone(),
        audience,
        7,
        topo_fp_v1.clone(),
        (0, 0),
    );
    peer_legacy.set_behavior(PeerCapabilityBehavior::Legacy10xOmitted);
    net.register(peer_legacy_id, Arc::new(peer_legacy.clone()));

    let channel = ReplayScopeChannel::new(
        local_id.clone(),
        hmac_key.clone(),
        audience,
        1,
        topo_fp_v1.clone(),
    );

    // 4a. Valid bound proof across every remote peer in the topology -> Supported.
    let mut supported_all_ok = true;
    for (peer_id, peer_srv, _) in &remote_cap_peers {
        let expected_epoch = peer_srv.boot_epoch();
        match channel.call_peer(&net, peer_id, b"ping-valid").await {
            Ok(out) => {
                let obs_ok = channel.observation(peer_id)
                    == Some(PeerFleetCapabilityObservation::Supported {
                        boot_epoch: expected_epoch,
                        reader_bits: LOCAL_SUPPORTED_READER_MASK,
                        writer_bits: gen4.activated_bits,
                    });
                if out.body != b"ping-valid" || !obs_ok {
                    supported_all_ok = false;
                }
            }
            Err(_) => supported_all_ok = false,
        }
        ops += 1;
    }
    probes.always(
        "fleet_cap.rpc_supported_across_topology_peers",
        supported_all_ok,
        json!({ "topology": topology.name, "remote_peers": remote_cap_peers.len() }),
    );
    if !supported_all_ok {
        oracle.record_violation(
            "fleet_cap_rpc_supported",
            &local_id,
            "valid bound capability proof did not produce Supported across topology peers",
        );
    }

    let primary_peer_id = remote_cap_peers[0].0.clone();
    let primary_peer = remote_cap_peers[0].1.clone();
    let primary_peer_disks = remote_cap_peers[0].2.clone();
    let primary_epoch = primary_peer.boot_epoch();
    let conn_handle_before = channel.connection_handle(&primary_peer_id);

    // 4b. `1.0.x` legacy peer omitting capability headers -> verifies `#3201` authenticated
    // `boot_epoch = 7` before recording `Unsupported { boot_epoch: 7 }`, while a forged
    // boot-epoch proof with omitted capability headers is rejected pre-capability-inspection!
    let legacy_res = channel
        .call_peer(&net, peer_legacy_id, b"ping-legacy")
        .await;
    let legacy_mut = RenameDataRpcPayload {
        disk_index: 0,
        staging_path: ".rustfs.sys/tmp/legacy-stage.part".to_string(),
        committed_path: "bucket-a/obj-legacy/part.1".to_string(),
        data: b"legacy-10x-mutating-shard".to_vec(),
    };
    let legacy_rename_res = channel
        .call_rename_data(&net, peer_legacy_id, &legacy_mut, true)
        .await;
    let legacy_disk_ok = legacy_disk
        .read_file(&legacy_mut.committed_path)
        .await
        .is_ok_and(|b| b.as_ref() == legacy_mut.data.as_slice());

    let peer_forged_id = "peer-forged-epoch";
    let peer_forged = CapabilityRpcPeer::new(
        clock.clone(),
        Vec::new(),
        hmac_key.clone(),
        audience,
        7,
        topo_fp_v1.clone(),
        (0, 0),
    );
    peer_forged.set_behavior(PeerCapabilityBehavior::ForgedBootEpochProofOmittedCaps(999));
    net.register(peer_forged_id, Arc::new(peer_forged));
    let forged_res = channel
        .call_peer(&net, peer_forged_id, b"ping-forged")
        .await;

    let legacy_auth_ok = legacy_res.as_ref().is_ok_and(|o| o.body == b"ping-legacy")
        && legacy_rename_res
            .as_ref()
            .is_ok_and(|o| o.body == b"rename-committed")
        && legacy_disk_ok
        && channel.observation(peer_legacy_id)
            == Some(PeerFleetCapabilityObservation::Unsupported { boot_epoch: 7 })
        && channel.msgpack_capability(peer_legacy_id)
            == Some(PeerMsgpackCapability::Capable { boot_epoch: 7 })
        && forged_res
            .as_ref()
            .is_ok_and(|o| o.unauthenticated_boot_epoch && o.body == b"ping-forged")
        && channel.observation(peer_forged_id).is_none()
        && channel.peer_boot_epoch(peer_forged_id).is_none();
    probes.always(
        "fleet_cap.rpc_10x_omitted_verifies_authenticated_boot_epoch",
        legacy_auth_ok,
        json!({ "topology": topology.name }),
    );
    if !legacy_auth_ok {
        oracle.record_violation(
            "fleet_cap_rpc_legacy_boot_epoch_auth",
            peer_legacy_id,
            "1.0.x omitted headers failed boot_epoch auth or accepted forged boot_epoch",
        );
    }
    ops += 3;

    // 4c. Negative wire behaviors (including uppercase hex `A-F` and wrong-topology HMAC mismatch
    // without plaintext topology pre-check) -> Rejected without failing Probe OR mutating `RenameData`
    // RPCs, without evicting connections, and without breaking msgpack capability!
    let neg_behaviors = [
        (
            PeerCapabilityBehavior::UppercaseHexBitset,
            Some("non-lowercase-hex-bitset"),
        ),
        (
            PeerCapabilityBehavior::TamperedBitset,
            Some("hmac-proof-mismatch"),
        ),
        (
            PeerCapabilityBehavior::TamperedProof,
            Some("hmac-proof-mismatch"),
        ),
        (
            PeerCapabilityBehavior::WrongTopology(topo_fp_conflict.clone()),
            Some("hmac-proof-mismatch"),
        ),
        (
            PeerCapabilityBehavior::WrongAudience("wrong-aud".to_string()),
            Some("hmac-proof-mismatch"),
        ),
        (
            PeerCapabilityBehavior::WrongChallenge("wrong-chal".to_string()),
            Some("hmac-proof-mismatch"),
        ),
        (
            PeerCapabilityBehavior::WrongBootEpoch(999),
            Some("hmac-proof-mismatch"),
        ),
        (
            PeerCapabilityBehavior::PartialBitsetOnly,
            Some("partial-or-duplicate-capability-headers"),
        ),
        (
            PeerCapabilityBehavior::PartialProofOnly,
            Some("partial-or-duplicate-capability-headers"),
        ),
        (
            PeerCapabilityBehavior::UnknownVersion,
            Some("unsupported-bitset-version"),
        ),
        (
            PeerCapabilityBehavior::DuplicateBitsetHeaders,
            Some("partial-or-duplicate-capability-headers"),
        ),
    ];
    let mut neg_and_mutating_ok = true;
    for (idx, (beh, expected_reason)) in neg_behaviors.into_iter().enumerate() {
        primary_peer.set_behavior(beh);
        let probe_payload = format!("neg-{idx}");
        match channel
            .call_peer(&net, &primary_peer_id, probe_payload.as_bytes())
            .await
        {
            Ok(outcome) => {
                let reason_matches = match channel.observation(&primary_peer_id) {
                    Some(PeerFleetCapabilityObservation::Rejected {
                        boot_epoch,
                        ref reason,
                    }) => {
                        boot_epoch == primary_epoch
                            && expected_reason.is_none_or(|exp| reason == exp)
                    }
                    _ => false,
                };
                let conn_kept = Some(outcome.connection_handle_id) == conn_handle_before;
                if outcome.body != probe_payload.as_bytes() || !reason_matches || !conn_kept {
                    neg_and_mutating_ok = false;
                }
            }
            Err(_) => neg_and_mutating_ok = false,
        }

        // Exercise mutating `RenameData` + msgpack capability on key negative behaviors
        // (`UppercaseHexBitset`, `TamperedBitset`, `WrongTopology`, `PartialBitsetOnly`).
        if idx < 4 {
            let disk_idx = idx % primary_peer_disks.len();
            let shard_bytes = format!("shard-{}-idx-{idx}-seed-{seed}", topology.name).into_bytes();
            let committed_path = format!("bucket-cap/obj-{idx}/part.1");
            let rename_req = RenameDataRpcPayload {
                disk_index: disk_idx,
                staging_path: format!(".rustfs.sys/tmp/stage-{idx}.part"),
                committed_path: committed_path.clone(),
                data: shard_bytes.clone(),
            };
            match channel
                .call_rename_data(&net, &primary_peer_id, &rename_req, true)
                .await
            {
                Ok(out) => {
                    primary_peer_disks[disk_idx].crash_and_reboot();
                    let read_ok = primary_peer_disks[disk_idx]
                        .read_file(&committed_path)
                        .await
                        .is_ok_and(|b| b.as_ref() == shard_bytes.as_slice());
                    let msgpack_ok = channel.msgpack_capability(&primary_peer_id)
                        == Some(PeerMsgpackCapability::Capable {
                            boot_epoch: primary_epoch,
                        });
                    let conn_kept = Some(out.connection_handle_id) == conn_handle_before;
                    if out.body != b"rename-committed" || !read_ok || !msgpack_ok || !conn_kept {
                        neg_and_mutating_ok = false;
                    }
                }
                Err(_) => neg_and_mutating_ok = false,
            }
        }
        ops += 2;
    }

    probes.always(
        "fleet_cap.rpc_rejected_lowercase_hex_hmac_topo_and_mutating_rpc_isolated",
        neg_and_mutating_ok,
        json!({
            "topology": topology.name,
            "conn_preserved": channel.connection_handle(&primary_peer_id) == conn_handle_before,
        }),
    );
    if !neg_and_mutating_ok {
        oracle.record_violation(
            "fleet_cap_rpc_rejected_or_mutation_isolation",
            &primary_peer_id,
            "negative capability proof failed lowercase-hex/HMAC check, broke RenameData/msgpack, or evicted connection",
        );
    }

    // 4d. `SimNetwork` faults (symmetric partition, one-way asymmetric cut, packet drop,
    // post-apply reply drop, jitter/clog), same-epoch reordering, topology conflict & live
    // multi-pool topology cutover, AND stale boot-epoch fencing!
    primary_peer.set_behavior(PeerCapabilityBehavior::Normal);
    let _ = channel
        .call_peer(&net, &primary_peer_id, b"restore-supported")
        .await;

    // (i) Symmetric partition -> NetError::Partitioned without evicting connection or corrupting cache.
    net.partition_groups(
        std::slice::from_ref(&local_id),
        std::slice::from_ref(&primary_peer_id),
    );
    let sym_part_res = channel
        .call_peer(&net, &primary_peer_id, b"during-sym-partition")
        .await;
    let sym_part_ok = matches!(sym_part_res, Err(NetError::Partitioned { .. }))
        && channel.connection_handle(&primary_peer_id) == conn_handle_before
        && matches!(
            channel.observation(&primary_peer_id),
            Some(PeerFleetCapabilityObservation::Supported { .. })
        );
    net.heal_all();

    // (ii) One-way asymmetric cut (`local -> peer` blocked while `peer -> local` remains open):
    // outbound `local -> peer` fails before transit (`Partitioned`), whereas reverse mutating RPC
    // `peer -> local` traverses the open link and commits on `local`'s disk before its reply is
    // dropped on the cut `local -> peer` return link (`ReplyLost`), then succeeds after heal.
    net.partition_one_way(&local_id, &primary_peer_id);
    let one_way_fwd = channel
        .call_peer(&net, &primary_peer_id, b"during-one-way-cut")
        .await;
    let rev_channel = ReplayScopeChannel::new(
        primary_peer_id.clone(),
        hmac_key.clone(),
        audience,
        1,
        topo_fp_v1.clone(),
    );
    let one_way_mut = RenameDataRpcPayload {
        disk_index: 0,
        staging_path: ".rustfs.sys/tmp/one-way-rev.part".to_string(),
        committed_path: "bucket-cap/one-way-rev/part.1".to_string(),
        data: b"reverse-link-open-applied".to_vec(),
    };
    let one_way_rev = rev_channel
        .call_rename_data(&net, &local_id, &one_way_mut, false)
        .await;
    let local_disk0 = &node_disks[&local_id][0];
    let one_way_applied_on_local = local_disk0
        .read_file(&one_way_mut.committed_path)
        .await
        .is_ok_and(|b| b.as_ref() == one_way_mut.data.as_slice());
    net.heal_all();
    let one_way_healed = rev_channel
        .call_peer(&net, &local_id, b"reverse-healed")
        .await;
    let one_way_ok = matches!(one_way_fwd, Err(NetError::Partitioned { .. }))
        && matches!(one_way_rev, Err(NetError::ReplyLost { .. }))
        && one_way_applied_on_local
        && one_way_healed.is_ok();

    // (iii) Request packet drop & post-apply reply drop on `RenameData`, followed by clean retry.
    net.set_link_profile(
        &local_id,
        &primary_peer_id,
        LinkFaultProfile {
            drop_prob: 1.0,
            ..LinkFaultProfile::default()
        },
    );
    let pkt_drop_res = channel
        .call_peer(&net, &primary_peer_id, b"dropped-packet")
        .await;
    net.set_link_profile(
        &local_id,
        &primary_peer_id,
        LinkFaultProfile {
            post_apply_reply_drop_prob: 1.0,
            min_delay_ms: 3,
            max_delay_ms: 9,
            ..LinkFaultProfile::default()
        },
    );
    let reply_lost_mut = RenameDataRpcPayload {
        disk_index: 0,
        staging_path: ".rustfs.sys/tmp/reply-lost.part".to_string(),
        committed_path: "bucket-cap/reply-lost/part.1".to_string(),
        data: b"committed-despite-lost-reply".to_vec(),
    };
    let reply_drop_res = {
        let ch = channel.clone();
        let n = net.clone();
        let p = primary_peer_id.clone();
        let m = reply_lost_mut.clone();
        drive_call(&clock, Duration::from_secs(5), async move {
            ch.call_rename_data(&n, &p, &m, true).await
        })
        .await
    };
    net.set_link_profile(
        &local_id,
        &primary_peer_id,
        LinkFaultProfile {
            min_delay_ms: 2,
            max_delay_ms: 6,
            ..LinkFaultProfile::default()
        },
    );
    let retry_after_drops = {
        let ch = channel.clone();
        let n = net.clone();
        let p = primary_peer_id.clone();
        let m = reply_lost_mut.clone();
        drive_call(&clock, Duration::from_secs(5), async move {
            ch.call_rename_data(&n, &p, &m, true).await
        })
        .await
    };
    let drop_and_retry_ok = matches!(pkt_drop_res, Err(NetError::PacketDropped { .. }))
        && matches!(reply_drop_res, Err(NetError::ReplyLost { .. }))
        && retry_after_drops.is_ok()
        && primary_peer_disks[0]
            .read_file(&reply_lost_mut.committed_path)
            .await
            .is_ok_and(|b| b.as_ref() == reply_lost_mut.data.as_slice());
    if sym_part_ok && one_way_ok && drop_and_retry_ok {
        probes.reachable(
            "fleet_cap.simnet_fault_recovery_and_rename_data_committed",
            json!({ "topology": topology.name }),
        );
    }
    net.heal_all();
    ops += 6;

    // (iv) Same-epoch reordered older response: `seq_old` (45ms, W1) vs `seq_new` (5ms, W2).
    let w1 = PERSISTENT_FORMAT_WRITE_MASK;
    let w2 = PERSISTENT_FORMAT_WRITE_MASK | CAP_RPC_BODY_DIGEST_STRICT_V1;
    primary_peer.set_writer_bits(w1);
    primary_peer.set_delay_ms(45);
    let prep_old = channel.prepare_request(&primary_peer_id, b"old-seq");
    let net_old = net.clone();
    let from_old = channel.local_node();
    let chan_old = channel.clone();
    let peer_old = primary_peer_id.clone();
    let h_old = tokio::spawn(async move {
        let resp = net_old
            .call(&from_old, &peer_old, prep_old.frame.clone())
            .await?;
        chan_old.complete_response(&peer_old, &prep_old, resp)
    });

    let _ = clock.drive_until(Duration::from_millis(2), || false).await;
    primary_peer.set_writer_bits(w2);
    primary_peer.set_delay_ms(5);
    let prep_new = channel.prepare_request(&primary_peer_id, b"new-seq");
    let net_new = net.clone();
    let from_new = channel.local_node();
    let chan_new = channel.clone();
    let peer_new = primary_peer_id.clone();
    let h_new = tokio::spawn(async move {
        let resp = net_new
            .call(&from_new, &peer_new, prep_new.frame.clone())
            .await?;
        chan_new.complete_response(&peer_new, &prep_new, resp)
    });

    let reorder_done = clock
        .drive_until(Duration::from_secs(5), || {
            h_old.is_finished() && h_new.is_finished()
        })
        .await;
    let out_old = h_old
        .await
        .expect("join old reorder task")
        .expect("old call ok");
    let out_new = h_new
        .await
        .expect("join new reorder task")
        .expect("new call ok");
    let reordered_ignored_ok = reorder_done
        && !out_new.ignored_reordered_older
        && out_old.ignored_reordered_older
        && channel.ignored_reordered_count() >= 1
        && channel.observation(&primary_peer_id)
            == Some(PeerFleetCapabilityObservation::Supported {
                boot_epoch: primary_epoch,
                reader_bits: LOCAL_SUPPORTED_READER_MASK,
                writer_bits: w2,
            });

    // (v) Topology conflict: peer switches to foreign topology -> HMAC proof mismatch invalidates Supported!
    primary_peer.set_delay_ms(0);
    primary_peer.set_topology_fingerprint(topo_fp_conflict);
    let conflict_res = channel
        .call_peer(&net, &primary_peer_id, b"topo-conflict")
        .await;
    let conflict_invalidated_ok = conflict_res.is_ok()
        && matches!(
            channel.observation(&primary_peer_id),
            Some(PeerFleetCapabilityObservation::Rejected { ref reason, .. })
                if reason == "hmac-proof-mismatch"
        );

    // (vi) Live multi-pool topology cutover invalidation + pre-cutover in-flight discard.
    primary_peer.set_topology_fingerprint(topo_fp_v1);
    let _ = channel
        .call_peer(&net, &primary_peer_id, b"pre-cutover-supported")
        .await;
    primary_peer.set_delay_ms(35);
    let prep_inflight = channel.prepare_request(&primary_peer_id, b"inflight-pre-cutover");
    let net_in = net.clone();
    let from_in = channel.local_node();
    let chan_in = channel.clone();
    let peer_in = primary_peer_id.clone();
    let h_inflight = tokio::spawn(async move {
        let resp = net_in
            .call(&from_in, &peer_in, prep_inflight.frame.clone())
            .await?;
        chan_in.complete_response(&peer_in, &prep_inflight, resp)
    });
    let _ = clock.drive_until(Duration::from_millis(5), || false).await;

    channel.cutover_topology(2, topo_fp_v2.clone());
    for (_, peer_srv, _) in &remote_cap_peers {
        peer_srv.set_topology_fingerprint(topo_fp_v2.clone());
    }
    peer_legacy.set_topology_fingerprint(topo_fp_v2.clone());
    primary_peer.set_delay_ms(0);
    let cleared_on_cutover = channel.observation(&primary_peer_id).is_none()
        && channel.observation(peer_legacy_id).is_none();

    let cutover_done = clock
        .drive_until(Duration::from_secs(5), || h_inflight.is_finished())
        .await;
    let out_inflight = h_inflight
        .await
        .expect("join inflight cutover task")
        .expect("inflight call ok");

    // Re-populate v2 observation at `primary_epoch` first.
    let post_cutover_ok = channel
        .call_peer(&net, &primary_peer_id, b"post-cutover-v2")
        .await;

    // (vii) Stale boot-epoch fencing:
    //   a) Delayed response from older epoch (`primary_epoch`) arriving AFTER peer bumped to
    //      `next_epoch = primary_epoch + 10` (`sent_boot_epoch != current` AND `resp.boot_epoch < prev`).
    //   b) Response carrying lower `resp.boot_epoch < prev.boot_epoch` even when `sent_boot_epoch == current`.
    //   c) Request prepared under `sent_boot_epoch = Some(primary_epoch)` before promotion that
    //      reached peer after reboot (`resp.boot_epoch == next_epoch`, fenced via `sent_boot_epoch != current`).
    let next_epoch = primary_epoch + 10;
    primary_peer.set_writer_bits(w1);
    primary_peer.set_delay_ms(50);
    let prep_stale_epoch_old = channel.prepare_request(&primary_peer_id, b"delayed-old-epoch");
    let prep_stale_sent_only = channel.prepare_request(&primary_peer_id, b"stale-sent-epoch");
    let net_se = net.clone();
    let from_se = channel.local_node();
    let chan_se = channel.clone();
    let peer_se = primary_peer_id.clone();
    let h_stale_epoch = tokio::spawn(async move {
        let resp = net_se
            .call(&from_se, &peer_se, prep_stale_epoch_old.frame.clone())
            .await?;
        chan_se.complete_response(&peer_se, &prep_stale_epoch_old, resp)
    });

    // Let `h_stale_epoch` enter peer handler under `primary_epoch`, then reboot peer to `next_epoch`!
    let _ = clock.drive_until(Duration::from_millis(2), || false).await;
    primary_peer.bump_boot_epoch(next_epoch);
    primary_peer.set_writer_bits(gen4.activated_bits);
    primary_peer.set_delay_ms(4);
    let promoted_res = {
        let ch = channel.clone();
        let n = net.clone();
        let p = primary_peer_id.clone();
        drive_call(&clock, Duration::from_secs(5), async move {
            ch.call_peer(&n, &p, b"promote-next-epoch").await
        })
        .await
    };

    // Send `prep_stale_sent_only` (whose `sent_boot_epoch` was `Some(primary_epoch)`) to the
    // already-rebooted peer (`resp.boot_epoch == next_epoch`, testing `sent_boot_epoch != current` alone).
    let resp_stale_sent_only = {
        let n = net.clone();
        let from = local_id.clone();
        let p = primary_peer_id.clone();
        let frame = prep_stale_sent_only.frame.clone();
        drive_call(&clock, Duration::from_secs(5), async move {
            n.call(&from, &p, frame).await
        })
        .await
        .expect("stale sent call")
    };
    let out_stale_sent_only = channel
        .complete_response(
            &primary_peer_id,
            &prep_stale_sent_only,
            resp_stale_sent_only,
        )
        .expect("complete stale sent");

    // Wait for delayed `h_stale_epoch` (`resp.boot_epoch == primary_epoch < next_epoch`) to arrive.
    let stale_done = clock
        .drive_until(Duration::from_secs(5), || h_stale_epoch.is_finished())
        .await;
    let out_stale_epoch = h_stale_epoch
        .await
        .expect("join stale epoch task")
        .expect("stale epoch outcome");

    // Test `resp.boot_epoch < prev.boot_epoch` alone when `sent_boot_epoch == Some(next_epoch)`.
    primary_peer.set_delay_ms(0);
    let prep_at_next = channel.prepare_request(&primary_peer_id, b"regressed-peer-epoch");
    primary_peer.bump_boot_epoch(next_epoch - 1);
    primary_peer.set_writer_bits(w1);
    let resp_regressed = net
        .call(&local_id, &primary_peer_id, prep_at_next.frame.clone())
        .await
        .expect("regressed epoch call");
    let out_regressed = channel
        .complete_response(&primary_peer_id, &prep_at_next, resp_regressed)
        .expect("complete regressed epoch");
    primary_peer.bump_boot_epoch(next_epoch);
    primary_peer.set_writer_bits(gen4.activated_bits);

    let stale_fencing_ok = promoted_res.is_ok()
        && stale_done
        && out_stale_epoch.fenced_stale_epoch
        && out_stale_sent_only.fenced_stale_epoch
        && out_regressed.fenced_stale_epoch
        && channel.fenced_stale_epoch_count() >= 3
        && channel.observation(&primary_peer_id)
            == Some(PeerFleetCapabilityObservation::Supported {
                boot_epoch: next_epoch,
                reader_bits: LOCAL_SUPPORTED_READER_MASK,
                writer_bits: gen4.activated_bits,
            });
    if stale_fencing_ok && out_inflight.discarded_pre_cutover {
        probes.reachable(
            "fleet_cap.stale_boot_epoch_and_pre_cutover_fenced",
            json!({
                "fenced_stale_epoch": channel.fenced_stale_epoch_count(),
                "discarded_pre_cutover": channel.discarded_pre_cutover_count(),
            }),
        );
    }

    let simnet_cutover_and_fencing_ok = sym_part_ok
        && one_way_ok
        && drop_and_retry_ok
        && reordered_ignored_ok
        && conflict_invalidated_ok
        && cleared_on_cutover
        && cutover_done
        && out_inflight.discarded_pre_cutover
        && post_cutover_ok.is_ok()
        && stale_fencing_ok;
    probes.always(
        "fleet_cap.rpc_simnet_faults_cutover_reordering_and_stale_epoch_fenced",
        simnet_cutover_and_fencing_ok,
        json!({
            "topology": topology.name,
            "discarded_pre_cutover": channel.discarded_pre_cutover_count(),
            "fenced_stale_epoch": channel.fenced_stale_epoch_count(),
            "ignored_reordered": channel.ignored_reordered_count(),
        }),
    );
    if !simnet_cutover_and_fencing_ok {
        oracle.record_violation(
            "fleet_cap_simnet_cutover_or_epoch_fence",
            &primary_peer_id,
            "SimNetwork faults, topology cutover, same-epoch reordering, or stale boot_epoch fence failed",
        );
    }
    ops += 14;

    // -------------------------------------------------------------------------
    // Part 5: Negative Controls proving every unpatched mutant fails
    // -------------------------------------------------------------------------
    let neg_controls_ok = run_negative_protocol_controls(&clock, &rng).await;
    probes.always(
        "fleet_cap.negative_controls_detect_protocol_mutants",
        neg_controls_ok,
        json!({ "topology": topology.name }),
    );
    if !neg_controls_ok {
        oracle.record_violation(
            "fleet_cap_negative_controls",
            "mutant_suite",
            "one or more negative-control protocol mutants failed to trigger invariant detection",
        );
    }
    ops += 5;

    // Fold every topology node/drive ledger digest and `SimNetwork` trace into `trace`
    // so `1x1`, `1x4`, `3x1`, `3x2`, `4x2`, and `4x4` produce distinct deterministic hashes.
    let mut media_hasher = Sha256::new();
    for (n_id, d_idx, disk) in &flat_disks {
        media_hasher.update(n_id.as_bytes());
        media_hasher.update((*d_idx as u64).to_le_bytes());
        media_hasher.update(disk.durable_state_hash());
    }
    for (_, _, p_disks) in &remote_cap_peers {
        for disk in p_disks {
            media_hasher.update(disk.id().as_bytes());
            media_hasher.update(disk.durable_state_hash());
        }
    }
    media_hasher.update(legacy_disk.durable_state_hash());
    let media_fp = hex_encode(&<[u8; 32]>::from(media_hasher.finalize()));

    let net_events = net.trace_snapshot();
    trace.push(format!(
        "fleet-cap:topo={}:nodes={}:drives={}:window={chosen_window:?}:net_events={}:discarded={}:stale_fenced={}:reordered={}:media={media_fp}",
        topology.name,
        topology.nodes,
        topology.total_drives,
        net_events.len(),
        channel.discarded_pre_cutover_count(),
        channel.fenced_stale_epoch_count(),
        channel.ignored_reordered_count(),
    ));
    ops
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;

    fn sample_fresh() -> ClusterCapabilityManifest {
        ClusterCapabilityManifest::new_fresh("cluster-9973", "topo-v1", 1_764_920_000)
            .expect("valid fresh manifest")
    }

    #[test]
    fn schema_v1_validates_identity_provenance_unknown_bits_phantom_watermarks_and_reader_floor() {
        let fresh = sample_fresh();
        let json_bytes = serde_json::to_vec(&fresh).expect("serialize");
        assert_eq!(
            ClusterCapabilityManifest::decode_v1(&json_bytes),
            Ok(fresh.clone())
        );

        let v2 = serde_json::to_vec(&json!({
            "schema_version": 2,
            "cluster_id": "cluster-9973",
            "future_only": true,
        }))
        .expect("serialize v2");
        assert_eq!(
            ClusterCapabilityManifest::decode_v1(&v2),
            Err(ManifestError::UnsupportedSchemaVersion(2))
        );

        // Generation 0 is invalid in production (#10050).
        let mut gen0 = fresh.clone();
        gen0.generation = 0;
        gen0.history.clear();
        assert_eq!(gen0.validate(), Err(ManifestError::InvalidGeneration(0)));

        // Blank cluster_id or topology_fingerprint rejected.
        let mut blank_cid = fresh.clone();
        blank_cid.cluster_id = "  ".to_string();
        assert_eq!(blank_cid.validate(), Err(ManifestError::EmptyClusterId));

        let mut blank_topo = fresh.clone();
        blank_topo.converged_topology_fingerprint = "\t".to_string();
        assert_eq!(
            blank_topo.validate(),
            Err(ManifestError::EmptyTopologyFingerprint)
        );

        // Unknown / non-activatable bits rejected.
        let mut reader_in_active = fresh.clone();
        reader_in_active.activated_bits |= CAP_A1_READER;
        assert!(matches!(
            reader_in_active.validate(),
            Err(ManifestError::InvalidActivatedBits(_))
        ));

        let mut a4_in_ever = fresh.clone();
        a4_in_ever.ever_activated_format_bits |= CAP_RPC_BODY_DIGEST_STRICT_V1;
        assert!(matches!(
            a4_in_ever.validate(),
            Err(ManifestError::InvalidEverActivatedFormatBits(_))
        ));

        let mut writer_in_floor = fresh.clone();
        writer_in_floor.min_reader_floor_bits |= CAP_A1_WRITER;
        assert!(matches!(
            writer_in_floor.validate(),
            Err(ManifestError::InvalidMinReaderFloorBits(_))
        ));

        // Phantom `ever_activated_format_bits` absent from history rejected (#10050).
        let phantom = ClusterCapabilityManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            cluster_id: "cluster-up".to_string(),
            generation: 1,
            bootstrap_origin: BootstrapOrigin::Upgraded,
            activated_bits: 0,
            ever_activated_format_bits: CAP_A1_WRITER,
            min_reader_floor_bits: CAP_A1_READER,
            converged_topology_fingerprint: "topo-v1".to_string(),
            activated_at_unix: 1_764_920_000,
            history: vec![CapabilityHistoryEntry {
                generation: 1,
                trigger: CapabilityActivationTrigger::ManualEnv,
                added_bits: 0,
                topology_fingerprint: "topo-v1".to_string(),
                timestamp_unix: 1_764_920_000,
            }],
        };
        assert!(matches!(
            phantom.validate(),
            Err(ManifestError::EverActivatedFormatBitsNotInHistory { .. })
        ));

        // `LocalReaderBelowFloor` rejected.
        assert_eq!(
            fresh.ensure_local_reader_floor(CAP_A1_READER | CAP_A2_READER),
            Err(ManifestError::LocalReaderBelowFloor {
                local_reader_bits: CAP_A1_READER | CAP_A2_READER,
                min_reader_floor_bits: REQUIRED_READER_FLOOR_MASK,
            })
        );
    }

    #[test]
    fn cas_transitions_check_overflow_watermarks_history_and_tri_state_overrides() {
        let g1 = sample_fresh();
        let g2 = g1
            .next_transition(
                g1.activated_bits & !CAP_RPC_BODY_DIGEST_STRICT_V1,
                CapabilityActivationTrigger::KillSwitch,
                "topo-v1",
                1_764_920_100,
            )
            .expect("disable A4");
        let g3 = g2
            .next_transition(
                g2.activated_bits | CAP_RPC_BODY_DIGEST_STRICT_V1,
                CapabilityActivationTrigger::FleetConverged,
                "topo-v1",
                1_764_920_200,
            )
            .expect("re-enable A4");
        assert_eq!(g1.ever_activated_format_bits, g2.ever_activated_format_bits);
        assert_eq!(g2.ever_activated_format_bits, g3.ever_activated_format_bits);
        assert_eq!(g1.min_reader_floor_bits, g3.min_reader_floor_bits);

        // `u64::MAX` generation overflow returns `GenerationOverflow` without panicking.
        let mut max_g = g1.clone();
        max_g.generation = u64::MAX;
        assert_eq!(
            max_g.next_transition(
                g1.activated_bits,
                CapabilityActivationTrigger::ManualEnv,
                "topo-v1",
                1_764_920_300,
            ),
            Err(ManifestError::GenerationOverflow)
        );
        assert_eq!(
            ClusterCapabilityManifest::validate_transition(&max_g, &g2),
            Err(ManifestError::GenerationOverflow)
        );

        // Upgraded cluster cannot use `FreshBootstrap` trigger.
        assert_eq!(
            ClusterCapabilityManifest::new_upgraded(
                "c-up",
                "topo-v1",
                0,
                CapabilityActivationTrigger::FreshBootstrap,
                1_764_920_000,
            ),
            Err(ManifestError::InvalidHistoryBootstrapEntry)
        );

        // TriStateOverride precedence & invert polarity.
        assert!(!TriStateOverride::ForceFalse.resolve_effective(true, true));
        assert!(TriStateOverride::ForceTrue.resolve_effective(false, false));
        assert_eq!(TriStateOverride::Auto.invert(), TriStateOverride::Auto);
        assert_eq!(
            TriStateOverride::ForceTrue.invert(),
            TriStateOverride::ForceFalse
        );
        assert_eq!(
            TriStateOverride::ForceFalse.invert(),
            TriStateOverride::ForceTrue
        );
    }

    #[test]
    fn runtime_seqlock_multithreaded_scope_barrier_has_zero_pair_tearing() {
        // Build 64 monotonic generations where EVERY generation `1..=64` maps bijectively
        // to a distinct `activated_bits` mask (4 persistent format levels × 16 reversible masks).
        let reversible_flags = [
            CAP_RPC_BODY_DIGEST_STRICT_V1,
            CAP_POLICY_DISABLE_LEGACY_NONCE_FALLBACK,
            CAP_POLICY_BUCKET_CONFIG_PARSE_STRICT,
            CAP_POLICY_KMS_ENFORCE_SSE_KEY_POLICY,
        ];
        let persistent_levels = [
            0u64,
            CAP_A1_WRITER,
            CAP_A1_WRITER | CAP_A2_WRITER,
            PERSISTENT_FORMAT_WRITE_MASK,
        ];

        let mut chain = Vec::with_capacity(64);
        let mut expected_bits_by_gen = vec![0u64; 65];
        for (p_idx, &p_mask) in persistent_levels.iter().enumerate() {
            for r_combo in 0..16usize {
                let mut bits = p_mask;
                for (bit_idx, &flag) in reversible_flags.iter().enumerate() {
                    if ((r_combo >> bit_idx) & 1) == 1 {
                        bits |= flag;
                    }
                }
                let gen_num = (p_idx * 16 + r_combo + 1) as u64;
                expected_bits_by_gen[gen_num as usize] = bits;
                let manifest = if let Some(prev) = chain.last() {
                    let prev_m: &ClusterCapabilityManifest = prev;
                    prev_m
                        .next_transition(
                            bits,
                            CapabilityActivationTrigger::FleetConverged,
                            "topo-mt-v1",
                            1_764_920_000 + gen_num,
                        )
                        .expect("valid chain transition")
                } else {
                    ClusterCapabilityManifest::new_upgraded(
                        "cluster-mt",
                        "topo-mt-v1",
                        bits,
                        CapabilityActivationTrigger::ManualEnv,
                        1_764_920_001,
                    )
                    .expect("valid gen 1 upgraded manifest")
                };
                assert_eq!(manifest.generation, gen_num);
                chain.push(manifest);
            }
        }

        // Verify bijectivity: all 64 generations have pairwise distinct `activated_bits`.
        let unique_masks: std::collections::BTreeSet<u64> =
            expected_bits_by_gen[1..].iter().copied().collect();
        assert_eq!(unique_masks.len(), 64);

        // Run multi-threaded `std::thread::scope` + `Barrier` stress across multiple epochs
        // with 3 concurrent writers and 4 concurrent lock-free readers asserting zero tearing
        // and strict generation monotonicity.
        for round in 0..24u64 {
            let rt = FleetCapabilityRuntime::new();
            let barrier = Barrier::new(7);
            std::thread::scope(|s| {
                for writer_id in 0..3usize {
                    let rt_ref = &rt;
                    let bar_ref = &barrier;
                    let chain_ref = &chain;
                    s.spawn(move || {
                        bar_ref.wait();
                        for idx in 0..chain_ref.len() {
                            let pick = match writer_id {
                                0 => idx,
                                1 => (idx * 7 + (round as usize)) % chain_ref.len(),
                                _ => chain_ref.len() - 1 - ((idx * 3) % chain_ref.len()),
                            };
                            let res = rt_ref.reload(&chain_ref[pick]);
                            assert!(res.is_ok());
                        }
                        let _ = rt_ref.reload(&chain_ref[63]);
                    });
                }

                for _reader_id in 0..4usize {
                    let rt_ref = &rt;
                    let bar_ref = &barrier;
                    let expected_ref = &expected_bits_by_gen;
                    s.spawn(move || {
                        bar_ref.wait();
                        let mut high_water_gen = 0u64;
                        for _ in 0..4_000 {
                            let snap = rt_ref.snapshot();
                            assert!(
                                snap.generation <= 64,
                                "invalid generation observed: {}",
                                snap.generation
                            );
                            assert_eq!(
                                snap.activated_bits,
                                expected_ref[snap.generation as usize],
                                "SEQLOCK TEAR: generation {} observed with mismatched bits 0x{:x} (expected 0x{:x})",
                                snap.generation,
                                snap.activated_bits,
                                expected_ref[snap.generation as usize],
                            );
                            assert!(
                                snap.generation >= high_water_gen,
                                "runtime generation regressed from {high_water_gen} to {}",
                                snap.generation
                            );
                            high_water_gen = snap.generation;
                        }
                    });
                }
            });

            assert_eq!(
                rt.snapshot(),
                RuntimeCapabilitySnapshot {
                    generation: 64,
                    activated_bits: expected_bits_by_gen[64],
                }
            );
        }
    }

    #[test]
    fn parse_bitset_header_enforces_strict_lowercase_hex() {
        assert_eq!(
            parse_bitset_header("v1:0000000000000055:00000000000300aa"),
            Ok((0x55, 0x300aa))
        );
        // Uppercase `A-F` must fail closed matching `parse_fixed_lower_hex_u64`.
        assert_eq!(
            parse_bitset_header("v1:0000000000000055:00000000000300AA"),
            Err("non-lowercase-hex-bitset")
        );
        assert_eq!(
            parse_bitset_header("v1:000000000000005F:00000000000300aa"),
            Err("non-lowercase-hex-bitset")
        );
        assert_eq!(
            parse_bitset_header("v2:0000000000000055:00000000000300aa"),
            Err("unsupported-bitset-version")
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn simdiskio_crash_atomic_persistence_preserves_old_or_new() {
        for window in [
            ManifestCrashWindow::BeforeTempFsync,
            ManifestCrashWindow::BeforeRename,
            ManifestCrashWindow::AfterRenameBeforeDirFsync,
        ] {
            let disk = SimDiskIo::new("unit-ledger", SimRng::from_seed(9973));
            let g1 = sample_fresh();
            persist_manifest_atomic(&disk, None, &g1, None, 1)
                .await
                .expect("seed g1");

            let g2 = g1
                .next_transition(
                    g1.activated_bits | CAP_POLICY_KMS_ENFORCE_SSE_KEY_POLICY,
                    CapabilityActivationTrigger::ManualEnv,
                    "topo-v1",
                    1_764_920_500,
                )
                .expect("g2");
            assert!(
                persist_manifest_atomic(&disk, Some(&g1), &g2, Some(window), 2)
                    .await
                    .is_err()
            );

            let after = load_manifest_from_disk(&disk)
                .await
                .expect("decode after crash")
                .expect("manifest must survive crash");
            assert!(after == g1 || after == g2);
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn complete_response_never_panics_without_prepare_and_enforces_epoch_fences() {
        let clock = SimClock::new();
        let rng = SimRng::from_seed(10_050);
        let net = SimNetwork::new(clock.clone(), rng);
        let key = b"unit-hmac-key".to_vec();
        let aud = "rustfs-rpc";

        let peer_disk = Arc::new(SimDiskIo::new("n2-d0", SimRng::from_seed(1)));
        let peer = CapabilityRpcPeer::new(
            clock,
            vec![Arc::clone(&peer_disk)],
            key.clone(),
            aud,
            10,
            "fp-v1",
            (LOCAL_SUPPORTED_READER_MASK, FRESH_DEFAULT_ACTIVATED_MASK),
        );
        net.register("n2", Arc::new(peer.clone()));

        let ch_sender = ReplayScopeChannel::new("n1", key.clone(), aud, 1, "fp-v1");
        let ch_unopened = ReplayScopeChannel::new("n1", key, aud, 1, "fp-v1");
        let prep = ch_sender.prepare_request("n2", b"direct-complete");
        let raw_resp = net
            .call("n1", "n2", prep.frame.clone())
            .await
            .expect("call");

        // Calling `complete_response` on a channel whose `connections` map has no entry for `"n2"`
        // must succeed cleanly without `.expect("connection opened")` panic!
        let direct_out = ch_unopened
            .complete_response("n2", &prep, raw_resp)
            .expect("no panic without prior prepare_request");
        assert_eq!(direct_out.body, b"direct-complete");
        assert_eq!(
            ch_unopened.observation("n2"),
            Some(PeerFleetCapabilityObservation::Supported {
                boot_epoch: 10,
                reader_bits: LOCAL_SUPPORTED_READER_MASK,
                writer_bits: FRESH_DEFAULT_ACTIVATED_MASK,
            })
        );

        // Stale lower boot_epoch response is fenced and cannot overwrite epoch 10 -> 11 promotion.
        let prep_e10 = ch_unopened.prepare_request("n2", b"old-e10");
        let resp_e10 = net
            .call("n1", "n2", prep_e10.frame.clone())
            .await
            .expect("e10 call");

        peer.bump_boot_epoch(11);
        peer.set_writer_bits(PERSISTENT_FORMAT_WRITE_MASK);
        let _ = ch_unopened
            .call_peer(&net, "n2", b"promote-e11")
            .await
            .expect("e11 call");
        let stale_out = ch_unopened
            .complete_response("n2", &prep_e10, resp_e10)
            .expect("fenced stale e10");
        assert!(stale_out.fenced_stale_epoch);
        assert_eq!(
            ch_unopened.observation("n2"),
            Some(PeerFleetCapabilityObservation::Supported {
                boot_epoch: 11,
                reader_bits: LOCAL_SUPPORTED_READER_MASK,
                writer_bits: PERSISTENT_FORMAT_WRITE_MASK,
            })
        );
    }
}
