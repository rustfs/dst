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

//! Deterministic simulation of bidirectional `HTTP <-> HTTPS` cluster endpoint
//! protocol transitions across single-pool and uniform-`W` multi-pool topologies.
//!
//! Models and verifies:
//! - Bidirectional `http://... -> https://... -> http://... -> https://...` switches
//!   across caller topologies (`1x1`..`4x4`) and uniform-`W` multi-pool clusters
//!   (`3x2+3x2` `W=6 EC:3`, `4x4+4x8` `W=16 EC:4`, `8x8+8x8` `W=16 EC:4`).
//! - Scheme-neutral `PoolMeta` retention: elected writer commits updated `cmd_line`
//!   while followers wait in standby, preserving `id`, `last_update`, and active
//!   `decommission` / `rebalance` state across restarts.
//! - Native V3 `pool.bin` quorum recovery across torn/corrupt/stale replicas during
//!   concurrent `http <-> https` restarts, failing closed below `read_quorum`.
//! - Custom CA + wildcard `*.rustfs.com.cn` domain TLS verification during `https://`.
//! - Strict rejection of mismatched stripe-width expansions (`W=16 + W=6`) and
//!   host/port/path/order/mixed-scheme mutations during protocol switch.

use crate::ecstore::{PutConditions, SimCluster, fsync_dir_chain};
use crate::erasure::sha256_hex;
use crate::lock::DEFAULT_MAX_LEASE_TTL_MS;
use crate::oracle::ConsistencyOracle;
use crate::topology::{TopologyKind, TopologySpec};
use bytes::Bytes;
use rustfs_dst_faults::probe::ProbeRegistry;
use rustfs_dst_runtime::clock::{Clock, SimClock};
use rustfs_dst_runtime::disk::{DiskIo, SimDiskIo};
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use thiserror::Error;

const POOL_BIN_PATH: &str = ".rustfs.sys/pool.bin";
const POOL_BIN_TMP_PATH: &str = ".rustfs.sys/pool.bin.tmp";
const POOL_BIN_V3_MAGIC: [u8; 8] = *b"RFSPOOL3";
const POOL_BIN_V3_VERSION: u32 = 3;
const SWITCH_BUCKET: &str = "tls-switch-bkt";

/// Probes emitted and verified by `http-https-protocol-switch`.
pub const PROTOCOL_SWITCH_REQUIRED_PROBES: &[&str] = &[
    "protocol_switch.bidirectional_single_pool_http_https_cycle",
    "protocol_switch.multipool_3x2_3x2_decommission_retained",
    "protocol_switch.multipool_4x4_4x8_and_8x8_8x8_rebalance_retained",
    "protocol_switch.v3_poolbin_torn_replica_quorum_recovery",
    "protocol_switch.v3_poolbin_subquorum_fails_closed",
    "protocol_switch.elected_writer_standby_follower_meta_preserved",
    "protocol_switch.wildcard_rustfs_com_cn_custom_ca_verified",
    "protocol_switch.mismatched_width_and_endpoint_mutations_rejected",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EndpointScheme {
    Http,
    Https,
}

impl EndpointScheme {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }

    pub const fn flipped(self) -> Self {
        match self {
            Self::Http => Self::Https,
            Self::Https => Self::Http,
        }
    }
}

impl fmt::Display for EndpointScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalEndpoint {
    pub host: String,
    pub port: u16,
    pub path: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedEndpoint {
    pub scheme: EndpointScheme,
    pub canonical: CanonicalEndpoint,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolTopologyInput {
    pub pool_idx: usize,
    pub nodes: usize,
    pub drives_per_node: usize,
    pub stripe_width: usize,
    pub parity: usize,
    pub endpoints: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecommissionState {
    pub active: bool,
    pub target_pool: Option<usize>,
    pub drained_keys: BTreeSet<String>,
    pub pending_keys: BTreeSet<String>,
    pub started_at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RebalanceState {
    pub active: bool,
    pub source_pools: Vec<usize>,
    pub target_pool: usize,
    pub moved_bytes: u64,
    pub moved_keys: BTreeSet<String>,
    pub started_at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolStatusEntry {
    pub pool_idx: usize,
    pub stripe_width: usize,
    pub parity: usize,
    pub endpoints: Vec<String>,
    pub decommission: Option<DecommissionState>,
    pub rebalance: Option<RebalanceState>,
}

/// Scheme-neutral persistent `PoolMeta` carried inside native V3 `pool.bin`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolMeta {
    pub version: u32,
    pub id: String,
    pub cmd_line: Vec<String>,
    pub last_update: u64,
    pub pools: Vec<PoolStatusEntry>,
}

/// Native V3 `pool.bin` binary-framed envelope with SHA-256 payload digest and commit sequence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolBinV3Envelope {
    pub magic: [u8; 8],
    pub format_version: u32,
    pub seq: u64,
    pub payload_sha256: String,
    pub meta: PoolMeta,
}

impl PoolBinV3Envelope {
    pub fn seal(seq: u64, meta: PoolMeta) -> Result<Self, ProtocolSwitchError> {
        let meta_bytes =
            serde_json::to_vec(&meta).map_err(|e| ProtocolSwitchError::Io(e.to_string()))?;
        Ok(Self {
            magic: POOL_BIN_V3_MAGIC,
            format_version: POOL_BIN_V3_VERSION,
            seq,
            payload_sha256: sha256_hex(&meta_bytes),
            meta,
        })
    }

    pub fn verify(&self) -> bool {
        if self.magic != POOL_BIN_V3_MAGIC || self.format_version != POOL_BIN_V3_VERSION {
            return false;
        }
        let Ok(meta_bytes) = serde_json::to_vec(&self.meta) else {
            return false;
        };
        sha256_hex(&meta_bytes) == self.payload_sha256
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomCaBundle {
    pub ca_id: String,
    pub ca_fingerprint_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsServerCert {
    pub san_dns_names: Vec<String>,
    pub issuer_ca_fingerprint: String,
    pub not_before_ms: u64,
    pub not_after_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FollowerRoleState {
    Synced,
    StandbyWaiting,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtocolSwitchPlan {
    pub target_scheme: EndpointScheme,
    pub cluster_width: usize,
    pub cluster_parity: usize,
    pub scheme_changed: bool,
    pub updated_cmd_line: Vec<String>,
}

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum ProtocolSwitchError {
    #[error("invalid endpoint '{0}': {1}")]
    InvalidEndpoint(String, String),
    #[error("mixed endpoint schemes within cluster switch")]
    MixedSchemeRejected,
    #[error("pool stripe width mismatch: expected W={expected}, got W={actual}")]
    StripeWidthMismatch { expected: usize, actual: usize },
    #[error("pool parity mismatch: expected EC:{expected}, got EC:{actual}")]
    ParityMismatch { expected: usize, actual: usize },
    #[error("pool count mutated during protocol switch: expected {expected}, got {actual}")]
    PoolCountMutated { expected: usize, actual: usize },
    #[error("endpoint count mutated in pool {pool_idx}: expected {expected}, got {actual}")]
    EndpointCountMutated {
        pool_idx: usize,
        expected: usize,
        actual: usize,
    },
    #[error(
        "endpoint host mutated at pool {pool_idx}[{slot}]: expected '{expected}', got '{actual}'"
    )]
    EndpointHostMutated {
        pool_idx: usize,
        slot: usize,
        expected: String,
        actual: String,
    },
    #[error("endpoint port mutated at pool {pool_idx}[{slot}]: expected {expected}, got {actual}")]
    EndpointPortMutated {
        pool_idx: usize,
        slot: usize,
        expected: u16,
        actual: u16,
    },
    #[error(
        "endpoint path mutated at pool {pool_idx}[{slot}]: expected '{expected}', got '{actual}'"
    )]
    EndpointPathMutated {
        pool_idx: usize,
        slot: usize,
        expected: String,
        actual: String,
    },
    #[error("endpoint or pool order mutated during protocol switch at pool {pool_idx}")]
    EndpointOrderMutated { pool_idx: usize },
    #[error("native V3 pool.bin quorum lost: valid={valid} < read_quorum={read_quorum}")]
    PoolBinQuorumLost { valid: usize, read_quorum: usize },
    #[error("unauthorized follower '{node_id}' attempted pool.bin write while in standby")]
    UnauthorizedFollowerWrite { node_id: String },
    #[error("TLS verification failed for host '{host}': {reason}")]
    TlsVerificationFailed { host: String, reason: String },
    #[error("storage or serialization I/O error: {0}")]
    Io(String),
}

/// Parse an HTTP/HTTPS cluster endpoint into scheme + scheme-neutral canonical `(host, port, path)`.
pub fn parse_endpoint(raw: &str) -> Result<ParsedEndpoint, ProtocolSwitchError> {
    let (scheme, rest) = if let Some(stripped) = raw.strip_prefix("http://") {
        (EndpointScheme::Http, stripped)
    } else if let Some(stripped) = raw.strip_prefix("https://") {
        (EndpointScheme::Https, stripped)
    } else {
        return Err(ProtocolSwitchError::InvalidEndpoint(
            raw.to_string(),
            "expected http:// or https:// scheme".to_string(),
        ));
    };

    let Some((authority, path_rest)) = rest.split_once('/') else {
        return Err(ProtocolSwitchError::InvalidEndpoint(
            raw.to_string(),
            "missing volume path".to_string(),
        ));
    };
    let path = format!("/{path_rest}");
    let Some((host, port_str)) = authority.rsplit_once(':') else {
        return Err(ProtocolSwitchError::InvalidEndpoint(
            raw.to_string(),
            "missing explicit port".to_string(),
        ));
    };
    if host.is_empty() {
        return Err(ProtocolSwitchError::InvalidEndpoint(
            raw.to_string(),
            "empty host".to_string(),
        ));
    }
    let port: u16 = port_str.parse().map_err(|_| {
        ProtocolSwitchError::InvalidEndpoint(raw.to_string(), "invalid TCP port".to_string())
    })?;

    Ok(ParsedEndpoint {
        scheme,
        canonical: CanonicalEndpoint {
            host: host.to_ascii_lowercase(),
            port,
            path,
        },
    })
}

/// Strip scheme to produce a scheme-neutral canonical endpoint representation.
pub fn normalize_endpoint_scheme_neutral(
    raw: &str,
) -> Result<CanonicalEndpoint, ProtocolSwitchError> {
    Ok(parse_endpoint(raw)?.canonical)
}

/// RFC 6125 single-label wildcard DNS match (e.g. `*.rustfs.com.cn` matches `node-1.rustfs.com.cn`
/// but rejects `rustfs.com.cn` and `deep.node-1.rustfs.com.cn`).
fn dns_pattern_matches(pattern: &str, host: &str) -> bool {
    let pattern = pattern.to_ascii_lowercase();
    let host = host.to_ascii_lowercase();
    if let Some(suffix) = pattern.strip_prefix("*.") {
        if let Some(prefix) = host.strip_suffix(suffix)
            && let Some(label) = prefix.strip_suffix('.')
        {
            return !label.is_empty() && !label.contains('.');
        }
        false
    } else {
        pattern == host
    }
}

/// Verify peer TLS server certificate against a custom CA bundle and virtual clock window.
pub fn verify_tls_endpoint(
    host: &str,
    cert: &TlsServerCert,
    trust: &CustomCaBundle,
    now_ms: u64,
) -> Result<(), ProtocolSwitchError> {
    if cert.issuer_ca_fingerprint != trust.ca_fingerprint_sha256 {
        return Err(ProtocolSwitchError::TlsVerificationFailed {
            host: host.to_string(),
            reason: format!(
                "untrusted CA fingerprint {} != {}",
                cert.issuer_ca_fingerprint, trust.ca_fingerprint_sha256
            ),
        });
    }
    if now_ms < cert.not_before_ms || now_ms > cert.not_after_ms {
        return Err(ProtocolSwitchError::TlsVerificationFailed {
            host: host.to_string(),
            reason: format!(
                "certificate outside validity window [{}, {}] at {now_ms}",
                cert.not_before_ms, cert.not_after_ms
            ),
        });
    }
    if !cert
        .san_dns_names
        .iter()
        .any(|pat| dns_pattern_matches(pat, host))
    {
        return Err(ProtocolSwitchError::TlsVerificationFailed {
            host: host.to_string(),
            reason: format!(
                "hostname '{host}' does not match SANs {:?}",
                cert.san_dns_names
            ),
        });
    }
    Ok(())
}

/// Validate uniform stripe width `W`, uniform EC parity `M`, and scheme-neutral
/// endpoint invariance (host, port, path, order) across a protocol switch.
pub fn validate_protocol_switch(
    current: &[PoolTopologyInput],
    candidate: &[PoolTopologyInput],
) -> Result<ProtocolSwitchPlan, ProtocolSwitchError> {
    let first_cur = current
        .first()
        .ok_or(ProtocolSwitchError::PoolCountMutated {
            expected: 1,
            actual: 0,
        })?;
    let expected_width = first_cur.stripe_width;
    let expected_parity = first_cur.parity;

    // 1. Validate uniform W and EC parity across all pools in candidate.
    for pool in candidate {
        let total = pool.nodes * pool.drives_per_node;
        if pool.stripe_width != expected_width {
            return Err(ProtocolSwitchError::StripeWidthMismatch {
                expected: expected_width,
                actual: pool.stripe_width,
            });
        }
        if total == 0 || !total.is_multiple_of(expected_width) {
            return Err(ProtocolSwitchError::StripeWidthMismatch {
                expected: expected_width,
                actual: total,
            });
        }
        if pool.parity != expected_parity {
            return Err(ProtocolSwitchError::ParityMismatch {
                expected: expected_parity,
                actual: pool.parity,
            });
        }
    }

    if candidate.len() != current.len() {
        return Err(ProtocolSwitchError::PoolCountMutated {
            expected: current.len(),
            actual: candidate.len(),
        });
    }

    let mut cur_scheme: Option<EndpointScheme> = None;
    let mut cand_scheme: Option<EndpointScheme> = None;
    let mut updated_cmd_line = Vec::new();

    for (pool_idx, (cur_pool, cand_pool)) in current.iter().zip(candidate.iter()).enumerate() {
        if cur_pool.pool_idx != cand_pool.pool_idx {
            return Err(ProtocolSwitchError::EndpointOrderMutated { pool_idx });
        }
        if cur_pool.endpoints.len() != cand_pool.endpoints.len() {
            return Err(ProtocolSwitchError::EndpointCountMutated {
                pool_idx,
                expected: cur_pool.endpoints.len(),
                actual: cand_pool.endpoints.len(),
            });
        }

        // Build canonical sets to distinguish pure reordering from host/port/path mutations.
        let cur_canon: Vec<ParsedEndpoint> = cur_pool
            .endpoints
            .iter()
            .map(|ep| parse_endpoint(ep))
            .collect::<Result<_, _>>()?;
        let cand_canon: Vec<ParsedEndpoint> = cand_pool
            .endpoints
            .iter()
            .map(|ep| parse_endpoint(ep))
            .collect::<Result<_, _>>()?;

        let cur_set: BTreeSet<(String, u16, String)> = cur_canon
            .iter()
            .map(|p| {
                (
                    p.canonical.host.clone(),
                    p.canonical.port,
                    p.canonical.path.clone(),
                )
            })
            .collect();
        let cand_set: BTreeSet<(String, u16, String)> = cand_canon
            .iter()
            .map(|p| {
                (
                    p.canonical.host.clone(),
                    p.canonical.port,
                    p.canonical.path.clone(),
                )
            })
            .collect();

        for (slot, (cur_ep, cand_ep)) in cur_canon.iter().zip(cand_canon.iter()).enumerate() {
            if let Some(prev) = cur_scheme {
                if prev != cur_ep.scheme {
                    return Err(ProtocolSwitchError::MixedSchemeRejected);
                }
            } else {
                cur_scheme = Some(cur_ep.scheme);
            }
            if let Some(prev) = cand_scheme {
                if prev != cand_ep.scheme {
                    return Err(ProtocolSwitchError::MixedSchemeRejected);
                }
            } else {
                cand_scheme = Some(cand_ep.scheme);
            }

            if cur_ep.canonical != cand_ep.canonical {
                if cur_set == cand_set {
                    return Err(ProtocolSwitchError::EndpointOrderMutated { pool_idx });
                }
                if cur_ep.canonical.host != cand_ep.canonical.host {
                    return Err(ProtocolSwitchError::EndpointHostMutated {
                        pool_idx,
                        slot,
                        expected: cur_ep.canonical.host.clone(),
                        actual: cand_ep.canonical.host.clone(),
                    });
                }
                if cur_ep.canonical.port != cand_ep.canonical.port {
                    return Err(ProtocolSwitchError::EndpointPortMutated {
                        pool_idx,
                        slot,
                        expected: cur_ep.canonical.port,
                        actual: cand_ep.canonical.port,
                    });
                }
                return Err(ProtocolSwitchError::EndpointPathMutated {
                    pool_idx,
                    slot,
                    expected: cur_ep.canonical.path.clone(),
                    actual: cand_ep.canonical.path.clone(),
                });
            }
            updated_cmd_line.push(cand_pool.endpoints[slot].clone());
        }
    }

    let target_scheme = cand_scheme.ok_or(ProtocolSwitchError::PoolCountMutated {
        expected: 1,
        actual: 0,
    })?;
    let scheme_changed = cur_scheme != Some(target_scheme);
    Ok(ProtocolSwitchPlan {
        target_scheme,
        cluster_width: expected_width,
        cluster_parity: expected_parity,
        scheme_changed,
        updated_cmd_line,
    })
}

async fn write_pool_bin_v3(
    disk: &SimDiskIo,
    env: &PoolBinV3Envelope,
) -> Result<(), ProtocolSwitchError> {
    let bytes =
        Bytes::from(serde_json::to_vec(env).map_err(|e| ProtocolSwitchError::Io(e.to_string()))?);
    disk.create_dir_all(".rustfs.sys")
        .await
        .map_err(|e| ProtocolSwitchError::Io(e.to_string()))?;
    disk.write_file(POOL_BIN_TMP_PATH, bytes)
        .await
        .map_err(|e| ProtocolSwitchError::Io(e.to_string()))?;
    disk.fsync_file(POOL_BIN_TMP_PATH)
        .await
        .map_err(|e| ProtocolSwitchError::Io(e.to_string()))?;
    disk.rename(POOL_BIN_TMP_PATH, POOL_BIN_PATH)
        .await
        .map_err(|e| ProtocolSwitchError::Io(e.to_string()))?;
    disk.fsync_file(POOL_BIN_PATH)
        .await
        .map_err(|e| ProtocolSwitchError::Io(e.to_string()))?;
    fsync_dir_chain(disk, ".rustfs.sys")
        .await
        .map_err(|e| ProtocolSwitchError::Io(e.to_string()))?;
    Ok(())
}

async fn read_pool_bin_v3(disk: &SimDiskIo) -> Option<PoolBinV3Envelope> {
    let bytes = disk.read_file(POOL_BIN_PATH).await.ok()?;
    let env: PoolBinV3Envelope = serde_json::from_slice(&bytes).ok()?;
    env.verify().then_some(env)
}

#[derive(Clone, Copy, Debug)]
enum TornReplicaKind {
    TruncatedBytes,
    ChecksumCorrupt,
    StalePreviousScheme,
    UnfsyncedTempOrphan,
}

async fn inject_torn_pool_bin_replica(
    disk: &SimDiskIo,
    kind: TornReplicaKind,
    stale_env: Option<&PoolBinV3Envelope>,
) {
    let _ = disk.create_dir_all(".rustfs.sys").await;
    match kind {
        TornReplicaKind::TruncatedBytes => {
            if let Ok(existing) = disk.read_file(POOL_BIN_PATH).await {
                let half = existing.len() / 2;
                let _ = disk
                    .write_file(POOL_BIN_PATH, existing.slice(..half.max(4)))
                    .await;
                let _ = disk.fsync_file(POOL_BIN_PATH).await;
            }
        }
        TornReplicaKind::ChecksumCorrupt => {
            if let Some(mut env) = read_pool_bin_v3(disk).await {
                env.payload_sha256 = "deadbeef".repeat(8);
                let _ = disk
                    .write_file(
                        POOL_BIN_PATH,
                        Bytes::from(serde_json::to_vec(&env).unwrap()),
                    )
                    .await;
                let _ = disk.fsync_file(POOL_BIN_PATH).await;
            }
        }
        TornReplicaKind::StalePreviousScheme => {
            if let Some(stale) = stale_env {
                let _ = write_pool_bin_v3(disk, stale).await;
            }
        }
        TornReplicaKind::UnfsyncedTempOrphan => {
            let _ = disk
                .write_file(POOL_BIN_TMP_PATH, Bytes::from_static(b"{\"partial\":true"))
                .await;
            if let Ok(existing) = disk.read_file(POOL_BIN_PATH).await {
                let _ = disk
                    .write_file(POOL_BIN_PATH, existing.slice(..existing.len().min(10)))
                    .await;
                let _ = disk.fsync_file(POOL_BIN_PATH).await;
            }
        }
    }
}

async fn read_quorum_pool_bin_v3(
    disks: &[&SimDiskIo],
    read_quorum: usize,
) -> Result<(PoolBinV3Envelope, usize), ProtocolSwitchError> {
    let mut votes: BTreeMap<(u64, String), (usize, PoolBinV3Envelope)> = BTreeMap::new();
    let mut best_valid = 0usize;
    for disk in disks {
        if let Some(env) = read_pool_bin_v3(disk).await {
            let key = (env.seq, env.payload_sha256.clone());
            let entry = votes.entry(key).or_insert((0, env));
            entry.0 += 1;
            best_valid = best_valid.max(entry.0);
        }
    }
    for (_key, (count, env)) in votes.into_iter().rev() {
        if count >= read_quorum {
            return Ok((env, count));
        }
    }
    Err(ProtocolSwitchError::PoolBinQuorumLost {
        valid: best_valid,
        read_quorum,
    })
}

fn build_pool_endpoints(
    pool_idx: usize,
    nodes: usize,
    drives_per_node: usize,
    scheme: EndpointScheme,
    port: u16,
) -> Vec<String> {
    let mut out = Vec::with_capacity(nodes * drives_per_node);
    for n in 1..=nodes {
        for d in 0..drives_per_node {
            out.push(format!(
                "{}://pool{pool_idx}-node{n}.rustfs.com.cn:{port}/data/{d}",
                scheme.as_str()
            ));
        }
    }
    out
}

fn re_scheme_inputs(
    inputs: &[PoolTopologyInput],
    target: EndpointScheme,
) -> Vec<PoolTopologyInput> {
    inputs
        .iter()
        .map(|pool| PoolTopologyInput {
            endpoints: pool
                .endpoints
                .iter()
                .map(|ep| {
                    let canon = normalize_endpoint_scheme_neutral(ep).expect("valid endpoint");
                    format!(
                        "{}://{}:{}{}",
                        target.as_str(),
                        canon.host,
                        canon.port,
                        canon.path
                    )
                })
                .collect(),
            ..pool.clone()
        })
        .collect()
}

/// Simulated multi-set / multi-pool cluster with elected writer + standby followers
/// and native V3 `pool.bin` persistence across every virtual drive.
struct ProtocolSwitchCluster {
    name: &'static str,
    clock: SimClock,
    rng: SimRng,
    pools: Vec<PoolTopologyInput>,
    sets: Vec<Vec<SimCluster>>,
    meta: PoolMeta,
    seq: u64,
    writer_node_idx: usize,
    follower_roles: BTreeMap<String, FollowerRoleState>,
    scheme: EndpointScheme,
    ca: CustomCaBundle,
    cert: TlsServerCert,
}

impl ProtocolSwitchCluster {
    async fn new(
        name: &'static str,
        seed: u64,
        pool_specs: Vec<(usize, TopologySpec, usize, usize)>,
        scheme: EndpointScheme,
    ) -> Self {
        let clock = SimClock::new();
        clock.advance(std::time::Duration::from_millis(1_700_000_000_000));
        let rng = SimRng::from_seed(seed).fork(&format!("proto-switch-{name}"));

        let mut pools = Vec::new();
        let mut sets = Vec::new();
        let mut pool_entries = Vec::new();
        let mut cmd_line = Vec::new();

        for (pool_idx, set_topo, set_count, drives_per_node) in pool_specs {
            let endpoints =
                build_pool_endpoints(pool_idx, set_topo.nodes, drives_per_node, scheme, 9000);
            cmd_line.extend(endpoints.clone());
            let mut pool_sets = Vec::with_capacity(set_count);
            for s in 0..set_count {
                pool_sets.push(SimCluster::new_with_shared_clock(
                    set_topo,
                    seed.wrapping_add(((pool_idx + 1) * 100 + s) as u64 * 7_919),
                    clock.clone(),
                    Default::default(),
                ));
            }
            sets.push(pool_sets);
            pools.push(PoolTopologyInput {
                pool_idx,
                nodes: set_topo.nodes,
                drives_per_node,
                stripe_width: set_topo.total_drives,
                parity: set_topo.parity_shards,
                endpoints: endpoints.clone(),
            });
            pool_entries.push(PoolStatusEntry {
                pool_idx,
                stripe_width: set_topo.total_drives,
                parity: set_topo.parity_shards,
                endpoints,
                decommission: None,
                rebalance: None,
            });
        }

        let meta = PoolMeta {
            version: POOL_BIN_V3_VERSION,
            id: rng.gen_uuid_v4().to_string(),
            cmd_line,
            last_update: clock.now_unix_ms().max(0) as u64,
            pools: pool_entries,
        };
        let env = PoolBinV3Envelope::seal(1, meta.clone()).expect("seal initial V3 pool.bin");
        for pool_sets in &sets {
            for set_cluster in pool_sets {
                for (node, drive, _) in set_cluster.drive_slots() {
                    write_pool_bin_v3(&set_cluster.nodes[&node].disks[drive], &env)
                        .await
                        .expect("write initial pool.bin");
                }
            }
        }

        let mut follower_roles = BTreeMap::new();
        for n in 1..pools[0].nodes {
            follower_roles.insert(format!("n{}", n + 1), FollowerRoleState::Synced);
        }

        let ca_fp = sha256_hex(b"rustfs-custom-ca-root-v1");
        let now_ms = clock.now_unix_ms().max(0) as u64;
        Self {
            name,
            clock,
            rng,
            pools,
            sets,
            meta,
            seq: 1,
            writer_node_idx: 0,
            follower_roles,
            scheme,
            ca: CustomCaBundle {
                ca_id: "rustfs-enterprise-ca".to_string(),
                ca_fingerprint_sha256: ca_fp.clone(),
            },
            cert: TlsServerCert {
                san_dns_names: vec!["*.rustfs.com.cn".to_string()],
                issuer_ca_fingerprint: ca_fp,
                not_before_ms: now_ms.saturating_sub(60_000),
                not_after_ms: now_ms.saturating_add(86_400_000 * 30),
            },
        }
    }

    fn all_disks_for_pool(&self, pool_idx: usize) -> Vec<&SimDiskIo> {
        let mut out = Vec::new();
        for set in &self.sets[pool_idx] {
            for (node, drive, _) in set.drive_slots() {
                out.push(&*set.nodes[&node].disks[drive]);
            }
        }
        out
    }

    fn set_decommission_active(
        &mut self,
        pool_idx: usize,
        target_pool: usize,
        pending_keys: BTreeSet<String>,
    ) {
        let now = self.clock.now_unix_ms().max(0) as u64;
        self.meta.pools[pool_idx].decommission = Some(DecommissionState {
            active: true,
            target_pool: Some(target_pool),
            drained_keys: BTreeSet::new(),
            pending_keys,
            started_at_ms: now,
        });
    }

    fn set_rebalance_active(&mut self, pool_idx: usize, target_pool: usize, moved_bytes: u64) {
        let now = self.clock.now_unix_ms().max(0) as u64;
        self.meta.pools[pool_idx].rebalance = Some(RebalanceState {
            active: true,
            source_pools: vec![pool_idx],
            target_pool,
            moved_bytes,
            moved_keys: BTreeSet::new(),
            started_at_ms: now,
        });
    }

    async fn persist_current_meta(&mut self) -> Result<(), ProtocolSwitchError> {
        self.seq += 1;
        let env = PoolBinV3Envelope::seal(self.seq, self.meta.clone())?;
        for pool_idx in 0..self.sets.len() {
            for disk in self.all_disks_for_pool(pool_idx) {
                write_pool_bin_v3(disk, &env).await?;
            }
        }
        Ok(())
    }

    fn verify_https_endpoints(&self, endpoints: &[String]) -> Result<(), ProtocolSwitchError> {
        let now_ms = self.clock.now_unix_ms().max(0) as u64;
        for ep in endpoints {
            let parsed = parse_endpoint(ep)?;
            if parsed.scheme == EndpointScheme::Https {
                verify_tls_endpoint(&parsed.canonical.host, &self.cert, &self.ca, now_ms)?;
            }
        }
        Ok(())
    }

    fn attempt_standby_follower_write(&self, node_id: &str) -> Result<(), ProtocolSwitchError> {
        if self.follower_roles.get(node_id) == Some(&FollowerRoleState::StandbyWaiting) {
            return Err(ProtocolSwitchError::UnauthorizedFollowerWrite {
                node_id: node_id.to_string(),
            });
        }
        Ok(())
    }

    /// Execute a protocol switch (`http://` <-> `https://`) with:
    /// - strict uniform-W and host/port/path/order validation
    /// - custom CA + wildcard `*.rustfs.com.cn` TLS verification when switching to `https://`
    /// - elected writer commit while followers wait in standby
    /// - concurrent restart with optional torn `pool.bin` replicas + quorum recovery
    async fn switch_protocol_with_torn_restart(
        &mut self,
        candidate: Vec<PoolTopologyInput>,
        torn_per_set: usize,
        reject_unauthorized_follower: bool,
    ) -> Result<usize, ProtocolSwitchError> {
        let plan = validate_protocol_switch(&self.pools, &candidate)?;
        if plan.target_scheme == EndpointScheme::Https {
            self.verify_https_endpoints(&plan.updated_cmd_line)?;
        }

        let prev_id = self.meta.id.clone();
        let prev_last_update = self.meta.last_update;
        let prev_decomms: Vec<Option<DecommissionState>> = self
            .meta
            .pools
            .iter()
            .map(|p| p.decommission.clone())
            .collect();
        let prev_rebalances: Vec<Option<RebalanceState>> = self
            .meta
            .pools
            .iter()
            .map(|p| p.rebalance.clone())
            .collect();
        let prev_env = PoolBinV3Envelope::seal(self.seq, self.meta.clone())?;

        // Followers wait in standby while the elected writer prepares & commits.
        for role in self.follower_roles.values_mut() {
            *role = FollowerRoleState::StandbyWaiting;
        }
        if reject_unauthorized_follower
            && let Some(follower_id) = self.follower_roles.keys().next().cloned()
            && self.attempt_standby_follower_write(&follower_id).is_ok()
        {
            return Err(ProtocolSwitchError::UnauthorizedFollowerWrite {
                node_id: follower_id,
            });
        }

        // Advance virtual clock between switches; `last_update` MUST stay unchanged for scheme-only flip!
        self.clock.advance(std::time::Duration::from_millis(5_000));

        // Elected writer updates ONLY `cmd_line` & pool `endpoints` scheme, retaining `id`,
        // `last_update`, and active `decommission` / `rebalance` state.
        let mut new_meta = self.meta.clone();
        new_meta.cmd_line = plan.updated_cmd_line.clone();
        for (idx, pool_cand) in candidate.iter().enumerate() {
            new_meta.pools[idx].endpoints = pool_cand.endpoints.clone();
        }
        self.seq += 1;
        let committed_env = PoolBinV3Envelope::seal(self.seq, new_meta.clone())?;

        let writer_node = format!("n{}", self.writer_node_idx + 1);
        let mut single_node_restarted = false;
        for pool_sets in &self.sets {
            for set_cluster in pool_sets {
                for (node, drive, _) in set_cluster.drive_slots() {
                    let disk = &set_cluster.nodes[&node].disks[drive];
                    write_pool_bin_v3(disk, &committed_env).await?;
                }
                // Simulate concurrent node crash & restart during scheme switch.
                set_cluster.crash_node(&writer_node);
                set_cluster.restart_node(&writer_node);
                if set_cluster.topology.nodes == 1 {
                    single_node_restarted = true;
                }
            }
        }
        if single_node_restarted {
            // Single-node topologies (1x1/1x2/1x4) enforce a crash-safe reboot lock grace
            // window (`DEFAULT_MAX_LEASE_TTL_MS`) before re-admitting quorum locks.
            self.clock.advance(std::time::Duration::from_millis(
                DEFAULT_MAX_LEASE_TTL_MS + 100,
            ));
        }

        // Inject torn/corrupt/stale replicas on up to `torn_per_set` drives per erasure set.
        let torn_kinds = [
            TornReplicaKind::TruncatedBytes,
            TornReplicaKind::ChecksumCorrupt,
            TornReplicaKind::StalePreviousScheme,
            TornReplicaKind::UnfsyncedTempOrphan,
        ];
        if torn_per_set > 0 {
            for pool_sets in &self.sets {
                for set_cluster in pool_sets {
                    let slots = set_cluster.drive_slots();
                    let tear_count = torn_per_set.min(slots.len());
                    for t in 0..tear_count {
                        let pick = (t + self.rng.gen_range_usize(slots.len())) % slots.len();
                        let (ref node, drive, _) = slots[pick];
                        let kind = torn_kinds[(t + self.seq as usize) % torn_kinds.len()];
                        inject_torn_pool_bin_replica(
                            &set_cluster.nodes[node].disks[drive],
                            kind,
                            Some(&prev_env),
                        )
                        .await;
                    }
                }
            }
        }

        // Quorum recovery & healing across every erasure set on restart.
        let mut total_recovered_votes = 0usize;
        for (pool_idx, pool_sets) in self.sets.iter().enumerate() {
            for set_cluster in pool_sets {
                let slots = set_cluster.drive_slots();
                let disk_refs: Vec<&SimDiskIo> = slots
                    .iter()
                    .map(|(n, d, _)| &*set_cluster.nodes[n].disks[*d])
                    .collect();
                let (recovered, votes) =
                    read_quorum_pool_bin_v3(&disk_refs, set_cluster.topology.read_quorum).await?;
                total_recovered_votes += votes;
                assert_eq!(recovered.meta.id, prev_id);
                assert_eq!(recovered.meta.last_update, prev_last_update);
                assert_eq!(recovered.meta.cmd_line, plan.updated_cmd_line);
                for (i, p) in recovered.meta.pools.iter().enumerate() {
                    assert_eq!(p.decommission, prev_decomms[i]);
                    assert_eq!(p.rebalance, prev_rebalances[i]);
                }
                for disk in disk_refs {
                    write_pool_bin_v3(disk, &recovered).await?;
                    let _ = disk.remove_file(POOL_BIN_TMP_PATH).await;
                }
                set_cluster.sweep_tmp_orphans("n1").await;
            }
            self.pools[pool_idx].endpoints = candidate[pool_idx].endpoints.clone();
        }

        self.meta = new_meta;
        self.scheme = plan.target_scheme;
        for role in self.follower_roles.values_mut() {
            *role = FollowerRoleState::Synced;
        }
        Ok(total_recovered_votes)
    }

    async fn put_and_verify_set(
        &self,
        pool_idx: usize,
        set_idx: usize,
        key: &str,
        payload: &[u8],
    ) -> Result<(), String> {
        let cluster = &self.sets[pool_idx][set_idx];
        let nodes = cluster.topology.node_ids();
        let via = &nodes[self.rng.gen_range_usize(nodes.len())];
        cluster
            .put_object(via, SWITCH_BUCKET, key, payload, PutConditions::default())
            .await
            .map_err(|e| format!("put {key} failed: {e}"))?;
        let got = cluster
            .get_object(&nodes[0], SWITCH_BUCKET, key)
            .await
            .map_err(|e| format!("get {key} failed: {e}"))?;
        if got.payload != payload {
            return Err(format!("payload mismatch on {key}"));
        }
        Ok(())
    }

    async fn verify_key_readable(
        &self,
        pool_idx: usize,
        set_idx: usize,
        key: &str,
        expected: &[u8],
    ) -> Result<(), String> {
        let cluster = &self.sets[pool_idx][set_idx];
        let nodes = cluster.topology.node_ids();
        let via = &nodes[self.rng.gen_range_usize(nodes.len())];
        let got = cluster
            .get_object(via, SWITCH_BUCKET, key)
            .await
            .map_err(|e| format!("read {key} after switch failed: {e}"))?;
        if got.payload != expected {
            return Err(format!("data corruption after switch on {key}"));
        }
        Ok(())
    }

    fn fingerprint(&self) -> String {
        let mut combined = Vec::new();
        combined.extend_from_slice(self.name.as_bytes());
        combined.extend_from_slice(self.scheme.as_str().as_bytes());
        combined.extend_from_slice(&self.seq.to_le_bytes());
        for pool_sets in &self.sets {
            for set in pool_sets {
                combined.extend_from_slice(&set.all_durable_state_hash());
            }
        }
        sha256_hex(&combined)
    }
}

fn deterministic_bytes(rng: &SimRng, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    rng.fill_bytes(&mut out);
    out
}

/// Run the full `http-https-protocol-switch` deterministic simulation scenario.
pub async fn run_http_https_protocol_switch_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    for &probe_id in PROTOCOL_SWITCH_REQUIRED_PROBES {
        probes.register_must_hit(probe_id, rustfs_dst_faults::probe::AssertionKind::Always);
    }

    let rng = SimRng::from_seed(seed).fork("http-https-protocol-switch");
    let mut ops = 0u64;

    // -----------------------------------------------------------------------
    // 1. Single-pool bidirectional HTTP <-> HTTPS cycle on caller `topology`
    // -----------------------------------------------------------------------
    let mut single = ProtocolSwitchCluster::new(
        topology.name,
        seed ^ 0x5411,
        vec![(0, topology, 1, topology.drives_per_node)],
        EndpointScheme::Http,
    )
    .await;
    let single_payload_a = deterministic_bytes(&rng, 1024 + rng.gen_range_usize(512));
    let single_payload_b = deterministic_bytes(&rng, 1536 + rng.gen_range_usize(512));
    let seed_put = single.sets[0][0]
        .put_object(
            &topology.node_ids()[0],
            SWITCH_BUCKET,
            "single-a",
            &single_payload_a,
            PutConditions::default(),
        )
        .await
        .expect("single-pool seed put");
    let full_a = format!("{SWITCH_BUCKET}/single-a");
    let hash_a = oracle.record_submitted_payload(&full_a, &single_payload_a);
    oracle.record_acked_put(
        &full_a,
        seed_put.generation,
        seed_put.version_id.clone(),
        hash_a,
    );
    ops += 1;

    let torn_budget = topology.total_drives.saturating_sub(topology.read_quorum);
    let mut single_ok = true;
    for (hop_idx, target) in [
        EndpointScheme::Https,
        EndpointScheme::Http,
        EndpointScheme::Https,
    ]
    .iter()
    .enumerate()
    {
        // Inject drive offline + shard bitrot across scheme switch when EC parity allows.
        if topology.parity_shards >= 1 && hop_idx == 1 {
            let nodes = topology.node_ids();
            let victim_node = &nodes[rng.gen_range_usize(nodes.len())];
            let victim_drive = rng.gen_range_usize(topology.drives_per_node);
            single.sets[0][0].inject_object_bitrot(
                victim_node,
                victim_drive,
                SWITCH_BUCKET,
                "single-a",
                &seed_put.version_id,
            );
        }
        let cand = re_scheme_inputs(&single.pools, *target);
        if single
            .switch_protocol_with_torn_restart(cand, torn_budget, true)
            .await
            .is_err()
        {
            single_ok = false;
        }
        if topology.parity_shards >= 1 && hop_idx == 1 {
            let _ = single.sets[0][0]
                .heal_object(&topology.node_ids()[0], SWITCH_BUCKET, "single-a")
                .await;
        }
        match single.sets[0][0]
            .get_object(&topology.node_ids()[0], SWITCH_BUCKET, "single-a")
            .await
        {
            Ok(got) => {
                oracle.check_get_result(&full_a, &got);
                if got.payload != single_payload_a {
                    single_ok = false;
                }
            }
            Err(_) => single_ok = false,
        }
        ops += 2;
    }

    // Write second object under final HTTPS mode and verify oracle + convergence.
    let put_b = single.sets[0][0]
        .put_object(
            &topology.node_ids()[0],
            SWITCH_BUCKET,
            "single-b",
            &single_payload_b,
            PutConditions::default(),
        )
        .await
        .expect("single-pool post-switch put");
    let full_b = format!("{SWITCH_BUCKET}/single-b");
    let hash_b = oracle.record_submitted_payload(&full_b, &single_payload_b);
    oracle.record_acked_put(&full_b, put_b.generation, put_b.version_id, hash_b);
    let conv_single = single.sets[0][0]
        .verify_cluster_convergence(SWITCH_BUCKET, &["single-a".into(), "single-b".into()])
        .await;
    single_ok &= conv_single.is_empty() && single.scheme == EndpointScheme::Https;

    // Negative control: sub-quorum torn pool.bin (> total_drives - read_quorum) MUST fail closed!
    let subquorum_neg_cluster = ProtocolSwitchCluster::new(
        "subquorum-neg",
        seed ^ 0x5412,
        vec![(0, topology, 1, topology.drives_per_node)],
        EndpointScheme::Http,
    )
    .await;
    let neg_disks = subquorum_neg_cluster.all_disks_for_pool(0);
    let subquorum_tears = topology.total_drives - topology.read_quorum + 1;
    for disk in neg_disks.iter().take(subquorum_tears) {
        inject_torn_pool_bin_replica(disk, TornReplicaKind::TruncatedBytes, None).await;
    }
    let subquorum_failed_closed = matches!(
        read_quorum_pool_bin_v3(&neg_disks, topology.read_quorum).await,
        Err(ProtocolSwitchError::PoolBinQuorumLost { .. })
    );
    ops += 2;

    // -----------------------------------------------------------------------
    // 2. Uniform-W Multi-pool: 3x2+3x2 (W=6, EC:3) with active decommission
    // -----------------------------------------------------------------------
    let topo_3x2 = TopologyKind::ThreeByTwo.spec();
    let mut mp_3x2 = ProtocolSwitchCluster::new(
        "3x2+3x2",
        seed ^ 0x5413,
        vec![(0, topo_3x2, 1, 2), (1, topo_3x2, 1, 2)],
        EndpointScheme::Http,
    )
    .await;
    let p_3x2_0 = deterministic_bytes(&rng, 2048);
    let p_3x2_1 = deterministic_bytes(&rng, 2048);
    mp_3x2
        .put_and_verify_set(0, 0, "decomm-src", &p_3x2_0)
        .await
        .expect("3x2 pool0 seed");
    mp_3x2
        .put_and_verify_set(1, 0, "decomm-dst", &p_3x2_1)
        .await
        .expect("3x2 pool1 seed");
    mp_3x2.set_decommission_active(0, 1, BTreeSet::from(["decomm-src".to_string()]));
    mp_3x2.persist_current_meta().await.expect("persist decomm");
    let expected_3x2_id = mp_3x2.meta.id.clone();
    let expected_3x2_lu = mp_3x2.meta.last_update;

    let mut mp_3x2_ok = true;
    for target in [
        EndpointScheme::Https,
        EndpointScheme::Http,
        EndpointScheme::Https,
    ] {
        let cand = re_scheme_inputs(&mp_3x2.pools, target);
        // 3x2 has total_drives=6, read_quorum=3 -> up to 3 torn replicas per set recoverable.
        if mp_3x2
            .switch_protocol_with_torn_restart(cand, 2, true)
            .await
            .is_err()
        {
            mp_3x2_ok = false;
        }
        mp_3x2_ok &= mp_3x2
            .verify_key_readable(0, 0, "decomm-src", &p_3x2_0)
            .await
            .is_ok()
            && mp_3x2
                .verify_key_readable(1, 0, "decomm-dst", &p_3x2_1)
                .await
                .is_ok();
        ops += 2;
    }
    mp_3x2_ok &= mp_3x2.meta.id == expected_3x2_id
        && mp_3x2.meta.last_update == expected_3x2_lu
        && mp_3x2.meta.pools[0]
            .decommission
            .as_ref()
            .is_some_and(|d| d.active && d.target_pool == Some(1));

    // -----------------------------------------------------------------------
    // 3. Uniform-W Multi-pool: 4x4+4x8 (W=16, EC:4) & 8x8+8x8 (W=16, EC:4)
    // -----------------------------------------------------------------------
    let topo_4x4 = TopologyKind::FourByFour.spec();
    let mut mp_4x4_4x8 = ProtocolSwitchCluster::new(
        "4x4+4x8",
        seed ^ 0x5414,
        vec![(0, topo_4x4, 1, 4), (1, topo_4x4, 2, 8)],
        EndpointScheme::Http,
    )
    .await;
    let p_4x4 = deterministic_bytes(&rng, 4096);
    let p_4x8 = deterministic_bytes(&rng, 4096);
    mp_4x4_4x8
        .put_and_verify_set(0, 0, "w16-p0", &p_4x4)
        .await
        .expect("4x4 seed");
    mp_4x4_4x8
        .put_and_verify_set(1, 1, "w16-p1-s1", &p_4x8)
        .await
        .expect("4x8 set1 seed");
    mp_4x4_4x8.set_decommission_active(0, 1, BTreeSet::from(["w16-p0".to_string()]));
    mp_4x4_4x8.set_rebalance_active(1, 0, 65_536);
    mp_4x4_4x8
        .persist_current_meta()
        .await
        .expect("persist 4x4+4x8 meta");

    let mut mp_w16_ok = true;
    for target in [
        EndpointScheme::Https,
        EndpointScheme::Http,
        EndpointScheme::Https,
    ] {
        let cand = re_scheme_inputs(&mp_4x4_4x8.pools, target);
        if mp_4x4_4x8
            .switch_protocol_with_torn_restart(cand, 4, true)
            .await
            .is_err()
        {
            mp_w16_ok = false;
        }
        mp_w16_ok &= mp_4x4_4x8
            .verify_key_readable(0, 0, "w16-p0", &p_4x4)
            .await
            .is_ok()
            && mp_4x4_4x8
                .verify_key_readable(1, 1, "w16-p1-s1", &p_4x8)
                .await
                .is_ok();
        ops += 2;
    }

    let topo_8x2 = TopologySpec::with_parity("8x2", 8, 2, 4);
    let mut mp_8x8 = ProtocolSwitchCluster::new(
        "8x8+8x8",
        seed ^ 0x5415,
        vec![(0, topo_8x2, 4, 8), (1, topo_8x2, 4, 8)],
        EndpointScheme::Http,
    )
    .await;
    let p_8x8 = deterministic_bytes(&rng, 4096);
    mp_8x8
        .put_and_verify_set(0, 2, "rebal-obj", &p_8x8)
        .await
        .expect("8x8 seed");
    mp_8x8.set_rebalance_active(0, 1, 131_072);
    mp_8x8
        .persist_current_meta()
        .await
        .expect("persist 8x8+8x8 rebalance");
    let expected_8x8_id = mp_8x8.meta.id.clone();
    let expected_8x8_lu = mp_8x8.meta.last_update;

    for target in [
        EndpointScheme::Https,
        EndpointScheme::Http,
        EndpointScheme::Https,
    ] {
        let cand = re_scheme_inputs(&mp_8x8.pools, target);
        if mp_8x8
            .switch_protocol_with_torn_restart(cand, 3, true)
            .await
            .is_err()
        {
            mp_w16_ok = false;
        }
        mp_w16_ok &= mp_8x8
            .verify_key_readable(0, 2, "rebal-obj", &p_8x8)
            .await
            .is_ok();
        ops += 2;
    }
    mp_w16_ok &= mp_8x8.meta.id == expected_8x8_id
        && mp_8x8.meta.last_update == expected_8x8_lu
        && mp_8x8.meta.pools[0]
            .rebalance
            .as_ref()
            .is_some_and(|r| r.active && r.moved_bytes == 131_072);

    // -----------------------------------------------------------------------
    // 4. Custom CA + Wildcard `*.rustfs.com.cn` TLS verification checks
    // -----------------------------------------------------------------------
    let now_ms = mp_8x8.clock.now_unix_ms().max(0) as u64;
    let tls_ok = verify_tls_endpoint(
        "pool0-node1.rustfs.com.cn",
        &mp_8x8.cert,
        &mp_8x8.ca,
        now_ms,
    )
    .is_ok()
        && verify_tls_endpoint(
            "pool1-node8.rustfs.com.cn",
            &mp_8x8.cert,
            &mp_8x8.ca,
            now_ms,
        )
        .is_ok()
        && matches!(
            verify_tls_endpoint("rustfs.com.cn", &mp_8x8.cert, &mp_8x8.ca, now_ms),
            Err(ProtocolSwitchError::TlsVerificationFailed { .. })
        )
        && matches!(
            verify_tls_endpoint("deep.node1.rustfs.com.cn", &mp_8x8.cert, &mp_8x8.ca, now_ms),
            Err(ProtocolSwitchError::TlsVerificationFailed { .. })
        )
        && matches!(
            verify_tls_endpoint("node1.evil.example", &mp_8x8.cert, &mp_8x8.ca, now_ms),
            Err(ProtocolSwitchError::TlsVerificationFailed { .. })
        )
        && matches!(
            verify_tls_endpoint(
                "pool0-node1.rustfs.com.cn",
                &mp_8x8.cert,
                &CustomCaBundle {
                    ca_id: "rogue-ca".into(),
                    ca_fingerprint_sha256: "00".repeat(32),
                },
                now_ms
            ),
            Err(ProtocolSwitchError::TlsVerificationFailed { .. })
        );

    // -----------------------------------------------------------------------
    // 5. Strict negative rejections: mismatched W + host/port/path/order/mixed
    // -----------------------------------------------------------------------
    let w16_pool = mp_4x4_4x8.pools[0].clone();
    let w6_pool = PoolTopologyInput {
        pool_idx: 1,
        nodes: 3,
        drives_per_node: 2,
        stripe_width: 6,
        parity: 3,
        endpoints: build_pool_endpoints(1, 3, 2, EndpointScheme::Https, 9000),
    };
    let w6_base = PoolTopologyInput {
        pool_idx: 0,
        nodes: 3,
        drives_per_node: 2,
        stripe_width: 6,
        parity: 3,
        endpoints: build_pool_endpoints(0, 3, 2, EndpointScheme::Https, 9000),
    };
    let w16_bad_join = PoolTopologyInput {
        pool_idx: 1,
        nodes: 4,
        drives_per_node: 4,
        stripe_width: 16,
        parity: 4,
        endpoints: build_pool_endpoints(1, 4, 4, EndpointScheme::Https, 9000),
    };
    let width_mismatch_rejected = matches!(
        validate_protocol_switch(
            std::slice::from_ref(&w16_pool),
            &[w16_pool.clone(), w6_pool.clone()]
        ),
        Err(ProtocolSwitchError::StripeWidthMismatch {
            expected: 16,
            actual: 6
        })
    ) && matches!(
        validate_protocol_switch(
            std::slice::from_ref(&w6_base),
            &[w6_base.clone(), w16_bad_join],
        ),
        Err(ProtocolSwitchError::StripeWidthMismatch {
            expected: 6,
            actual: 16
        })
    ) && matches!(
        validate_protocol_switch(
            &mp_4x4_4x8.pools,
            &[
                mp_4x4_4x8.pools[0].clone(),
                mp_4x4_4x8.pools[1].clone(),
                w6_pool
            ]
        ),
        Err(ProtocolSwitchError::StripeWidthMismatch {
            expected: 16,
            actual: 6
        })
    );

    let base = mp_3x2.pools.clone();
    let mut host_mut = re_scheme_inputs(&base, EndpointScheme::Http);
    host_mut[0].endpoints[0] = "http://tampered-node1.rustfs.com.cn:9000/data/0".into();

    let mut port_mut = re_scheme_inputs(&base, EndpointScheme::Http);
    port_mut[0].endpoints[0] = "http://pool0-node1.rustfs.com.cn:9443/data/0".into();

    let mut path_mut = re_scheme_inputs(&base, EndpointScheme::Http);
    path_mut[0].endpoints[0] = "http://pool0-node1.rustfs.com.cn:9000/mnt/0".into();

    let mut order_mut = re_scheme_inputs(&base, EndpointScheme::Http);
    order_mut[0].endpoints.swap(0, 1);

    let mut pool_order_mut = re_scheme_inputs(&base, EndpointScheme::Http);
    pool_order_mut.reverse();

    let mut mixed_scheme = re_scheme_inputs(&base, EndpointScheme::Http);
    mixed_scheme[1].endpoints[0] = "https://pool1-node1.rustfs.com.cn:9000/data/0".into();

    let mutations_rejected = width_mismatch_rejected
        && matches!(
            validate_protocol_switch(&base, &host_mut),
            Err(ProtocolSwitchError::EndpointHostMutated { .. })
        )
        && matches!(
            validate_protocol_switch(&base, &port_mut),
            Err(ProtocolSwitchError::EndpointPortMutated { .. })
        )
        && matches!(
            validate_protocol_switch(&base, &path_mut),
            Err(ProtocolSwitchError::EndpointPathMutated { .. })
        )
        && matches!(
            validate_protocol_switch(&base, &order_mut),
            Err(ProtocolSwitchError::EndpointOrderMutated { .. })
        )
        && matches!(
            validate_protocol_switch(&base, &pool_order_mut),
            Err(ProtocolSwitchError::EndpointOrderMutated { .. })
        )
        && matches!(
            validate_protocol_switch(&base, &mixed_scheme),
            Err(ProtocolSwitchError::MixedSchemeRejected)
        );

    let writer_standby_ok = mp_3x2
        .follower_roles
        .values()
        .all(|r| *r == FollowerRoleState::Synced)
        && mp_8x8
            .follower_roles
            .values()
            .all(|r| *r == FollowerRoleState::Synced)
        && mp_4x4_4x8.meta.pools[0].decommission.is_some()
        && mp_4x4_4x8.meta.pools[1].rebalance.is_some();

    let torn_recovery_ok = if torn_budget > 0 {
        single_ok && mp_3x2_ok && mp_w16_ok
    } else {
        mp_3x2_ok && mp_w16_ok
    };

    probes.always(
        "protocol_switch.bidirectional_single_pool_http_https_cycle",
        single_ok,
        json!({"topology": topology.name, "final_scheme": single.scheme.as_str()}),
    );
    probes.always(
        "protocol_switch.multipool_3x2_3x2_decommission_retained",
        mp_3x2_ok,
        json!({"id": mp_3x2.meta.id, "last_update": mp_3x2.meta.last_update}),
    );
    probes.always(
        "protocol_switch.multipool_4x4_4x8_and_8x8_8x8_rebalance_retained",
        mp_w16_ok,
        json!({"4x4_4x8_seq": mp_4x4_4x8.seq, "8x8_8x8_seq": mp_8x8.seq}),
    );
    probes.always(
        "protocol_switch.v3_poolbin_torn_replica_quorum_recovery",
        torn_recovery_ok,
        json!({"single_torn_budget": torn_budget}),
    );
    probes.always(
        "protocol_switch.v3_poolbin_subquorum_fails_closed",
        subquorum_failed_closed,
        json!({"subquorum_tears": subquorum_tears}),
    );
    probes.always(
        "protocol_switch.elected_writer_standby_follower_meta_preserved",
        writer_standby_ok,
        json!({"followers_3x2": mp_3x2.follower_roles.len(), "followers_8x8": mp_8x8.follower_roles.len()}),
    );
    probes.always(
        "protocol_switch.wildcard_rustfs_com_cn_custom_ca_verified",
        tls_ok,
        json!({"ca_id": mp_8x8.ca.ca_id}),
    );
    probes.always(
        "protocol_switch.mismatched_width_and_endpoint_mutations_rejected",
        mutations_rejected,
        json!({"width_mismatch_rejected": width_mismatch_rejected}),
    );

    if !(single_ok
        && mp_3x2_ok
        && mp_w16_ok
        && torn_recovery_ok
        && subquorum_failed_closed
        && writer_standby_ok
        && tls_ok
        && mutations_rejected)
    {
        oracle.record_violation(
            "http_https_protocol_switch",
            topology.name,
            format!(
                "single={single_ok} mp_3x2={mp_3x2_ok} mp_w16={mp_w16_ok} subquorum={subquorum_failed_closed} tls={tls_ok} mut={mutations_rejected}"
            ),
        );
    }

    trace.push(format!(
        "proto_switch:topo={}:seed={seed}:single={}:3x2={}:4x4_4x8={}:8x8_8x8={}",
        topology.name,
        single.fingerprint(),
        mp_3x2.fingerprint(),
        mp_4x4_4x8.fingerprint(),
        mp_8x8.fingerprint()
    ));
    ops
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "current_thread")]
    async fn scheme_neutral_pool_meta_retains_id_last_update_and_active_ops_across_4_hops() {
        let topo = TopologyKind::ThreeByTwo.spec();
        let mut cluster = ProtocolSwitchCluster::new(
            "unit-3x2+3x2",
            2027,
            vec![(0, topo, 1, 2), (1, topo, 1, 2)],
            EndpointScheme::Http,
        )
        .await;
        cluster.set_decommission_active(0, 1, BTreeSet::from(["k1".into(), "k2".into()]));
        cluster.set_rebalance_active(1, 0, 4096);
        cluster.persist_current_meta().await.unwrap();

        let id0 = cluster.meta.id.clone();
        let lu0 = cluster.meta.last_update;

        for target in [
            EndpointScheme::Https,
            EndpointScheme::Http,
            EndpointScheme::Https,
            EndpointScheme::Http,
        ] {
            let cand = re_scheme_inputs(&cluster.pools, target);
            let votes = cluster
                .switch_protocol_with_torn_restart(cand, 2, true)
                .await
                .unwrap();
            assert!(votes >= topo.read_quorum);
            assert_eq!(cluster.scheme, target);
            assert_eq!(cluster.meta.id, id0);
            assert_eq!(cluster.meta.last_update, lu0);
            assert!(cluster.meta.pools[0].decommission.as_ref().unwrap().active);
            assert_eq!(
                cluster.meta.pools[1]
                    .rebalance
                    .as_ref()
                    .unwrap()
                    .moved_bytes,
                4096
            );
            assert!(
                cluster
                    .follower_roles
                    .values()
                    .all(|r| *r == FollowerRoleState::Synced)
            );
        }
    }

    #[test]
    fn validates_uniform_w_and_rejects_mismatched_width_and_endpoint_mutations() {
        let p0_w16 = PoolTopologyInput {
            pool_idx: 0,
            nodes: 4,
            drives_per_node: 4,
            stripe_width: 16,
            parity: 4,
            endpoints: build_pool_endpoints(0, 4, 4, EndpointScheme::Http, 9000),
        };
        let p1_w16_4x8 = PoolTopologyInput {
            pool_idx: 1,
            nodes: 4,
            drives_per_node: 8,
            stripe_width: 16,
            parity: 4,
            endpoints: build_pool_endpoints(1, 4, 8, EndpointScheme::Http, 9000),
        };
        let p1_w6_3x2 = PoolTopologyInput {
            pool_idx: 1,
            nodes: 3,
            drives_per_node: 2,
            stripe_width: 6,
            parity: 3,
            endpoints: build_pool_endpoints(1, 3, 2, EndpointScheme::Http, 9000),
        };

        let cur = vec![p0_w16.clone(), p1_w16_4x8.clone()];
        let cand_https = re_scheme_inputs(&cur, EndpointScheme::Https);
        let plan = validate_protocol_switch(&cur, &cand_https).unwrap();
        assert_eq!(plan.target_scheme, EndpointScheme::Https);
        assert_eq!(plan.cluster_width, 16);
        assert_eq!(plan.cluster_parity, 4);

        // Reject W=16 + W=6 mismatched stripe-width expansion.
        assert_eq!(
            validate_protocol_switch(std::slice::from_ref(&p0_w16), &[p0_w16.clone(), p1_w6_3x2],),
            Err(ProtocolSwitchError::StripeWidthMismatch {
                expected: 16,
                actual: 6
            })
        );

        // Reject host, port, path, order mutations.
        let mut bad_host = cand_https.clone();
        bad_host[0].endpoints[0] = "https://wrong.rustfs.com.cn:9000/data/0".into();
        assert!(matches!(
            validate_protocol_switch(&cur, &bad_host),
            Err(ProtocolSwitchError::EndpointHostMutated { .. })
        ));

        let mut bad_port = cand_https.clone();
        bad_port[0].endpoints[0] = "https://pool0-node1.rustfs.com.cn:9443/data/0".into();
        assert!(matches!(
            validate_protocol_switch(&cur, &bad_port),
            Err(ProtocolSwitchError::EndpointPortMutated { .. })
        ));

        let mut bad_path = cand_https.clone();
        bad_path[0].endpoints[0] = "https://pool0-node1.rustfs.com.cn:9000/other/0".into();
        assert!(matches!(
            validate_protocol_switch(&cur, &bad_path),
            Err(ProtocolSwitchError::EndpointPathMutated { .. })
        ));

        let mut bad_order = cand_https;
        bad_order[0].endpoints.swap(0, 1);
        assert!(matches!(
            validate_protocol_switch(&cur, &bad_order),
            Err(ProtocolSwitchError::EndpointOrderMutated { .. })
        ));
    }
}
