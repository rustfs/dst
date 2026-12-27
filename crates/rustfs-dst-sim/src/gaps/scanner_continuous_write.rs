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

//! Deterministic state-machine model for `rustfs/rustfs#10641` ("Bucket size and
//! object count stuck for over 28 hours under continuous writes") and `#10648`:
//!
//! - Phase 1: Multi-quantum initial sweep (`initial_scan == true`,
//!   `ScanProgressStage::InProgress`) converging to a certified baseline across
//!   a multi-set `SimCluster`.
//! - Phase 2: Continuous flat, nested, and multipart foreground writes interleaved
//!   *mid-walk* across multi-quantum budgets (`ResourceDeferred` / object limits),
//!   cross-cycle plan transitions (`P3 -> P4`), cross-replica `SourceTree`
//!   handoffs (`SimSourceTree::downgrade_after_mutation` +
//!   `SimDurableProgress::advanced_from`), mid-Phase-2 `restart_nodes()` crash
//!   recovery, `AbandonedFolders` heal skipping vs execution, unseen
//!   `failed_objects` / `size_reconciliation` debt preservation on mutated sweeps,
//!   `ScannerBucketServiceRound::settle` turn accounting (including Turn-2
//!   same-cycle failure debt and fresh-cycle mid-listing compacted-child
//!   `DirectoryChangedError` debt), lagging mid-walk observations, and staged-MPU
//!   non-inflation.
//! - Phase 3: Quiescent recertification retiring `.usage-progress.json`, clearing
//!   failure debt and companion observations, and surviving post-certification
//!   node restart.

use crate::ecstore::{ClusterSimConfig, ErasureSetId, PutConditions, SimCluster};
use crate::oracle::ConsistencyOracle;
use crate::topology::TopologySpec;
use bytes::Bytes;
use rustfs_dst_faults::probe::{AssertionKind, ProbeRegistry};
use rustfs_dst_runtime::clock::{Clock, SimClock};
use rustfs_dst_runtime::disk::{DiskError, DiskIo, SimDiskIo};
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

const SCANNER_META_DIR: &str = ".rustfs.sys/scanner";
const USAGE_PROGRESS_PATH: &str = ".rustfs.sys/scanner/.usage-progress.json";
const USAGE_SNAPSHOT_PATH: &str = ".rustfs.sys/scanner/usage-snapshot.json";
const WALK_PREFIXES: [&str; 6] = ["aaa/", "bbb/", "compacted/", "logs/", "mpu/", ""];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExecutionMode {
    Fixed10641,
    MutantAbortOnRootDirStampChange,
    MutantDropCarriedSnapshotEstimate,
    MutantCertifyMutatedSweep,
    MutantWipeDormantSourceTreesOnMutation,
    MutantPruneUnseenDebtOnMutatedSweep,
    MutantExcuseTurn2FailureWithStaleSameCycleObs,
    MutantLoseCrossQuantumTaintOnCleanTail,
    MutantIgnoreMutationOriginGuard,
    MutantIgnoreResourceDeferredExcuse,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct PlanDigest([u8; 32]);

impl PlanDigest {
    fn for_snapshot_plan(generation: u64) -> Self {
        let mut h = Sha256::new();
        h.update(b"scanner-snapshot-plan-v1:");
        h.update(generation.to_le_bytes());
        Self(h.finalize().into())
    }

    fn for_cycle(cycle: u64) -> Self {
        let mut h = Sha256::new();
        h.update(b"scanner-cycle-plan-v1:");
        h.update(cycle.to_le_bytes());
        Self(h.finalize().into())
    }

    fn unverified_after_mutation(self) -> Self {
        let mut h = Sha256::new();
        h.update(b"scanner-live-directory-mutation-v1");
        h.update(self.0);
        Self(h.finalize().into())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct SimScanProgress {
    started_plan: PlanDigest,
    requested_plan: PlanDigest,
}

impl SimScanProgress {
    fn downgrade_after_mutation(mut self, origin: Option<PlanDigest>, mode: ExecutionMode) -> Self {
        let origin_matched = mode != ExecutionMode::MutantIgnoreMutationOriginGuard
            && origin.is_some_and(|plan| plan.unverified_after_mutation() == self.started_plan);
        if origin_matched || self.requested_plan.unverified_after_mutation() == self.started_plan {
            return self;
        }
        self.started_plan = self.started_plan.unverified_after_mutation();
        self
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct DirectoryStamp {
    seq: u64,
    updated_at_ms: i64,
}

fn compute_coverage_receipt_digest(
    bucket: &str,
    set_idx: usize,
    started_plan: PlanDigest,
    through: &str,
    prefix_totals: &BTreeMap<String, (u64, u64)>,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"sim-coverage-receipt-v3:");
    h.update(bucket.as_bytes());
    h.update((set_idx as u64).to_le_bytes());
    h.update(started_plan.0);
    h.update(through.as_bytes());
    for (prefix, &(objs, bytes)) in prefix_totals {
        if prefix.as_str() <= through {
            h.update(prefix.as_bytes());
            h.update(objs.to_le_bytes());
            h.update(bytes.to_le_bytes());
        }
    }
    h.finalize().into()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct SimDirectoryCheckpoint {
    parent: String,
    endpoint: String,
    started_plan: PlanDigest,
    entries_read: usize,
    digest: [u8; 32],
}

impl SimDirectoryCheckpoint {
    fn new(parent: &str, endpoint: &str, started_plan: PlanDigest, entries_read: usize) -> Self {
        let digest = Self::compute_digest(parent, endpoint, started_plan, entries_read);
        Self {
            parent: parent.to_string(),
            endpoint: endpoint.to_string(),
            started_plan,
            entries_read,
            digest,
        }
    }

    fn compute_digest(
        parent: &str,
        endpoint: &str,
        started_plan: PlanDigest,
        entries_read: usize,
    ) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"sim-dir-checkpoint-v1:");
        h.update(parent.as_bytes());
        h.update(endpoint.as_bytes());
        h.update(started_plan.0);
        h.update((entries_read as u64).to_le_bytes());
        h.finalize().into()
    }

    fn is_bound_to(&self, cache: &SetBucketCache) -> bool {
        cache
            .scan_progress
            .is_some_and(|p| p.started_plan == self.started_plan)
            && self.digest
                == Self::compute_digest(
                    &self.parent,
                    &self.endpoint,
                    self.started_plan,
                    self.entries_read,
                )
    }

    fn downgrade_after_mutation(
        mut self,
        old: &SetBucketCache,
        mode: ExecutionMode,
    ) -> Option<Self> {
        if !self.is_bound_to(old) {
            return None;
        }
        let downgraded = old
            .scan_progress?
            .downgrade_after_mutation(old.scan_mutation_origin, mode);
        self.started_plan = downgraded.started_plan;
        self.digest = Self::compute_digest(
            &self.parent,
            &self.endpoint,
            self.started_plan,
            self.entries_read,
        );
        Some(self)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct SimSourceTree {
    bucket: String,
    set_idx: usize,
    started_plan: PlanDigest,
    root_compacted: bool,
    frontier: Option<String>,
    receipt_digest: Option<[u8; 32]>,
    prefix_totals: BTreeMap<String, (u64, u64)>,
}

impl SimSourceTree {
    fn matches(&self, bucket: &str, set_idx: usize, started_plan: PlanDigest) -> bool {
        self.bucket == bucket && self.set_idx == set_idx && self.started_plan == started_plan
    }

    fn frontier_for<'a>(&'a self, cache: &SetBucketCache) -> Option<&'a str> {
        let progress = cache.scan_progress?;
        if !self.matches(&cache.bucket, cache.set_idx, progress.started_plan) {
            return None;
        }
        self.frontier.as_deref()
    }

    fn downgrade_after_mutation(
        mut self,
        old: &SetBucketCache,
        mode: ExecutionMode,
    ) -> Option<Self> {
        let old_progress = old.scan_progress?;
        if self.root_compacted || !self.matches(&old.bucket, old.set_idx, old_progress.started_plan)
        {
            return None;
        }
        let downgraded = old_progress.downgrade_after_mutation(old.scan_mutation_origin, mode);
        if let Some(through) = &self.frontier {
            let expected = compute_coverage_receipt_digest(
                &self.bucket,
                self.set_idx,
                self.started_plan,
                through,
                &self.prefix_totals,
            );
            if self.receipt_digest != Some(expected) {
                return None;
            }
            self.started_plan = downgraded.started_plan;
            self.receipt_digest = Some(compute_coverage_receipt_digest(
                &self.bucket,
                self.set_idx,
                self.started_plan,
                through,
                &self.prefix_totals,
            ));
        } else {
            if self.receipt_digest.is_some() {
                return None;
            }
            self.started_plan = downgraded.started_plan;
        }
        Some(self)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SimDurableProgress {
    bucket: String,
    set_idx: usize,
    started_plan: Option<PlanDigest>,
    active_source: Option<String>,
    frontier: Option<String>,
    dormant: BTreeMap<String, String>,
    listings: Vec<(String, String, usize)>,
}

impl SimDurableProgress {
    fn source_frontier(&self, source: Option<&str>) -> Option<&str> {
        if source == self.active_source.as_deref() {
            return self.frontier.as_deref();
        }
        self.dormant.get(source?).map(String::as_str)
    }

    fn covers_on(&self, source: Option<&str>, path: &str) -> bool {
        self.source_frontier(source)
            .is_some_and(|through| path <= through)
    }

    fn advanced_from(&self, previous: &Self) -> bool {
        if self.bucket != previous.bucket
            || self.set_idx != previous.set_idx
            || self.started_plan.is_none()
            || (self.started_plan != previous.started_plan
                && self.started_plan
                    != previous
                        .started_plan
                        .map(PlanDigest::unverified_after_mutation))
        {
            return false;
        }
        let active = self.active_source.as_deref();
        let old = previous.active_source.as_deref();
        if previous
            .frontier
            .as_deref()
            .is_some_and(|path| !self.covers_on(old, path))
            || previous
                .dormant
                .iter()
                .any(|(source, path)| !self.covers_on(Some(source), path))
        {
            return false;
        }
        let mut advanced = self.frontier.as_deref().is_some_and(|now| {
            previous
                .source_frontier(active)
                .is_none_or(|before| before < now)
        });
        for (parent, endpoint, before_entries) in &previous.listings {
            let extended = self.listings.iter().any(|(p, e, after_entries)| {
                p == parent && e == endpoint && after_entries >= before_entries
            }) || self.covers_on(Some(endpoint), parent);
            if !extended {
                return false;
            }
        }
        advanced = advanced
            || self
                .listings
                .iter()
                .any(|(parent, endpoint, after_entries)| {
                    let prev = previous
                        .listings
                        .iter()
                        .find(|(p, e, _)| p == parent && e == endpoint)
                        .map_or(0, |(_, _, n)| *n);
                    *after_entries > prev
                });
        advanced
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct SetBucketCache {
    bucket: String,
    set_idx: usize,
    next_cycle: u64,
    leader_epoch: u64,
    snapshot_complete: bool,
    root_compacted: bool,
    scan_plan_digest: Option<PlanDigest>,
    scan_progress: Option<SimScanProgress>,
    scan_mutation_origin: Option<PlanDigest>,
    scan_directory_source: Option<String>,
    coverage_frontier: Option<String>,
    coverage_receipt_digest: Option<[u8; 32]>,
    directory_work: Vec<SimDirectoryCheckpoint>,
    scan_source_trees: BTreeMap<String, SimSourceTree>,
    prefix_totals: BTreeMap<String, (u64, u64)>,
    cached_dirs: BTreeSet<String>,
    failed_objects: BTreeMap<String, u64>,
    size_reconciliation: BTreeMap<String, u32>,
    completed_observation: Option<DataUsageBucketObservationSource>,
    #[serde(skip)]
    scan_observation_recorded_this_turn: bool,
    #[serde(skip)]
    scan_resource_deferred: bool,
}

impl SetBucketCache {
    fn new(bucket: &str, set_idx: usize) -> Self {
        Self {
            bucket: bucket.to_string(),
            set_idx,
            next_cycle: 0,
            leader_epoch: 0,
            snapshot_complete: false,
            root_compacted: false,
            scan_plan_digest: None,
            scan_progress: None,
            scan_mutation_origin: None,
            scan_directory_source: None,
            coverage_frontier: None,
            coverage_receipt_digest: None,
            directory_work: Vec::new(),
            scan_source_trees: BTreeMap::new(),
            prefix_totals: BTreeMap::new(),
            cached_dirs: BTreeSet::new(),
            failed_objects: BTreeMap::new(),
            size_reconciliation: BTreeMap::new(),
            completed_observation: None,
            scan_observation_recorded_this_turn: false,
            scan_resource_deferred: false,
        }
    }

    fn has_scan_position(&self) -> bool {
        !self.directory_work.is_empty() || self.coverage_frontier.is_some()
    }

    fn validated_scan_frontier(&self) -> Option<&str> {
        let through = self.coverage_frontier.as_deref()?;
        let progress = self.scan_progress?;
        let expected = compute_coverage_receipt_digest(
            &self.bucket,
            self.set_idx,
            progress.started_plan,
            through,
            &self.prefix_totals,
        );
        (self.coverage_receipt_digest == Some(expected)).then_some(through)
    }

    fn seal_scan_frontier(&mut self, frontier: Option<&str>) {
        let Some(progress) = self.scan_progress else {
            self.coverage_frontier = None;
            self.coverage_receipt_digest = None;
            return;
        };
        match frontier {
            Some(through) => {
                self.coverage_frontier = Some(through.to_string());
                self.coverage_receipt_digest = Some(compute_coverage_receipt_digest(
                    &self.bucket,
                    self.set_idx,
                    progress.started_plan,
                    through,
                    &self.prefix_totals,
                ));
            }
            None => {
                self.coverage_frontier = None;
                self.coverage_receipt_digest = None;
            }
        }
    }

    fn clear_sweep_position(&mut self) {
        self.scan_mutation_origin = None;
        self.coverage_frontier = None;
        self.coverage_receipt_digest = None;
        self.directory_work.clear();
        self.scan_directory_source = None;
        self.scan_source_trees.clear();
    }

    fn prepare_bucket_checkpoint(&mut self, cycle: u64, epoch: u64, plan: PlanDigest) {
        self.next_cycle = cycle;
        self.leader_epoch = epoch;
        self.snapshot_complete = false;
        self.scan_observation_recorded_this_turn = false;
        self.scan_resource_deferred = false;
        self.directory_work = std::mem::take(&mut self.directory_work)
            .into_iter()
            .filter(|d| d.is_bound_to(self))
            .collect();
        if self.coverage_frontier.is_some() && self.validated_scan_frontier().is_none() {
            self.coverage_frontier = None;
            self.coverage_receipt_digest = None;
        }
        let has_position = self.has_scan_position();
        if let Some(progress) = &mut self.scan_progress
            && has_position
        {
            progress.requested_plan = plan;
        } else {
            self.scan_progress = Some(SimScanProgress {
                started_plan: plan,
                requested_plan: plan,
            });
            self.prefix_totals.clear();
            self.clear_sweep_position();
        }
        self.scan_plan_digest = None;
    }

    fn activate_directory_source(&mut self, source: &str, live_sources: &BTreeSet<String>) {
        let Some(progress) = self.scan_progress else {
            return;
        };
        let previous = self.scan_directory_source.replace(source.to_string());
        self.directory_work
            .retain(|w| w.endpoint == source || live_sources.contains(&w.endpoint));
        let bucket = self.bucket.clone();
        let set_idx = self.set_idx;
        self.scan_source_trees.retain(|k, t| {
            t.matches(&bucket, set_idx, progress.started_plan)
                && (k == source || live_sources.contains(k))
        });
        let Some(previous) = previous else {
            return;
        };
        if previous == source {
            return;
        }
        let entries = std::mem::take(&mut self.prefix_totals);
        let frontier = self.coverage_frontier.take();
        let receipt_digest = self.coverage_receipt_digest.take();
        if !self.root_compacted && live_sources.contains(&previous) {
            self.scan_source_trees.insert(
                previous,
                SimSourceTree {
                    bucket: self.bucket.clone(),
                    set_idx: self.set_idx,
                    started_plan: progress.started_plan,
                    root_compacted: self.root_compacted,
                    frontier,
                    receipt_digest,
                    prefix_totals: entries,
                },
            );
        }
        if let Some(tree) = self.scan_source_trees.remove(source) {
            self.prefix_totals = tree.prefix_totals;
            self.coverage_frontier = tree.frontier;
            self.coverage_receipt_digest = tree.receipt_digest;
            if self.coverage_frontier.is_some() && self.validated_scan_frontier().is_none() {
                self.prefix_totals.clear();
                self.coverage_frontier = None;
                self.coverage_receipt_digest = None;
            }
        }
    }

    fn durable_scan_progress(&self) -> SimDurableProgress {
        let dormant = self
            .scan_source_trees
            .iter()
            .filter_map(|(src, tree)| {
                tree.frontier_for(self)
                    .map(|f| (src.clone(), f.to_string()))
            })
            .collect();
        let listings = self
            .directory_work
            .iter()
            .filter(|d| d.is_bound_to(self))
            .map(|d| (d.parent.clone(), d.endpoint.clone(), d.entries_read))
            .collect();
        SimDurableProgress {
            bucket: self.bucket.clone(),
            set_idx: self.set_idx,
            started_plan: self.scan_progress.map(|p| p.started_plan),
            active_source: self.scan_directory_source.clone(),
            frontier: self.validated_scan_frontier().map(str::to_owned),
            dormant,
            listings,
        }
    }

    fn total_usage(&self) -> (u64, u64) {
        self.prefix_totals
            .values()
            .fold((0, 0), |(ao, ab), &(o, b)| (ao + o, ab + b))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct UsageProgressCheckpoint {
    epoch: u64,
    cycle: u64,
    bucket: String,
    set_idx: usize,
    active_source: String,
    frontier: Option<String>,
    objects: u64,
    bytes: u64,
    updated_at_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct DataUsageBucketObservationSource {
    set_idx: usize,
    bucket_incarnation: String,
    epoch: u64,
    cycle: u64,
    scan_plan_digest: PlanDigest,
    started_plan: PlanDigest,
    requested_plan: PlanDigest,
    objects: u64,
    bytes: u64,
    completed_at_ms: i64,
    visible_current: bool,
    coverage_gap: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct DataUsageBucketObservation {
    bucket: String,
    bucket_incarnation: String,
    objects: u64,
    bytes: u64,
    completed_at_ms: i64,
    sources_observed: usize,
    sources_total: usize,
    newest_epoch: u64,
    newest_cycle: u64,
    partial: bool,
    converged: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct CertifiedBucketUsage {
    bucket_incarnation: String,
    objects: u64,
    bytes: u64,
    cert_epoch: u64,
    cert_cycle: u64,
    usage_updated_at_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct ObservedBucketUsage {
    objects: u64,
    size: u64,
    completed_at_ms: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum ScanProgressStage {
    InProgress { active_sets: usize },
    Completed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct ScanProgress {
    stage: ScanProgressStage,
    objects: u64,
    size: u64,
    sources_observed: usize,
    sources_total: usize,
    partial: bool,
    converged: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AccountInfoSnapshot {
    usage_value_state: &'static str,
    initial_scan: bool,
    objects: u64,
    size: u64,
    usage_updated_at_ms: i64,
    observed_usage: Option<ObservedBucketUsage>,
    scan_progress: Option<ScanProgress>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DataUsageInfoSnapshot {
    usage_value_state: &'static str,
    objects: u64,
    size: u64,
    usage_updated_at_ms: i64,
    observed_buckets: BTreeMap<String, DataUsageBucketObservation>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PersistedUsageState {
    bucket_incarnations: BTreeMap<String, String>,
    set_snapshot_plan_digests: BTreeMap<usize, Option<PlanDigest>>,
    certified: BTreeMap<String, CertifiedBucketUsage>,
    set_caches: BTreeMap<String, BTreeMap<usize, SetBucketCache>>,
    scan_bucket_observations: BTreeMap<String, BTreeMap<usize, DataUsageBucketObservationSource>>,
    /// Per-erasure-set failure debt ledger mirroring `ScannerBucketServiceRound` (`set_idx -> bucket -> debt`).
    bucket_failure_debt: BTreeMap<usize, BTreeMap<String, u64>>,
    service_quanta: BTreeMap<usize, BTreeMap<String, u64>>,
}

impl PersistedUsageState {
    async fn load(disk: &SimDiskIo) -> Self {
        match disk.read_file(USAGE_SNAPSHOT_PATH).await {
            Ok(raw) => serde_json::from_slice(&raw).expect("decode persisted usage snapshot"),
            Err(DiskError::NotFound(_)) => Self::default(),
            Err(err) => panic!("unexpected usage snapshot read error: {err}"),
        }
    }

    async fn save(&self, disk: &SimDiskIo) {
        let payload = serde_json::to_vec(self).expect("encode persisted usage snapshot");
        disk.write_file(USAGE_SNAPSHOT_PATH, Bytes::from(payload))
            .await
            .expect("write usage snapshot");
        disk.fsync_file(USAGE_SNAPSHOT_PATH)
            .await
            .expect("fsync usage snapshot");
        crate::ecstore::fsync_dir_chain(disk, SCANNER_META_DIR)
            .await
            .expect("fsync scanner meta dir chain");
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct QuantumOutcome {
    set_idx: usize,
    finished_eof: bool,
    snapshot_complete: bool,
    scan_failed: bool,
    resource_deferred: bool,
    durable_progress_advanced: bool,
    abandoned_heal_executed: bool,
    abandoned_heal_skipped_on_mutation: bool,
    observed_objects: u64,
    observed_bytes: u64,
}

fn current_cycle_observation_excuses_failure_debt(
    observation: Option<&DataUsageBucketObservationSource>,
    recorded_this_turn: bool,
    epoch: u64,
    cycle: u64,
    mode: ExecutionMode,
) -> bool {
    let turn_gate = if mode == ExecutionMode::MutantExcuseTurn2FailureWithStaleSameCycleObs {
        true
    } else {
        recorded_this_turn
    };
    turn_gate && observation.is_some_and(|obs| obs.epoch == epoch && obs.cycle == cycle)
}

fn matches_snapshot(
    active_sets: &[usize],
    incarnation: &str,
    set_plan_digests: &BTreeMap<usize, Option<PlanDigest>>,
    cert: Option<&CertifiedBucketUsage>,
    sources: &BTreeMap<usize, DataUsageBucketObservationSource>,
) -> Option<DataUsageBucketObservation> {
    if active_sets.is_empty()
        || incarnation.is_empty()
        || incarnation == "00000000-0000-0000-0000-000000000000"
    {
        return None;
    }
    if let Some(cert) = cert
        && cert.bucket_incarnation != incarnation
    {
        return None;
    }

    // Mirror `crates/data-usage/src/usage_observation.rs:156-168`: every enclosing
    // snapshot set state must carry a `scan_plan_digest` and agree on the exact same plan.
    let mut agreed_plan: Option<PlanDigest> = None;
    for plan_opt in set_plan_digests.values() {
        let plan = (*plan_opt)?;
        if agreed_plan.is_some_and(|prev| prev != plan) {
            return None;
        }
        agreed_plan = Some(plan);
    }
    let agreed_plan = agreed_plan?;

    let mut total_objects = 0u64;
    let mut total_bytes = 0u64;
    let mut newest = (0u64, 0u64);
    let mut oldest_completed_at_ms: Option<i64> = None;
    let mut any_partial = false;
    let mut observed = 0usize;
    let mut prev_set: Option<usize> = None;

    for &set_idx in active_sets {
        if prev_set.is_some_and(|prev| prev >= set_idx) {
            return None;
        }
        prev_set = Some(set_idx);
        if set_plan_digests.get(&set_idx).copied().flatten() != Some(agreed_plan) {
            return None;
        }
        let src = sources.get(&set_idx)?;
        if !src.visible_current
            || src.set_idx != set_idx
            || src.bucket_incarnation != incarnation
            || src.scan_plan_digest != agreed_plan
        {
            return None;
        }
        observed += 1;
        total_objects = total_objects.checked_add(src.objects)?;
        total_bytes = total_bytes.checked_add(src.bytes)?;
        if (src.epoch, src.cycle) > newest {
            newest = (src.epoch, src.cycle);
        }
        oldest_completed_at_ms = Some(match oldest_completed_at_ms {
            Some(prev) => prev.min(src.completed_at_ms),
            None => src.completed_at_ms,
        });
        if src.coverage_gap {
            any_partial = true;
        }
    }

    if let Some(cert) = cert
        && newest <= (cert.cert_epoch, cert.cert_cycle)
    {
        return None;
    }

    Some(DataUsageBucketObservation {
        bucket: String::new(),
        bucket_incarnation: incarnation.to_string(),
        objects: total_objects,
        bytes: total_bytes,
        completed_at_ms: oldest_completed_at_ms?,
        sources_observed: observed,
        sources_total: active_sets.len(),
        newest_epoch: newest.0,
        newest_cycle: newest.1,
        partial: any_partial,
        converged: !any_partial && observed == active_sets.len(),
    })
}

#[derive(Clone, Debug)]
struct QuantumPlan<'a> {
    source: &'a str,
    max_prefixes: Option<usize>,
    stop_mid_listing_in: Option<(&'a str, usize)>,
    mid_walk_mutation_after_prefix: Option<&'a str>,
    force_mid_listing_dir_changed_in: Option<&'a str>,
    resource_deferred_stop: bool,
    defer_immediately_without_progress: bool,
}

impl<'a> Default for QuantumPlan<'a> {
    fn default() -> Self {
        Self {
            source: "replica-a",
            max_prefixes: None,
            stop_mid_listing_in: None,
            mid_walk_mutation_after_prefix: None,
            force_mid_listing_dir_changed_in: None,
            resource_deferred_stop: false,
            defer_immediately_without_progress: false,
        }
    }
}

struct MultiSetCluster {
    topology: TopologySpec,
    seed: u64,
    clock: SimClock,
    sets: Vec<SimCluster>,
    tombstoned_sets: Vec<bool>,
    dir_stamps: BTreeMap<(usize, String, String), DirectoryStamp>,
    scanner_disk: SimDiskIo,
    usage_state: PersistedUsageState,
    in_flight_uploads: Vec<(usize, String, usize)>,
}

impl MultiSetCluster {
    fn new(topology: TopologySpec, seed: u64, num_sets: usize, rng: &SimRng) -> Self {
        let clock = SimClock::new().with_auto_advance(true);
        let mut sets = Vec::with_capacity(num_sets);
        for set_idx in 0..num_sets {
            let mut cluster = SimCluster::new_with_shared_clock(
                topology,
                seed ^ ((set_idx as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15)),
                clock.clone(),
                ClusterSimConfig {
                    auto_advance_clock: true,
                    disk_perf: None,
                    buggify_prob: 0.0,
                },
            );
            cluster.set_erasure_set_id(ErasureSetId {
                pool_idx: 0,
                set_idx,
            });
            sets.push(cluster);
        }
        let scanner_disk = SimDiskIo::new("scanner-usage-disk", rng.fork("scanner-disk"));
        let default_snapshot_plan = PlanDigest::for_snapshot_plan(1);
        let mut usage_state = PersistedUsageState::default();
        for set_idx in 0..num_sets {
            usage_state
                .set_snapshot_plan_digests
                .insert(set_idx, Some(default_snapshot_plan));
        }
        Self {
            topology,
            seed,
            clock,
            sets,
            tombstoned_sets: vec![false; num_sets],
            dir_stamps: BTreeMap::new(),
            scanner_disk,
            usage_state,
            in_flight_uploads: Vec::new(),
        }
    }

    fn active_set_indices(&self) -> Vec<usize> {
        self.tombstoned_sets
            .iter()
            .enumerate()
            .filter_map(|(idx, &tombstoned)| (!tombstoned).then_some(idx))
            .collect()
    }

    fn live_sources() -> BTreeSet<String> {
        BTreeSet::from(["replica-a".to_string(), "replica-b".to_string()])
    }

    fn set_failure_debt(&self, set_idx: usize, bucket: &str) -> u64 {
        self.usage_state
            .bucket_failure_debt
            .get(&set_idx)
            .and_then(|per_set| per_set.get(bucket))
            .copied()
            .unwrap_or(0)
    }

    fn bucket_total_failure_debt(&self, bucket: &str) -> u64 {
        self.usage_state
            .bucket_failure_debt
            .values()
            .filter_map(|per_set| per_set.get(bucket).copied())
            .sum()
    }

    fn bump_dir_stamp(&mut self, set_idx: usize, bucket: &str, dir_path: &str) {
        let now_ms = self.clock.now_unix_ms();
        let entry = self
            .dir_stamps
            .entry((set_idx, bucket.to_string(), dir_path.to_string()))
            .or_default();
        entry.seq += 1;
        entry.updated_at_ms = now_ms;
    }

    fn get_dir_stamp(&self, set_idx: usize, bucket: &str, dir_path: &str) -> DirectoryStamp {
        self.dir_stamps
            .get(&(set_idx, bucket.to_string(), dir_path.to_string()))
            .cloned()
            .unwrap_or_default()
    }

    fn bump_dir_stamp_for_key(&mut self, set_idx: usize, bucket: &str, key: &str) {
        if let Some((top, _)) = key.split_once('/') {
            self.bump_dir_stamp(set_idx, bucket, &format!("{top}/"));
        }
        self.bump_dir_stamp(set_idx, bucket, "");
    }

    fn bucket_incarnation_for(bucket: &str, generation: u64) -> String {
        format!("{bucket}-incarnation-gen-{generation}")
    }

    fn ensure_bucket_incarnation(&mut self, bucket: &str) -> String {
        self.usage_state
            .bucket_incarnations
            .entry(bucket.to_string())
            .or_insert_with(|| Self::bucket_incarnation_for(bucket, 1))
            .clone()
    }

    fn current_bucket_incarnation(&self, bucket: &str) -> &str {
        self.usage_state
            .bucket_incarnations
            .get(bucket)
            .map_or("", String::as_str)
    }

    fn current_certified_usage(&self, bucket: &str) -> Option<&CertifiedBucketUsage> {
        let incarnation = self.current_bucket_incarnation(bucket);
        if incarnation.is_empty() || incarnation == "00000000-0000-0000-0000-000000000000" {
            return None;
        }
        self.usage_state
            .certified
            .get(bucket)
            .filter(|c| c.bucket_incarnation == incarnation)
    }

    async fn put_object_on_set(&mut self, set_idx: usize, bucket: &str, key: &str, payload: &[u8]) {
        self.ensure_bucket_incarnation(bucket);
        let node = self.sets[set_idx].topology.node_ids()[0].clone();
        self.sets[set_idx]
            .put_object(&node, bucket, key, payload, PutConditions::default())
            .await
            .expect("put_object on erasure set");
        self.bump_dir_stamp_for_key(set_idx, bucket, key);
    }

    async fn stage_and_commit_multipart_on_set(
        &mut self,
        set_idx: usize,
        bucket: &str,
        key: &str,
        part1: &[u8],
        part2: &[u8],
    ) {
        self.ensure_bucket_incarnation(bucket);
        let node = self.sets[set_idx].topology.node_ids()[0].clone();
        let upload_id = self.sets[set_idx].create_multipart(bucket, key);
        self.sets[set_idx]
            .upload_part(&node, &upload_id, 1, part1)
            .await
            .expect("upload multipart part 1");
        self.sets[set_idx]
            .upload_part(&node, &upload_id, 2, part2)
            .await
            .expect("upload multipart part 2");
        self.sets[set_idx]
            .complete_multipart(&node, &upload_id)
            .await
            .expect("complete multipart upload");
        self.bump_dir_stamp_for_key(set_idx, bucket, key);
    }

    async fn stage_in_flight_multipart_on_set(
        &mut self,
        set_idx: usize,
        bucket: &str,
        key: &str,
        part_data: &[u8],
    ) {
        self.ensure_bucket_incarnation(bucket);
        let node = self.sets[set_idx].topology.node_ids()[0].clone();
        let upload_id = self.sets[set_idx].create_multipart(bucket, key);
        self.sets[set_idx]
            .upload_part(&node, &upload_id, 1, part_data)
            .await
            .expect("stage in-flight multipart part");
        self.in_flight_uploads
            .push((set_idx, upload_id, part_data.len()));
    }

    fn key_belongs_to_prefix(key: &str, prefix: &str) -> bool {
        if prefix.is_empty() {
            !key.contains('/')
        } else {
            key.starts_with(prefix)
        }
    }

    async fn enumerate_prefix_on_set(
        &self,
        set_idx: usize,
        bucket: &str,
        prefix: &str,
    ) -> (Vec<String>, u64, u64) {
        let node = self.sets[set_idx].topology.node_ids()[0].clone();
        let listed = self.sets[set_idx]
            .list_objects(&node, bucket)
            .await
            .unwrap_or_default();
        let mut keys = Vec::new();
        let mut objects = 0u64;
        let mut bytes = 0u64;
        for item in listed {
            if Self::key_belongs_to_prefix(&item.key, prefix) {
                let head = self.sets[set_idx]
                    .head_object(&node, bucket, &item.key)
                    .await
                    .expect("head_object on erasure set");
                keys.push(item.key);
                objects += 1;
                bytes += head.orig_len as u64;
            }
        }
        (keys, objects, bytes)
    }

    async fn measure_set_live_usage(&self, set_idx: usize, bucket: &str) -> (u64, u64) {
        let node = self.sets[set_idx].topology.node_ids()[0].clone();
        let listed = self.sets[set_idx]
            .list_objects(&node, bucket)
            .await
            .unwrap_or_default();
        let mut objects = 0u64;
        let mut bytes = 0u64;
        for item in listed {
            let head = self.sets[set_idx]
                .head_object(&node, bucket, &item.key)
                .await
                .expect("head_object on erasure set");
            objects += 1;
            bytes += head.orig_len as u64;
        }
        (objects, bytes)
    }

    async fn measure_cluster_ground_truth(&self, bucket: &str) -> (u64, u64) {
        let mut total_objects = 0u64;
        let mut total_bytes = 0u64;
        for set_idx in self.active_set_indices() {
            let (objs, bytes) = self.measure_set_live_usage(set_idx, bucket).await;
            total_objects += objs;
            total_bytes += bytes;
        }
        (total_objects, total_bytes)
    }

    async fn write_progress_checkpoint(&self, progress: &UsageProgressCheckpoint) {
        let prog_bytes = serde_json::to_vec(progress).expect("encode usage progress");
        self.scanner_disk
            .write_file(USAGE_PROGRESS_PATH, Bytes::from(prog_bytes))
            .await
            .expect("write .usage-progress.json");
        self.scanner_disk
            .fsync_file(USAGE_PROGRESS_PATH)
            .await
            .expect("fsync .usage-progress.json");
        crate::ecstore::fsync_dir_chain(&self.scanner_disk, SCANNER_META_DIR)
            .await
            .expect("fsync scanner dir chain");
    }

    async fn read_progress_checkpoint(&self) -> Option<UsageProgressCheckpoint> {
        match self.scanner_disk.read_file(USAGE_PROGRESS_PATH).await {
            Ok(raw) => Some(serde_json::from_slice(&raw).expect("decode .usage-progress.json")),
            Err(DiskError::NotFound(_)) => None,
            Err(err) => panic!("unexpected .usage-progress.json read error: {err}"),
        }
    }

    async fn inject_mid_walk_continuous_writes(
        &mut self,
        set_idx: usize,
        bucket: &str,
        prefix: &str,
        cycle: u64,
        seq: u64,
        rng: &SimRng,
    ) {
        // 1. Write directly into the JUST-ENUMERATED `prefix` (mirroring
        //    `BEFORE_VERIFY_CURRENT_HOOK` in `FolderScanner::prepare_abandoned_children`)
        //    so `verify_current()` detects the `DirectoryStamp` change on `prefix` AND
        //    the walk's observation genuinely lags behind post-walk live usage.
        let late_key = format!("{prefix}late-c{cycle}-s{set_idx}-{seq}");
        let late_len = 280 + rng.gen_range_usize(96) + set_idx * 17;
        self.put_object_on_set(set_idx, bucket, &late_key, &vec![0xA5u8; late_len])
            .await;

        // 2. Write into NOT-YET-WALKED `logs/` and `mpu/` so the walk's observation also
        //    genuinely advances monotonically over the previous cycle's observation.
        let nested_key = format!("logs/c{cycle}/s{set_idx}/item-{seq}");
        let nested_len = 512 + rng.gen_range_usize(192) + (cycle as usize) * 19;
        self.put_object_on_set(set_idx, bucket, &nested_key, &vec![0x5Au8; nested_len])
            .await;

        let mpu_key = format!("mpu/c{cycle}/s{set_idx}/parted-{seq}");
        let part1 = vec![0x11u8; 400 + set_idx * 13];
        let part2 = vec![0x22u8; 300 + (cycle as usize) * 11];
        self.stage_and_commit_multipart_on_set(set_idx, bucket, &mpu_key, &part1, &part2)
            .await;

        // 3. Stage an uncommitted in-flight multipart upload to prove staged parts never
        //    inflate scanner observations or certified totals.
        let staged_key = format!("mpu/staged-uncommitted-c{cycle}-s{set_idx}-{seq}");
        self.stage_in_flight_multipart_on_set(set_idx, bucket, &staged_key, &[0xEEu8; 1024])
            .await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_set_quantum(
        &mut self,
        mode: ExecutionMode,
        bucket: &str,
        set_idx: usize,
        epoch: u64,
        cycle: u64,
        qplan: QuantumPlan<'_>,
        write_seq: u64,
        rng: &SimRng,
    ) -> QuantumOutcome {
        let requested_plan = PlanDigest::for_cycle(cycle);
        let mut old_cache = self
            .usage_state
            .set_caches
            .entry(bucket.to_string())
            .or_default()
            .get(&set_idx)
            .cloned()
            .unwrap_or_else(|| SetBucketCache::new(bucket, set_idx));

        old_cache.prepare_bucket_checkpoint(cycle, epoch, requested_plan);
        let old_had_scan_position = old_cache.has_scan_position();
        let before_progress = old_cache.durable_scan_progress();

        old_cache.activate_directory_source(qplan.source, &Self::live_sources());
        let resume_frontier = old_cache.validated_scan_frontier().map(str::to_owned);
        let mut new_cache = old_cache.clone();
        new_cache.scan_observation_recorded_this_turn = false;
        new_cache.scan_resource_deferred = false;

        if qplan.defer_immediately_without_progress {
            new_cache.scan_resource_deferred = true;
            let advanced = new_cache
                .durable_scan_progress()
                .advanced_from(&before_progress);
            let deferred_flag = new_cache.scan_resource_deferred;
            let (objs, bytes) = new_cache.total_usage();
            self.settle_set_turn(
                mode,
                bucket,
                set_idx,
                epoch,
                cycle,
                advanced,
                new_cache.completed_observation.as_ref(),
                &new_cache,
            );
            self.usage_state
                .set_caches
                .entry(bucket.to_string())
                .or_default()
                .insert(set_idx, new_cache);
            self.usage_state.save(&self.scanner_disk).await;
            return QuantumOutcome {
                set_idx,
                finished_eof: false,
                snapshot_complete: false,
                scan_failed: false,
                resource_deferred: deferred_flag,
                durable_progress_advanced: advanced,
                abandoned_heal_executed: false,
                abandoned_heal_skipped_on_mutation: false,
                observed_objects: objs,
                observed_bytes: bytes,
            };
        }

        let initial_root_stamp = self.get_dir_stamp(set_idx, bucket, "");
        let mut prefixes_walked_this_quantum = 0usize;
        let mut seen_keys = BTreeSet::new();
        let mut seen_dirs = BTreeSet::new();
        let mut directory_mutated_in_quantum = false;
        let mut abandoned_heal_executed = false;
        let mut abandoned_heal_skipped_on_mutation = false;

        for prefix in WALK_PREFIXES {
            if let Some(ref through) = resume_frontier
                && !prefix.is_empty()
                && prefix <= through.as_str()
            {
                continue;
            }

            // Mid-listing `DirectoryChangedError` (`scanner directory changed before listing completed`).
            if qplan.force_mid_listing_dir_changed_in == Some(prefix) {
                self.put_object_on_set(
                    set_idx,
                    bucket,
                    &format!("{prefix}midlist-c{cycle}-s{set_idx}"),
                    b"compacted-midlist-mutation",
                )
                .await;

                if mode == ExecutionMode::MutantAbortOnRootDirStampChange {
                    *self
                        .usage_state
                        .bucket_failure_debt
                        .entry(set_idx)
                        .or_default()
                        .entry(bucket.to_string())
                        .or_insert(0) += 1;
                    self.usage_state.save(&self.scanner_disk).await;
                    return QuantumOutcome {
                        set_idx,
                        finished_eof: false,
                        snapshot_complete: false,
                        scan_failed: true,
                        resource_deferred: false,
                        durable_progress_advanced: false,
                        abandoned_heal_executed: false,
                        abandoned_heal_skipped_on_mutation: false,
                        observed_objects: 0,
                        observed_bytes: 0,
                    };
                }

                // Production `scanner_folder.rs:3643-3659`: return `old_cache` as `PartialCache`
                // with `clear_sweep_position`, `snapshot_complete = false`, and
                // `scan_observation_recorded_this_turn = false`.
                let mut partial_cache = old_cache;
                partial_cache.snapshot_complete = false;
                partial_cache.scan_plan_digest = None;
                partial_cache.clear_sweep_position();
                partial_cache.scan_observation_recorded_this_turn = false;
                partial_cache.scan_resource_deferred = false;
                let deferred_flag = partial_cache.scan_resource_deferred;
                self.settle_set_turn(
                    mode,
                    bucket,
                    set_idx,
                    epoch,
                    cycle,
                    false,
                    partial_cache.completed_observation.as_ref(),
                    &partial_cache,
                );
                self.usage_state
                    .set_caches
                    .entry(bucket.to_string())
                    .or_default()
                    .insert(set_idx, partial_cache);
                self.usage_state.save(&self.scanner_disk).await;
                return QuantumOutcome {
                    set_idx,
                    finished_eof: false,
                    snapshot_complete: false,
                    scan_failed: false,
                    resource_deferred: deferred_flag,
                    durable_progress_advanced: false,
                    abandoned_heal_executed: false,
                    abandoned_heal_skipped_on_mutation: false,
                    observed_objects: 0,
                    observed_bytes: 0,
                };
            }

            if let Some((stop_prefix, entries_read)) = qplan.stop_mid_listing_in
                && stop_prefix == prefix
            {
                let progress = new_cache.scan_progress.expect("active progress");
                new_cache
                    .directory_work
                    .retain(|d| !(d.parent == prefix && d.endpoint == qplan.source));
                new_cache.directory_work.push(SimDirectoryCheckpoint::new(
                    prefix,
                    qplan.source,
                    progress.started_plan,
                    entries_read,
                ));
                new_cache.scan_resource_deferred = qplan.resource_deferred_stop;
                let deferred_flag = new_cache.scan_resource_deferred;
                let advanced = new_cache
                    .durable_scan_progress()
                    .advanced_from(&before_progress);
                let (objs, bytes) = new_cache.total_usage();
                let cp = UsageProgressCheckpoint {
                    epoch,
                    cycle,
                    bucket: bucket.to_string(),
                    set_idx,
                    active_source: qplan.source.to_string(),
                    frontier: new_cache.coverage_frontier.clone(),
                    objects: objs,
                    bytes,
                    updated_at_ms: self.clock.now_unix_ms(),
                };
                self.write_progress_checkpoint(&cp).await;
                self.settle_set_turn(
                    mode,
                    bucket,
                    set_idx,
                    epoch,
                    cycle,
                    advanced,
                    new_cache.completed_observation.as_ref(),
                    &new_cache,
                );
                self.usage_state
                    .set_caches
                    .entry(bucket.to_string())
                    .or_default()
                    .insert(set_idx, new_cache);
                self.usage_state.save(&self.scanner_disk).await;
                return QuantumOutcome {
                    set_idx,
                    finished_eof: false,
                    snapshot_complete: false,
                    scan_failed: false,
                    resource_deferred: deferred_flag,
                    durable_progress_advanced: advanced,
                    abandoned_heal_executed,
                    abandoned_heal_skipped_on_mutation,
                    observed_objects: objs,
                    observed_bytes: bytes,
                };
            }

            let dir_stamp_before = self.get_dir_stamp(set_idx, bucket, prefix);
            let (keys, objs, bytes) = self.enumerate_prefix_on_set(set_idx, bucket, prefix).await;
            if objs > 0 && !prefix.is_empty() {
                seen_dirs.insert(prefix.to_string());
                new_cache.cached_dirs.insert(prefix.to_string());
            }
            for k in keys {
                if new_cache.failed_objects.contains_key(&k) {
                    seen_keys.insert(k.clone());
                }
                if let Some(attempts) = new_cache.size_reconciliation.get_mut(&k) {
                    *attempts = attempts.saturating_add(1);
                }
                seen_keys.insert(k);
            }
            new_cache
                .prefix_totals
                .insert(prefix.to_string(), (objs, bytes));

            // Inject concurrent foreground writes AFTER enumerating `prefix` and BEFORE
            // `prepare_abandoned_children` (`verify_current()`).
            if qplan.mid_walk_mutation_after_prefix == Some(prefix) {
                self.inject_mid_walk_continuous_writes(
                    set_idx, bucket, prefix, cycle, write_seq, rng,
                )
                .await;
            }

            let stale_children_for_prefix: Vec<String> = new_cache
                .cached_dirs
                .iter()
                .filter(|d| {
                    let trimmed = d.trim_end_matches('/');
                    let parent = match trimmed.rfind('/') {
                        Some(idx) => &trimmed[..=idx],
                        None => "",
                    };
                    parent == prefix
                        && !seen_dirs.contains(*d)
                        && !new_cache.prefix_totals.get(*d).is_some_and(|(o, _)| *o > 0)
                })
                .cloned()
                .collect();

            let dir_stamp_after = self.get_dir_stamp(set_idx, bucket, prefix);
            let root_changed_at_eof =
                prefix.is_empty() && self.get_dir_stamp(set_idx, bucket, "") != initial_root_stamp;
            if dir_stamp_after != dir_stamp_before || root_changed_at_eof {
                directory_mutated_in_quantum = true;
                if mode == ExecutionMode::MutantAbortOnRootDirStampChange {
                    *self
                        .usage_state
                        .bucket_failure_debt
                        .entry(set_idx)
                        .or_default()
                        .entry(bucket.to_string())
                        .or_insert(0) += 1;
                    self.usage_state.save(&self.scanner_disk).await;
                    return QuantumOutcome {
                        set_idx,
                        finished_eof: false,
                        snapshot_complete: false,
                        scan_failed: true,
                        resource_deferred: false,
                        durable_progress_advanced: false,
                        abandoned_heal_executed: false,
                        abandoned_heal_skipped_on_mutation: false,
                        observed_objects: 0,
                        observed_bytes: 0,
                    };
                }

                // `prepare_abandoned_children` skips `AbandonedFolders` heal on mutated dir
                // (`listing.abandoned_children.clear()`) and downgrades `scan_progress`,
                // `scan_source_trees`, and parked `directory_work`.
                if !stale_children_for_prefix.is_empty() {
                    abandoned_heal_skipped_on_mutation = true;
                }
                if mode != ExecutionMode::MutantCertifyMutatedSweep {
                    let old_progress = old_cache.scan_progress.expect("old scan_progress");
                    let downgraded =
                        old_progress.downgrade_after_mutation(old_cache.scan_mutation_origin, mode);
                    if new_cache.scan_progress != Some(downgraded) {
                        new_cache.scan_progress = Some(downgraded);
                        new_cache.scan_mutation_origin = Some(old_progress.started_plan);
                        if mode == ExecutionMode::MutantWipeDormantSourceTreesOnMutation {
                            new_cache.scan_source_trees.clear();
                        } else {
                            new_cache.scan_source_trees =
                                std::mem::take(&mut new_cache.scan_source_trees)
                                    .into_iter()
                                    .filter_map(|(src, tree)| {
                                        tree.downgrade_after_mutation(&old_cache, mode)
                                            .map(|t| (src, t))
                                    })
                                    .collect();
                        }
                        new_cache.directory_work = std::mem::take(&mut new_cache.directory_work)
                            .into_iter()
                            .filter_map(|d| d.downgrade_after_mutation(&old_cache, mode))
                            .collect();
                    }
                }
            } else if !stale_children_for_prefix.is_empty() {
                // Clean `prepare_abandoned_children` on an unmutated directory heals its stale cached children.
                for d in stale_children_for_prefix {
                    new_cache.cached_dirs.remove(&d);
                }
                abandoned_heal_executed = true;
            }

            new_cache
                .directory_work
                .retain(|d| !(d.parent == prefix && d.endpoint == qplan.source));
            if !prefix.is_empty() {
                new_cache.seal_scan_frontier(Some(prefix));
            }
            prefixes_walked_this_quantum += 1;

            if qplan
                .max_prefixes
                .is_some_and(|limit| prefixes_walked_this_quantum >= limit && !prefix.is_empty())
            {
                new_cache.scan_resource_deferred = qplan.resource_deferred_stop;
                let deferred_flag = new_cache.scan_resource_deferred;
                let advanced = new_cache
                    .durable_scan_progress()
                    .advanced_from(&before_progress);
                let (objs, bytes) = new_cache.total_usage();
                let cp = UsageProgressCheckpoint {
                    epoch,
                    cycle,
                    bucket: bucket.to_string(),
                    set_idx,
                    active_source: qplan.source.to_string(),
                    frontier: new_cache.coverage_frontier.clone(),
                    objects: objs,
                    bytes,
                    updated_at_ms: self.clock.now_unix_ms(),
                };
                self.write_progress_checkpoint(&cp).await;
                self.settle_set_turn(
                    mode,
                    bucket,
                    set_idx,
                    epoch,
                    cycle,
                    advanced,
                    new_cache.completed_observation.as_ref(),
                    &new_cache,
                );
                self.usage_state
                    .set_caches
                    .entry(bucket.to_string())
                    .or_default()
                    .insert(set_idx, new_cache);
                self.usage_state.save(&self.scanner_disk).await;
                return QuantumOutcome {
                    set_idx,
                    finished_eof: false,
                    snapshot_complete: false,
                    scan_failed: false,
                    resource_deferred: deferred_flag,
                    durable_progress_advanced: advanced,
                    abandoned_heal_executed,
                    abandoned_heal_skipped_on_mutation,
                    observed_objects: objs,
                    observed_bytes: bytes,
                };
            }
        }

        // Negative mutant: drops durable cross-quantum taint whenever the resumed tail is clean.
        if mode == ExecutionMode::MutantLoseCrossQuantumTaintOnCleanTail
            && old_had_scan_position
            && !directory_mutated_in_quantum
            && let Some(progress) = &mut new_cache.scan_progress
        {
            progress.started_plan = progress.requested_plan;
        }

        // Reached EOF across the entire set namespace: run debt reconciliation + observation/certify!
        let mixed_coverage = new_cache
            .scan_progress
            .is_some_and(|p| p.started_plan != p.requested_plan);
        let skip_debt_prune = if mode == ExecutionMode::MutantPruneUnseenDebtOnMutatedSweep {
            resume_frontier.is_some() || old_had_scan_position
        } else {
            resume_frontier.is_some() || old_had_scan_position || mixed_coverage
        };
        if !skip_debt_prune {
            new_cache
                .failed_objects
                .retain(|k, _| seen_keys.contains(k));
            let old_reconcile = &old_cache.size_reconciliation;
            new_cache.size_reconciliation.retain(|k, attempts| {
                old_reconcile
                    .get(k)
                    .is_none_or(|old_attempts| *attempts > *old_attempts)
            });
        }

        let unresolved_objects =
            !new_cache.failed_objects.is_empty() || !new_cache.size_reconciliation.is_empty();
        new_cache.snapshot_complete = !unresolved_objects && !mixed_coverage;

        let bucket_incarnation = self.ensure_bucket_incarnation(bucket);
        let snapshot_plan_digest = self
            .usage_state
            .set_snapshot_plan_digests
            .get(&set_idx)
            .copied()
            .flatten()
            .unwrap_or_else(|| PlanDigest::for_snapshot_plan(1));
        let completed_at_ms = self.clock.now_unix_ms();
        let (total_objs, total_bytes) = new_cache.total_usage();
        let mut recorded_obs = None;
        if mixed_coverage && !unresolved_objects {
            let progress = new_cache.scan_progress.expect("mixed progress");
            let obs = DataUsageBucketObservationSource {
                set_idx,
                bucket_incarnation: bucket_incarnation.clone(),
                epoch,
                cycle,
                scan_plan_digest: snapshot_plan_digest,
                started_plan: progress.started_plan,
                requested_plan: progress.requested_plan,
                objects: total_objs,
                bytes: total_bytes,
                completed_at_ms,
                visible_current: true,
                coverage_gap: false,
            };
            new_cache.completed_observation = Some(obs.clone());
            new_cache.scan_observation_recorded_this_turn = true;
            recorded_obs = Some(obs.clone());
            self.usage_state
                .scan_bucket_observations
                .entry(bucket.to_string())
                .or_default()
                .insert(set_idx, obs);
            let cp = UsageProgressCheckpoint {
                epoch,
                cycle,
                bucket: bucket.to_string(),
                set_idx,
                active_source: qplan.source.to_string(),
                frontier: None,
                objects: total_objs,
                bytes: total_bytes,
                updated_at_ms: completed_at_ms,
            };
            self.write_progress_checkpoint(&cp).await;
        } else if new_cache.snapshot_complete {
            new_cache.completed_observation = None;
            self.usage_state
                .scan_bucket_observations
                .entry(bucket.to_string())
                .or_default()
                .insert(
                    set_idx,
                    DataUsageBucketObservationSource {
                        set_idx,
                        bucket_incarnation,
                        epoch,
                        cycle,
                        scan_plan_digest: snapshot_plan_digest,
                        started_plan: requested_plan,
                        requested_plan,
                        objects: total_objs,
                        bytes: total_bytes,
                        completed_at_ms,
                        visible_current: true,
                        coverage_gap: false,
                    },
                );
        }

        // Mirror `scanner_folder.rs:3595-3611`: reset `started_plan = requested_plan` on
        // uncertified EOF PartialCache and clear `scan_progress` on certified Ok(cache)!
        if let Some(progress) = &mut new_cache.scan_progress {
            if new_cache.snapshot_complete {
                new_cache.scan_plan_digest = Some(progress.requested_plan);
                new_cache.scan_progress = None;
            } else {
                progress.started_plan = progress.requested_plan;
                new_cache.scan_plan_digest = None;
            }
        }
        new_cache.clear_sweep_position();

        let deferred_flag = new_cache.scan_resource_deferred;
        self.settle_set_turn(
            mode,
            bucket,
            set_idx,
            epoch,
            cycle,
            false,
            recorded_obs
                .as_ref()
                .or(new_cache.completed_observation.as_ref()),
            &new_cache,
        );
        self.usage_state
            .set_caches
            .entry(bucket.to_string())
            .or_default()
            .insert(set_idx, new_cache.clone());
        self.maybe_publish_certified_cycle(bucket, epoch, cycle)
            .await;
        self.usage_state.save(&self.scanner_disk).await;

        QuantumOutcome {
            set_idx,
            finished_eof: true,
            snapshot_complete: new_cache.snapshot_complete,
            scan_failed: false,
            resource_deferred: deferred_flag,
            durable_progress_advanced: true,
            abandoned_heal_executed,
            abandoned_heal_skipped_on_mutation,
            observed_objects: total_objs,
            observed_bytes: total_bytes,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn settle_set_turn(
        &mut self,
        mode: ExecutionMode,
        bucket: &str,
        set_idx: usize,
        epoch: u64,
        cycle: u64,
        checkpoint_advanced: bool,
        obs: Option<&DataUsageBucketObservationSource>,
        cache: &SetBucketCache,
    ) {
        *self
            .usage_state
            .service_quanta
            .entry(set_idx)
            .or_default()
            .entry(bucket.to_string())
            .or_insert(0) += 1;
        if cache.snapshot_complete {
            if let Some(per_set) = self.usage_state.bucket_failure_debt.get_mut(&set_idx) {
                per_set.remove(bucket);
            }
            return;
        }
        let resource_deferred_excused = mode != ExecutionMode::MutantIgnoreResourceDeferredExcuse
            && cache.scan_resource_deferred;
        let excused = checkpoint_advanced
            || resource_deferred_excused
            || current_cycle_observation_excuses_failure_debt(
                obs,
                cache.scan_observation_recorded_this_turn,
                epoch,
                cycle,
                mode,
            );
        if !excused {
            *self
                .usage_state
                .bucket_failure_debt
                .entry(set_idx)
                .or_default()
                .entry(bucket.to_string())
                .or_insert(0) += 1;
        }
    }

    async fn maybe_publish_certified_cycle(&mut self, bucket: &str, epoch: u64, cycle: u64) {
        let active_sets = self.active_set_indices();
        let Some(caches) = self.usage_state.set_caches.get(bucket) else {
            return;
        };
        let all_certified = active_sets.iter().all(|idx| {
            caches.get(idx).is_some_and(|c| {
                c.snapshot_complete && c.next_cycle == cycle && c.leader_epoch == epoch
            })
        });
        if !all_certified {
            return;
        }
        let (total_objects, total_bytes) =
            active_sets.iter().fold((0u64, 0u64), |(ao, ab), idx| {
                let (o, b) = caches[idx].total_usage();
                (ao + o, ab + b)
            });
        let bucket_incarnation = self.ensure_bucket_incarnation(bucket);
        self.usage_state.certified.insert(
            bucket.to_string(),
            CertifiedBucketUsage {
                bucket_incarnation,
                objects: total_objects,
                bytes: total_bytes,
                cert_epoch: epoch,
                cert_cycle: cycle,
                usage_updated_at_ms: self.clock.now_unix_ms(),
            },
        );
        self.usage_state.scan_bucket_observations.remove(bucket);
        let _ = self.scanner_disk.remove_file(USAGE_PROGRESS_PATH).await;
        let _ = crate::ecstore::fsync_dir_chain(&self.scanner_disk, SCANNER_META_DIR).await;
    }

    fn active_in_progress_sets(&self, bucket: &str) -> usize {
        self.usage_state
            .set_caches
            .get(bucket)
            .map_or(0, |m| m.values().filter(|c| c.has_scan_position()).count())
    }

    fn is_carried(&self, bucket: &str) -> bool {
        let Some(cert) = self.current_certified_usage(bucket) else {
            return false;
        };
        let active_sets = self.active_set_indices();
        let Some(caches) = self.usage_state.set_caches.get(bucket) else {
            return true;
        };
        !active_sets.iter().all(|idx| {
            caches.get(idx).is_some_and(|c| {
                c.snapshot_complete
                    && !c.has_scan_position()
                    && c.next_cycle == cert.cert_cycle
                    && c.leader_epoch == cert.cert_epoch
            })
        })
    }

    fn query_datausageinfo_snapshot(
        &self,
        bucket: &str,
        mode: ExecutionMode,
    ) -> DataUsageInfoSnapshot {
        let cert = self.current_certified_usage(bucket);
        let carried = self.is_carried(bucket);
        let usage_value_state = match (cert, carried) {
            (None, _) => "unmeasured",
            (Some(_), true) => "carried",
            (Some(_), false) => "certified",
        };

        let mut observed_buckets = BTreeMap::new();
        if (cert.is_none() || carried) && mode != ExecutionMode::MutantDropCarriedSnapshotEstimate {
            let active_sets = self.active_set_indices();
            let incarnation = self.current_bucket_incarnation(bucket);
            if let Some(sources) = self.usage_state.scan_bucket_observations.get(bucket)
                && let Some(mut obs) = matches_snapshot(
                    &active_sets,
                    incarnation,
                    &self.usage_state.set_snapshot_plan_digests,
                    cert,
                    sources,
                )
            {
                obs.bucket = bucket.to_string();
                observed_buckets.insert(bucket.to_string(), obs);
            }
        }

        DataUsageInfoSnapshot {
            usage_value_state,
            objects: cert.map_or(0, |c| c.objects),
            size: cert.map_or(0, |c| c.bytes),
            usage_updated_at_ms: cert.map_or(0, |c| c.usage_updated_at_ms),
            observed_buckets,
        }
    }

    fn query_accountinfo_snapshot(&self, bucket: &str, mode: ExecutionMode) -> AccountInfoSnapshot {
        let cert = self.current_certified_usage(bucket);
        let measured = cert.is_some();
        let initial_scan = !measured;
        let carried = self.is_carried(bucket);
        let usage_value_state = match (cert, carried) {
            (None, _) => "unmeasured",
            (Some(_), true) => "carried",
            (Some(_), false) => "certified",
        };
        let in_progress_sets = self.active_in_progress_sets(bucket);
        let active_sets = self.active_set_indices();
        let incarnation = self.current_bucket_incarnation(bucket);

        let matched_obs = if (initial_scan || carried)
            && mode != ExecutionMode::MutantDropCarriedSnapshotEstimate
        {
            self.usage_state
                .scan_bucket_observations
                .get(bucket)
                .and_then(|sources| {
                    matches_snapshot(
                        &active_sets,
                        incarnation,
                        &self.usage_state.set_snapshot_plan_digests,
                        cert,
                        sources,
                    )
                })
        } else {
            None
        };

        let observed_usage = matched_obs.as_ref().and_then(|obs| {
            (obs.completed_at_ms > 0 && obs.sources_observed > 0).then_some(ObservedBucketUsage {
                objects: obs.objects,
                size: obs.bytes,
                completed_at_ms: obs.completed_at_ms,
            })
        });

        // Mirror `rustfs/src/admin/handlers/account_info.rs:262-274` (`#10828`):
        // emit `ScanProgressStage::Completed` when `in_progress_sets == 0` ONLY when
        // `carried` (`measured == true`); when `initial_scan && !carried && in_progress_sets == 0`,
        // expose `observed_usage` with `scan_progress: None`.
        let scan_progress = if in_progress_sets > 0 {
            let (partial_objs, partial_bytes) =
                self.usage_state.set_caches.get(bucket).map_or((0, 0), |m| {
                    m.values().fold((0, 0), |(ao, ab), c| {
                        let (o, b) = c.total_usage();
                        (ao + o, ab + b)
                    })
                });
            Some(ScanProgress {
                stage: ScanProgressStage::InProgress {
                    active_sets: in_progress_sets,
                },
                objects: partial_objs,
                size: partial_bytes,
                sources_observed: in_progress_sets,
                sources_total: active_sets.len(),
                partial: true,
                converged: false,
            })
        } else if measured && carried {
            matched_obs.map(|obs| ScanProgress {
                stage: ScanProgressStage::Completed,
                objects: obs.objects,
                size: obs.bytes,
                sources_observed: obs.sources_observed,
                sources_total: obs.sources_total,
                partial: obs.partial,
                converged: obs.converged,
            })
        } else {
            None
        };

        AccountInfoSnapshot {
            usage_value_state,
            initial_scan,
            objects: cert.map_or(0, |c| c.objects),
            size: cert.map_or(0, |c| c.bytes),
            usage_updated_at_ms: cert.map_or(0, |c| c.usage_updated_at_ms),
            observed_usage,
            scan_progress,
        }
    }

    async fn restart_nodes(&mut self) {
        for set_idx in 0..self.sets.len() {
            let media = self.sets[set_idx].media();
            let mut reopened = SimCluster::reopen(
                self.topology,
                self.seed ^ ((set_idx as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15)),
                &media,
            );
            reopened.set_erasure_set_id(ErasureSetId {
                pool_idx: 0,
                set_idx,
            });
            self.sets[set_idx] = reopened;
        }
        self.scanner_disk.crash_and_reboot();
        self.usage_state = PersistedUsageState::load(&self.scanner_disk).await;
    }

    fn durable_fingerprint(&self) -> String {
        let mut out = String::new();
        for (idx, set) in self.sets.iter().enumerate() {
            let hash = set.all_durable_state_hash();
            if idx > 0 {
                out.push(':');
            }
            for byte in &hash[..4] {
                out.push_str(&format!("{byte:02x}"));
            }
        }
        out
    }
}

#[derive(Debug)]
struct ScenarioExecutionResult {
    ops: u64,
    phase1_certified_ok: bool,
    phase2_post_eof_downgrade_ok: bool,
    phase2_multi_quantum_handoff_and_debt_ok: bool,
    phase2_compacted_child_isolated_ok: bool,
    phase2_multisource_monotonic_ok: bool,
    phase2_carried_baseline_preserved: bool,
    phase3_quiescent_recertified_ok: bool,
    phase3_restart_certified_ok: bool,
    durable_fingerprint: String,
    violations: Vec<(&'static str, String)>,
}

async fn execute_issue_10641_run(
    topology: TopologySpec,
    seed: u64,
    num_sets: usize,
    mode: ExecutionMode,
) -> ScenarioExecutionResult {
    assert!(num_sets >= 2, "multi-set scenario requires at least 2 sets");
    let rng = SimRng::from_seed(seed).fork("issue-10641");
    let bucket = "bkt-10641";
    let debt_bucket = "bkt-debt-10641";
    let mut ops = 0u64;
    let mut violations = Vec::new();
    let mut cluster = MultiSetCluster::new(topology, seed ^ 0x10641, num_sets, &rng);

    // Phase 1: Seed prefixes (`aaa/`, `bbb/`, `compacted/`, root) + staged uncommitted MPU.
    for set_idx in 0..num_sets {
        cluster
            .put_object_on_set(
                set_idx,
                bucket,
                &format!("aaa/base-{set_idx}"),
                &vec![0x41u8; 256 + set_idx * 31],
            )
            .await;
        cluster
            .put_object_on_set(
                set_idx,
                bucket,
                &format!("bbb/base-{set_idx}"),
                &vec![0x42u8; 384 + set_idx * 23],
            )
            .await;
        cluster
            .put_object_on_set(
                set_idx,
                bucket,
                &format!("compacted/seed-{set_idx}"),
                &vec![0x45u8; 192 + set_idx * 11],
            )
            .await;
        cluster
            .stage_and_commit_multipart_on_set(
                set_idx,
                bucket,
                &format!("base-mpu-{set_idx}"),
                &[0x43u8; 512],
                &[0x44u8; 256],
            )
            .await;
        cluster
            .stage_in_flight_multipart_on_set(
                set_idx,
                bucket,
                &format!("mpu/p1-uncommitted-{set_idx}"),
                &[0xCCu8; 2048],
            )
            .await;
        ops += 5;
    }

    cluster.clock.advance(Duration::from_secs(60));
    let epoch = 1u64;

    // Phase 1a: Run Quantum 1 on set 0 (budget stop after 2 prefixes) to verify dynamic
    // `initial_scan == true` and `ScanProgressStage::InProgress` BEFORE baseline certifies!
    let p1_q1 = cluster
        .execute_set_quantum(
            mode,
            bucket,
            0,
            epoch,
            1,
            QuantumPlan {
                max_prefixes: Some(2),
                ..Default::default()
            },
            0,
            &rng,
        )
        .await;
    ops += 1;
    let pre_cert_acc = cluster.query_accountinfo_snapshot(bucket, mode);
    let pre_cert_stage_ok = !p1_q1.finished_eof
        && pre_cert_acc.initial_scan
        && pre_cert_acc.usage_value_state == "unmeasured"
        && pre_cert_acc.observed_usage.is_none()
        && matches!(
            pre_cert_acc.scan_progress.as_ref().map(|s| s.stage),
            Some(ScanProgressStage::InProgress { active_sets: 1 })
        );

    // Phase 1b: Finish Cycle 1 across all sets to establish certified baseline.
    let mut p1_outcomes = Vec::with_capacity(num_sets);
    for set_idx in 0..num_sets {
        let out = cluster
            .execute_set_quantum(
                mode,
                bucket,
                set_idx,
                epoch,
                1,
                QuantumPlan::default(),
                0,
                &rng,
            )
            .await;
        p1_outcomes.push(out);
        ops += 1;
    }

    let (base_objects, base_bytes) = cluster.measure_cluster_ground_truth(bucket).await;
    let expected_base_objects = (num_sets as u64) * 4; // 4 committed objects/set; uncommitted MPU excluded!
    let p1_account = cluster.query_accountinfo_snapshot(bucket, mode);
    let p1_datausage = cluster.query_datausageinfo_snapshot(bucket, mode);
    let phase1_certified_ok = pre_cert_stage_ok
        && base_objects == expected_base_objects
        && !cluster.in_flight_uploads.is_empty()
        && p1_outcomes
            .iter()
            .all(|o| o.finished_eof && o.snapshot_complete && !o.scan_failed)
        && !p1_account.initial_scan
        && p1_account.usage_value_state == "certified"
        && p1_account.observed_usage.is_none()
        && p1_account.scan_progress.is_none()
        && p1_account.objects == base_objects
        && p1_account.size == base_bytes
        && p1_datausage.usage_value_state == "certified"
        && p1_datausage.objects == base_objects
        && p1_datausage.size == base_bytes
        && p1_datausage.observed_buckets.is_empty()
        && cluster.read_progress_checkpoint().await.is_none();
    if !phase1_certified_ok {
        violations.push((
            "phase1_baseline_not_certified",
            format!(
                "pre_cert={pre_cert_acc:?}, account={p1_account:?}, base_objects={base_objects}"
            ),
        ));
    }
    let baseline_updated_at_ms = p1_account.usage_updated_at_ms;

    // Seed a stale `cached_dirs` entry under `bbb/` on set 0 so Cycle 2 Q2 verifies
    // `AbandonedFolders` heal is skipped on a mutated child directory while Cycle 2 Q3
    // completes a CLEAN resumed tail!
    cluster
        .usage_state
        .set_caches
        .get_mut(bucket)
        .and_then(|m| m.get_mut(&0))
        .expect("set 0 cache")
        .cached_dirs
        .insert("bbb/stale-abandoned/".to_string());

    let mut phase2_post_eof_downgrade_ok = true;
    let mut phase2_multi_quantum_handoff_and_debt_ok = true;
    let mut phase2_multisource_monotonic_ok = true;
    let mut phase2_carried_baseline_preserved = true;
    let mut prev_obs_objects = base_objects;
    let mut prev_obs_bytes = base_bytes;

    // -------------------------------------------------------------------------
    // Phase 2 Cycle 2: Same-replica multi-quantum split + `ResourceDeferred` +
    // lagging mid-walk mutation in Q2 (`bbb/`), followed by a CLEAN resumed tail in Q3!
    // -------------------------------------------------------------------------
    cluster.clock.advance(Duration::from_secs(7 * 3600));
    let c2_plan = PlanDigest::for_cycle(2);
    let c2_q1 = cluster
        .execute_set_quantum(
            mode,
            bucket,
            0,
            epoch,
            2,
            QuantumPlan {
                max_prefixes: Some(1), // walks `aaa/` cleanly, stops at budget
                ..Default::default()
            },
            20,
            &rng,
        )
        .await;
    let c2_q2 = cluster
        .execute_set_quantum(
            mode,
            bucket,
            0,
            epoch,
            2,
            QuantumPlan {
                max_prefixes: Some(2),
                mid_walk_mutation_after_prefix: Some("bbb/"), // writes `bbb/late-...` (lagging!) + `logs/` + `mpu/` + staged MPU
                resource_deferred_stop: true, // stops on ResourceDeferred after `compacted/`
                ..Default::default()
            },
            21,
            &rng,
        )
        .await;
    // Verify mid-sweep partial checkpoint holds downgraded `started_plan != requested_plan`,
    // `scan_mutation_origin == Some(c2_plan)`, and in-memory `scan_resource_deferred == true`
    // while persisted state on disk clears `#[serde(skip)] scan_resource_deferred`!
    let c2_disk_deferred_cleared = !PersistedUsageState::load(&cluster.scanner_disk)
        .await
        .set_caches
        .get(bucket)
        .and_then(|m| m.get(&0))
        .is_some_and(|c| c.scan_resource_deferred);
    let c2_mid_cache_ok = c2_disk_deferred_cleared
        && cluster
            .usage_state
            .set_caches
            .get(bucket)
            .and_then(|m| m.get(&0))
            .is_some_and(|c| {
                c.has_scan_position()
                    && !c.snapshot_complete
                    && c.scan_resource_deferred
                    && c.scan_progress
                        == Some(SimScanProgress {
                            started_plan: c2_plan.unverified_after_mutation(),
                            requested_plan: c2_plan,
                        })
                    && c.scan_mutation_origin == Some(c2_plan)
            });
    // C2 Q3: CLEAN resumed tail (`mid_walk_mutation_after_prefix: None`) — ONLY the durable
    // cross-quantum taint from Q2 prevents false `snapshot_complete` certification!
    let c2_q3 = cluster
        .execute_set_quantum(mode, bucket, 0, epoch, 2, QuantumPlan::default(), 22, &rng)
        .await;
    for set_idx in 1..num_sets {
        cluster
            .execute_set_quantum(
                mode,
                bucket,
                set_idx,
                epoch,
                2,
                QuantumPlan::default(),
                23,
                &rng,
            )
            .await;
    }
    ops += 6 + num_sets as u64;

    // Verify protocol alignment on EOF completed-observation PartialCache (`scanner_folder.rs:3587-3604`):
    // - `completed_observation` carries exact `started_plan == unverified(c2_plan)` & `requested_plan == c2_plan`
    // - returned `SetBucketCache` resets `started_plan == requested_plan` and `!has_scan_position()`
    // - `bbb/stale-abandoned/` stayed unhealed after Q2's mutation on `bbb/`
    // - deserialized `.usage-progress.json` matches set 0's observation
    // - `obs.objects < live_objects` (lagging mid-walk observation because `bbb/late-...` was written after `bbb/`!)
    let (c2_live_objs, c2_live_bytes) = cluster.measure_cluster_ground_truth(bucket).await;
    let c2_eof_cache_ok = cluster
        .usage_state
        .set_caches
        .get(bucket)
        .and_then(|m| m.get(&0))
        .is_some_and(|c| {
            !c.snapshot_complete
                && !c.has_scan_position()
                && !c.scan_resource_deferred
                && c.scan_mutation_origin.is_none()
                && c.cached_dirs.contains("bbb/stale-abandoned/")
                && c.scan_progress
                    == Some(SimScanProgress {
                        started_plan: c2_plan,
                        requested_plan: c2_plan,
                    })
                && c.completed_observation.as_ref().is_some_and(|o| {
                    o.started_plan == c2_plan.unverified_after_mutation()
                        && o.requested_plan == c2_plan
                        && o.cycle == 2
                })
        });
    let c2_prog_cp = cluster.read_progress_checkpoint().await;
    let c2_prog_file_ok = c2_prog_cp.is_some_and(|cp| {
        cp.epoch == epoch
            && cp.cycle == 2
            && cp.bucket == bucket
            && cp.set_idx == 0
            && cp.objects == c2_q3.observed_objects
            && cp.bytes == c2_q3.observed_bytes
    });
    if !c2_q1.durable_progress_advanced
        || !c2_q2.resource_deferred
        || !c2_q2.durable_progress_advanced
        || !c2_q2.abandoned_heal_skipped_on_mutation
        || c2_q2.abandoned_heal_executed
        || !c2_mid_cache_ok
        || !c2_q3.finished_eof
        || c2_q3.snapshot_complete
        || c2_q3.scan_failed
        || !c2_eof_cache_ok
        || !c2_prog_file_ok
        || cluster.bucket_total_failure_debt(bucket) != 0
    {
        phase2_post_eof_downgrade_ok = false;
    }

    let c2_acc = cluster.query_accountinfo_snapshot(bucket, mode);
    let c2_du = cluster.query_datausageinfo_snapshot(bucket, mode);
    if c2_acc.usage_value_state != "carried"
        || c2_acc.initial_scan
        || c2_acc.objects != base_objects
        || c2_acc.size != base_bytes
        || c2_acc.usage_updated_at_ms != baseline_updated_at_ms
        || c2_du.usage_value_state != "carried"
        || c2_du.objects != base_objects
        || c2_du.size != base_bytes
    {
        phase2_carried_baseline_preserved = false;
    }
    let expected_incarnation = cluster.current_bucket_incarnation(bucket);
    let c2_obs_ok = c2_du.observed_buckets.get(bucket).is_some_and(|obs| {
        obs.bucket_incarnation == expected_incarnation
            && obs.completed_at_ms > 0
            && obs.objects > prev_obs_objects
            && obs.objects < c2_live_objs
            && obs.bytes > prev_obs_bytes
            && obs.bytes < c2_live_bytes
            && obs.sources_observed == num_sets
            && obs.converged
            && c2_acc.observed_usage
                == Some(ObservedBucketUsage {
                    objects: obs.objects,
                    size: obs.bytes,
                    completed_at_ms: obs.completed_at_ms,
                })
    }) && c2_acc.scan_progress.as_ref().is_some_and(|sp| {
        sp.stage == ScanProgressStage::Completed
            && sp.objects > prev_obs_objects
            && sp.objects < c2_live_objs
    });
    if !c2_obs_ok {
        phase2_multisource_monotonic_ok = false;
    } else {
        let obs = &c2_du.observed_buckets[bucket];
        prev_obs_objects = obs.objects;
        prev_obs_bytes = obs.bytes;
    }

    // -------------------------------------------------------------------------
    // Phase 2 Cycle 3 -> Cycle 4: Clean Replica A -> Replica B `SourceTree` + parked
    // `directory_work` handoff, cross-cycle plan change (`P3 -> P4`), FIRST live mutation
    // (`SimDirectoryCheckpoint::downgrade_after_mutation` + `SimSourceTree::downgrade_after_mutation`),
    // SECOND / REPEATED live mutation (`scan_mutation_origin` idempotency guard!),
    // MID-PHASE-2 `restart_nodes()` crash recovery (`#[serde(skip)] scan_resource_deferred` cleared),
    // zero-progress `ResourceDeferred` handback (`debt == 0`), and CLEAN resumed tail on Replica A!
    // -------------------------------------------------------------------------
    cluster.clock.advance(Duration::from_secs(7 * 3600));
    let p3_plan = PlanDigest::for_cycle(3);
    let p4_plan = PlanDigest::for_cycle(4);
    // C3 Q1 (Replica A): cleanly complete `aaa/` on set 0 with zero mutations.
    let c3_q1_a = cluster
        .execute_set_quantum(
            mode,
            bucket,
            0,
            epoch,
            3,
            QuantumPlan {
                source: "replica-a",
                max_prefixes: Some(1),
                ..Default::default()
            },
            30,
            &rng,
        )
        .await;
    // C3 Q1b (Replica A): pause mid-listing inside `bbb/` so `directory_work` holds a live
    // `("bbb/", "replica-a", P3)` checkpoint that must be downgraded when Replica B mutates!
    let c3_q1b_a = cluster
        .execute_set_quantum(
            mode,
            bucket,
            0,
            epoch,
            3,
            QuantumPlan {
                source: "replica-a",
                stop_mid_listing_in: Some(("bbb/", 1)),
                ..Default::default()
            },
            30,
            &rng,
        )
        .await;
    // C3 Q2 (Replica B): switch to `replica-b` (parking Replica A's clean `SimSourceTree`
    // in `scan_source_trees["replica-a"]` while keeping Replica A's `("bbb/", "replica-a")`
    // `directory_work`), and pause mid-listing inside `aaa/`.
    let c3_q2_b = cluster
        .execute_set_quantum(
            mode,
            bucket,
            0,
            epoch,
            3,
            QuantumPlan {
                source: "replica-b",
                stop_mid_listing_in: Some(("aaa/", 1)),
                ..Default::default()
            },
            31,
            &rng,
        )
        .await;

    // C4 Q3 (Replica B, cross-cycle `P3 -> P4`): trigger FIRST live mutation in `aaa/`,
    // downgrading BOTH `scan_source_trees["replica-a"]` AND parked `directory_work[("bbb/", "replica-a")]`!
    cluster.clock.advance(Duration::from_secs(7 * 3600));
    let c4_q3_b = cluster
        .execute_set_quantum(
            mode,
            bucket,
            0,
            epoch,
            4,
            QuantumPlan {
                source: "replica-b",
                max_prefixes: Some(1),
                mid_walk_mutation_after_prefix: Some("aaa/"),
                ..Default::default()
            },
            40,
            &rng,
        )
        .await;

    // C4 Q3b (Replica B, cross-cycle `P3 -> P4`): trigger SECOND / REPEATED live mutation in
    // `bbb/` on the ALREADY-downgraded cross-cycle sweep (`started_plan == unverified(P3) != unverified(P4)`),
    // exercising the `origin.is_some_and(...)` guard so `started_plan` is NOT double-hashed,
    // and stopping on `ResourceDeferred`!
    let c4_q3b_b = cluster
        .execute_set_quantum(
            mode,
            bucket,
            0,
            epoch,
            4,
            QuantumPlan {
                source: "replica-b",
                max_prefixes: Some(1),
                mid_walk_mutation_after_prefix: Some("bbb/"),
                resource_deferred_stop: true,
                ..Default::default()
            },
            41,
            &rng,
        )
        .await;
    let c4_pre_crash_deferred_ok = c4_q3b_b.resource_deferred
        && cluster
            .usage_state
            .set_caches
            .get(bucket)
            .and_then(|m| m.get(&0))
            .is_some_and(|c| c.scan_resource_deferred);

    // Verify mid-Phase-2 `ScanProgressStage::InProgress`.
    let mid_p2_acc = cluster.query_accountinfo_snapshot(bucket, mode);
    let mid_p2_in_progress_ok = mid_p2_acc.usage_value_state == "carried"
        && !mid_p2_acc.initial_scan
        && (mode == ExecutionMode::MutantDropCarriedSnapshotEstimate
            || mid_p2_acc
                .observed_usage
                .as_ref()
                .is_some_and(|u| u.objects == prev_obs_objects && u.size == prev_obs_bytes))
        && matches!(
            mid_p2_acc.scan_progress.as_ref().map(|s| s.stage),
            Some(ScanProgressStage::InProgress { active_sets: 1 })
        );

    // MID-PHASE-2 CRASH & REBOOT while partial checkpoint, dormant `SourceTree`, downgraded
    // `directory_work`, `scan_mutation_origin`, carried baseline, companion observations,
    // and `.usage-progress.json` are active on disk!
    cluster.restart_nodes().await;
    let post_mid_crash_cp = cluster.read_progress_checkpoint().await;
    let mid_crash_survived = post_mid_crash_cp
        .is_some_and(|cp| cp.cycle == 4 && cp.active_source == "replica-b" && cp.bucket == bucket)
        && cluster
            .usage_state
            .set_caches
            .get(bucket)
            .and_then(|m| m.get(&0))
            .is_some_and(|c| {
                !c.scan_resource_deferred
                    && c.scan_mutation_origin == Some(p3_plan)
                    && c.scan_progress
                        == Some(SimScanProgress {
                            started_plan: p3_plan.unverified_after_mutation(),
                            requested_plan: p4_plan,
                        })
                    && c.scan_source_trees
                        .get("replica-a")
                        .is_some_and(|t| t.started_plan == p3_plan.unverified_after_mutation())
                    && c.directory_work.iter().any(|d| {
                        d.parent == "bbb/"
                            && d.endpoint == "replica-a"
                            && d.started_plan == p3_plan.unverified_after_mutation()
                            && d.is_bound_to(c)
                    })
            });

    // C4 Q3c (Replica A): immediate `ResourceDeferred` stop with ZERO durable progress advance
    // (`durable_progress_advanced == false`). Mirrors `io_cache.rs:2248-2249`: `scan_resource_deferred`
    // MUST excuse failure debt (`set_failure_debt(0, bucket) == 0`) while staying `#[serde(skip)]` on disk!
    let c4_q3c_a = cluster
        .execute_set_quantum(
            mode,
            bucket,
            0,
            epoch,
            4,
            QuantumPlan {
                source: "replica-a",
                defer_immediately_without_progress: true,
                ..Default::default()
            },
            41,
            &rng,
        )
        .await;
    let c4_q3c_deferred_ok = c4_q3c_a.resource_deferred
        && !c4_q3c_a.durable_progress_advanced
        && !c4_q3c_a.finished_eof
        && !c4_q3c_a.scan_failed
        && cluster.set_failure_debt(0, bucket) == 0
        && cluster
            .usage_state
            .set_caches
            .get(bucket)
            .and_then(|m| m.get(&0))
            .is_some_and(|c| c.scan_resource_deferred)
        && !PersistedUsageState::load(&cluster.scanner_disk)
            .await
            .set_caches
            .get(bucket)
            .and_then(|m| m.get(&0))
            .is_some_and(|c| c.scan_resource_deferred);

    // C4 Q4 (Replica A): CLEAN resumed tail (`mid_walk_mutation_after_prefix: None`) restoring
    // Replica A's parked `aaa/` coverage + downgraded `bbb/` checkpoint and completing EOF
    // without false certification, recording exact `started_plan == unverified(P3)` & `requested_plan == P4`!
    let c4_q4_a = cluster
        .execute_set_quantum(
            mode,
            bucket,
            0,
            epoch,
            4,
            QuantumPlan {
                source: "replica-a",
                ..Default::default()
            },
            42,
            &rng,
        )
        .await;
    let c4_eof_obs_ok = cluster
        .usage_state
        .set_caches
        .get(bucket)
        .and_then(|m| m.get(&0))
        .is_some_and(|c| {
            !c.snapshot_complete
                && !c.has_scan_position()
                && c.directory_work.is_empty()
                && c.scan_mutation_origin.is_none()
                && c.scan_progress
                    == Some(SimScanProgress {
                        started_plan: p4_plan,
                        requested_plan: p4_plan,
                    })
                && c.completed_observation.as_ref().is_some_and(|o| {
                    o.started_plan == p3_plan.unverified_after_mutation()
                        && o.requested_plan == p4_plan
                        && o.cycle == 4
                })
        });
    for set_idx in 1..num_sets {
        cluster
            .execute_set_quantum(
                mode,
                bucket,
                set_idx,
                epoch,
                4,
                QuantumPlan {
                    mid_walk_mutation_after_prefix: Some("bbb/"),
                    ..Default::default()
                },
                43 + set_idx as u64,
                &rng,
            )
            .await;
    }
    ops += 11 + num_sets as u64;

    if !c3_q1_a.durable_progress_advanced
        || !c3_q1b_a.durable_progress_advanced
        || !c3_q2_b.durable_progress_advanced
        || !c4_q3_b.durable_progress_advanced
        || !c4_q3b_b.durable_progress_advanced
        || !c4_pre_crash_deferred_ok
        || !mid_p2_in_progress_ok
        || !mid_crash_survived
        || !c4_q3c_deferred_ok
        || !c4_q4_a.finished_eof
        || c4_q4_a.snapshot_complete
        || !c4_eof_obs_ok
        || cluster.bucket_total_failure_debt(bucket) != 0
    {
        phase2_multi_quantum_handoff_and_debt_ok = false;
        phase2_post_eof_downgrade_ok = false;
    }

    let (c4_live_objs, c4_live_bytes) = cluster.measure_cluster_ground_truth(bucket).await;
    let c4_acc = cluster.query_accountinfo_snapshot(bucket, mode);
    let c4_du = cluster.query_datausageinfo_snapshot(bucket, mode);
    if c4_acc.usage_value_state != "carried"
        || c4_acc.objects != base_objects
        || c4_acc.size != base_bytes
        || c4_du.usage_value_state != "carried"
    {
        phase2_carried_baseline_preserved = false;
    }
    let c4_obs_ok = c4_du.observed_buckets.get(bucket).is_some_and(|obs| {
        obs.bucket_incarnation == cluster.current_bucket_incarnation(bucket)
            && obs.objects > prev_obs_objects
            && obs.objects < c4_live_objs
            && obs.bytes > prev_obs_bytes
            && obs.bytes < c4_live_bytes
            && obs.sources_observed == num_sets
            && obs.converged
            && c4_acc.observed_usage
                == Some(ObservedBucketUsage {
                    objects: obs.objects,
                    size: obs.bytes,
                    completed_at_ms: obs.completed_at_ms,
                })
    }) && c4_acc.scan_progress.as_ref().is_some_and(|sp| {
        sp.stage == ScanProgressStage::Completed && sp.objects > prev_obs_objects
    });
    if !c4_obs_ok {
        phase2_multisource_monotonic_ok = false;
    } else {
        let obs = &c4_du.observed_buckets[bucket];
        prev_obs_objects = obs.objects;
        prev_obs_bytes = obs.bytes;
    }

    // -------------------------------------------------------------------------
    // Phase 2 Cycle 5: All-sets mid-walk continuous writes on `bkt-10641` (with root
    // `stale-abandoned/` skipped on mutated root `""`) + Debt reconciliation & Turn-2
    // same-cycle failure checks on `bkt-debt-10641`.
    // -------------------------------------------------------------------------
    cluster
        .usage_state
        .set_caches
        .get_mut(bucket)
        .and_then(|m| m.get_mut(&0))
        .expect("set 0 cache")
        .cached_dirs
        .insert("stale-abandoned/".to_string());
    cluster.clock.advance(Duration::from_secs(7 * 3600));
    for set_idx in 0..num_sets {
        let mutate_prefix = if set_idx == 0 { "" } else { "bbb/" };
        let out = cluster
            .execute_set_quantum(
                mode,
                bucket,
                set_idx,
                epoch,
                5,
                QuantumPlan {
                    mid_walk_mutation_after_prefix: Some(mutate_prefix),
                    ..Default::default()
                },
                50 + set_idx as u64,
                &rng,
            )
            .await;
        if out.scan_failed
            || out.snapshot_complete
            || !out.finished_eof
            || (set_idx == 0
                && (!out.abandoned_heal_skipped_on_mutation || out.abandoned_heal_executed))
        {
            phase2_post_eof_downgrade_ok = false;
        }
    }
    ops += (num_sets as u64) * 4;

    let (c5_live_objs, c5_live_bytes) = cluster.measure_cluster_ground_truth(bucket).await;
    let c5_acc = cluster.query_accountinfo_snapshot(bucket, mode);
    let c5_du = cluster.query_datausageinfo_snapshot(bucket, mode);
    if c5_acc.usage_value_state != "carried" || c5_acc.objects != base_objects {
        phase2_carried_baseline_preserved = false;
    }
    let c5_obs_ok = c5_du.observed_buckets.get(bucket).is_some_and(|obs| {
        obs.bucket_incarnation == cluster.current_bucket_incarnation(bucket)
            && obs.objects > prev_obs_objects
            && obs.objects < c5_live_objs
            && obs.bytes > prev_obs_bytes
            && obs.bytes < c5_live_bytes
            && obs.sources_observed == num_sets
            && c5_acc.observed_usage
                == Some(ObservedBucketUsage {
                    objects: obs.objects,
                    size: obs.bytes,
                    completed_at_ms: obs.completed_at_ms,
                })
    });
    if !c5_obs_ok {
        phase2_multisource_monotonic_ok = false;
    } else {
        let obs = &c5_du.observed_buckets[bucket];
        prev_obs_objects = obs.objects;
        prev_obs_bytes = obs.bytes;
    }

    // Debt Sub-check A (on `bkt-debt-10641`): Unseen `failed_objects` & `size_reconciliation`
    // debt MUST survive a mutated full sweep and suppress clean observation (accruing per-set
    // failure debt == 1), then clear automatically inside `settle_set_turn` on a quiet full
    // sweep (`snapshot_complete == true` -> debt == 0 without any manual reset!); next Turn-1
    // mutated sweep records observation (`debt == 0`), and same-cycle Turn-2 mid-listing
    // failure accrues `debt == 1`!
    cluster
        .put_object_on_set(0, debt_bucket, "aaa/debt-seed", b"debt-seed")
        .await;
    {
        let dc = cluster
            .usage_state
            .set_caches
            .entry(debt_bucket.to_string())
            .or_default()
            .entry(0)
            .or_insert_with(|| SetBucketCache::new(debt_bucket, 0));
        dc.failed_objects
            .insert("unseen/failed-obj".to_string(), 100);
        dc.size_reconciliation
            .insert("unseen/reconcile-obj".to_string(), 1);
    }
    cluster
        .execute_set_quantum(
            mode,
            debt_bucket,
            0,
            epoch,
            5,
            QuantumPlan {
                mid_walk_mutation_after_prefix: Some("aaa/"),
                ..Default::default()
            },
            500,
            &rng,
        )
        .await;
    let unseen_debt_preserved = cluster
        .usage_state
        .set_caches
        .get(debt_bucket)
        .and_then(|m| m.get(&0))
        .is_some_and(|dc| {
            dc.failed_objects.contains_key("unseen/failed-obj")
                && dc.size_reconciliation.contains_key("unseen/reconcile-obj")
                && dc.completed_observation.is_none()
                && !dc.snapshot_complete
        })
        && cluster.set_failure_debt(0, debt_bucket) == 1;
    // Quiet sweep on `debt_bucket` prunes stale unseen debt and `settle_set_turn` clears
    // `(0, debt_bucket)` debt automatically on `snapshot_complete == true`!
    let debt_quiet = cluster
        .execute_set_quantum(
            mode,
            debt_bucket,
            0,
            epoch,
            6,
            QuantumPlan::default(),
            501,
            &rng,
        )
        .await;
    let debt_cleared_by_settle =
        debt_quiet.snapshot_complete && cluster.set_failure_debt(0, debt_bucket) == 0;
    cluster
        .execute_set_quantum(
            mode,
            debt_bucket,
            0,
            epoch,
            7,
            QuantumPlan {
                mid_walk_mutation_after_prefix: Some("aaa/"),
                ..Default::default()
            },
            502,
            &rng,
        )
        .await;
    let debt_after_turn1 = cluster.set_failure_debt(0, debt_bucket);
    cluster
        .execute_set_quantum(
            mode,
            debt_bucket,
            0,
            epoch,
            7, // SAME cycle 7 Turn 2!
            QuantumPlan {
                force_mid_listing_dir_changed_in: Some("compacted/"),
                ..Default::default()
            },
            503,
            &rng,
        )
        .await;
    let debt_after_turn2 = cluster.set_failure_debt(0, debt_bucket);
    ops += 5;
    if !unseen_debt_preserved
        || !debt_cleared_by_settle
        || debt_after_turn1 != 0
        || debt_after_turn2 != 1
    {
        phase2_multi_quantum_handoff_and_debt_ok = false;
    }

    // -------------------------------------------------------------------------
    // Phase 2 Cycle 6 (Fresh Cycle!): Mid-listing compacted-child `DirectoryChangedError`
    // on `bkt-10641` set 0 returns `old_cache` without hard `scan_failed`, retains Cycle 5's
    // observation, and accrues per-set `set_failure_debt(0, bucket) == 1` while keeping
    // `set_failure_debt(1, bucket) == 0`!
    // -------------------------------------------------------------------------
    let compacted_outcome = cluster
        .execute_set_quantum(
            mode,
            bucket,
            0,
            epoch,
            6,
            QuantumPlan {
                force_mid_listing_dir_changed_in: Some("compacted/"),
                ..Default::default()
            },
            60,
            &rng,
        )
        .await;
    ops += 1;
    let debt_after_compacted = cluster.set_failure_debt(0, bucket);
    let phase2_compacted_child_isolated_ok = !compacted_outcome.scan_failed
        && !compacted_outcome.snapshot_complete
        && debt_after_compacted == 1
        && cluster.set_failure_debt(1, bucket) == 0
        && cluster
            .usage_state
            .set_caches
            .get(bucket)
            .and_then(|m| m.get(&0))
            .is_some_and(|c| {
                !c.has_scan_position()
                    && !c.snapshot_complete
                    && c.completed_observation
                        .as_ref()
                        .is_some_and(|o| o.cycle == 5)
            });

    if !phase2_post_eof_downgrade_ok {
        violations.push((
            "post_eof_root_mutation_aborted_or_lost_observation",
            format!(
                "set_caches={:?}",
                cluster.usage_state.set_caches.get(bucket)
            ),
        ));
    }
    if !phase2_multi_quantum_handoff_and_debt_ok {
        violations.push((
            "multi_quantum_handoff_or_debt_state_machine_violated",
            format!(
                "unseen_debt_preserved={unseen_debt_preserved}, turn1_debt={debt_after_turn1}, turn2_debt={debt_after_turn2}"
            ),
        ));
    }
    if !phase2_compacted_child_isolated_ok {
        violations.push((
            "compacted_child_mutation_failed_isolation",
            format!("outcome={compacted_outcome:?}, debt={debt_after_compacted}"),
        ));
    }
    if !phase2_carried_baseline_preserved {
        violations.push((
            "carried_baseline_mutated_prematurely",
            "carried certified baseline changed or state flipped prematurely".to_string(),
        ));
    }
    if !phase2_multisource_monotonic_ok {
        violations.push((
            "carried_snapshot_observation_not_advancing",
            "lagging mid-walk observations failed monotonic advancement".to_string(),
        ));
    }

    // -------------------------------------------------------------------------
    // Phase 3 (Cycle 7): Quiescent Recertification, `AbandonedFolders` heal execution,
    // `.usage-progress.json` deletion, debt clear (`1 -> 0`), and post-cert `restart_nodes()`.
    // -------------------------------------------------------------------------
    cluster.clock.advance(Duration::from_secs(3600));
    let mut p3_outcomes = Vec::with_capacity(num_sets);
    for set_idx in 0..num_sets {
        let out = cluster
            .execute_set_quantum(
                mode,
                bucket,
                set_idx,
                epoch,
                7,
                QuantumPlan::default(),
                70,
                &rng,
            )
            .await;
        p3_outcomes.push(out);
        ops += 1;
    }

    let (final_live_objects, final_live_bytes) = cluster.measure_cluster_ground_truth(bucket).await;
    let p3_acc = cluster.query_accountinfo_snapshot(bucket, mode);
    let p3_du = cluster.query_datausageinfo_snapshot(bucket, mode);
    let progress_file_cleared = matches!(
        cluster.scanner_disk.read_file(USAGE_PROGRESS_PATH).await,
        Err(DiskError::NotFound(_))
    );

    let phase3_quiescent_recertified_ok = p3_outcomes
        .iter()
        .all(|o| o.finished_eof && o.snapshot_complete && !o.scan_failed)
        && p3_outcomes[0].abandoned_heal_executed
        && !cluster.usage_state.set_caches[bucket][&0]
            .cached_dirs
            .contains("stale-abandoned/")
        && final_live_objects > prev_obs_objects
        && final_live_bytes > prev_obs_bytes
        && cluster.bucket_total_failure_debt(bucket) == 0
        && !cluster
            .usage_state
            .scan_bucket_observations
            .contains_key(bucket)
        && progress_file_cleared
        && p3_acc.usage_value_state == "certified"
        && !p3_acc.initial_scan
        && p3_acc.observed_usage.is_none()
        && p3_acc.scan_progress.is_none()
        && p3_acc.objects == final_live_objects
        && p3_acc.size == final_live_bytes
        && p3_du.usage_value_state == "certified"
        && p3_du.observed_buckets.is_empty()
        && p3_du.objects == final_live_objects
        && p3_du.size == final_live_bytes;
    if !phase3_quiescent_recertified_ok {
        violations.push((
            "phase3_quiescent_recertification_failed",
            format!(
                "live=({final_live_objects}, {final_live_bytes}), prev_obs={prev_obs_objects}, progress_cleared={progress_file_cleared}, acc={p3_acc:?}"
            ),
        ));
    }

    cluster.restart_nodes().await;
    let (post_restart_objects, post_restart_bytes) =
        cluster.measure_cluster_ground_truth(bucket).await;
    let restart_acc = cluster.query_accountinfo_snapshot(bucket, mode);
    let restart_du = cluster.query_datausageinfo_snapshot(bucket, mode);
    ops += 1;

    let phase3_restart_certified_ok = post_restart_objects == final_live_objects
        && post_restart_bytes == final_live_bytes
        && cluster.read_progress_checkpoint().await.is_none()
        && restart_acc.usage_value_state == "certified"
        && restart_acc.observed_usage.is_none()
        && restart_acc.scan_progress.is_none()
        && restart_acc.objects == post_restart_objects
        && restart_acc.size == post_restart_bytes
        && restart_du.usage_value_state == "certified"
        && restart_du.observed_buckets.is_empty()
        && restart_du.objects == post_restart_objects
        && restart_du.size == post_restart_bytes;
    if !phase3_restart_certified_ok {
        violations.push((
            "phase3_post_restart_mismatch",
            format!(
                "post_restart=({post_restart_objects}, {post_restart_bytes}), acc={restart_acc:?}"
            ),
        ));
    }

    ScenarioExecutionResult {
        ops,
        phase1_certified_ok,
        phase2_post_eof_downgrade_ok,
        phase2_multi_quantum_handoff_and_debt_ok,
        phase2_compacted_child_isolated_ok,
        phase2_multisource_monotonic_ok,
        phase2_carried_baseline_preserved,
        phase3_quiescent_recertified_ok,
        phase3_restart_certified_ok,
        durable_fingerprint: cluster.durable_fingerprint(),
        violations,
    }
}

/// G30. Deterministic DST scenario modeling `rustfs/rustfs#10641` and `#10648`:
/// Multi-quantum, cross-cycle, cross-replica scanner sweeps under continuous
/// foreground writes must preserve dormant `SourceTree` progress and unseen
/// debt, record lagging uncertified observations without false certification,
/// settle service-turn failure debt accurately, survive mid-Phase-2 node
/// crashes, and recertify cleanly once writes quiesce.
pub(crate) async fn run_scanner_continuous_write_observation_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    for probe_id in [
        "scanner_continuous_write.phase1_initial_certified_baseline",
        "scanner_continuous_write.phase2_post_eof_root_mutation_downgrades_to_observation",
        "scanner_continuous_write.phase2_multi_quantum_handoff_and_debt_state_machine",
        "scanner_continuous_write.phase2_compacted_child_isolates_without_hard_abort",
        "scanner_continuous_write.phase2_multisource_snapshot_advances_monotonically",
        "scanner_continuous_write.phase3_quiescent_recertification_and_restart_converge",
        "scanner_continuous_write.mutants_detected_and_rejected",
    ] {
        probes.register_must_hit(probe_id, AssertionKind::Always);
    }

    let fixed = execute_issue_10641_run(topology, seed, 3, ExecutionMode::Fixed10641).await;
    let mutant_abort = execute_issue_10641_run(
        topology,
        seed ^ 0xBAD1,
        3,
        ExecutionMode::MutantAbortOnRootDirStampChange,
    )
    .await;
    let mutant_drop = execute_issue_10641_run(
        topology,
        seed ^ 0xBAD2,
        3,
        ExecutionMode::MutantDropCarriedSnapshotEstimate,
    )
    .await;
    let mutant_certify = execute_issue_10641_run(
        topology,
        seed ^ 0xBAD3,
        3,
        ExecutionMode::MutantCertifyMutatedSweep,
    )
    .await;
    let mutant_wipe_dormant = execute_issue_10641_run(
        topology,
        seed ^ 0xBAD4,
        3,
        ExecutionMode::MutantWipeDormantSourceTreesOnMutation,
    )
    .await;
    let mutant_prune_debt = execute_issue_10641_run(
        topology,
        seed ^ 0xBAD5,
        3,
        ExecutionMode::MutantPruneUnseenDebtOnMutatedSweep,
    )
    .await;
    let mutant_stale_turn2 = execute_issue_10641_run(
        topology,
        seed ^ 0xBAD6,
        3,
        ExecutionMode::MutantExcuseTurn2FailureWithStaleSameCycleObs,
    )
    .await;
    let mutant_clean_tail = execute_issue_10641_run(
        topology,
        seed ^ 0xBAD7,
        3,
        ExecutionMode::MutantLoseCrossQuantumTaintOnCleanTail,
    )
    .await;
    let mutant_origin_guard = execute_issue_10641_run(
        topology,
        seed ^ 0xBAD8,
        3,
        ExecutionMode::MutantIgnoreMutationOriginGuard,
    )
    .await;
    let mutant_resource_deferred = execute_issue_10641_run(
        topology,
        seed ^ 0xBAD9,
        3,
        ExecutionMode::MutantIgnoreResourceDeferredExcuse,
    )
    .await;

    let abort_detected = !mutant_abort.phase2_post_eof_downgrade_ok
        && !mutant_abort.phase2_compacted_child_isolated_ok
        && !mutant_abort.violations.is_empty();
    let drop_detected = !mutant_drop.phase2_multisource_monotonic_ok
        && mutant_drop.phase2_post_eof_downgrade_ok
        && !mutant_drop.violations.is_empty();
    let premature_cert_detected =
        !mutant_certify.phase2_post_eof_downgrade_ok && !mutant_certify.violations.is_empty();
    let wipe_dormant_detected = !mutant_wipe_dormant.phase2_multi_quantum_handoff_and_debt_ok
        && !mutant_wipe_dormant.violations.is_empty();
    let prune_debt_detected = !mutant_prune_debt.phase2_multi_quantum_handoff_and_debt_ok
        && !mutant_prune_debt.violations.is_empty();
    let stale_turn2_detected = !mutant_stale_turn2.phase2_multi_quantum_handoff_and_debt_ok
        && !mutant_stale_turn2.violations.is_empty();
    let clean_tail_detected = !mutant_clean_tail.phase2_post_eof_downgrade_ok
        && !mutant_clean_tail.phase2_multi_quantum_handoff_and_debt_ok
        && !mutant_clean_tail.violations.is_empty();
    let origin_guard_detected = !mutant_origin_guard.phase2_multi_quantum_handoff_and_debt_ok
        && !mutant_origin_guard.violations.is_empty();
    let resource_deferred_detected = !mutant_resource_deferred
        .phase2_multi_quantum_handoff_and_debt_ok
        && !mutant_resource_deferred.violations.is_empty();
    let mutants_detected = abort_detected
        && drop_detected
        && premature_cert_detected
        && wipe_dormant_detected
        && prune_debt_detected
        && stale_turn2_detected
        && clean_tail_detected
        && origin_guard_detected
        && resource_deferred_detected;

    probes.always(
        "scanner_continuous_write.phase1_initial_certified_baseline",
        fixed.phase1_certified_ok,
        json!({
            "topology": topology.name,
            "certified": fixed.phase1_certified_ok,
        }),
    );
    probes.always(
        "scanner_continuous_write.phase2_post_eof_root_mutation_downgrades_to_observation",
        fixed.phase2_post_eof_downgrade_ok && fixed.phase2_carried_baseline_preserved,
        json!({
            "downgraded": fixed.phase2_post_eof_downgrade_ok,
            "carried_preserved": fixed.phase2_carried_baseline_preserved,
        }),
    );
    probes.always(
        "scanner_continuous_write.phase2_multi_quantum_handoff_and_debt_state_machine",
        fixed.phase2_multi_quantum_handoff_and_debt_ok,
        json!({
            "state_machine_ok": fixed.phase2_multi_quantum_handoff_and_debt_ok,
        }),
    );
    probes.always(
        "scanner_continuous_write.phase2_compacted_child_isolates_without_hard_abort",
        fixed.phase2_compacted_child_isolated_ok,
        json!({
            "isolated": fixed.phase2_compacted_child_isolated_ok,
        }),
    );
    probes.always(
        "scanner_continuous_write.phase2_multisource_snapshot_advances_monotonically",
        fixed.phase2_multisource_monotonic_ok,
        json!({
            "monotonic": fixed.phase2_multisource_monotonic_ok,
        }),
    );
    probes.always(
        "scanner_continuous_write.phase3_quiescent_recertification_and_restart_converge",
        fixed.phase3_quiescent_recertified_ok && fixed.phase3_restart_certified_ok,
        json!({
            "recertified": fixed.phase3_quiescent_recertified_ok,
            "restart_converged": fixed.phase3_restart_certified_ok,
        }),
    );
    probes.always(
        "scanner_continuous_write.mutants_detected_and_rejected",
        mutants_detected,
        json!({
            "abort_detected": abort_detected,
            "drop_detected": drop_detected,
            "premature_cert_detected": premature_cert_detected,
            "wipe_dormant_detected": wipe_dormant_detected,
            "prune_debt_detected": prune_debt_detected,
            "stale_turn2_detected": stale_turn2_detected,
            "clean_tail_detected": clean_tail_detected,
            "origin_guard_detected": origin_guard_detected,
            "resource_deferred_detected": resource_deferred_detected,
        }),
    );

    for (invariant, detail) in &fixed.violations {
        oracle.record_violation(*invariant, "bkt-10641", detail.clone());
    }
    if !mutants_detected {
        oracle.record_violation(
            "scanner_continuous_write_mutant_sensitivity",
            "bkt-10641",
            format!(
                "mutant checks insensitive: abort={abort_detected}, drop={drop_detected}, premature_cert={premature_cert_detected}, wipe_dormant={wipe_dormant_detected}, prune_debt={prune_debt_detected}, stale_turn2={stale_turn2_detected}, clean_tail={clean_tail_detected}, origin_guard={origin_guard_detected}, resource_deferred={resource_deferred_detected}"
            ),
        );
    }

    trace.push(format!(
        "scanner_continuous_write:topology={}:drives={}:fp={}:p1={}:p2_downgrade={}:p2_mq={}:p2_compacted={}:p2_mono={}:p3_cert={}:p3_restart={}:mutants={mutants_detected}",
        topology.name,
        topology.total_drives,
        fixed.durable_fingerprint,
        fixed.phase1_certified_ok,
        fixed.phase2_post_eof_downgrade_ok,
        fixed.phase2_multi_quantum_handoff_and_debt_ok,
        fixed.phase2_compacted_child_isolated_ok,
        fixed.phase2_multisource_monotonic_ok,
        fixed.phase3_quiescent_recertified_ok,
        fixed.phase3_restart_certified_ok
    ));

    fixed.ops
        + mutant_abort.ops
        + mutant_drop.ops
        + mutant_certify.ops
        + mutant_wipe_dormant.ops
        + mutant_prune_debt.ops
        + mutant_stale_turn2.ops
        + mutant_clean_tail.ops
        + mutant_origin_guard.ops
        + mutant_resource_deferred.ops
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::topology::TopologyKind;

    #[tokio::test]
    async fn four_erasure_sets_continuous_writes_advance_snapshot_and_recertify() {
        let res = execute_issue_10641_run(
            TopologyKind::FourByFour.spec(),
            10_641,
            4,
            ExecutionMode::Fixed10641,
        )
        .await;
        assert!(
            res.violations.is_empty(),
            "unexpected violations: {:?}",
            res.violations
        );
        assert!(res.phase1_certified_ok);
        assert!(res.phase2_post_eof_downgrade_ok);
        assert!(res.phase2_multi_quantum_handoff_and_debt_ok);
        assert!(res.phase2_compacted_child_isolated_ok);
        assert!(res.phase2_multisource_monotonic_ok);
        assert!(res.phase2_carried_baseline_preserved);
        assert!(res.phase3_quiescent_recertified_ok);
        assert!(res.phase3_restart_certified_ok);
    }

    #[tokio::test]
    async fn matches_snapshot_enforces_all_active_sets_incarnation_plan_agreement_and_newer_epoch_cycle()
     {
        let inc = "bkt-10641-incarnation-gen-1";
        let snap_plan = PlanDigest::for_snapshot_plan(1);
        let mut set_plans: BTreeMap<usize, Option<PlanDigest>> =
            (0..4).map(|idx| (idx, Some(snap_plan))).collect();
        let cert = CertifiedBucketUsage {
            bucket_incarnation: inc.to_string(),
            objects: 10,
            bytes: 1024,
            cert_epoch: 1,
            cert_cycle: 2,
            usage_updated_at_ms: 1000,
        };
        let active_sets = [0usize, 1, 2, 3];
        let p = PlanDigest::for_cycle(3);

        let mut sources = BTreeMap::new();
        for set_idx in 0..3 {
            sources.insert(
                set_idx,
                DataUsageBucketObservationSource {
                    set_idx,
                    bucket_incarnation: inc.to_string(),
                    epoch: 1,
                    cycle: 3,
                    scan_plan_digest: snap_plan,
                    started_plan: p.unverified_after_mutation(),
                    requested_plan: p,
                    objects: 5,
                    bytes: 500,
                    completed_at_ms: 2_000 + (set_idx as i64) * 100,
                    visible_current: true,
                    coverage_gap: false,
                },
            );
        }
        assert!(matches_snapshot(&active_sets, inc, &set_plans, Some(&cert), &sources).is_none());
        assert!(matches_snapshot(&[0, 1, 2], inc, &set_plans, Some(&cert), &sources).is_some());

        sources.insert(
            3,
            DataUsageBucketObservationSource {
                set_idx: 3,
                bucket_incarnation: inc.to_string(),
                epoch: 1,
                cycle: 3,
                scan_plan_digest: snap_plan,
                started_plan: p,
                requested_plan: p,
                objects: 5,
                bytes: 500,
                completed_at_ms: 1_950,
                visible_current: true,
                coverage_gap: false,
            },
        );
        let stale_cert = CertifiedBucketUsage {
            cert_epoch: 1,
            cert_cycle: 3,
            ..cert.clone()
        };
        assert!(
            matches_snapshot(&active_sets, inc, &set_plans, Some(&stale_cert), &sources).is_none()
        );

        // Negative controls for `bucket_incarnation` (`usage_observation.rs:138-140, 181`):
        assert!(matches_snapshot(&active_sets, "", &set_plans, Some(&cert), &sources).is_none());
        assert!(
            matches_snapshot(
                &active_sets,
                "00000000-0000-0000-0000-000000000000",
                &set_plans,
                None,
                &sources,
            )
            .is_none()
        );
        assert!(
            matches_snapshot(
                &active_sets,
                "bkt-10641-incarnation-gen-2",
                &set_plans,
                Some(&cert),
                &sources,
            )
            .is_none()
        );
        let mut stale_source_incarnation = sources.clone();
        stale_source_incarnation
            .get_mut(&2)
            .expect("set 2 source")
            .bucket_incarnation = "bkt-10641-incarnation-gen-0".to_string();
        assert!(
            matches_snapshot(
                &active_sets,
                inc,
                &set_plans,
                Some(&cert),
                &stale_source_incarnation,
            )
            .is_none(),
            "stale bucket_incarnation on any source must be rejected"
        );

        // Negative controls for cross-set `scan_plan_digest` agreement (`usage_observation.rs:156-188`):
        set_plans.insert(2, None);
        assert!(
            matches_snapshot(&active_sets, inc, &set_plans, Some(&cert), &sources).is_none(),
            "missing scan_plan_digest on any set state must be rejected"
        );
        set_plans.insert(2, Some(PlanDigest::for_snapshot_plan(2)));
        assert!(
            matches_snapshot(&active_sets, inc, &set_plans, Some(&cert), &sources).is_none(),
            "cross-set scan_plan_digest disagreement must be rejected"
        );
        set_plans.insert(2, Some(snap_plan));

        let mut mismatched_source_plan = sources.clone();
        mismatched_source_plan
            .get_mut(&1)
            .expect("set 1 source")
            .scan_plan_digest = PlanDigest::for_snapshot_plan(99);
        assert!(
            matches_snapshot(
                &active_sets,
                inc,
                &set_plans,
                Some(&cert),
                &mismatched_source_plan,
            )
            .is_none(),
            "source scan_plan_digest disagreeing with enclosing set state must be rejected"
        );

        let obs = matches_snapshot(&active_sets, inc, &set_plans, Some(&cert), &sources).expect(
            "all active sets with matching incarnation/plan strictly newer than cert must match",
        );
        assert_eq!(obs.bucket_incarnation, inc);
        assert_eq!(obs.objects, 20);
        assert_eq!(obs.bytes, 2000);
        assert_eq!(obs.completed_at_ms, 1_950);
        assert_eq!(obs.sources_observed, 4);
        assert_eq!(obs.sources_total, 4);
        assert!(!obs.partial);
        assert!(obs.converged);
    }

    #[tokio::test]
    async fn negative_mutant_controls_are_rejected() {
        let topo = TopologyKind::ThreeByTwo.spec();
        let abort_res = execute_issue_10641_run(
            topo,
            10_641,
            4,
            ExecutionMode::MutantAbortOnRootDirStampChange,
        )
        .await;
        assert!(!abort_res.phase2_post_eof_downgrade_ok);
        assert!(!abort_res.phase2_compacted_child_isolated_ok);

        let drop_res = execute_issue_10641_run(
            topo,
            10_641,
            4,
            ExecutionMode::MutantDropCarriedSnapshotEstimate,
        )
        .await;
        assert!(drop_res.phase2_post_eof_downgrade_ok);
        assert!(!drop_res.phase2_multisource_monotonic_ok);

        let cert_res =
            execute_issue_10641_run(topo, 10_641, 4, ExecutionMode::MutantCertifyMutatedSweep)
                .await;
        assert!(!cert_res.phase2_post_eof_downgrade_ok);

        let wipe_res = execute_issue_10641_run(
            topo,
            10_641,
            4,
            ExecutionMode::MutantWipeDormantSourceTreesOnMutation,
        )
        .await;
        assert!(!wipe_res.phase2_multi_quantum_handoff_and_debt_ok);

        let prune_res = execute_issue_10641_run(
            topo,
            10_641,
            4,
            ExecutionMode::MutantPruneUnseenDebtOnMutatedSweep,
        )
        .await;
        assert!(!prune_res.phase2_multi_quantum_handoff_and_debt_ok);

        let turn2_res = execute_issue_10641_run(
            topo,
            10_641,
            4,
            ExecutionMode::MutantExcuseTurn2FailureWithStaleSameCycleObs,
        )
        .await;
        assert!(!turn2_res.phase2_multi_quantum_handoff_and_debt_ok);

        let clean_tail_res = execute_issue_10641_run(
            topo,
            10_641,
            4,
            ExecutionMode::MutantLoseCrossQuantumTaintOnCleanTail,
        )
        .await;
        assert!(!clean_tail_res.phase2_post_eof_downgrade_ok);
        assert!(!clean_tail_res.phase2_multi_quantum_handoff_and_debt_ok);

        let origin_res = execute_issue_10641_run(
            topo,
            10_641,
            4,
            ExecutionMode::MutantIgnoreMutationOriginGuard,
        )
        .await;
        assert!(!origin_res.phase2_multi_quantum_handoff_and_debt_ok);

        let deferred_res = execute_issue_10641_run(
            topo,
            10_641,
            4,
            ExecutionMode::MutantIgnoreResourceDeferredExcuse,
        )
        .await;
        assert!(!deferred_res.phase2_multi_quantum_handoff_and_debt_ok);
    }

    #[test]
    fn directory_checkpoint_downgrade_after_mutation_rebinds_valid_and_drops_corrupt() {
        let p3 = PlanDigest::for_cycle(3);
        let p4 = PlanDigest::for_cycle(4);
        let mut cache = SetBucketCache::new("bkt-10641", 0);
        cache.scan_progress = Some(SimScanProgress {
            started_plan: p3,
            requested_plan: p4,
        });

        let valid = SimDirectoryCheckpoint::new("bbb/", "replica-a", p3, 2);
        let downgraded = valid
            .downgrade_after_mutation(&cache, ExecutionMode::Fixed10641)
            .expect("valid directory checkpoint must rebind to downgraded plan");
        assert_eq!(downgraded.started_plan, p3.unverified_after_mutation());

        let mut downgraded_cache = cache.clone();
        downgraded_cache.scan_progress = Some(SimScanProgress {
            started_plan: p3.unverified_after_mutation(),
            requested_plan: p4,
        });
        downgraded_cache.scan_mutation_origin = Some(p3);
        assert!(downgraded.is_bound_to(&downgraded_cache));

        // Repeated mutation under the same `scan_mutation_origin` must stay idempotent!
        let repeated = downgraded
            .clone()
            .downgrade_after_mutation(&downgraded_cache, ExecutionMode::Fixed10641)
            .expect("repeated mutation with matching origin must remain valid and idempotent");
        assert_eq!(repeated, downgraded);

        // Omitting `origin.is_some_and(...)` double-hashes the already-downgraded cross-cycle plan.
        let double_hashed = downgraded
            .downgrade_after_mutation(
                &downgraded_cache,
                ExecutionMode::MutantIgnoreMutationOriginGuard,
            )
            .expect("mutant downgrade returns double-hashed checkpoint");
        assert_ne!(double_hashed.started_plan, p3.unverified_after_mutation());

        // Tampered digest or mismatched started_plan must be rejected rather than re-signed.
        let mut tampered_digest = SimDirectoryCheckpoint::new("bbb/", "replica-a", p3, 2);
        tampered_digest.digest[0] ^= 0xFF;
        assert!(
            tampered_digest
                .downgrade_after_mutation(&cache, ExecutionMode::Fixed10641)
                .is_none()
        );

        let mismatched_plan = SimDirectoryCheckpoint::new("bbb/", "replica-a", p4, 2);
        assert!(
            mismatched_plan
                .downgrade_after_mutation(&cache, ExecutionMode::Fixed10641)
                .is_none()
        );
    }

    #[tokio::test]
    async fn unmeasured_idle_observation_exposes_observed_usage_without_completed_progress_and_rejects_drift()
     {
        let rng = SimRng::from_seed(10_828);
        let bucket = "bkt-unmeasured-10828";
        let mut cluster = MultiSetCluster::new(TopologyKind::ThreeByTwo.spec(), 10_828, 3, &rng);
        for set_idx in 0..3 {
            cluster
                .put_object_on_set(set_idx, bucket, "aaa/seed", b"unmeasured-seed-payload")
                .await;
            cluster
                .execute_set_quantum(
                    ExecutionMode::Fixed10641,
                    bucket,
                    set_idx,
                    1,
                    1,
                    QuantumPlan {
                        mid_walk_mutation_after_prefix: Some("aaa/"),
                        ..Default::default()
                    },
                    set_idx as u64 + 1,
                    &rng,
                )
                .await;
        }

        // `#10828` (`account_info.rs:262-274`): when `initial_scan && !carried && in_progress_sets == 0`,
        // `accountinfo?view=snapshot` exposes `observed_usage` with `scan_progress: None` (never `Completed`).
        let du = cluster.query_datausageinfo_snapshot(bucket, ExecutionMode::Fixed10641);
        let acc = cluster.query_accountinfo_snapshot(bucket, ExecutionMode::Fixed10641);
        assert_eq!(du.usage_value_state, "unmeasured");
        let du_obs = du
            .observed_buckets
            .get(bucket)
            .expect("datausageinfo exposes unmeasured multi-set observation");
        assert!(acc.initial_scan);
        assert_eq!(acc.usage_value_state, "unmeasured");
        assert_eq!(acc.objects, 0);
        assert_eq!(acc.size, 0);
        assert_eq!(
            acc.scan_progress, None,
            "unmeasured idle bucket must not synthesize ScanProgressStage::Completed"
        );
        let expected_observed = ObservedBucketUsage {
            objects: du_obs.objects,
            size: du_obs.bytes,
            completed_at_ms: du_obs.completed_at_ms,
        };
        assert_eq!(acc.observed_usage, Some(expected_observed.clone()));

        // Negative control 1: cross-set `scan_plan_digest` disagreement rejects the observation.
        let orig_plan = cluster.usage_state.set_snapshot_plan_digests[&1];
        cluster
            .usage_state
            .set_snapshot_plan_digests
            .insert(1, Some(PlanDigest::for_snapshot_plan(2)));
        assert!(
            cluster
                .query_datausageinfo_snapshot(bucket, ExecutionMode::Fixed10641)
                .observed_buckets
                .is_empty()
        );
        assert_eq!(
            cluster
                .query_accountinfo_snapshot(bucket, ExecutionMode::Fixed10641)
                .observed_usage,
            None
        );
        cluster
            .usage_state
            .set_snapshot_plan_digests
            .insert(1, orig_plan);

        // Negative control 2: bucket recreation rotating `bucket_incarnation` rejects stale observations.
        let orig_inc = cluster.usage_state.bucket_incarnations[bucket].clone();
        cluster.usage_state.bucket_incarnations.insert(
            bucket.to_string(),
            MultiSetCluster::bucket_incarnation_for(bucket, 2),
        );
        assert!(
            cluster
                .query_datausageinfo_snapshot(bucket, ExecutionMode::Fixed10641)
                .observed_buckets
                .is_empty()
        );
        assert_eq!(
            cluster
                .query_accountinfo_snapshot(bucket, ExecutionMode::Fixed10641)
                .observed_usage,
            None
        );
        cluster
            .usage_state
            .bucket_incarnations
            .insert(bucket.to_string(), orig_inc);

        // When a follow-up sweep is actively in progress (`in_progress_sets == 1`),
        // `observed_usage` is preserved alongside `ScanProgressStage::InProgress`.
        cluster
            .execute_set_quantum(
                ExecutionMode::Fixed10641,
                bucket,
                0,
                1,
                2,
                QuantumPlan {
                    max_prefixes: Some(1),
                    ..Default::default()
                },
                99,
                &rng,
            )
            .await;
        let in_prog_acc = cluster.query_accountinfo_snapshot(bucket, ExecutionMode::Fixed10641);
        assert!(in_prog_acc.initial_scan);
        assert_eq!(in_prog_acc.observed_usage, Some(expected_observed));
        assert!(matches!(
            in_prog_acc.scan_progress.as_ref().map(|s| s.stage),
            Some(ScanProgressStage::InProgress { active_sets: 1 })
        ));
    }

    #[tokio::test]
    async fn scenario_pre_registers_all_seven_always_must_hit_probes_for_gate1() {
        let tmp = std::env::temp_dir().join(format!(
            "rustfs-dst-pr62-probes-{}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&tmp);
        let probes = ProbeRegistry::with_antithesis_file(tmp.clone());
        let mut oracle = ConsistencyOracle::new(probes.clone());
        let mut trace = Vec::new();
        let ops = run_scanner_continuous_write_observation_scenario(
            TopologyKind::OneByOne.spec(),
            2026,
            probes.clone(),
            &mut oracle,
            &mut trace,
        )
        .await;
        assert!(ops > 0);
        assert!(oracle.violations().is_empty());

        let raw = std::fs::read_to_string(&tmp).expect("read antithesis probe log");
        let _ = std::fs::remove_file(&tmp);
        let lines: Vec<serde_json::Value> = raw
            .lines()
            .map(|l| serde_json::from_str(l).expect("parse jsonl"))
            .collect();
        assert_eq!(lines.len(), 14, "7 pre-registrations + 7 evaluations");
        for pre in &lines[..7] {
            assert_eq!(pre["antithesis_assert"]["assert_type"], "always");
            assert_eq!(pre["antithesis_assert"]["must_hit"], true);
            assert_eq!(pre["antithesis_assert"]["hit"], false);
        }
        for eval in &lines[7..] {
            assert_eq!(eval["antithesis_assert"]["assert_type"], "always");
            assert_eq!(eval["antithesis_assert"]["must_hit"], true);
            assert_eq!(eval["antithesis_assert"]["hit"], true);
            assert_eq!(eval["antithesis_assert"]["condition"], true);
        }
    }
}
