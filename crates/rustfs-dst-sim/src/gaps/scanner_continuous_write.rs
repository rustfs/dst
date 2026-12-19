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

//! Deterministic model for `rustfs/rustfs#10641` ("Bucket size and object count
//! stuck for over 28 hours under continuous writes") and `#10648`:
//!
//! - Phase 1: Initial certified baseline across a multi-set distributed cluster
//!   over real `SimCluster` instances.
//! - Phase 2: 24/7 continuous flat root + nested prefix + multipart writes across
//!   4 consecutive scanner cycles (subset-of-sets and all-sets churn), proving
//!   post-EOF `verify_current()` `Interrupted` downgrades to an uncertified
//!   full-tree `DataUsageBucketObservation`, skips `AbandonedFolders` heal on
//!   the mutated directory, persists partial cache + `.usage-progress.json`,
//!   keeps `bucket_failure_debt == 0`, isolates mid-listing compacted-child
//!   `Interrupted` into `PartialCache` (`coverage_gap = true`), and advances
//!   `datausageinfo?view=snapshot` (`observed_buckets`) + `accountinfo?view=snapshot`
//!   (`usage_value_state == "carried"`, unchanged certified totals, attached
//!   `scan_progress`) monotonically every cycle.
//! - Phase 3: Quiescent recertification and simulated node restart convergence to
//!   `Certified` matching exact `SimCluster` live object counts and byte totals.

use crate::ecstore::{ClusterSimConfig, ErasureSetId, PutConditions, SimCluster};
use crate::oracle::ConsistencyOracle;
use crate::topology::TopologySpec;
use bytes::Bytes;
use rustfs_dst_faults::probe::ProbeRegistry;
use rustfs_dst_runtime::clock::{Clock, SimClock};
use rustfs_dst_runtime::disk::{DiskError, DiskIo, SimDiskIo};
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::time::Duration;

const SCANNER_META_DIR: &str = ".rustfs.sys/scanner";
const USAGE_PROGRESS_PATH: &str = ".rustfs.sys/scanner/.usage-progress.json";
const USAGE_SNAPSHOT_PATH: &str = ".rustfs.sys/scanner/usage-snapshot.json";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExecutionMode {
    Fixed10641,
    MutantAbortOnRootDirStampChange,
    MutantDropCarriedSnapshotEstimate,
    MutantCertifyMutatedSweep,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum ScanPlan {
    FullCertified,
    PartialObservation,
    CompactedIsolation,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct DirectoryStamp {
    seq: u64,
    updated_at_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PartialCacheEntry {
    bucket: String,
    set_idx: usize,
    requested_plan: ScanPlan,
    started_plan: ScanPlan,
    snapshot_complete: bool,
    coverage_gap: bool,
    live_directory_mutated: bool,
    abandoned_folders_heal_skipped: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct UsageProgressCheckpoint {
    epoch: u64,
    cycle: u64,
    bucket: String,
    set_idx: usize,
    objects: u64,
    bytes: u64,
    updated_at_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct DataUsageBucketObservationSource {
    set_idx: usize,
    epoch: u64,
    cycle: u64,
    objects: u64,
    bytes: u64,
    visible_current: bool,
    coverage_gap: bool,
    uncertified: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct DataUsageBucketObservation {
    bucket: String,
    objects: u64,
    bytes: u64,
    sources_observed: usize,
    sources_total: usize,
    newest_epoch: u64,
    newest_cycle: u64,
    partial: bool,
    converged: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct CertifiedBucketUsage {
    objects: u64,
    bytes: u64,
    cert_epoch: u64,
    cert_cycle: u64,
    usage_updated_at_ms: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum ScanProgressStage {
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
    certified: BTreeMap<String, CertifiedBucketUsage>,
    scan_bucket_observations: BTreeMap<String, BTreeMap<usize, DataUsageBucketObservationSource>>,
    bucket_failure_debt: BTreeMap<String, u64>,
    partial_caches: BTreeMap<String, BTreeMap<usize, PartialCacheEntry>>,
    usage_value_state_carried: BTreeMap<String, bool>,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SetSweepOutcome {
    set_idx: usize,
    objects: u64,
    bytes: u64,
    live_directory_mutated: bool,
    snapshot_complete: bool,
    coverage_gap: bool,
    abandoned_folders_heal_skipped: bool,
    scan_failed: bool,
    started_plan: ScanPlan,
    requested_plan: ScanPlan,
}

fn matches_snapshot(
    active_sets: &[usize],
    cert: Option<&CertifiedBucketUsage>,
    sources: &BTreeMap<usize, DataUsageBucketObservationSource>,
) -> Option<DataUsageBucketObservation> {
    if active_sets.is_empty() {
        return None;
    }
    let mut total_objects = 0u64;
    let mut total_bytes = 0u64;
    let mut newest = (0u64, 0u64);
    let mut any_partial = false;
    let mut observed = 0usize;

    for &set_idx in active_sets {
        let src = sources.get(&set_idx)?;
        if !src.visible_current {
            return None;
        }
        observed += 1;
        total_objects += src.objects;
        total_bytes += src.bytes;
        if (src.epoch, src.cycle) > newest {
            newest = (src.epoch, src.cycle);
        }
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
        objects: total_objects,
        bytes: total_bytes,
        sources_observed: observed,
        sources_total: active_sets.len(),
        newest_epoch: newest.0,
        newest_cycle: newest.1,
        partial: any_partial,
        converged: !any_partial && observed == active_sets.len(),
    })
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
    in_flight_uploads: Vec<String>,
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
        Self {
            topology,
            seed,
            clock,
            sets,
            tombstoned_sets: vec![false; num_sets],
            dir_stamps: BTreeMap::new(),
            scanner_disk,
            usage_state: PersistedUsageState::default(),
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

    async fn put_object_on_set(&mut self, set_idx: usize, bucket: &str, key: &str, payload: &[u8]) {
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
        let node = self.sets[set_idx].topology.node_ids()[0].clone();
        let upload_id = self.sets[set_idx].create_multipart(bucket, key);
        self.sets[set_idx]
            .upload_part(&node, &upload_id, 1, part_data)
            .await
            .expect("stage in-flight multipart part");
        self.in_flight_uploads.push(upload_id);
    }

    fn bump_dir_stamp_for_key(&mut self, set_idx: usize, bucket: &str, key: &str) {
        if let Some((prefix, _)) = key.rsplit_once('/') {
            self.bump_dir_stamp(set_idx, bucket, &format!("{prefix}/"));
        }
        // Flat root keys and child namespace entries advance the bucket-root DirectoryStamp.
        self.bump_dir_stamp(set_idx, bucket, "");
    }

    async fn measure_set_live_usage(&self, set_idx: usize, bucket: &str) -> (u64, u64) {
        let node = self.sets[set_idx].topology.node_ids()[0].clone();
        let listed = self.sets[set_idx]
            .list_objects(&node, bucket)
            .await
            .expect("list_objects on erasure set");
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

    async fn persist_partial_cache_and_progress(
        &mut self,
        epoch: u64,
        cycle: u64,
        entry: PartialCacheEntry,
        objects: u64,
        bytes: u64,
    ) {
        let bucket = entry.bucket.clone();
        let set_idx = entry.set_idx;
        let pc_path = format!("{SCANNER_META_DIR}/partial-cache-set-{set_idx}.json");
        let pc_bytes = serde_json::to_vec(&entry).expect("encode partial cache");
        self.scanner_disk
            .write_file(&pc_path, Bytes::from(pc_bytes))
            .await
            .expect("write partial cache");
        self.scanner_disk
            .fsync_file(&pc_path)
            .await
            .expect("fsync partial cache");

        let progress = UsageProgressCheckpoint {
            epoch,
            cycle,
            bucket: bucket.clone(),
            set_idx,
            objects,
            bytes,
            updated_at_ms: self.clock.now_unix_ms(),
        };
        let prog_bytes = serde_json::to_vec(&progress).expect("encode usage progress");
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

        self.usage_state
            .partial_caches
            .entry(bucket)
            .or_default()
            .insert(set_idx, entry);
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_scanner_cycle(
        &mut self,
        mode: ExecutionMode,
        bucket: &str,
        epoch: u64,
        cycle: u64,
        mutated_sets: &[usize],
        cycle_write_seq: u64,
        rng: &SimRng,
    ) -> Vec<SetSweepOutcome> {
        let active_sets = self.active_set_indices();
        let mut outcomes = Vec::with_capacity(active_sets.len());

        for set_idx in active_sets {
            let initial_root_stamp = self.get_dir_stamp(set_idx, bucket, "");

            // Simulate concurrent 24/7 foreground writes happening mid-traversal on `mutated_sets`.
            if mutated_sets.contains(&set_idx) {
                let flat_key = format!("flat-c{cycle}-s{set_idx}-{cycle_write_seq}");
                let flat_len = 320 + (rng.gen_range_usize(128)) + set_idx * 17;
                let flat_payload = vec![0xA5u8; flat_len];
                self.put_object_on_set(set_idx, bucket, &flat_key, &flat_payload)
                    .await;

                let nested_key = format!("logs/c{cycle}/s{set_idx}/item-{cycle_write_seq}");
                let nested_len = 512 + (rng.gen_range_usize(256)) + (cycle as usize) * 19;
                let nested_payload = vec![0x5Au8; nested_len];
                self.put_object_on_set(set_idx, bucket, &nested_key, &nested_payload)
                    .await;

                let mpu_key = format!("mpu/c{cycle}/s{set_idx}/parted-{cycle_write_seq}");
                let part1 = vec![0x11u8; 400 + set_idx * 13];
                let part2 = vec![0x22u8; 300 + (cycle as usize) * 11];
                self.stage_and_commit_multipart_on_set(set_idx, bucket, &mpu_key, &part1, &part2)
                    .await;

                // Stage an uncommitted in-flight multipart upload on even cycles to verify
                // temporary multipart staging never inflates live usage counts.
                if cycle.is_multiple_of(2) {
                    let staged_key = format!("mpu-staged/c{cycle}/s{set_idx}");
                    self.stage_in_flight_multipart_on_set(set_idx, bucket, &staged_key, b"staged")
                        .await;
                }
            }

            let (objects, bytes) = self.measure_set_live_usage(set_idx, bucket).await;

            // Post-EOF `verify_current()` re-checks the bucket-root DirectoryStamp.
            let post_eof_root_stamp = self.get_dir_stamp(set_idx, bucket, "");
            let live_directory_mutated = post_eof_root_stamp != initial_root_stamp;

            let requested_plan = ScanPlan::FullCertified;
            let outcome = if live_directory_mutated {
                match mode {
                    ExecutionMode::MutantAbortOnRootDirStampChange => {
                        let debt = self
                            .usage_state
                            .bucket_failure_debt
                            .entry(bucket.to_string())
                            .or_insert(0);
                        *debt += 1;
                        SetSweepOutcome {
                            set_idx,
                            objects,
                            bytes,
                            live_directory_mutated: true,
                            snapshot_complete: false,
                            coverage_gap: false,
                            abandoned_folders_heal_skipped: false,
                            scan_failed: true,
                            started_plan: ScanPlan::FullCertified,
                            requested_plan,
                        }
                    }
                    ExecutionMode::MutantCertifyMutatedSweep => SetSweepOutcome {
                        set_idx,
                        objects,
                        bytes,
                        live_directory_mutated: true,
                        snapshot_complete: true,
                        coverage_gap: false,
                        abandoned_folders_heal_skipped: true,
                        scan_failed: false,
                        started_plan: ScanPlan::FullCertified,
                        requested_plan,
                    },
                    ExecutionMode::Fixed10641
                    | ExecutionMode::MutantDropCarriedSnapshotEstimate => {
                        // Post-EOF verify_current() Interrupted downgrades to an uncertified
                        // full-tree DataUsageBucketObservation, skips AbandonedFolders heal on
                        // the mutated directory, persists partial cache + .usage-progress.json,
                        // and keeps bucket_failure_debt == 0.
                        let started_plan = ScanPlan::PartialObservation;
                        let entry = PartialCacheEntry {
                            bucket: bucket.to_string(),
                            set_idx,
                            requested_plan,
                            started_plan,
                            snapshot_complete: false,
                            coverage_gap: false,
                            live_directory_mutated: true,
                            abandoned_folders_heal_skipped: true,
                        };
                        self.persist_partial_cache_and_progress(
                            epoch, cycle, entry, objects, bytes,
                        )
                        .await;
                        self.usage_state
                            .bucket_failure_debt
                            .entry(bucket.to_string())
                            .or_insert(0);
                        self.usage_state
                            .scan_bucket_observations
                            .entry(bucket.to_string())
                            .or_default()
                            .insert(
                                set_idx,
                                DataUsageBucketObservationSource {
                                    set_idx,
                                    epoch,
                                    cycle,
                                    objects,
                                    bytes,
                                    visible_current: true,
                                    coverage_gap: false,
                                    uncertified: true,
                                },
                            );
                        SetSweepOutcome {
                            set_idx,
                            objects,
                            bytes,
                            live_directory_mutated: true,
                            snapshot_complete: false,
                            coverage_gap: false,
                            abandoned_folders_heal_skipped: true,
                            scan_failed: false,
                            started_plan,
                            requested_plan,
                        }
                    }
                }
            } else {
                // Set sweep remained clean; record source for cross-set snapshot aggregation.
                self.usage_state
                    .bucket_failure_debt
                    .entry(bucket.to_string())
                    .or_insert(0);
                self.usage_state
                    .scan_bucket_observations
                    .entry(bucket.to_string())
                    .or_default()
                    .insert(
                        set_idx,
                        DataUsageBucketObservationSource {
                            set_idx,
                            epoch,
                            cycle,
                            objects,
                            bytes,
                            visible_current: true,
                            coverage_gap: false,
                            uncertified: false,
                        },
                    );
                SetSweepOutcome {
                    set_idx,
                    objects,
                    bytes,
                    live_directory_mutated: false,
                    snapshot_complete: true,
                    coverage_gap: false,
                    abandoned_folders_heal_skipped: false,
                    scan_failed: false,
                    started_plan: ScanPlan::FullCertified,
                    requested_plan,
                }
            };
            outcomes.push(outcome);
        }

        // Aggregate across active sets.
        let all_sets_certified = outcomes
            .iter()
            .all(|o| o.snapshot_complete && !o.scan_failed)
            && outcomes.len() == self.active_set_indices().len();

        if all_sets_certified {
            let total_objects: u64 = outcomes.iter().map(|o| o.objects).sum();
            let total_bytes: u64 = outcomes.iter().map(|o| o.bytes).sum();
            self.usage_state.certified.insert(
                bucket.to_string(),
                CertifiedBucketUsage {
                    objects: total_objects,
                    bytes: total_bytes,
                    cert_epoch: epoch,
                    cert_cycle: cycle,
                    usage_updated_at_ms: self.clock.now_unix_ms(),
                },
            );
            self.usage_state
                .usage_value_state_carried
                .insert(bucket.to_string(), false);
            self.usage_state.scan_bucket_observations.remove(bucket);
            self.usage_state.partial_caches.remove(bucket);
        } else {
            // Keep prior certified baseline as Carried while retaining valid observations.
            self.usage_state
                .usage_value_state_carried
                .insert(bucket.to_string(), true);
        }

        self.usage_state.save(&self.scanner_disk).await;
        outcomes
    }

    async fn run_compacted_child_isolation_check(
        &mut self,
        mode: ExecutionMode,
        bucket: &str,
        set_idx: usize,
        epoch: u64,
        cycle: u64,
    ) -> SetSweepOutcome {
        let child_dir = "compacted/";
        let pre_stamp = self.get_dir_stamp(set_idx, bucket, child_dir);

        // Concurrent write into compacted child mid-listing mutates child DirectoryStamp.
        self.put_object_on_set(
            set_idx,
            bucket,
            &format!("compacted/c{cycle}-midlist"),
            b"compacted-child-payload",
        )
        .await;
        let post_stamp = self.get_dir_stamp(set_idx, bucket, child_dir);
        assert_ne!(pre_stamp, post_stamp);

        let (objects, bytes) = self.measure_set_live_usage(set_idx, bucket).await;
        if mode == ExecutionMode::MutantAbortOnRootDirStampChange {
            let debt = self
                .usage_state
                .bucket_failure_debt
                .entry(bucket.to_string())
                .or_insert(0);
            *debt += 1;
            self.usage_state.save(&self.scanner_disk).await;
            return SetSweepOutcome {
                set_idx,
                objects,
                bytes,
                live_directory_mutated: true,
                snapshot_complete: false,
                coverage_gap: true,
                abandoned_folders_heal_skipped: false,
                scan_failed: true,
                started_plan: ScanPlan::CompactedIsolation,
                requested_plan: ScanPlan::FullCertified,
            };
        }

        // Fixed behavior: isolate mid-listing compacted-child Interrupted into PartialCache
        // with coverage_gap = true and bucket_failure_debt == 0 (never hard scan_failed).
        let entry = PartialCacheEntry {
            bucket: bucket.to_string(),
            set_idx,
            requested_plan: ScanPlan::FullCertified,
            started_plan: ScanPlan::CompactedIsolation,
            snapshot_complete: false,
            coverage_gap: true,
            live_directory_mutated: true,
            abandoned_folders_heal_skipped: true,
        };
        self.persist_partial_cache_and_progress(epoch, cycle, entry, objects, bytes)
            .await;
        self.usage_state.save(&self.scanner_disk).await;

        SetSweepOutcome {
            set_idx,
            objects,
            bytes,
            live_directory_mutated: true,
            snapshot_complete: false,
            coverage_gap: true,
            abandoned_folders_heal_skipped: true,
            scan_failed: false,
            started_plan: ScanPlan::CompactedIsolation,
            requested_plan: ScanPlan::FullCertified,
        }
    }

    fn query_datausageinfo_snapshot(
        &self,
        bucket: &str,
        mode: ExecutionMode,
    ) -> DataUsageInfoSnapshot {
        let cert = self
            .usage_state
            .certified
            .get(bucket)
            .expect("baseline certified usage exists");
        let carried = self
            .usage_state
            .usage_value_state_carried
            .get(bucket)
            .copied()
            .unwrap_or(false);

        let mut observed_buckets = BTreeMap::new();
        if carried && mode != ExecutionMode::MutantDropCarriedSnapshotEstimate {
            let active_sets = self.active_set_indices();
            if let Some(sources) = self.usage_state.scan_bucket_observations.get(bucket)
                && let Some(mut obs) = matches_snapshot(&active_sets, Some(cert), sources)
            {
                obs.bucket = bucket.to_string();
                observed_buckets.insert(bucket.to_string(), obs);
            }
        }

        DataUsageInfoSnapshot {
            usage_value_state: if carried { "carried" } else { "certified" },
            objects: cert.objects,
            size: cert.bytes,
            usage_updated_at_ms: cert.usage_updated_at_ms,
            observed_buckets,
        }
    }

    fn query_accountinfo_snapshot(&self, bucket: &str, mode: ExecutionMode) -> AccountInfoSnapshot {
        let cert = self
            .usage_state
            .certified
            .get(bucket)
            .expect("baseline certified usage exists");
        let carried = self
            .usage_state
            .usage_value_state_carried
            .get(bucket)
            .copied()
            .unwrap_or(false);

        let scan_progress = if carried && mode != ExecutionMode::MutantDropCarriedSnapshotEstimate {
            let active_sets = self.active_set_indices();
            self.usage_state
                .scan_bucket_observations
                .get(bucket)
                .and_then(|sources| matches_snapshot(&active_sets, Some(cert), sources))
                .map(|obs| ScanProgress {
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
            usage_value_state: if carried { "carried" } else { "certified" },
            initial_scan: false,
            objects: cert.objects,
            size: cert.bytes,
            usage_updated_at_ms: cert.usage_updated_at_ms,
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
    let mut ops = 0u64;
    let mut violations = Vec::new();
    let mut cluster = MultiSetCluster::new(topology, seed ^ 0x10641, num_sets, &rng);

    // Phase 1: Initial Certified Baseline (flat root, nested prefix, and multipart commit).
    for set_idx in 0..num_sets {
        let flat_payload = vec![0x41u8; 256 + set_idx * 31];
        cluster
            .put_object_on_set(
                set_idx,
                bucket,
                &format!("base-root-{set_idx}"),
                &flat_payload,
            )
            .await;
        let nested_payload = vec![0x42u8; 384 + set_idx * 23];
        cluster
            .put_object_on_set(
                set_idx,
                bucket,
                &format!("base/nested-{set_idx}"),
                &nested_payload,
            )
            .await;
        cluster
            .stage_and_commit_multipart_on_set(
                set_idx,
                bucket,
                &format!("base/mpu-{set_idx}"),
                &vec![0x43u8; 512],
                &vec![0x44u8; 256],
            )
            .await;
        ops += 3;
    }

    cluster.clock.advance(Duration::from_secs(60));
    let epoch = 1u64;
    let p1_outcomes = cluster
        .run_scanner_cycle(mode, bucket, epoch, 1, &[], 0, &rng)
        .await;
    ops += num_sets as u64;

    let (base_objects, base_bytes) = cluster.measure_cluster_ground_truth(bucket).await;
    let p1_account = cluster.query_accountinfo_snapshot(bucket, mode);
    let p1_datausage = cluster.query_datausageinfo_snapshot(bucket, mode);
    let phase1_certified_ok = p1_outcomes
        .iter()
        .all(|o| o.snapshot_complete && !o.scan_failed)
        && p1_account.usage_value_state == "certified"
        && p1_account.scan_progress.is_none()
        && p1_account.objects == base_objects
        && p1_account.size == base_bytes
        && p1_datausage.usage_value_state == "certified"
        && p1_datausage.objects == base_objects
        && p1_datausage.size == base_bytes
        && p1_datausage.observed_buckets.is_empty();
    if !phase1_certified_ok {
        violations.push((
            "phase1_baseline_not_certified",
            format!("account={p1_account:?}, datausage={p1_datausage:?}"),
        ));
    }
    let baseline_updated_at_ms = p1_account.usage_updated_at_ms;

    // Phase 2: 24/7 Continuous Multipart + Flat/Nested Writes Across 4 Consecutive Cycles
    // with zero idle pause: Cycles 2 & 3 mutate a subset of sets; Cycles 4 & 5 mutate all sets.
    let subset_a: Vec<usize> = vec![0];
    let subset_b: Vec<usize> = (0..(num_sets / 2).max(1)).collect();
    let all_sets: Vec<usize> = (0..num_sets).collect();
    let cycle_schedules: [(u64, &[usize]); 4] = [
        (2, &subset_a),
        (3, &subset_b),
        (4, &all_sets),
        (5, &all_sets),
    ];

    let mut phase2_post_eof_downgrade_ok = true;
    let mut phase2_multisource_monotonic_ok = true;
    let mut phase2_carried_baseline_preserved = true;
    let mut prev_obs_objects = base_objects;
    let mut prev_obs_bytes = base_bytes;

    for &(cycle, mutated_sets) in &cycle_schedules {
        // Zero idle pause; continuous foreground activity over 7+ hours per cycle (~28h total).
        cluster.clock.advance(Duration::from_secs(7 * 3600));
        let outcomes = cluster
            .run_scanner_cycle(mode, bucket, epoch, cycle, mutated_sets, cycle * 10, &rng)
            .await;
        ops += (mutated_sets.len() as u64) * 3 + num_sets as u64;

        let (live_objects, live_bytes) = cluster.measure_cluster_ground_truth(bucket).await;

        for outcome in &outcomes {
            if mutated_sets.contains(&outcome.set_idx) {
                let pc = cluster
                    .usage_state
                    .partial_caches
                    .get(bucket)
                    .and_then(|m| m.get(&outcome.set_idx));
                let has_progress = cluster
                    .scanner_disk
                    .read_file(USAGE_PROGRESS_PATH)
                    .await
                    .is_ok();
                let downgrade_ok = !outcome.scan_failed
                    && !outcome.snapshot_complete
                    && outcome.started_plan != outcome.requested_plan
                    && outcome.abandoned_folders_heal_skipped
                    && pc.is_some_and(|e| {
                        !e.snapshot_complete
                            && e.started_plan != e.requested_plan
                            && e.abandoned_folders_heal_skipped
                            && e.live_directory_mutated
                    })
                    && has_progress;
                if !downgrade_ok {
                    phase2_post_eof_downgrade_ok = false;
                }
            }
        }

        let debt = cluster
            .usage_state
            .bucket_failure_debt
            .get(bucket)
            .copied()
            .unwrap_or(0);
        if debt != 0 {
            phase2_post_eof_downgrade_ok = false;
        }

        let acc = cluster.query_accountinfo_snapshot(bucket, mode);
        let du = cluster.query_datausageinfo_snapshot(bucket, mode);

        let carried_preserved = acc.usage_value_state == "carried"
            && !acc.initial_scan
            && acc.objects == base_objects
            && acc.size == base_bytes
            && acc.usage_updated_at_ms == baseline_updated_at_ms
            && du.usage_value_state == "carried"
            && du.objects == base_objects
            && du.size == base_bytes
            && du.usage_updated_at_ms == baseline_updated_at_ms;
        if !carried_preserved {
            phase2_carried_baseline_preserved = false;
        }

        let obs_ok = du.observed_buckets.get(bucket).is_some_and(|obs| {
            obs.objects == live_objects
                && obs.bytes == live_bytes
                && obs.objects > prev_obs_objects
                && obs.bytes > prev_obs_bytes
                && obs.sources_observed == num_sets
                && obs.sources_total == num_sets
                && !obs.partial
                && obs.converged
        });
        let prog_ok = acc.scan_progress.as_ref().is_some_and(|sp| {
            sp.stage == ScanProgressStage::Completed
                && sp.objects == live_objects
                && sp.size == live_bytes
                && sp.objects > prev_obs_objects
                && sp.size > prev_obs_bytes
                && sp.sources_observed == num_sets
                && sp.sources_total == num_sets
                && !sp.partial
                && sp.converged
        });
        if !obs_ok || !prog_ok {
            phase2_multisource_monotonic_ok = false;
        }
        prev_obs_objects = live_objects;
        prev_obs_bytes = live_bytes;
    }

    // Sub-check in Phase 2: Mid-listing compacted-child Interrupted isolates cleanly into
    // PartialCache (coverage_gap = true) with bucket_failure_debt == 0, never hard scan_failed.
    let compacted_outcome = cluster
        .run_compacted_child_isolation_check(mode, bucket, 0, epoch, 5)
        .await;
    ops += 1;
    let debt_after_compacted = cluster
        .usage_state
        .bucket_failure_debt
        .get(bucket)
        .copied()
        .unwrap_or(0);
    let phase2_compacted_child_isolated_ok = !compacted_outcome.scan_failed
        && !compacted_outcome.snapshot_complete
        && compacted_outcome.coverage_gap
        && debt_after_compacted == 0
        && cluster
            .usage_state
            .partial_caches
            .get(bucket)
            .and_then(|m| m.get(&0))
            .is_some_and(|pc| pc.coverage_gap && !pc.snapshot_complete);

    if !phase2_post_eof_downgrade_ok {
        violations.push((
            "post_eof_root_mutation_aborted_or_lost_observation",
            format!(
                "debt={debt_after_compacted}, partial_caches={:?}",
                cluster.usage_state.partial_caches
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
            "datausageinfo observed_buckets or accountinfo scan_progress failed to advance monotonically".to_string(),
        ));
    }

    // Phase 3: Quiescent Recertification + Node Restart Convergence.
    cluster.clock.advance(Duration::from_secs(3600));
    let p3_outcomes = cluster
        .run_scanner_cycle(mode, bucket, epoch, 6, &[], 0, &rng)
        .await;
    ops += num_sets as u64;

    let (final_live_objects, final_live_bytes) = cluster.measure_cluster_ground_truth(bucket).await;
    let p3_acc = cluster.query_accountinfo_snapshot(bucket, mode);
    let p3_du = cluster.query_datausageinfo_snapshot(bucket, mode);

    let phase3_quiescent_recertified_ok = p3_outcomes
        .iter()
        .all(|o| !o.live_directory_mutated && o.snapshot_complete && !o.scan_failed)
        && cluster.usage_state.scan_bucket_observations.is_empty()
        && p3_acc.usage_value_state == "certified"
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
                "live=({final_live_objects}, {final_live_bytes}), acc={p3_acc:?}, du={p3_du:?}"
            ),
        ));
    }

    // Simulate node restart across all sets and re-verify exact SimCluster totals & Certified state.
    cluster.restart_nodes().await;
    let (post_restart_objects, post_restart_bytes) =
        cluster.measure_cluster_ground_truth(bucket).await;
    let restart_acc = cluster.query_accountinfo_snapshot(bucket, mode);
    let restart_du = cluster.query_datausageinfo_snapshot(bucket, mode);
    ops += 1;

    let phase3_restart_certified_ok = post_restart_objects == final_live_objects
        && post_restart_bytes == final_live_bytes
        && restart_acc.usage_value_state == "certified"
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
/// Multi-set continuous writes across consecutive scanner cycles must downgrade
/// post-EOF `verify_current()` `Interrupted` into uncertified full-tree
/// observations without failure debt while advancing `datausageinfo?view=snapshot`
/// and `accountinfo?view=snapshot` monotonically until quiescent recertification.
pub(crate) async fn run_scanner_continuous_write_observation_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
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

    let abort_detected = !mutant_abort.phase2_post_eof_downgrade_ok
        && !mutant_abort.phase2_compacted_child_isolated_ok
        && !mutant_abort.phase2_multisource_monotonic_ok
        && !mutant_abort.violations.is_empty();
    let drop_detected = !mutant_drop.phase2_multisource_monotonic_ok
        && mutant_drop.phase2_post_eof_downgrade_ok
        && !mutant_drop.violations.is_empty();
    let premature_cert_detected =
        !mutant_certify.phase2_carried_baseline_preserved && !mutant_certify.violations.is_empty();
    let mutants_detected = abort_detected && drop_detected && premature_cert_detected;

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
        "scanner_continuous_write.phase2_compacted_child_isolates_without_failure_debt",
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
                "mutant checks insensitive: abort={abort_detected}, drop={drop_detected}, premature_cert={premature_cert_detected}"
            ),
        );
    }

    trace.push(format!(
        "scanner_continuous_write:topology={}:drives={}:fp={}:p1={}:p2_downgrade={}:p2_compacted={}:p2_mono={}:p3_cert={}:p3_restart={}:mutants={mutants_detected}",
        topology.name,
        topology.total_drives,
        fixed.durable_fingerprint,
        fixed.phase1_certified_ok,
        fixed.phase2_post_eof_downgrade_ok,
        fixed.phase2_compacted_child_isolated_ok,
        fixed.phase2_multisource_monotonic_ok,
        fixed.phase3_quiescent_recertified_ok,
        fixed.phase3_restart_certified_ok
    ));

    fixed.ops + mutant_abort.ops + mutant_drop.ops + mutant_certify.ops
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
        assert!(res.phase2_compacted_child_isolated_ok);
        assert!(res.phase2_multisource_monotonic_ok);
        assert!(res.phase2_carried_baseline_preserved);
        assert!(res.phase3_quiescent_recertified_ok);
        assert!(res.phase3_restart_certified_ok);
    }

    #[tokio::test]
    async fn matches_snapshot_enforces_all_active_sets_and_newer_epoch_cycle() {
        let cert = CertifiedBucketUsage {
            objects: 10,
            bytes: 1024,
            cert_epoch: 1,
            cert_cycle: 2,
            usage_updated_at_ms: 1000,
        };
        let active_sets = [0usize, 1, 2, 3];

        // 1. Missing one active non-tombstone set (e.g. 3 of 4) fails closed.
        let mut sources = BTreeMap::new();
        for set_idx in 0..3 {
            sources.insert(
                set_idx,
                DataUsageBucketObservationSource {
                    set_idx,
                    epoch: 1,
                    cycle: 3,
                    objects: 5,
                    bytes: 500,
                    visible_current: true,
                    coverage_gap: false,
                    uncertified: true,
                },
            );
        }
        assert!(matches_snapshot(&active_sets, Some(&cert), &sources).is_none());

        // 2. Excluding tombstoned set 3 makes active_sets=[0,1,2] succeed.
        assert!(matches_snapshot(&[0, 1, 2], Some(&cert), &sources).is_some());

        // 3. All 4 active sets present but newest_source <= (cert_epoch, cert_cycle) fails closed.
        sources.insert(
            3,
            DataUsageBucketObservationSource {
                set_idx: 3,
                epoch: 1,
                cycle: 3,
                objects: 5,
                bytes: 500,
                visible_current: true,
                coverage_gap: false,
                uncertified: false,
            },
        );
        let stale_cert = CertifiedBucketUsage {
            cert_epoch: 1,
            cert_cycle: 3,
            ..cert.clone()
        };
        assert!(matches_snapshot(&active_sets, Some(&stale_cert), &sources).is_none());

        // 4. Strictly newer source succeeds.
        let obs = matches_snapshot(&active_sets, Some(&cert), &sources)
            .expect("all active sets strictly newer than cert must match");
        assert_eq!(obs.objects, 20);
        assert_eq!(obs.bytes, 2000);
        assert_eq!(obs.sources_observed, 4);
        assert_eq!(obs.sources_total, 4);
        assert!(!obs.partial);
        assert!(obs.converged);
    }

    #[tokio::test]
    async fn negative_mutant_controls_are_rejected() {
        let abort_res = execute_issue_10641_run(
            TopologyKind::ThreeByTwo.spec(),
            10_641,
            4,
            ExecutionMode::MutantAbortOnRootDirStampChange,
        )
        .await;
        assert!(!abort_res.phase2_post_eof_downgrade_ok);
        assert!(!abort_res.phase2_compacted_child_isolated_ok);
        assert!(!abort_res.phase2_multisource_monotonic_ok);

        let drop_res = execute_issue_10641_run(
            TopologyKind::ThreeByTwo.spec(),
            10_641,
            4,
            ExecutionMode::MutantDropCarriedSnapshotEstimate,
        )
        .await;
        assert!(drop_res.phase2_post_eof_downgrade_ok);
        assert!(!drop_res.phase2_multisource_monotonic_ok);

        let cert_res = execute_issue_10641_run(
            TopologyKind::ThreeByTwo.spec(),
            10_641,
            4,
            ExecutionMode::MutantCertifyMutatedSweep,
        )
        .await;
        assert!(!cert_res.phase2_carried_baseline_preserved);
    }
}
