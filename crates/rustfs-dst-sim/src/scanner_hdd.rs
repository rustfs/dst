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

//! Deterministic Simulation Testing (DST) scenarios for RustFS GitHub Issue #10746
//! ("Scanner fails to complete on Docker running on traditional HDD"):
//!
//! 1. [`run_scanner_paged_cache_slow_hdd_backup_scenario`] (`scanner-paged-cache-slow-hdd-backup`):
//!    Models paged `.usage-cache.bin` + `.usage-cache.bin.bkp` checkpoints under slow
//!    rotational HDD latency (`DiskPerfConfig::hdd_default()`) and gray-failure disk
//!    slowdown, verifying delta-only `.bkp` convergence (avoiding the `O(total_pages)`
//!    random-read timeout loop), intact recovery across primary loss and crash/reboot,
//!    and unstarved foreground S3 `PUT`/`GET` tail latency.
//! 2. [`run_scanner_orphan_payload_missing_xlmeta_scenario`] (`scanner-orphan-payload-missing-xlmeta`):
//!    Models `1x1` single-disk and multi-drive erasure topologies with a wide multi-prefix
//!    namespace containing unhealable orphan UUID `part.1` residue lacking `xl.meta` on
//!    all replicas alongside single-drive repairable missing `xl.meta`, asserting clean
//!    usage certification with zero stuck `bucket_failure_debt` while repairable
//!    single-drive missing `xl.meta` still triggers heal.

use crate::ecstore::{ClusterSimConfig, PutConditions, SimCluster, fsync_dir_chain};
use crate::erasure::sha256_hex;
use crate::oracle::ConsistencyOracle;
use crate::scanner::{legacy_bucket_usage_cache_bkp_path, legacy_bucket_usage_cache_path};
use crate::scanner_engine::{
    SimDiskIoBudget, SimPacingController, SimScannerSpeed, SimWorkloadAdmission,
};
use crate::scanner_perf::percentile_u64;
use crate::topology::{TopologyKind, TopologySpec};
use bytes::Bytes;
use rustfs_dst_faults::probe::ProbeRegistry;
use rustfs_dst_runtime::clock::{Clock, SimClock};
use rustfs_dst_runtime::disk::{
    DiskIo, DiskMediaClass, DiskPerfConfig, IoClass, SimDiskIo, with_io_class,
};
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const TOTAL_CACHE_PAGES: usize = 128;
const CACHE_PAGE_SIZE: usize = 512;
const CHECKPOINT_DEADLINE_MS: u64 = 12_000;
const LAG_DRIVE_GRAY_SLOWDOWN: u32 = 4;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PagedUsageCacheManifest {
    generation: u64,
    total_pages: usize,
    dirty_pages_flushed: Vec<usize>,
    page_sha256s: Vec<String>,
}

fn cache_page_name(page_idx: usize) -> String {
    format!("page-{page_idx:04}")
}

fn make_cache_page_bytes(rng: &SimRng, page_idx: usize, generation: u64) -> Vec<u8> {
    let mut buf = vec![0u8; CACHE_PAGE_SIZE];
    rng.fill_bytes(&mut buf);
    let header = format!("p={page_idx:04}:g={generation:04}:");
    let hdr_bytes = header.as_bytes();
    let copy_len = hdr_bytes.len().min(buf.len());
    buf[..copy_len].copy_from_slice(&hdr_bytes[..copy_len]);
    buf
}

fn make_object_payload(rng: &SimRng, size: usize) -> Vec<u8> {
    let mut buf = vec![0u8; size];
    rng.fill_bytes(&mut buf);
    buf
}

async fn atomic_write_and_fsync(
    disk: &SimDiskIo,
    dir: &str,
    tmp_name: &str,
    final_name: &str,
    data: &[u8],
) -> Result<(), String> {
    let tmp_path = format!("{dir}/{tmp_name}");
    let dst_path = format!("{dir}/{final_name}");
    disk.write_file(&tmp_path, Bytes::copy_from_slice(data))
        .await
        .map_err(|e| format!("write_file({tmp_path}): {e}"))?;
    disk.fsync_file(&tmp_path)
        .await
        .map_err(|e| format!("fsync_file({tmp_path}): {e}"))?;
    disk.rename(&tmp_path, &dst_path)
        .await
        .map_err(|e| format!("rename({tmp_path} -> {dst_path}): {e}"))?;
    disk.fsync_dir(dir)
        .await
        .map_err(|e| format!("fsync_dir({dir}): {e}"))?;
    Ok(())
}

async fn seed_paged_cache_pair(
    disk: &SimDiskIo,
    primary_dir: &str,
    bkp_dir: &str,
    pages: &[Vec<u8>],
    generation: u64,
) -> Result<(), String> {
    let manifest = PagedUsageCacheManifest {
        generation,
        total_pages: pages.len(),
        dirty_pages_flushed: (0..pages.len()).collect(),
        page_sha256s: pages.iter().map(|p| sha256_hex(p)).collect(),
    };
    let manifest_bytes = serde_json::to_vec(&manifest).expect("serialize initial manifest");
    for dir in [primary_dir, bkp_dir] {
        disk.create_dir_all(dir)
            .await
            .map_err(|e| format!("create_dir_all({dir}): {e}"))?;
        for (idx, page) in pages.iter().enumerate() {
            let name = cache_page_name(idx);
            let path = format!("{dir}/{name}");
            disk.write_file(&path, Bytes::copy_from_slice(page))
                .await
                .map_err(|e| format!("seed write {path}: {e}"))?;
            disk.fsync_file(&path)
                .await
                .map_err(|e| format!("seed fsync {path}: {e}"))?;
        }
        atomic_write_and_fsync(disk, dir, "manifest.tmp", "manifest.json", &manifest_bytes).await?;
        fsync_dir_chain(disk, dir)
            .await
            .map_err(|e| format!("fsync_dir_chain({dir}): {e}"))?;
    }
    Ok(())
}

/// Negative control: legacy `O(total_pages)` backup rewrite reads every page from the
/// primary cache and rewrites/fsyncs every page into `.bkp` under slow HDD + gray slowdown.
async fn run_legacy_full_rewrite_bkp_timeout_check(
    topology_seed: u64,
) -> Result<(bool, usize, u64), String> {
    let clock = SimClock::new().with_auto_advance(false);
    let rng = SimRng::from_seed(topology_seed).fork("legacy-full-bkp");
    let mut perf = DiskPerfConfig::hdd_default();
    perf.gray_slowdown_factor = LAG_DRIVE_GRAY_SLOWDOWN;

    let disk = SimDiskIo::new_with_perf(
        "legacy-hdd-0",
        rng.fork("disk"),
        clock.clone(),
        perf.clone(),
    );
    disk.set_perf_config(None);

    let bucket = "paged-hdd";
    let primary_dir = legacy_bucket_usage_cache_path(bucket);
    let bkp_dir = legacy_bucket_usage_cache_bkp_path(bucket);
    let pages: Vec<Vec<u8>> = (0..TOTAL_CACHE_PAGES)
        .map(|i| make_cache_page_bytes(&rng, i, 1))
        .collect();
    seed_paged_cache_pair(&disk, &primary_dir, &bkp_dir, &pages, 1).await?;

    disk.set_perf_config(Some(perf));
    disk.reset_metrics();

    let budget = SimDiskIoBudget::new(
        clock.clone(),
        DiskMediaClass::Rotational,
        Some(20),
        Some(4 * 1024 * 1024),
    );
    let start_ms = clock.global_instant().as_millis();
    let deadline_ms = start_ms + CHECKPOINT_DEADLINE_MS;

    let disk_task = disk.clone();
    let clock_task = clock.clone();
    let primary_dir_owned = primary_dir.clone();
    let bkp_dir_owned = bkp_dir.clone();
    let legacy_handle = tokio::spawn(with_io_class(IoClass::ScannerUsage, async move {
        let mut page_reads = 0usize;
        let mut timed_out = false;
        for idx in 0..TOTAL_CACHE_PAGES {
            if clock_task.global_instant().as_millis() >= deadline_ms {
                timed_out = true;
                break;
            }
            let name = cache_page_name(idx);
            budget.admit(1, CACHE_PAGE_SIZE as u64).await;
            let data = disk_task
                .read_file(&format!("{primary_dir_owned}/{name}"))
                .await
                .map_err(|e| format!("legacy primary read: {e}"))?;
            page_reads += 1;
            budget.admit(2, data.len() as u64).await;
            atomic_write_and_fsync(
                &disk_task,
                &bkp_dir_owned,
                &format!("{name}.tmp"),
                &name,
                &data,
            )
            .await?;
        }
        Ok::<(bool, usize), String>((timed_out, page_reads))
    }));

    let completed = clock
        .drive_until(Duration::from_secs(60), || legacy_handle.is_finished())
        .await;
    if !completed {
        return Err("legacy full-rewrite checkpoint driver stalled".to_string());
    }
    let (timed_out, page_reads) = legacy_handle
        .await
        .map_err(|e| format!("legacy task join error: {e}"))??;
    let elapsed_ms = clock.global_instant().as_millis().saturating_sub(start_ms);
    Ok((timed_out, page_reads, elapsed_ms))
}

#[derive(Clone, Debug)]
struct DeltaCheckpointMetrics {
    page_reads: usize,
    page_writes: usize,
    elapsed_ms: u64,
}

#[allow(clippy::too_many_arguments)]
async fn flush_delta_bkp_checkpoint(
    disk: &SimDiskIo,
    primary_dir: &str,
    bkp_dir: &str,
    pages: &mut [Vec<u8>],
    dirty_indices: &[usize],
    generation: u64,
    rng: &SimRng,
    pacing: &SimPacingController,
    clock: &SimClock,
    commit_primary: bool,
) -> Result<DeltaCheckpointMetrics, String> {
    let start_ms = clock.global_instant().as_millis();
    let mut dirty_set = BTreeSet::new();
    for &idx in dirty_indices {
        pages[idx] = make_cache_page_bytes(rng, idx, generation);
        dirty_set.insert(idx);
    }

    let mut page_writes = 0usize;
    for &idx in &dirty_set {
        let name = cache_page_name(idx);
        let step_start = clock.now_instant();
        pacing.admit_before_io(2, CACHE_PAGE_SIZE as u64).await;
        atomic_write_and_fsync(disk, bkp_dir, &format!("{name}.tmp"), &name, &pages[idx]).await?;
        let elapsed = clock.now_instant().saturating_duration_since(step_start);
        pacing.pace_op(elapsed, 2, CACHE_PAGE_SIZE as u64).await;
        page_writes += 1;
    }

    let manifest = PagedUsageCacheManifest {
        generation,
        total_pages: pages.len(),
        dirty_pages_flushed: dirty_set.iter().copied().collect(),
        page_sha256s: pages.iter().map(|p| sha256_hex(p)).collect(),
    };
    let manifest_bytes = serde_json::to_vec(&manifest).expect("serialize delta manifest");
    pacing.admit_before_io(2, manifest_bytes.len() as u64).await;
    atomic_write_and_fsync(
        disk,
        bkp_dir,
        "manifest.tmp",
        "manifest.json",
        &manifest_bytes,
    )
    .await?;

    if commit_primary {
        for &idx in &dirty_set {
            let name = cache_page_name(idx);
            pacing.admit_before_io(2, CACHE_PAGE_SIZE as u64).await;
            atomic_write_and_fsync(
                disk,
                primary_dir,
                &format!("{name}.tmp"),
                &name,
                &pages[idx],
            )
            .await?;
        }
        pacing.admit_before_io(2, manifest_bytes.len() as u64).await;
        atomic_write_and_fsync(
            disk,
            primary_dir,
            "manifest.tmp",
            "manifest.json",
            &manifest_bytes,
        )
        .await?;
    }

    let elapsed_ms = clock.global_instant().as_millis().saturating_sub(start_ms);
    Ok(DeltaCheckpointMetrics {
        page_reads: 0,
        page_writes,
        elapsed_ms,
    })
}

async fn recover_primary_cache_from_backup(
    disk: &SimDiskIo,
    primary_dir: &str,
    bkp_dir: &str,
) -> Result<(PagedUsageCacheManifest, Vec<Vec<u8>>), String> {
    let manifest_raw = disk
        .read_file(&format!("{bkp_dir}/manifest.json"))
        .await
        .map_err(|e| format!("read backup manifest: {e}"))?;
    let manifest: PagedUsageCacheManifest = serde_json::from_slice(&manifest_raw)
        .map_err(|e| format!("decode backup manifest: {e}"))?;

    if manifest.page_sha256s.len() != manifest.total_pages {
        return Err(format!(
            "backup manifest page_sha256s length {} != total_pages {}",
            manifest.page_sha256s.len(),
            manifest.total_pages
        ));
    }

    let mut restored_pages = Vec::with_capacity(manifest.total_pages);
    for (idx, expected_sha) in manifest.page_sha256s.iter().enumerate() {
        let name = cache_page_name(idx);
        let bytes = disk
            .read_file(&format!("{bkp_dir}/{name}"))
            .await
            .map_err(|e| format!("read backup page {idx}: {e}"))?;
        if sha256_hex(&bytes) != *expected_sha {
            return Err(format!("backup page {idx} checksum mismatch"));
        }
        atomic_write_and_fsync(disk, primary_dir, &format!("{name}.tmp"), &name, &bytes).await?;
        restored_pages.push(bytes.to_vec());
    }
    atomic_write_and_fsync(
        disk,
        primary_dir,
        "manifest.tmp",
        "manifest.json",
        &manifest_raw,
    )
    .await?;
    fsync_dir_chain(disk, primary_dir)
        .await
        .map_err(|e| format!("fsync_dir_chain({primary_dir}): {e}"))?;
    Ok((manifest, restored_pages))
}

struct HddCheckpointRunOutput {
    fg_p95_ns: u64,
    fg_p99_ns: u64,
    fg_ops: u64,
    delta_metrics: Option<DeltaCheckpointMetrics>,
    cluster: Arc<SimCluster>,
    fg_keys: Vec<(String, String)>,
    cache_pages: Vec<Vec<u8>>,
    slow_node: String,
}

async fn execute_hdd_fg_and_delta_checkpoint(
    topology: TopologySpec,
    seed: u64,
    enable_delta_checkpoint: bool,
) -> Result<HddCheckpointRunOutput, String> {
    let clock = SimClock::new().with_auto_advance(false);
    let rng = SimRng::from_seed(seed).fork(if enable_delta_checkpoint {
        "hdd-delta-active"
    } else {
        "hdd-fg-baseline"
    });
    let mut perf = DiskPerfConfig::hdd_default();
    perf.fg_priority_queue = true;

    let cluster = Arc::new(SimCluster::new_with_shared_clock(
        topology,
        seed.wrapping_add(101),
        clock.clone(),
        ClusterSimConfig {
            auto_advance_clock: false,
            disk_perf: Some(perf.clone()),
            buggify_prob: 0.0,
        },
    ));

    let nodes = cluster.topology.node_ids();
    let slow_node = nodes[nodes.len() - 1].clone();
    let fg_node = nodes[0].clone();

    for env in cluster.nodes.values() {
        for disk in &env.disks {
            disk.set_perf_config(None);
        }
    }

    let fg_bucket = "paged-hdd";
    let mut fg_keys = Vec::new();
    for i in 0..4usize {
        let key = format!("fg-seed-{i}");
        let payload = make_object_payload(&rng, 2048 + i * 256);
        let sha = sha256_hex(&payload);
        cluster
            .put_object(
                &fg_node,
                fg_bucket,
                &key,
                &payload,
                PutConditions::default(),
            )
            .await
            .map_err(|e| format!("seed fg object {key}: {e}"))?;
        fg_keys.push((key, sha));
    }

    let mut pages: Vec<Vec<u8>> = (0..TOTAL_CACHE_PAGES)
        .map(|i| make_cache_page_bytes(&rng, i, 1))
        .collect();
    let primary_dir = legacy_bucket_usage_cache_path(fg_bucket);
    let bkp_dir = legacy_bucket_usage_cache_bkp_path(fg_bucket);
    let ckpt_disk = cluster.nodes[&slow_node].disks[0].clone();
    seed_paged_cache_pair(&ckpt_disk, &primary_dir, &bkp_dir, &pages, 1).await?;

    for env in cluster.nodes.values() {
        for disk in &env.disks {
            disk.set_perf_config(Some(perf.clone()));
            disk.reset_metrics();
        }
    }
    ckpt_disk.set_gray_slowdown(LAG_DRIVE_GRAY_SLOWDOWN);

    let admission = SimWorkloadAdmission::default();
    let budget = SimDiskIoBudget::new(
        clock.clone(),
        DiskMediaClass::Rotational,
        Some(20),
        Some(4 * 1024 * 1024),
    );
    let pacing = SimPacingController::new(
        clock.clone(),
        SimScannerSpeed::Default,
        true,
        Some(budget),
        admission.clone(),
    );

    let fg_latencies = Arc::new(Mutex::new(Vec::<u64>::new()));
    let fg_done = Arc::new(AtomicBool::new(false));

    let fg_cluster = Arc::clone(&cluster);
    let fg_clock = clock.clone();
    let fg_rng = rng.fork("fg-traffic");
    let fg_adm = admission.clone();
    let fg_lat_out = Arc::clone(&fg_latencies);
    let fg_done_guard_flag = Arc::clone(&fg_done);
    let fg_keys_read = fg_keys.clone();
    let fg_node_task = fg_node.clone();

    let fg_task = tokio::spawn(async move {
        struct Done(Arc<AtomicBool>);
        impl Drop for Done {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let _done = Done(fg_done_guard_flag);
        let mut ops = 0u64;
        for step in 0..24usize {
            fg_clock.sleep(Duration::from_millis(25)).await;
            let t0 = fg_clock.global_instant();
            if step % 2 == 0 {
                let _g = fg_adm.enter_fg_read();
                let (ref k, ref expected_sha) = fg_keys_read[step % fg_keys_read.len()];
                let got = with_io_class(
                    IoClass::ForegroundRead,
                    fg_cluster.get_object(&fg_node_task, fg_bucket, k),
                )
                .await
                .map_err(|e| format!("fg get {k}: {e}"))?;
                if &got.payload_sha256 != expected_sha {
                    return Err(format!("fg get sha mismatch for {k}"));
                }
            } else {
                let _g = fg_adm.enter_fg_write();
                let payload = make_object_payload(&fg_rng, 2048);
                let wkey = format!("fg-live-{}", step % 4);
                with_io_class(
                    IoClass::ForegroundWrite,
                    fg_cluster.put_object(
                        &fg_node_task,
                        fg_bucket,
                        &wkey,
                        &payload,
                        PutConditions::default(),
                    ),
                )
                .await
                .map_err(|e| format!("fg put {wkey}: {e}"))?;
            }
            let elapsed_ns = fg_clock
                .global_instant()
                .saturating_duration_since(t0)
                .as_nanos() as u64;
            fg_lat_out.lock().expect("fg lat").push(elapsed_ns);
            ops += 1;
        }
        Ok::<u64, String>(ops)
    });

    let bg_task = if enable_delta_checkpoint {
        let bg_disk = ckpt_disk.clone();
        let bg_rng = rng.fork("delta-ckpt");
        let bg_pacing = pacing.clone();
        let bg_clock = clock.clone();
        let primary_owned = primary_dir.clone();
        let bkp_owned = bkp_dir.clone();
        let mut bg_pages = pages.clone();
        Some(tokio::spawn(with_io_class(
            IoClass::ScannerUsage,
            async move {
                let dirty_round_1 = [3usize, 41, 77, 119];
                let metrics = flush_delta_bkp_checkpoint(
                    &bg_disk,
                    &primary_owned,
                    &bkp_owned,
                    &mut bg_pages,
                    &dirty_round_1,
                    2,
                    &bg_rng,
                    &bg_pacing,
                    &bg_clock,
                    true,
                )
                .await?;
                Ok::<(DeltaCheckpointMetrics, Vec<Vec<u8>>), String>((metrics, bg_pages))
            },
        )))
    } else {
        None
    };

    let finished = clock
        .drive_until(Duration::from_secs(120), || {
            fg_task.is_finished() && bg_task.as_ref().is_none_or(|t| t.is_finished())
        })
        .await;
    if !finished {
        return Err(format!(
            "hdd checkpoint run did not converge within 120s (fg={}, bg={})",
            fg_task.is_finished(),
            bg_task.as_ref().is_none_or(|t| t.is_finished())
        ));
    }

    let fg_ops = fg_task
        .await
        .map_err(|e| format!("fg task join error: {e}"))??;
    let delta_metrics = if let Some(handle) = bg_task {
        let (m, updated_pages) = handle
            .await
            .map_err(|e| format!("bg task join error: {e}"))??;
        pages = updated_pages;
        Some(m)
    } else {
        None
    };

    let lats = fg_latencies.lock().expect("fg lat").clone();
    Ok(HddCheckpointRunOutput {
        fg_p95_ns: percentile_u64(&lats, 0.95),
        fg_p99_ns: percentile_u64(&lats, 0.99),
        fg_ops,
        delta_metrics,
        cluster,
        fg_keys,
        cache_pages: pages,
        slow_node,
    })
}

/// Entrypoint for `ScenarioKind::ScannerPagedCacheSlowHddBackup` (`rustfs/rustfs#10746`).
pub async fn run_scanner_paged_cache_slow_hdd_backup_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let mut ops = 0u64;

    // 1. Negative control: legacy O(total_pages) full backup rewrite times out on slow HDD.
    let (legacy_timed_out, legacy_reads, legacy_ms) =
        match run_legacy_full_rewrite_bkp_timeout_check(seed).await {
            Ok(v) => v,
            Err(err) => {
                oracle.record_violation("scanner_10746_legacy_bkp_control", "hdd", err);
                return ops;
            }
        };
    let legacy_timeout_ok =
        legacy_timed_out && legacy_reads > 4 && legacy_reads < TOTAL_CACHE_PAGES;
    probes.always(
        "scanner_10746.legacy_full_bkp_hits_hdd_timeout",
        legacy_timeout_ok,
        json!({
            "timed_out": legacy_timed_out,
            "page_reads": legacy_reads,
            "total_pages": TOTAL_CACHE_PAGES,
            "elapsed_ms": legacy_ms,
        }),
    );
    if !legacy_timeout_ok {
        oracle.record_violation(
            "scanner_10746_legacy_timeout_expected",
            "hdd",
            format!("legacy full rewrite did not reproduce timeout: timed_out={legacy_timed_out}, reads={legacy_reads}"),
        );
    }
    ops += legacy_reads as u64;

    // 2. Concurrent baseline vs delta-only .bkp checkpointing under HDD + gray slowdown.
    let baseline = match execute_hdd_fg_and_delta_checkpoint(topology, seed, false).await {
        Ok(v) => v,
        Err(err) => {
            oracle.record_violation("scanner_10746_hdd_baseline", "fg", err);
            return ops;
        }
    };
    let concurrent = match execute_hdd_fg_and_delta_checkpoint(topology, seed, true).await {
        Ok(v) => v,
        Err(err) => {
            oracle.record_violation("scanner_10746_hdd_delta", "checkpoint", err);
            return ops;
        }
    };
    ops += baseline.fg_ops + concurrent.fg_ops;

    let delta_metrics = concurrent
        .delta_metrics
        .as_ref()
        .expect("delta metrics present when enabled");
    let delta_converged = delta_metrics.page_reads == 0
        && delta_metrics.page_writes == 4
        && delta_metrics.elapsed_ms <= CHECKPOINT_DEADLINE_MS;
    probes.always(
        "scanner_10746.delta_bkp_converges_without_full_page_reads",
        delta_converged,
        json!({
            "page_reads": delta_metrics.page_reads,
            "page_writes": delta_metrics.page_writes,
            "elapsed_ms": delta_metrics.elapsed_ms,
            "deadline_ms": CHECKPOINT_DEADLINE_MS,
        }),
    );
    if !delta_converged {
        oracle.record_violation(
            "scanner_10746_delta_convergence",
            "checkpoint",
            format!("delta-only .bkp failed convergence invariants: {delta_metrics:?}"),
        );
    }

    let p95_ratio = (concurrent.fg_p95_ns as f64) / (baseline.fg_p95_ns.max(1) as f64);
    let p99_ratio = (concurrent.fg_p99_ns as f64) / (baseline.fg_p99_ns.max(1) as f64);
    let fg_unstarved = p95_ratio <= 1.30 && p99_ratio <= 1.35;
    probes.always(
        "scanner_10746.fg_s3_put_get_unstarved_under_slow_hdd",
        fg_unstarved,
        json!({
            "baseline_p95_ns": baseline.fg_p95_ns,
            "concurrent_p95_ns": concurrent.fg_p95_ns,
            "p95_ratio": p95_ratio,
            "baseline_p99_ns": baseline.fg_p99_ns,
            "concurrent_p99_ns": concurrent.fg_p99_ns,
            "p99_ratio": p99_ratio,
        }),
    );
    if !fg_unstarved {
        oracle.record_violation(
            "scanner_10746_fg_starvation",
            "fg",
            format!("foreground S3 tail latency exceeded slow-HDD SLA: p95_ratio={p95_ratio:.3}, p99_ratio={p99_ratio:.3}"),
        );
    }

    // 3. Crash/reboot + primary loss recovery from durable `.usage-cache.bin.bkp`.
    for env in concurrent.cluster.nodes.values() {
        for disk in &env.disks {
            disk.set_perf_config(None);
        }
    }
    let ckpt_disk = concurrent.cluster.nodes[&concurrent.slow_node].disks[0].clone();
    let bucket = "paged-hdd";
    let primary_dir = legacy_bucket_usage_cache_path(bucket);
    let bkp_dir = legacy_bucket_usage_cache_bkp_path(bucket);

    let crash_rng = SimRng::from_seed(seed).fork("hdd-crash-delta");
    let crash_clock = SimClock::new().with_auto_advance(true);
    let crash_pacing = SimPacingController::new(
        crash_clock.clone(),
        SimScannerSpeed::Fastest,
        false,
        None,
        SimWorkloadAdmission::default(),
    );
    let mut expected_pages = concurrent.cache_pages.clone();
    let dirty_round_2 = [5usize, 52, 108];
    if let Err(err) = flush_delta_bkp_checkpoint(
        &ckpt_disk,
        &primary_dir,
        &bkp_dir,
        &mut expected_pages,
        &dirty_round_2,
        3,
        &crash_rng,
        &crash_pacing,
        &crash_clock,
        false,
    )
    .await
    {
        oracle.record_violation("scanner_10746_delta_round2", "bkp", err);
        return ops;
    }

    // Simulate torn un-fsynced primary write followed by power loss.
    let _ = ckpt_disk
        .write_file(
            &format!("{primary_dir}/manifest.json"),
            Bytes::from_static(b"{torn-primary-manifest"),
        )
        .await;
    let _ = ckpt_disk
        .remove_file(&format!("{primary_dir}/{}", cache_page_name(5)))
        .await;
    ckpt_disk.crash_and_reboot();

    // Also simulate complete primary loss followed by reboot before restoring from .bkp.
    let _ = ckpt_disk.remove_dir_all(&primary_dir).await;
    let _ = fsync_dir_chain(&ckpt_disk, ".rustfs.sys/buckets/paged-hdd").await;
    ckpt_disk.crash_and_reboot();
    let _ = ckpt_disk.create_dir_all(&primary_dir).await;

    let recovered = recover_primary_cache_from_backup(&ckpt_disk, &primary_dir, &bkp_dir).await;
    let mut recovery_exact = false;
    if let Ok((manifest, restored_pages)) = recovered {
        recovery_exact = manifest.generation == 3
            && manifest.total_pages == TOTAL_CACHE_PAGES
            && restored_pages == expected_pages;
    }

    let nodes = concurrent.cluster.topology.node_ids();
    let mut fg_survives_reboot = true;
    for (k, expected_sha) in &concurrent.fg_keys {
        match concurrent.cluster.get_object(&nodes[0], bucket, k).await {
            Ok(obj) if &obj.payload_sha256 == expected_sha => {}
            _ => fg_survives_reboot = false,
        }
        ops += 1;
    }

    let bkp_recovery_ok = recovery_exact && fg_survives_reboot;
    probes.always(
        "scanner_10746.bkp_recovers_intact_on_primary_loss_and_crash",
        bkp_recovery_ok,
        json!({
            "recovery_exact": recovery_exact,
            "fg_survives_reboot": fg_survives_reboot,
        }),
    );
    if !bkp_recovery_ok {
        oracle.record_violation(
            "scanner_10746_bkp_recovery",
            "primary_loss",
            format!("failed primary-loss/crash recovery from .bkp: recovery_exact={recovery_exact}, fg_survives_reboot={fg_survives_reboot}"),
        );
    }

    trace.push(format!(
        "10746_paged_hdd:legacy_to={legacy_timed_out}:legacy_reads={legacy_reads}:delta_writes={}:delta_ms={}:p99_ratio={p99_ratio:.3}:recovered={bkp_recovery_ok}",
        delta_metrics.page_writes, delta_metrics.elapsed_ms
    ));
    ops
}

// ---------------------------------------------------------------------------
// 2. Orphan UUID `part.1` Residue Lacking `xl.meta` vs Repairable Single-Drive
//    Missing `xl.meta` (`rustfs/rustfs#10746`)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DiskInventoryKind {
    CommittedMeta,
    PartWithoutMeta,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct DiscoveredNamespaceEntry {
    bucket: String,
    key: String,
    version_dirs_with_part: Vec<String>,
    has_any_xlmeta: bool,
}

fn discover_wide_namespace_entries(cluster: &SimCluster) -> Vec<DiscoveredNamespaceEntry> {
    let mut by_obj: BTreeMap<(String, String), (bool, BTreeSet<String>)> = BTreeMap::new();
    for env in cluster.nodes.values() {
        for disk in &env.disks {
            if disk.is_offline() {
                continue;
            }
            for path in disk.all_files() {
                if path.starts_with(".rustfs.sys/") {
                    continue;
                }
                if let Some(prefix) = path.strip_suffix("/xl.meta")
                    && let Some((bucket, key)) = prefix.split_once('/')
                    && !bucket.is_empty()
                    && !key.is_empty()
                {
                    let entry = by_obj
                        .entry((bucket.to_string(), key.to_string()))
                        .or_insert_with(|| (false, BTreeSet::new()));
                    entry.0 = true;
                } else if let Some(prefix) = path.strip_suffix("/part.1")
                    && let Some((obj_dir, ver_dir)) = prefix.rsplit_once('/')
                    && let Some((bucket, key)) = obj_dir.split_once('/')
                    && !bucket.is_empty()
                    && !key.is_empty()
                    && !ver_dir.is_empty()
                {
                    let entry = by_obj
                        .entry((bucket.to_string(), key.to_string()))
                        .or_insert_with(|| (false, BTreeSet::new()));
                    entry.1.insert(ver_dir.to_string());
                }
            }
        }
    }
    by_obj
        .into_iter()
        .map(
            |((bucket, key), (has_any_xlmeta, ver_dirs))| DiscoveredNamespaceEntry {
                bucket,
                key,
                version_dirs_with_part: ver_dirs.into_iter().collect(),
                has_any_xlmeta,
            },
        )
        .collect()
}

async fn plant_orphan_part1_all_drives(
    cluster: &SimCluster,
    bucket: &str,
    key: &str,
    orphan_uuid: &str,
    payload: &[u8],
) -> Result<(), String> {
    let ver_dir = format!("{bucket}/{key}/{orphan_uuid}");
    let part_path = format!("{ver_dir}/part.1");
    for env in cluster.nodes.values() {
        for disk in &env.disks {
            disk.create_dir_all(&ver_dir)
                .await
                .map_err(|e| format!("create orphan dir {ver_dir}: {e}"))?;
            disk.write_file(&part_path, Bytes::copy_from_slice(payload))
                .await
                .map_err(|e| format!("write orphan part {part_path}: {e}"))?;
            disk.fsync_file(&part_path)
                .await
                .map_err(|e| format!("fsync orphan part {part_path}: {e}"))?;
            fsync_dir_chain(disk, &ver_dir)
                .await
                .map_err(|e| format!("fsync orphan dir {ver_dir}: {e}"))?;
        }
    }
    Ok(())
}

async fn reclaim_unhealable_orphan_part1(
    cluster: &SimCluster,
    bucket: &str,
    key: &str,
    ver_dirs: &[String],
) -> Result<usize, String> {
    let obj_dir = format!("{bucket}/{key}");
    let mut reclaimed = 0usize;
    for env in cluster.nodes.values() {
        for disk in &env.disks {
            for ver_dir in ver_dirs {
                let target = format!("{obj_dir}/{ver_dir}");
                if disk.remove_dir_all(&target).await.is_ok() {
                    reclaimed += 1;
                }
            }
            let _ = fsync_dir_chain(disk, &obj_dir).await;
        }
    }
    Ok(reclaimed)
}

#[derive(Clone, Debug, Default)]
struct WideScanResult {
    certified: bool,
    live_objects: u64,
    logical_bytes: u64,
    bucket_failure_debt: u32,
    healed_drives_total: usize,
    reclaimed_orphan_dirs: usize,
}

async fn scan_wide_namespace_and_certify(
    cluster: &SimCluster,
    coord: &str,
    bucket: &str,
    treat_missing_xlmeta_orphan_as_debt: bool,
) -> Result<WideScanResult, String> {
    let entries = discover_wide_namespace_entries(cluster);
    let mut res = WideScanResult::default();

    for entry in entries {
        if entry.bucket != bucket {
            continue;
        }
        let kind = if entry.has_any_xlmeta {
            DiskInventoryKind::CommittedMeta
        } else {
            DiskInventoryKind::PartWithoutMeta
        };

        match cluster
            .inspect_object_state(coord, &entry.bucket, &entry.key)
            .await
        {
            Ok(Some(meta)) => {
                if !treat_missing_xlmeta_orphan_as_debt {
                    let healed = cluster
                        .scrub_and_heal_object(coord, &entry.bucket, &entry.key)
                        .await
                        .map_err(|e| {
                            format!("scrub_and_heal_object({}/{}): {e}", entry.bucket, entry.key)
                        })?;
                    res.healed_drives_total += healed;
                }
                if !meta.is_delete_marker {
                    res.live_objects += 1;
                    res.logical_bytes += meta.orig_len as u64;
                }
            }
            Ok(None) => {
                if kind == DiskInventoryKind::PartWithoutMeta && treat_missing_xlmeta_orphan_as_debt
                {
                    res.bucket_failure_debt += 1;
                    continue;
                }
                let _ = cluster
                    .scrub_and_heal_object(coord, &entry.bucket, &entry.key)
                    .await
                    .map_err(|e| format!("orphan scrub({}/{}): {e}", entry.bucket, entry.key))?;
                res.reclaimed_orphan_dirs += reclaim_unhealable_orphan_part1(
                    cluster,
                    &entry.bucket,
                    &entry.key,
                    &entry.version_dirs_with_part,
                )
                .await?;
            }
            Err(_) => {
                res.bucket_failure_debt += 1;
            }
        }
    }

    res.certified = res.bucket_failure_debt == 0;
    Ok(res)
}

async fn run_wide_orphan_subcase(
    topology: TopologySpec,
    seed: u64,
    label: &str,
) -> Result<(WideScanResult, WideScanResult, bool, u64), String> {
    let cluster = SimCluster::new_with_config(
        topology,
        seed,
        ClusterSimConfig {
            auto_advance_clock: true,
            disk_perf: None,
            buggify_prob: 0.0,
        },
    );
    let rng = SimRng::from_seed(seed).fork(&format!("orphan-{label}"));
    let nodes = cluster.topology.node_ids();
    let coord = &nodes[0];
    let bucket = "wide-ns";

    let mut expected_manifest: BTreeMap<String, (String, usize)> = BTreeMap::new();
    let mut ops = 0u64;

    // 1. Seed a wide multi-prefix namespace (6 top prefixes x 4 sub-keys = 24 objects).
    for p_idx in 0..6usize {
        for o_idx in 0..4usize {
            let key = format!("p{p_idx}/sub-{o_idx}/obj-{p_idx}-{o_idx}");
            let payload = make_object_payload(&rng, 768 + p_idx * 97 + o_idx * 31);
            let sha = sha256_hex(&payload);
            cluster
                .put_object(coord, bucket, &key, &payload, PutConditions::default())
                .await
                .map_err(|e| format!("put {key}: {e}"))?;
            expected_manifest.insert(key, (sha, payload.len()));
            ops += 1;
        }
    }

    // 2. Plant unhealable orphan UUID `part.1` residue lacking `xl.meta` on ALL replicas.
    for p_idx in 0..6usize {
        let orphan_key = format!("p{p_idx}/orphan-dir/orph-{p_idx}");
        let orphan_uuid = format!("00000000-0000-4000-8000-0000000000{p_idx:02}");
        plant_orphan_part1_all_drives(
            &cluster,
            bucket,
            &orphan_key,
            &orphan_uuid,
            b"uncommitted-orphan-part-1-residue",
        )
        .await?;
        ops += 1;
    }

    // 3. On multi-drive erasure sets, remove `xl.meta` on ONLY a single drive for two keys
    //    (leaving `part.1` intact on one and removing both on the other) to ensure
    //    repairable missing `xl.meta` still triggers heal.
    let repair_targets = [("p2/sub-1/obj-2-1", false), ("p4/sub-2/obj-4-2", true)];
    let target_node = nodes[nodes.len() - 1].clone();
    if topology.total_drives > 1 && topology.parity_shards >= 1 {
        let victim_disk = &cluster.nodes[&target_node].disks[0];
        for (target_key, also_remove_part) in repair_targets {
            let meta_path = format!("{bucket}/{target_key}/xl.meta");
            victim_disk
                .remove_file(&meta_path)
                .await
                .map_err(|e| format!("remove {meta_path}: {e}"))?;
            if also_remove_part {
                let head = cluster
                    .head_object(coord, bucket, target_key)
                    .await
                    .map_err(|e| format!("head {target_key}: {e}"))?;
                let part_path = format!("{bucket}/{target_key}/{}/part.1", head.version_id);
                victim_disk
                    .remove_file(&part_path)
                    .await
                    .map_err(|e| format!("remove {part_path}: {e}"))?;
            }
            fsync_dir_chain(victim_disk, &format!("{bucket}/{target_key}"))
                .await
                .map_err(|e| format!("fsync damaged dir {target_key}: {e}"))?;
        }
    }

    // 4. Negative control: buggy scanner increments bucket_failure_debt on orphan part.1.
    let legacy_scan = scan_wide_namespace_and_certify(&cluster, coord, bucket, true).await?;

    // 5. Fixed scanner: reclaims unhealable all-replica orphan part.1 with zero debt,
    //    heals single-drive repairable missing xl.meta, and certifies exact counts.
    let fixed_scan = scan_wide_namespace_and_certify(&cluster, coord, bucket, false).await?;

    // Crash/reboot every drive and re-verify healthy reads and zero leftover orphans.
    for env in cluster.nodes.values() {
        for disk in &env.disks {
            disk.crash_and_reboot();
        }
    }

    let expected_bytes: u64 = expected_manifest.values().map(|(_, len)| *len as u64).sum();
    let mut post_ok = fixed_scan.certified
        && fixed_scan.bucket_failure_debt == 0
        && fixed_scan.live_objects == expected_manifest.len() as u64
        && fixed_scan.logical_bytes == expected_bytes;

    for (k, (expected_sha, _)) in &expected_manifest {
        match cluster.get_object(coord, bucket, k).await {
            Ok(got) if &got.payload_sha256 == expected_sha => {}
            _ => post_ok = false,
        }
        ops += 1;
    }

    if topology.total_drives > 1 && topology.parity_shards >= 1 {
        let victim_disk = &cluster.nodes[&target_node].disks[0];
        for (target_key, _) in repair_targets {
            if victim_disk
                .read_durable_file_sync(&format!("{bucket}/{target_key}/xl.meta"))
                .is_none()
            {
                post_ok = false;
            }
        }
    }

    let leftover_orphans = discover_wide_namespace_entries(&cluster)
        .into_iter()
        .any(|e| !e.has_any_xlmeta);
    if leftover_orphans {
        post_ok = false;
    }

    Ok((legacy_scan, fixed_scan, post_ok, ops))
}

/// Entrypoint for `ScenarioKind::ScannerOrphanPayloadMissingXlmeta` (`rustfs/rustfs#10746`).
pub async fn run_scanner_orphan_payload_missing_xlmeta_scenario(
    topology: TopologySpec,
    seed: u64,
    probes: ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let mut total_ops = 0u64;

    // Always verify 1x1 single-disk wide namespace + unhealable orphan part.1.
    let single_topo = if topology.total_drives == 1 {
        topology
    } else {
        TopologyKind::OneByOne.spec()
    };
    let (legacy_1x1, fixed_1x1, post_1x1_ok, ops_1x1) =
        match run_wide_orphan_subcase(single_topo, seed ^ 0x1074_6001, "1x1").await {
            Ok(v) => v,
            Err(err) => {
                oracle.record_violation("scanner_10746_1x1_orphan", "1x1", err);
                return total_ops;
            }
        };
    total_ops += ops_1x1;

    let one_by_one_ok = !legacy_1x1.certified
        && legacy_1x1.bucket_failure_debt == 6
        && post_1x1_ok
        && fixed_1x1.reclaimed_orphan_dirs == 6;
    probes.always(
        "scanner_10746.1x1_orphan_part1_certifies_zero_debt",
        one_by_one_ok,
        json!({
            "legacy_debt": legacy_1x1.bucket_failure_debt,
            "fixed_debt": fixed_1x1.bucket_failure_debt,
            "live_objects": fixed_1x1.live_objects,
            "reclaimed_orphans": fixed_1x1.reclaimed_orphan_dirs,
            "post_reboot_ok": post_1x1_ok,
        }),
    );
    if !one_by_one_ok {
        oracle.record_violation(
            "scanner_10746_1x1_certification",
            "1x1",
            format!("1x1 orphan part.1 failed clean certification: legacy={legacy_1x1:?}, fixed={fixed_1x1:?}, post_ok={post_1x1_ok}"),
        );
    }

    // Always verify multi-drive erasure topology (uses passed topology when multi-drive,
    // or 3x2 fallback when invoked directly with 1x1).
    let multi_topo = if topology.total_drives > 1 && topology.parity_shards >= 1 {
        topology
    } else {
        TopologyKind::ThreeByTwo.spec()
    };
    let (legacy_ec, fixed_ec, post_ec_ok, ops_ec) =
        match run_wide_orphan_subcase(multi_topo, seed ^ 0x1074_6002, multi_topo.name).await {
            Ok(v) => v,
            Err(err) => {
                oracle.record_violation("scanner_10746_ec_orphan", multi_topo.name, err);
                return total_ops;
            }
        };
    total_ops += ops_ec;

    let multi_orphan_ok = !legacy_ec.certified
        && legacy_ec.bucket_failure_debt == 6
        && post_ec_ok
        && fixed_ec.reclaimed_orphan_dirs == 6 * multi_topo.total_drives;
    probes.always(
        "scanner_10746.multidrive_all_replica_orphan_part1_zero_debt",
        multi_orphan_ok,
        json!({
            "topology": multi_topo.name,
            "legacy_debt": legacy_ec.bucket_failure_debt,
            "fixed_debt": fixed_ec.bucket_failure_debt,
            "reclaimed_orphans": fixed_ec.reclaimed_orphan_dirs,
        }),
    );
    if !multi_orphan_ok {
        oracle.record_violation(
            "scanner_10746_multidrive_orphan",
            multi_topo.name,
            format!("multi-drive orphan part.1 failed zero-debt invariant: legacy={legacy_ec:?}, fixed={fixed_ec:?}, post_ok={post_ec_ok}"),
        );
    }

    let heal_triggered_ok = fixed_ec.healed_drives_total >= 2 && post_ec_ok;
    probes.always(
        "scanner_10746.single_drive_missing_xlmeta_triggers_heal",
        heal_triggered_ok,
        json!({
            "topology": multi_topo.name,
            "healed_drives_total": fixed_ec.healed_drives_total,
        }),
    );
    if !heal_triggered_ok {
        oracle.record_violation(
            "scanner_10746_single_drive_heal",
            multi_topo.name,
            format!(
                "single-drive missing xl.meta did not trigger repair: healed={}",
                fixed_ec.healed_drives_total
            ),
        );
    }

    let certified_counts_ok = fixed_1x1.certified
        && fixed_ec.certified
        && fixed_1x1.live_objects == 24
        && fixed_ec.live_objects == 24
        && fixed_1x1.logical_bytes == fixed_ec.logical_bytes;
    probes.always(
        "scanner_10746.wide_namespace_certified_exact_counts",
        certified_counts_ok,
        json!({
            "live_1x1": fixed_1x1.live_objects,
            "live_ec": fixed_ec.live_objects,
            "bytes": fixed_ec.logical_bytes,
        }),
    );
    if !certified_counts_ok {
        oracle.record_violation(
            "scanner_10746_wide_namespace_counts",
            "wide-ns",
            format!("certified counts diverged: 1x1={fixed_1x1:?}, ec={fixed_ec:?}"),
        );
    }

    trace.push(format!(
        "10746_orphan_xlmeta:1x1_objs={}:ec_topo={}:ec_objs={}:healed={}:reclaimed={}",
        fixed_1x1.live_objects,
        multi_topo.name,
        fixed_ec.live_objects,
        fixed_ec.healed_drives_total,
        fixed_ec.reclaimed_orphan_dirs
    ));
    total_ops
}
