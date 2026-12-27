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

//! Deterministic behavioral model for drive-scoped vs. peer-scoped RPC progress
//! and correlated timeout fast-fail (`rustfs/rustfs#9857`, `rustfs/rustfs#9862`,
//! `rustfs/backlog#3402`).
//!
//! Aligns with production `RemoteDisk` (`crates/ecstore/src/cluster/rpc/remote_disk.rs`)
//! and `DiskHealthTracker` (`crates/ecstore/src/disk/disk_store.rs`):
//! - 4-state `DriveHealth` (`Online`, `Suspect`, `Offline`, `Returning`) enforcing
//!   `DEFAULT_DRIVE_SUSPECT_FAILURE_THRESHOLD = 2` (`Suspect` stays routable on the
//!   first stalled timeout; the second consecutive stalled timeout transitions to
//!   `Offline`) and `DEFAULT_DRIVE_RETURNING_SUCCESS_THRESHOLD = 3` probation.
//! - `#9862` distinction between host-only / domain RPC progress (`HostReplyKind`:
//!   `FileNotFound`, `DiskFull`, `BootEpochChanged`), which advances `peer.progress`
//!   and clears correlated peer timeouts without promoting `Suspect` or `Returning`
//!   drives to `Online`, versus full I/O `DriveSuccess` and late pre-recovery timeout
//!   rejection.
//! - Virtual-clock (`SimClock`) enforcement of `HOST_TIMEOUT_CORRELATION_WINDOW` (15s),
//!   `HOST_TIMEOUT_DEGRADATION_TTL` (10s), and `HOST_TIMEOUT_REPROBE_INTERVAL` (2s).
//! - In-repo negative controls proving 1-strike host degradation, 1-strike drive
//!   faults, and drive-progress-only host timeout tracking violate quorum availability.
//! - Live `SimECStore` + `ConsistencyOracle` PUT/GET verification at quorum boundaries.

use crate::ecstore::{PutConditions, PutResult, SimCluster, StoreError};
use crate::oracle::ConsistencyOracle;
use crate::topology::{TopologyKind, TopologySpec};
use rustfs_dst_faults::probe::AssertionKind;
use rustfs_dst_runtime::clock::{Clock, SimClock, SimInstant};
use rustfs_dst_runtime::rng::RngSource;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

/// Production peer timeout correlation window (`remote_disk.rs:HOST_TIMEOUT_CORRELATION_WINDOW`).
pub const HOST_TIMEOUT_CORRELATION_WINDOW: Duration = Duration::from_secs(15);
/// Production host degradation fast-fail TTL (`remote_disk.rs:HOST_TIMEOUT_DEGRADATION_TTL`).
pub const HOST_TIMEOUT_DEGRADATION_TTL: Duration = Duration::from_secs(10);
/// Production periodic self-healing re-probe interval (`remote_disk.rs:HOST_TIMEOUT_REPROBE_INTERVAL`).
pub const HOST_TIMEOUT_REPROBE_INTERVAL: Duration = Duration::from_secs(2);
/// Distinct endpoints on a peer that must stall without host progress before fast-failing (`remote_disk.rs:HOST_TIMEOUT_MIN_DISTINCT_DISKS`).
pub const HOST_TIMEOUT_MIN_DISTINCT_DISKS: usize = 2;
/// Consecutive stalled timeouts required before `Online -> Suspect -> Offline` (`drive.rs:DEFAULT_DRIVE_SUSPECT_FAILURE_THRESHOLD`).
pub const DEFAULT_DRIVE_SUSPECT_FAILURE_THRESHOLD: u32 = 2;
/// Consecutive recovery probe successes required before `Offline -> Returning -> Online` (`drive.rs:DEFAULT_DRIVE_RETURNING_SUCCESS_THRESHOLD`).
pub const DEFAULT_DRIVE_RETURNING_SUCCESS_THRESHOLD: u32 = 3;
/// Probe interval while a drive is in the `Returning` probation path (`drive.rs:DEFAULT_DRIVE_RETURNING_PROBE_INTERVAL_SECS`).
pub const DEFAULT_DRIVE_RETURNING_PROBE_INTERVAL: Duration = Duration::from_secs(2);

/// Required `Always` invariant probes pre-registered and verified by `peer-health-progress`.
pub const PEER_HEALTH_ALWAYS_PROBES: [&str; 11] = [
    "peer_health.stale_timeouts_preserve_progress",
    "peer_health.write_at_quorum",
    "peer_health.write_below_quorum",
    "peer_health.four_state_drive_and_host_only_progress",
    "peer_health.distinct_stalls_in_one_generation",
    "peer_health.outage_respects_remaining_quorum",
    "peer_health.sim_clock_correlation_ttl_and_reprobe",
    "peer_health.probe_reopens_healthy_drive",
    "peer_health.negative_controls_violate_quorum_availability",
    "peer_health.seeded_schedule_invariants_hold",
    "peer_health.recovery_preserves_ack",
];

/// Required `Reachable` coverage probes registered in `ScenarioKind::STORAGE_COVERAGE`.
pub const PEER_HEALTH_REACHABLE_PROBES: [&str; 4] = [
    "peer_health.suspect_drive_routed_at_quorum",
    "peer_health.returning_probation_resisted_late_timeout",
    "peer_health.reprobe_window_admitted_single_probe",
    "peer_health.degradation_ttl_expired_cleanly",
];

/// 4-state drive health lifecycle matching `RuntimeDriveHealthState` in `disk_store.rs`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DriveHealth {
    #[default]
    Online,
    Suspect,
    Offline,
    Returning,
}

/// `#9862` non-`Ok(_)` RPC replies proving the remote peer's gRPC server answered cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostReplyKind {
    /// Definitive remote drive domain reply (e.g. `DiskError::FileNotFound`).
    /// Advances `peer.progress` and clears peer timeout correlation; advances
    /// `drive.progress` only when the drive is already `Online` (`record_domain_progress`),
    /// never promoting `Suspect`, `Offline`, or `Returning` drives to `Online`.
    FileNotFound,
    /// Host-level drive/capacity rejection (`DiskError::DiskFull`).
    /// Advances `peer.progress` and clears peer timeout correlation without advancing
    /// `drive.progress` or promoting `Suspect`/`Returning` drives.
    DiskFull,
    /// Authenticated peer `boot_epoch` rotation status (`RPC boot epoch changed`).
    /// Advances `peer.progress` and clears peer timeout correlation without marking an
    /// `Online` drive `Suspect` or promoting `Suspect`/`Returning` drives to `Online`.
    BootEpochChanged,
}

impl HostReplyKind {
    const ALL: [Self; 3] = [Self::FileNotFound, Self::DiskFull, Self::BootEpochChanged];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PeerHealthPolicy {
    suspect_failure_threshold: u32,
    returning_success_threshold: u32,
    min_distinct_disks: usize,
    correlation_window: Duration,
    degradation_ttl: Duration,
    reprobe_interval: Duration,
    /// Pre-`#9857` defect control: correlate host timeouts using `drive.progress`
    /// instead of `peer.progress`, ignoring sibling-drive and host-only RPC replies.
    correlate_host_by_drive_progress: bool,
}

impl PeerHealthPolicy {
    const PRODUCTION: Self = Self {
        suspect_failure_threshold: DEFAULT_DRIVE_SUSPECT_FAILURE_THRESHOLD,
        returning_success_threshold: DEFAULT_DRIVE_RETURNING_SUCCESS_THRESHOLD,
        min_distinct_disks: HOST_TIMEOUT_MIN_DISTINCT_DISKS,
        correlation_window: HOST_TIMEOUT_CORRELATION_WINDOW,
        degradation_ttl: HOST_TIMEOUT_DEGRADATION_TTL,
        reprobe_interval: HOST_TIMEOUT_REPROBE_INTERVAL,
        correlate_host_by_drive_progress: false,
    };
}

#[derive(Clone, Debug, Default)]
struct Drive {
    progress: u64,
    state: DriveHealth,
    /// Mirrors `DISK_HEALTH_FAULTY` vs `DISK_HEALTH_OK` in `DiskHealthTracker`:
    /// `Online` and `Suspect` keep `faulty_status = false` (routable);
    /// `Offline` sets `faulty_status = true` (unroutable);
    /// `Returning` preserves `faulty_status = true` during probation until
    /// `consecutive_successes >= returning_success_threshold` transitions to `Online`.
    faulty_status: bool,
    consecutive_failures: u32,
    consecutive_successes: u32,
}

impl Drive {
    fn is_faulty(&self) -> bool {
        self.faulty_status
    }

    fn mark_failure_unless_progressed(
        &mut self,
        completed_before: u64,
        policy: PeerHealthPolicy,
    ) -> bool {
        if self.progress != completed_before {
            return false;
        }
        match self.state {
            DriveHealth::Online => {
                self.consecutive_failures = 1;
                self.consecutive_successes = 0;
                if self.consecutive_failures >= policy.suspect_failure_threshold {
                    self.state = DriveHealth::Offline;
                    self.faulty_status = true;
                } else {
                    self.state = DriveHealth::Suspect;
                    self.faulty_status = false;
                }
            }
            DriveHealth::Suspect => {
                self.consecutive_failures += 1;
                if self.consecutive_failures >= policy.suspect_failure_threshold {
                    self.state = DriveHealth::Offline;
                    self.faulty_status = true;
                }
            }
            DriveHealth::Returning => {
                self.consecutive_failures = 0;
                self.consecutive_successes = 0;
                self.state = DriveHealth::Offline;
                self.faulty_status = true;
            }
            DriveHealth::Offline => {
                self.faulty_status = true;
            }
        }
        true
    }

    fn record_drive_success(&mut self, policy: PeerHealthPolicy) {
        match self.state {
            DriveHealth::Online => {}
            DriveHealth::Suspect => {
                self.state = DriveHealth::Online;
                self.faulty_status = false;
                self.consecutive_failures = 0;
                self.consecutive_successes = 0;
            }
            DriveHealth::Offline => {
                self.consecutive_successes = 1;
                if self.consecutive_successes >= policy.returning_success_threshold {
                    self.state = DriveHealth::Online;
                    self.faulty_status = false;
                    self.consecutive_failures = 0;
                    self.consecutive_successes = 0;
                } else {
                    self.state = DriveHealth::Returning;
                }
            }
            DriveHealth::Returning => {
                self.consecutive_successes += 1;
                if self.consecutive_successes >= policy.returning_success_threshold {
                    self.state = DriveHealth::Online;
                    self.faulty_status = false;
                    self.consecutive_failures = 0;
                    self.consecutive_successes = 0;
                }
            }
        }
        self.progress += 1;
    }

    fn record_quorum_or_restart_online(&mut self) {
        self.state = DriveHealth::Online;
        self.faulty_status = false;
        self.consecutive_failures = 0;
        self.consecutive_successes = 0;
        self.progress += 1;
    }

    fn record_host_reply(&mut self, kind: HostReplyKind) {
        if kind == HostReplyKind::FileNotFound && self.state == DriveHealth::Online {
            self.progress += 1;
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Dispatched {
    drive: usize,
    drive_progress: u64,
    peer_progress: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DispatchReject {
    FaultyDrive,
    HostDegradedFastFail,
}

#[derive(Clone, Debug)]
struct Peer {
    policy: PeerHealthPolicy,
    progress: u64,
    drives: Vec<Drive>,
    // Distinct endpoints that missed a deadline within `correlation_window` since last peer progress.
    timed_out: BTreeMap<usize, SimInstant>,
    degraded_until: Option<SimInstant>,
    last_probe_allowed: Option<SimInstant>,
}

impl Peer {
    fn new(width: usize, policy: PeerHealthPolicy) -> Self {
        Self {
            policy,
            progress: 0,
            drives: vec![Drive::default(); width],
            timed_out: BTreeMap::new(),
            degraded_until: None,
            last_probe_allowed: None,
        }
    }

    fn snapshot_dispatch(&self, drive: usize) -> Dispatched {
        Dispatched {
            drive,
            drive_progress: self.drives[drive].progress,
            peer_progress: self.progress,
        }
    }

    fn try_dispatch_foreground(
        &mut self,
        drive: usize,
        now: SimInstant,
    ) -> Result<Dispatched, DispatchReject> {
        if self.drives[drive].is_faulty() {
            return Err(DispatchReject::FaultyDrive);
        }
        if self.should_fast_fail_bypass(now) {
            return Err(DispatchReject::HostDegradedFastFail);
        }
        Ok(self.snapshot_dispatch(drive))
    }

    fn record_peer_reply(&mut self) {
        self.progress += 1;
        self.timed_out.clear();
        self.degraded_until = None;
        self.last_probe_allowed = None;
    }

    fn drive_success(&mut self, drive: usize) {
        self.drives[drive].record_drive_success(self.policy);
        self.record_peer_reply();
    }

    fn quorum_recovery_probe_success(&mut self, drive: usize) {
        self.drives[drive].record_quorum_or_restart_online();
        self.record_peer_reply();
    }

    fn host_reply(&mut self, drive: usize, kind: HostReplyKind) {
        self.drives[drive].record_host_reply(kind);
        self.record_peer_reply();
    }

    fn timeout(&mut self, request: Dispatched, now: SimInstant) {
        let drive_stalled = self.drives[request.drive]
            .mark_failure_unless_progressed(request.drive_progress, self.policy);
        let host_stalled = if self.policy.correlate_host_by_drive_progress {
            drive_stalled
        } else {
            self.progress == request.peer_progress
        };
        if host_stalled {
            let window = self.policy.correlation_window;
            self.timed_out
                .retain(|_, ts| now.saturating_duration_since(*ts) <= window);
            self.timed_out.insert(request.drive, now);
            if self.timed_out.len() >= self.policy.min_distinct_disks {
                self.degraded_until = Some(now.saturating_add(self.policy.degradation_ttl));
                self.last_probe_allowed.get_or_insert(now);
            }
        }
    }

    fn is_degraded_at(&self, now: SimInstant) -> bool {
        self.degraded_until.is_some_and(|until| now < until)
    }

    fn is_degraded(&mut self, now: SimInstant) -> bool {
        match self.degraded_until {
            Some(until) if now < until => true,
            Some(_) => {
                self.degraded_until = None;
                false
            }
            None => false,
        }
    }

    fn should_fast_fail_bypass(&mut self, now: SimInstant) -> bool {
        let Some(until) = self.degraded_until else {
            return false;
        };
        if now >= until {
            self.degraded_until = None;
            let window = self.policy.correlation_window;
            self.timed_out
                .retain(|_, ts| now.saturating_duration_since(*ts) <= window);
            return false;
        }
        if self
            .last_probe_allowed
            .is_none_or(|last| now.saturating_duration_since(last) >= self.policy.reprobe_interval)
        {
            self.last_probe_allowed = Some(now);
            return false;
        }
        true
    }

    fn routes(&self, drive: usize, now: SimInstant) -> bool {
        !self.is_degraded_at(now) && !self.drives[drive].is_faulty()
    }
}

fn shuffle_with_rng<T>(items: &mut [T], rng: &impl RngSource) {
    for i in (1..items.len()).rev() {
        let j = rng.gen_range_usize(i + 1);
        items.swap(i, j);
    }
}

fn drive_invariants_hold(drive: &Drive) -> bool {
    match drive.state {
        DriveHealth::Online => {
            !drive.is_faulty()
                && drive.consecutive_failures == 0
                && drive.consecutive_successes == 0
        }
        DriveHealth::Suspect => {
            !drive.is_faulty()
                && drive.consecutive_failures == 1
                && drive.consecutive_successes == 0
        }
        DriveHealth::Offline => {
            drive.is_faulty()
                && (drive.consecutive_failures >= DEFAULT_DRIVE_SUSPECT_FAILURE_THRESHOLD
                    || drive.consecutive_failures == 0)
                && drive.consecutive_successes == 0
        }
        DriveHealth::Returning => {
            drive.is_faulty()
                && (1..DEFAULT_DRIVE_RETURNING_SUCCESS_THRESHOLD)
                    .contains(&drive.consecutive_successes)
        }
    }
}

// SimECStore reads current metadata before staging a write. On layouts with
// equal read/write thresholds the metadata read is the first operation to fail.
fn put_matches_quorum(
    result: &Result<PutResult, StoreError>,
    online: usize,
    topo: TopologySpec,
) -> bool {
    if online < topo.read_quorum {
        matches!(result, Err(StoreError::ReadQuorumNotMet { healthy, required })
            if *healthy == online && *required == topo.read_quorum)
    } else if online < topo.write_quorum {
        matches!(result, Err(StoreError::WriteQuorumNotMet { acked, required })
            if *acked == online && *required == topo.write_quorum)
    } else {
        result.is_ok()
    }
}

fn evaluate_drive_progress_mutant_quorum(
    topo: TopologySpec,
    policy: PeerHealthPolicy,
    now: SimInstant,
) -> bool {
    let eval_topo = if topo.drives_per_node >= 3 {
        topo
    } else {
        TopologyKind::FourByFour.spec()
    };
    let width = eval_topo.drives_per_node;
    let mut peer = Peer::new(width, policy);
    // Queue slow writes on d0 and d1 across two rounds while sibling d2 completes RPCs.
    // Even after d0 and d1 transition Online -> Suspect -> Offline, healthy siblings
    // d2..width must stay routable so the cluster retains `write_quorum`.
    for round in 0..2 {
        let r0 = peer.snapshot_dispatch(0);
        let r1 = peer.snapshot_dispatch(1);
        if round == 0 {
            peer.drive_success(2);
        } else {
            peer.host_reply(2, HostReplyKind::FileNotFound);
        }
        peer.timeout(r0, now);
        peer.timeout(r1, now);
    }
    let target_routable = (0..width).filter(|&d| peer.routes(d, now)).count();
    let other_survivors = eval_topo.write_quorum - (width - 2);
    other_survivors + target_routable >= eval_topo.write_quorum
}

fn evaluate_one_strike_host_mutant_quorum(
    topo: TopologySpec,
    policy: PeerHealthPolicy,
    now: SimInstant,
) -> bool {
    let eval_topo = if topo.drives_per_node >= 2 {
        topo
    } else {
        TopologyKind::ThreeByTwo.spec()
    };
    let width = eval_topo.drives_per_node;
    let mut peer = Peer::new(width, policy);
    // Single disk d0 suffers two consecutive timeouts (`Online -> Suspect -> Offline`).
    // Healthy sibling drives 1..width on the same host must remain routable.
    let first_timeout = peer.snapshot_dispatch(0);
    peer.timeout(first_timeout, now);
    let second_timeout = peer.snapshot_dispatch(0);
    peer.timeout(second_timeout, now);
    let target_routable = (0..width).filter(|&d| peer.routes(d, now)).count();
    let other_survivors = eval_topo.write_quorum - (width - 1);
    other_survivors + target_routable >= eval_topo.write_quorum
}

fn exercise_clock_ttl_and_reprobe(
    peer: &mut Peer,
    first: usize,
    second: usize,
    clock: &SimClock,
    rng: &impl RngSource,
) -> bool {
    for d in 0..peer.drives.len() {
        peer.quorum_recovery_probe_success(d);
    }
    clock.advance(HOST_TIMEOUT_CORRELATION_WINDOW + Duration::from_secs(2));

    // Degrade peer via two distinct endpoints stalling within the 15s correlation window:
    // `first` stalls twice (`Offline`), `second` stalls once (`Suspect`, non-faulty) so
    // foreground dispatch on `second` directly exercises host-level fast-fail and 2s re-probe.
    let a1 = peer.snapshot_dispatch(first);
    let a2 = peer.snapshot_dispatch(first);
    let b1 = peer.snapshot_dispatch(second);
    let t0 = clock.now_instant();
    peer.timeout(a1, t0);
    peer.timeout(a2, t0);
    clock.advance(Duration::from_millis(
        200 + rng.gen_range_usize(1_500) as u64,
    ));
    let t_deg = clock.now_instant();
    peer.timeout(b1, t_deg);
    if !peer.is_degraded_at(t_deg) || peer.drives[second].state != DriveHealth::Suspect {
        return false;
    }

    // 1. Before `HOST_TIMEOUT_REPROBE_INTERVAL` (2s): sibling `second` fast-fails.
    let sub_reprobe_ms = 100 + rng.gen_range_usize(1_800) as u64;
    clock.advance(Duration::from_millis(sub_reprobe_ms));
    let before_reprobe = peer.try_dispatch_foreground(second, clock.now_instant())
        == Err(DispatchReject::HostDegradedFastFail);

    // 2. At `t_deg + 2s`: exactly ONE periodic self-healing re-probe is admitted;
    //    an immediate second concurrent request is still fast-failed.
    clock.advance(HOST_TIMEOUT_REPROBE_INTERVAL - Duration::from_millis(sub_reprobe_ms));
    let at_reprobe = clock.now_instant();
    let first_probe_admitted = peer.try_dispatch_foreground(second, at_reprobe).is_ok();
    let second_concurrent_blocked = peer.try_dispatch_foreground(second, at_reprobe)
        == Err(DispatchReject::HostDegradedFastFail);

    // 3. `HOST_TIMEOUT_DEGRADATION_TTL` (10s) boundary: still degraded at `t_deg + 9_999ms`,
    //    automatically cleared at `t_deg + 10_000ms` without an explicit recovery reply.
    let remaining_to_before_ttl = (HOST_TIMEOUT_DEGRADATION_TTL - Duration::from_millis(1))
        .saturating_sub(HOST_TIMEOUT_REPROBE_INTERVAL);
    clock.advance(remaining_to_before_ttl);
    let active_before_ttl = peer.is_degraded(clock.now_instant());
    clock.advance(Duration::from_millis(1));
    let after_ttl = clock.now_instant();
    let cleared_at_ttl =
        !peer.is_degraded(after_ttl) && peer.try_dispatch_foreground(second, after_ttl).is_ok();

    before_reprobe
        && first_probe_admitted
        && second_concurrent_blocked
        && active_before_ttl
        && cleared_at_ttl
}

pub(crate) async fn run(
    cluster: &SimCluster,
    oracle: &mut ConsistencyOracle,
    rng: &impl RngSource,
    trace: &mut Vec<String>,
) -> u64 {
    for &probe_id in &PEER_HEALTH_ALWAYS_PROBES {
        cluster
            .probes
            .register_must_hit(probe_id, AssertionKind::Always);
    }
    for &probe_id in &PEER_HEALTH_REACHABLE_PROBES {
        cluster
            .probes
            .register_must_hit(probe_id, AssertionKind::Reachable);
    }

    let topo = cluster.topology;
    let nodes = topo.node_ids();
    let width = topo.drives_per_node;
    let bucket = "peer-progress";
    let mut ops = 0u64;

    let target = rng.gen_range_usize(topo.nodes);
    let first = rng.gen_range_usize(width);
    let second = (first + 1) % width;
    // Small erasure sets (`1x1`, `1x4`, `3x1`, where `total_drives - write_quorum < 2`)
    // tolerate at most one lost drive, so `progressing` reuses `first` (same-drive
    // progress) to leave `>= write_quorum` expected survivors. On 2-drive-per-node
    // topologies (`3x2`, `4x2`, `width == 2`), `(first + 2) % width == first` also wraps
    // back to `first` because no third sibling endpoint exists on the target host; only
    // `width >= 3` with `total_drives - write_quorum >= 2` (such as `4x4`) exercises
    // progress on a distinct third sibling drive `(first + 2) % width`.
    let progressing = if topo.total_drives - topo.write_quorum < 2 || width <= 2 {
        first
    } else {
        (first + 2) % width
    };

    let mut peers: Vec<_> = (0..topo.nodes)
        .map(|_| Peer::new(width, PeerHealthPolicy::PRODUCTION))
        .collect();

    // -------------------------------------------------------------------------
    // Phase 1: 2-strike `Online -> Suspect -> Offline` with intervening progress
    // (`DriveSuccess` then `#9862` `HostReplyKind::FileNotFound`) and `SimECStore`
    // quorum boundary checks.
    // -------------------------------------------------------------------------
    let expected_fault =
        |p: usize, d: usize| p == target && (d == first || d == second) && d != progressing;

    let mut wave1 = [
        peers[target].snapshot_dispatch(first),
        peers[target].snapshot_dispatch(second),
    ];
    peers[target].drive_success(progressing);
    if rng.gen_bool(0.5) {
        wave1.reverse();
    }
    let now_w1 = cluster.clock.now_instant();
    for request in wave1 {
        trace.push(format!("wave1-timeout:{target}:{}", request.drive));
        peers[target].timeout(request, now_w1);
    }
    let wave1_suspect_ok = peers[target].timed_out.is_empty()
        && !peers[target].is_degraded_at(now_w1)
        && (0..width).all(|d| {
            let expected_state = if expected_fault(target, d) {
                DriveHealth::Suspect
            } else {
                DriveHealth::Online
            };
            peers[target].drives[d].state == expected_state && peers[target].routes(d, now_w1)
        });

    // Wave 2: second consecutive stalled timeout transitions `Suspect -> Offline`,
    // while `#9862` domain reply (`FileNotFound`) on `Online` `progressing` advances
    // both `progressing.progress` and `peer.progress`, preventing host degradation.
    let mut wave2 = [
        peers[target].snapshot_dispatch(first),
        peers[target].snapshot_dispatch(second),
    ];
    peers[target].host_reply(progressing, HostReplyKind::FileNotFound);
    cluster
        .clock
        .advance(Duration::from_millis(100 + rng.gen_range_usize(600) as u64));
    if rng.gen_bool(0.5) {
        wave2.reverse();
    }
    let now_w2 = cluster.clock.now_instant();
    for request in wave2 {
        trace.push(format!("wave2-timeout:{target}:{}", request.drive));
        peers[target].timeout(request, now_w2);
    }
    let stale_ok = wave1_suspect_ok
        && peers[target].timed_out.is_empty()
        && !peers[target].is_degraded_at(now_w2)
        && (0..width).all(|d| {
            let expected_state = if expected_fault(target, d) {
                DriveHealth::Offline
            } else {
                DriveHealth::Online
            };
            peers[target].drives[d].state == expected_state
                && peers[target].drives[d].is_faulty() == expected_fault(target, d)
        });
    cluster.probes.always(
        "peer_health.stale_timeouts_preserve_progress",
        stale_ok,
        json!({
            "peer": target,
            "first": first,
            "second": second,
            "succeeded": progressing,
            "wave1_suspect_routable": wave1_suspect_ok,
            "correlated": peers[target].timed_out.keys().collect::<Vec<_>>(),
        }),
    );

    // Size the physical outage from the dispatched schedule independently of the
    // health model, leaving exact `write_quorum` survivors including `progressing`.
    let mut expected_eligible: Vec<_> = (0..topo.nodes)
        .flat_map(|p| (0..width).map(move |d| (p, d)))
        .filter(|&(p, d)| !expected_fault(p, d) && (p, d) != (target, progressing))
        .collect();
    shuffle_with_rng(&mut expected_eligible, rng);
    let spare = expected_eligible.len() + 1 - topo.write_quorum;
    let offline: BTreeSet<_> = expected_eligible.drain(..spare).collect();
    for (p, node) in nodes.iter().enumerate() {
        for d in 0..width {
            cluster.set_drive_offline(
                node,
                d,
                offline.contains(&(p, d)) || !peers[p].routes(d, now_w2),
            );
        }
    }

    let ack_data = b"at-quorum";
    let ack_full_key = format!("{bucket}/ack");
    let ack_hash = oracle.record_submitted_payload(&ack_full_key, ack_data);
    let at = cluster
        .put_object(&nodes[0], bucket, "ack", ack_data, PutConditions::default())
        .await;
    ops += 1;
    if let Ok(ref put) = at {
        oracle.record_acked_put(
            &ack_full_key,
            put.generation,
            put.version_id.clone(),
            ack_hash,
        );
    }
    let read = cluster.get_object(&nodes[0], bucket, "ack").await;
    ops += 1;
    if let Ok(ref got) = read {
        oracle.check_get_result(&ack_full_key, got);
    }
    let at_ok = at.is_ok() && read.as_ref().is_ok_and(|v| v.payload == ack_data);
    cluster.probes.always(
        "peer_health.write_at_quorum",
        at_ok,
        json!({
            "required": topo.write_quorum,
            "write": format!("{at:?}"),
            "read_matches": read.as_ref().is_ok_and(|v| v.payload == ack_data),
        }),
    );

    cluster.set_drive_offline(&nodes[target], progressing, true);
    let below = cluster
        .put_object(
            &nodes[0],
            bucket,
            "unavailable",
            b"refuse",
            PutConditions::default(),
        )
        .await;
    ops += 1;
    let below_ok = put_matches_quorum(&below, topo.write_quorum - 1, topo);
    cluster.probes.always(
        "peer_health.write_below_quorum",
        below_ok,
        json!({"required": topo.write_quorum, "write": format!("{below:?}")}),
    );

    // -------------------------------------------------------------------------
    // Phase 2: `#9862` `HostReplyKind` (`FileNotFound`, `DiskFull`, `BootEpochChanged`)
    // vs `DriveSuccess` across 4-state `DriveHealth` (`Online -> Suspect -> Offline ->
    // Returning -> Online` + `Returning -> Offline` relapse) and late pre-recovery
    // timeout rejection.
    // -------------------------------------------------------------------------
    let probe_drive = if width > 1 { second } else { first };
    for d in 0..width {
        peers[target].quorum_recovery_probe_success(d);
    }
    let s1 = peers[target].snapshot_dispatch(probe_drive);
    let pre_reply_sibling = (width > 1).then(|| peers[target].snapshot_dispatch(first));
    let now_p2 = cluster.clock.now_instant();
    peers[target].timeout(s1, now_p2);
    let entered_suspect = peers[target].drives[probe_drive].state == DriveHealth::Suspect
        && !peers[target].drives[probe_drive].is_faulty();

    let mut host_kinds = HostReplyKind::ALL;
    shuffle_with_rng(&mut host_kinds, rng);
    let suspect_progress_before = peers[target].drives[probe_drive].progress;
    let mut host_reply_preserved_suspect = true;
    for kind in host_kinds {
        let peer_prog_before = peers[target].progress;
        peers[target].host_reply(probe_drive, kind);
        host_reply_preserved_suspect &= peers[target].progress == peer_prog_before + 1
            && peers[target].timed_out.is_empty()
            && peers[target].drives[probe_drive].state == DriveHealth::Suspect
            && peers[target].drives[probe_drive].progress == suspect_progress_before;
    }
    let sibling_straggler_isolated = if let Some(straggler) = pre_reply_sibling {
        peers[target].timeout(straggler, now_p2);
        peers[target].drives[first].state == DriveHealth::Suspect
            && peers[target].timed_out.is_empty()
            && !peers[target].is_degraded_at(now_p2)
    } else {
        true
    };

    // Second stalled timeout moves `probe_drive` `Suspect -> Offline`; capture a
    // pre-recovery request first so its late timeout arrives while `Returning`.
    let s2 = peers[target].snapshot_dispatch(probe_drive);
    let late_on_returning = peers[target].snapshot_dispatch(probe_drive);
    peers[target].timeout(s2, now_p2);
    let entered_offline = peers[target].drives[probe_drive].state == DriveHealth::Offline
        && peers[target].drives[probe_drive].is_faulty();

    // 1st recovery probe: `Offline -> Returning` (`consecutive_successes == 1`, still unroutable).
    peers[target].drive_success(probe_drive);
    let entered_returning = peers[target].drives[probe_drive].state == DriveHealth::Returning
        && peers[target].drives[probe_drive].is_faulty()
        && peers[target].drives[probe_drive].consecutive_successes == 1;

    // Late pre-recovery timeout must NOT knock `Returning` back to `Offline`,
    // and `HostReply` must NOT promote `Returning` to `Online`.
    peers[target].timeout(late_on_returning, now_p2);
    let returning_prog = peers[target].drives[probe_drive].progress;
    peers[target].host_reply(
        probe_drive,
        HostReplyKind::ALL[rng.gen_range_usize(HostReplyKind::ALL.len())],
    );
    let returning_resisted_late_and_host_only = peers[target].drives[probe_drive].state
        == DriveHealth::Returning
        && peers[target].drives[probe_drive].is_faulty()
        && peers[target].drives[probe_drive].consecutive_successes == 1
        && peers[target].drives[probe_drive].progress == returning_prog
        && peers[target].timed_out.is_empty();
    if returning_resisted_late_and_host_only {
        cluster.probes.reachable(
            "peer_health.returning_probation_resisted_late_timeout",
            json!({"peer": target, "drive": probe_drive}),
        );
    }

    // A fresh post-recovery timeout while `Returning` immediately relapses to `Offline`.
    let fresh_returning_req = peers[target].snapshot_dispatch(probe_drive);
    peers[target].timeout(fresh_returning_req, now_p2);
    let relapsed_to_offline = peers[target].drives[probe_drive].state == DriveHealth::Offline
        && peers[target].drives[probe_drive].is_faulty()
        && peers[target].drives[probe_drive].consecutive_successes == 0;

    // 3 consecutive recovery `DriveSuccess` probes promote `Offline -> Returning(1) -> Returning(2) -> Online`.
    let mut three_step_returning_ok = true;
    for step in 1..=DEFAULT_DRIVE_RETURNING_SUCCESS_THRESHOLD {
        cluster
            .clock
            .advance(DEFAULT_DRIVE_RETURNING_PROBE_INTERVAL);
        peers[target].drive_success(probe_drive);
        if step < DEFAULT_DRIVE_RETURNING_SUCCESS_THRESHOLD {
            three_step_returning_ok &= peers[target].drives[probe_drive].state
                == DriveHealth::Returning
                && peers[target].drives[probe_drive].is_faulty()
                && peers[target].drives[probe_drive].consecutive_successes == step;
        } else {
            three_step_returning_ok &= peers[target].drives[probe_drive].state
                == DriveHealth::Online
                && !peers[target].drives[probe_drive].is_faulty()
                && peers[target].drives[probe_drive].consecutive_successes == 0;
        }
    }
    let four_state_ok = entered_suspect
        && host_reply_preserved_suspect
        && sibling_straggler_isolated
        && entered_offline
        && entered_returning
        && returning_resisted_late_and_host_only
        && relapsed_to_offline
        && three_step_returning_ok;
    cluster.probes.always(
        "peer_health.four_state_drive_and_host_only_progress",
        four_state_ok,
        json!({
            "peer": target,
            "probe_drive": probe_drive,
            "entered_suspect": entered_suspect,
            "host_reply_preserved_suspect": host_reply_preserved_suspect,
            "returning_resisted_late": returning_resisted_late_and_host_only,
            "relapsed_to_offline": relapsed_to_offline,
            "three_step_returning_ok": three_step_returning_ok,
        }),
    );

    // -------------------------------------------------------------------------
    // Phase 3: Correlated distinct stalls within `HOST_TIMEOUT_CORRELATION_WINDOW`
    // (15s) vs expired (> 15s), `HOST_TIMEOUT_REPROBE_INTERVAL` (2s), and
    // `HOST_TIMEOUT_DEGRADATION_TTL` (10s) on `cluster.clock`.
    // -------------------------------------------------------------------------
    for d in 0..width {
        peers[target].quorum_recovery_probe_success(d);
    }
    cluster
        .clock
        .advance(HOST_TIMEOUT_CORRELATION_WINDOW + Duration::from_secs(2));

    // 3A-1: Two timeouts separated by > 15s (`HOST_TIMEOUT_CORRELATION_WINDOW`) never correlate.
    let expired_first = peers[target].snapshot_dispatch(first);
    peers[target].timeout(expired_first, cluster.clock.now_instant());
    let over_window_ms = 1 + rng.gen_range_usize(2_500) as u64;
    cluster
        .clock
        .advance(HOST_TIMEOUT_CORRELATION_WINDOW + Duration::from_millis(over_window_ms));
    let expired_second = peers[target].snapshot_dispatch(second);
    let t_after_window = cluster.clock.now_instant();
    peers[target].timeout(expired_second, t_after_window);
    let window_pruned_ok =
        peers[target].timed_out.len() == 1 && !peers[target].is_degraded_at(t_after_window);

    // Reset `first` and `second` to `Online` before testing within-window correlation.
    peers[target].quorum_recovery_probe_success(first);
    peers[target].quorum_recovery_probe_success(second);

    // 3A-2: Another peer's success cannot mask `target`. Repeated timeouts on `first`
    // count once for host correlation (`first` becomes `Offline`), while a second distinct
    // endpoint stalling within <= 15s degrades `target`.
    let a = peers[target].snapshot_dispatch(first);
    let duplicate = peers[target].snapshot_dispatch(first);
    let b = peers[target].snapshot_dispatch(second);
    let late_first = peers[target].snapshot_dispatch(first);
    let late_second = peers[target].snapshot_dispatch(second);
    if topo.nodes > 1 {
        peers[(target + 1) % topo.nodes].drive_success(0);
    }
    let t_first_stall = cluster.clock.now_instant();
    peers[target].timeout(a, t_first_stall);
    cluster
        .clock
        .advance(Duration::from_millis(50 + rng.gen_range_usize(300) as u64));
    let t_dup_stall = cluster.clock.now_instant();
    peers[target].timeout(duplicate, t_dup_stall);
    let one = !peers[target].is_degraded_at(t_dup_stall)
        && peers[target].drives[first].state == DriveHealth::Offline
        && peers[target].drives[first].is_faulty();

    let within_window_ms = 200 + rng.gen_range_usize(14_000) as u64;
    cluster
        .clock
        .advance(Duration::from_millis(within_window_ms));
    let t_second_stall = cluster.clock.now_instant();
    peers[target].timeout(b, t_second_stall);
    let genuine = peers[target].is_degraded_at(t_second_stall) == (width > 1)
        && !peers[target].routes(first, t_second_stall)
        && !peers[target].routes(second, t_second_stall);
    let correlated = peers[target].timed_out.len();
    cluster.probes.always(
        "peer_health.distinct_stalls_in_one_generation",
        window_pruned_ok && one && genuine,
        json!({
            "peer": target,
            "window_pruned_ok": window_pruned_ok,
            "distinct": correlated,
            "drives_per_node": width,
            "degraded": peers[target].is_degraded_at(t_second_stall),
        }),
    );

    // Apply that peer-wide routing decision to `SimECStore`; unrelated faults remain.
    let other_drives = (0..topo.nodes)
        .filter(|&p| p != target)
        .flat_map(|p| (0..width).map(move |d| (p, d)))
        .filter(|slot| !offline.contains(slot))
        .count();
    for d in 0..width {
        cluster.set_drive_offline(
            &nodes[target],
            d,
            offline.contains(&(target, d)) || !peers[target].routes(d, t_second_stall),
        );
    }
    let outage = cluster
        .put_object(
            &nodes[0],
            bucket,
            "during-outage",
            b"write",
            PutConditions::default(),
        )
        .await;
    ops += 1;
    if let Ok(ref put) = outage {
        let full_key = format!("{bucket}/during-outage");
        let hash = oracle.record_submitted_payload(&full_key, b"write");
        oracle.record_acked_put(&full_key, put.generation, put.version_id.clone(), hash);
    }
    let outage_ok = put_matches_quorum(&outage, other_drives, topo);
    cluster.probes.always(
        "peer_health.outage_respects_remaining_quorum",
        outage_ok,
        json!({
            "other_drives": other_drives,
            "required": topo.write_quorum,
            "write": format!("{outage:?}"),
        }),
    );

    // 3B: Reopen via recovery probe and verify late pre-recovery timeouts on BOTH
    // endpoints cannot re-degrade the peer or combine with a fresh post-recovery timeout.
    peers[target].quorum_recovery_probe_success(first);
    let t_reopen = cluster.clock.now_instant();
    peers[target].timeout(late_first, t_reopen);
    peers[target].timeout(late_second, t_reopen);
    let reopened_clean = peers[target].timed_out.is_empty()
        && !peers[target].is_degraded_at(t_reopen)
        && peers[target].routes(first, t_reopen);
    let fresh_after_reopen = peers[target].snapshot_dispatch(second);
    peers[target].timeout(fresh_after_reopen, t_reopen);
    let fresh_not_combined_with_stale = !peers[target].is_degraded_at(t_reopen)
        && peers[target].routes(first, t_reopen)
        && (width == 1 || !peers[target].routes(second, t_reopen));
    let reopened = reopened_clean && fresh_not_combined_with_stale;
    cluster.probes.always(
        "peer_health.probe_reopens_healthy_drive",
        reopened,
        json!({
            "first": first,
            "second": second,
            "peer_degraded": peers[target].is_degraded_at(t_reopen),
        }),
    );

    // 3C: Deterministic `SimClock` verification of `HOST_TIMEOUT_REPROBE_INTERVAL` (2s)
    // and `HOST_TIMEOUT_DEGRADATION_TTL` (10s). On `Nx1` (`width == 1`), single-drive
    // nodes never enter host degradation, so we verify `Nx1` immunity on `peers[target]`
    // and exercise the 2-endpoint `Peer` timer state machine on `cluster.clock`.
    let clock_timers_ok = if width > 1 {
        exercise_clock_ttl_and_reprobe(&mut peers[target], first, second, &cluster.clock, rng)
    } else {
        let nx1_never_degraded = !peers[target].is_degraded_at(cluster.clock.now_instant());
        let mut two_disk_peer = Peer::new(2, PeerHealthPolicy::PRODUCTION);
        nx1_never_degraded
            && exercise_clock_ttl_and_reprobe(&mut two_disk_peer, 0, 1, &cluster.clock, rng)
    };
    if clock_timers_ok {
        cluster.probes.reachable(
            "peer_health.reprobe_window_admitted_single_probe",
            json!({
                "topology": topo.name,
                "reprobe_interval_ms": HOST_TIMEOUT_REPROBE_INTERVAL.as_millis(),
            }),
        );
        cluster.probes.reachable(
            "peer_health.degradation_ttl_expired_cleanly",
            json!({
                "topology": topo.name,
                "degradation_ttl_ms": HOST_TIMEOUT_DEGRADATION_TTL.as_millis(),
            }),
        );
    }
    cluster.probes.always(
        "peer_health.sim_clock_correlation_ttl_and_reprobe",
        clock_timers_ok,
        json!({
            "topology": topo.name,
            "correlation_window_s": HOST_TIMEOUT_CORRELATION_WINDOW.as_secs(),
            "degradation_ttl_s": HOST_TIMEOUT_DEGRADATION_TTL.as_secs(),
            "reprobe_interval_s": HOST_TIMEOUT_REPROBE_INTERVAL.as_secs(),
        }),
    );

    // -------------------------------------------------------------------------
    // Phase 4: In-repo negative controls proving defective policies lose quorum
    // availability where `PeerHealthPolicy::PRODUCTION` succeeds, including a
    // live `SimCluster` write comparing 2-strike `Suspect` vs 1-strike drive fault.
    // -------------------------------------------------------------------------
    let now_nc = cluster.clock.now_instant();
    let prod_drive_prog_ok =
        evaluate_drive_progress_mutant_quorum(topo, PeerHealthPolicy::PRODUCTION, now_nc);
    let mutant_drive_prog_fails = !evaluate_drive_progress_mutant_quorum(
        topo,
        PeerHealthPolicy {
            correlate_host_by_drive_progress: true,
            ..PeerHealthPolicy::PRODUCTION
        },
        now_nc,
    );

    let prod_two_disk_host_ok =
        evaluate_one_strike_host_mutant_quorum(topo, PeerHealthPolicy::PRODUCTION, now_nc);
    let mutant_one_strike_host_fails = !evaluate_one_strike_host_mutant_quorum(
        topo,
        PeerHealthPolicy {
            min_distinct_disks: 1,
            ..PeerHealthPolicy::PRODUCTION
        },
        now_nc,
    );

    // Live `SimCluster` comparison of 2-strike `Suspect` vs 1-strike drive fault:
    // take `total_drives - write_quorum` spare drives offline and inject 1 stalled
    // timeout on `(target, first)`. Production keeps `(target, first)` in `Suspect`
    // (routable -> `write_quorum` met); 1-strike marks it `Offline` (`write_quorum - 1`).
    let mut non_suspect_slots: Vec<_> = (0..topo.nodes)
        .flat_map(|p| (0..width).map(move |d| (p, d)))
        .filter(|&(p, d)| (p, d) != (target, first))
        .collect();
    shuffle_with_rng(&mut non_suspect_slots, rng);
    let nc_offline: BTreeSet<_> = non_suspect_slots
        .drain(..(topo.total_drives - topo.write_quorum))
        .collect();

    let mut prod_single_timeout = Peer::new(width, PeerHealthPolicy::PRODUCTION);
    let req_prod = prod_single_timeout.snapshot_dispatch(first);
    prod_single_timeout.timeout(req_prod, now_nc);

    let mut mutant_one_strike_drive = Peer::new(
        width,
        PeerHealthPolicy {
            suspect_failure_threshold: 1,
            ..PeerHealthPolicy::PRODUCTION
        },
    );
    let req_mut = mutant_one_strike_drive.snapshot_dispatch(first);
    mutant_one_strike_drive.timeout(req_mut, now_nc);

    for (p, node) in nodes.iter().enumerate() {
        for d in 0..width {
            let unroutable = if p == target {
                !mutant_one_strike_drive.routes(d, now_nc)
            } else {
                false
            };
            cluster.set_drive_offline(node, d, nc_offline.contains(&(p, d)) || unroutable);
        }
    }
    let mutant_put = cluster
        .put_object(
            &nodes[0],
            bucket,
            "one-strike-mutant",
            b"blocked",
            PutConditions::default(),
        )
        .await;
    ops += 1;
    let mutant_one_strike_drive_fails =
        put_matches_quorum(&mutant_put, topo.write_quorum - 1, topo);

    for (p, node) in nodes.iter().enumerate() {
        for d in 0..width {
            let unroutable = if p == target {
                !prod_single_timeout.routes(d, now_nc)
            } else {
                false
            };
            cluster.set_drive_offline(node, d, nc_offline.contains(&(p, d)) || unroutable);
        }
    }
    let suspect_payload = b"suspect-still-routable";
    let suspect_full_key = format!("{bucket}/suspect-routable");
    let suspect_hash = oracle.record_submitted_payload(&suspect_full_key, suspect_payload);
    let prod_suspect_put = cluster
        .put_object(
            &nodes[0],
            bucket,
            "suspect-routable",
            suspect_payload,
            PutConditions::default(),
        )
        .await;
    ops += 1;
    if let Ok(ref put) = prod_suspect_put {
        oracle.record_acked_put(
            &suspect_full_key,
            put.generation,
            put.version_id.clone(),
            suspect_hash,
        );
        cluster.probes.reachable(
            "peer_health.suspect_drive_routed_at_quorum",
            json!({"peer": target, "drive": first, "write_quorum": topo.write_quorum}),
        );
    }

    let negative_controls_ok = prod_drive_prog_ok
        && mutant_drive_prog_fails
        && prod_two_disk_host_ok
        && mutant_one_strike_host_fails
        && mutant_one_strike_drive_fails
        && prod_suspect_put.is_ok();
    cluster.probes.always(
        "peer_health.negative_controls_violate_quorum_availability",
        negative_controls_ok,
        json!({
            "prod_drive_prog_ok": prod_drive_prog_ok,
            "mutant_drive_prog_fails": mutant_drive_prog_fails,
            "prod_two_disk_host_ok": prod_two_disk_host_ok,
            "mutant_one_strike_host_fails": mutant_one_strike_host_fails,
            "mutant_one_strike_drive_fails": mutant_one_strike_drive_fails,
            "prod_suspect_put_ok": prod_suspect_put.is_ok(),
        }),
    );

    // -------------------------------------------------------------------------
    // Phase 5: Seeded multi-step out-of-order callback & `SimClock` fuzz campaign
    // driving live `SimECStore` quorum checks across seeds.
    // -------------------------------------------------------------------------
    for peer in &mut peers {
        for d in 0..width {
            peer.quorum_recovery_probe_success(d);
        }
    }
    let mut in_flight: Vec<(usize, Dispatched)> = Vec::new();
    let mut committed_fuzz_keys: Vec<(String, Vec<u8>)> = Vec::new();
    let mut schedule_invariants_ok = true;

    for step in 0..24usize {
        let delta_ms = match rng.gen_range_usize(4) {
            0 => 50 + rng.gen_range_usize(850) as u64,
            1 => 2_000 + rng.gen_range_usize(1_500) as u64,
            2 => 10_000 + rng.gen_range_usize(1_500) as u64,
            _ => 15_001 + rng.gen_range_usize(2_500) as u64,
        };
        cluster.clock.advance(Duration::from_millis(delta_ms));
        let now = cluster.clock.now_instant();

        // Attempt 1..=2 foreground dispatches on seeded `(peer, drive)` targets.
        let dispatches = 1 + rng.gen_range_usize(2);
        for _ in 0..dispatches {
            let p = rng.gen_range_usize(topo.nodes);
            let d = rng.gen_range_usize(width);
            let expected_faulty = peers[p].drives[d].is_faulty();
            let active_degraded = peers[p].is_degraded_at(now);
            let reprobe_ready = peers[p].last_probe_allowed.is_none_or(|last| {
                now.saturating_duration_since(last) >= HOST_TIMEOUT_REPROBE_INTERVAL
            });
            match peers[p].try_dispatch_foreground(d, now) {
                Ok(req) => {
                    schedule_invariants_ok &=
                        !expected_faulty && (!active_degraded || reprobe_ready);
                    if active_degraded && reprobe_ready {
                        schedule_invariants_ok &= peers[p].try_dispatch_foreground(d, now)
                            == Err(DispatchReject::HostDegradedFastFail);
                    }
                    in_flight.push((p, req));
                }
                Err(DispatchReject::FaultyDrive) => {
                    schedule_invariants_ok &= expected_faulty;
                }
                Err(DispatchReject::HostDegradedFastFail) => {
                    schedule_invariants_ok &= !expected_faulty && active_degraded && !reprobe_ready;
                }
            }
        }

        // Resolve a random in-flight callback out of order, or run a recovery tick.
        if !in_flight.is_empty() && rng.gen_range_usize(5) < 4 {
            let idx = rng.gen_range_usize(in_flight.len());
            let (p, req) = in_flight.swap_remove(idx);
            match rng.gen_range_usize(3) {
                0 => {
                    let drive_before = peers[p].drives[req.drive].clone();
                    let peer_prog_before = peers[p].progress;
                    let timed_out_before = peers[p].timed_out.clone();
                    let degraded_before = peers[p].degraded_until;
                    peers[p].timeout(req, now);
                    if req.drive_progress != drive_before.progress {
                        schedule_invariants_ok &= peers[p].drives[req.drive].state
                            == drive_before.state
                            && peers[p].drives[req.drive].progress == drive_before.progress;
                    }
                    if req.peer_progress != peer_prog_before {
                        schedule_invariants_ok &= peers[p].timed_out == timed_out_before
                            && peers[p].degraded_until == degraded_before;
                    }
                    trace.push(format!(
                        "fuzz:{step}:timeout:{p}:{}:t={}",
                        req.drive,
                        now.as_millis()
                    ));
                }
                1 => {
                    peers[p].drive_success(req.drive);
                    trace.push(format!(
                        "fuzz:{step}:ok:{p}:{}:t={}",
                        req.drive,
                        now.as_millis()
                    ));
                }
                _ => {
                    let kind = HostReplyKind::ALL[rng.gen_range_usize(HostReplyKind::ALL.len())];
                    let drive_before = peers[p].drives[req.drive].clone();
                    let peer_prog_before = peers[p].progress;
                    peers[p].host_reply(req.drive, kind);
                    let expected_drive_inc = u64::from(
                        kind == HostReplyKind::FileNotFound
                            && drive_before.state == DriveHealth::Online,
                    );
                    schedule_invariants_ok &= peers[p].progress == peer_prog_before + 1
                        && peers[p].timed_out.is_empty()
                        && peers[p].degraded_until.is_none()
                        && peers[p].drives[req.drive].state == drive_before.state
                        && peers[p].drives[req.drive].progress
                            == drive_before.progress + expected_drive_inc;
                    trace.push(format!(
                        "fuzz:{step}:host_reply:{p}:{}:{kind:?}:t={}",
                        req.drive,
                        now.as_millis()
                    ));
                }
            }
        } else {
            let p = rng.gen_range_usize(topo.nodes);
            let d = rng.gen_range_usize(width);
            if rng.gen_bool(0.5) {
                peers[p].drive_success(d);
            } else {
                peers[p].quorum_recovery_probe_success(d);
            }
            trace.push(format!("fuzz:{step}:recover:{p}:{d}:t={}", now.as_millis()));
        }

        for peer in &peers {
            for drive in &peer.drives {
                schedule_invariants_ok &= drive_invariants_hold(drive);
            }
        }

        if step % 6 == 5 {
            let mut routable_online = 0usize;
            for (p, node) in nodes.iter().enumerate() {
                for d in 0..width {
                    let routable = peers[p].routes(d, now);
                    if routable {
                        routable_online += 1;
                    }
                    cluster.set_drive_offline(node, d, !routable);
                }
            }
            let key = format!("fuzz-{step}");
            let payload = format!("seed-step-{step}-t-{}", now.as_millis()).into_bytes();
            let via = &nodes[step % topo.nodes];
            let res = cluster
                .put_object(via, bucket, &key, &payload, PutConditions::default())
                .await;
            ops += 1;
            schedule_invariants_ok &= put_matches_quorum(&res, routable_online, topo);
            if let Ok(put) = res {
                let full_key = format!("{bucket}/{key}");
                let hash = oracle.record_submitted_payload(&full_key, &payload);
                oracle.record_acked_put(&full_key, put.generation, put.version_id, hash);
                committed_fuzz_keys.push((key, payload));
            }
        }
    }

    cluster.probes.always(
        "peer_health.seeded_schedule_invariants_hold",
        schedule_invariants_ok,
        json!({
            "steps": 24,
            "committed_fuzz_keys": committed_fuzz_keys.len(),
            "remaining_in_flight": in_flight.len(),
        }),
    );

    // -------------------------------------------------------------------------
    // Phase 6: Full cluster recovery and historical durability verification.
    // -------------------------------------------------------------------------
    let now_final = cluster.clock.now_instant();
    for (p, node) in nodes.iter().enumerate() {
        for d in 0..width {
            peers[p].quorum_recovery_probe_success(d);
            cluster.set_drive_offline(node, d, !peers[p].routes(d, now_final));
        }
    }
    let recovered_payload = b"new";
    let recovered_full_key = format!("{bucket}/recovered");
    let recovered_hash = oracle.record_submitted_payload(&recovered_full_key, recovered_payload);
    let recovered = cluster
        .put_object(
            &nodes[0],
            bucket,
            "recovered",
            recovered_payload,
            PutConditions::default(),
        )
        .await;
    ops += 1;
    if let Ok(ref put) = recovered {
        oracle.record_acked_put(
            &recovered_full_key,
            put.generation,
            put.version_id.clone(),
            recovered_hash,
        );
    }

    let ack = cluster.get_object(&nodes[0], bucket, "ack").await;
    ops += 1;
    if let Ok(ref got) = ack {
        oracle.check_get_result(&ack_full_key, got);
    }
    let suspect_read = cluster
        .get_object(&nodes[0], bucket, "suspect-routable")
        .await;
    ops += 1;
    if let Ok(ref got) = suspect_read {
        oracle.check_get_result(&suspect_full_key, got);
    }
    let rejected = cluster.get_object(&nodes[0], bucket, "unavailable").await;
    ops += 1;

    let mut fuzz_reads_ok = true;
    for (key, expected_bytes) in &committed_fuzz_keys {
        let got = cluster.get_object(&nodes[0], bucket, key).await;
        ops += 1;
        if let Ok(ref val) = got {
            oracle.check_get_result(&format!("{bucket}/{key}"), val);
            fuzz_reads_ok &= val.payload == *expected_bytes;
        } else {
            fuzz_reads_ok = false;
        }
    }

    let recovered_ok = recovered.is_ok()
        && ack.as_ref().is_ok_and(|v| v.payload == ack_data)
        && suspect_read
            .as_ref()
            .is_ok_and(|v| v.payload == suspect_payload)
        && fuzz_reads_ok
        && matches!(rejected, Err(StoreError::NotFound(_)));
    cluster.probes.always(
        "peer_health.recovery_preserves_ack",
        recovered_ok,
        json!({
            "write": format!("{recovered:?}"),
            "ack_matches": ack.as_ref().is_ok_and(|v| v.payload == ack_data),
            "suspect_matches": suspect_read.as_ref().is_ok_and(|v| v.payload == suspect_payload),
            "fuzz_reads_ok": fuzz_reads_ok,
            "rejected_absent": matches!(rejected, Err(StoreError::NotFound(_))),
        }),
    );

    trace.push(format!(
        "peer={target}:progress={progressing}:offline={offline:?}:stale={stale_ok}:at={at_ok}:below={below_ok}:four_state={four_state_ok}:distinct={correlated}:outage={outage_ok}:reopen={reopened}:clock={clock_timers_ok}:nc={negative_controls_ok}:fuzz={schedule_invariants_ok}:recovered={recovered_ok}"
    ));
    ops
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn four_state_drive_health_requires_two_strikes_and_three_returning_probes() {
        let mut peer = Peer::new(2, PeerHealthPolicy::PRODUCTION);
        let t0 = SimInstant::ZERO;

        // 1st timeout without drive progress -> `Suspect` (still routable!).
        let r1 = peer.snapshot_dispatch(0);
        peer.timeout(r1, t0);
        assert_eq!(peer.drives[0].state, DriveHealth::Suspect);
        assert!(!peer.drives[0].is_faulty());
        assert!(peer.routes(0, t0));

        // 2nd consecutive timeout without drive progress -> `Offline` (unroutable).
        let r2 = peer.snapshot_dispatch(0);
        let late_pre_recovery = peer.snapshot_dispatch(0);
        peer.timeout(r2, t0);
        assert_eq!(peer.drives[0].state, DriveHealth::Offline);
        assert!(peer.drives[0].is_faulty());
        assert!(!peer.routes(0, t0));

        // 1st recovery probe -> `Returning` (still unroutable during probation),
        // and late pre-recovery timeout is rejected without knocking back to `Offline`.
        peer.drive_success(0);
        assert_eq!(peer.drives[0].state, DriveHealth::Returning);
        assert!(peer.drives[0].is_faulty());
        peer.timeout(late_pre_recovery, t0);
        assert_eq!(peer.drives[0].state, DriveHealth::Returning);
        assert_eq!(peer.drives[0].consecutive_successes, 1);

        // 2nd and 3rd consecutive recovery probes complete `Returning -> Online`.
        peer.drive_success(0);
        assert_eq!(peer.drives[0].state, DriveHealth::Returning);
        assert!(peer.drives[0].is_faulty());
        peer.drive_success(0);
        assert_eq!(peer.drives[0].state, DriveHealth::Online);
        assert!(!peer.drives[0].is_faulty());
        assert!(peer.routes(0, t0));
    }

    #[test]
    fn host_only_rpc_replies_clear_peer_correlation_without_promoting_suspect_or_returning() {
        let mut peer = Peer::new(3, PeerHealthPolicy::PRODUCTION);
        let t0 = SimInstant::ZERO;

        // Put d0 into `Suspect` and capture an in-flight request on sibling d1.
        let r0 = peer.snapshot_dispatch(0);
        let r1_stale = peer.snapshot_dispatch(1);
        peer.timeout(r0, t0);
        assert_eq!(peer.drives[0].state, DriveHealth::Suspect);
        assert_eq!(peer.timed_out.len(), 1);

        for kind in HostReplyKind::ALL {
            let d0_prog = peer.drives[0].progress;
            let host_prog = peer.progress;
            peer.host_reply(0, kind);
            assert_eq!(peer.progress, host_prog + 1);
            assert!(peer.timed_out.is_empty());
            assert_eq!(peer.drives[0].state, DriveHealth::Suspect);
            assert_eq!(peer.drives[0].progress, d0_prog);
        }

        // Stale sibling timeout cannot correlate with cleared pre-reply state.
        peer.timeout(r1_stale, t0);
        assert!(!peer.is_degraded_at(t0));
        assert!(peer.timed_out.is_empty());
    }

    #[test]
    fn sim_clock_enforces_15s_correlation_window_2s_reprobe_and_10s_degradation_ttl() {
        let clock = SimClock::new();
        let mut peer = Peer::new(3, PeerHealthPolicy::PRODUCTION);

        // > 15s between distinct disk timeouts prunes the first timeout.
        let a = peer.snapshot_dispatch(0);
        peer.timeout(a, clock.now_instant());
        clock.advance(HOST_TIMEOUT_CORRELATION_WINDOW + Duration::from_millis(1));
        let b = peer.snapshot_dispatch(1);
        peer.timeout(b, clock.now_instant());
        assert!(!peer.is_degraded_at(clock.now_instant()));
        assert_eq!(peer.timed_out.len(), 1);

        // Within <= 15s (`15_000ms` exact boundary), distinct disk timeout degrades host.
        clock.advance(HOST_TIMEOUT_CORRELATION_WINDOW);
        let c = peer.snapshot_dispatch(2);
        let t_deg = clock.now_instant();
        peer.timeout(c, t_deg);
        assert!(peer.is_degraded_at(t_deg));

        // At +1_999ms (< 2s): healthy/suspect sibling fast-fails.
        clock.advance(Duration::from_millis(1_999));
        assert_eq!(
            peer.try_dispatch_foreground(2, clock.now_instant()),
            Err(DispatchReject::HostDegradedFastFail)
        );

        // At +2_000ms: admits 1 periodic re-probe, blocks concurrent 2nd request.
        clock.advance(Duration::from_millis(1));
        assert!(peer.try_dispatch_foreground(2, clock.now_instant()).is_ok());
        assert_eq!(
            peer.try_dispatch_foreground(2, clock.now_instant()),
            Err(DispatchReject::HostDegradedFastFail)
        );

        // At +9_999ms: still degraded; at +10_000ms (`HOST_TIMEOUT_DEGRADATION_TTL`): cleared.
        clock.advance(Duration::from_millis(7_999));
        assert!(peer.is_degraded(clock.now_instant()));
        clock.advance(Duration::from_millis(1));
        assert!(!peer.is_degraded(clock.now_instant()));
        assert!(peer.try_dispatch_foreground(2, clock.now_instant()).is_ok());
    }

    #[test]
    fn negative_control_mutants_violate_quorum_availability() {
        let now = SimInstant::ZERO;
        for kind in [
            TopologyKind::OneByOne,
            TopologyKind::OneByFour,
            TopologyKind::ThreeByOne,
            TopologyKind::ThreeByTwo,
            TopologyKind::FourByTwo,
            TopologyKind::FourByFour,
        ] {
            let topo = kind.spec();
            assert!(evaluate_drive_progress_mutant_quorum(
                topo,
                PeerHealthPolicy::PRODUCTION,
                now
            ));
            assert!(!evaluate_drive_progress_mutant_quorum(
                topo,
                PeerHealthPolicy {
                    correlate_host_by_drive_progress: true,
                    ..PeerHealthPolicy::PRODUCTION
                },
                now
            ));
            assert!(evaluate_one_strike_host_mutant_quorum(
                topo,
                PeerHealthPolicy::PRODUCTION,
                now
            ));
            assert!(!evaluate_one_strike_host_mutant_quorum(
                topo,
                PeerHealthPolicy {
                    min_distinct_disks: 1,
                    ..PeerHealthPolicy::PRODUCTION
                },
                now
            ));
        }
    }
}
