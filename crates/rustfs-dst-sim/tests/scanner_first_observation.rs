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

//! rustfs/rustfs#10810: writes start before the first certification.
//! The scanner and quorum inventory run on simulated drives. Admin JSON,
//! Console rendering and production checkpoint encoding need separate tests.

use rustfs_dst_faults::{crash::CrashPoint, probe::ProbeRegistry};
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use rustfs_dst_sim::{
    ecstore::SimCluster,
    scanner::write_durable_metadata_all_drives,
    scanner_engine::{
        BucketDisplay, BucketObservation, SimDataScanner, SimPacingController, SimScannerSpeed,
        SimWorkloadAdmission,
    },
    topology::TopologyKind,
};
use std::{collections::BTreeMap, sync::Arc, time::Duration};

const HOT: &str = "hot";
const COLD: &str = "cold";
type Usage = (u64, u64);

fn scanner(site: Arc<SimCluster>, seed: u64) -> SimDataScanner {
    let clock = site.clock.clone();
    let peer = SimCluster::new(site.topology, seed ^ 1);
    let pacing = SimPacingController::new(
        clock.clone(),
        SimScannerSpeed::Fastest,
        false,
        None,
        SimWorkloadAdmission::default(),
    );
    SimDataScanner::new(
        site,
        Arc::new(peer),
        BTreeMap::new(),
        BTreeMap::new(),
        clock,
        SimRng::from_seed(seed),
        pacing,
        ProbeRegistry::new(),
    )
}

async fn put(s: &mut SimDataScanner, bucket: &str, key: &str, len: usize) {
    s.fg_put_object(
        false,
        bucket,
        key,
        &vec![3; len],
        BTreeMap::new(),
        None,
        0,
        false,
    )
    .await
    .expect("foreground write committed");
}

async fn seeded(kind: TopologyKind, seed: u64) -> SimDataScanner {
    let site = Arc::new(SimCluster::new(kind.spec(), seed));
    // Drive the leader transfer explicitly in the test.
    site.buggify.set_enabled(false);
    let mut s = scanner(site, seed);
    let rng = s.rng.fork("first-observation");
    s.bucket_quantum_objects = 2 + rng.gen_range_usize(3);
    for i in 0..(7 + rng.gen_range_usize(4)) {
        put(
            &mut s,
            HOT,
            &format!("seed/{seed}/{i}"),
            1 + rng.gen_range_usize(512),
        )
        .await;
    }
    put(&mut s, COLD, "canary", 17).await;
    s
}

// Independent quorum LIST + HEAD, never the scanner's governance map.
async fn inventory(s: &SimDataScanner) -> Usage {
    let rows = s.site_a.list_objects("n1", HOT).await.unwrap();
    let mut bytes = 0;
    for row in &rows {
        bytes += s
            .site_a
            .head_object("n1", HOT, &row.key)
            .await
            .unwrap()
            .orig_len as u64;
    }
    (rows.len() as u64, bytes)
}

#[derive(Debug, PartialEq)]
enum Failure {
    PrematureCertificate,
    MissingOrStaleObservation,
    PartialReplacedObservation,
    IncorrectCertificate,
}

fn check_pending(
    s: &SimDataScanner,
    expected: BucketObservation,
    selected: Option<BucketDisplay<'_>>,
) -> Result<(), Failure> {
    if s.summary.published_usage.contains_key(HOT) {
        return Err(Failure::PrematureCertificate);
    }
    if s.summary.observed_usage.get(HOT) != Some(&expected) {
        return Err(Failure::MissingOrStaleObservation);
    }
    if selected != Some(BucketDisplay::Estimated(&expected)) {
        return Err(Failure::PartialReplacedObservation);
    }
    Ok(())
}

fn check_certified(s: &SimDataScanner, expected: Usage) -> Result<(), Failure> {
    let Some(row) = s.summary.published_usage.get(HOT) else {
        return Err(Failure::IncorrectCertificate);
    };
    if (row.live_objects, row.logical_bytes) != expected
        || (row.certified_cycle, row.certified_epoch) != (s.cycle, s.leader_epoch)
        || s.summary.observed_usage.contains_key(HOT)
        || s.display_usage(HOT) != Some(BucketDisplay::Measured(row))
    {
        return Err(Failure::IncorrectCertificate);
    }
    Ok(())
}

// Write behind every saved cursor. New keys are visible to LIST immediately,
// but cannot change this sweep's starting inventory. This gives a precise
// oracle for this schedule without requiring arbitrary hot scans to be exact.
async fn sweep(
    s: &mut SimDataScanner,
    previous: Option<BucketObservation>,
    writing: bool,
) -> Usage {
    let expected = inventory(s).await;
    let mut trace = vec![];
    let rounds = expected.0.div_ceil(s.bucket_quantum_objects as u64);
    assert!(rounds > 1);
    for round in 1..=rounds {
        s.run_cycle(&mut trace).await;
        if round == rounds {
            assert!(s.bucket_checkpoints.is_empty(), "sweep stalled: {trace:?}");
            break;
        }
        let partial = &s.in_progress_usage[HOT];
        assert_eq!(
            partial.live_objects,
            round * s.bucket_quantum_objects as u64
        );
        assert_eq!(partial.certified_cycle, 0);
        if let Some(observation) = previous {
            check_pending(s, observation, s.display_usage(HOT)).unwrap();
            if round == 1 {
                assert!(
                    partial.live_objects < observation.objects,
                    "must exercise a reset"
                );
            }
        } else {
            assert_eq!(s.display_usage(HOT), Some(BucketDisplay::Initial(partial)));
            assert!(!s.summary.observed_usage.contains_key(HOT));
        }
        if writing {
            let key = format!("a/{:020}/{}", u64::MAX - s.cycle, s.rng.seed());
            assert!(key < s.bucket_checkpoints[HOT]);
            let len = 1 + s.rng.gen_range_usize(256);
            put(s, HOT, &key, len).await;
        }
    }
    let cold = &s.summary.published_usage[COLD];
    assert_eq!((cold.live_objects, cold.logical_bytes), (1, 17));
    expected
}

async fn hot_sweep(
    s: &mut SimDataScanner,
    previous: Option<BucketObservation>,
) -> BucketObservation {
    let (objects, bytes) = sweep(s, previous, true).await;
    let expected = BucketObservation {
        objects,
        bytes,
        completed_cycle: s.cycle,
        leader_epoch: s.leader_epoch,
    };
    check_pending(s, expected, s.display_usage(HOT)).unwrap();
    assert_eq!(
        s.summary.published_usage.len(),
        1,
        "only cold contributes to totals"
    );
    assert!(inventory(s).await.0 > objects);
    expected
}

#[tokio::test]
async fn no_quiet_baseline_and_no_progress_regression() {
    for (kind, seed) in [
        (TopologyKind::OneByOne, 10810),
        (TopologyKind::ThreeByTwo, 0),
        (TopologyKind::FourByFour, u64::MAX),
    ] {
        let mut s = seeded(kind, seed).await;
        let first = hot_sweep(&mut s, None).await;
        let second = hot_sweep(&mut s, Some(first)).await;
        assert!(second.objects > first.objects && second.completed_cycle > first.completed_cycle);
        let quiet = sweep(&mut s, Some(second), false).await;
        check_certified(&s, quiet).unwrap();
        assert_eq!(quiet, inventory(&s).await);

        // With a certificate, a dirty sweep must carry that exact row. A later
        // quiet walk can genuinely decrease usage after a deletion.
        let old = s.summary.published_usage[HOT].clone();
        s.run_cycle(&mut vec![]).await;
        s.fg_delete_object(false, HOT, &format!("seed/{seed}/0"))
            .await
            .unwrap();
        s.bucket_quantum_objects = usize::MAX;
        s.run_cycle(&mut vec![]).await;
        assert!(s.summary.observed_usage.contains_key(HOT));
        assert_eq!(s.display_usage(HOT), Some(BucketDisplay::Measured(&old)));
        s.run_cycle(&mut vec![]).await;
        let after_delete = inventory(&s).await;
        assert!(after_delete.0 < quiet.0 && after_delete.1 < quiet.1);
        check_certified(&s, after_delete).unwrap();
    }
}

// One scanner per independent source, with disjoint keys. A newly added
// pool changes the required coverage. Partial rows never complete the set.
fn estimate(sources: &[&SimDataScanner]) -> Option<Usage> {
    sources.iter().try_fold((0, 0), |(count, bytes), source| {
        let BucketDisplay::Estimated(row) = source.display_usage(HOT)? else {
            return None;
        };
        Some((count + row.objects, bytes + row.bytes))
    })
}

#[tokio::test]
async fn expansion_requires_both_pools_to_finish_before_showing_the_new_estimate() {
    let mut a = seeded(TopologyKind::ThreeByTwo, 10810).await;
    // Joining pools must share the original stripe width and EC parity.
    let mut b = seeded(TopologyKind::ThreeByTwo, 10811).await;
    let first = hot_sweep(&mut a, None).await;
    let old = estimate(&[&a]);
    assert_eq!(old, Some((first.objects, first.bytes)));
    assert_eq!(estimate(&[&a, &b]), None);

    let (objects, bytes) = inventory(&b).await;
    b.run_cycle(&mut vec![]).await;
    assert!(matches!(
        b.display_usage(HOT),
        Some(BucketDisplay::Initial(_))
    ));
    assert_eq!(estimate(&[&a, &b]), None);
    put(&mut b, HOT, "added/pool", 31).await;
    b.bucket_quantum_objects = usize::MAX;
    b.run_cycle(&mut vec![]).await;
    let both = Some((first.objects + objects, first.bytes + bytes));
    assert_eq!(estimate(&[&a, &b]), both);
    assert_ne!(old, both, "omitting the new pool must be detectable");

    a.run_cycle(&mut vec![]).await;
    assert!(a.bucket_checkpoints.contains_key(HOT));
    assert_eq!(estimate(&[&a, &b]), both);
    for source in [&mut a, &mut b] {
        source.bucket_quantum_objects = usize::MAX;
        source.run_cycle(&mut vec![]).await;
        check_certified(source, inventory(source).await).unwrap();
    }
}

#[tokio::test]
async fn restart_leader_handoff_and_failed_publication_keep_last_observation() {
    let seed = 10810;
    let mut s = seeded(TopologyKind::ThreeByTwo, seed).await;
    let first = hot_sweep(&mut s, None).await;

    // Save only the model summary, discard all in-memory accumulators.
    let path = ".rustfs.sys/test/summary.json";
    let site = s.site_a.clone();
    write_durable_metadata_all_drives(&site, path, &serde_json::to_vec(&s.summary).unwrap()).await;
    drop(s);
    site.crash_node("n1");
    site.clock.advance(Duration::from_secs(30));
    let mut s = scanner(site.clone(), seed);
    let durable = site.nodes["n2"].disks[0]
        .read_durable_file_sync(path)
        .unwrap();
    s.summary = serde_json::from_slice(&durable).unwrap();
    s.cycle = s.summary.completed_cycles;
    s.leader_epoch = s.summary.leader_epoch;
    s.bucket_quantum_objects = 2;
    s.run_cycle(&mut vec![]).await;
    assert!(s.leader_epoch > first.leader_epoch);
    assert!(s.bucket_checkpoints.contains_key(HOT));
    check_pending(&s, first, s.display_usage(HOT)).unwrap();
    site.restart_node("n1");
    site.clock.advance(Duration::from_secs(30));
    put(&mut s, HOT, "behind-cursor", 13).await;
    site.crashes.arm(
        CrashPoint::UsagePublishBeforeRename,
        format!("usage/cycle-{}", s.cycle + 1),
    );
    s.bucket_quantum_objects = usize::MAX;
    let mut trace = vec![];
    s.run_cycle(&mut trace).await;
    assert!(
        trace
            .iter()
            .any(|line| line.contains("usage_publish_crashed"))
    );
    check_pending(&s, first, s.display_usage(HOT)).unwrap();
    s.bucket_quantum_objects = 3;
    let second = hot_sweep(&mut s, Some(first)).await;
    let quiet = sweep(&mut s, Some(second), false).await;
    check_certified(&s, quiet).unwrap();
}

#[tokio::test]
async fn reject_missing_estimate_progress_fallback_total_leak_and_bad_certificate() {
    let mut s = seeded(TopologyKind::OneByOne, 10810).await;
    let first = hot_sweep(&mut s, None).await;
    s.run_cycle(&mut vec![]).await;
    check_pending(&s, first, s.display_usage(HOT)).unwrap();

    // Recreate the old selection rule on the SAME sweep and oracle.
    let partial = &s.in_progress_usage[HOT];
    assert_eq!(
        check_pending(&s, first, Some(BucketDisplay::Initial(partial))),
        Err(Failure::PartialReplacedObservation)
    );
    s.summary.observed_usage.remove(HOT);
    assert_eq!(
        check_pending(&s, first, s.display_usage(HOT)),
        Err(Failure::MissingOrStaleObservation)
    );
    s.summary.observed_usage.insert(HOT.into(), first);
    s.summary
        .published_usage
        .insert(HOT.into(), s.completed_bucket_usage[HOT].clone());
    assert_eq!(
        check_pending(&s, first, s.display_usage(HOT)),
        Err(Failure::PrematureCertificate)
    );
    s.summary.published_usage.remove(HOT);
    s.bucket_quantum_objects = usize::MAX;
    s.run_cycle(&mut vec![]).await;
    let quiet = inventory(&s).await;
    check_certified(&s, quiet).unwrap();
    s.summary
        .published_usage
        .get_mut(HOT)
        .unwrap()
        .logical_bytes += 1;
    assert_eq!(
        check_certified(&s, quiet),
        Err(Failure::IncorrectCertificate)
    );
}
