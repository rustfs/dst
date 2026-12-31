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

//! Model rustfs/rustfs#11014. SimNetwork has no HTTP authentication, so a
//! rejected probe cuts the corresponding directed link for the current round.

use rustfs_dst_runtime::clock::{Clock, SimClock};
use rustfs_dst_sim::{
    ecstore::{PutConditions, SimCluster, StoreError},
    topology::TopologyKind,
};
use std::{collections::BTreeSet, time::Duration};

const WINDOW: i64 = 300;
const BUCKET: &str = "clock-test";

#[derive(Default)]
struct Receiver {
    watermark: i64,
    seen: BTreeSet<(i64, usize, usize)>,
}

impl Receiver {
    fn admit(&mut self, wall: i64, signed_at: i64, sender: usize, round: usize) -> bool {
        if wall.abs_diff(signed_at) > WINDOW as u64 || self.watermark - signed_at > WINDOW {
            return false;
        }
        self.seen.insert((signed_at, sender, round))
    }
}

fn seconds(clock: &SimClock, node: &str) -> i64 {
    clock.for_node(node).now_unix_ms() / 1_000
}

async fn run(jump: i64, legacy: bool) {
    let topology = TopologyKind::FourByOne.spec();
    let cluster = SimCluster::new(topology, 11014);
    let nodes = topology.node_ids();
    let mut peers = nodes
        .iter()
        .map(|_| Receiver::default())
        .collect::<Vec<_>>();
    let baseline = seconds(&cluster.clock, &nodes[0]);
    let start = cluster.clock.now_instant();
    let mut timestamps = Vec::new();
    let keys = ["before", "spike", "corrected", "repeated"];

    for (round, skew) in [0, jump, 0, jump].into_iter().enumerate() {
        let before = cluster.clock.now_instant();
        for node in &nodes {
            cluster.clock.set_node_skew_ms(node, skew * 1_000);
        }
        assert_eq!(cluster.clock.now_instant(), before);
        let wall = seconds(&cluster.clock, &nodes[0]);
        timestamps.push(wall);
        let elapsed = before.saturating_duration_since(start).as_secs() as i64;
        // This transient spike stays below the monotonic re-anchor deadline.
        // Allow one second for the fractional part of the initial wall sample.
        assert!(elapsed < WINDOW);
        let limit = if legacy {
            wall
        } else {
            wall.min(baseline + elapsed + 1)
        };
        for (peer, receiver) in nodes.iter().zip(&mut peers) {
            assert_eq!(seconds(&cluster.clock, peer), wall);
            receiver.watermark = receiver.watermark.max(limit);
            receiver
                .seen
                .retain(|&(signed, _, _)| receiver.watermark - signed <= WINDOW);
            for (sender, source) in nodes.iter().enumerate() {
                if source == peer {
                    continue;
                }
                let signed_at = seconds(&cluster.clock, source);
                if !receiver.admit(wall, signed_at, sender, round) {
                    cluster.network.partition_one_way(source, peer);
                }
                if !legacy && round >= 2 {
                    // Revisit each clock range. The old request is timestamp-valid again.
                    let prior = timestamps[round - 2];
                    assert!(wall.abs_diff(prior) <= WINDOW as u64);
                    assert!(!receiver.admit(wall, prior, sender, round - 2));
                }
            }
        }
        if legacy && jump > WINDOW && round == 2 {
            for node in &nodes {
                assert!(matches!(
                    cluster.get_object(node, BUCKET, "before").await,
                    Err(StoreError::ReadQuorumNotMet { healthy: 1, .. })
                ));
            }
            return;
        }
        let key = keys[round];
        cluster
            .put_object(
                &nodes[round],
                BUCKET,
                key,
                key.as_bytes(),
                PutConditions::default(),
            )
            .await
            .expect("fresh requests must reach write quorum");
        for node in &nodes {
            for &expected in &keys[..=round] {
                let got = cluster.get_object(node, BUCKET, expected).await.unwrap();
                assert_eq!(got.payload, expected.as_bytes());
            }
        }
        // Correct the spike immediately so the 300/301 cutover is exact.
        if round != 1 {
            cluster.clock.advance(Duration::from_secs(1));
        }
    }
}

#[tokio::test]
async fn fresh_traffic_recovers_after_a_synchronized_clock_step() {
    for jump in [240, 300, 301, 360, 86_400] {
        run(jump, false).await;
    }
}

#[tokio::test]
async fn peak_wall_time_loses_read_quorum_even_at_zero_peer_skew() {
    for jump in [300, 301, 360] {
        run(jump, true).await;
    }
}

#[test]
fn retained_peak_does_not_consume_the_corrected_window() {
    let mut receiver = Receiver {
        watermark: 1000,
        ..Default::default()
    };
    let peak = 87400;
    for signed in peak - WINDOW..=peak + WINDOW {
        assert!(receiver.admit(peak, signed, 0, 1));
    }
    for wall in 1001..=2201 {
        receiver.watermark = wall;
        receiver
            .seen
            .retain(|&(signed, _, _)| wall - signed <= WINDOW);
        assert!(receiver.admit(wall, wall, 0, 2));
        assert!(!receiver.admit(wall, wall, 0, 2));
    }
    assert_eq!(receiver.seen.len(), 601 + 301);
    assert!(!receiver.admit(peak + WINDOW, peak, 0, 1));
}
