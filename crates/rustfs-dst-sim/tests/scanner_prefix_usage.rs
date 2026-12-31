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

//! Model one process reading two per-set snapshots. The payload contains
//! one byte count per prefix. Disk metrics independently count actual reads.

use bytes::Bytes;
use rustfs_dst_runtime::{
    clock::SimClock,
    disk::{DiskIo, DiskPerfConfig, IoClass, SimDiskIo, with_io_class},
    rng::SimRng,
};
use rustfs_dst_sim::scanner::legacy_bucket_usage_cache_path;
use std::{
    collections::BTreeMap,
    sync::Arc,
    task::{Context, Waker},
    time::Duration,
};
use tokio::{
    sync::{Barrier, OnceCell, oneshot},
    task::JoinHandle,
    time::timeout,
};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Query {
    incarnation: u64,
    prefix: &'static str,
    limit: usize,
}

const LOGS: Query = Query {
    incarnation: 1,
    prefix: "logs",
    limit: 10,
};

struct Node {
    sets: [SimDiskIo; 2],
    slots: BTreeMap<Query, Arc<OnceCell<u64>>>,
}

impl Node {
    async fn new() -> Self {
        let clock = SimClock::new().with_auto_advance(true);
        let sets = [1, 2].map(|seed| {
            SimDiskIo::new_with_perf(
                format!("set-{seed}"),
                SimRng::from_seed(seed),
                clock.clone(),
                DiskPerfConfig::hdd_default(),
            )
        });
        let node = Self {
            sets,
            slots: BTreeMap::new(),
        };
        node.write_snapshots(10).await;
        node
    }

    async fn write_snapshots(&self, logs: u8) {
        let path = legacy_bucket_usage_cache_path("data");
        let (parent, _) = path.rsplit_once('/').unwrap();
        with_io_class(IoClass::ForegroundWrite, async {
            for (set, extra) in self.sets.iter().zip([1, 2]) {
                set.create_dir_all(parent).await.unwrap();
                set.write_file(&path, Bytes::from(vec![logs + extra, extra]))
                    .await
                    .unwrap();
            }
        })
        .await;
    }

    fn reads(&self) -> [usize; 2] {
        self.sets
            .each_ref()
            .map(|disk| disk.metrics_snapshot().fg_read_latencies_ns.len())
    }

    // The cell belongs to this reservation. Removing the map entry detaches
    // all earlier readers, even when the replacement has the same key.
    fn query(
        &mut self,
        key: Query,
        pause: Option<Arc<Barrier>>,
    ) -> impl Future<Output = u64> + use<> {
        let slot = self.slots.entry(key).or_default().clone();
        let sets = self.sets.clone();
        async move {
            *slot
                .get_or_init(|| async {
                    let path = legacy_bucket_usage_cache_path("data");
                    let mut total = 0;
                    for disk in sets {
                        let snapshot = disk.read_file(&path).await.unwrap();
                        total += u64::from(snapshot[usize::from(key.prefix != "logs")]);
                    }
                    if let Some(gate) = pause {
                        gate.wait().await;
                        gate.wait().await;
                    }
                    total
                })
                .await
        }
    }

    async fn pause_before_publish(&mut self) -> (Arc<Barrier>, JoinHandle<u64>) {
        let gate = Arc::new(Barrier::new(2));
        let task = tokio::spawn(self.query(LOGS, Some(gate.clone())));
        timeout(Duration::from_secs(1), gate.wait())
            .await
            .expect("loader must reach publication");
        (gate, task)
    }
}

// Force every caller to enter the cold path before any disk read can finish.
// SimDiskIo yields on entry. No sleep or scheduler timing decides the overlap.
async fn burst(independent: bool) -> [usize; 2] {
    let mut node = Node::new().await;
    let mut requests = Vec::new();
    for _ in 0..32 {
        if independent {
            node.slots.remove(&LOGS);
        }
        let mut request = Box::pin(node.query(LOGS, None));
        assert!(
            request
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        requests.push(request);
    }
    for request in requests {
        assert_eq!(timeout(Duration::from_secs(1), request).await.unwrap(), 23);
    }
    assert_eq!(node.query(LOGS, None).await, 23);
    node.reads()
}

#[tokio::test(start_paused = true)]
async fn cold_burst_shares_one_read_per_set() {
    assert_eq!(burst(false).await, [1, 1]);
    // Negative control: one independent computation per overlapping request.
    assert_eq!(burst(true).await, [32, 32]);
}

#[tokio::test(start_paused = true)]
async fn cancellation_wakes_a_waiter_to_read_fresh_snapshots() {
    let mut node = Node::new().await;
    let (_gate, leader) = node.pause_before_publish().await;
    node.write_snapshots(20).await;
    let (ack, waiting) = oneshot::channel();
    let query = node.query(LOGS, None);
    let waiter = tokio::spawn(async move {
        tokio::pin!(query);
        // Poll the follower to Pending with its real task waker before cancellation.
        tokio::select! {
            biased;
            _ = &mut query => panic!("published while loader was paused"),
            _ = std::future::ready(()) => ack.send(()).unwrap(),
        }
        query.await
    });
    waiting.await.unwrap();
    leader.abort();
    assert!(leader.await.unwrap_err().is_cancelled());
    assert_eq!(
        timeout(Duration::from_secs(1), waiter)
            .await
            .unwrap()
            .unwrap(),
        43
    );
    assert_eq!(node.query(LOGS, None).await, 43);
    assert_eq!(node.reads(), [2, 2]);
}

#[tokio::test(start_paused = true)]
async fn independent_queries_progress_during_a_cold_load() {
    let mut node = Node::new().await;
    let (gate, leader) = node.pause_before_publish().await;
    node.write_snapshots(20).await;
    let images = Query {
        prefix: "images",
        ..LOGS
    };
    let smaller = Query { limit: 1, ..LOGS };
    let recreated = Query {
        incarnation: 2,
        ..LOGS
    };
    for (query, expected) in [(images, 3), (smaller, 43), (recreated, 43)] {
        let result = timeout(Duration::from_secs(1), node.query(query, None)).await;
        assert_eq!(result.expect("independent key must progress"), expected);
    }
    gate.wait().await;
    assert_eq!(leader.await.unwrap(), 23);
    assert_eq!(node.query(recreated, None).await, 43);
    assert_eq!(node.reads(), [4, 4]);
}

#[tokio::test(start_paused = true)]
async fn invalidation_fences_old_result_in_both_completion_orders() {
    for old_first in [false, true] {
        let mut node = Node::new().await;
        let (old_gate, old) = node.pause_before_publish().await;
        node.slots.remove(&LOGS);
        node.write_snapshots(20).await;
        let (new_gate, new) = node.pause_before_publish().await;
        let mut schedule = [(old_gate, old, 23), (new_gate, new, 43)];
        if !old_first {
            schedule.reverse();
        }
        for (gate, task, expected) in schedule {
            gate.wait().await;
            assert_eq!(task.await.unwrap(), expected);
        }
        assert_eq!(node.query(LOGS, None).await, 43);
        assert_eq!(node.reads(), [2, 2]);
    }
}
