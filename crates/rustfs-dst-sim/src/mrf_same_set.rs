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

use crate::{
    ecstore::{PutConditions, SimCluster, StoreError},
    oracle::ConsistencyOracle,
};
use rustfs_dst_runtime::rng::RngSource;
use rustfs_dst_runtime::{clock::Clock, disk::DiskIo};
use std::time::Duration;
#[derive(Default)]
struct Window {
    first: Option<(&'static str, u64)>,
    until: u64,
    standby: bool,
}
impl Window {
    fn fail(&mut self, key: &'static str, now: u64, object_local: bool) {
        if object_local || now < self.until {
            return;
        }
        match self.first {
            Some((other, end)) if now < end => {
                if other != key {
                    self.until = now + 2000;
                    self.first = None;
                }
            }
            _ => self.first = Some((key, now + 2000)),
        }
    }
    fn dispatch(&mut self, now: u64, pending: bool, free: usize) -> bool {
        if now < self.until {
            self.standby |= pending && free > 1;
            return false;
        }
        std::mem::take(&mut self.standby) || pending
    }
}

pub async fn run(
    cluster: &SimCluster,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
) -> u64 {
    let spec = cluster.topology;
    let width = spec.total_drives;
    let required = spec.data_shards;
    let nodes = spec.node_ids();
    let via = &nodes[0];
    let peer = nodes.last().expect("nonempty topology");
    let bucket = "same-set";
    let payload = b"acknowledged value";
    let full = format!("{bucket}/partial");
    let hash = oracle.record_submitted_payload(&full, payload);
    let rng = cluster.rng.fork("mrf-same-set");
    let shards = |key: &str, version: &str| {
        let path = format!("{bucket}/{key}/{version}/part.1");
        cluster
            .drive_slots()
            .into_iter()
            .map(|(node, drive, _)| cluster.nodes[&node].disks[drive].read_durable_file_sync(&path))
            .collect::<Vec<_>>()
    };
    // A one-data-shard layout cannot retain a nonempty sub-quorum residue.
    if required == 1 || width == spec.write_quorum {
        let put = cluster
            .put_object(via, bucket, "partial", payload, PutConditions::default())
            .await
            .expect("intact control");
        oracle.record_acked_put(&full, put.generation, put.version_id, hash);
        let (result, replies) = cluster.heal_object_observed(via, bucket, "partial").await;
        assert_eq!(result.expect("healthy"), 0);
        assert_eq!(replies, width);
        oracle.check_get_result(
            &full,
            &cluster
                .get_object(via, bucket, "partial")
                .await
                .expect("read control"),
        );
        trace.push(format!("intact:{replies}"));
        return 3;
    }
    let keep = (required / 3).max(1);
    let mut residue = Vec::new();
    for key in ["scan", "read-repair"] {
        let version = cluster
            .put_object(via, bucket, key, key.as_bytes(), PutConditions::default())
            .await
            .expect("seed")
            .version_id;
        for (node, drive, slot) in cluster.drive_slots() {
            if slot >= keep {
                assert!(
                    cluster
                        .remove_object_data_shard(&node, drive, bucket, key, &version)
                        .await
                );
                cluster.nodes[&node].disks[drive]
                    .fsync_dir(&format!("{bucket}/{key}/{version}"))
                    .await
                    .expect("persist residue");
            }
        }
        let before = shards(key, &version);
        assert_eq!(before.iter().flatten().count(), keep);
        residue.push((key, version, before));
    }
    let peer_fault = spec.nodes > 1 && width - spec.drives_per_node >= spec.write_quorum;
    let missing = if peer_fault { spec.drives_per_node } else { 1 };
    cluster.set_upgrade_parity_on_offline_drives(false);
    if peer_fault {
        cluster.crash_node(peer);
    } else {
        cluster.set_drive_offline(peer, spec.drives_per_node - 1, true);
    }
    let write = cluster
        .put_object(via, bucket, "partial", payload, PutConditions::default())
        .await
        .expect("degraded write");
    oracle.record_acked_put(&full, write.generation, write.version_id.clone(), hash);
    let mut pending = cluster.drain_mrf_intents();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].version_id, write.version_id);
    for rejoined in [false, true] {
        if rejoined {
            if peer_fault {
                cluster.restart_node(peer);
            } else {
                cluster.set_drive_offline(peer, spec.drives_per_node - 1, false);
            }
        }
        let mut window = Window::default();
        let poll = cluster
            .clock
            .now_instant()
            .saturating_add(Duration::from_millis(500));
        for (key, _, _) in &residue {
            let (result, replies) = cluster.heal_object_observed(via, bucket, key).await;
            assert!(matches!(
                result,
                Err(StoreError::UnrecoverableBitrot { .. } | StoreError::ReadQuorumNotMet { .. })
            ));
            assert_eq!(replies, if rejoined { width } else { width - missing });
            let now = cluster.clock.now_instant().as_millis();
            window.fail(key, now, replies == width);
            trace.push(format!("failure:{key}:{now}:{replies}"));
            cluster
                .clock
                .advance(Duration::from_millis(6 + rng.gen_range_usize(12) as u64));
        }
        cluster.clock.advance_to(poll);
        if !rejoined {
            assert!(!window.dispatch(poll.as_millis(), true, 1));
            assert!(!window.standby);
        }
        let admitted = window.dispatch(poll.as_millis(), !pending.is_empty(), 2);
        cluster.probes.always(
            "heal.mrf_scope",
            admitted == rejoined,
            serde_json::json!({"online":rejoined}),
        );
        assert_eq!(admitted, rejoined);
        if !rejoined {
            assert!(window.standby);
            let deadline = window.until;
            window.fail("late", deadline, false);
            assert!(window.dispatch(deadline, false, 2));
            assert!(!window.dispatch(deadline, false, 2));
        }
    }
    assert_eq!(
        shards("partial", &write.version_id)
            .iter()
            .flatten()
            .count(),
        width - missing
    );
    let intent = pending.pop().expect("eligible repair");
    trace.push(format!(
        "dispatch:{}:{}",
        intent.key,
        cluster.clock.now_instant().as_millis()
    ));
    assert_eq!(
        cluster
            .heal_object(via, &intent.bucket, &intent.key)
            .await
            .expect("repair"),
        missing
    );
    assert_eq!(
        shards("partial", &write.version_id)
            .iter()
            .flatten()
            .count(),
        width
    );
    oracle.check_get_result(
        &full,
        &cluster
            .get_object(peer, bucket, "partial")
            .await
            .expect("rejoined read"),
    );
    for (key, version, before) in residue {
        assert_eq!(shards(key, &version), before);
    }
    9
}
