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
    topology::TopologyKind,
};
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
    fn dispatch(&mut self, now: u64, pending: bool) -> bool {
        if now < self.until {
            self.standby |= pending;
            return false;
        }
        std::mem::take(&mut self.standby) || pending
    }
}
pub async fn run(seed: u64, trace: &mut Vec<String>) -> u64 {
    let gap_ms = match seed % 3 {
        0 => 6,
        1 => 10,
        _ => 17,
    };
    let cluster = SimCluster::new(TopologyKind::FourByFour.spec(), seed);
    let bucket = "same-set";
    let mut residue = Vec::new();
    for key in ["scan", "read-repair"] {
        let version = cluster
            .put_object("n1", bucket, key, key.as_bytes(), PutConditions::default())
            .await
            .expect("commit original object")
            .version_id;
        for (node, drive, slot) in cluster.drive_slots() {
            if slot % 4 != 0 {
                assert!(
                    cluster
                        .remove_object_data_shard(&node, drive, bucket, key, &version)
                        .await
                );
                cluster.nodes[&node].disks[drive]
                    .fsync_dir(&format!("{bucket}/{key}/{version}"))
                    .await
                    .expect("persist the missing shard across restart");
            }
        }
        residue.push((key, version));
    }
    cluster.set_upgrade_parity_on_offline_drives(false);
    cluster.crash_node("n4");
    let payload = b"acknowledged while a peer was offline";
    let write = cluster
        .put_object("n1", bucket, "partial", payload, PutConditions::default())
        .await
        .expect("twelve drives accept the write");
    cluster.restart_node("n4");
    let mut pending = cluster.drain_mrf_intents();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].version_id, write.version_id);
    let mut real = Window::default();
    let mut outage = Window::default();
    let shards = |key: &str, version: &str| {
        let path = format!("{bucket}/{key}/{version}/part.1");
        cluster
            .drive_slots()
            .into_iter()
            .map(|(node, drive, _)| cluster.nodes[&node].disks[drive].read_durable_file_sync(&path))
            .collect::<Vec<_>>()
    };
    let before: Vec<_> = residue.iter().map(|(k, v)| shards(k, v)).collect();
    assert!(
        before
            .iter()
            .all(|copies| copies.iter().flatten().count() == 4)
    );
    assert_eq!(
        shards("partial", &write.version_id)
            .iter()
            .flatten()
            .count(),
        12
    );
    let first_poll = cluster
        .clock
        .now_instant()
        .saturating_add(Duration::from_millis(500));
    for (key, _) in &residue {
        assert!(matches!(
            cluster.heal_object("n1", bucket, key).await,
            Err(StoreError::UnrecoverableBitrot {
                healthy: 4,
                required: 12,
                ..
            }) | Err(StoreError::ReadQuorumNotMet {
                healthy: 4,
                required: 12
            })
        ));
        let now = cluster.clock.now_instant().as_millis();
        real.fail(
            key,
            now,
            cluster
                .nodes
                .values()
                .all(|node| node.disks.iter().all(|disk| !disk.is_offline())),
        );
        outage.fail(key, now, false);
        trace.push(format!("failure:{key}:{now}"));
        cluster.clock.advance(Duration::from_millis(gap_ms));
    }
    assert!(cluster.clock.now_instant() < first_poll);
    cluster.clock.advance_to(first_poll);
    let poll = first_poll.as_millis();
    assert!(!outage.dispatch(poll, true));
    assert!(outage.standby);
    assert!(outage.dispatch(outage.until, false));
    assert!(!outage.standby);
    assert!(real.dispatch(poll, true));
    let intent = pending.pop().expect("eligible MRF");
    trace.push(format!("dispatch:{}:{poll}:{}", intent.key, outage.until));
    assert_eq!(
        cluster
            .heal_object("n1", &intent.bucket, &intent.key)
            .await
            .expect("repair after rejoin"),
        4
    );
    assert_eq!(
        shards("partial", &write.version_id)
            .iter()
            .flatten()
            .count(),
        16
    );
    assert_eq!(
        cluster
            .get_object("n4", bucket, "partial")
            .await
            .expect("read from returning peer")
            .payload,
        payload
    );
    for ((key, version), original) in residue.iter().zip(before) {
        assert_eq!(shards(key, version), original);
    }
    6
}
