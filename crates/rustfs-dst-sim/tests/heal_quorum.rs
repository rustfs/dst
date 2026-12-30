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

//! Model coverage for rustfs/rustfs#10164 and #11068 (EC 12+4) and #10671 (EC 2+1).

use rustfs_dst_runtime::{clock::Clock, disk::DiskIo};
use rustfs_dst_sim::{
    ecstore::{PutConditions, SimCluster, StoreError},
    topology::TopologyKind,
};
use std::{collections::BTreeSet, time::Duration};

// The simulator supplies physical evidence. The production MRF gate exercises
// the scheduler and replay ledger against the same set geometry.
#[tokio::test]
async fn four_shard_residue_does_not_prevent_same_set_recovery_after_rejoin() {
    for (seed, gap_ms) in [(0, 6), (11068, 10), (u64::MAX, 17)] {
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
        let shards = |key: &str, version: &str| {
            let path = format!("{bucket}/{key}/{version}/part.1");
            cluster
                .drive_slots()
                .into_iter()
                .map(|(node, drive, _)| {
                    cluster.nodes[&node].disks[drive].read_durable_file_sync(&path)
                })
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
            cluster.clock.advance(Duration::from_millis(gap_ms));
        }
        assert!(cluster.clock.now_instant() < first_poll);
        cluster.clock.advance_to(first_poll);
        assert_eq!(
            cluster
                .heal_object("n1", bucket, "partial")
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
    }
}

#[tokio::test]
async fn quorum_boundary_preserves_repairs_and_healthy_set_progress() {
    for seed in [0, 10164, u64::MAX] {
        let topology = TopologyKind::FourByFour.spec();
        let degraded = SimCluster::new(topology, seed);
        let healthy = SimCluster::new(topology, seed ^ 1);
        let nodes = topology.node_ids();
        let peer = &nodes[3];
        let coordinator = &nodes[0];
        let bucket = "heal-quorum";
        let payload = b"durable value";
        let mut pending = BTreeSet::from(["first", "second"]);

        for key in ["first", "second", "canary"] {
            let put = degraded
                .put_object(coordinator, bucket, key, payload, PutConditions::default())
                .await
                .expect("seed committed value before outage");
            if pending.contains(key) {
                assert!(degraded.inject_object_bitrot(
                    coordinator,
                    0,
                    bucket,
                    key,
                    &put.version_id
                ));
            }
        }

        degraded.crash_node(peer);
        for key in &pending {
            assert!(matches!(
                degraded.heal_object(coordinator, bucket, key).await,
                Err(StoreError::ReadQuorumNotMet {
                    healthy: 11,
                    required: 12
                }) | Err(StoreError::UnrecoverableBitrot {
                    healthy: 11,
                    required: 12,
                    ..
                })
            ));
        }
        assert_eq!(
            pending.len(),
            2,
            "failed attempts do not discharge responsibility"
        );

        let cooldown = degraded
            .clock
            .now_instant()
            .saturating_add(Duration::from_secs(2));
        assert!(degraded.clock.now_instant() < cooldown);
        degraded
            .get_object(coordinator, bucket, "canary")
            .await
            .expect("an intact object still has a quorum on the degraded set");
        let put = healthy
            .put_object(
                coordinator,
                bucket,
                "repairable",
                payload,
                PutConditions::default(),
            )
            .await
            .expect("healthy set continues to accept writes");
        assert!(healthy.inject_object_bitrot(
            coordinator,
            0,
            bucket,
            "repairable",
            &put.version_id
        ));
        assert_eq!(
            healthy
                .heal_object(coordinator, bucket, "repairable")
                .await
                .expect("healthy set repairs"),
            1
        );

        degraded.restart_node(peer);
        degraded.clock.advance_to(cooldown);
        for key in ["first", "second"] {
            assert_eq!(
                degraded
                    .heal_object(coordinator, bucket, key)
                    .await
                    .expect("repair after rejoin"),
                1
            );
            assert!(
                pending.remove(key),
                "successful repair retires the exact obligation"
            );
        }
        assert!(pending.is_empty());
    }
}

#[tokio::test]
async fn replacement_after_quorum_delete_keeps_stale_config_isolated() {
    let bucket = ".rustfs.sys";
    let deleted = "config/iam/users/deleted/identity.json";
    let live = "config/iam/format.json";
    let damaged = "config/iam/users/live/identity.json";
    let meta = format!("{bucket}/{deleted}/xl.meta");

    for (seed, keep_watermark) in [0, 10671, u64::MAX]
        .into_iter()
        .flat_map(|seed| [(seed, true), (seed, false)])
    {
        let cluster = SimCluster::new(TopologyKind::ThreeByOne.spec(), seed);
        let target = &cluster.nodes["n1"].disks[0];
        let source = &cluster.nodes["n2"].disks[0];
        let lagging = &cluster.nodes["n3"].disks[0];
        for key in [deleted, live, damaged] {
            cluster
                .put_object("n1", bucket, key, key.as_bytes(), PutConditions::default())
                .await
                .expect("seed all three drives");
        }
        let damaged_version = cluster
            .get_object("n2", bucket, damaged)
            .await
            .expect("read control")
            .version_id;
        let original = lagging
            .read_durable_file_sync(&meta)
            .expect("original metadata");
        cluster.crash_node("n3");
        cluster
            .delete_object_unversioned_absence("n1", bucket, deleted)
            .await
            .expect("two drives acknowledge deletion");
        cluster.restart_node("n3");
        for node in ["n1", "n2", "n3"] {
            cluster.crash_node(node);
            cluster.restart_node(node);
        }
        assert_eq!(target.read_durable_file_sync(&meta), None);
        assert_eq!(source.read_durable_file_sync(&meta), None);
        assert_eq!(
            lagging.read_durable_file_sync(&meta),
            Some(original.clone())
        );
        cluster.wipe_drive("n1", 0);

        // Withhold the only remaining delete witness. The blank target and
        // one positive source alone cannot distinguish both histories.
        cluster.crash_node("n2");
        for key in [deleted, live] {
            assert!(matches!(
                cluster.heal_object("n3", bucket, key).await,
                Err(StoreError::ReadQuorumNotMet {
                    healthy: 1,
                    required: 2
                })
            ));
        }
        cluster.restart_node("n2");

        // The simulator adds a delete watermark beyond the scenario's evidence.
        // Exercise the source without that shortcut as well.
        if !keep_watermark {
            let dir = ".rustfs.sys/delete-watermarks/.rustfs.sys";
            assert_eq!(source.list_dir(dir).await.expect("delete witness").len(), 1);
            source
                .remove_dir_all(dir)
                .await
                .expect("exclude the simulator's delete witness");
            source
                .fsync_dir(".rustfs.sys/delete-watermarks")
                .await
                .expect("persist the fixture without the witness");
        }
        assert!(cluster.inject_object_bitrot("n3", 0, bucket, damaged, &damaged_version));
        assert!(matches!(
            cluster.heal_object("n2", bucket, damaged).await,
            Err(StoreError::UnrecoverableBitrot {
                healthy: 1,
                required: 2,
                ..
            })
        ));
        assert_eq!(
            cluster
                .heal_object("n2", bucket, deleted)
                .await
                .expect("no repair for the singleton"),
            0
        );
        assert_eq!(
            cluster
                .heal_object("n2", bucket, live)
                .await
                .expect("repair the live control"),
            1
        );

        cluster.crash_node("n1");
        cluster.restart_node("n1");
        assert_eq!(target.read_durable_file_sync(&meta), None);
        assert_eq!(source.read_durable_file_sync(&meta), None);
        assert_eq!(lagging.read_durable_file_sync(&meta), Some(original));
        assert!(matches!(
            cluster.get_object("n3", bucket, deleted).await,
            Err(StoreError::NotFound(_))
        ));
        cluster.crash_node("n3");
        let got = cluster
            .get_object("n1", bucket, live)
            .await
            .expect("replacement supplies the second shard");
        assert_eq!(got.payload, live.as_bytes());
    }
}
