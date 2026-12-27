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

//! Adversarial verification of versioned PUT recovery on corrupt `xl.meta`
//! heads (`rustfs/rustfs#10820`, `#10824`).

use std::time::Duration;

use bytes::Bytes;
use rustfs_dst_runtime::disk::{DiskError, DiskIo};
use rustfs_dst_sim::{
    ecstore::{PutConditions, SimCluster, StoreError},
    lock::DEFAULT_MAX_LEASE_TTL_MS,
    topology::TopologyKind,
};

#[tokio::test]
async fn versioned_put_recovers_empty_single_drive_head_and_resets_history() {
    let bucket = "versioned";
    let key = "key";
    let obj_dir = "versioned/key";
    let meta_path = "versioned/key/xl.meta";
    let versions_path = "versioned/key/versions.json";

    for seed in [0, 10820, u64::MAX] {
        let cluster = SimCluster::new(TopologyKind::OneByOne.spec(), seed);
        cluster.enable_bucket_versioning(bucket);

        let v1 = cluster
            .put_object("n1", bucket, key, b"v1-old", PutConditions::default())
            .await
            .unwrap();
        let v2 = cluster
            .put_object("n1", bucket, key, b"v2-old", PutConditions::default())
            .await
            .unwrap();
        assert_eq!(v1.generation, 1);
        assert_eq!(v2.generation, 2);

        let initial_versions = cluster
            .list_object_versions("n1", bucket, key)
            .await
            .unwrap();
        assert_eq!(
            initial_versions
                .iter()
                .map(|v| (v.generation, v.version_id.as_str()))
                .collect::<Vec<_>>(),
            vec![(1, v1.version_id.as_str()), (2, v2.version_id.as_str())]
        );

        let disk = &cluster.nodes["n1"].disks[0];
        assert!(!disk.read_file(meta_path).await.unwrap().is_empty());
        let versions_before = disk.read_file(versions_path).await.unwrap();

        // Truncate the single drive's `xl.meta` to 0 bytes while `versions.json`
        // still holds historical `[v1, v2]`.
        disk.write_file(meta_path, Bytes::new()).await.unwrap();
        disk.fsync_file(meta_path).await.unwrap();
        assert!(cluster.get_object("n1", bucket, key).await.is_err());

        // Every conditional PUT (`If-None-Match: *`, `If-None-Match: <etag>`,
        // `If-Match`) and `delete_object` (delete marker) must fail closed
        // without mutating `xl.meta` or `versions.json`.
        for blocked_cond in [
            PutConditions {
                if_none_match_any: true,
                ..Default::default()
            },
            PutConditions {
                if_none_match_etag: Some(format!("\"{}\"", v2.payload_sha256)),
                ..Default::default()
            },
            PutConditions {
                if_none_match_etag: Some("\"deadbeef\"".to_string()),
                ..Default::default()
            },
            PutConditions {
                if_match_sha256: Some(v2.payload_sha256.clone()),
                ..Default::default()
            },
        ] {
            let err = cluster
                .put_object("n1", bucket, key, b"conditional", blocked_cond)
                .await;
            assert!(
                matches!(
                    err,
                    Err(StoreError::ReadQuorumNotMet {
                        healthy: 0,
                        required: 1,
                    })
                ),
                "seed={seed}: expected ReadQuorumNotMet on conditional PUT, got {err:?}"
            );
            assert!(disk.read_file(meta_path).await.unwrap().is_empty());
            assert_eq!(
                disk.read_file(versions_path).await.unwrap(),
                versions_before
            );
        }

        let del_err = cluster.delete_object("n1", bucket, key).await;
        assert!(
            matches!(
                del_err,
                Err(StoreError::ReadQuorumNotMet {
                    healthy: 0,
                    required: 1,
                })
            ),
            "seed={seed}: expected ReadQuorumNotMet on delete_object, got {del_err:?}"
        );
        assert!(disk.read_file(meta_path).await.unwrap().is_empty());
        assert_eq!(
            disk.read_file(versions_path).await.unwrap(),
            versions_before
        );

        // Unconditional recovery PUT (`v3`) must rebuild a fresh 1-entry index,
        // discarding unrecoverable `v1`/`v2` history so `gen=1` does not sort
        // behind stale `gen=2` entries.
        let v3 = cluster
            .put_object("n1", bucket, key, b"v3-recovered", PutConditions::default())
            .await
            .unwrap();
        assert_eq!(v3.generation, 1);
        assert_ne!(v3.version_id, v1.version_id);
        assert_ne!(v3.version_id, v2.version_id);

        cluster.crash_node("n1");
        cluster.restart_node("n1");

        let post_v3_versions = cluster
            .list_object_versions("n1", bucket, key)
            .await
            .unwrap();
        assert_eq!(
            post_v3_versions
                .iter()
                .map(|v| (v.generation, v.version_id.as_str(), v.is_delete_marker))
                .collect::<Vec<_>>(),
            vec![(1, v3.version_id.as_str(), false)],
            "seed={seed}: recovery PUT must reset versions.json to [v3]"
        );

        // Advance virtual clock past post-crash lease recovery grace before follow-up PUT (`v4`).
        cluster
            .clock
            .advance(Duration::from_millis(DEFAULT_MAX_LEASE_TTL_MS + 1_000));
        let v4 = cluster
            .put_object("n1", bucket, key, b"v4-followup", PutConditions::default())
            .await
            .unwrap();
        assert_eq!(v4.generation, 2);
        assert_ne!(v4.version_id, v3.version_id);
        assert_ne!(v4.version_id, v1.version_id);
        assert_ne!(v4.version_id, v2.version_id);

        cluster.crash_node("n1");
        cluster.restart_node("n1");

        let post_v4_versions = cluster
            .list_object_versions("n1", bucket, key)
            .await
            .unwrap();
        assert_eq!(
            post_v4_versions
                .iter()
                .map(|v| (v.generation, v.version_id.as_str(), v.is_delete_marker))
                .collect::<Vec<_>>(),
            vec![
                (1, v3.version_id.as_str(), false),
                (2, v4.version_id.as_str(), false),
            ],
            "seed={seed}: expected strictly [v3, v4] with no stale v1/v2 sort inversion"
        );

        let head = cluster.get_object("n1", bucket, key).await.unwrap();
        assert_eq!(head.version_id, v4.version_id);
        assert_eq!(head.payload, b"v4-followup");

        let got_v3 = cluster
            .get_object_version("n1", bucket, key, &v3.version_id)
            .await
            .unwrap();
        assert_eq!(got_v3.payload, b"v3-recovered");

        let got_v4 = cluster
            .get_object_version("n1", bucket, key, &v4.version_id)
            .await
            .unwrap();
        assert_eq!(got_v4.payload, b"v4-followup");

        assert!(matches!(
            cluster
                .get_object_version("n1", bucket, key, &v1.version_id)
                .await,
            Err(StoreError::NotFound(_))
        ));
        assert!(matches!(
            cluster
                .get_object_version("n1", bucket, key, &v2.version_id)
                .await,
            Err(StoreError::NotFound(_))
        ));
        assert!(
            cluster.verify_no_torn_meta_or_data(bucket, key).is_empty(),
            "unexpected torn state under {obj_dir}"
        );
    }
}

#[tokio::test]
async fn versioned_put_rejects_nonempty_single_drive_and_corrupt_multidrive_heads() {
    let bucket = "versioned";
    let key = "key";
    let meta_path = "versioned/key/xl.meta";

    for seed in [0, 10820, u64::MAX] {
        for (kind, damage, required) in [
            (TopologyKind::OneByOne, Bytes::from_static(b"damaged"), 1),
            (TopologyKind::OneByFour, Bytes::new(), 2),
            (TopologyKind::OneByFour, Bytes::from_static(b"damaged"), 2),
            (TopologyKind::ThreeByOne, Bytes::new(), 2),
        ] {
            let spec = kind.spec();
            let cluster = SimCluster::new(spec, seed);
            cluster.enable_bucket_versioning(bucket);
            cluster
                .put_object("n1", bucket, key, b"v1", PutConditions::default())
                .await
                .unwrap();
            cluster
                .put_object("n1", bucket, key, b"v2", PutConditions::default())
                .await
                .unwrap();

            for node_id in spec.node_ids() {
                for disk in &cluster.nodes[&node_id].disks {
                    assert!(!disk.read_file(meta_path).await.unwrap().is_empty());
                    disk.write_file(meta_path, damage.clone()).await.unwrap();
                    disk.fsync_file(meta_path).await.unwrap();
                }
            }

            let put_res = cluster
                .put_object("n1", bucket, key, b"replacement", PutConditions::default())
                .await;
            assert!(
                matches!(
                    put_res,
                    Err(StoreError::ReadQuorumNotMet {
                        healthy: 0,
                        required: req,
                    }) if req == required
                ),
                "seed={seed} {kind}: {put_res:?}"
            );

            let del_res = cluster.delete_object("n1", bucket, key).await;
            assert!(
                matches!(
                    del_res,
                    Err(StoreError::ReadQuorumNotMet {
                        healthy: 0,
                        required: req,
                    }) if req == required
                ),
                "seed={seed} {kind} delete_object: {del_res:?}"
            );

            for node_id in spec.node_ids() {
                cluster.crash_node(&node_id);
                cluster.restart_node(&node_id);
                for disk in &cluster.nodes[&node_id].disks {
                    assert_eq!(disk.read_file(meta_path).await.unwrap(), damage);
                }
            }
        }
    }
}

#[tokio::test]
async fn versioned_put_rejects_mixed_not_found_and_corrupt_meta_on_multidrive_sets() {
    let bucket = "versioned";
    let key = "key";
    let obj_dir = "versioned/key";
    let meta_path = "versioned/key/xl.meta";

    for seed in [0, 10820, u64::MAX] {
        for damage in [Bytes::new(), Bytes::from_static(b"damaged")] {
            // 1x4 (R=2, W=3): test 0 Found + 1 CorruptMeta + 3 NotFound (`healthy: 0`)
            // and 1 Found + 1 CorruptMeta + 2 NotFound (`healthy: 1`).
            for surviving_found in [0usize, 1usize] {
                let cluster = SimCluster::new(TopologyKind::OneByFour.spec(), seed);
                cluster.enable_bucket_versioning(bucket);
                cluster
                    .put_object("n1", bucket, key, b"v1", PutConditions::default())
                    .await
                    .unwrap();

                let disks = &cluster.nodes["n1"].disks;
                let mut valid_snapshots = Vec::new();
                for (idx, disk) in disks.iter().enumerate() {
                    if idx < surviving_found {
                        valid_snapshots.push((idx, disk.read_file(meta_path).await.unwrap()));
                    } else if idx == surviving_found {
                        disk.write_file(meta_path, damage.clone()).await.unwrap();
                        disk.fsync_file(meta_path).await.unwrap();
                    } else {
                        disk.remove_file(meta_path).await.unwrap();
                        disk.fsync_dir(obj_dir).await.unwrap();
                    }
                }

                let put_res = cluster
                    .put_object("n1", bucket, key, b"overwrite", PutConditions::default())
                    .await;
                assert!(
                    matches!(
                        put_res,
                        Err(StoreError::ReadQuorumNotMet {
                            healthy,
                            required: 2,
                        }) if healthy == surviving_found
                    ),
                    "seed={seed} 1x4 surviving_found={surviving_found} empty={}: {put_res:?}",
                    damage.is_empty()
                );

                let del_res = cluster.delete_object("n1", bucket, key).await;
                assert!(
                    matches!(
                        del_res,
                        Err(StoreError::ReadQuorumNotMet {
                            healthy,
                            required: 2,
                        }) if healthy == surviving_found
                    ),
                    "seed={seed} 1x4 delete surviving_found={surviving_found}: {del_res:?}"
                );

                for (idx, snap) in valid_snapshots {
                    assert_eq!(disks[idx].read_file(meta_path).await.unwrap(), snap);
                }
                assert_eq!(
                    disks[surviving_found].read_file(meta_path).await.unwrap(),
                    damage
                );
                for disk in &disks[(surviving_found + 1)..] {
                    assert!(matches!(
                        disk.read_file(meta_path).await,
                        Err(DiskError::NotFound(_))
                    ));
                }
            }

            // 3x1 (R=2, W=2): test 0 Found + 1 CorruptMeta + 2 NotFound (`healthy: 0`)
            // and 1 Found + 1 CorruptMeta + 1 NotFound (`healthy: 1`).
            for surviving_found in [0usize, 1usize] {
                let spec = TopologyKind::ThreeByOne.spec();
                let cluster = SimCluster::new(spec, seed);
                cluster.enable_bucket_versioning(bucket);
                cluster
                    .put_object("n1", bucket, key, b"v1", PutConditions::default())
                    .await
                    .unwrap();

                let node_ids = spec.node_ids();
                let mut valid_snapshots = Vec::new();
                for (idx, node_id) in node_ids.iter().enumerate() {
                    let disk = &cluster.nodes[node_id].disks[0];
                    if idx < surviving_found {
                        valid_snapshots
                            .push((node_id.clone(), disk.read_file(meta_path).await.unwrap()));
                    } else if idx == surviving_found {
                        disk.write_file(meta_path, damage.clone()).await.unwrap();
                        disk.fsync_file(meta_path).await.unwrap();
                    } else {
                        disk.remove_file(meta_path).await.unwrap();
                        disk.fsync_dir(obj_dir).await.unwrap();
                    }
                }

                let put_res = cluster
                    .put_object("n1", bucket, key, b"overwrite", PutConditions::default())
                    .await;
                assert!(
                    matches!(
                        put_res,
                        Err(StoreError::ReadQuorumNotMet {
                            healthy,
                            required: 2,
                        }) if healthy == surviving_found
                    ),
                    "seed={seed} 3x1 surviving_found={surviving_found} empty={}: {put_res:?}",
                    damage.is_empty()
                );

                let del_res = cluster.delete_object("n1", bucket, key).await;
                assert!(
                    matches!(
                        del_res,
                        Err(StoreError::ReadQuorumNotMet {
                            healthy,
                            required: 2,
                        }) if healthy == surviving_found
                    ),
                    "seed={seed} 3x1 delete surviving_found={surviving_found}: {del_res:?}"
                );

                for (node_id, snap) in valid_snapshots {
                    assert_eq!(
                        cluster.nodes[&node_id].disks[0]
                            .read_file(meta_path)
                            .await
                            .unwrap(),
                        snap
                    );
                }
                let corrupt_node = &node_ids[surviving_found];
                assert_eq!(
                    cluster.nodes[corrupt_node].disks[0]
                        .read_file(meta_path)
                        .await
                        .unwrap(),
                    damage
                );
                for missing_node in &node_ids[(surviving_found + 1)..] {
                    assert!(matches!(
                        cluster.nodes[missing_node].disks[0]
                            .read_file(meta_path)
                            .await,
                        Err(DiskError::NotFound(_))
                    ));
                }
            }

            // Boundary control on 1x4 (R=2): 2 Found + 1 CorruptMeta + 1 NotFound
            // meets read quorum from healthy Found witnesses and advances to gen=2
            // without resetting historical `v1`.
            let cluster = SimCluster::new(TopologyKind::OneByFour.spec(), seed);
            cluster.enable_bucket_versioning(bucket);
            let v1 = cluster
                .put_object("n1", bucket, key, b"v1", PutConditions::default())
                .await
                .unwrap();
            let disks = &cluster.nodes["n1"].disks;
            disks[2]
                .write_file(meta_path, damage.clone())
                .await
                .unwrap();
            disks[2].fsync_file(meta_path).await.unwrap();
            disks[3].remove_file(meta_path).await.unwrap();
            disks[3].fsync_dir(obj_dir).await.unwrap();

            let v2 = cluster
                .put_object("n1", bucket, key, b"v2", PutConditions::default())
                .await
                .unwrap();
            assert_eq!(v2.generation, 2);
            let versions = cluster
                .list_object_versions("n1", bucket, key)
                .await
                .unwrap();
            assert_eq!(
                versions
                    .iter()
                    .map(|v| (v.generation, v.version_id.as_str()))
                    .collect::<Vec<_>>(),
                vec![(1, v1.version_id.as_str()), (2, v2.version_id.as_str())]
            );
        }
    }
}
