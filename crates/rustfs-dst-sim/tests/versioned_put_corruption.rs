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

//! Versioned PUT recovery for rustfs/rustfs#10820.

use bytes::Bytes;
use rustfs_dst_runtime::disk::DiskIo;
use rustfs_dst_sim::{
    ecstore::{PutConditions, SimCluster, StoreError},
    topology::TopologyKind,
};

#[tokio::test]
async fn versioned_put_recovers_only_an_empty_single_drive_head() {
    let bucket = "versioned";
    let key = "key";
    let path = "versioned/key/xl.meta";
    for seed in [0, 10820, u64::MAX] {
        for (kind, damage) in [
            (TopologyKind::OneByOne, Bytes::new()),
            (TopologyKind::OneByOne, Bytes::from_static(b"damaged")),
            (TopologyKind::OneByFour, Bytes::new()),
        ] {
            let cluster = SimCluster::new(kind.spec(), seed);
            cluster.enable_bucket_versioning(bucket);
            let original = cluster
                .put_object("n1", bucket, key, b"old", PutConditions::default())
                .await
                .unwrap();
            let disks = &cluster.nodes["n1"].disks;
            for disk in disks {
                assert!(!disk.read_file(path).await.unwrap().is_empty());
                disk.write_file(path, damage.clone()).await.unwrap();
                disk.fsync_file(path).await.unwrap();
            }
            assert!(cluster.get_object("n1", bucket, key).await.is_err());

            let conditional = PutConditions {
                if_none_match_any: true,
                ..Default::default()
            };
            assert!(matches!(
                cluster
                    .put_object("n1", bucket, key, b"conditional", conditional)
                    .await,
                Err(StoreError::ReadQuorumNotMet { healthy: 0, .. })
            ));
            for disk in disks {
                assert_eq!(disk.read_file(path).await.unwrap(), damage);
            }

            let result = cluster
                .put_object("n1", bucket, key, b"replacement", PutConditions::default())
                .await;
            cluster.crash_node("n1");
            cluster.restart_node("n1");
            if kind == TopologyKind::OneByOne && damage.is_empty() {
                let put = result.unwrap();
                assert_ne!(put.version_id, original.version_id);
                let get = cluster.get_object("n1", bucket, key).await.unwrap();
                assert_eq!(get.version_id, put.version_id);
                assert_eq!(get.payload, b"replacement");
            } else {
                assert!(
                    matches!(result, Err(StoreError::ReadQuorumNotMet { healthy: 0, .. })),
                    "{kind}: {result:?}"
                );
                for disk in disks {
                    assert_eq!(disk.read_file(path).await.unwrap(), damage);
                }
            }
        }
    }
}
