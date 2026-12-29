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

//! Whole-object model of the exact-quorum integrity boundary in rustfs/rustfs#11037.

use rustfs_dst_sim::{
    ecstore::{PutConditions, SimCluster, StoreError},
    topology::TopologyKind,
};

#[tokio::test]
async fn exact_quorum_rejects_a_self_consistent_stale_shard_before_read_or_repair() {
    // Leave both data shards, or one data shard and one parity shard.
    for missing in [[2, 3], [1, 3]] {
        let cluster = SimCluster::new(TopologyKind::OneByFour.spec(), 11037);
        let payload = b"new data | tail!";
        let donor = cluster
            .put_object(
                "n1",
                "bkt",
                "old",
                b"old data | tail!",
                PutConditions::default(),
            )
            .await
            .expect("seed donor");
        let current = cluster
            .put_object("n1", "bkt", "live", payload, PutConditions::default())
            .await
            .expect("commit current object");

        // Keep all metadata votes. Taking drives offline would fail the
        // metadata quorum check before the decoder sees either survivor.
        for slot in missing {
            assert!(
                cluster
                    .remove_object_data_shard("n1", slot, "bkt", "live", &current.version_id)
                    .await
            );
        }
        let read = cluster
            .get_object("n1", "bkt", "live")
            .await
            .expect("valid quorum");
        assert_eq!(read.payload, payload);
        cluster
            .swap_shard_from_donor_forged_checksum(
                "n1",
                0,
                "bkt",
                "live",
                &current.version_id,
                "old",
                &donor.version_id,
            )
            .await
            .expect("replace data and its local checksum");

        let before = cluster.all_durable_state_hash();
        assert!(matches!(
            cluster.get_object("n1", "bkt", "live").await,
            Err(StoreError::Internal(message)) if message == "reconstructed payload digest mismatch"
        ));
        let repair = cluster.heal_object("n1", "bkt", "live").await;
        assert_eq!(
            cluster.all_durable_state_hash(),
            before,
            "repair changed durable state: {repair:?}"
        );
        assert!(matches!(
            repair,
            Err(StoreError::UnrecoverableBitrot { required: 2, .. })
        ));

        // The unflushed unlinks disappear on restart. Original redundancy
        // must still localize and repair the one durable donor shard.
        cluster.crash_node("n1");
        cluster.restart_node("n1");
        assert_eq!(cluster.heal_object("n1", "bkt", "live").await.unwrap(), 1);
        assert_eq!(
            cluster
                .get_object("n1", "bkt", "live")
                .await
                .unwrap()
                .payload,
            payload
        );
    }
}
