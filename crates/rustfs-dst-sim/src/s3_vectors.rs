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

//! S3 Vectors publication model. Immutable row logs stand in for Lance snapshots.
//! A single conditional catalog rename serializes writers and compaction. This
//! checks recovery and exact filtered reads against the last committed snapshot.

use rustfs_dst_faults::probe::ProbeRegistry;
use rustfs_dst_runtime::disk::{DiskError, DiskIo, SimDiskIo};
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

const HEAD: &str = "vectors/head";
const STAGED: &str = "vectors/staged";
type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Head {
    incarnation: u64,
    version: u64,
    manifest: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Vector {
    coordinates: [u8; 2],
    group: u8,
}

// A None entry is a tombstone. A pinned reader keeps its immutable manifest.
type Entry = (u8, Option<Vector>);
type Log = Vec<Entry>;
type Rows = BTreeMap<u8, Vector>;

fn visible(log: &[Entry]) -> Rows {
    let mut seen = BTreeSet::new();
    log.iter()
        .rev()
        .filter(|(key, _)| seen.insert(*key))
        .filter_map(|(key, value)| value.map(|row| (*key, row)))
        .collect()
}

// Filter after resolving updates and tombstones, then rank by squared distance
// to the origin. Integer coordinates avoid platform-dependent rounding.
fn nearest_in_group(log: &[Entry], group: u8) -> Option<u8> {
    visible(log)
        .into_iter()
        .filter(|(_, row)| row.group == group)
        .min_by_key(|(key, row)| {
            let [x, y] = row.coordinates.map(u32::from);
            (x * x + y * y, *key)
        })
        .map(|(key, _)| key)
}

async fn read_head(disk: &SimDiskIo) -> Result<Head> {
    Ok(serde_json::from_slice(&disk.read_file(HEAD).await?)?)
}

async fn read_log(disk: &SimDiskIo, head: &Head) -> Result<Log> {
    Ok(serde_json::from_slice(
        &disk.read_file(&head.manifest).await?,
    )?)
}

async fn prepare(disk: &SimDiskIo, base: &Head, name: &str, log: &[Entry]) -> Result<Head> {
    let manifest = format!("vectors/{name}.json");
    disk.write_file(&manifest, serde_json::to_vec(log)?.into())
        .await?;
    disk.fsync_file(&manifest).await?;
    crate::ecstore::fsync_dir_chain(disk, "vectors").await?;
    Ok(Head {
        incarnation: base.incarnation,
        version: base.version + 1,
        manifest,
    })
}

async fn publish(disk: &SimDiskIo, base: &Head, next: &Head, sync: bool) -> Result<bool> {
    disk.write_file(STAGED, serde_json::to_vec(next)?.into())
        .await?;
    disk.fsync_file(STAGED).await?;
    let result = disk
        .rename_conditional(STAGED, HEAD, |bytes| {
            serde_json::from_slice::<Head>(bytes).is_ok_and(|head| {
                head.incarnation == base.incarnation && head.version == base.version
            })
        })
        .await;
    match result {
        Ok(()) => {
            if sync {
                disk.fsync_dir("vectors").await?;
            }
            Ok(true)
        }
        Err(DiskError::StaleGeneration(_)) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

pub(crate) async fn run(seed: u64, probes: &ProbeRegistry, trace: &mut Vec<String>) -> Result<u64> {
    let rng = SimRng::from_seed(seed).fork("s3-vectors");
    let disk = SimDiskIo::new("vectors", rng.fork("disk"));
    let put_key = rng.gen_range_usize(8) as u8;
    let delete_key = (put_key + 1 + rng.gen_range_usize(7) as u8) % 8;
    let mut rows = Rows::new();
    for key in 0..8 {
        let mut coordinates = [0; 2];
        rng.fill_bytes(&mut coordinates);
        coordinates[0] = coordinates[0].max(3);
        rows.insert(
            key,
            Vector {
                coordinates,
                group: key % 2,
            },
        );
    }
    // Two closer neighbors will leave group 0 by update and deletion.
    // The known survivor must win even though the update is closer globally.
    let point = |x, group| Vector {
        coordinates: [x, 0],
        group,
    };
    let survivor = 8;
    rows.insert(put_key, point(0, 0));
    rows.insert(delete_key, point(1, 0));
    rows.insert(survivor, point(2, 0));
    let initial: Log = rows
        .iter()
        .map(|(&key, &value)| (key, Some(value)))
        .collect();
    let genesis = Head {
        incarnation: 1,
        version: 0,
        manifest: String::new(),
    };
    let pinned = prepare(&disk, &genesis, "initial", &initial).await?;
    let created = publish(&disk, &genesis, &pinned, true).await?;
    probes.always(
        "s3_vectors.created",
        created && read_head(&disk).await? == pinned,
        json!({}),
    );

    // Prepare two mutations and a maintenance rewrite on the same snapshot.
    // Both writer arrival orders are possible. Retry only the losing operation.
    let replacement = point(1, 1);
    let mutations = [(put_key, Some(replacement)), (delete_key, None)];
    let mut candidates = Vec::new();
    for (i, mutation) in mutations.iter().enumerate() {
        let mut log = read_log(&disk, &pinned).await?;
        log.push(*mutation);
        candidates.push(prepare(&disk, &pinned, &format!("writer-{i}"), &log).await?);
    }
    let stale = prepare(&disk, &pinned, "old-compaction", &initial).await?;
    let winner = rng.gen_range_usize(2);
    let loser = 1 - winner;
    let first = publish(&disk, &pinned, &candidates[winner], true).await?;
    let second = publish(&disk, &pinned, &candidates[loser], true).await?;
    let stale_published = publish(&disk, &pinned, &stale, true).await?;
    disk.crash_and_reboot();
    let committed = read_head(&disk).await?;
    probes.always(
        "s3_vectors.same_base_one_winner",
        first && !second && !stale_published && committed == candidates[winner],
        json!({"winner": winner, "first": first, "second": second, "stale": stale_published, "head": committed}),
    );

    let mut rebased = read_log(&disk, &committed).await?;
    rebased.push(mutations[loser]);
    let retried = prepare(&disk, &committed, "retry", &rebased).await?;
    let retry_ok = publish(&disk, &committed, &retried, true).await?;
    disk.crash_and_reboot();
    let head = read_head(&disk).await?;
    let after = read_log(&disk, &head).await?;
    // The oracle applies accepted client operations directly, independently of log resolution.
    let mut expected = rows.clone();
    expected.insert(put_key, replacement);
    expected.remove(&delete_key);
    probes.always(
        "s3_vectors.retry_preserves_both_mutations",
        retry_ok && head == retried && visible(&after) == expected,
        json!({"put": put_key, "delete": delete_key, "head": head}),
    );

    let nearest = nearest_in_group(&after, 0);
    probes.always(
        "s3_vectors.filtered_top_one",
        nearest == Some(survivor) && nearest_in_group(&after, 1) == Some(put_key),
        json!({"nearest":nearest,"survivor":survivor,"put": put_key, "delete": delete_key}),
    );

    let compacted: Log = visible(&after)
        .into_iter()
        .map(|(k, v)| (k, Some(v)))
        .collect();
    let rewrite = prepare(&disk, &head, "compacted", &compacted).await?;
    // Power loss after rename but before parent directory sync loses the volatile entry.
    let renamed = publish(&disk, &head, &rewrite, false).await?;
    disk.crash_and_reboot();
    let recovered = read_head(&disk).await?;
    probes.always(
        "s3_vectors.interrupted_compaction",
        renamed && recovered == head && visible(&read_log(&disk, &recovered).await?) == expected,
        json!({"recovered": recovered}),
    );
    let compacted_ok = publish(&disk, &head, &rewrite, true).await?;
    disk.crash_and_reboot();
    let current = read_head(&disk).await?;
    let live = read_log(&disk, &current).await?;
    probes.always(
        "s3_vectors.compaction_and_pinned_reader",
        compacted_ok
            && current == rewrite
            && live.len() == expected.len()
            && visible(&live) == expected
            && nearest_in_group(&live, 0) == Some(survivor)
            && visible(&read_log(&disk, &pinned).await?) == rows,
        json!({"head": current, "rows": live.len()}),
    );

    // Reuse the name with the original version number. A version-only fence
    // would now accept a pending writer from the prior incarnation (ABA).
    let mut fresh = prepare(&disk, &genesis, "replacement", &[]).await?;
    fresh.incarnation += 1;
    let replaced = publish(&disk, &current, &fresh, true).await?;
    let resurrected = publish(&disk, &pinned, &candidates[loser], true).await?;
    disk.crash_and_reboot();
    let reopened = read_head(&disk).await?;
    probes.always(
        "s3_vectors.recreate_fences_previous_incarnation",
        replaced
            && fresh.version == pinned.version
            && !resurrected
            && reopened == fresh
            && read_log(&disk, &reopened).await?.is_empty(),
        json!({"head": reopened, "stale_writer_published": resurrected}),
    );
    trace.push(format!(
        "s3_vectors:put={put_key}:delete={delete_key}:winner={winner}"
    ));
    trace.push(format!(
        "s3_vectors:durable={:02x?}",
        disk.durable_state_hash()
    ));
    // One create, three competing publications, one retry, two compaction
    // attempts, one recreation, and one stale publication.
    Ok(9)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_durable_head_cannot_hide_a_lost_manifest_fsync() {
        let disk = SimDiskIo::new("vectors", SimRng::from_seed(11015));
        let genesis = Head {
            incarnation: 1,
            version: 0,
            manifest: String::new(),
        };
        disk.drop_next_file_fsync("vectors/initial.json");
        let next = prepare(&disk, &genesis, "initial", &[(1, None)])
            .await
            .unwrap();
        assert!(publish(&disk, &genesis, &next, true).await.unwrap());
        assert!(read_log(&disk, &next).await.is_ok());
        disk.crash_and_reboot();
        assert_eq!(read_head(&disk).await.unwrap(), next);
        assert!(read_log(&disk, &next).await.is_err());
    }

    #[test]
    fn filtering_must_not_resurrect_superseded_or_deleted_neighbors() {
        let point = |x, group| {
            Some(Vector {
                coordinates: [x, 0],
                group,
            })
        };
        let mut log = vec![(0, point(0, 0)), (1, point(1, 0)), (2, point(2, 0))];
        assert_eq!(nearest_in_group(&log, 0), Some(0));
        log.push((0, point(1, 1)));
        assert_eq!(nearest_in_group(&log, 0), Some(1));
        log.push((1, None));
        assert_eq!(nearest_in_group(&log, 0), Some(2));
        log.push((2, None));
        assert_eq!(nearest_in_group(&log, 0), None);
    }
}
