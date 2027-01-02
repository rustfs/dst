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

//! Simulated RustFS distributed storage engine and DST scenario library.

pub mod advanced;
pub mod backlog_regressions;
pub mod bulk_delete;
pub mod cancel_safety;
pub mod ecstore;
pub mod encrypted_lifecycle;
pub mod encrypted_objects;
pub mod enterprise_data;
pub mod ephyra_harness;
pub mod erasure;
mod expansion;
pub mod express_model;
pub mod express_scenarios;
pub mod gaps;
pub mod gaps_v2;
pub mod governance;
pub mod lock;
pub mod mrf_same_set;
pub mod oracle;
pub mod overwrite_recovery;
pub mod peer_health;
pub mod pools;
pub mod protocol_switch;
pub mod refinement_oracle;
pub mod replication;
pub mod scanner;
pub mod scanner_engine;
pub mod scanner_hdd;
pub mod scanner_perf;
pub mod scenarios;
pub mod security_obs;
pub mod topology;
pub mod turmoil_cluster;
