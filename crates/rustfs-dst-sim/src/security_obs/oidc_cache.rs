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

//! Multi-verifier (`"sts-a"` / `"sts-b"`) OIDC JWKS cache, rotation, cooldown,
//! and stale-outage fallback aligned with `rustfs-iam` `ProviderRuntime`
//! (`crates/iam/src/oidc/provider.rs` and `crates/iam/src/oidc/runtime.rs`):
//! - `OIDC_JWKS_REFRESH_INTERVAL = 24h`: proactive staleness check via
//!   `ensure_provider_state_if_stale`, falling back to `Ok(stale_state)` on
//!   transient IdP outage so valid cached keys survive outages instead of
//!   hard-expiring.
//! - `OIDC_JWKS_REFRESH_COOLDOWN = 60s`: throttles repeated outbound refresh
//!   attempts (sharing both `Ok` and `Err` completed attempts inside the 60s
//!   window).
//! - Unknown `kid` / signature verification failure triggers an immediate
//!   `refresh_provider_state` when outside cooldown (`runtime.rs:848-859`),
//!   while non-signature claim errors (`aud`, `nbf`, `exp`) fail closed without
//!   triggering a JWKS refresh.

use super::{JwtToken, OIDC_AUDIENCE, OIDC_ISSUER, refresh_jwks, validate};
use crate::oracle::ConsistencyOracle;
use rustfs_dst_faults::probe::{AssertionKind, ProbeRegistry};
use rustfs_dst_runtime::clock::{Clock, SimClock, SimInstant};
use rustfs_dst_runtime::network::{LinkFaultProfile, SimNetwork};
use rustfs_dst_runtime::rng::{RngSource, SimRng};
use serde::Serialize;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::time::Duration;

/// Matches `OIDC_JWKS_REFRESH_INTERVAL` (`24h`) in `crates/iam/src/oidc/provider.rs:34`.
const OIDC_JWKS_REFRESH_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
/// Matches `OIDC_JWKS_REFRESH_COOLDOWN` (`60s`) in `crates/iam/src/oidc/provider.rs:35`.
const OIDC_JWKS_REFRESH_COOLDOWN: Duration = Duration::from_secs(60);

pub const OIDC_CACHE_ALWAYS_PROBES: [&str; 4] = [
    "oidc.jwks_verifiers_refresh_independently",
    "oidc.jwks_refresh_cooldown_enforced",
    "oidc.jwks_stale_cache_survives_outage",
    "oidc.jwks_verifiers_converge_after_outage",
];

#[derive(Clone, Debug)]
struct ProviderState {
    keys: BTreeMap<String, String>,
    discovered_at: SimInstant,
}

impl ProviderState {
    fn is_stale(&self, now: SimInstant) -> bool {
        now.saturating_duration_since(self.discovered_at) >= OIDC_JWKS_REFRESH_INTERVAL
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
enum RefreshOutcome {
    Fetched,
    CooldownHit(bool),
    Failed,
}

struct Verifier {
    node: &'static str,
    clock: SimClock,
    state: Option<ProviderState>,
    last_refresh_attempt: Option<(SimInstant, Result<ProviderState, ()>)>,
}

impl Verifier {
    fn new(node: &'static str, clock: SimClock) -> Self {
        Self {
            node,
            clock,
            state: None,
            last_refresh_attempt: None,
        }
    }

    fn is_stale(&self) -> Option<bool> {
        self.state
            .as_ref()
            .map(|state| state.is_stale(self.clock.now_instant()))
    }

    fn accepts_cached(&self, token: &JwtToken) -> bool {
        self.state.as_ref().is_some_and(|state| {
            validate(
                token,
                self.clock.now_unix_ms(),
                &state.keys,
                &BTreeSet::new(),
            )
        })
    }

    /// Models `ProviderRuntime::refresh_provider_state` (`provider.rs:372-405`).
    async fn refresh_provider_state(
        &mut self,
        net: &SimNetwork,
    ) -> (RefreshOutcome, Result<ProviderState, ()>) {
        let now = self.clock.now_instant();
        if let Some((completed, ref result)) = self.last_refresh_attempt
            && now.saturating_duration_since(completed) < OIDC_JWKS_REFRESH_COOLDOWN
        {
            return (RefreshOutcome::CooldownHit(result.is_ok()), result.clone());
        }
        let mut fetched = BTreeMap::new();
        let ok = refresh_jwks(net, self.node, &mut fetched).await;
        let completed = self.clock.now_instant();
        if ok {
            let state = ProviderState {
                keys: fetched,
                discovered_at: completed,
            };
            self.state = Some(state.clone());
            self.last_refresh_attempt = Some((completed, Ok(state.clone())));
            (RefreshOutcome::Fetched, Ok(state))
        } else {
            self.last_refresh_attempt = Some((completed, Err(())));
            (RefreshOutcome::Failed, Err(()))
        }
    }

    /// Models `ProviderRuntime::ensure_provider_state_if_stale` (`provider.rs:443-459`):
    /// refreshes at `>= 24h` and falls back to `Ok(state.clone())` on transient error.
    async fn ensure_provider_state_if_stale(
        &mut self,
        net: &SimNetwork,
        state: &ProviderState,
    ) -> (Option<RefreshOutcome>, ProviderState) {
        if state.is_stale(self.clock.now_instant()) {
            match self.refresh_provider_state(net).await {
                (outcome, Ok(refreshed)) => (Some(outcome), refreshed),
                (outcome, Err(())) => (Some(outcome), state.clone()),
            }
        } else {
            (None, state.clone())
        }
    }

    /// Models `OidcSys::verify_web_identity_token` (`runtime.rs:820-865`).
    async fn verify_token(
        &mut self,
        net: &SimNetwork,
        token: &JwtToken,
    ) -> (bool, Option<RefreshOutcome>) {
        if token.iss != OIDC_ISSUER {
            return (false, None);
        }
        let Some(initial) = self.state.clone() else {
            return (false, None);
        };
        let (mut outcome, mut state) = self.ensure_provider_state_if_stale(net, &initial).await;
        let sig_matches = state
            .keys
            .get(&token.kid)
            .is_some_and(|secret| token.verify_sig(secret));
        if !sig_matches {
            let (miss_outcome, refreshed) = self.refresh_provider_state(net).await;
            if outcome.is_none() {
                outcome = Some(miss_outcome);
            }
            match refreshed {
                Ok(new_state) => state = new_state,
                Err(()) => return (false, outcome),
            }
        }
        let accepted = validate(
            token,
            self.clock.now_unix_ms(),
            &state.keys,
            &BTreeSet::new(),
        );
        (accepted, outcome)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct Observation {
    label: &'static str,
    refresh: [Option<RefreshOutcome>; 2],
    stale: [Option<bool>; 2],
    /// Rows are `[leader, follower]`; columns are `[retired_v2, current_v3]`.
    accepts: [[bool; 2]; 2],
    rpc_sent: bool,
}

fn expected_schedule() -> [Observation; 9] {
    use RefreshOutcome::*;
    let old = [true, false];
    let new = [false, true];
    let neither = [false, false];
    [
        Observation {
            label: "cold",
            refresh: [None, None],
            stale: [None, None],
            accepts: [neither, neither],
            rpc_sent: false,
        },
        Observation {
            label: "primed",
            refresh: [Some(Fetched), Some(Fetched)],
            stale: [Some(false), Some(false)],
            accepts: [old, old],
            rpc_sent: true,
        },
        Observation {
            label: "cooldown_blocks_miss",
            refresh: [Some(CooldownHit(true)), Some(CooldownHit(true))],
            stale: [Some(false), Some(false)],
            accepts: [old, old],
            rpc_sent: false,
        },
        Observation {
            label: "leader_miss_refresh",
            refresh: [Some(Fetched), None],
            stale: [Some(false), Some(false)],
            accepts: [new, old],
            rpc_sent: true,
        },
        Observation {
            label: "outage_stale_follower",
            refresh: [None, Some(Failed)],
            stale: [Some(true), Some(true)],
            accepts: [new, old],
            rpc_sent: true,
        },
        Observation {
            label: "outage_stale_leader",
            refresh: [Some(Failed), Some(CooldownHit(false))],
            stale: [Some(true), Some(true)],
            accepts: [new, old],
            rpc_sent: true,
        },
        Observation {
            label: "recovery_cooldown_throttled",
            refresh: [Some(CooldownHit(false)), Some(CooldownHit(false))],
            stale: [Some(true), Some(true)],
            accepts: [new, old],
            rpc_sent: false,
        },
        Observation {
            label: "follower_converges",
            refresh: [Some(CooldownHit(false)), Some(Fetched)],
            stale: [Some(true), Some(false)],
            accepts: [new, new],
            rpc_sent: true,
        },
        Observation {
            label: "leader_converges",
            refresh: [Some(Fetched), None],
            stale: [Some(false), Some(false)],
            accepts: [new, new],
            rpc_sent: true,
        },
    ]
}

fn matches_indices(expected: &[Observation; 9], actual: &[Observation], indices: &[usize]) -> bool {
    actual.len() == expected.len() && indices.iter().all(|&i| actual[i] == expected[i])
}

fn record_checks(
    probes: &ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    names: [&str; 2],
    expected: &[Observation; 9],
    actual: &[Observation],
    non_sig_claims_isolated: bool,
    both_nodes_exercised_net: bool,
) {
    let checks: [(&str, bool, &[usize]); 4] = [
        (
            "oidc.jwks_verifiers_refresh_independently",
            non_sig_claims_isolated
                && both_nodes_exercised_net
                && matches_indices(expected, actual, &[0, 1, 3]),
            &[0, 1, 3],
        ),
        (
            "oidc.jwks_refresh_cooldown_enforced",
            matches_indices(expected, actual, &[2, 6]),
            &[2, 6],
        ),
        (
            "oidc.jwks_stale_cache_survives_outage",
            matches_indices(expected, actual, &[4, 5]),
            &[4, 5],
        ),
        (
            "oidc.jwks_verifiers_converge_after_outage",
            matches_indices(expected, actual, &[7, 8]),
            &[7, 8],
        ),
    ];

    for (id, holds, indices) in checks {
        let subset: Vec<&Observation> = indices.iter().filter_map(|&idx| actual.get(idx)).collect();
        let details = json!({
            "leader": names[0],
            "follower": names[1],
            "non_sig_claims_isolated": non_sig_claims_isolated,
            "both_nodes_exercised_net": both_nodes_exercised_net,
            "checkpoints": subset,
        });
        probes.always(id, holds, details.clone());
        if !holds {
            oracle.record_violation(id, "sts", details.to_string());
        }
    }
}

fn mint_pair(now_ms: i64, sub: &str, policy: &str) -> (JwtToken, JwtToken) {
    let old = JwtToken::sign(
        "kid-2",
        "idp-key-material-v2",
        OIDC_ISSUER,
        OIDC_AUDIENCE,
        sub,
        now_ms - 1_000,
        now_ms + 300_000,
        policy,
    );
    let new = JwtToken::sign(
        "kid-3",
        "idp-key-material-v3",
        OIDC_ISSUER,
        OIDC_AUDIENCE,
        sub,
        now_ms - 1_000,
        now_ms + 300_000,
        policy,
    );
    (old, new)
}

pub(super) async fn run(
    clock: &SimClock,
    net: &SimNetwork,
    idp_keys: &Mutex<BTreeMap<String, String>>,
    probes: &ProbeRegistry,
    oracle: &mut ConsistencyOracle,
    trace: &mut Vec<String>,
    rng: &SimRng,
) -> u64 {
    for probe_id in OIDC_CACHE_ALWAYS_PROBES {
        probes.register_must_hit(probe_id, AssertionKind::Always);
    }

    // Attach seeded packet-loss and latency profiles to both verifier links so
    // JWKS discovery and rotation refreshes traverse real lossy SimNetwork links.
    for node in ["sts-a", "sts-b"] {
        let drop_prob = (rng.gen_range_usize(15) as f64) / 100.0;
        net.set_link_profile(
            node,
            "idp",
            LinkFaultProfile {
                drop_prob,
                min_delay_ms: 2,
                max_delay_ms: 5 + rng.gen_range_usize(20) as u64,
                ..Default::default()
            },
        );
    }

    let mut names = ["sts-a", "sts-b"];
    if rng.gen_bool(0.5) {
        names.swap(0, 1);
    }
    let mut verifiers = names.map(|node| Verifier::new(node, clock.for_node(node)));
    let expected = expected_schedule();
    let mut actual = Vec::with_capacity(expected.len());
    let mut operations = 0u64;
    let initial_net_events = net.trace_snapshot().len();

    // 0. "cold": neither verifier has discovered the provider yet.
    {
        let before = net.trace_snapshot().len();
        let (old, new) = mint_pair(clock.now_unix_ms(), "carol", "readwrite");
        let (l_old, l_r0) = verifiers[0].verify_token(net, &old).await;
        let (l_new, l_r1) = verifiers[0].verify_token(net, &new).await;
        let (f_old, f_r0) = verifiers[1].verify_token(net, &old).await;
        let (f_new, f_r1) = verifiers[1].verify_token(net, &new).await;
        actual.push(Observation {
            label: "cold",
            refresh: [l_r0.or(l_r1), f_r0.or(f_r1)],
            stale: verifiers.each_ref().map(Verifier::is_stale),
            accepts: [[l_old, l_new], [f_old, f_new]],
            rpc_sent: net.trace_snapshot().len() > before,
        });
        operations += 4;
    }

    // 1. "primed": both verifiers discover kid-2 and arm their 60s refresh cooldown.
    {
        let before = net.trace_snapshot().len();
        let (r0, _) = verifiers[0].refresh_provider_state(net).await;
        let (r1, _) = verifiers[1].refresh_provider_state(net).await;
        let (old, new) = mint_pair(clock.now_unix_ms(), "carol", "readwrite");
        let (l_old, _) = verifiers[0].verify_token(net, &old).await;
        let (l_new, _) = verifiers[0].verify_token(net, &new).await;
        let (f_old, _) = verifiers[1].verify_token(net, &old).await;
        let (f_new, _) = verifiers[1].verify_token(net, &new).await;
        actual.push(Observation {
            label: "primed",
            refresh: [Some(r0), Some(r1)],
            stale: verifiers.each_ref().map(Verifier::is_stale),
            accepts: [[l_old, l_new], [f_old, f_new]],
            rpc_sent: net.trace_snapshot().len() > before,
        });
        operations += 6;
    }

    // 2. "cooldown_blocks_miss": IdP rotates to kid-3 inside the 60s cooldown window
    //    (10s..=30s). Signature-miss refresh on kid-3 is suppressed by cooldown.
    let rotation_delay_ms = 10_000 + rng.gen_range_usize(20_001) as u64;
    clock.advance(Duration::from_millis(rotation_delay_ms));
    *idp_keys.lock().unwrap() =
        BTreeMap::from([("kid-3".to_string(), "idp-key-material-v3".to_string())]);
    {
        let before = net.trace_snapshot().len();
        let (old, new) = mint_pair(clock.now_unix_ms(), "carol", "readwrite");
        let (l_old, _) = verifiers[0].verify_token(net, &old).await;
        let (l_new, l_miss) = verifiers[0].verify_token(net, &new).await;
        let (f_old, _) = verifiers[1].verify_token(net, &old).await;
        let (f_new, f_miss) = verifiers[1].verify_token(net, &new).await;
        actual.push(Observation {
            label: "cooldown_blocks_miss",
            refresh: [l_miss, f_miss],
            stale: verifiers.each_ref().map(Verifier::is_stale),
            accepts: [[l_old, l_new], [f_old, f_new]],
            rpc_sent: net.trace_snapshot().len() > before,
        });
        operations += 4;
    }

    // 3. "leader_miss_refresh": advance past 60s cooldown (total 65s..85s << 24h).
    //    First confirm non-signature claim errors (`wrong_aud`, `expired`) on follower
    //    fail closed WITHOUT triggering a JWKS refresh even though follower's cooldown
    //    is expired and IdP now serves kid-3. Then leader receives kid-3 and immediately
    //    refreshes on signature miss, while follower continues serving kid-2 independently.
    clock.advance(Duration::from_secs(55));
    let non_sig_claims_isolated = {
        let now_ms = clock.now_unix_ms();
        let wrong_aud = JwtToken::sign(
            "kid-2",
            "idp-key-material-v2",
            OIDC_ISSUER,
            "other-audience",
            "carol",
            now_ms - 1_000,
            now_ms + 300_000,
            "readwrite",
        );
        let expired = JwtToken::sign(
            "kid-2",
            "idp-key-material-v2",
            OIDC_ISSUER,
            OIDC_AUDIENCE,
            "carol",
            now_ms - 120_000,
            now_ms - 1,
            "readwrite",
        );
        let before = net.trace_snapshot().len();
        let (aud_ok, aud_ref) = verifiers[1].verify_token(net, &wrong_aud).await;
        let (exp_ok, exp_ref) = verifiers[1].verify_token(net, &expired).await;
        operations += 2;
        !aud_ok
            && aud_ref.is_none()
            && !exp_ok
            && exp_ref.is_none()
            && net.trace_snapshot().len() == before
    };
    {
        let before = net.trace_snapshot().len();
        let (old, new) = mint_pair(clock.now_unix_ms(), "carol", "readwrite");
        let (l_new, l_miss) = verifiers[0].verify_token(net, &new).await;
        let (l_old, _) = verifiers[0].verify_token(net, &old).await;
        let (f_old, f_hit) = verifiers[1].verify_token(net, &old).await;
        let f_new = verifiers[1].accepts_cached(&new);
        actual.push(Observation {
            label: "leader_miss_refresh",
            refresh: [l_miss, f_hit],
            stale: verifiers.each_ref().map(Verifier::is_stale),
            accepts: [[l_old, l_new], [f_old, f_new]],
            rpc_sent: net.trace_snapshot().len() > before,
        });
        operations += 4;
    }

    // 4. "outage_stale_follower": IdP goes offline and 24h+5m elapses, exceeding
    //    `OIDC_JWKS_REFRESH_INTERVAL` on both verifiers. Follower handles a request first:
    //    `ensure_provider_state_if_stale` fails to refresh, arms follower's 60s cooldown,
    //    and falls back to `Ok(stale_state)` so cached kid-2 survives the IdP outage!
    net.set_node_down("idp", true);
    clock.advance(OIDC_JWKS_REFRESH_INTERVAL + Duration::from_secs(300));
    {
        let before = net.trace_snapshot().len();
        let (old, new) = mint_pair(clock.now_unix_ms(), "carol", "readwrite");
        let (f_old, f_ref) = verifiers[1].verify_token(net, &old).await;
        let (f_new, _) = verifiers[1].verify_token(net, &new).await;
        let l_old = verifiers[0].accepts_cached(&old);
        let l_new = verifiers[0].accepts_cached(&new);
        actual.push(Observation {
            label: "outage_stale_follower",
            refresh: [None, f_ref],
            stale: verifiers.each_ref().map(Verifier::is_stale),
            accepts: [[l_old, l_new], [f_old, f_new]],
            rpc_sent: net.trace_snapshot().len() > before,
        });
        operations += 4;
    }

    // 5. "outage_stale_leader": +20s into the IdP outage, leader handles traffic:
    //    leader's stale refresh fails and falls back to `Ok(stale kid-3)` (arming leader's
    //    60s cooldown 20s later than follower's), while follower hits its failed-attempt
    //    cooldown and keeps serving kid-2.
    clock.advance(Duration::from_secs(20));
    {
        let before = net.trace_snapshot().len();
        let (old, new) = mint_pair(clock.now_unix_ms(), "carol", "readwrite");
        let (l_new, l_ref) = verifiers[0].verify_token(net, &new).await;
        let (l_old, _) = verifiers[0].verify_token(net, &old).await;
        let (f_old, f_ref) = verifiers[1].verify_token(net, &old).await;
        let (f_new, _) = verifiers[1].verify_token(net, &new).await;
        actual.push(Observation {
            label: "outage_stale_leader",
            refresh: [l_ref, f_ref],
            stale: verifiers.each_ref().map(Verifier::is_stale),
            accepts: [[l_old, l_new], [f_old, f_new]],
            rpc_sent: net.trace_snapshot().len() > before,
        });
        operations += 4;
    }

    // 6. "recovery_cooldown_throttled": IdP recovers at +45s (follower at 45s < 60s,
    //    leader at 25s < 60s). Both verifiers remain inside `OIDC_JWKS_REFRESH_COOLDOWN`,
    //    sending zero RPCs and continuing to serve their cached keys.
    net.set_node_down("idp", false);
    clock.advance(Duration::from_secs(25));
    {
        let before = net.trace_snapshot().len();
        let (old, new) = mint_pair(clock.now_unix_ms(), "carol", "readwrite");
        let (l_new, l_ref) = verifiers[0].verify_token(net, &new).await;
        let (l_old, _) = verifiers[0].verify_token(net, &old).await;
        let (f_old, f_ref) = verifiers[1].verify_token(net, &old).await;
        let (f_new, _) = verifiers[1].verify_token(net, &new).await;
        actual.push(Observation {
            label: "recovery_cooldown_throttled",
            refresh: [l_ref, f_ref],
            stale: verifiers.each_ref().map(Verifier::is_stale),
            accepts: [[l_old, l_new], [f_old, f_new]],
            rpc_sent: net.trace_snapshot().len() > before,
        });
        operations += 4;
    }

    // 7. "follower_converges": +20s -> follower is at 65s >= 60s (cooldown expired) while
    //    leader is at 45s < 60s (still in cooldown). Follower refreshes to kid-3 and
    //    retires kid-2; leader stays stale on kid-3 until its own cooldown expires.
    clock.advance(Duration::from_secs(20));
    {
        let before = net.trace_snapshot().len();
        let (old, new) = mint_pair(clock.now_unix_ms(), "carol", "readwrite");
        let (f_new, f_ref) = verifiers[1].verify_token(net, &new).await;
        let (f_old, _) = verifiers[1].verify_token(net, &old).await;
        let (l_new, l_ref) = verifiers[0].verify_token(net, &new).await;
        let (l_old, _) = verifiers[0].verify_token(net, &old).await;
        actual.push(Observation {
            label: "follower_converges",
            refresh: [l_ref, f_ref],
            stale: verifiers.each_ref().map(Verifier::is_stale),
            accepts: [[l_old, l_new], [f_old, f_new]],
            rpc_sent: net.trace_snapshot().len() > before,
        });
        operations += 4;
    }

    // 8. "leader_converges": +25s -> leader is at 70s >= 60s (cooldown expired). Leader
    //    refreshes its stale timestamp and both verifiers converge on fresh kid-3.
    clock.advance(Duration::from_secs(25));
    {
        let before = net.trace_snapshot().len();
        let (old, new) = mint_pair(clock.now_unix_ms(), "carol", "readwrite");
        let (l_new, l_ref) = verifiers[0].verify_token(net, &new).await;
        let (l_old, _) = verifiers[0].verify_token(net, &old).await;
        let (f_new, f_ref) = verifiers[1].verify_token(net, &new).await;
        let (f_old, _) = verifiers[1].verify_token(net, &old).await;
        actual.push(Observation {
            label: "leader_converges",
            refresh: [l_ref, f_ref],
            stale: verifiers.each_ref().map(Verifier::is_stale),
            accepts: [[l_old, l_new], [f_old, f_new]],
            rpc_sent: net.trace_snapshot().len() > before,
        });
        operations += 4;
    }

    let net_events = net.trace_snapshot();
    let new_events = &net_events[initial_net_events..];
    let both_nodes_exercised_net = ["sts-a", "sts-b"].iter().all(|node| {
        new_events
            .iter()
            .any(|ev| ev.from == *node && ev.to == "idp" && ev.outcome == "ok")
    });

    for obs in &actual {
        trace.push(format!(
            "oidc_cache:{} leader={} {obs:?}",
            obs.label, names[0]
        ));
    }
    trace.push(format!(
        "oidc_cache:net_events={} sts_links_ok={both_nodes_exercised_net}",
        new_events.len()
    ));

    record_checks(
        probes,
        oracle,
        names,
        &expected,
        &actual,
        non_sig_claims_isolated,
        both_nodes_exercised_net,
    );
    operations
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_oracle_rejects_protocol_inversion_cooldown_bypass_shared_state_and_incomplete_recovery()
     {
        let expected = expected_schedule();
        let good = expected.to_vec();
        let passes = |observed: &[Observation], non_sig_ok: bool, net_ok: bool| {
            let probes = ProbeRegistry::new();
            let mut oracle = ConsistencyOracle::new(probes.clone());
            record_checks(
                &probes,
                &mut oracle,
                ["sts-a", "sts-b"],
                &expected,
                observed,
                non_sig_ok,
                net_ok,
            );
            let stats = probes.snapshot();
            oracle.violations().is_empty()
                && stats.len() == 4
                && stats
                    .values()
                    .all(|p| p.pass_count == 1 && p.fail_count == 0)
        };

        assert!(passes(&good, true, true));
        assert!(
            !passes(&good, false, true),
            "non-signature claim triggering refresh must fail"
        );
        assert!(
            !passes(&good, true, false),
            "missing SimNetwork traffic on sts-a/sts-b must fail"
        );

        for (index, node, incorrect, reason) in [
            (
                2,
                0,
                [false, true],
                "cooldown bypassed on signature miss (< 60s)",
            ),
            (
                3,
                0,
                [true, false],
                "unknown kid outside cooldown failed to trigger immediate refresh",
            ),
            (
                3,
                1,
                [false, true],
                "follower incorrectly shared leader's JWKS cache",
            ),
            (
                4,
                1,
                [false, false],
                "protocol inversion: stale cached key hard-expired during IdP outage (follower)",
            ),
            (
                5,
                0,
                [false, false],
                "protocol inversion: stale cached key hard-expired during IdP outage (leader)",
            ),
            (
                6,
                1,
                [false, true],
                "post-failure 60s cooldown bypassed immediately on IdP recovery",
            ),
            (
                7,
                1,
                [true, true],
                "retired key survived follower's successful post-outage refresh",
            ),
            (
                8,
                0,
                [true, true],
                "retired key survived leader's post-outage refresh",
            ),
        ] {
            let mut bad = good.clone();
            bad[index].accepts[node] = incorrect;
            assert!(
                !passes(&bad, true, true),
                "checkpoint {} ({reason})",
                expected[index].label
            );
        }

        // Sending RPCs during cooldown windows must be rejected.
        for cooldown_idx in [2, 6] {
            let mut bad = good.clone();
            bad[cooldown_idx].rpc_sent = true;
            assert!(
                !passes(&bad, true, true),
                "cooldown RPC leak at {}",
                expected[cooldown_idx].label
            );
        }

        // Clearing staleness on failed outage refresh or skipping leader's final refresh must fail.
        let mut false_fresh_on_outage = good.clone();
        false_fresh_on_outage[5].stale[0] = Some(false);
        assert!(!passes(&false_fresh_on_outage, true, true));

        let mut leader_stayed_stale = good.clone();
        leader_stayed_stale[8].stale[0] = Some(true);
        assert!(!passes(&leader_stayed_stale, true, true));

        assert!(!passes(&[], true, true));
        assert!(!passes(&good[..good.len() - 1], true, true));
        let mut extra = good.clone();
        extra.push(good.last().unwrap().clone());
        assert!(!passes(&extra, true, true));
    }

    #[tokio::test]
    async fn verifier_enforces_cooldown_miss_refresh_and_stale_outage_fallback_vs_hard_expiry() {
        use rustfs_dst_runtime::network::{NetError, RpcFrame, RpcHandler};
        use std::sync::Arc;

        struct MapJwks(Arc<Mutex<BTreeMap<String, String>>>);

        #[async_trait::async_trait]
        impl RpcHandler for MapJwks {
            async fn handle(&self, _from: &str, _req: RpcFrame) -> Result<RpcFrame, NetError> {
                let body = serde_json::to_vec(&*self.0.lock().unwrap()).unwrap();
                Ok(RpcFrame::new("jwks.resp", body))
            }
        }

        let clock = SimClock::new().with_auto_advance(true);
        let rng = SimRng::from_seed(2026);
        let net = SimNetwork::new(clock.clone(), rng.fork("net"));
        let idp_keys = Arc::new(Mutex::new(BTreeMap::from([(
            "kid-2".to_string(),
            "idp-key-material-v2".to_string(),
        )])));
        net.register("idp", Arc::new(MapJwks(Arc::clone(&idp_keys))));
        net.set_link_profile(
            "sts-a",
            "idp",
            LinkFaultProfile {
                drop_prob: 0.10,
                min_delay_ms: 2,
                max_delay_ms: 10,
                ..Default::default()
            },
        );

        let mut verifier = Verifier::new("sts-a", clock.for_node("sts-a"));
        assert_eq!(
            verifier.refresh_provider_state(&net).await.0,
            RefreshOutcome::Fetched
        );

        // Rotate IdP at +20s (< 60s cooldown): unknown kid-3 is throttled with 0 RPCs.
        clock.advance(Duration::from_secs(20));
        *idp_keys.lock().unwrap() =
            BTreeMap::from([("kid-3".to_string(), "idp-key-material-v3".to_string())]);
        let before_rpcs = net.trace_snapshot().len();
        let (old_20s, new_20s) = mint_pair(clock.now_unix_ms(), "alice", "rw");
        assert_eq!(
            verifier.verify_token(&net, &new_20s).await,
            (false, Some(RefreshOutcome::CooldownHit(true)))
        );
        assert_eq!(net.trace_snapshot().len(), before_rpcs);
        assert_eq!(verifier.verify_token(&net, &old_20s).await, (true, None));

        // At +65s (>= 60s cooldown, << 24h): unknown kid-3 triggers immediate refresh.
        clock.advance(Duration::from_secs(45));
        let (old_65s, new_65s) = mint_pair(clock.now_unix_ms(), "alice", "rw");
        assert_eq!(
            verifier.verify_token(&net, &new_65s).await,
            (true, Some(RefreshOutcome::Fetched))
        );
        assert!(net.trace_snapshot().len() > before_rpcs);
        assert_eq!(
            verifier.verify_token(&net, &old_65s).await,
            (false, Some(RefreshOutcome::CooldownHit(true)))
        );

        // Advance >= 24h during IdP outage:
        // - Negative control (legacy PR #23 hard-expiry policy `!is_stale()`): falsely denies valid token.
        // - Production `ensure_provider_state_if_stale`: falls back to `Ok(stale_state)` and accepts valid token,
        //   while still rejecting forged/expired tokens.
        net.set_node_down("idp", true);
        clock.advance(OIDC_JWKS_REFRESH_INTERVAL + Duration::from_secs(120));
        assert_eq!(verifier.is_stale(), Some(true));
        let (_, valid_during_outage) = mint_pair(clock.now_unix_ms(), "alice", "rw");
        let legacy_hard_expiry_accepts =
            verifier.is_stale() == Some(false) && verifier.accepts_cached(&valid_during_outage);
        assert!(
            !legacy_hard_expiry_accepts,
            "negative control: hard-expiry rule rejects valid cached keys during >24h IdP outage"
        );
        assert_eq!(
            verifier.verify_token(&net, &valid_during_outage).await,
            (true, Some(RefreshOutcome::Failed))
        );
        let forged = JwtToken::sign(
            "kid-3",
            "wrong-secret",
            OIDC_ISSUER,
            OIDC_AUDIENCE,
            "alice",
            clock.now_unix_ms() - 1_000,
            clock.now_unix_ms() + 60_000,
            "rw",
        );
        assert!(!verifier.verify_token(&net, &forged).await.0);
    }
}
