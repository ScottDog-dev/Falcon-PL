// Copyright (c) 2025-2026 Scott Thomas Reynolds. All rights reserved. See LICENSE.
//! 2.11.27: voting-seat miss rule (consensus, height-gated) and node-local
//! auto-reactivate. 11 Dec 2026: v3 kept voting while 1-2 blocks behind, could
//! not pack on its round-0 turns (tip-lag hold, 4 s skip), reached 20 misses
//! and was marked inactive; once inactive its votes are not counted, so it
//! could not clear the flag itself.

use super::*;
use crate::params_v2::{MISSED_TURNS_INACTIVE, VOTE_MISS_GRACE, VOTE_MISS_WINDOW};

const SEATS: [&str; 10] = ["v1", "v3", "v6", "v10", "v12", "v13", "falcon-node", "nodesafe", "scottdog", "spn"];

fn users() -> Vec<(String, u64)> {
    SEATS.iter().map(|s| (s.to_string(), 1_000_000)).collect()
}

fn ring() -> KeyRing {
    let mut k = KeyRing::new(CryptoScheme::HmacDev);
    k.generate_many(SEATS);
    k
}

/// Rewards-v2 and the catch-up rule armed at `h0`; the voting-seat rule at `vote_from`.
fn node(h0: u64, vote_from: u64) -> Node {
    let mut n = Node::new("v1", ChainConfig { min_fee: 0, ..Default::default() }, ring(), &users());
    n.rewards_v2_from_height = h0;
    n.rewards_v2_epoch = 0;
    n.catchup_miss_from_height = h0;
    n.vote_miss_from_height = vote_from;
    n
}

fn seats(bond_of: impl Fn(&str) -> u64) -> BTreeMap<String, ValidatorInfo> {
    SEATS.iter().map(|id| (id.to_string(), ValidatorInfo::new(*id, bond_of(id), String::new()))).collect()
}

/// Seats whose votes a certificate can carry: eligible (an inactive seat is
/// not in the committee, so its votes are not counted).
fn live(vals: &BTreeMap<String, ValidatorInfo>, except: &str) -> Vec<String> {
    vals.values().filter(|v| v.lottery_weight() > 0.0 && v.id != except).map(|v| v.id.clone()).collect()
}

fn others(lag: &str) -> Vec<String> {
    SEATS.iter().filter(|s| **s != lag).map(|s| s.to_string()).collect()
}

const H0: u64 = 1_000;

#[test]
fn gate_reads_network_default() {
    assert_eq!(crate::params_v2::network_vote_miss_from_height(crate::NETWORK_ID_PUBLIC_TESTNET_2300), 1_400_000);
    assert!(crate::params_v2::TESTNET_2300_VOTE_MISS_FROM_HEIGHT > crate::params_v2::TESTNET_2300_CATCHUP_MISS_FROM_HEIGHT);
    assert_eq!(VOTE_MISS_GRACE, 16);
    assert_eq!(VOTE_MISS_WINDOW, 1_024);
}

/// Below the activation height the 2.11.26 rule is exact: a seat that votes
/// every block but never seals its round-0 turn is charged and goes inactive
/// at 20, and the state matches a node with the new rule off (mixed-version
/// consensus safety).
#[test]
fn legacy_rule_unchanged_below_activation() {
    let act = H0 + 5_000;
    let new = node(H0, act);
    let old = node(H0, u64::MAX);
    let mut a = seats(|_| 1_000);
    let mut b = seats(|_| 1_000);
    for i in 0..25u64 {
        let h = H0 + 100 + i;
        // v3 is in every other certificate (late votes miss the rest).
        let voters = live(&a, if i % 2 == 1 { "v3" } else { "" });
        new.rv2_ledger_hook(&mut a, h, "v1", Some("v3"), &voters);
        old.rv2_ledger_hook(&mut b, h, "v1", Some("v3"), &voters);
        assert_eq!(serde_json::to_value(&a).unwrap(), serde_json::to_value(&b).unwrap(), "identical below activation at {h}");
    }
    assert!(a["v3"].inactive, "legacy: voting but not sealing -> inactive at 20");
    // The last height before activation is still legacy.
    let mut a = seats(|_| 1_000);
    for v in a.values_mut() {
        v.last_active_height = act - 26;
    }
    let mut b = a.clone();
    for i in 0..25u64 {
        let h = act - 25 + i;
        // v3 is in every other certificate (late votes miss the rest).
        let voters = live(&a, if i % 2 == 1 { "v3" } else { "" });
        new.rv2_ledger_hook(&mut a, h, "v1", Some("v3"), &voters);
        old.rv2_ledger_hook(&mut b, h, "v1", Some("v3"), &voters);
    }
    assert_eq!(serde_json::to_value(&a).unwrap(), serde_json::to_value(&b).unwrap());
    assert!(a["v3"].inactive);
}

/// The new rule needs the catch-up rule: armed alone it changes nothing.
#[test]
fn vote_rule_off_without_catchup_rule() {
    let mut n = node(H0, H0);
    n.catchup_miss_from_height = u64::MAX;
    let mut vals = seats(|_| 1_000);
    for i in 0..20u64 {
        n.rv2_ledger_hook(&mut vals, H0 + i, "v1", Some("v3"), &[]);
    }
    assert!(vals["v3"].inactive);
}

/// At and after activation: a seat that keeps voting but misses every
/// round-0 turn is not charged and stays in the lottery.
#[test]
fn voting_but_lagging_seat_stays_active() {
    let act = H0 + 500;
    let n = node(H0, act);
    let mut vals = seats(|_| 1_000);
    for v in vals.values_mut() {
        v.last_active_height = act - 1;
    }
    let all: Vec<String> = SEATS.iter().map(|s| s.to_string()).collect();
    for i in 0..200u64 {
        n.rv2_ledger_hook(&mut vals, act + i, "v1", Some("v3"), &all);
    }
    assert!(!vals["v3"].inactive);
    assert_eq!(vals["v3"].missed_turns, 0);
    assert_eq!(vals["v3"].lottery_weight(), 1_000.0);
    // Votes only every few blocks (late votes left out of some certs): still fine.
    for i in 0..300u64 {
        let voters = if i % (VOTE_MISS_GRACE / 2) == 0 { all.clone() } else { others("v3") };
        n.rv2_ledger_hook(&mut vals, act + 200 + i, "v1", Some("v3"), &voters);
    }
    assert!(!vals["v3"].inactive);
    assert_eq!(vals["v3"].missed_turns, 0);
    // A silent gap longer than the grace is charged, and the next vote
    // clears the run, so occasional gaps never add up to 20.
    let base = act + 600;
    for round in 0..30u64 {
        let h = base + round * 40;
        n.rv2_ledger_hook(&mut vals, h, "v1", Some("v1"), &all);
        for j in 1..=VOTE_MISS_GRACE + 3 {
            n.rv2_ledger_hook(&mut vals, h + j, "v1", Some("v3"), &others("v3"));
        }
        assert_eq!(vals["v3"].missed_turns, 3, "round {round}");
    }
    assert!(!vals["v3"].inactive);
}

/// A seat at the tip that dies (no pack, no vote) is charged from
/// `VOTE_MISS_GRACE` blocks after its last activity and is inactive after 20.
#[test]
fn dead_seat_goes_inactive_after_grace_plus_20() {
    let act = H0 + 500;
    let n = node(H0, act);
    let mut vals = seats(|_| 1_000);
    let all: Vec<String> = SEATS.iter().map(|s| s.to_string()).collect();
    let dead_at = act + 10;
    for h in act..=dead_at {
        n.rv2_ledger_hook(&mut vals, h, "v1", Some("v1"), &all);
    }
    assert_eq!(vals["v10"].last_active_height, dead_at);
    let others = others("v10");
    let mut went = None;
    for h in dead_at + 1..dead_at + 200 {
        n.rv2_ledger_hook(&mut vals, h, "v1", Some("v10"), &others);
        if h - dead_at <= VOTE_MISS_GRACE {
            assert_eq!(vals["v10"].missed_turns, 0, "within grace at {h}");
        }
        if vals["v10"].inactive && went.is_none() {
            went = Some(h);
        }
    }
    assert_eq!(went, Some(dead_at + VOTE_MISS_GRACE + MISSED_TURNS_INACTIVE));
    // The floor of 6 eligible seats still holds.
    assert!(vals.values().filter(|v| v.lottery_weight() > 0.0).count() >= crate::params_v2::MIN_ELIGIBLE_SEATS);
}

/// Far behind (> `VOTE_MISS_WINDOW`): misses are excused again (catching up).
#[test]
fn far_behind_seat_is_excused_after_window() {
    let act = H0 + 500;
    let n = node(H0, act);
    let mut vals = seats(|_| 1_000);
    vals.get_mut("v10").unwrap().last_active_height = act;
    let stale = act + VOTE_MISS_WINDOW + 1;
    for i in 0..40u64 {
        n.rv2_ledger_hook(&mut vals, stale + i, "v1", Some("v10"), &others("v10"));
    }
    assert_eq!(vals["v10"].missed_turns, 0);
    assert!(!vals["v10"].inactive);
    // Never seen since the catch-up height: counted from it, so excused once
    // more than the window past it, and charged (after the grace) inside it.
    let mut vals = seats(|_| 1_000);
    for i in 0..40u64 {
        n.rv2_ledger_hook(&mut vals, H0 + VOTE_MISS_WINDOW + 1 + i, "v1", Some("v10"), &others("v10"));
    }
    assert!(!vals["v10"].inactive);
    assert_eq!(vals["v10"].missed_turns, 0);
    let mut vals = seats(|_| 1_000);
    for i in 0..40u64 {
        n.rv2_ledger_hook(&mut vals, act + i, "v1", Some("v10"), &others("v10"));
    }
    assert!(vals["v10"].inactive, "silent since the catch-up height: dead");
}

/// One round of the equal-odds lottery over `n.validators` at `h`.
fn sim(n: &mut Node, from: u64, to: u64, dead: &str, lagging: &str, seed: &str) -> Option<u64> {
    let mut dead_at = None;
    let mut parent: Vec<String> = Vec::new();
    for h in from..to {
        n.tip_height = h - 1;
        n.tip_hash = sha256_hex(format!("{seed}|{h}").as_bytes());
        let Some(r0) = n.rv2_round0(h) else { break };
        // Votes in the parent certificate: the previous height's committee,
        // minus the dead seat.
        // The lagging seat's vote lands in about half of them (late votes).
        let late = u8::from_str_radix(&sha256_hex(format!("{seed}|late|{h}").as_bytes())[..2], 16).unwrap() < 128;
        let alive: Vec<String> = parent
            .iter()
            .filter(|s| s.as_str() != dead && !(s.as_str() == lagging && late))
            .cloned()
            .collect();
        parent = n.base_lottery_order();
        // Dead and lagging seats never seal their turn; the next live seat packs.
        let packer = if r0 == dead || r0 == lagging {
            parent.iter().find(|s| s.as_str() != lagging && s.as_str() != dead).cloned().unwrap()
        } else {
            r0.clone()
        };
        let mut vals = n.validators.clone();
        n.rv2_ledger_hook(&mut vals, h, &packer, Some(&r0), &alive);
        n.validators = vals;
        if dead_at.is_none() && n.validators.get(dead).is_some_and(|v| v.inactive) {
            dead_at = Some(h);
        }
    }
    dead_at
}

/// Lottery simulation after activation with 10 equal-odds seats, one dead
/// low-bond (1,000 vs 50,000) seat and one voting-but-never-packing seat:
/// over many seeds the dead seat always goes inactive inside the window and
/// the lagging seat never does. With the rule off the lagging seat is
/// inactivated (the 11 Dec 2026 v3 failure).
#[test]
fn lottery_sim_dead_low_bond_inactive_lagging_voter_kept() {
    let act = H0 + 100;
    let mut worst = 0;
    for s in 0..40 {
        let mut n = node(H0, act);
        n.validators = seats(|id| if id == "v10" { 1_000 } else { 50_000 });
        for v in n.validators.values_mut() {
            v.last_active_height = act;
        }
        let seed = format!("seed{s}");
        let at = sim(&mut n, act + 1, act + VOTE_MISS_WINDOW, "v10", "v3", &seed)
            .unwrap_or_else(|| panic!("{seed}: dead low-bond seat never went inactive"));
        worst = worst.max(at - act);
        assert!(!n.validators["v3"].inactive, "{seed}: lagging voter inactivated");
        assert_eq!(n.validators["v3"].missed_turns, 0, "{seed}");
        for (id, v) in &n.validators {
            if id != "v10" {
                assert!(!v.inactive, "{seed}: {id}");
            }
        }
    }
    assert!(worst < VOTE_MISS_WINDOW - 300, "dead seat margin: worst {worst}");
    // Rule off: the same lagging voter is inactivated.
    let mut n = node(H0, u64::MAX);
    n.validators = seats(|_| 50_000);
    for v in n.validators.values_mut() {
        v.last_active_height = act;
    }
    sim(&mut n, act + 1, act + 20_000, "none", "v3", "legacy");
    assert!(n.validators["v3"].inactive, "legacy rule inactivates a voting seat: {:?}", (n.validators["v3"].missed_turns, n.validators["v3"].last_active_height, n.catchup_miss_from_height, n.rewards_v2_from_height));
}

// ---------------------------------------------------------------- auto-reactivate

const COOL: u64 = crate::params_v2::AUTO_REACTIVATE_COOLOFF_BLOCKS;

/// Node "v1" at tip `T` with rewards-v2 open, its seat inactive, peers fresh.
fn ar_node(min_fee: u64) -> Node {
    let mut n = Node::new("v1", ChainConfig { min_fee, ..Default::default() }, ring(), &users());
    for id in SEATS {
        n.register_validator(id, 1_000);
    }
    n.tip_height = 5_000;
    n.rewards_v2_from_height = 1;
    n.rewards_v2_epoch = 0;
    n.now_ms = 10_000_000;
    let now = n.now_ms;
    let tip = n.tip_height;
    for v in n.validators.values_mut() {
        v.last_pong_ms = now;
        v.last_advertised_tip = Some(tip);
    }
    n.best_peer_tip = tip;
    n.validators.get_mut("v1").unwrap().inactive = true;
    n.validators.get_mut("v1").unwrap().missed_turns = 20;
    n
}

fn advance(n: &mut Node, by: u64) {
    n.tip_height += by;
    n.best_peer_tip = n.tip_height;
}

fn ours_pending(n: &Node) -> usize {
    n.mempool.iter_candidates().filter(|t| t.account == "v1").count()
}

#[test]
fn auto_reactivate_waits_cooloff_then_submits_once() {
    let mut n = ar_node(0);
    let mut st = AutoReactivate::default();
    assert_eq!(n.auto_reactivate_tick(&mut st, COOL), AutoReactivateOutcome::CoolingOff { up: 0, need: COOL });
    advance(&mut n, COOL - 1);
    assert!(matches!(n.auto_reactivate_tick(&mut st, COOL), AutoReactivateOutcome::CoolingOff { .. }));
    assert_eq!(ours_pending(&n), 0);
    advance(&mut n, 1);
    let out = n.auto_reactivate_tick(&mut st, COOL);
    assert!(matches!(out, AutoReactivateOutcome::Submitted(_)), "{out:?}");
    assert_eq!(ours_pending(&n), 1);
    // In the mempool: no second tx.
    assert_eq!(n.auto_reactivate_tick(&mut st, COOL), AutoReactivateOutcome::Backoff { since: 0, need: COOL });
    // Dropped without landing: still at most one attempt per cool-off.
    let ids: Vec<String> = n.mempool.iter_candidates().map(|t| t.tx_id.clone()).collect();
    n.mempool.remove_many(&ids);
    advance(&mut n, COOL - 1);
    assert!(matches!(n.auto_reactivate_tick(&mut st, COOL), AutoReactivateOutcome::Backoff { .. }));
    assert_eq!(ours_pending(&n), 0);
    advance(&mut n, 1);
    assert!(matches!(n.auto_reactivate_tick(&mut st, COOL), AutoReactivateOutcome::Submitted(_)));
}

#[test]
fn auto_reactivate_tx_is_a_valid_own_account_reactivate() {
    let mut n = ar_node(0);
    let mut st = AutoReactivate::default();
    n.auto_reactivate_tick(&mut st, COOL);
    advance(&mut n, COOL);
    assert!(matches!(n.auto_reactivate_tick(&mut st, COOL), AutoReactivateOutcome::Submitted(_)));
    let seq = n.state.get("v1").sequence;
    let t = Tx::sign_body(&n.keys, "v1", seq, "", 0, 0, n.cfg.network_id, TxBody::Reactivate { validator: "v1".into() }).unwrap();
    n.apply_protocol_tx(&t).unwrap();
    assert!(!n.validators["v1"].inactive);
    assert_eq!(n.validators["v1"].missed_turns, 0);
}

#[test]
fn auto_reactivate_never_fires_when_active_or_jailed() {
    let mut n = ar_node(0);
    n.validators.get_mut("v1").unwrap().inactive = false;
    let mut st = AutoReactivate::default();
    for _ in 0..3 {
        assert_eq!(n.auto_reactivate_tick(&mut st, COOL), AutoReactivateOutcome::Idle("active"));
        advance(&mut n, COOL);
    }
    assert_eq!(ours_pending(&n), 0);
    let mut n = ar_node(0);
    n.validators.get_mut("v1").unwrap().jailed = true;
    let mut st = AutoReactivate::default();
    for _ in 0..3 {
        assert_eq!(n.auto_reactivate_tick(&mut st, COOL), AutoReactivateOutcome::Idle("jailed"));
        advance(&mut n, COOL);
    }
    assert_eq!(ours_pending(&n), 0);
    assert_eq!(st, AutoReactivate::default());
}

#[test]
fn auto_reactivate_cooloff_restarts_when_lagging() {
    let mut n = ar_node(0);
    let mut st = AutoReactivate::default();
    n.auto_reactivate_tick(&mut st, COOL);
    advance(&mut n, COOL - 10);
    n.best_peer_tip = n.tip_height + 3;
    assert_eq!(n.auto_reactivate_tick(&mut st, COOL), AutoReactivateOutcome::Lagging);
    assert_eq!(st.caught_up_since, None);
    advance(&mut n, 3);
    assert_eq!(n.auto_reactivate_tick(&mut st, COOL), AutoReactivateOutcome::CoolingOff { up: 0, need: COOL });
    advance(&mut n, COOL - 1);
    assert!(matches!(n.auto_reactivate_tick(&mut st, COOL), AutoReactivateOutcome::CoolingOff { .. }));
    assert_eq!(ours_pending(&n), 0);
}

#[test]
fn auto_reactivate_low_or_zero_fee_balance_is_graceful() {
    let mut n = ar_node(5);
    let mut a = n.state.get("v1");
    a.balance = 0;
    n.state.accounts.insert("v1".into(), a);
    let mut st = AutoReactivate::default();
    n.auto_reactivate_tick(&mut st, COOL);
    advance(&mut n, COOL);
    match n.auto_reactivate_tick(&mut st, COOL) {
        AutoReactivateOutcome::Skipped(why) => assert!(why.contains("below"), "{why}"),
        o => panic!("{o:?}"),
    }
    // No tight loop: the next try waits a full cool-off.
    for _ in 0..5 {
        assert!(matches!(n.auto_reactivate_tick(&mut st, COOL), AutoReactivateOutcome::Backoff { .. }));
    }
    assert_eq!(ours_pending(&n), 0);
    // Funded later: the next window submits.
    let mut a = n.state.get("v1");
    a.balance = 1_000;
    n.state.accounts.insert("v1".into(), a);
    advance(&mut n, COOL);
    let out = n.auto_reactivate_tick(&mut st, COOL);
    assert!(matches!(out, AutoReactivateOutcome::Submitted(_)), "{out:?}");
}

#[test]
fn auto_reactivate_missing_or_mismatched_key_is_graceful() {
    // On-chain account key differs from the seat key in the ring.
    let mut n = ar_node(0);
    let mut a = n.state.get("v1");
    a.meta.public_key = "ab".repeat(32);
    assert_ne!(Some(a.meta.public_key.clone()), n.keys.public_hex("v1"));
    n.state.accounts.insert("v1".into(), a);
    let mut st = AutoReactivate::default();
    n.auto_reactivate_tick(&mut st, COOL);
    advance(&mut n, COOL);
    match n.auto_reactivate_tick(&mut st, COOL) {
        AutoReactivateOutcome::Skipped(why) => assert!(why.contains("different on-chain key"), "{why}"),
        o => panic!("{o:?}"),
    }
    assert_eq!(ours_pending(&n), 0);
    // No key in the ring at all.
    let mut n = ar_node(0);
    n.keys = KeyRing::new(CryptoScheme::HmacDev);
    let mut st = AutoReactivate::default();
    n.auto_reactivate_tick(&mut st, COOL);
    advance(&mut n, COOL);
    match n.auto_reactivate_tick(&mut st, COOL) {
        AutoReactivateOutcome::Skipped(why) => assert!(why.contains("no key"), "{why}"),
        o => panic!("{o:?}"),
    }
    assert!(matches!(n.auto_reactivate_tick(&mut st, COOL), AutoReactivateOutcome::Backoff { .. }));
}

#[test]
fn auto_reactivate_idle_before_rv2() {
    let mut n = ar_node(0);
    n.rewards_v2_from_height = u64::MAX;
    let mut st = AutoReactivate::default();
    assert!(matches!(n.auto_reactivate_tick(&mut st, COOL), AutoReactivateOutcome::Idle(_)));
}
