//! 2.11.13 (f) CONSENSUS, gated by `redraw_from_height` (2300: release-build
//! placeholder `u64::MAX`). A committee that cannot reach 4-of-6 for a full
//! rotation of view-change time is replaced by a redraw entered with a
//! bonded-set quorum (7 of 10) of seats that never signed an OK at the height.

use super::*;

const TEN: [&str; 10] = ["v1", "v2", "v3", "v4", "v5", "v6", "v7", "v8", "v9", "v10"];

fn users() -> Vec<(String, u64)> {
    vec![("alice".into(), 1_000_000), ("bob".into(), 1_000_000)]
}

/// 10 bonded seats, committee 6, round-scoped votes and v4 headers from h=1,
/// h=1 committed, txs waiting for h=2.
fn ten_after_one() -> Network {
    let cfg = ChainConfig {
        pack_budget_ms: 0,
        progress_timeout_ms: 1_000,
        vote_rounds_from_height: 1,
        committee_size: 6,
        max_txs_per_ledger: 8,
        ..Default::default()
    };
    let mut net = Network::bootstrap(&TEN, 1000, &users(), cfg);
    let gid: Vec<String> = TEN.iter().map(|s| s.to_string()).collect();
    for n in net.nodes.values_mut() {
        n.qc_header_version = 4;
        n.qc_start_height = 1;
        n.init_seat_key_registry_from_genesis(&gid);
    }
    net.pong_all();
    net.payment("alice", "bob", 1, 1).unwrap();
    net.seal_next_height().expect("h=1");
    for _ in 0..3 {
        net.payment("alice", "bob", 1, 1).unwrap();
    }
    net.pong_all();
    for n in net.nodes.values_mut() {
        n.best_peer_tip = n.tip_height;
        n.freeze_open_height_schedule();
        n.sync_round_skips(2);
    }
    net
}

fn arm(net: &mut Network, from: u64) {
    for n in net.nodes.values_mut() {
        n.redraw_from_height = from;
    }
}

/// Run the round-timeout vote on `ids` once (sets the work clock), advance
/// their clocks past the redraw time, run it again; returns redraw voters.
fn redraw_votes(net: &mut Network, ids: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for id in ids {
        let n = net.nodes.get_mut(id).unwrap();
        let _ = n.maybe_view_change_vote();
    }
    for id in ids {
        let n = net.nodes.get_mut(id).unwrap();
        let wait = n.proposal_timeout_ms() * Node::REDRAW_AFTER_ROUNDS + 1_000;
        n.now_ms = n.now_ms.saturating_add(wait);
        if let Some((h, _, target)) = n.maybe_view_change_vote() {
            if target == Node::REDRAW_AFTER_ROUNDS {
                assert_eq!(h, 2);
                out.push(id.clone());
            }
        }
    }
    out
}

fn deliver_vc(net: &mut Network, to: &[String], voters: &[String], round: u64) {
    let tip = net.nodes["v1"].tip_hash.clone();
    for v in voters {
        for id in to {
            let n = net.nodes.get_mut(id).unwrap();
            let _ = n.vote_view_change(2, &tip, round, v);
        }
    }
}

fn split(net: &Network, n_dead: usize) -> (Vec<String>, Vec<String>) {
    let base = net.nodes["v1"].lottery_order();
    let dead: Vec<String> = base[..n_dead].to_vec();
    let live: Vec<String> = TEN.iter().map(|s| s.to_string()).filter(|s| !dead.contains(s)).collect();
    (dead, live)
}

#[test]
fn placeholder_keeps_redraw_off_on_2300() {
    // 2.11.13 release: 2300 activates redraw + bridge slim together at 945474.
    assert_eq!(crate::params_v2::TESTNET_2300_REDRAW_FROM_HEIGHT, 945_474);
    assert_eq!(crate::params_v2::redraw_from_height(2300), 945_474);
    assert_eq!(crate::params_v2::bridge_slim_from_height(2300), 945_474);
    let mut net = ten_after_one();
    let (_dead, live) = split(&net, 3);
    // Not armed (devnet default without FPL_REDRAW_FROM_HEIGHT): no redraw.
    arm(&mut net, u64::MAX);
    assert!(redraw_votes(&mut net, &live).is_empty());
    for n in net.nodes.values() {
        assert_eq!(n.lottery_order(), n.base_lottery_order());
    }
}

#[test]
fn redraw_committee_is_deterministic_and_prefers_outside_seats() {
    let net = ten_after_one();
    let a = net.nodes["v1"].redraw_committee(6);
    for n in net.nodes.values() {
        assert_eq!(n.redraw_committee(6), a, "same tip, same redraw on {}", n.id);
        assert_eq!(n.redraw_committee(11), a, "same epoch for rounds 6..11");
    }
    let base = net.nodes["v1"].base_lottery_order();
    assert_eq!(a.len(), 6);
    let outside: Vec<&String> = a.iter().filter(|id| !base.contains(id)).collect();
    assert_eq!(outside.len(), 4, "all 4 seats outside the base committee come first");
    assert!(a[..4].iter().all(|id| !base.contains(id)));
    assert_ne!(net.nodes["v1"].redraw_committee(12), a, "next epoch redraws again");
}

#[test]
fn dead_committee_recovers_through_redraw_and_catch_up_verifies() {
    let mut net = ten_after_one();
    arm(&mut net, 2);
    let (dead, live) = split(&net, 3); // round-0 proposer + 2 more: no 4-of-6 possible
    let voters = redraw_votes(&mut net, &live);
    assert_eq!(voters.len(), 7, "every live bonded seat votes the redraw");
    deliver_vc(&mut net, &live, &voters, Node::REDRAW_AFTER_ROUNDS);
    let redraw = net.nodes[&live[0]].redraw_committee(Node::REDRAW_AFTER_ROUNDS);
    for id in &live {
        let n = &net.nodes[id];
        assert_eq!(n.height_view_round, Node::REDRAW_AFTER_ROUNDS, "{id} entered the redraw");
        assert_eq!(n.lottery_order(), redraw);
        assert_eq!(n.sealed_committee(), redraw);
    }
    let proposer = net.nodes[&live[0]].round_proposer(Node::REDRAW_AFTER_ROUNDS).unwrap();
    assert!(live.contains(&proposer), "redraw proposer is a live outside seat");
    let ids: Vec<String> = TEN.iter().map(|s| s.to_string()).collect();
    let led = {
        let n = net.nodes.get_mut(&proposer).unwrap();
        for id in &ids {
            n.pong(id);
        }
        n.pack_as(&proposer).expect("redraw proposer packs")
    };
    assert_eq!(led.current_committee, redraw, "header carries the redrawn committee");
    for id in &live {
        net.nodes.get_mut(id).unwrap().accept_ledger(&led).unwrap_or_else(|e| panic!("{id}: {e}"));
    }
    let ok_voters: Vec<String> = redraw.iter().filter(|id| live.contains(id)).cloned().collect();
    assert!(ok_voters.len() >= 4);
    for id in &live {
        let n = net.nodes.get_mut(id).unwrap();
        for v in &ok_voters {
            n.vote_ok(&led.ledger_hash, v);
        }
        assert_eq!(n.tip_height, 2, "{id} committed through the redraw");
    }
    // A seat that was dead (round 0, base committee) catches the block up.
    let d = net.nodes.get_mut(&dead[0]).unwrap();
    assert_eq!(d.tip_height, 1);
    d.accept_ledger_catchup(&led).expect("catch-up accepts the redraw committee");
    assert_eq!(d.tip_height, 2);
}

#[test]
fn seats_that_signed_an_ok_never_vote_the_redraw() {
    let mut net = ten_after_one();
    arm(&mut net, 2);
    let (_dead, live) = split(&net, 3);
    let me = live[0].clone();
    net.nodes
        .get_mut(&me)
        .unwrap()
        .round_votes
        .entry(2)
        .or_default()
        .entry(0)
        .or_default()
        .insert(me.clone(), ("ab".repeat(32), String::new()));
    let voters = redraw_votes(&mut net, &live);
    assert!(!voters.contains(&me), "an OK at this height bars the redraw vote");
    assert_eq!(voters.len(), 6);
    // 6 of 10 is below the bonded-set quorum: nobody enters the redraw.
    deliver_vc(&mut net, &live, &voters, Node::REDRAW_AFTER_ROUNDS);
    for id in &live {
        assert!(net.nodes[id].height_view_round < Node::REDRAW_AFTER_ROUNDS, "{id}");
    }
}

#[test]
fn after_voting_the_redraw_no_base_round_ok() {
    let mut net = ten_after_one();
    arm(&mut net, 2);
    let (_dead, live) = split(&net, 3);
    let voters = redraw_votes(&mut net, &live[..1]);
    assert_eq!(voters.len(), 1);
    let n = &net.nodes[&live[0]];
    assert_eq!(n.redraw_vc_cast_at, 2);
    assert!(n.may_cast_own_ok(2, 0, &"cd".repeat(32)).is_err());
    assert!(n.may_cast_own_ok(2, Node::REDRAW_AFTER_ROUNDS, &"cd".repeat(32)).is_ok());
}

#[test]
fn four_dead_cannot_reach_the_bonded_quorum() {
    let mut net = ten_after_one();
    arm(&mut net, 2);
    let (_dead, live) = split(&net, 4);
    let voters = redraw_votes(&mut net, &live);
    assert_eq!(voters.len(), 6);
    deliver_vc(&mut net, &live, &voters, Node::REDRAW_AFTER_ROUNDS);
    for id in &live {
        assert!(net.nodes[id].height_view_round < Node::REDRAW_AFTER_ROUNDS);
    }
}

/// 2.11.13: a debug build panicked loading a live (more than 6 bonded) v4
/// snapshot: `load_snapshot` freezes the open height before the node applies
/// its QC bridge config, so it drew in v7 mode and the set check against the
/// sealed v8 next-6 failed. The load must succeed and use the sealed set, and
/// the check must still hold once v4 is configured.
#[test]
fn ten_seat_v4_snapshot_loads_with_sealed_next_committee() {
    let mut net = ten_after_one();
    for _ in 0..4 {
        net.payment("alice", "bob", 1, 1).unwrap();
        net.pong_all();
        net.seal_next_height().expect("seal");
    }
    let v1 = &net.nodes["v1"];
    let tip = v1.chain.last().unwrap().clone();
    assert!(tip.is_v4() && tip.next_committee.len() == 6);
    let path = std::env::temp_dir().join(format!("fpl-v4-freeze-{}-{}.json", std::process::id(), v1.tip_height));
    std::fs::write(&path, serde_json::to_vec(&v1.to_snapshot()).unwrap()).unwrap();
    let mut loaded = Node::load_snapshot(path.to_str().unwrap(), v1.keys.clone()).unwrap();
    let _ = std::fs::remove_file(&path);
    assert_eq!(loaded.schedule_committee, tip.next_committee);
    // As the binary does after load: arm v4, then re-freeze (debug check on).
    loaded.qc_header_version = 4;
    loaded.qc_start_height = 1;
    loaded.freeze_open_height_schedule();
    assert_eq!(loaded.schedule_committee, tip.next_committee);
}

// ---------------------------------------------------------------------------
// 2.11.25: h=1,147,890 split (3 Dec 2026). The majority sat in redraw round 6;
// three base seats came back in base rounds, a base seat packed h in round 2,
// the body reached a commit QC (round-6 OKs from 4 of the redraw committee)
// and the base seats committed it. The redraw-round seats checked it against
// the redraw committee and never could: `packer .. not in tip-fixed
// committee` live, `v4 current_committee mismatch` on catch-up and on their
// own soft-QC commit, so they stayed one height behind for good.
// ---------------------------------------------------------------------------

struct SplitCase {
    net: Network,
    live: Vec<String>,
    base: Vec<String>,
    redraw: Vec<String>,
    led: Ledger,
}

/// Live seats enter redraw round 6; base seat `base[2]` (one of the seats
/// that was away) packs h=2 in base round 2 under the base committee.
fn split_case() -> SplitCase {
    let mut net = ten_after_one();
    arm(&mut net, 2);
    let base = net.nodes["v1"].base_lottery_order();
    let (_dead, live) = split(&net, 3);
    let voters = redraw_votes(&mut net, &live);
    assert_eq!(voters.len(), 7);
    deliver_vc(&mut net, &live, &voters, Node::REDRAW_AFTER_ROUNDS);
    let redraw = net.nodes[&live[0]].redraw_committee(Node::REDRAW_AFTER_ROUNDS);
    for id in &live {
        assert_eq!(net.nodes[id].height_view_round, Node::REDRAW_AFTER_ROUNDS, "{id} in redraw");
    }
    // h=1 was sealed with unsigned votes; sign its cert so every seat can
    // run with `require_vote_sigs` (the live setting) from here on.
    let c1 = net.nodes["v1"].certs.get(&1).cloned().expect("h=1 cert");
    let sigs: Vec<String> = c1
        .voters
        .iter()
        .map(|v| net.nodes[v].sign_ok_vote_round(1, c1.round, &c1.ledger_hash))
        .collect();
    for n in net.nodes.values_mut() {
        let mut c = c1.clone();
        c.signatures = sigs.clone();
        n.certs.insert(1, c);
        n.cfg.require_vote_sigs = true;
    }
    let packer = base[2].clone();
    let ids: Vec<String> = TEN.iter().map(|s| s.to_string()).collect();
    let led = {
        let n = net.nodes.get_mut(&packer).unwrap();
        assert!(n.height_view_round < Node::REDRAW_AFTER_ROUNDS);
        n.height_view_round = 2;
        n.sync_round_skips(2);
        for id in &ids {
            n.pong(id);
        }
        n.pack_as(&packer).expect("base seat packs in round 2")
    };
    assert_eq!(led.skipped_predecessors, base[..2].to_vec());
    assert_eq!(led.current_committee, net.nodes[&live[0]].base_sealed_committee());
    assert_ne!(led.current_committee, redraw);
    assert!(net.nodes["v1"].verify_cert(led.parent_cert.as_ref().unwrap()).is_ok());
    SplitCase { net, live, base, redraw, led }
}

/// Signed OK from `voter` for `hash` at (h=2, `round`), delivered to `to`.
fn signed_ok(net: &mut Network, to: &str, voter: &str, hash: &str, round: u64) {
    let sig = net.nodes[voter].sign_ok_vote_round(2, round, hash);
    assert!(!sig.is_empty());
    let _ = net.nodes.get_mut(to).unwrap().vote_ok_round_ex(hash, voter, &sig, round);
}

/// Redraw-committee seats among the live ones (the round-6 OK signers).
fn redraw_signers(c: &SplitCase) -> Vec<String> {
    c.redraw.iter().filter(|id| c.live.contains(id)).cloned().collect()
}

#[test]
fn certified_base_round_block_reaches_redraw_seat_by_catch_up() {
    let mut c = split_case();
    let signers = redraw_signers(&c);
    assert!(signers.len() >= 4);
    let me = c.live.iter().find(|id| !signers[..4].contains(id)).unwrap().clone();
    let hash = c.led.ledger_hash.clone();
    // No cert yet: exactly the old failure, on both paths.
    {
        let n = c.net.nodes.get_mut(&me).unwrap();
        let e = n.validate_proposal_seats(&c.led).unwrap_err();
        assert!(e.contains("not in tip-fixed committee") || e.contains("skip claim"), "{e}");
        let e = n.accept_ledger_catchup(&c.led).unwrap_err();
        assert!(e.contains("v4 current_committee mismatch"), "{e}");
        assert_eq!(n.tip_height, 1);
    }
    // 3 of 4: still no commit cert, still refused.
    for v in &signers[..3] {
        signed_ok(&mut c.net, &me, v, &hash, Node::REDRAW_AFTER_ROUNDS);
    }
    {
        let n = c.net.nodes.get_mut(&me).unwrap();
        assert!(n.base_round_commit_cert(&c.led).is_none());
        assert!(n.accept_ledger_catchup(&c.led).is_err());
        assert_eq!(n.tip_height, 1);
    }
    // 4th redraw-committee OK completes the commit QC: catch-up now commits
    // and keeps the cert for the next packer.
    signed_ok(&mut c.net, &me, &signers[3], &hash, Node::REDRAW_AFTER_ROUNDS);
    let n = c.net.nodes.get_mut(&me).unwrap();
    assert!(n.validate_proposal_seats(&c.led).is_ok());
    n.accept_ledger_catchup(&c.led).expect("certified base-round block commits");
    assert_eq!(n.tip_height, 2);
    assert_eq!(n.tip_hash, hash);
}

#[test]
fn certified_base_round_block_commits_live_and_clears_pending() {
    let mut c = split_case();
    let signers = redraw_signers(&c);
    let hash = c.led.ledger_hash.clone();
    // (a) seat that never staged the body: OKs first, then the body.
    let a = c.live.iter().find(|id| !signers.contains(id)).unwrap().clone();
    for v in &signers[..4] {
        signed_ok(&mut c.net, &a, v, &hash, Node::REDRAW_AFTER_ROUNDS);
    }
    {
        let n = c.net.nodes.get_mut(&a).unwrap();
        assert_eq!(n.tip_height, 1, "QC without the body cannot commit");
        n.ingest_ledger(&c.led).unwrap_or_else(|e| panic!("{a}: {e}"));
        assert_eq!(n.tip_height, 2, "{a} commits the certified body");
        assert!(n.pending_proposal.is_none());
        assert!(n.certs.contains_key(&2));
    }
    // (b) v12 shape: the body is already this seat's pending proposal and
    // the round-6 QC arrives. Before 2.11.25 the soft-QC commit failed with
    // `v4 current_committee mismatch` and the pending stayed (i_may_pack off).
    let b = signers[0].clone();
    {
        let n = c.net.nodes.get_mut(&b).unwrap();
        n.open_bodies.insert(hash.clone(), c.led.clone());
        n.seen_at_height.insert(2, (c.led.packer.clone(), hash.clone()));
        n.pending_proposal = Some(c.led.clone());
    }
    for v in &signers[..4] {
        signed_ok(&mut c.net, &b, v, &hash, Node::REDRAW_AFTER_ROUNDS);
    }
    let n = &c.net.nodes[&b];
    assert_eq!(n.tip_height, 2, "{b}: {}", n.last_catchup_conflict);
    assert!(n.pending_proposal.is_none(), "pending clears once the height lands");
    // Next height opens normally (base rounds, fresh committee).
    assert_eq!(n.height_view_round, 0);
}

#[test]
fn base_round_block_with_next_items_parent_cert_applies_in_batch() {
    // A seat that restarted and holds none of the round OKs still applies
    // the block when the catch-up batch carries h+1, whose parent_cert
    // certifies it (verified like any parent_cert).
    let mut c = split_case();
    let signers = redraw_signers(&c);
    let hash = c.led.ledger_hash.clone();
    let cert = LedgerCert {
        height: 2,
        ledger_hash: hash.clone(),
        parent_hash: c.led.parent_hash.clone(),
        committee: c.redraw.clone(),
        voters: signers[..4].to_vec(),
        signatures: signers[..4]
            .iter()
            .map(|v| c.net.nodes[v].sign_ok_vote_round(2, Node::REDRAW_AFTER_ROUNDS, &hash))
            .collect(),
        round: Node::REDRAW_AFTER_ROUNDS,
    };
    // Stand-in for h+1: only its parent_cert matters here (it fails its own
    // packer signature and the batch stops there, keeping the new tip).
    let mut next = c.led.clone();
    next.height = 3;
    next.parent_hash = hash.clone();
    next.ledger_hash = "ab".repeat(32);
    next.parent_cert = Some(cert.clone());
    let me = c.live.iter().find(|id| !signers.contains(id)).unwrap().clone();
    let n = c.net.nodes.get_mut(&me).unwrap();
    // Alone (no next item) it is refused, as before.
    assert_eq!(n.apply_catchup_batch(std::slice::from_ref(&c.led)).unwrap(), 1);
    assert!(n.last_catchup_conflict.contains("v4 current_committee mismatch"), "{}", n.last_catchup_conflict);
    // A cert for another hash in h+1 does not help.
    let mut bad = next.clone();
    bad.parent_cert.as_mut().unwrap().ledger_hash = "cd".repeat(32);
    assert_eq!(n.apply_catchup_batch(&[c.led.clone(), bad]).unwrap(), 1);
    // A tampered signature does not help.
    let mut forged = next.clone();
    forged.parent_cert.as_mut().unwrap().signatures[0] = cert.signatures[1].clone();
    assert_eq!(n.apply_catchup_batch(&[c.led.clone(), forged]).unwrap(), 1);
    assert!(n.catchup_next_cert.is_none());
    // The real cert does.
    assert_eq!(n.apply_catchup_batch(&[c.led.clone(), next]).unwrap(), 2);
    assert_eq!(n.tip_hash, hash);
    assert!(n.certs.contains_key(&2));
    assert!(n.catchup_next_cert.is_none());
}

#[test]
fn uncertified_or_wrong_committee_or_wrong_packer_is_still_refused() {
    let mut c = split_case();
    let signers = redraw_signers(&c);
    let hash = c.led.ledger_hash.clone();
    let me = c.live.iter().find(|id| !signers.contains(id)).unwrap().clone();
    // Base-only seats OK in round 6: not the round-6 committee, no cert.
    let base_only: Vec<String> = c.base.iter().filter(|id| !c.redraw.contains(id)).cloned().collect();
    assert!(base_only.len() >= 4);
    for v in &base_only[..4] {
        signed_ok(&mut c.net, &me, v, &hash, Node::REDRAW_AFTER_ROUNDS);
    }
    {
        let n = c.net.nodes.get_mut(&me).unwrap();
        assert!(n.base_round_commit_cert(&c.led).is_none(), "wrong-committee OKs are no cert");
        assert!(n.accept_ledger_catchup(&c.led).is_err());
        // Forged: base committee named on a round-6 cert (wrong round for it).
        n.certs.insert(
            2,
            LedgerCert {
                height: 2,
                ledger_hash: hash.clone(),
                parent_hash: c.led.parent_hash.clone(),
                committee: c.base.clone(),
                voters: base_only[..4].to_vec(),
                signatures: Vec::new(),
                round: Node::REDRAW_AFTER_ROUNDS,
            },
        );
    }
    let sigs: Vec<String> = base_only[..4]
        .iter()
        .map(|v| c.net.nodes[v].sign_ok_vote_round(2, Node::REDRAW_AFTER_ROUNDS, &hash))
        .collect();
    {
        let n = c.net.nodes.get_mut(&me).unwrap();
        n.certs.get_mut(&2).unwrap().signatures = sigs;
        assert!(n.base_round_commit_cert(&c.led).is_none(), "round-6 cert must name the redraw committee");
        assert!(n.accept_ledger_catchup(&c.led).is_err());
        n.certs.remove(&2);
        assert_eq!(n.tip_height, 1);
    }
    // Now give it a real cert and check claims are still enforced.
    for v in &signers[..4] {
        signed_ok(&mut c.net, &me, v, &hash, Node::REDRAW_AFTER_ROUNDS);
    }
    let n = c.net.nodes.get_mut(&me).unwrap();
    assert!(n.base_round_commit_cert(&c.led).is_some());
    // Same hash, broken skip claim: base order still checked.
    let mut short = c.led.clone();
    short.skipped_predecessors.pop();
    let e = n.validate_proposal_seats(&short).unwrap_err();
    assert!(e.contains("skip claim"), "{e}");
    // Same hash, packer outside the base committee: no base-round claim.
    let mut outsider = c.led.clone();
    outsider.packer = c.redraw.iter().find(|id| !c.base.contains(id)).unwrap().clone();
    assert!(n.base_round_commit_cert(&outsider).is_none());
    assert!(n.validate_proposal_seats(&outsider).is_err());
    // Wrong parent: never.
    let mut orphan = c.led.clone();
    orphan.parent_hash = "ee".repeat(32);
    assert!(n.base_round_commit_cert(&orphan).is_none());
    // A seat not in a redraw round is unaffected (base check as before).
    let base_seat = c.net.nodes.get(&c.base[0]).unwrap();
    assert!(base_seat.height_view_round < Node::REDRAW_AFTER_ROUNDS);
    assert!(base_seat.base_round_commit_cert(&c.led).is_none());
}

#[test]
fn seat_one_behind_in_redraw_still_regossips_round_oks() {
    let mut c = split_case();
    let signers = redraw_signers(&c);
    let hash = c.led.ledger_hash.clone();
    let me = signers[0].clone();
    // Restart shape: only this seat's own round-6 OK is held; peers report h=2.
    signed_ok(&mut c.net, &me, &me, &hash, Node::REDRAW_AFTER_ROUNDS);
    let n = c.net.nodes.get_mut(&me).unwrap();
    n.best_peer_tip = 2;
    assert!(n.still_lagging());
    assert!(n.lagging_one_in_redraw());
    n.open_bodies.insert(hash.clone(), c.led.clone());
    n.now_ms = n.now_ms.saturating_add(10 * n.round_regossip_interval_ms());
    let out = n.stalled_round_regossip();
    assert!(
        out.iter().any(|m| matches!(m, RoundRegossip::Ok { voter, round, .. }
            if *voter == me && *round == Node::REDRAW_AFTER_ROUNDS)),
        "own round-6 OK is re-gossiped while one behind"
    );
    // Further behind (or not in a redraw round): unchanged, nothing sent.
    n.best_peer_tip = 3;
    assert!(!n.lagging_one_in_redraw());
    n.now_ms = n.now_ms.saturating_add(10 * n.round_regossip_interval_ms());
    assert!(n.stalled_round_regossip().is_empty());
}
