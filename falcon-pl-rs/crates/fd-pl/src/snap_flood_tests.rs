//! 2.11.23: v1 stall at h=1,107,304 (1 Dec 2026). Node-local catch-up routing
//! only: no wire, state or consensus change.

use super::*;

fn users() -> Vec<(String, u64)> {
    vec![("alice".into(), 1_000_000), ("bob".into(), 1_000_000)]
}

const TIP: u64 = 1_107_304;

/// `me` at TIP; v1 = archive+hub, v3 = hub, v10 = seat; all fresh.
fn mesh(me: &str, archive: bool) -> Node {
    let mut n = Node::new(
        me,
        ChainConfig::default(),
        crate::crypto::KeyRing::new(crate::crypto::CryptoScheme::HmacDev),
        &users(),
    );
    for id in ["v1", "v3", "v10"] {
        n.register_validator(id, 1000);
    }
    n.cfg.archive = archive;
    n.now_ms = 1_000_000;
    n.tip_height = TIP;
    n.tip_hash = "aa".into();
    n.best_peer_tip = TIP;
    for id in ["v1", "v3", "v10"] {
        let now = n.now_ms;
        let v = n.validators.get_mut(id).unwrap();
        v.last_pong_ms = now;
        v.last_advertised_tip = Some(TIP);
        v.advertised_archive = id == "v1";
        v.advertised_hub = id == "v1" || id == "v3";
    }
    n
}

fn set_tip(n: &mut Node, id: &str, tip: u64) {
    n.validators.get_mut(id).unwrap().last_advertised_tip = Some(tip);
}

#[test]
fn archive_behind_us_is_not_a_snapshot_or_residual_source() {
    // v10 at 1,107,425; v1 (only archive) stuck at 1,107,304.
    let mut n = mesh("v10", false);
    n.tip_height = TIP + 121;
    n.best_peer_tip = TIP + 123;
    set_tip(&mut n, "v1", TIP);
    set_tip(&mut n, "v3", TIP + 121);
    assert_eq!(n.archive_seats(), vec!["v1".to_string()], "still listed for body pulls");
    assert!(n.archive_snap_sources().is_empty(), "a stale archive cannot serve us");
    // Hole rule: sustained empty residuals at lag 2. No source is ahead, so
    // no NeedSnapshot (before: v1 was asked for its stale pin every ~30 s).
    n.empty_residual_streak = Node::SMALL_HOLE_SNAP_STREAK;
    assert!(!n.snap_sources_available());
    assert!(!n.wants_snapshot());
    assert_eq!(n.take_catchup_pull(), Some(TIP + 122), "NeedLedgers keeps running");
    // Once v1 is ahead again it is a source again.
    set_tip(&mut n, "v1", TIP + 123);
    assert_eq!(n.archive_snap_sources(), vec!["v1".to_string()]);
    assert!(n.wants_snapshot());
    // Unknown tip (no ad yet) stays eligible, as for NeedLedgers.
    n.validators.get_mut("v1").unwrap().last_advertised_tip = None;
    assert_eq!(n.archive_snap_sources(), vec!["v1".to_string()]);
    // Equal tip: nothing newer to give.
    let t = n.tip_height;
    set_tip(&mut n, "v1", t);
    assert!(n.archive_snap_sources().is_empty());
}

#[test]
fn lagging_sole_archive_keeps_ledger_lane_inside_ram_window() {
    // v1: archive, no other archive exists (it never counts itself).
    for lag in [1u64, 2, 31, 32, 33, 82, 121, Node::RESIDUAL_BESIDE_SNAP_LAG - 1] {
        let mut n = mesh("v1", true);
        n.best_peer_tip = TIP + lag;
        set_tip(&mut n, "v3", TIP + lag);
        set_tip(&mut n, "v10", TIP + lag);
        n.empty_residual_streak = Node::RESIDUAL_NO_SERVER_STREAK;
        assert!(n.archive_snap_sources().is_empty());
        assert!(n.wants_snapshot(), "lag={lag}: snapshot stays available");
        assert!(n.small_lag_residual_allowed(), "lag={lag}");
        assert!(!n.snapshot_blocks_residual(), "lag={lag}: must not lock into snapshot-only");
        assert_eq!(n.take_catchup_pull(), Some(TIP + 1), "lag={lag}");
        // Unanswered pulls keep coming (no lock-out after the streak grows).
        for k in 0..30u32 {
            n.now_ms += Node::CATCHUP_INFLIGHT_MS + 1;
            assert_eq!(n.take_catchup_pull(), Some(TIP + 1), "lag={lag} pull {k}");
        }
        // Keep the hub's pong fresh across the simulated minutes.
        let now = n.now_ms;
        n.validators.get_mut("v3").unwrap().last_pong_ms = now;
        assert!(n.take_snapshot_pull(), "lag={lag}: NeedSnapshot still rate-limited, not blocked");
    }
}

#[test]
fn past_ram_window_or_poisoned_chain_stays_snapshot_only() {
    for lag in [Node::RESIDUAL_BESIDE_SNAP_LAG, 434, Node::SNAPSHOT_JOIN_LAG] {
        let mut n = mesh("v1", true);
        n.best_peer_tip = TIP + lag;
        set_tip(&mut n, "v3", TIP + lag);
        n.empty_residual_streak = Node::RESIDUAL_NO_SERVER_STREAK;
        assert!(n.wants_snapshot(), "lag={lag}");
        assert!(n.snapshot_blocks_residual(), "lag={lag}: only an archive holds these heights");
        assert_eq!(n.take_catchup_pull(), None, "lag={lag}");
    }
    // Fork poison at small lag still re-snaps.
    let mut n = mesh("v13", false);
    n.best_peer_tip = TIP + 40;
    set_tip(&mut n, "v1", TIP + 40);
    n.last_catchup_conflict = "catch-up conflict: state root mismatch at h=1107305".into();
    assert!(n.wants_snapshot());
    assert!(!n.small_lag_residual_allowed());
    assert_eq!(n.take_catchup_pull(), None);
    // Operator hard-resync is unchanged.
    let mut n = mesh("v13", false);
    n.best_peer_tip = TIP + 40;
    n.need_hard_resync = true;
    assert!(!n.small_lag_residual_allowed());
}

#[test]
fn in_sync_seat_never_wants_a_snapshot() {
    let mut n = mesh("v10", false);
    n.empty_residual_streak = 50;
    assert!(!n.wants_snapshot());
    assert!(!n.small_lag_residual_allowed());
}
