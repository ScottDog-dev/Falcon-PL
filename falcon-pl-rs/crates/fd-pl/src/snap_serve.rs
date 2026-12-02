// Copyright (c) 2025-2026 BEARTEC. All rights reserved. See LICENSE.
//! Server-side snapshot serve governor (2.11.23). Node-local networking only:
//! no wire format, state, or consensus effect.
//!
//! 1 Dec 2026, h=1,107,304 (v1 stall, ~35 min): v1 (falcon1, the only archive,
//! one home uplink) answered every `NeedSnapshot` with an offer plus a push of
//! up to 48 chunks (~25 MB of hex per push), and every `NeedSnapshotChunk` with
//! another 512 KB line, however often it was asked:
//!
//! - v10 sent the same `NeedSnapshot` up to six times in one second (one copy
//!   per fanout lane that carried v1's id) and again every ~30 s;
//! - from 19:12 v1 was itself behind, so its pin (its own stuck tip) was
//!   older than the requester's tip. The requester dropped the offer as stale,
//!   but the push had already been queued;
//! - joiners re-ask a window of 16 chunks after 1.5 s without progress. On a
//!   ~100 KB/s uplink a single chunk takes ~5 s, so every chunk still in the
//!   queue was queued again.
//!
//! v1's outbound queues went 7 → 21 MB, its pipes were shed, and its own
//! catch-up replies were dropped ("catch-up lane full", 5,178 in 66 min).
//! This governor decides, per request, whether to answer and whether to push:
//!
//! 1. the same requester's `NeedSnapshot` again within `DUP_REQUEST_MS`: no
//!    reply (the first answer is still on its way);
//! 2. a requester whose advertised tip is at or above the pin, or a server
//!    that is itself more than `SERVER_LAG_LIMIT` behind: offer only, no push
//!    (a 2.11.22 joiner treats a stale offer as "back off 30 s");
//! 3. one push per requester per `PUSH_COOLDOWN_MS`, whatever the sha (the
//!    2.9.69 rule keyed on requester **and** sha, so a rotated pin pushed
//!    again at once);
//! 4. at most `MAX_PUSHES_PER_WINDOW` pushes from this seat per
//!    `PUSH_WINDOW_MS`, all requesters together;
//! 5. a chunk already sent to the same requester within `CHUNK_DEDUPE_MS` is
//!    not queued again, each requester gets at most `CHUNKS_PER_REQUESTER`
//!    chunks per `CHUNK_WINDOW_MS`, and a lagging server serves at most
//!    `LAGGING_CHUNKS_PER_WINDOW` chunks per window in total, so its own
//!    catch-up keeps the uplink.

use std::collections::{HashMap, VecDeque};

/// Same requester, same `NeedSnapshot`, this soon: answer once.
pub const DUP_REQUEST_MS: u64 = 3_000;
/// One offer+push per requester per this window (any sha).
pub const PUSH_COOLDOWN_MS: u64 = 120_000;
/// Global push budget window.
pub const PUSH_WINDOW_MS: u64 = 60_000;
/// Pushes per `PUSH_WINDOW_MS`, all requesters together.
pub const MAX_PUSHES_PER_WINDOW: usize = 2;
/// Our own lag (blocks) above which we stop pushing and throttle chunks.
/// Same bound as `seat_serves_join_snap` (a seat serves only within 8).
pub const SERVER_LAG_LIMIT: u64 = 8;
/// A chunk index sent to a requester is not re-queued for it this soon. Under
/// the joiner's 15 s stall abort, so a chunk that was really lost is re-sent
/// before the joiner gives up on this source.
pub const CHUNK_DEDUPE_MS: u64 = 8_000;
/// Per-requester chunk budget window.
pub const CHUNK_WINDOW_MS: u64 = 10_000;
/// Chunks (256 KiB raw, ~512 KB hex) per requester per `CHUNK_WINDOW_MS`:
/// ~0.8 MB/s raw, enough for a 123 MB join pin well inside the joiner's
/// 8 min slow-source budget.
pub const CHUNKS_PER_REQUESTER: u32 = 32;
/// While we lag by more than `SERVER_LAG_LIMIT`: chunks per window, total.
pub const LAGGING_CHUNKS_PER_WINDOW: u32 = 4;
/// 2.11.24: observer (non-seat) sessions are paced at 256 kB/s by default
/// (`OBSERVER_SESSION_KBPS`, and 768 kB/s for all observers together). 2.11.23
/// granted them the seat budget (32 chunks / 10 s, ~16 MB of hex) and an
/// 8 s re-queue window, so a fresh joiner's window re-asks queued the same
/// chunks again while the first copies still waited behind the pacing: v1
/// sent ~330 MB to observers in 20 min for one ~18 MB pin (2 Dec 2026), the
/// joiner saw no chunk for 15 s and dropped v1 as stalled every round, and its
/// ledger replies sat behind the chunks. Observers get what their pacing can
/// carry, and a chunk is not re-queued while the first copy can still be in
/// the paced queue.
/// 12 per 10 s (2.11.24, was 8: a 13 MB seat pin took ~110 s, ~120 kB/s);
/// still under the seat budget, the 256 kB/s pacing is the real cap.
/// 8 per 10 s: ~2.5 MB of zstd'd hex chunks, what a 256 kB/s session carries
/// (a rehearsal at 4 / 10 s took 121 s for a 13 MB pin vs 47 s unthrottled).
pub const OBSERVER_CHUNKS_PER_WINDOW: u32 = 12;
/// Observer chunk re-queue window. The joiner keeps at most a 16-chunk
/// window outstanding; at 256 kB/s an uncompressed 16-chunk backlog (~8 MB of
/// hex) drains in ~32 s, so a copy still in the paced queue is never queued
/// again. Also > the joiner's 15 s stall abort.
pub const OBSERVER_CHUNK_DEDUPE_MS: u64 = 45_000;
/// Chunks pushed with an offer to an observer (seats: `SNAPSHOT_PUSH_MAX`).
pub const OBSERVER_PUSH_MAX: u32 = 4;

/// A newer pin must be at least this many heights ahead of the download in
/// progress before a joiner abandons it (2.11.24).
pub const SNAP_SWITCH_MIN_NEWER: u64 = 16;

/// Joiner side (2.11.24): drop the download in progress for a newer offer?
///
/// Only while the download is early (under a quarter of the chunks) and the
/// new pin is clearly newer. Rehearsal, 2 Dec: the capped archive's first pin
/// (~20 behind when offered, ~150 s to download) landed the joiner 80-95
/// behind, past the 64 full blocks a seat holds, so only the archive could
/// serve its catch-up. A seat's join pin is at its tip.
pub fn switch_to_newer_offer(cur_tip: u64, cur_got: u32, cur_total: u32, new_tip: u64) -> bool {
    new_tip >= cur_tip.saturating_add(SNAP_SWITCH_MIN_NEWER)
        && (cur_total == 0 || (cur_got as u64) * 4 < cur_total as u64)
}
/// Bound on remembered (requester, sha, index) entries.
const MAX_SENT_ENTRIES: usize = 8_192;
/// Bound on remembered requesters.
const MAX_REQUESTERS: usize = 1_024;

/// What to do with one `NeedSnapshot`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NeedSnapVerdict {
    /// Duplicate of a request answered moments ago: send nothing.
    Ignore,
    /// Send the offer; do not push chunks (reason for the log).
    OfferOnly(&'static str),
    /// Send the offer and push up to the push cap.
    OfferAndPush,
}

/// Inputs describing the request and this seat.
#[derive(Debug, Clone, Copy)]
pub struct SnapServeCtx<'a> {
    /// Requester id (Hello id). Empty = anonymous (ctl, untagged lane).
    pub requester: &'a str,
    /// Tip the requester last advertised, if it is a known seat.
    pub requester_tip: Option<u64>,
    /// Tip of the snapshot we would offer.
    pub pin_tip: u64,
    /// Our own lag behind the best peer tip.
    pub own_lag: u64,
    pub now_ms: u64,
}

#[derive(Debug, Default)]
pub struct SnapServeGovernor {
    last_request: HashMap<String, u64>,
    last_push: HashMap<String, u64>,
    pushes: VecDeque<u64>,
    /// (requester, sha, index) → sent at.
    sent: HashMap<(String, String, u32), u64>,
    /// requester → (window start, chunks in window).
    chunk_budget: HashMap<String, (u64, u32)>,
    /// Lagging-server global chunk window (start, count).
    lagging_window: (u64, u32),
    /// Counters for the periodic log line.
    pub ignored: u64,
    pub offer_only: u64,
    pub pushed: u64,
    pub chunks_deduped: u64,
    pub chunks_throttled: u64,
}

impl SnapServeGovernor {
    pub fn new() -> Self {
        Self::default()
    }

    fn prune(&mut self, now: u64) {
        self.pushes.retain(|t| now.saturating_sub(*t) < PUSH_WINDOW_MS);
        if self.last_request.len() > MAX_REQUESTERS {
            self.last_request.retain(|_, t| now.saturating_sub(*t) < DUP_REQUEST_MS);
        }
        if self.last_push.len() > MAX_REQUESTERS {
            self.last_push.retain(|_, t| now.saturating_sub(*t) < PUSH_COOLDOWN_MS);
        }
        if self.chunk_budget.len() > MAX_REQUESTERS {
            self.chunk_budget.retain(|_, (s, _)| now.saturating_sub(*s) < CHUNK_WINDOW_MS);
        }
        // Still over the bound (a burst of distinct ids): forget the oldest
        // state rather than grow. Worst case is one extra answer.
        if self.last_request.len() > MAX_REQUESTERS {
            self.last_request.clear();
        }
        if self.last_push.len() > MAX_REQUESTERS {
            self.last_push.clear();
        }
        if self.chunk_budget.len() > MAX_REQUESTERS {
            self.chunk_budget.clear();
        }
        if self.sent.len() > MAX_SENT_ENTRIES / 2 {
            self.sent.retain(|_, t| now.saturating_sub(*t) < OBSERVER_CHUNK_DEDUPE_MS);
        }
        if self.sent.len() > MAX_SENT_ENTRIES {
            self.sent.clear();
        }
    }

    /// Before any work (pin refresh, offer): is this a repeat we already
    /// answered? Records the request when it is not.
    pub fn admit_request(&mut self, requester: &str, now_ms: u64) -> bool {
        self.prune(now_ms);
        if requester.is_empty() {
            return true;
        }
        if let Some(t) = self.last_request.get(requester) {
            if now_ms >= *t && now_ms - *t < DUP_REQUEST_MS {
                self.ignored += 1;
                return false;
            }
        }
        self.last_request.insert(requester.to_string(), now_ms);
        true
    }

    /// Offer only, or offer and push. Call after `admit_request` passed and
    /// the pin is known. Records the push when it grants one.
    pub fn push_verdict(&mut self, c: SnapServeCtx<'_>) -> NeedSnapVerdict {
        self.prune(c.now_ms);
        let v = self.decide(c);
        match v {
            NeedSnapVerdict::OfferAndPush => {
                self.pushed += 1;
                self.pushes.push_back(c.now_ms);
                if !c.requester.is_empty() {
                    self.last_push.insert(c.requester.to_string(), c.now_ms);
                }
            }
            NeedSnapVerdict::OfferOnly(_) => self.offer_only += 1,
            NeedSnapVerdict::Ignore => self.ignored += 1,
        }
        v
    }

    fn decide(&self, c: SnapServeCtx<'_>) -> NeedSnapVerdict {
        if c.requester_tip.is_some_and(|t| t >= c.pin_tip) {
            return NeedSnapVerdict::OfferOnly("requester not behind pin");
        }
        if c.own_lag > SERVER_LAG_LIMIT {
            return NeedSnapVerdict::OfferOnly("server lagging");
        }
        if !c.requester.is_empty() {
            if let Some(t) = self.last_push.get(c.requester) {
                if c.now_ms >= *t && c.now_ms - *t < PUSH_COOLDOWN_MS {
                    return NeedSnapVerdict::OfferOnly("requester push cooldown");
                }
            }
        }
        if self.pushes.len() >= MAX_PUSHES_PER_WINDOW {
            return NeedSnapVerdict::OfferOnly("push budget");
        }
        NeedSnapVerdict::OfferAndPush
    }

    /// One chunk to a seat `requester`: serve it now? Records it when yes.
    pub fn allow_chunk(&mut self, requester: &str, sha256: &str, index: u32, own_lag: u64, now_ms: u64) -> bool {
        self.allow_chunk_for(requester, sha256, index, own_lag, false, now_ms)
    }

    /// `allow_chunk` with the requester's session kind: `observer` = a named
    /// non-seat session (paced), which gets the observer budget and re-queue
    /// window.
    pub fn allow_chunk_for(
        &mut self,
        requester: &str,
        sha256: &str,
        index: u32,
        own_lag: u64,
        observer: bool,
        now_ms: u64,
    ) -> bool {
        self.prune(now_ms);
        let (dedupe_ms, per_window) = if observer {
            (OBSERVER_CHUNK_DEDUPE_MS, OBSERVER_CHUNKS_PER_WINDOW)
        } else {
            (CHUNK_DEDUPE_MS, CHUNKS_PER_REQUESTER)
        };
        let key = (requester.to_string(), sha256.to_string(), index);
        if !requester.is_empty() {
            if let Some(t) = self.sent.get(&key) {
                if now_ms >= *t && now_ms - *t < dedupe_ms {
                    self.chunks_deduped += 1;
                    return false;
                }
            }
            let b = self.chunk_budget.entry(requester.to_string()).or_insert((now_ms, 0));
            if now_ms < b.0 || now_ms - b.0 >= CHUNK_WINDOW_MS {
                *b = (now_ms, 0);
            }
            if b.1 >= per_window {
                self.chunks_throttled += 1;
                return false;
            }
        }
        if own_lag > SERVER_LAG_LIMIT {
            let w = &mut self.lagging_window;
            if now_ms < w.0 || now_ms - w.0 >= CHUNK_WINDOW_MS {
                *w = (now_ms, 0);
            }
            if w.1 >= LAGGING_CHUNKS_PER_WINDOW {
                self.chunks_throttled += 1;
                return false;
            }
            w.1 += 1;
        }
        if !requester.is_empty() {
            if let Some(b) = self.chunk_budget.get_mut(requester) {
                b.1 += 1;
            }
            self.sent.insert(key, now_ms);
        }
        true
    }

    /// Pushed chunks count as sent (dedupe the joiner's first window request,
    /// which asks for the same indices the push is already carrying).
    pub fn note_pushed_chunk(&mut self, requester: &str, sha256: &str, index: u32, now_ms: u64) {
        if requester.is_empty() {
            return;
        }
        self.sent.insert((requester.to_string(), sha256.to_string(), index), now_ms);
    }

    /// Short counters line for the periodic mesh log.
    pub fn summary(&self) -> String {
        format!(
            "snap_serve ignored={} offer_only={} pushed={} chunk_dedup={} chunk_throttled={}",
            self.ignored, self.offer_only, self.pushed, self.chunks_deduped, self.chunks_throttled
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(req: &str, tip: Option<u64>, pin: u64, lag: u64, now: u64) -> SnapServeCtx<'_> {
        SnapServeCtx { requester: req, requester_tip: tip, pin_tip: pin, own_lag: lag, now_ms: now }
    }

    #[test]
    fn burst_from_one_requester_is_answered_once() {
        // 18:58:38 on v1: six NeedSnapshot from v10 inside 0.8 s.
        let mut g = SnapServeGovernor::new();
        assert!(g.admit_request("v10", 1_000));
        for k in 1..6u64 {
            assert!(!g.admit_request("v10", 1_000 + k * 100), "copy {k}");
        }
        assert_eq!(g.ignored, 5);
        // Another requester is independent.
        assert!(g.admit_request("v3", 1_200));
        // After the window the requester is answered again.
        assert!(g.admit_request("v10", 1_000 + DUP_REQUEST_MS));
        // Anonymous (ctl / untagged) is never deduped by id.
        assert!(g.admit_request("", 1_000));
        assert!(g.admit_request("", 1_001));
    }

    #[test]
    fn stale_pin_or_lagging_server_never_pushes() {
        let mut g = SnapServeGovernor::new();
        // v1 at 1,107,304 offering its own tip to v10 at 1,107,425.
        assert_eq!(
            g.push_verdict(ctx("v10", Some(1_107_425), 1_107_304, 121, 0)),
            NeedSnapVerdict::OfferOnly("requester not behind pin")
        );
        // Same tip: nothing to gain either.
        assert_eq!(
            g.push_verdict(ctx("v10", Some(500), 500, 0, 0)),
            NeedSnapVerdict::OfferOnly("requester not behind pin")
        );
        // Requester behind the pin but the server itself lags: offer only.
        assert_eq!(
            g.push_verdict(ctx("v13", Some(100), 500, SERVER_LAG_LIMIT + 1, 0)),
            NeedSnapVerdict::OfferOnly("server lagging")
        );
        // At the limit it still serves.
        assert_eq!(g.push_verdict(ctx("v13", Some(100), 500, SERVER_LAG_LIMIT, 0)), NeedSnapVerdict::OfferAndPush);
        assert_eq!(g.pushed, 1);
        assert_eq!(g.offer_only, 3);
    }

    #[test]
    fn one_push_per_requester_per_cooldown_any_sha() {
        let mut g = SnapServeGovernor::new();
        assert_eq!(g.push_verdict(ctx("v10", None, 500, 0, 0)), NeedSnapVerdict::OfferAndPush);
        // A rotated pin (new sha, higher tip) inside the cooldown: offer only.
        assert_eq!(
            g.push_verdict(ctx("v10", None, 600, 0, PUSH_WINDOW_MS + 1)),
            NeedSnapVerdict::OfferOnly("requester push cooldown")
        );
        assert_eq!(g.push_verdict(ctx("v10", None, 600, 0, PUSH_COOLDOWN_MS)), NeedSnapVerdict::OfferAndPush);
    }

    #[test]
    fn global_push_budget_caps_concurrent_serves() {
        let mut g = SnapServeGovernor::new();
        let mut pushed = 0;
        for (k, id) in ["v3", "v6", "v10", "v12", "v13"].iter().enumerate() {
            if g.push_verdict(ctx(id, Some(1), 500, 0, k as u64 * 1_000)) == NeedSnapVerdict::OfferAndPush {
                pushed += 1;
            }
        }
        assert_eq!(pushed, MAX_PUSHES_PER_WINDOW);
        // The window slides.
        assert_eq!(g.push_verdict(ctx("v12", Some(1), 500, 0, PUSH_WINDOW_MS + 2_000)), NeedSnapVerdict::OfferAndPush);
        // Anonymous requesters share the global budget.
        let mut g = SnapServeGovernor::new();
        assert_eq!(g.push_verdict(ctx("", None, 5, 0, 0)), NeedSnapVerdict::OfferAndPush);
        assert_eq!(g.push_verdict(ctx("", None, 5, 0, 1)), NeedSnapVerdict::OfferAndPush);
        assert_eq!(g.push_verdict(ctx("", None, 5, 0, 2)), NeedSnapVerdict::OfferOnly("push budget"));
    }

    #[test]
    fn requeued_chunks_are_deduped_and_budgeted() {
        let mut g = SnapServeGovernor::new();
        // Push of 0..48 recorded; the joiner's immediate window 0..16 is a dup.
        for i in 0..48 {
            g.note_pushed_chunk("v10", "sha", i, 0);
        }
        for i in 0..16 {
            assert!(!g.allow_chunk("v10", "sha", i, 0, 500), "chunk {i} already pushed");
        }
        assert_eq!(g.chunks_deduped, 16);
        // Tail retry 1.5 s later for the same window: still deduped.
        assert!(!g.allow_chunk("v10", "sha", 3, 0, 1_500));
        // After CHUNK_DEDUPE_MS a lost chunk is re-sent.
        assert!(g.allow_chunk("v10", "sha", 3, 0, CHUNK_DEDUPE_MS));
        // Other sha / other requester: independent.
        assert!(g.allow_chunk("v10", "other", 3, 0, 600));
        assert!(g.allow_chunk("v13", "sha", 3, 0, 600));
        // Per-requester budget per window.
        let mut g = SnapServeGovernor::new();
        let ok = (0..100u32).filter(|i| g.allow_chunk("v6", "s", *i, 0, 10)).count();
        assert_eq!(ok as u32, CHUNKS_PER_REQUESTER);
        assert!(g.allow_chunk("v6", "s", 200, 0, 10 + CHUNK_WINDOW_MS));
    }

    #[test]
    fn lagging_server_keeps_its_uplink() {
        let mut g = SnapServeGovernor::new();
        let lag = SERVER_LAG_LIMIT + 50;
        let mut ok = 0;
        for (k, id) in ["v3", "v6", "v10", "v12"].iter().enumerate() {
            for i in 0..8u32 {
                if g.allow_chunk(id, "s", i, lag, 100 + k as u64) {
                    ok += 1;
                }
            }
        }
        assert_eq!(ok, LAGGING_CHUNKS_PER_WINDOW);
        // Next window opens a few more; back in sync, the cap is per requester only.
        assert!(g.allow_chunk("v3", "s", 20, lag, 100 + CHUNK_WINDOW_MS));
        assert!((0..20u32).all(|i| g.allow_chunk("v12", "t", i, 0, 100 + CHUNK_WINDOW_MS)));
    }

    #[test]
    fn memory_stays_bounded() {
        let mut g = SnapServeGovernor::new();
        for i in 0..(MAX_SENT_ENTRIES as u32 * 3) {
            let _ = g.allow_chunk(&format!("p{}", i % 50), "s", i, 0, i as u64 * 10);
            let _ = g.admit_request(&format!("r{i}"), i as u64);
        }
        assert!(g.sent.len() <= MAX_SENT_ENTRIES);
        assert!(g.last_request.len() <= MAX_REQUESTERS + 1);
    }

    /// 2.11.24 regression (2 Dec 2026): a fresh observer joiner against a
    /// throttled archive. The joiner asks a 16-chunk window and re-asks it
    /// every second; the archive's observer session drains ~256 kB/s
    /// (~0.5 chunk/s of hex). The archive must not queue more than the pacing
    /// can carry, and must never queue the same chunk twice while the first
    /// copy can still be waiting.
    #[test]
    fn fresh_observer_joiner_against_throttled_archive() {
        let mut g = SnapServeGovernor::new();
        let total: u32 = 68;
        let mut queued: Vec<(u32, u64)> = Vec::new(); // (index, queued at)
        let mut delivered = std::collections::BTreeSet::new();
        // Uncompressed worst case: 512 KB of hex at 256 kB/s.
        let drain_ms_per_chunk = 2_000u64;
        let mut next_free = 0u64;
        let mut now = 0u64;
        let mut max_backlog = 0usize;
        let mut last_progress = 0u64;
        let mut max_gap = 0u64;
        while delivered.len() < total as usize && now < 900_000 {
            // Writer: deliver queued chunks at the paced rate.
            while let Some(&(i, _)) = queued.first() {
                if next_free > now {
                    break;
                }
                next_free = next_free.max(now.saturating_sub(drain_ms_per_chunk)) + drain_ms_per_chunk;
                queued.remove(0);
                if delivered.insert(i) {
                    max_gap = max_gap.max(now - last_progress);
                    last_progress = now;
                }
            }
            // Joiner: re-ask the lowest 16 missing chunks every second.
            let window: Vec<u32> = (0..total).filter(|i| !delivered.contains(i)).take(16).collect();
            for i in window {
                if g.allow_chunk_for("obs-x", "sha", i, 0, true, now) {
                    assert!(
                        !queued.iter().any(|(q, _)| *q == i),
                        "chunk {i} queued twice while the first copy waits"
                    );
                    queued.push((i, now));
                }
            }
            max_backlog = max_backlog.max(queued.len());
            now += 1_000;
        }
        assert_eq!(delivered.len(), total as usize, "joiner finished");
        assert!(max_backlog <= 16, "backlog bounded by the joiner window ({max_backlog})");
        assert!(max_gap < 15_000, "no 15 s stall (gap {max_gap} ms)");
        assert!(now <= 8 * 60 * 1000, "inside the joiner's 8 min slow budget ({now} ms)");
    }

    #[test]
    fn seat_budget_unchanged_and_observer_budget_smaller() {
        let mut g = SnapServeGovernor::new();
        let seat = (0..64).filter(|i| g.allow_chunk("v10", "s", *i, 0, 0)).count() as u32;
        assert_eq!(seat, CHUNKS_PER_REQUESTER);
        let obs = (0..64).filter(|i| g.allow_chunk_for("obs-a", "s", *i, 0, true, 0)).count() as u32;
        assert_eq!(obs, OBSERVER_CHUNKS_PER_WINDOW);
        // Observer re-ask inside the longer window: still deduped.
        assert!(!g.allow_chunk_for("obs-a", "s", 0, 0, true, CHUNK_WINDOW_MS + 9_000));
        // After it: served again (a really lost chunk is re-sent).
        assert!(g.allow_chunk_for("obs-a", "s", 0, 0, true, OBSERVER_CHUNK_DEDUPE_MS + 1));
        assert!(OBSERVER_PUSH_MAX <= OBSERVER_CHUNKS_PER_WINDOW);
    }
}

#[cfg(test)]
mod switch_tests {
    use super::*;

    #[test]
    fn newer_offer_replaces_an_early_download_only() {
        // Archive pin 125, 4 of 77 chunks pushed; seat offers its tip 167.
        assert!(switch_to_newer_offer(125, 4, 77, 167));
        // Not clearly newer.
        assert!(!switch_to_newer_offer(125, 4, 77, 125 + SNAP_SWITCH_MIN_NEWER - 1));
        assert!(switch_to_newer_offer(125, 4, 77, 125 + SNAP_SWITCH_MIN_NEWER));
        // A quarter done or more: finish it.
        assert!(switch_to_newer_offer(125, 19, 77, 300));
        assert!(!switch_to_newer_offer(125, 20, 77, 300));
        assert!(!switch_to_newer_offer(125, 77, 77, 300));
        // Older or same pin never replaces.
        assert!(!switch_to_newer_offer(167, 0, 52, 125));
    }
}

