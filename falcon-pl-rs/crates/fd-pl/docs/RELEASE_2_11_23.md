# Falcon PL 2.11.23

Snapshot-serve flood fix (#73) for the v1 stall of 1 Dec 2026 (stuck at 1,107,304 for about 35 min). Networking and local routing only. **No consensus change, no activation height**: no wire, state, `params_v2` or quorum change, and Hello is unchanged. Mixed 2.11.22 / 2.11.23 seats are fine (rolling upgrade). The H = 1,110,000 multi-chain links v2 rule from 2.11.22 is already active and unchanged.

## Changes
- **Snapshot-serve flood governor** (`snap_serve::SnapServeGovernor`). Per-requester `NeedSnapshot` dedupe (3 s); one push per requester per 120 s (any sha); at most 2 pushes per 60 s overall; no push when the requester is not behind our pin or we lag more than 8. Per-requester chunk dedupe (8 s) and budget (32 chunks / 10 s), and 4 chunks / 10 s in total while we lag. Bounded maps.
- **Archive-ahead snapshot sources.** `archive_snap_sources()`: an archive that is not ahead of us is not used as a snapshot or `NeedLedgers` source. This stops lagging seats asking a lagging sole archive and then looping on its stale snapshot.
- **Chunk requests go to the offering source only** (never fall through to all seeds); a `SnapshotNo` from a non-source no longer cancels a good pull. `NeedSnapshot` fan-out: one copy per seat, at most 2 seats.
- **Correct per-session attribution.** The requester id comes from the dispatching session, not the shared `wire_from` slot that only the outbound reader writes.
- **Ledger catch-up up to lag 128.** Ledger catch-up keeps running beside a snapshot pull while lag < `VAL_MAX_CHAIN` (128); a snapshot pin overtaken by catch-up drops the pull, so a seat no longer locks into snapshot-only mode at small lag.

## Tests
`cargo test --workspace --exclude fd-pl-snark` and `cargo test -p fd-pl-snark --release` on beartec-brain, including 7 governor, 4 lib catch-up and 6 binary routing tests.
