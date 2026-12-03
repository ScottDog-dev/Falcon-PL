# Falcon PL 2.11.26

Fresh-joiner catch-up release (#77). **No consensus, wire, state or `params_v2` change; block production unchanged.** Mixed 2.11.25 / 2.11.26 seats are fine (rolling upgrade). The seat-side parts only help joiners once the hubs (v1, v3) and other seats run 2.11.26.

## Why
New nodes loaded the snapshot, then stalled hundreds of blocks behind: hubs closed an observer's session when its send queue filled (tx gossip used most of the observer's bandwidth), 64-block seats silently ignored asks for older heights, slow ledger batches were deduped against re-asks, and a joiner never fell back to a fresh snapshot.

## Changes (#77)
- **Seat:** a full observer sink drops the fan line instead of closing the session; hubs send no tx gossip to observers; `observer_fan_dropped` counter in the mesh status line.
- **Joiner:** peers only count as catch-up sources for heights inside their 64-block body window.
- **Joiner:** lag > 64 with no advancing batch for 120 s falls back to a fresh snapshot.
- **Seat:** `snap_serve` ledger dedupe holds while a batch is queued (cap 60 s) and for 8 s after it is written.
- **Diagnostics:** the outbound reader logs peer EOF / read error.

## Tests
`cargo test --workspace --exclude fd-pl-snark` and `cargo test -p fd-pl-snark --release` on beartec-brain.
