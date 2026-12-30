# Falcon PL 2.11.32

Header MMR repair for snapshot-joining and outside nodes. **No consensus change.** Mixed `2.11.31` / `2.11.32` seats are safe during rolling upgrade. `header_mmr_base_height` (1,516,800), the BTC4 PQ activation height (1,556,400) and all other config stay unchanged.

## Changes since 2.11.31
- **#100:** a node that joins by adopting a peer snapshot while running now keeps the snapshot's header MMR peaks. Before, the peaks were dropped, so a node past `header_mmr_base_height` could be left with a short header MMR and reject every new v5 block (`v5 header_mmr incomplete at height ...`), relying on slow peer backfill.
- **#100:** a node already at tip with a short header MMR keeps downloading peer snapshots it cannot adopt (they are not ahead). It now takes the header MMR peaks from those hash-verified snapshots: directly when the snapshot tip and hash equal its own, or from an older snapshot only when that snapshot's tip hash matches its own chain at that height, filling the tail from local hashes and leaving any remainder to peer backfill.
- **#100:** `install-falcon-node.sh` writes `header_mmr_from_height` (1,514,400), `checkpoint_epoch_len` (1,200) and `header_mmr_base_height` (1,516,800) into a new `keys/lc/bridge.json` on network 2300, and install/upgrade add only those keys when they are missing from an existing profile. Existing values are never changed.

## Tests
- `cargo test -p fd-pl --lib`: 947 passed, 0 failed, 10 ignored, including the new `snapshot_join_keeps_header_mmr_and_repairs_short_mmr_from_peer_snapshot`.
- `scripts/test-installer.sh` passes.
