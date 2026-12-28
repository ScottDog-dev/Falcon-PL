# Falcon PL 2.11.29

Header MMR anchor release. **Consensus change gated at `header_mmr_base_height` on Falcon testnet**: every block-making seat must run 2.11.29 and carry the same `header_mmr_base_height` in `keys/lc/bridge.json` before that height. Below the anchor, behaviour matches 2.11.28 (the genesis-only header MMR root), so mixed 2.11.28 / 2.11.29 seats are fine until then (rolling upgrade). With `header_mmr_base_height` absent or 0, the legacy genesis-anchored header MMR is unchanged.

## Changes since 2.11.28
- **#93:** optional `header_mmr_base_height` anchor for snapshot-loaded nodes. At the anchor height the header MMR resets to a 1-leaf MMR of that ledger; afterwards each block appends at `height - base`, checkpoints seal `mmr_size = height - base`, and Base withdrawal proofs use the anchored leaf index. No Solidity changes.

## Why
Epoch 1262 sealed a genesis-only `header_mmr_root` (`header_mmr_leaves = 1`) while reporting `mmr_size = 1514400`, because no live seat holds history back to height 1. Relaying that checkpoint would break Falcon-to-Base withdrawal proofs. The anchor starts a complete MMR from a chosen epoch boundary instead.

## Tests
`cargo test -p fd-pl --lib` on the branch merged as #93: 933 passed, 0 failed. Forge `base-stage1`: 27/27 passed, including the Rust-generated anchored proof bundles claimed through `FalconBaseVault`.
