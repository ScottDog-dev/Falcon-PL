# Falcon PL 2.11.28

Base Sepolia bridge release. **Consensus change gated at `header_mmr_from_height` (v5) on Falcon testnet**: every block-making seat must run 2.11.28 before that height, and `keys/lc/bridge.json` must carry the same `header_mmr_from_height` on every seat. Below it, behaviour is unchanged from 2.11.27, so mixed 2.11.27 / 2.11.28 seats are fine until then (rolling upgrade). With `header_mmr_from_height` absent or 0, v5 and the Base bridge stay unarmed.

## Changes since 2.11.27
- **#88 (FM-36):** v5 header MMR, daily checkpoint committee, `CheckpointBridge`.
- **#89 (FM-37):** v5 node config (`header_mmr_from_height`, `checkpoint_epoch_len` in `bridge.json`), restart-safe header MMR, checkpoint committee signing, Base relayer.
- **#90:** Base token bridge contracts: configurable `CheckpointBridge` genesis epoch and `FalconBaseVault` (ETH/USDC). Contracts only; not consensus.
- **#91:** Falcon-side Base bridge layer. `base-wd-v1|` withdrawal and refund leaves, v5-gated `BaseWithdraw` / `BaseDeposit` transactions (refused, not relayed, before `header_mmr_from_height`), `pl-base-auto-mint.py` Base Sepolia (chain 84532) deposit watcher, and read-only `--checkpoint-http` endpoints `/base-withdrawal-proof/<note_id>` and `/base-claims`. Ethereum Sepolia v3 settlement is unchanged.

## Tests
`cargo test -p fd-pl` on the branch merged as #91: 1,005 passed, 0 failed. Forge `base-stage1`: 26/26 passed, including the Rust-generated proof bundles claimed through `FalconBaseVault.claimWithdrawal`.
