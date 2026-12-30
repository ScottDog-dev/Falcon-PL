# Falcon PL 2.11.31

Post-quantum BTC4 bridge activation on public testnet (epoch 1297, height `1,556,400`).

- **Pre-activation (h < 1,556,400):** byte-identical state and block validity with `2.11.30`; mixed `2.11.30` / `2.11.31` seats are safe during rolling upgrade. `header_mmr_base_height` (1,516,800) and all other config stay unchanged.
- **At and after height `1,556,400` (epoch 1297):** all seats must be on `2.11.31`. BTC4 withdrawal attestations switch to direct SHA-256 claim-tree inclusion (`sha256-direct-v1`), rejecting new Groth16 attestations on Falcon while preserving Bitcoin-side Groth16 dispute proofs. Single-use bridge deposit addresses and on-chain operator key rotation (`OperatorRotateKeys`) activate. BIP-360 (P2MR) remains off until Bitcoin activates it.

## Changes since 2.11.30
- **#97:** Post-quantum BTC4 bridge rebuild — direct SHA-256 withdrawal attestation (`sha256-direct-v1`) + SHA-256 claim tree, single-use bridge deposit/fronting/payout/change addresses (returning users still share the pool), on-chain operator key rotation with 2-epoch grace/cooldown, frozen Testnet3 signing paths permanently retired, and BIP-360 P2MR output adapter (gated off).
- **v2.11.31 bump:** sets `TESTNET_2300_BTC_PQ_ATTEST_FROM_HEIGHT = 1_556_400` (epoch 1297).

## Tests
- `product_version_is_locked_to_crate`, `product_version_is_2975`, and `btc_pq_e2e_tests` pass locally and in CI.
