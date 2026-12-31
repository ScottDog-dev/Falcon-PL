# Falcon PL v2.11.34 (Draft — Unarmed Activation Height)

## Summary
Separates Ethereum Sepolia and Base Sepolia bridge assets on Falcon so both post-quantum bridges run independently side by side, each backed exclusively by its own non-custodial vault:

- **Ethereum Sepolia (`FalconEthVault`, chain 11155111):** keeps `ETH` (`fETH`) and `USDC` (`fUSDC`), emits `eth-wd-v2|` claim leaves, and posts checkpoints **once a day** (every 20 epochs = 24,000 blocks) via `EthCheckpointBridge`.
- **Base Sepolia (`FalconBaseVault`, chain 84532):** switches to dedicated `BASE_ETH` (`fETH.b`) and `BASE_USDC` (`fUSDC.b`) rails, emitting `base-wd-v1|` claim leaves on the existing ~75-minute epoch cadence.

## Consensus & Activation
- Height-gated by `TESTNET_2300_SEPARATE_EVM_BRIDGES_FROM_HEIGHT` in `params_v2.rs`.
- **Currently unarmed (`u64::MAX`)** in this draft PR so it does not interfere with the `v2.11.33` (`TESTNET_2300_BTC_ANY_AMOUNT_FROM_HEIGHT = 1_586_400`) rollout.
- Set `TESTNET_2300_SEPARATE_EVM_BRIDGES_FROM_HEIGHT` to an approved future epoch boundary (e.g. >= 18–24h after release) before tagging `v2.11.34`.

## New Endpoints & CLI
- Node read-only HTTP: `/eth-claims`, `/eth-withdrawal-proof/<note_id>`, `/daily-checkpoints/latest`, `/daily-checkpoint/<epoch>`.
- `falcon-pl-ctl`: `submit-eth-pq-withdraw`, `submit-eth-pq-deposit`.
- Watcher: `scripts/pl-eth-pq-auto-mint.py`.

## Existing Base Test fETH Handling
Only 2 Base deposits were ever minted prior to separation (`alice`: 2 x 0.0005 ETH = 0.0010 ETH), and `alice` already withdrew 0.0007 ETH back to Base, leaving a residual 0.0003 fETH in `alice`. Pre-activation `base-wd-v1|` claims stay valid and claimable on Base; no state migration is required.
