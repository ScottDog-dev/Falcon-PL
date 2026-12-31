# Falcon PL v2.11.34

## Summary
Separates Ethereum Sepolia and Base Sepolia bridge assets on Falcon so both post-quantum bridges run independently side by side, each backed exclusively by its own non-custodial vault:

- **Ethereum Sepolia (`FalconEthVault`, chain 11155111):** keeps `ETH` (`fETH`) and `USDC` (`fUSDC`), emits `eth-wd-v2|` claim leaves, and posts checkpoints **once a day** (every 20 epochs = 24,000 blocks) via `EthCheckpointBridge`.
- **Base Sepolia (`FalconBaseVault`, chain 84532):** switches to dedicated `BASE_ETH` (`fETH.b`) and `BASE_USDC` (`fUSDC.b`) rails, emitting `base-wd-v1|` claim leaves on the existing ~75-minute epoch cadence.

## Consensus & Activation
- Height-gated by `TESTNET_2300_SEPARATE_EVM_BRIDGES_FROM_HEIGHT` in `params_v2.rs`.
- **Armed at `1_588_800`** (epoch 1324), 2,400 blocks after BTC any-amount activation at `1_586_400` (epoch 1322). Approved by Scott on 31 Dec 2026.

## New Endpoints & CLI
- Node read-only HTTP: `/eth-claims`, `/eth-withdrawal-proof/<note_id>`, `/daily-checkpoints/latest`, `/daily-checkpoint/<epoch>`.
- `falcon-pl-ctl`: `submit-eth-pq-withdraw`, `submit-eth-pq-deposit`.
- Watcher: `scripts/pl-eth-pq-auto-mint.py`.

## Existing Base Balances
At the start of the activation block, before its transactions, each account's outstanding pre-split Base balance is converted once: Base deposits minted as ETH/USDC, minus that account's pre-split Base withdrawals in the same asset, capped at its current balance. alice's remaining 0.0003 ETH from Base becomes 0.0003 BASE_ETH (fETH.b). Pre-activation Base claims remain claimable on Base.
Before activation, Falcon does not record the origin of individual tokens. If a user transferred Base-origin tokens to another Falcon account or locked them in lending or a pool, the portion no longer held by the original recipient is not converted automatically.

After activation, Base deposits are minted only as BASE_ETH / BASE_USDC. The updated Base watcher submits those assets. A Base deposit submitted with the old ETH/USDC asset name (for example one queued across activation) is also mapped to the corresponding Base-only asset.

## Daily Ethereum Checkpoints
Daily checkpoints start only after activation, every 20 epochs. The first daily checkpoint is signed by the committee drawn at the deployed Ethereum bridge's anchor, epoch 1316. Each later daily checkpoint is signed by the committee drawn at the previous daily checkpoint.

## Rollout Requirements
- Apply RELEASE_2_11_34_gateway.patch to the public wallet gateway (/usr/local/lib/falcon-pl/pl-walletd-gateway.py) so Ethereum claims and withdrawal proofs are reachable.
- Run the Ethereum Sepolia PQ deposit watcher as the node's authorized watcher (watcher-eth on falcon1), not watcher-eth-lc.
- Install the updated Base auto-mint script and the updated relayer.
