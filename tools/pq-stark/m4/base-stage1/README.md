# Stage 1 Base checkpoint bridge

Local Stage 1 contracts for the Falcon -> Base bridge, next to the M4 STARK verifier in `tools/pq-stark/m4/stark`.

Nothing in this folder has been deployed to Base Sepolia or any live network.

## What is here

- `src/CheckpointBridge.sol`: daily checkpoint, 6-hour challenge window, `proveWithdrawal`, `challengeEquivocation`, `challengeInvalidMmr`.
- `src/StarkW2CheckpointAdapter.sol`: `ICheckpointVerifier` adapter over the original 2-tx Falcon STARK verifier (`StarkVerifierW2`).
- `src/ICheckpointVerifier.sol`: adapter seam so Stage 2 can swap the verifier without changing bridge storage.
- `src/MmrVerify.sol`: SHA-256 header-MMR inclusion, matching the Rust `header_mmr`.
- `script/Relayer.s.sol`: local Anvil relayer phases.
- `script/DeployBaseSepolia.s.sol`: deploy script. Reads `DEPLOYER_PRIVATE_KEY` from the environment.
- `script/deploy_base_sepolia.sh`: dry-run wrapper. Simulates on local Anvil and reads Base Sepolia balance and gas price. Does not broadcast.

The checkpoint committee signs a QC statement whose hash is the checkpoint digest:

`sha256("falcon-checkpoint:v1" || epoch || height || mmrSize || ledgerHash || headerMmrRoot || nextCommitteeRoot)`

`challengeEquivocation` compares the conflicting proven statement hash with `digestOf(pending)`, not with the bare ledger hash.

## Recommended Base Sepolia parameters

| Parameter | Base Sepolia testnet | Mainnet plan |
|---|---|---|
| Checkpoint epoch | 1,200 Falcon blocks, about 2 hours, so committee rotation can be tested quickly | 14,400 Falcon blocks, about 1 day |
| `header_mmr_root` activation height | `0` means unarmed. Leave it at 0 until Scott sets the testnet activation height | set explicitly at the upgrade |
| Challenge window | 6 hours | 6 hours |
| Falcon network id | 9101 in the local e2e fixture | the live Falcon network id |
| Genesis | epoch 0, height 0, MMR size 1 | the real genesis checkpoint fields |

Activation height `0` is the safe default: v5 `header_mmr_root` sealing stays off until an activation height is chosen.

## Dry-run deploy

```bash
cd tools/pq-stark/m4/base-stage1
export DEPLOYER_PRIVATE_KEY=...          # never commit this
export GENESIS_COMMITTEE_ROOT=0x...      # epoch-1 checkpoint committee root
bash script/deploy_base_sepolia.sh
```

The wrapper refuses `--broadcast` unless a later approved live deploy sets `ALLOW_BASE_SEPOLIA_BROADCAST=yes`. Even then this prep script exits before sending.

Measured local Anvil receipt gas:

- deploy, 12 creation transactions: 22,135,298 gas
- 6 `registerKey` calls: 4,133,244 gas
- deploy + 6 registrations: 26,268,542 gas

## Testnet deployer

The only public deployer address recorded in this repo is the Ethereum Sepolia deployer in `docs/PQ-STARK-VERIFIER.md`:

`0x36d0Eb37b9F738c2b246fe1D5C2dCD9bf744A24E`

On Base Sepolia that address is an unused EOA (nonce 0, balance 0). It can receive Base Sepolia test ETH if Scott still controls that key. No separate Base Sepolia deployer is configured.

## Tests

```bash
forge test
```

Needs `forge-std` on `lib/` (not committed).

## FM-37 live relayer

`relayer/falcon_base_relayer.py` relays finalized Falcon epoch checkpoints to `CheckpointBridge`.

```bash
python3 relayer/falcon_base_relayer.py \
  --node http://127.0.0.1:19481 \
  --rpc "$BASE_SEPOLIA_RPC" \
  --bridge 0x... --stark 0x... --batch 0x... --adapter 0x... \
  --m3 /path/fpl-stark-m3 --wire2 /path/fpl-stark-wire2 \
  --dry-run --once
```

- `--node` is either the node's read-only checkpoint HTTP listener (`--checkpoint-http`, `/checkpoints/latest` and `/checkpoint/<epoch>`) or its p2p address, which answers the `{"type":"checkpoint_req","epoch":N}` RPC line.
- `--dry-run` simulates and broadcasts nothing. `--once` does one pass; without it the relayer loops every `--interval` seconds.
- The signing key is read from `RELAYER_PRIVATE_KEY` (override the name with `--key-env`) and is never printed.
- The STARK prover proves committee slots 1, 2, 4 and 5, so the relayer needs signatures from those four members. If one of them has not signed, it stops with a clear error.
- Nothing here deploys contracts. A live Base Sepolia run needs Scott's approval.
