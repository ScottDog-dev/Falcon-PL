# Base Sepolia token bridge (FalconBaseVault)

Draft, not deployed. Nothing here has been sent to Base Sepolia.

## Contracts

- `src/CheckpointBridge.sol`: checkpoint verifier. The constructor now takes `uint64 initialEpoch`, the epoch stored in the genesis checkpoint at index 0. The first submitted checkpoint must be `initialEpoch + 1`. Existing tests and local scripts pass `0`. `DeployBaseSepolia.s.sol` reads `FALCON_GENESIS_EPOCH` (default 0), plus optional `GENESIS_HEIGHT` (default 0) and `GENESIS_MMR_SIZE` (default 1). Live Falcon epochs are `height / 1200`, so set `FALCON_GENESIS_EPOCH` to the epoch just before the first epoch to relay.
- `CheckpointBridge.verifyWithdrawal(...)`: read-only inclusion check (finalized, not frozen, MMR proof). It does not check or set the replay flag.
- `src/FalconBaseVault.sol`: ETH and USDC vault. No owner, guardian, pause, rescue or upgrade.

## Deposits (Base to Falcon)

- `depositEth(bytes20 dest20)` payable and `depositUsdc(bytes20 dest20, uint256 amount)`.
- `dest20 = sha256(lowercase Falcon account)[:20]`, same as v3.
- `depositId = keccak256(abi.encode(chainid, vault, nonce))`, same derivation as v3.
- Event, same signature as v3 so a watcher can reuse its decoder:
  `Deposit(bytes32 indexed depositId, address indexed sender, bytes20 dest20, address token, uint256 amount, uint64 timestamp)`.
  `token` is `address(0)` for ETH.
- `fundPool` adds payout liquidity and emits no `Deposit`.

## Withdrawals (Falcon to Base)

`claimWithdrawal` is permissionless and pays only when all of these hold:

1. The header ledger hash is in the header MMR of a finalized, unfrozen checkpoint (`verifyWithdrawal`). A checkpoint still inside its 6-hour challenge window, or a frozen one, is rejected.
2. The v5 seal binds the claim root: `ledger_hash = sha256("pl-ledger:v5-seal" || inner || nextCommitteeRoot || claimRoot || headerMmrRoot)`.
3. The leaf `sha256("base-wd-v1|" || noteId || dest20 || uint64_be(amount) || flag)` is in the claim tree under that claim root. The tree is the Falcon `evm_spv::build_tree` tree: sha256 pairs, an odd level repeats its last node.
4. `noteId` has not been paid before (`paid`).

The prefix `base-wd-v1|` differs from the Sepolia prefix `evm-wd-v1|`, so a Sepolia withdrawal leaf cannot be paid on Base.

`proveWithdrawal` does not bind `withdrawalId` to the proven header, and anyone can call it. So the vault does not use its replay flag as the payout gate: a third party could otherwise mark a note and block the payout. The vault records the note on `CheckpointBridge` after paying, best effort, and emits `CheckpointRecordFailed` if that record fails.

## Refunds

A deposit is refunded only when Falcon commits a refund leaf for `sha256("refund|" || depositId)` that pays the original sender the original amount and asset. There is no automatic 3-day timeout refund on Base, because without a Falcon-committed outcome it could refund a deposit that was already minted. `REFUND_AFTER` (3 days) records the v3 expiry that Falcon should apply before issuing that refund leaf.

## What Falcon still needs before end-to-end

1. **Minting Base deposits.** `pl-eth-auto-mint.py --v3` only scans Ethereum Sepolia (it refuses any other chain id) and submits `EthV3Deposit`, and the node checks the receipt against its configured `eth_v3_bridge`. Base deposits need a watcher on Base Sepolia (chain 84532) for the vault `Deposit` event, and a Falcon deposit transaction that consensus accepts for the Base vault address, without changing v3 settlement.
2. **Base withdrawal leaves.** A Falcon burn to Base must append a `base-wd-v1|` leaf to a claim tree committed in `claim_root`. Today `evm_claim_leaves` collects the ETH and USDC rails' `evm-wd-v1` leaves, which are Sepolia withdrawals.
3. **Refund leaves.** Falcon must decide an unminted Base deposit after 3 days and commit the `refund|` leaf with the `base-wd-v1|` prefix.
4. **Claim proof data for the site.** The site needs the header opening (inner hash, next committee root, claim root, header MMR root), the MMR proof and the claim-tree path for a note. The node does not expose these for Base yet.

## Deploy (dry run only)

```bash
FALCON_GENESIS_EPOCH=<epoch before the first relayed epoch> BASE_USDC=<Base Sepolia USDC> \
  forge script script/DeployBaseSepolia.s.sol --rpc-url "$BASE_SEPOLIA_RPC"
```

Broadcasting stays refused unless `ALLOW_BASE_SEPOLIA_BROADCAST=yes`, as before.
