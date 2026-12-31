# Falcon BTC4 Any-Amount Bridge Design

**Status:** Implementation PR (height-gated, unarmed until Scott approves release & activation height).  
**Scope:** `fd-pl-graph`, `fd-pl`, `fpl-operator`, `Falcon-faucet-wallet`.

## Problem

The existing BitVM2 BTC4 bridge presigns a single `TAKE_1` / `TAKE_2` transaction per deposit at deposit ceremony time, spending that deposit's exact UTXO value to the operator. As a result, `fpl-operatord` (`pick_deposit`) can only serve a withdrawal whose amount **exactly equals** a single unspent deposit. Any other withdrawal amount sits in `AwaitingPegout` until the 43,200-ledger (~48 h) refund timeout.

## Target Properties

1. **Any amount in**: Any user can deposit any amount above the dust floor (`>= 10,000` sats / 0.0001 BTC) to a single-use Taproot N-of-N deposit address locked to the active operators' keys (NUMS internal key, no single-key spend path).
2. **Any amount out**: Any user can withdraw any fBTC (`BTC4`) amount `>= 10,000` sats to any valid Testnet4 Bech32 address.
3. **1-of-N honest, non-custodial, trust-minimised**: No single operator (nor any subset `< N`) can move vault funds. Every honest operator independently verifies the Falcon ledger claim, input deposits, exact payout ceiling, and change-deposit script before signing.
4. **Challenge & disprove preserved**: Every any-amount `Claim` output carries the CSV-timelocked operator `Payout` leaf and a `Disprove` leaf. Broadcasting `Claim` without paying the user, or equivocating on the Assert trace, is disprovable on Bitcoin and slashes 100% of the operator's 5,000 FPL bond via `OperatorSlash`.
5. **No guardian/pause/owner keys; validator lottery untouched; refund-after-timeout preserved.**
6. **Backward compatible**: All 22 existing BitVM2 ceremony deposits and the legacy exact-match `OperatorGraphBind` / `final.json` path continue to work unchanged.

## Protocol Flow

### 1. Deposits (`VaultDeposit`)
- Each deposit locks BTC into a single-use Taproot output built with `fd_pl_graph::any_amount::salted_deposit_output(&operator_xonly_keys, salt)`:
  - Internal key: BIP-341 NUMS point (provably unspendable).
  - Leaf 0 (`"nofn"`): `<P_0> CHECKSIGVERIFY ... <P_{n-1}> CHECKSIG`.
  - Leaf 1 (`"salt"`): `<salt_32> OP_DROP OP_RETURN` (unspendable commitment leaf guaranteeing every deposit and every change output has a unique single-use Taproot address for custody hygiene).
- Once confirmed on Bitcoin and proven via `Btc4PegIn`, the ledger mints exact output-0 sats as `BTC4` and (at `btc_any_amount_at(h)`) registers the output as a `Free` `VaultDeposit` in `RailState::vault_deposits`.

### 2. Coin Selection (`fd_pl_graph::any_amount::select_deposits`)
Given a claim for `W` sats and the set of `Free` unspent `VaultDeposit`s:
1. **Exact match (1 input, 0 change)**: a single deposit `v` where `W <= v <= W + max_fee` and `v - W` covers the Claim tx fee + P2A anchor.
2. **Single input with valid change**: smallest single deposit `v >= W + fee(1) + anchor` where `change = v - W - fee(1) - anchor` is either `0` or `>= 10,000` sats (`BTC4_MIN_CHANGE_SATS`).
3. **Multi-input**: fewest inputs (greedy largest-first, then smallest-excess refinement) whose sum `total >= W + fee(k) + anchor` with `change == 0` or `change >= BTC4_MIN_CHANGE_SATS`.

### 3. On-Demand N-of-N Signing Round
Before fronting BTC to the user, the winning operator constructs a deterministic `AnyAmountPlan`:
- **Claim tx** (multi-input Taproot spend of selected `inputs`):
  - `output[0]`: `claim_output(payout_csv, n_of_n_keys, equiv_pk0, equiv_pk1)` with value `claim_value_sats <= W` (strictly capped at `W`).
  - `output[1]` (when `change_sats >= 10,000`): `salted_deposit_output(n_of_n_keys, change_salt)` with value `change_sats = total_in - claim_value_sats - fee - ANCHOR_SATS`.
  - Last output: P2A anchor (`240` sats) for CPFP fee bumping.
- **Payout tx** (CSV-timelocked spend of `claim_tx:0` with `nSequence = payout_csv`):
  - `output[0]`: operator's fresh single-use payout address.
  - `output[1]`: P2A anchor (`240` sats).

The winning operator sends the `AnyAmountSignRequest` to all peer operators (over the existing operator HTTP gossip channel). Every honest peer independently verifies:
1. Claim `note_id` is `AwaitingPegout` on Falcon for `amount == W`.
2. Every input outpoint is `Free` (or reserved for `note_id`) on Falcon, unspent on Bitcoin, and matches its expected `script_pubkey` and `amount_sats`.
3. `claim_value_sats <= W`, `change_sats` equals `total_in - claim_value_sats - fee - ANCHOR_SATS`, and `change_spk` matches `salted_deposit_output(active_operator_keys, change_salt)` and has never been used before.
4. `claim_tx` and `payout_tx` recompute to the exact txids and sighashes in the request.

If all checks pass, the peer signs every input of `claim_tx` and input 0 of `payout_tx` (BIP-342 tapscript Schnorr signatures), returns them, and submits `TxBody::OperatorClaimPlan { cosign: true, ... }` to Falcon.

### 4. Ledger State Machine (`TxBody::OperatorClaimPlan`)
Height-gated behind `TESTNET_2300_BTC_ANY_AMOUNT_FROM_HEIGHT` (env override `FPL_BTC_ANY_AMOUNT_FROM_HEIGHT` on devnets/tests; `u64::MAX` until Scott approves arming):
- **Dust floor**: `btc4_withdraw` requires `amount >= 10_000` sats.
- **Atomic reservation (concurrency safety)**: When the winning operator submits `OperatorClaimPlan { cosign: false }`, consensus verifies every input in `input_outpoints` is `Free` and atomically transitions them to `Reserved { note_id, operator, reserved_height }`. Any competing claim attempting to reserve an overlapping input is rejected.
- **Co-signing & binding**: Each peer submits `OperatorClaimPlan { cosign: true }` with identical fields. Once all active operators have signed, `plan.bound = true` and a slashable `GraphBind` for `claim_txid` is registered in `OperatorRegistry`.
- **Completion on `Bitvm2AttestV2`**: When the operator fronts `W` sats to the user and submits the SPV-verified `sha256-direct-v1` `Bitvm2AttestV2`, the ledger marks `input_outpoints` as `Spent { note_id }` and (if `change_amount_sats > 0`) promotes `claim_txid:change_vout` into `vault_deposits` as `Free` (recording `change_spk_hex` in `seen_deposit_addresses`). Future withdrawals can immediately select that change deposit once confirmed on Bitcoin.
- **Refund timeout**: If `note_id` reaches `BITVM2_PEGOUT_REFUND_LEDGERS` (43,200 ledgers) without attestation, `bridge_finalize_rail` refunds `W` fBTC to the withdrawer, cancels the `ClaimPlan`, and releases its `Reserved` inputs back to `Free`.
- **Challenge / Disprove**: If a `Disprove` transaction spends `claim_tx:0` on Bitcoin, any watcher submits `OperatorSlash` with the SPV proof and slashes 100% of the operator's 5,000 FPL bond.

## Activation & Rollout Plan
1. Merge this PR (feature complete, unarmed at `u64::MAX` on testnet 2300).
2. Arm `TESTNET_2300_BTC_ANY_AMOUNT_FROM_HEIGHT` in a version-bump release PR (2.11.33) once Scott approves.
3. Upgrade validator seats before activation height; upgrade the 3 operator kits (`fpl-operatord`).
4. Run live Testnet4 round-trip test through the wallet: deposit odd amount X -> withdraw odd amount Y < X -> verify exact payout + bound change deposit -> withdraw Z from change deposit.


## Key Custody & Threat Model

On-demand N-of-N signing for arbitrary-amount withdrawals changes the key-custody model compared to the legacy fixed-size BitVM2 ceremony:

- **Trade-off (blunt):** Legacy fixed-size BitVM2 graphs were pre-signed during each deposit ceremony and the per-ceremony MuSig2 nonces/ephemeral keys could be discarded afterward. Any-amount withdrawals require signing a fresh `Claim + Change` transaction *at withdrawal time* once the user picks an arbitrary amount `Y`. Therefore, each of the 3 active operators retains a **long-lived secp256k1 signing key** (`btc_xonly_hex` registered on-ledger in `bridge_operators`).
- **What an attacker needs to steal vault funds:** Compromise of **all 3** operator hosts simultaneously (`falcon1`, `falcon2`, and `beartec-brain`). Compromising 1 or 2 operators cannot spend any salted N-of-N vault UTXO (3-of-3 Tapscript `OP_CHECKSIGADD` requires every active operator's signature) and cannot forge a `Claim` without all 3 keys.
- **Storage & permissions:**
  - Each operator's long-lived key lives on disk at `/opt/fpl-operator/btc.key` (or the path configured via `FPL_OPERATOR_BTC_KEY` / `--btc-key`), owned by `root:root` with mode **`0600`**.
  - `fpl-operatord`'s `read_secret()` explicitly checks `mode & 0o077 != 0` on Unix and refuses to start if group/world permissions are open.
  - Private key material is never printed, returned in HTTP responses, or written to logs.
- **Overclaim / theft defense even under single-operator misbehavior:**
  - Every peer verifies `claim_value_sats <= claim.amount` on the ledger before co-signing `POST /any-amount/sign`.
  - The `Claim` output is locked by a CSV timelock (`OP_CSV`) + `Disprove` equivocation leaf so any watcher can slash and burn an invalid claim before `Payout` matures.
- **Key Rotation Plan:**
  1. Generate a new secp256k1 keypair on the rotating operator host (`0600`, `root:root`).
  2. Submit `OperatorRotateKeys` on-ledger to update the operator's `btc_xonly_hex`.
  3. New deposits automatically derive salted N-of-N addresses using the rotated active operator set.
  4. Sweep remaining `Free` vault UTXOs bound under the old key set into fresh salted outputs under the new key set via an operator-signed consolidation transaction (all 3 old keys sign once, then old key is securely shredded).
