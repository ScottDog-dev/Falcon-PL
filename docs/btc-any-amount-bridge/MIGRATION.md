# Legacy Fixed-Size Deposit Migration Runbook (22 Deposits -> Salted N-of-N Vault)

> **Status:** Prepared for post-activation execution only. **Do NOT run before `TESTNET_2300_BTC_ANY_AMOUNT_FROM_HEIGHT` activates on all nodes and all 3 operators are upgraded.**

## Starting Snapshot (Live Testnet4, 2026-12-31)

- **22 legacy exact-match deposits** totaling **`564,667,254` sats** (`5.64667254 BTC`):
  - `5 × 54,410` sats = `272,050` sats
  - `1 × 299,410` sats = `299,410` sats
  - `2 × 999,410` sats = `1,998,820` sats
  - `2 × 999,962` sats = `1,999,924` sats
  - `5 × 9,999,410` sats = `49,997,050` sats
  - `4 × 10,000,000` sats = `40,000,000` sats
  - `3 × 156,700,000` sats = `470,100,000` sats
- **Total BTC4 (fBTC) supply:** `564,717,254` sats (50,000 sat historical dust delta predating this upgrade).
- **Market-maker accounts holding the vast majority of fBTC:** `mmtreasury01`, `mmtaker01`, `mmtaker02`, `mm01`–`mm08`.

## Deposits That CANNOT Be Migrated (Non-MM Holders)

- Accounts we do **not** control keys for — e.g. **Scott's personal account**, **`djhoex`**, **`alice`**, and **`loadtest`** — cannot have their fBTC withdrawn by the migration script.
- **How those holders are covered:**
  1. Legacy exact-match graphs remain 100% spendable after activation; any user withdrawing an exact legacy size can still match a legacy deposit.
  2. Once the market-maker deposits (especially the `3 × 156,700,000`, `4 × 10,000,000`, and `5 × 9,999,410` sats = **`560,097,050` sats, 99.2% of backing**) are migrated into the new salted N-of-N vault, **any** holder (Scott, `djhoex`, `alice`, `loadtest`, or new users) can withdraw **any arbitrary amount** directly from the new vault's pooled liquidity with automatic change outputs.

## Migration Procedure (Small Batches, Supply == Backing Verified Every Step)

1. Confirm `btc_any_amount.active == true` on `falcon-pl-ctl status` and all 3 operators (`falcon1`, `falcon2`, `beartec-brain`) are healthy.
2. Run a dry-run first (makes **zero** transactions):
   ```bash
   python3 tools/fpl-bridge/migrate_legacy_deposits.py \
     --falcon-rpc http://127.0.0.1:19301 \
     --intake-url https://bridge.falcon-fpl.com \
     --accounts mmtreasury01,mmtaker01,mmtaker02,mm01,mm02,mm03,mm04,mm05,mm06,mm07,mm08 \
     --batch-size 2 \
     --dry-run
   ```
3. Execute in small batches (`--batch-size 2`, starting with the largest `156,700,000` sat deposits so vault liquidity jumps immediately):
   - For each legacy deposit of exact size `D`:
     a. Record pre-step `supply_sats` and `backing_sats` (assert `backing_sats >= supply_sats - allowed_delta`).
     b. Withdraw exact size `D` from a market-maker account holding `>= D` fBTC via the legacy exact-match peg-out path to the operator-controlled transit address.
     c. Wait for the Bitcoin peg-out transaction to confirm on Testnet4.
     d. Call `POST /v1/deposits` on `fpl_bridge_intake` (post-activation -> returns a fresh salted N-of-N vault address `tb1p...`) for the **same** market-maker account.
     e. Send `D` sats from the transit wallet to that vault address, wait for confirmation + `OperatorVaultDepositBind` + `Btc4PegIn` mint.
     f. Assert post-step `supply_sats` == pre-step `supply_sats` and `new_vault_free_sats == prev_vault_free_sats + D`.
4. Stop immediately on any invariant mismatch and inspect before continuing.
