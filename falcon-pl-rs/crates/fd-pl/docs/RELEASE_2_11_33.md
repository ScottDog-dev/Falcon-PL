# Falcon PL 2.11.33

Full **any amount in, any amount out** BTC4 BitVM2 bridge release.

## Activation height
- `TESTNET_2300_BTC_ANY_AMOUNT_FROM_HEIGHT = 1_586_400` (Epoch `1322`, `1322 * 1200`; estimated `~13:15–14:15 Europe/London` on 31 Dec 2026, >= 6 hours after release publication so all validator seats and outside node runners can upgrade cleanly).
- Pre-activation state root is byte-identical to `2.11.32`; mixed `2.11.32` / `2.11.33` seats are safe until the activation height.

## Changes since 2.11.32
- **#102:** `fd-pl-graph::any_amount` — salted single-use N-of-N Taproot deposit outputs, coin selection, multi-input Claim + Change + CSV Payout + Disprove transaction builder, on-demand N-of-N Schnorr signing & verification.
- **#102:** `fd-pl::btc_any_amount` — height-gated `VaultDeposit` pool, `TxBody::OperatorClaimPlan` atomic deposit reservation + peer co-signing + change-deposit binding on `Bitvm2AttestV2`, 10,000-sat dust floor, refund release, and `OperatorSlash` support for ClaimPlans.
- **#102:** `fpl-operator` — `POST /any-amount/sign` peer signing endpoint and initiator fallback when no legacy exact-match graph matches.
