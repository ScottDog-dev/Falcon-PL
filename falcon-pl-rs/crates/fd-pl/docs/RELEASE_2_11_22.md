# Falcon PL 2.11.22

**Consensus change at H = 1,110,000** (Falcon testnet). Every committee seat must run 2.11.22 before the tip reaches H. From H a 2.11.22 seat accepts `SetExternalAddrsBatch` and applies the per-chain format checks; a seat still on 2.11.21 refuses the batch tx (it cannot decode it) and keeps the old single-link rule, so its state root diverges at the first link tx at or after H. Before H, 2.11.21 and 2.11.22 seats mix freely: Hello compatibility is unchanged, the batch kind is refused at admission and never relayed or exported, and apply is byte-identical below H.

## Changes
- **Multi-chain links v2 (#72).** New `TxBody::SetExternalAddrsBatch { addrs }` links, updates or clears several external chain addresses (`btc`, `eth`, `bnb`, `xrp`, and any future chain id) in one tx. It is an enroll body, so it may be an account's first signed tx (binds the key like the other enroll kinds). From H both link kinds also check the address format for known chains: `btc` = testnet4 only (base58 `m`/`n`/`2`, or lowercase bech32/bech32m `tb1`); `eth`/`bnb` = `0x` + 40 hex, EIP-55 when mixed case, zero address refused. Unknown chain ids keep the generic 2.10.0 rule, so a new chain needs no new tx kind. `falcon-pl-ctl set-external-addrs-batch`.
- Status exposes `external_addrs_v2_from_height` so the seat roll can confirm every seat reports H.
- **Installer (#71).** No-systemd (container) observers get the signed hourly autoupgrade loop by default; re-running install/upgrade turns the old default-off on (explicit opt-out kept). Installer-only.
- No bridge or operator code changes; Hello is unchanged.

## Activation
- H = tip 1,075,717 (read from beartec-brain's seat at 08:12:15 GMT, 30 Nov 2026) + 34,283.
- Block times from brain's node log (23–30 Nov): 24 h / 7 d average 4.55 s, last 6 h 3.60 s, fastest hour 2.40 s (24 Nov 13:00 GMT, load test).
- Expected hit: ~03:30 GMT Wed 2 Dec at 4.55 s; ~18:30 GMT Tue 1 Dec at 3.60 s; ~07:00 GMT Tue 1 Dec at 2.40 s (earliest plausible).
- Stop line: H − 500 = 1,109,500. If the tip reaches it before every seat reports H, stop and cut a higher H in a new rollout commit.
- Portable build only (`scripts/release/build-portable.sh`, `RUSTFLAGS` unset).
- Nodes with autoupgrade on will move to 2.11.22 within about an hour of the release being marked Latest. External validators and observers with autoupgrade off must run `falcon-node upgrade` before H.

## Tests
`cargo test --workspace` (fd-pl-snark in release), including `external_addrs_v2_tests` and the `external_addrs_v2` format vectors.
