# Falcon PL 2.11.25

Recovery release for the 3 Dec 2026 split at 1,147,890 on Falcon testnet (#76), plus the joiner chunk re-serve and ledger catch-up fixes (#75). **Consensus-relevant acceptance change, no activation height, no wire / state / `params_v2` change; block production unchanged.** Mixed 2.11.24 / 2.11.25 seats are fine (rolling upgrade); 2.11.24 seats stuck in a redraw round on a certified base-round block need 2.11.25 to recover.

## Why
After the office power cut the chain split: v1, v3 and scottdog committed 1,147,890 (285664c0, packed in base round 2), while six seats in committee-redraw round 6 refused it (`packer .. not in tip-fixed committee`, `v4 current_committee mismatch`) even though four redraw-committee seats had certified it with round-6 OKs.

## Changes
- **#76 Redraw-round seats accept a certified base-round block.** A seat in a redraw round accepts a block for the open height that names the base committee, with its packer in it and fewer than 6 skip claims, only with a verified commit cert for exactly that height, hash and parent (4 valid signatures from the committee that counts in the cert's round). Cert sources: a held cert, the next catch-up item's `parent_cert`, or recorded round OKs. Skip claims are checked against the base order; the proving cert is kept for the next packer.
- **#76** A seat one height behind in a redraw round still re-gossips that round's OKs.
- **#75 Joiner chunk re-serve and ledger catch-up:** session-aware snapshot dedupe, re-ask backoff, stall strikes, TCP liveness and relay timeouts; joiner ledger catch-up judges every asked target, observer `LedgersBatch` is not paused by the gossip queue, repeat asks are deduped.

## Tests
`cargo test --workspace --exclude fd-pl-snark` and `cargo test -p fd-pl-snark --release` on beartec-brain.
