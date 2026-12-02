# Falcon PL 2.11.24

Fresh-joiner catch-up fix (#74) on top of the snapshot-serve flood governor (#73, 2.11.23). Serving and joiner behaviour only. **No consensus change, no activation height**: no wire, state, `params_v2` or quorum change, and Hello is unchanged. Mixed 2.11.23 / 2.11.24 seats are fine (rolling upgrade).

## Why
On 2 Dec 2026 a fresh 2.11.23 observer took ~11 min to adopt the snapshot and then never caught up: the archive re-queued paced chunks to it (~330 MB for one ~18 MB pin), its ledger replies waited behind those chunks (`catch-up lane full`), and it was dropped as stalled. The same lane overflow made v1 ask for a full snapshot at lag 2.

## Changes (#74)
- **Observer-paced snapshot serving.** Non-seat (observer) requesters get 12 chunks / 10 s, a 45 s chunk re-queue window and at most 4 pushed chunks per offer; seat budgets are unchanged.
- **Snapshot chunks on their own inbound lane** (cap 64), drained after catch-up and query replies, so `LedgersBatch` never waits behind chunks.
- **Small-hole snapshot ask needs ~30 s of silence** (12 empty residual pulls, was 3); ledger catch-up keeps running beside it.
- **Fresh joiners land inside the seats' block window.** A joiner also asks one non-archive seat for a snapshot beside the archive and switches to a pin at least 16 heights newer while its download is under 25 % done; seats give a fresh joiner a pin at most 8 behind (was up to 32). Seats keep 64 full blocks, so a joiner that adopts further behind could only be served by the archive.
- `src=` on the catch-up batch log line; `catchup_serve` debug target.

Includes everything in 2.11.23 (#73): per-requester snapshot dedupe and push cooldown, global push budget, archive-ahead snapshot sources, chunk requests to the offering source only, per-session requester attribution, ledger catch-up beside a snapshot pull up to lag 128.

## Tests
`cargo test --workspace --exclude fd-pl-snark` and `cargo test -p fd-pl-snark --release` on beartec-brain. Private-netns rehearsals (fresh observer via relay under a snapshot flood, three matched pairs): 2.11.24 reached lag 0 in 3/3 (median 202 s) vs 2.11.23 2/3 (median 282 s).
