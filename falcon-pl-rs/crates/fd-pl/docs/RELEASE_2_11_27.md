# Falcon PL 2.11.27

Inactivity fix release (#79). **Consensus change gated at height 1,400,000 on Falcon testnet**: every block-making seat must run 2.11.27 before that height. Below it, behaviour is unchanged from 2.11.26, so mixed 2.11.26 / 2.11.27 seats are fine until then (rolling upgrade).

## Why
On 10 Dec 2026 v3 kept voting while 1-2 blocks behind, could not pack its round-0 turns (tip-lag hold, 4 s skip), reached 20 missed turns and was marked inactive at 11:15 GMT. Once inactive its votes are not counted, so it could not clear the flag itself.

## Changes (#79)
- **Consensus (from 1,400,000 on Falcon testnet, `FPL_VOTE_MISS_FROM_HEIGHT` elsewhere):** a missed round-0 turn counts toward inactive only if the seat has neither packed nor been in a parent certificate for more than 16 blocks (`VOTE_MISS_GRACE`). A pack or counted vote resets `missed_turns`. Far-behind excuse 256 -> 1,024 blocks (`VOTE_MISS_WINDOW`). Tip-lag hold, 4 s skip, 20-miss limit and the 6-seat floor are unchanged.
- **Node (no activation height):** an inactive, unjailed, bonded seat that has stayed caught up for 600 blocks sends its own `Reactivate` (seat account), at most once per 600 blocks; never when active or jailed. Needs the account's on-chain key to match the seat key and a fee balance; otherwise it logs once and retries 600 blocks later. Flags: `--auto-reactivate` (default true), `--auto-reactivate-cooloff-blocks` (default 600).

## Limits
- A seat that votes but never packs stays in the lottery (its turns cost a 4 s skip and earn nothing).

## Tests
`cargo test --release --workspace` on beartec-brain: 1,052 passed, 0 failed, 12 ignored (14 new in `vote_miss_tests`).
