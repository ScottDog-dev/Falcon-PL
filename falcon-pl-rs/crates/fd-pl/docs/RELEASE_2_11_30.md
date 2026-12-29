# Falcon PL 2.11.30

Read-only Base deposit account lookup. **No consensus change.** Mixed 2.11.29 / 2.11.30 seats are fine; header_mmr_base_height and all other config stay as they are.

## Changes since 2.11.29
- **#95:** pipelined optimistic checkpoints for the Base Stage 1 CheckpointBridge (contracts and relayer only; not consensus), Base auto-mint account resolution fixes (pl-base-auto-mint.py), and a read-only GET /resolve-dest20/<hex> endpoint on the checkpoint HTTP server. The endpoint maps a Base deposit dest20 (sha256(lowercase account)[:20]) to any existing Falcon account so the Base auto-mint watcher can credit normal accounts such as scottdog, not just genesis names.

## Tests
- resolve_dest20_finds_active_non_genesis_accounts passed on the branch merged as #95.
- Forge base-stage1: 31/31 passed on #95.
