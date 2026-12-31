# Falcon PL v2.11.35

Node-only transport fix (#105): serve validator catch-up requests based on the dedicated catch-up reply queue rather than unrelated gossip backlog. Includes all changes from v2.11.34.

No consensus change and no new activation. BTC any-amount remains at 1,586,400 and separate Ethereum/Base bridges remain at 1,588,800.

Initial deployment: falcon1 (v1) only.
