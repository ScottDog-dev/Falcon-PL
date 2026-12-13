# PQ ETH header prototypes (local measurement only)

Not production code. These are the harnesses behind section 9 of docs/PQ-BRIDGE-ROADMAP.md.

- ethfalcon/FplCommitteeGas.t.sol: gas to verify our 4 committee Falcon-512 signatures over a v2 header statement with ZKNox ETHFALCON (experimental, unaudited). Copy it into test/ of an ETHFALCON checkout (commit 16df086) and run forge test --match-path test/FplCommitteeGas.t.sol -vv. The keys and signatures are from a local throwaway test committee (public data only).
- fplqc/: RISC Zero 3.1 guest and host. One STARK per header proving that at least 4 of 6 committee members signed the v2 statement (Falcon verify code copied from fd-pl-snark/src/falcon/native.rs). Build with cargo build --release (needs rzup). The host reads the local test-env files under /root/bridge-test/eth/real. Pass --tamper to check that a modified statement cannot be proven.
