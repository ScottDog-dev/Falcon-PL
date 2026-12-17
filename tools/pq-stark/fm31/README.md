# FM-31: Falcon chain proof on Plonky3 + Plonky3-recursion (box run, 17 Dec 2026)

Built on Plonky3 (0d80373) and Plonky3-recursion (3a69ba6), both MIT OR Apache-2.0. The licence texts are in licenses/. Our local changes are in patches/: jemalloc was removed from the Plonky3 examples, and the recursion examples read batch PoW from an env var (default 0).
The Solidity verifier stays our own code (next step).

## What one leaf proves (one header, KoalaBear + degree-5 extension)
- The SHA-256 header opening: sha256("pl-ledger:v4-seal" || inner || next_root || claim) == hash.
- The parent-hash link (parent = previous state's hash) and height = previous height + 1.
- 4-of-6 Falcon-512 signatures over the v2 message:
  - the HashToPoint challenge is SHAKE256 over Keccak-f;
  - first-valid-512 sampling;
  - one-hot signer selection with no position used twice;
  - ring identities s2*h = ... at an in-circuit Fiat-Shamir point;
  - the ||s1||^2 + ||s2||^2 <= bound norm check.
- Committee: the 6 keys are hashed in-circuit to keccak256(h) key ids (the same ids as the bridge's leafOf registry). They are folded into an accumulator together with the committee root they were checked against. The contract checks the accumulator against MiMC merkle8 roots, so the chain format is unchanged.
- MiMC-7/BN254 in-circuit is estimated (not measured) at ~146k non-native BN254 multiplications per header, roughly 200M+ ALU ops, so it is not practical on KoalaBear.
- Statement: start state (hash, height, next_root, claim, acc) || end state || count.

## Measured (box: 8 cores, 15 GB; Q64 lb2 pow20 for leaf and aggregation layers)
| layer | time | peak RAM | proof size | bits (Q*lb/2+pow) |
|---|---|---|---|---|
| leaf (1 header) | 16.5-18.6 s prove (+2.8 s one-off setup) | 4.0 GB | ~1.58 MB | 84 |
| agg depth 1 (verifies 2 leaves) | ~8 s setup + 17-20 s prove | 5.3 GB | ~700 KB | 84 |
| agg depth 2/3 + root join | ~2.5 s setup + 5.5-6.3 s prove | 2.4 GB | ~683 KB | 84 |
| wrap lb4 Q31 | 3.3 s + 9.4 s | 3.1 GB | 380,146 B | 82 |
| wrap lb5 Q25 (largest that fits) | 5.6 s + 19.0 s | 5.0 GB | 328,562 B | 82.5 |
| wrap lb6 Q21 | killed: out of memory (~7.7 GB RSS) | | | |

- 12 real testnet headers, 353131-353142, from the staged FM-29 copies (falcon1 was offline). They ran as 2 batches of 6: ((L1,L2),(L3,L4)),(L5,L6) for each batch, then the root join.
- The whole run took 427 s wall, including the tamper tests.
- The root verifies against the start/end anchors computed independently on the host. A wrong start anchor, a wrong end anchor and a wrong count are each rejected.

## Tamper tests (all rejected)
- T1, skipped header (h353133 claimed straight after h353131): no valid witness (height/parent conflict).
- T2, broken parent link: no valid witness (the signed message no longer matches, and the range checks fail).
- T3, fake committee change (next_root altered): the SHA-256 opening fails.
- T4, mismatched join (leaf 1 joined to leaf 3): the aggregation rejects it with DiscontinuousState.

## Run
Copy src/*.rs into plonky3-recursion/recursion/examples/. Data files are one per header in data/real/*.txt, made from the staged headers. Then:
cargo build --release --features parallel -p p3-recursion --example fm31_chain
NH=12 BATCH=6 WLB=4 WQ=31 target/release/examples/fm31_chain
