# Post-quantum bridge design and roadmap

Status: design proposal. Nothing in this document is built or live unless the current-state table says so, and every "live" claim there points at code in this repo. Dated 12 Dec 2026. Written against `main` at commit `3a4b48f`.

## 1. Summary

Falcon's own chain is post-quantum (PQ). Validators seal each ledger with 4-of-6 Falcon-512 quorum certificates, and user accounts, the browser vault and the cold signer all use Falcon-512.

A bridge is only as strong as its weakest side. Bitcoin and Ethereum still run on classical signatures, and nothing we build can change that. So the goal has two parts:

1. **Make the Falcon side of every bridge fully PQ now.** Today the Falcon side still leans on pairing-based Groth16 proofs over BN254 (and, for Ethereum peg-in, BLS12-381). Those are the weak links we control.
2. **Be ready to adopt PQ on the Bitcoin and Ethereum sides when they ship it.** Both are still plans, not live features (section 5).

We do not claim a bridge is "quantum-safe" until both ends are. The honest claim after this roadmap is: "the Falcon side verifies with PQ-plausible cryptography, and the external side is as strong as that chain."

## 2. How the bridges work today (verified against code)

There are three live rails on Falcon testnet (chain ID 2300) plus one frozen legacy rail. Activation status below comes from the height constants in `params_v2.rs` and the status docs; I did not query live chain state or the Sepolia/Testnet4 deployments for this document.

### 2.1 Ethereum / USDC (Sepolia), `FalconQcBridgeV3`

- **Peg-in.** The user calls `depositEth` or `depositUsdc` on the bridge contract. Falcon nodes verify the deposit with an Ethereum **sync-committee light client** (BLS12-381 signatures, `eth_lc.rs`, built on the `blst` crate), then an execution-header ancestry check and an **MPT receipt proof** (keccak, `eth_exec.rs`). Unresolved deposits refund to the original sender after 3 days.
- **Peg-out.** The user burns on Falcon. The withdrawal leaf goes into a SHA-256 `claim_root` (leaf format `evm-wd-v1`). A prover collects four Falcon-512 committee signatures and submits **four Groth16 proofs** (one per signature) to `submitHeaderWithProofs`. Each proof shows that one Falcon-512 signature over `(height, parent, header, claimRoot, networkId)` is valid under a key in a MiMC Merkle tree whose root the contract already trusts. After four distinct signers pass, the committee root rotates to the one sealed in the header. Then `openClaim` checks a SHA-256 Merkle path and `take` pays only the recorded destination.
- **Authorisation is not committee ECDSA.** There is no ECDSA committee key, no owner, no guardian and no pause in `FalconQcBridgeV3.sol`. The only thing that authorises a withdrawal is the Groth16 proof of Falcon signatures.
- **Where the proof comes from.** The Falcon-512-in-circuit design is in `fd-pl-snark/src/falcon/` (SHAKE256 hash-to-point, the ring equation in Z_q[x]/(x^512+1), the norm bound, and the key-tree opening). The status docs give about 2.42M R1CS constraints per signature, of which hash-to-point is about 2.0M.
- **Trusted setup.** Groth16 needs one. `fd-pl-snark/src/ceremony.rs` starts from a public Hermez powers-of-tau file and adds circuit-specific contributions. The 2026-09-04 report describes a one-shot "contribute then beacon" run by Falcon. I found no multi-party transcript for it in the repo.

### 2.2 Bitcoin Testnet4 (`BTC4`), BitVM2 operator bridge

- **Peg-in.** The depositor and registered operators presign a BitVM2 peg-out graph (`fd-pl-graph`). The deposit output uses a NUMS (provably unspendable) internal key, so there is no key-path spend. Falcon nodes check Bitcoin **SPV** (double-SHA-256 headers, Merkle proof, at least 6 confirmations; `btc_spv.rs`) and the on-chain graph bindings (`bridge_operators.rs`) before minting `BTC4`.
- **Peg-out.** The user burns `BTC4`. A bonded operator (5,000 FPL bond) pays the user from its own Bitcoin wallet, then submits `Bitvm2AttestV2`. The ledger verifies SPV of the payout plus a **Groth16 proof (BN254)** of circuit `FplWithdrawValid` under a pinned verifying key (`bitvm2_exit.rs`). The operator is reimbursed from the presigned graph on Bitcoin.
- **What the withdraw circuit proves.** `fd-pl-bitvm2/src/circuit.rs`: a withdraw leaf is in a MiMC claim root, plus bindings to the checkpointed Falcon header hash, the payout txid, the amount and the destination. **It does not verify Falcon signatures.** The header binding is a consensus checkpoint held in rail state, checked by every validator. The v1 circuit is about 5.5k constraints and the v3 (BitVM split-verifier) circuit about 168.5k, per `docs/bridge/BITVM2_VK_SETUP.md`.
- **Disputes on Bitcoin.** If an operator asserts a bad proof, anyone can Disprove on Bitcoin. Assertions are committed with **Lamport hash-based one-time signatures** (`fd-pl-bitvm2/src/winternitz.rs`, despite the file name). Equivocating reveals both preimages, which is a permissionless spend. The Groth16 verifier itself is split into chunks that run in Bitcoin Script, using the upstream BitVM BN254 script pack (`verifier_split/`, pinned in `fd-pl-bitvm2/data`; the checkout is not in this repo).
- **Graph signatures.** The presigned graph uses BIP340 Schnorr signatures from an n-of-n setup set, and the signing keys are wiped after the ceremony (`fd-pl-graph/src/ceremony.rs`). On testnet, Scott is the sole tester and may hold all setup keys by design; the mainnet plan is a multi-party setup.

### 2.3 Legacy Bitcoin Testnet3 pool (frozen)

Frozen 16 Oct 2026 and documented as custodial (`falcon-pl-rs/crates/fd-pl/docs/BTC_POOL_FREEZE_2026-10-16.md`). Spend keys were Shamir shares and a FROST (secp256k1 Taproot) group (`vault.rs`, `frost_vault.rs`). Not PQ, retired, and out of scope except for a clean wind-down (phase 3).

### 2.4 Site repo (`ScottDog-dev/Falcon-faucet-wallet`)

The site is a client. It has no bridge custody and no vault contracts. The Falcon vault and cold signer use Falcon-512 (`falcon-sign/`, `cold-signer/`). External-chain keys in the browser (ethers wallets, BTC keys in `src/lib/btc-vault.ts`, `evm-bridge-client.ts`) are secp256k1 and belong to the user. The older `BRIDGE-AND-CUSTODY-HARDENING-PLAN.md` and `VAULT-COLD-SIGNER-IMPLEMENTATION-REPORT.md` describe superseded rails (the vault report is marked historical), so I used them for context only.

## 3. Current-state table

"PQ" means: does the security of this component survive a large quantum computer? **yes** = relies only on hash functions or Falcon. **partial** = the authorisation is PQ but a non-PQ wrapper or assumption remains. **no** = relies on elliptic-curve or pairing assumptions.

| # | Component | Crypto it relies on | PQ? | Code path |
|---|---|---|---|---|
| 1 | Falcon consensus (4-of-6 QC) | Falcon-512 | yes | `fd-pl/src/falcon_qc.rs`, `consensus_rounds.rs`, `crypto.rs` |
| 2 | Falcon accounts, browser vault, cold signer | Falcon-512 | yes | `falcon-sign/`, `cold-signer/` (site repo) |
| 3 | ETH peg-out header proof | Groth16 over BN254 wrapping four Falcon-512 verifications | **partial** (signatures PQ, proof wrapper not) | `fd-pl-snark/src/falcon/`, `groth16.rs`, `FalconQcBridgeV3.sol` |
| 4 | On-chain Groth16 verifier | BN254 pairing precompiles | **no** | `fd-pl/scripts/Groth16Verifier.sol` |
| 5 | ETH claim open and take | SHA-256 Merkle path, no owner key | yes | `FalconQcBridgeV3.sol`, `FalconQcBridgeV3Checks.sol` |
| 6 | ETH custody | A contract with no owner or key to steal; funds are guarded only by row 3 and 4 | n/a (no key) | `FalconQcBridgeV3.sol` |
| 7 | ETH peg-in light client | BLS12-381 sync committee | **no** | `fd-pl/src/eth_lc.rs` |
| 8 | ETH peg-in receipt proof | keccak MPT, header ancestry | yes (hash) | `fd-pl/src/eth_exec.rs` |
| 9 | Key-tree root of Falcon keys | MiMC (algebraic hash over the BN254 field) | yes, but tied to row 3 | `fd-pl-snark/src/mimc.rs` |
| 10 | BTC SPV (headers, Merkle) | double SHA-256 | yes (hash) | `fd-pl/src/btc_spv.rs` |
| 11 | BTC4 ledger attest (`Bitvm2AttestV2`) | Groth16 over BN254, MiMC claim tree | **no** | `fd-pl-bitvm2/src/circuit.rs`, `fd-pl/src/bitvm2_exit.rs` |
| 12 | BitVM2 assertion commitments | Lamport one-time signatures (SHA-256) | yes | `fd-pl-bitvm2/src/winternitz.rs` |
| 13 | BitVM2 Disprove verifier on Bitcoin | BN254 pairing chunks in Script | **no** | `fd-pl-bitvm2/src/verifier_split/` |
| 14 | BTC4 graph presignatures | BIP340 Schnorr n-of-n; NUMS key path; keys wiped | **no** (public keys hidden until a leaf is spent) | `fd-pl-graph/src/` |
| 15 | Operator records and operator Bitcoin wallets | BIP340 gossip signatures; secp256k1 wallets | **no** | `tools/fpl-operator/` |
| 16 | Groth16 trusted setups | Public Hermez powers-of-tau plus single-operator phase 2 (testnet) | n/a (trust, not PQ) | `fd-pl-snark/src/ceremony.rs`, `docs/bridge/BITVM2_VK_SETUP.md` |
| 17 | Legacy Testnet3 pool | Shamir and FROST on secp256k1, custodial, frozen | **no** (retired) | `fd-pl/src/vault.rs`, `frost_vault.rs` |

**Reading the table.** The Falcon-side weak links are rows 3, 4, 7, 11 and 13. Rows 3, 4 and 11 can be replaced by us. Row 7 depends on Ethereum. Row 13 depends on what Bitcoin Script can verify. Rows 14 and 15 are Bitcoin keys and cannot be fixed until Bitcoin has PQ outputs.

### What SHA-256 SPV already gives us

Bitcoin headers and Merkle proofs are SHA-256 based. A quantum computer weakens SHA-256 collision and preimage resistance only by a generic square-root speed-up (Grover), which leaves 128-bit-class preimage resistance. So row 10 is already close to PQ. What SPV proves is that a transaction was included in the most-work chain. It does not check the signature inside that transaction. A quantum attacker who steals Bitcoin on the Bitcoin chain would not make our SPV check fail; the damage would be on the Bitcoin side of the bridge (rows 14 and 15), not in the SPV verifier itself.

## 4. Findings from the code review

These are mismatches between docs, comments and code that matter for this plan. None are fixed in this PR.

1. **Ethereum withdrawals have a short delay but no challenge window.** *(Corrected 13 Dec 2026; the first version of this finding said `take` ignores `readyBlock`, which is wrong.)* `take` does `require(block.number >= c.readyBlock, "csv")`, and `openClaim` sets `readyBlock = block.number + CLAIM_DELAY` with `CLAIM_DELAY = 6` blocks (about 72 s on Ethereum). This was measured on a local anvil chain: `take` one block after `openClaim` reverted `"csv"`, and `take` at `readyBlock` paid out (section 8.3). However, nothing can flag a bad header during those 6 blocks. A valid header proof is still the only real gate, so if the proof system is ever forgeable (a quantum break of BN254 pairings, or a known trusted-setup secret), the contract can be drained within minutes. This is still the main reason to prioritise rows 3 and 4.
2. **Groth16 trusted setups on testnet are run by the sole tester.** On Falcon testnet, Scott is the sole tester and holds the setup and operator keys by design; that is what a testnet is for. The BitVM2 setup doc records the 2026-10-19 keys as a single-operator setup, `ceremony.rs` allows one operator to play every n-of-n participant, and the ETH Falcon-QC key came from a Falcon-run contribute-and-beacon step. The mainnet plan is different: a multi-party setup ceremony, with no operator keys held by Falcon. Separately from who runs the setup, a STARK needs no trusted setup at all, which is a second reason to replace Groth16.
3. **Key custody: testnet and the mainnet plan.** On Falcon testnet, Scott is the sole tester and holds the setup and operator keys by design. The plan for mainnet is that Falcon will hold no mainnet keys: mainnet uses a multi-party setup ceremony, and no operator keys are held by Falcon. Where the bridge docs say "Falcon holds no BTC and no operator keys", that statement describes the mainnet plan.
4. **A ceremony transcript referenced by code is missing.** `bitvm2_exit.rs` and the setup docs point to `docs/bridge/ceremony/testnet-vk-2026-10-19/`. That folder is not in this repo (only `tools/fpl-bridge/ceremony/` scripts and `tools/fpl-bridge/testnet-vk/` exist).
5. **Stale comments.** `bridge_operators.rs` and `bitvm2_exit.rs` still say the bridge height is `u64::MAX`; `params_v2.rs` sets it to 692,000. The `fd-pl-snark/src/lib.rs` header says the Falcon-QC circuit is "not deployed", while the status docs say it is live on the V3 bridge.
6. **The BTC4 withdraw circuit is much smaller than the ETH circuit.** It checks Merkle membership and bindings, not Falcon signatures (about 5.5k and 168.5k constraints against 2.42M per Falcon signature). That makes the BTC4 ledger swap far cheaper than the ETH swap.
7. **Contract immutability is a real constraint.** V3 has no owner and no upgrade path by design. Any proof-system change is a new contract and a pool migration, the same way V1 to V2 to V3 happened.

## 5. External status (checked 12 Dec 2026)

- **Bitcoin BIP-360 (now "Pay to Merkle Root", P2MR).** A draft, merged into the BIPs repository in Feb 2026, with no activation parameters and no Bitcoin Core implementation. **Not live** on any network. It removes the key-path spend so no public key is exposed until a script is spent; it targets long-exposure attacks and does not by itself add PQ signatures. Sources: [bitcoin/bips PR #1670](https://github.com/bitcoin/bips/pull/1670), [Bitcoin.com news](https://news.bitcoin.com/bitcoins-draft-bip-360-introduces-p2mr-in-push-toward-quantum-resistance/), [BIP-360 tracker](https://github.com/Everleafapp/bitcoin-quantum-tools/blob/main/docs/BIP-360.md).
- **Ethereum.** The Ethereum Foundation's post-quantum plan targets hash-based signatures (leanXMSS for validators, leanSPHINCS for opt-in transactions), with opt-in PQ accounts planned for the Hegotá upgrade in Q1 2027 and a PQ consensus layer after that. These are plans and devnets, **not live on mainnet or Sepolia**. Falcon is not the selected consensus or account scheme. Source: [pq.ethereum.org/plan](https://pq.ethereum.org/plan/).
- **Falcon precompile.** [EIP-8052](https://eips.ethereum.org/EIPS/eip-8052) (Falcon-512 verification precompile) is a draft with no fork assigned. Source: [pq.ethereum.org brief](https://pq.ethereum.org/briefs/eip8052/).
- **On-chain Falcon verifiers.** [ZKNox ETHFALCON](https://github.com/ZKNoxHQ/ETHFALCON) is the main open implementation. Its [benchmarks](https://github.com/ZKNoxHQ/ETHFALCON/blob/main/doc/benchmarks.md) list about 3.8M gas for a NIST-compliant Falcon-512 verify in Yul and about 1.4M gas for its "EVM-friendly" variant that swaps SHAKE for keccak. An open [pull request](https://github.com/ZKNoxHQ/ETHFALCON/pull/63) proposes about 590k gas for that variant. The repo itself says it is **experimental, unaudited and not for production**. The EVM-friendly variant is a different hash-to-point from the NIST scheme our validators sign with, so it would need an extra signature type or a validator key change.
- **STARK stacks.** All of the Rust options below are hash-based and plausibly PQ, but their deployed security levels are conjectural, and one survey notes that proof-of-work "grinding" is quantum-fragile ([IACR 2026/1371](https://eprint.iacr.org/2026/1371.pdf)). A [benchmark repo](https://github.com/alpenlabs/pq-analysis-benchmarks) lists default security levels of roughly 96 to 100 bits for RISC Zero, SP1 and Stwo, which is below a 128-bit target. We should set our own parameters and say so.

## 6. Phase plan

Sizes are rough estimates, not measurements: **S** is days to a couple of weeks, **M** is a few weeks, **L** is a month or more of focused work. Phases overlap; the dependency column says what must come first.

| Phase | Goal | Size | Depends on |
|---|---|---|---|
| 0 | Fix doc and code mismatches; threat model | S | none |
| 1 | Crypto-agility (versioned proof and signature types) | S to M | 0 |
| 2 | Replace Groth16 on the Falcon side (BTC4 ledger first, then ETH headers) | M, then L | 1 |
| 3 | Ethereum withdrawals: hybrid on-chain Falcon verification (new contract) | M to L | 1, ideally 2 |
| 4 | Custody hygiene on BTC and ETH; migrate when Bitcoin and Ethereum ship PQ | S now, M later | external |

### Phase 0: groundwork (S)

- Correct the stale comments (finding 5) and, where bridge docs say "Falcon holds no operator keys", scope that statement to the mainnet plan (finding 3). Locate or recreate the missing ceremony transcript (finding 4).
- Write a one-page threat model for each rail: what a quantum attacker could do today to each row in section 3.
- Decide whether Ethereum claims get a delay window in the next contract (finding 1).
- **Success:** docs and code agree; every row in section 3 has an owner and a status.

### Phase 1 (item d): crypto-agility (S to M)

The pieces already exist in places: statement domains are versioned (`fpl-falcon-qc-v1` and `-v2`), there is a `Bitvm2AttestV2` transaction, a V2 Falcon-QC circuit, and every new feature on the Falcon side is activated at a block height (`params_v2.rs`). Make it systematic:

- Add a `proof_system_id` (for example `groth16-bn254-v1`, `stark-<lib>-v1`) and `sig_scheme_id` to every bridge statement and attestation type. Include the id inside the signed or hashed statement so a proof for one scheme cannot be replayed under another.
- On the Falcon ledger, keep a height-gated registry of accepted proof systems with explicit activation and sunset heights, so old proofs keep verifying for a defined window and then stop.
- On Ethereum, the contract is immutable, so agility has to come from inside the signed header. V3 already rotates the committee root through the sealed header (`nextCommitteeRoot`). The next contract can do the same for a verifier-set root, so the committee can move the bridge to a new verifier without an owner key.
- **Success:** a test shows a new proof system can be added at height H on a devnet, and old and new proofs both verify across the boundary, with no reset and no admin key.

### Phase 2 (item a): replace Groth16/BN254 on the Falcon side (M, then L)

**Candidate libraries (all Rust, all hash-based STARKs):**

| Library | What it is | Fit for this codebase |
|---|---|---|
| [RISC Zero](https://github.com/risc0/risc0) and [SP1](https://github.com/succinctlabs/sp1) | RISC-V zkVMs; write the verifier as ordinary Rust | **Best first fit.** The Falcon verifier in `fd-pl-snark/src/falcon/native.rs` is plain Rust (`sha3` Shake256 plus field arithmetic), so it can be ported into a guest program instead of being re-expressed as constraints. Fastest route to a working prototype. Heavier proofs and proving time than a hand-written circuit. Use their STARK receipts; do **not** use their Groth16 wrap, which brings BN254 back. |
| [Plonky3](https://github.com/Plonky3/Plonky3) | STARK toolkit (the engine inside SP1); has a Keccak AIR and a Poseidon2 AIR | Best performance ceiling for a purpose-built circuit. Needs a custom AIR for the Falcon NTT and norm check. Higher effort. |
| [Winterfell](https://github.com/facebook/winterfell) | Hand-written AIR framework | Smallest dependency, readable, good for the small BTC4 circuit. A Falcon AIR would be a large custom build, and there is no recursion. |
| [Stwo](https://github.com/starkware-libs/stwo) | Circle STARK over M31 | Fast but oriented to Cairo; API still moving. Not recommended as a first pick. |

**Recommendation.** Prototype with a **zkVM (RISC Zero or SP1)** for correctness and an end-to-end proof, then re-evaluate a custom Plonky3 or Winterfell circuit only if proving cost or proof size is a problem. The existing Groth16 gadgets (arkworks R1CS) cannot be reused by any of these; every option means re-expressing the statement. We would keep the current Groth16 path running in parallel until the STARK path is proven.

**Work items and size:**

- **2a. BTC4 ledger attest (S to M).** Swap row 11. The `FplWithdrawValid` statement is small (about 5.5k R1CS constraints) and only does Merkle membership plus bindings. Two options, in order of preference:
  1. *Direct hash-based check.* Every input is already ledger state (the claim tree, the checkpoint, the SPV proof), so the ledger may be able to recompute the membership check natively with a hash-based Merkle path and drop the proof from `Bitvm2AttestV2` altogether. This needs a design check, because the same proof is also what the operator asserts on Bitcoin (2c).
  2. *Small STARK.* Re-express the same statement (Winterfell or a zkVM guest) and verify it natively in the node.
  Move the claim tree from MiMC to SHA-256 or Poseidon2 as part of this.
- **2b. ETH header proof (L).** Swap rows 3 and 4. Re-express "four distinct Falcon-512 signatures verify under keys in the committee tree" as one STARK statement (one proof for all four, where Groth16 needed four to fit in memory). Falcon verification is dominated by SHAKE256 hash-to-point, which zkVMs accelerate with a keccak precompile. How the Ethereum contract verifies the result is the open question, and it has three options:
  1. Verify the STARK on-chain. Cost needs measurement; I expect it to be well above Groth16's.
  2. Skip the proof and verify Falcon signatures directly on-chain (phase 3). Likely cheaper to build than 2b, but gas heavy.
  3. Keep Groth16 for now and run option 2 alongside it as the hybrid (phase 3).
- **2c. Bitcoin-side Disprove (research, blocked).** Row 13 runs a BN254 Groth16 verifier in Bitcoin Script via BitVM. There is no PQ replacement ready. The benchmark repo above prices a final RISC Zero STARK verifier at about 5.3 times a Groth16 BN254 verifier in the gate count it uses, so a STARK verified in BitVM-style script is a larger problem than the current one. Options are a hash-only dispute protocol (bisection over a STARK verifier trace) or waiting for new Bitcoin opcodes. **Do not promise this.** Until it is solved, BTC4 disputes remain classical, which the public wording must say.
- **Replace the ceremony.** A STARK needs no trusted setup, which removes finding 2 for every rail that moves off Groth16.

**Success criteria for phase 2:**
- A STARK proof for the BTC4 attest (2a) verifies in a node on a devnet, behind a height gate, alongside Groth16.
- A STARK proof for an ETH header (2b) verifies against the same four-signature statement the current circuit checks. The test runs against real Falcon testnet signatures and includes negative tests (wrong signer, duplicate signer, wrong committee root).
- Measured proof size, proving time and verifier cost are recorded in the repo. No numbers appear in public copy before then.
- Security parameters are chosen explicitly and documented (not library defaults).

### Phase 3 (item b): Ethereum withdrawals verify Falcon on-chain (M to L)

- Deploy a **V4 bridge contract** (a new contract and pool migration, since V3 cannot be upgraded). Keep the no-owner design.
- **Hybrid period.** A header is accepted only if (a) the existing Groth16 proof checks out **and** (b) at least k of the committee's Falcon-512 signatures verify directly on-chain with an audited verifier. Classical-only forgery then no longer suffices, and a PQ break of one part is not enough alone. After soak time, drop (a) when a STARK path (phase 2b) is ready, or keep (b) as the only check.
- **Gas tradeoff.** Cost is per header, and one header can cover up to 50,000 ledgers of withdrawals (`maxJump`), so it is spread over every claim in the window. Using the cited ETHFALCON numbers (about 3.8M gas per NIST-compatible verify, about 1.4M per EVM-friendly verify, a proposed 590k): four NIST-compatible verifies would be about 15M gas, which is close to the per-transaction cap of 2^24 (about 16.8M) that the V3 notes already design around. That is **arithmetic on someone else's benchmarks, not a measurement of our bridge**. The EVM-friendly variant is cheaper but is a different scheme, so validators would have to sign with it too.
- **Do not ship** on top of the unaudited ETHFALCON code. Require an external review of whatever verifier we use first.
- Lengthen the claim delay (`readyBlock` already enforces 6 blocks in V3) and add a way for a watcher to flag a bad header during the delay. That limits the damage from a single failure of either check.
- Track EIP-8052: if a Falcon precompile is scheduled, switch to it. The hybrid design should call the verifier through one interface so this is a swap.
- **Success:** the V4 contract passes the Solidity tests with real Falcon testnet signatures, a forged proof alone cannot open a claim, and gas per header is measured on Sepolia and recorded here.

### Phase 4 (item c): custody on Bitcoin and Ethereum (S now, M later)

What can be done now, with today's Bitcoin and Ethereum:
- **Bitcoin graph outputs already hide their keys.** The deposit output has no key-path and the n-of-n keys sit inside a Merkle tree until a leaf is spent. Keep that, and add a test that no BTC4 deposit output ever reuses an address.
- **Single-use addresses.** Operators' fronting wallets, payout addresses and the user peg-out destinations should each be used once. Add this to the operator kit checks and the operator guide.
- **Key rotation.** Rotate operator graph keys per deposit (the kit already pregenerates one graph per deposit). Define the rotation for any long-lived key (the admission key, the committee key tree).
- **Ethereum custody has no key to hide.** The bridge is a contract with no owner. The exposed keys are users' own accounts. Document that a withdrawal's destination key belongs to the user and that a quantum attacker who can break it could race the `take` call. Mitigation is a per-claim delay and, later, PQ accounts.
- **Wind down the frozen Testnet3 pool.** Retire the secp256k1 Shamir and FROST code paths from the live node once nothing needs them, so they cannot be re-enabled by accident.

Later, when the other chains ship PQ:
- **Bitcoin.** If BIP-360 (P2MR) or a successor activates, add a new output type for the peg-in graphs and migrate deposits to it. Once Bitcoin has PQ signature opcodes, move the n-of-n signatures to them. Today neither exists. Note that P2MR only removes the key-path; a script-path spend still reveals public keys while the transaction is pending, so it narrows the exposure and does not remove it.
- **Ethereum.** When opt-in PQ accounts (Hegotá, planned Q1 2027) or the sync-committee signature change ship, add a second peg-in light-client verifier on the Falcon side (replacing BLS, row 7) behind a height gate, and offer PQ-account destinations for withdrawals.
- Keep the migration code behind the phase 1 registry so each switch is a gated activation, not a reset.

**Success:** the checks above run in CI or the operator preflight; the migration plan for each external chain is written and has a clear trigger (an activated BIP, or a shipped Ethereum fork).

## 7. Risks and open questions

- **Bitcoin disputes may stay classical for a long time** (2c). The public claim has to say so.
- **STARK security levels are conjectural** and library defaults are below 128 bits. Parameter choice and independent review are part of the work, not an afterthought.
- **Falcon on EVM is early.** The only open verifier is experimental and unaudited, and the cheap variant is a different scheme from the one our validators use.
- **Committee key hygiene.** The Falcon QC keys are PQ, but the process that holds them (the prover host) is a classical-security target. Whether the key-handling process changes is outside this document.
- **Migration risk.** Moving pools from V3 to V4 needs a plan for notes in flight, the way V3 handled the V2 anchor set.
- **Does the ledger need the BTC4 Groth16 proof at all** (2a, option 1)? Answering this needs a review of the BitVM2 dispute flow, not only the ledger.
- **Proving cost.** A zkVM proof of four Falcon verifications may be slower or heavier than the current Groth16 setup. We have no measurements yet.
- **Should the next Ethereum contract add a claim delay?** It trades withdrawal speed for safety. This is a product decision.
- **Public claims.** Until the phases above ship, the supportable statement is that Falcon's own chain is PQ and that cross-chain paths are not fully quantum-safe yet.

## 8. Pass 1 of the PQ hardening work (13 Dec 2026)

Every number in this section was measured on a private test machine: a local anvil chain (chain id 31337) or a local Bitcoin regtest plus a single-validator Falcon dev network. Rows marked *arithmetic* are computed from those measurements and are not separate measurements. Nothing here was deployed to Sepolia, Testnet4 or the Falcon testnet.

### 8.1 Component map: what is not PQ, who can fix it, and the PQ replacement

| Component | Bridge | Crypto today | Who can fix it | PQ replacement |
|---|---|---|---|---|
| Header proof: 4 Groth16 proofs, one per Falcon signature (rows 3 and 4) | ETH peg-out | Groth16 over BN254 pairings, with a trusted setup | **Us** | One hash-based STARK (FRI) per header, proving 4 of 6 Falcon-512 signatures plus the committee rotation, checked on-chain by a STARK verifier. The hybrid V4 alternative verifies Falcon directly in the contract (or via EIP-8052 once a fork ships it). |
| Key tree and claim tree hash (row 9) | ETH, BTC | MiMC over the BN254 field | **Us** | SHA-256 or Poseidon2 inside the STARK. MiMC is a hash, so it is not broken by Shor, but its parameters are tied to BN254. |
| Peg-in light client (row 7) | ETH peg-in | BLS12-381 sync committee | **Ethereum upstream** | A hash-based sync-committee signature (Ethereum's leanSig/XMSS plan) once Ethereum ships it. Until then, peg-in safety is no better than Ethereum's own consensus. |
| Ledger attest `Bitvm2AttestV2` (row 11) | BTC peg-out | Groth16 over BN254 | **Us** | `native-v1`: the ledger checks the claim itself with hashes only. **Implemented in this PR** (section 8.2). |
| Disprove verifier in Bitcoin Script (row 13) | BTC dispute | BN254 Groth16 split into Script chunks (BitVM) | **Bitcoin Script limits; research** | A dispute that uses only hashes: bisection over a STARK verifier trace, with assertions committed by Lamport or Winternitz one-time signatures (already PQ, row 12). This is not ready anywhere yet. |
| Presigned graph keys and operator wallets (rows 14 and 15) | BTC | BIP340 Schnorr and secp256k1 | **Bitcoin upstream** | P2MR (BIP-360) plus PQ signature opcodes once they activate. Until then: hidden keys (NUMS internal key), single-use addresses and per-deposit rotation. |
| Trusted setups (row 16) | ETH, BTC | Powers of tau plus a phase 2 | **Us** | Removed by a STARK, or by `native-v1` on the BTC ledger side. |
| SPV, claim open, Lamport commitments (rows 5, 8, 10 and 12) | both | SHA-256, keccak | already PQ | none needed |

### 8.2 Step chosen and implemented: BTC4 native attest (phase 2a, option 1)

**Why this step.** It is the only Groth16 removal we fully control that can be finished and tested in one pass. The ledger already holds everything the `FplWithdrawValid` proof attests to: the claim tree, the final Falcon checkpoint and the SPV-checked payout. Re-proving that in Groth16 adds a pairing assumption and a trusted setup without adding information.

The ETH header STARK (2b) is the bigger prize, but it is multi-week work: a zkVM or AIR prototype, an on-chain verifier, and gas measurement. It is the next step (section 8.5).

**What changed:**
- `Bitvm2AttestV2` gets an optional `proof_system` field. Left empty, the attest is the existing Groth16 path, unchanged, and old bodies serialise exactly as before.
- With `proof_system: "native-v1"`:
  - The body must carry no proof bytes.
  - The ledger requires the claim's leaf to be in its own claim tree.
  - It runs the same checks as before: final checkpoint after the burn, at least 6 confirmations, SPV inclusion, and that the payout pays exactly the claim amount to the claim destination.
  - It records a SHA-256 statement digest (`fpl-bitvm2-native-attest-v1`).
- A claim attested natively cannot be "disproved" on the ledger: nothing pairing-based is left to re-check.
- It is height-gated by `bitvm2_native_attest_from_height`:
  - **Off on the Falcon testnet** until it is scheduled.
  - Other networks set it with `FPL_BITVM2_NATIVE_ATTEST_FROM_HEIGHT`.
  - It is refused before the gate, so older seats are not split.
- The Bitcoin-side dispute (row 13) is unchanged. BTC disputes remain classical until a hash-only dispute exists.

**Tests:** two new tests in `bridge_operators_tests.rs`, `native_attest_pq_no_groth16` and `native_attest_off_on_falcon_testnet_by_default`. Between them they check:
- the attest is accepted with **no verifying key at all**;
- it is refused before the gate, for an unknown `proof_system`, when the body carries proof bytes, and when the leaf is not in the tree;
- disprove is refused for a native claim;
- the Falcon testnet default is off.

The counts are in the PR description.

### 8.3 Measured: today's ETH path (V3, real Groth16 proofs, local anvil)

Setup:
- Groth16 key from a local multi-party ceremony: public PSE powers of tau (2^23), two contributions and a beacon.
- A 6-key local Falcon-512 committee; header 353131 signed by 4 of the 6 keys.
- Four real `falcon-prove-one` proofs.
- `FalconQcBridgeV3` with the real `Groth16Verifier` on anvil.

| Step | Gas (measured) |
|---|---|
| `submitHeaderWithProofs` (4 Groth16 verifies plus header bookkeeping) | **1,609,061** |
| `openClaim` (1 ETH, single-leaf claim root) | **194,745** |
| `take` at `readyBlock` | **42,529** |
| `take` one block after open | reverted `"csv"` |
| tampered proof (A.y negated) | reverted `"proof"` |
| tampered claim root | reverted `"open"` |

| Prover cost, per Groth16 proof (measured, 4 runs) | Value |
|---|---|
| Wall time, single-threaded arkworks prover | 803.6 to 812.6 s |
| Peak memory | about 5.74 GB (5,735,584 to 5,736,572 KB) |
| Proof file (JSON, with 16 public inputs) | 1,867 bytes |

### 8.4 Who pays the header gas, and cost per user

**Is 1.61M gas paid on every header?** It is paid once for each header that is **submitted**, not for every Falcon ledger.
- V3 accepts jumps of up to `maxJump` = 50,000 ledgers.
- The header carries a cumulative claim root, and `openClaim` works against any finalized header ("holes are fine").
- So a relayer only needs to submit a header when there are withdrawals waiting, and one header covers every withdrawal since the last one.

**Per-user cost at realistic batch sizes** (*arithmetic* on the measured gas). One user's share is header / N + openClaim + take:

| Claims per header (N) | Header share | + openClaim + take | Gas per user | At 1 gwei | At 10 gwei |
|---|---|---|---|---|---|
| 1 | 1,609,061 | 237,274 | 1,846,335 | 0.00185 ETH | 0.0185 ETH |
| 10 | 160,906 | 237,274 | 398,180 | 0.00040 ETH | 0.0040 ETH |
| 50 | 32,181 | 237,274 | 269,455 | 0.00027 ETH | 0.0027 ETH |
| 100 | 16,091 | 237,274 | 253,365 | 0.00025 ETH | 0.0025 ETH |

From about 10 claims per header, the per-claim `openClaim` + `take` cost (237,274 gas) dominates, not the header. Batching openClaim and take is the next gas win after that.

**Permissionless relayer design** (for the next contract, V4; not built yet):
- `submitHeaderWithProofs` is already callable by anyone. V4 also records `headers[h].submitter = msg.sender`.
- **Per-claim fee chosen by the user.** The withdrawal leaf becomes `evm-wd-v2 | note | dest | amount | relayFee | isUsdc`. The fee is inside the committee-signed claim root, so nobody can change it after the burn.
- **Fee goes to the relayer whose header is used.** `openClaim` against header h pays `relayFee` to `headers[h].submitter` and `amount - relayFee` to the destination.
- **Relayer economics.** A relayer submits once the fees on pending withdrawals since the last header cover its gas. Fees stay competitive because anyone can be the relayer. Users who want speed pay more; users who can wait share the header with more claims.
- **`openClaims` batch entry point.** One call opens many claims under one header (several Merkle paths in one transaction). This saves the 21,000 base gas per transaction and the repeated header reads. It needs measuring once built.
- **No owner.** Nothing about the fee needs an admin key: it is user-chosen and committee-signed.
- **Carries over to a STARK.** The same mechanism carries over unchanged when the header check becomes a STARK.

### 8.5 Next step

Steps 1 and 2 were done in pass 2; see section 9.

1. **ETH header STARK prototype (2b).** Prove "4 distinct Falcon-512 signatures from the committee tree over the v2 statement, plus the next committee root" as **one** proof per header, with a RISC Zero or SP1 STARK receipt (no Groth16 wrap).
   - Measure proving time, memory and receipt size against the 4 × 810 s Groth16 numbers above.
   - Then measure the gas of an on-chain FRI/STARK verifier on anvil and compare it with 1,609,061. That number decides between a STARK header and the hybrid direct-Falcon V4 (phase 3).
2. **BTC4 native attest on a dev network** (`FPL_BITVM2_NATIVE_ATTEST_FROM_HEIGHT`): run the regtest peg-out → native attest flow end to end, then propose a Falcon testnet activation height.
3. **V4 relayer fee and `openClaims` batching.** Implement them in the next contract together with whichever header check wins step 1, and measure them on anvil.

## 9. Pass 2 of the PQ hardening work (13 Dec 2026): ETH header candidates measured, native BTC attest run end to end

All numbers below are from local runs on the test machine (local anvil/forge and regtest, dev network only). Nothing was deployed to a real chain, and no bridge was upgraded.

### 9.1 Option (b): verify Falcon-512 directly in the contract

- Verifier: ZKNox **ETHFALCON** (`github.com/ZKNoxHQ/ETHFALCON`, commit `16df086`). It is the only credible public Solidity Falcon verifier. It is **experimental and unaudited**, and its README says "DO NOT USE IN PRODUCTION".
- Harness: `tools/pq-eth-proto/ethfalcon/FplCommitteeGas.t.sol`. Copy it into the ETHFALCON `test/` folder and run `forge test --match-path test/FplCommitteeGas.t.sol -vv`. It verifies **our own 4 committee signatures** (the same local throwaway committee and v2 header statement used for the Groth16 run in 8.3), in NIST encoding with SHAKE256 hash-to-point. No re-signing is needed: our signatures are standard NIST Falcon-512.
- Gas is measured with `gasleft()` around the work inside forge (solc 0.8.25, optimizer 10,000 runs, cancun). It excludes the 21,000 base cost and calldata.

| Path (4 signatures, our real sigs) | Gas per sig | Gas for 4 |
|---|---|---|
| Decode pk and sig, NTT the key, verify | 4,738,231 – 4,752,640 | **18,983,284** |
| Same, but the key's NTT is precomputed (stored at rotation) | 4,265,670 – 4,277,244 | **17,086,261** |
| Library benchmark, verify only on precompacted input (KAT vector) | 3,782,791 | ~15.1M (×4) |
| Library "EVM" variant: keccak hash-to-point, a *different* scheme | 1,432,038 | ~5.7M (×4) |

- Correctness checks passed: a tampered header byte is rejected, and a wrong signer's key is rejected.
- **Verdict:** NIST Falcon direct verification costs about **17.1M–19.0M gas per header, or 10.6–11.8× today's 1,609,061**. That is above the EIP-7825 per-transaction gas cap of 16,777,216 (2^24), so 4 signatures do not fit in one transaction. They could be split across transactions, or a keccak-variant second signature could be used (about 5.7M, but validators would have to sign a non-standard variant too). Either way the verifier is unaudited.

### 9.2 Option (a): one STARK per header (RISC Zero, no Groth16 wrap)

- Prototype: `tools/pq-eth-proto/fplqc` (RISC Zero 3.1.0, CPU prover).
  - The guest reads the v2 statement, the 6 committee public keys and 4 (index, signature) pairs.
  - It verifies every signature with our own Falcon-512 verify code (copied verbatim from `fd-pl-snark/src/falcon/native.rs`, without the arkworks parts), refuses duplicate signers, and requires at least 4.
  - It commits `(statement, sha256(committee pks), signer bitmap)` to the journal.
- Measured:
  - Execution: **17,866,864 user cycles, 18 segments**, 0.20 s to execute.
  - A tampered statement makes the guest panic ("bad falcon sig"), so no proof can be produced.
  - Proving (succinct STARK receipt, CPU, 32 threads): **1,281.6 s wall (21 min 22 s)**, total 18,874,368 cycles, peak memory **about 9.6 GB** (`/usr/bin/time` max RSS 9,638,144 kB). Receipt **224,234 bytes** (seal 222,668 bytes, journal 504 bytes); local verify 10.3 ms. The machine was also running the light regtest flow in 9.4 at the time. Compare: Groth16 today is 4 proofs × ~810 s single-threaded, ~5.7 GB each, 1,867 bytes per proof.
- **Not measured (unknown):** the gas of an on-chain STARK verifier.
  - RISC Zero and SP1 only ship EVM verifiers for the **Groth16-wrapped** receipt, and that wrap is exactly the non-PQ part we want to remove.
  - No maintained, audited EVM verifier exists for their raw STARK/FRI receipts.
  - A lower bound from calldata alone: posting the 222,668-byte seal costs at least **~3.56M gas** in calldata at 16 gas per non-zero byte (and up to ~8.9M under the EIP-7623 floor of 40 gas per byte), before any verification work. That alone is already 2.2× or more of today's 1,609,061. Recursion or compression to a smaller STARK could shrink this, but that was not measured.
- Cost of building it: writing and auditing a FRI verifier for the RISC Zero recursion circuit in Solidity, plus keeping it in step with RISC Zero releases. That is weeks of specialist work plus an audit, not a one-pass item.

### 9.3 Recommendation for the ETH header

| | Today (Groth16 ×4) | (b) direct Falcon | (a) STARK, no wrap |
|---|---|---|---|
| Gas per header | 1,609,061 (measured) | 17.1M–19.0M (measured, forge) | unknown; calldata floor in 9.2 |
| Off-chain prove time | 4 × ~810 s | none | see 9.2 |
| PQ | no (BN254) | yes | yes (hash-based) |
| Audited verifier | our circuit, local ceremony | no (ETHFALCON is experimental) | none exists |

- Neither option is ready to ship.
- **(a)** is the right long-term target. It gives one small public input per header, and the per-claim cost stays as in 8.4. But its verifier does not exist yet.
- **(b)** is measurable today, but it breaks the per-transaction gas cap and is 11× the current cost.
- Suggested order:
  1. Keep V3 Groth16 on real chains (no upgrade, as agreed).
  2. Watch for a Falcon verify precompile (e.g. the EIP-7619 proposal) or an audited ETHFALCON. Either one would make (b) viable; re-measure then.
  3. In parallel, keep the RISC Zero guest above as the reference statement, so that whichever STARK verifier appears first can be plugged in.

### 9.4 BTC4 native attest: end to end on regtest + local dev node

Setup:
- Build `target-pq` (this branch), dev network 2399.
- Env: `FPL_BITVM2_NATIVE_ATTEST_FROM_HEIGHT=1`, `BTC_EXIT_MODE=bitvm2`, no withdraw VK set.
- Script: `btc/run-native.sh` in the local test env.
- Flow: register operator, then peg-in 0.3 BTC, `rail-withdraw` 0.1, operator payout, `rail-bitvm2-pegout`, Falcon checkpoint, native attest.

| Step | Run 1 | Run 2 |
|---|---|---|
| Withdraw → operator payout with 7 confirmations | 17.3 s | 17.4 s |
| Wait for the Falcon checkpoint covering the claim (filler txs on an idle dev node) | 173 s (161 pays) | 173 s (161 pays) |
| Build the native attest body (no proving at all) | 0.07 s, 810 bytes | same |
| Submit → `claim_posted` | ≤ 6.1 s | **1.34 s** |
| Total, withdraw → `claim_posted` | 197.6 s | 199.0 s |

- The Groth16 path for the same step (pass 4) needed a 1.06 s snarkjs prove, a trusted setup and a BN254 VK. The native path needs none of them.
- Run 2 submitted the negative cases first:
  - a native body that carries a `proof_hex`;
  - an unknown `proof_system` ("stark-v9").
  - Both were admitted to the pool but refused when applied: the claim stayed `pegout_posted` with attest height 0.
- Only the clean native body moved the claim to `claim_posted` (attest height 68).
- A replay of the same native attest afterwards changed nothing.
- The status JSON did not expose `proof_system`, so this pass adds `"proof_system"` to the `bitvm2_claims` status output (`lib.rs`).
- The checkpoint wait is the dominant time. It depends on block production on the dev node, not on the attest.

### 9.5 Answer to "who pays the fee, and how much gas is a normal tx"

- A plain ETH transfer costs **21,000 gas**.
- One header (1,609,061 gas) is about **77 plain transfers**.
- A user's own `openClaim` + `take` (194,745 + 42,529 = **237,274 gas**) is about 11 transfers. That is in the range of a typical DeFi swap.
- Who pays:
  - The relayer that submits the header pays the 1.61M gas up front. Anyone can be that relayer.
  - It recovers the cost through the small per-claim `relayFee` that each user signs into their withdrawal (design in 8.4).
  - Each user also pays their own `openClaim`/`take` gas.
  - With batches of 10–100 claims per header, the all-in cost per user is about 398k–253k gas (8.4).
  - Under (b) the header would cost about 17–19M, which is about 11× more per user, and it does not fit in one transaction.

### 9.6 What's left

1. An on-chain STARK verifier for (a). It must be built or sourced, then audited. This is multi-week.
2. Bring the RISC Zero prove time down (GPU prover, or fewer cycles: an NTT multiply instead of the O(n²) schoolbook multiply in `poly_mul_negacyclic`).
3. Propose a Falcon testnet activation height for the native BTC attest (it stays off on the Falcon testnet by default).
4. V4 relayer fee and `openClaims` batching, on anvil.
