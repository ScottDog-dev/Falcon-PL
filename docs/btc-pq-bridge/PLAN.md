# Falcon BTC4 Bridge — Post-Quantum Rebuild Plan

Status: **Code-complete and switched off (draft PR only; nothing deployed to live nodes, servers, or production site).**
Date: 29 December 2026
Target repos: `ScottDog-dev/Falcon-PL` (chain, prover/verifier, graph, operator, intake) and `ScottDog-dev/Falcon-faucet-wallet` (wallet UI).

---

## 1. Executive Summary & Honest Quantum Boundary

Falcon's own L1 consensus and user accounts are already post-quantum (Falcon-512). The existing Bitcoin Testnet4 (`BTC4`) bridge, however, still relies on a **BN254 Groth16 SNARK** with a **MiMC claim tree** and a **trusted setup** for Falcon-side withdrawal attestation (`Bitvm2AttestV2` / `FplWithdrawValid`), plus legacy frozen Testnet3 Shamir/FROST custody code paths and unrotated long-lived operator keys.

A bridge is only as quantum-safe as its weakest side. Bitcoin itself does not yet have post-quantum signature opcodes or consensus-level post-quantum outputs, and Bitcoin Script cannot practically verify a STARK today. Therefore this rebuild draws a strict, honest boundary:

| Layer | Status after this rebuild | Cryptographic basis |
|---|---|---|
| Falcon consensus & accounts | **PQ now** | Falcon-512 |
| BTC peg-in verification on Falcon (SPV) | **PQ now** | Double-SHA-256 headers + Merkle proof |
| **Falcon-side BTC4 withdrawal attestation** | **PQ now (Milestone 1)** | **Direct SHA-256 claim-tree inclusion check (`sha256-direct-v1`), zero trusted setup** |
| BitVM2 assertion commitments | **PQ now** | Lamport/WOTS SHA-256 one-time signatures (`winternitz.rs`) |
| **Custody & key hygiene** | **Hardened now (Milestone 2)** | Single-use fronting/payout/peg-out addresses, deposit address reuse blocked, operator key rotation, frozen Testnet3 Shamir/FROST removed |
| **Bitcoin custody output format** | **BIP-360 ready (Milestone 3)** | Versioned `CustodyOutputScheme` (`V1TaprootNums` live now; `V2Bip360P2mr` SegWit v2 `OP_2 <32B merkle root>` / `bc1z`/`tb1z`/`bcrt1z` ready to activate + UTXO sweep tooling) |
| Bitcoin UTXO spending (short-exposure mempool security) | **Waits on Bitcoin** | Requires BIP-360 (P2MR) + a Bitcoin PQ signature opcode (e.g. SLH-DSA / Falcon / ML-DSA in tapscript) |
| Bitcoin-side BitVM2 Disprove verifier | **Waits on Bitcoin** | Currently BN254 Groth16 chunks in Script; STARK verification in Script requires Bitcoin Script upgrades |

**Public-copy rule:** Never claim the entire BTC bridge is fully post-quantum until Bitcoin activates BIP-360 and PQ signatures. The accurate claim after Milestones 1–5 is: *"Falcon's side of the BTC bridge is post-quantum (direct SHA-256 claim-tree check, Falcon-512, zero trusted setup), and Bitcoin custody is built on a versioned output layer ready to migrate to BIP-360 (P2MR) as soon as Bitcoin activates it."*

---

## 2. Threat Model & Hash-Based Options Usable on Bitcoin Today

### 2.1 Threats addressed now
1. **Elliptic-curve / pairing break on Falcon-side withdrawal attestation:** Eliminated by replacing BN254 Groth16 + MiMC with a direct SHA-256 claim-tree inclusion check (domain-separated SHA-256 leaves and nodes) (`fpl-btc-claim-v1`). No trusted setup, no powers-of-tau, no pairing curves.
2. **Long-exposure quantum attacks on Bitcoin deposit outputs:** Mitigated today by `V1TaprootNums` (P2TR with a provably unspendable NUMS internal key, so no public key is exposed on-chain until spend) combined with strict single-use bridge/operator addresses (never reusing bridge-generated deposit, fronting, payout, or change addresses; user-chosen peg-out destinations may repeat, warning only). Fully eliminated at consensus level once `V2Bip360P2mr` activates (BIP-360 removes the key-path and elliptic-curve tweak completely).
3. **Deposit address reuse & UTXO confusion:** Blocked in both `fpl_bridge_intake.py` and Falcon rail state, with automated tests verifying a reused deposit address is rejected.
4. **Long-lived operator/committee key compromise:** Mitigated by adding on-chain `OperatorRotateKeys` with an epoch grace window so in-flight BitVM2 graphs settle cleanly while new peg-ins bind to rotated keys.
5. **Accidental reactivation of custodial Testnet3 Shamir/FROST code:** Eliminated by deleting active Testnet3 Shamir/FROST DKG, signing, and spend paths from CLI and runtime while preserving only minimal read-only state deserialization for historical ledger replay.

### 2.2 Hash-based options usable on Bitcoin today (and their honest limits)
- **Lamport / WOTS one-time commitments (`fd-pl-bitvm2/src/winternitz.rs`):** Already usable on Bitcoin today via `OP_SHA256` / `OP_HASH160`. Protects BitVM2 assertion data integrity and prevents operator equivocation without elliptic curves.
- **Hash-only bisection:** Lets challengers narrow a disputed execution step using SHA-256 state-root commitments. Reduces on-chain script size, but the final leaf-step check still has to run in Bitcoin Script.
- **What they do NOT protect:** Neither Lamport commitments nor hash-only bisection can replace ECDSA/Schnorr for general Bitcoin UTXO authorization in a single standard spend without huge witness sizes or new opcodes, and neither protects a revealed Schnorr/ECDSA public key while a spend sits unconfirmed in the mempool (**short-exposure attack**). Full short-exposure resistance requires BIP-360 (P2MR) + a Bitcoin PQ signature soft fork.

---

## 3. Architecture & Milestones

### Milestone 1 — Post-Quantum Withdrawal Attestation (`sha256-direct-v1`) + SHA-256 Claim Tree
- **SHA-256 Claim Tree (`fd-pl-bitvm2::pq_claim_tree`):**
  - Domain-separated leaf: `SHA256("fpl-btc-claim-leaf-v1|" || note_id || "|" || dest_h160 || amount_le)`.
  - Binary SHA-256 Merkle tree (`SHA256("fpl-btc-claim-node-v1|" || left || right)`), zero BN254/MiMC dependency, deterministic root for any number of leaves.
  - Stored alongside legacy fields in `RailState` (`bitvm2_pq_claim_leaves`, `bitvm2_pq_claim_root`) with backward-compatible `#[serde(default)]` so existing testnet snapshots load cleanly.
- **Direct SHA-256 claim-tree check (`fd-pl-bitvm2::pq_direct`, `sha256-direct-v1`):**
  - Decision (Scott, 30 Dec 2026): drop the STARK, use the direct SHA-256 check. The earlier hand-written FRI STARK (`pq_stark`, `stark-sha256-v1`) only proved a Rescue-like trace over the public inputs, did not prove the withdrawal itself, and its base-field folding capped soundness at about 64 bits. Falcon validators already hold the claim tree in consensus state, so no proof system is needed: they recompute the leaf and check inclusion directly. `pq_stark` is deleted.
  - The attestation (`Bitvm2AttestV2.proof_hex`) carries the claim leaf data (`note_id`, `dest_h160`, `amount`) plus `leaf_index` and the SHA-256 Merkle inclusion path (hex JSON, max 16 KiB, max depth 32, unknown fields rejected).
  - **Rules enforced by validators (same statement as the legacy `FplWithdrawValid` Groth16 circuit plus the M1 attest checks):**
    1. The claim exists and is `AwaitingPegout` or `PegoutPosted` (replay / double-claim refused).
    2. The FPL checkpoint is recorded, not before the burn, and final.
    3. The peg-out tx is included in a BTC block on the rail with at least 6 confirmations.
    4. One peg-out txid backs at most one claim.
    5. The peg-out pays exactly the burn amount to the claim dest (or its dest-lock).
    6. `amount > 0` implies `pegout_txid != 0`.
    7. The carried leaf data equals the ledger claim (note id, destination hash160, amount).
    8. The domain-separated SHA-256 leaf folded with the path equals the stored `bitvm2_pq_claim_root`, and `public_hex[0]` equals that root.
    9. `statement_digest_hex` equals SHA256 of the domain `fpl-btc-pq-direct-stmt-v1|` plus network 2300, note id, dest, amount, checkpoint height, checkpoint header hash, pegout txid, claim root and operator, binding checkpoint and operator.
    10. Disprove re-checks the stored direct proof against the root recorded at attest time (fix B), so later appends or pruning cannot disprove an honest claim.
  - The legacy circuit also pinned `network_id == 2300` and a `vk_hash` constant; the network id is bound into the digest, and the VK constant has no meaning without Groth16.
  - **Height-gated activation:** `Bitvm2AttestV2.proof_system` is empty / `groth16-bn254-v1` for legacy heights and `sha256-direct-v1` from the PQ height. `btc_pq_attest_from_height(network_id)` is `u64::MAX` on public testnet 2300 until Scott approves activation. Before activation `sha256-direct-v1` is refused and rail state stays byte-identical. From the activation height, mempool admission, relay and block apply refuse Groth16 (`FplWithdrawValid`) and legacy attestation transactions. Claims already attested with Groth16 before activation still settle and can still be disproved under their stored proof. Withdrawals opened before activation but not yet attested move into the SHA-256 tree automatically.
  - **Cheat tests:** honest proof passes; wrong leaf, wrong path/index, wrong root, tampered amount/destination/peg-out, wrong checkpoint, wrong operator, forged digest, replay/double attest, retired `stark-sha256-v1` id, and malformed/oversized input are rejected without panics.

### Milestone 2 — Custody Hygiene, Key Rotation & Frozen Testnet3 Removal
- **Single-use address enforcement:**
  - `fd-pl-bitvm2::custody_hygiene` / `fpl-operator` address ledger tracking every used fronting, payout, and peg-out Bitcoin address; refuses to issue or reuse any previously seen address.
  - `fpl_bridge_intake.py`: returning users may reuse their own depositor wallet; a depositor wallet or intake address already bound to a different Falcon account is rejected (with unit tests in `test_fpl_bridge_intake.py`).
   - Falcon consensus, from the same PQ activation height: `Btc4PegIn` records the bridge-generated custody output (output 0 of the peg-in confirm transaction, Taproot or BIP-360 P2MR) through `RailState::record_and_check_deposit_address` and refuses to mint a reused one, for the same or a different account. Users can deposit any number of times using fresh bridge outputs. The registry starts at activation; earlier deposits are kept only as transaction ids and remain protected against replay by that transaction id.
- **Operator / committee key rotation:**
  - New `TxBody::OperatorRotateKeys { new_btc_xonly, new_falcon_pk_hex, new_reward_spk_hex }` in `fd-pl/src/bridge_operators.rs` and `lib.rs`.
  - Records `previous_btc_xonly_hex` + `key_rotated_at_epoch` so in-flight BitVM2 graphs signed under the previous key can still settle during the grace window, while new deposits bind to the rotated key. Supports optional Falcon-512 operator identity key for PQ off-chain gossip/admission authentication.
- **Frozen Testnet3 Shamir/FROST removal:**
  - Remove active `frost_vault` DKG / signing / spend subcommands from `falcon_pl_ctl.rs` and remove live `frost_vault` key loading from `falcon_pl_node.rs`.
  - Guard any legacy vault/Shamir/FROST entry points so frozen Testnet3 custody cannot be re-enabled by CLI flags or environment variables, with regression tests confirming refusal.

### Milestone 3 — Versioned Output Abstraction, BIP-360 (P2MR) Adapter & Migration Tooling
- **Versioned output layer (`fd-pl-graph::output_scheme`):**
  - `CustodyOutputVersion`: `V1TaprootNums` (live BIP-341 P2TR with NUMS internal key, SegWit v1 `OP_1 <32B>`, `bc1p`/`tb1p`/`bcrt1p`) and `V2Bip360P2mr` (BIP-360 Draft v0.13.0 **Pay-to-Merkle-Root**, SegWit v2 `OP_2 OP_PUSHBYTES_32 <32B script-tree merkle root>`, Bech32m `bc1z`/`tb1z`/`bcrt1z`, key-path spend disabled).
  - Exact BIP-360 v0.13.0 scriptPubKey construction, Bech32m SegWit v2 encoding/decoding (tested against the BIP-360 reference test vector `bc1zzmv50jjgxxhww6ve4g5zpewrkjqhr06fyujpm20tuezdlxmfphcqfc80ve`), and tagged-hash Merkle root derivation (`TapLeaf` / `TapBranch`).
  - Explicit activation gate: `Bip360ActivationPolicy { activated: bool, activation_height: Option<u64> }` defaulting to `activated: false` on mainnet and testnet4. Attempting to mint live V2 outputs while unactivated returns a clear error; regtest/mock mode allows full testing today.
- **UTXO Migration / Sweep Tooling (`fd-pl-graph::migration` + `fpl_graph` subcommand):**
  - Inspects active V1 P2TR-NUMS deposit & operator UTXOs, computes deterministic V2 BIP-360 P2MR destination scriptPubKeys preserving the exact script tree Merkle root, estimates fee/vbytes, builds an unsigned sweep plan / PSBT manifest, and blocks broadcast until BIP-360 is activated (unless `--dry-run` / regtest mock).

### Milestone 4 — Wallet-Site BTC4 Pending-Signature Prompt (`Falcon-faucet-wallet`)
- In `ScottDog-dev/Falcon-faucet-wallet`:
  - Surface a clear, non-dismissible action banner/prompt in the wallet & `BridgeDepositPanel` whenever a user has an in-flight BTC4 peg-in waiting for their depositor signature (`state === 'ready_to_sign'` / `showConfirmButton === true`), so deposits never sit stuck in the queue.
  - Clicking the prompt jumps straight to the BTC4 deposit panel and triggers/focuses the Confirm & Sign flow.
  - Full TypeScript (`tsc`), ESLint, unit tests, and Next.js production build verification.

### Milestone 5 — Local End-to-End Regtest / Falcon Devnet Verification
- Automated Rust integration test (`btc_pq_e2e_tests`) exercising the full lifecycle on a local Falcon devnet + local regtest-format Bitcoin blocks:
  1. Register operator with PQ Falcon key + rotate operator key.
  2. Peg-in BTC4 deposit (V1 P2TR-NUMS output) -> verify SPV + mint `BTC4`, verify deposit address reuse is rejected.
  3. Burn `BTC4` -> verify SHA-256 claim tree updates -> construct local peg-out tx -> build `sha256-direct-v1` inclusion proof -> submit `Bitvm2AttestV2` -> verify ledger accepts the PQ direct attestation and settles claim.
  4. Verify cheat proofs (tampered amount/dest/root/checkpoint) are rejected by the devnet node.
  5. Exercise BIP-360 P2MR output encoding + V1->V2 UTXO migration sweep plan on the mock activation path.

---

## 4. Test Plan

| Suite | Command | What it covers |
|---|---|---|
| Rust PQ direct check + claim tree + cheat tests | `cargo test -p fd-pl-bitvm2` | SHA-256 claim tree, direct inclusion check, cheat/soundness tests, custody hygiene |
| Rust output scheme + BIP-360 + migration | `cargo test -p fd-pl-graph` | V1 P2TR-NUMS, V2 BIP-360 P2MR (including BIP-360 vector), activation gate, V1->V2 sweep planner |
| Rust ledger + key rotation + TN3 removal + E2E | `cargo test -p fd-pl` | `Bitvm2AttestV2` direct PQ path, `OperatorRotateKeys`, TN3 Shamir/FROST refusal, full local E2E peg-in/peg-out |
| Rust operator single-use address checks | `cargo test -p fpl-operator` | Single-use fronting/payout/peg-out address enforcement |
| Python intake service | `python3 -m unittest discover -s falcon-pl-rs/tools/fpl-bridge/intake -p 'test_*.py'` | Deposit address reuse rejection, intake state machine |
| Wallet site | `npm run typecheck && npm run lint && npm test && npm run build` | BTC4 waiting-for-signature prompt, status helpers, production bundle |

---

## 5. Rollout Plan (Every Live Step Requires Scott's Explicit OK)

Nothing in this plan touches live servers, nodes, or production. When Scott is ready to roll out:
1. **Merge Falcon-PL PR #97** (wallet PR #226 is already merged).
2. **Version bump and release.**
3. **Choose and commit the activation height** in `TESTNET_2300_BTC_PQ_ATTEST_FROM_HEIGHT`. The public testnet ignores `FPL_BTC_PQ_ATTEST_FROM_HEIGHT`; only devnets honor that environment variable.
4. **Roll out Falcon nodes** to all validators before the activation height.
5. **Update `fpl-operatord`, `falcon-pl-ctl`, `falcon-pl-bitvm2-attest`, the attest hook and `fpl-bridge-intake` on `falcon1`** before the activation height.
6. **Deploy wallet site** to production (`falcon-fpl.com`) with the BTC4 pending-signature prompt.
7. **Run a live Testnet4 peg-in + PQ direct-check peg-out test** and verify end-to-end before announcing.
8. **Future BIP-360 activation (when Bitcoin activates BIP-360):** Flip `Bip360ActivationPolicy::activated = true` at the Bitcoin activation height, route new peg-ins to `V2Bip360P2mr`, and run the V1->V2 sweep planner to migrate remaining V1 UTXOs.

---

## 6. Review follow-up (30 Dec 2026)

- STARK wrapper removed; `sha256-direct-v1` is the sole post-quantum Falcon-side attestation path (still gated by `btc_pq_attest_from_height`).
- Operator single-use registry wired into `fpl-operatord`: fronting payouts use the configured payout address only while unused, otherwise a fresh wallet address (`getnewaddress`); fronting and change outputs are recorded; repeated user peg-out destinations are logged as advisory only.
- Operator key-rotation grace window wired into live ledger paths via `accepts_btc_key`: operator top-up may name the previous key during grace, peg-in accepts graphs bound under the previous key during grace, and slash / payout credit find the operator by its previous key during grace.

## 7. Operator tooling and PQ-only cutoff (30 Dec 2026)

- Node status reports `btc_pq_attest.from_height`. The read-only RPC `btc_pq_claim_req` (`falcon-pl-ctl btc-pq-claim --note-id N`) returns the claim leaf and SHA-256 inclusion path only from activation.
- `fpl-operator-attest.sh`, `falcon-pl-bitvm2-attest direct` and the legacy sidecar `pl-bitvm2-operator.py` build `sha256-direct-v1` attestations from that height and use Groth16 only below it. A failure in the direct path never falls back to Groth16. After activation the operator daemon no longer requires Groth16 proving or verification keys to front or attest payouts.
- End-to-end test runs deposit, mint, fBTC transfer, burn, operator fronting, the operator hook, direct attestation and finalization, and checks that Groth16 is rejected after activation.
- Remaining steps are the rollout steps in section 5, all requiring Scott's OK.
