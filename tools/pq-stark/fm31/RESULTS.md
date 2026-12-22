# FM-31: Brain Size Run + Keccak Final Layer & Complete Solidity Verifier Results

Date: 2026-12-22 (Europe/London, GMT / UTC+0)
Branch: `pq/fm31-plonky3-chain`
Status: **Cryptographically complete local Solidity verifier** (all 6 AIR OOD tables against compile-time codehash-pinned SSTORE2 DAGs, LogUp terminal balance, 15-call Keccak Fiat-Shamir transcript, PoW grinding, all 4 input Merkle batches, full 6-round FRI folding, `final_poly`, and all 6 commit-round Merkle roots verified on-chain; **27/27 Forge tests passing**; **5/5 real Osaka txs passing on local Anvil**). Local only — not deployed to any public network; external audit still recommended before any mainnet deploy.

## Step 1 — Brain Final-Layer Size Run (Poseidon2 Wrap on Real 12-Header 2x6 Root Proof, h353131–h353142)

All runs verified against host anchors (nominal Johnson bound `bits = Q * lb / 2 + pow`).
Brain pause window: `18:46:07–18:54:53 GMT` (8 min 46 s), verified restored (`brain-research-ai.service=active`, `brain-research-shadow.service=inactive`, all 3 research timers `active`, `gpt-oss:120b` + `qwen4:office` resident at `context_length=65536` / `keep_alive=-1`, gate `holds=[]`, `falcon-pl-node` untouched `MainPID=2006257`).

| Setting (`lb:Q:pow:mla:lfp`) | Nominal Johnson | Setup | Prove | Proof Size | Peak RSS | Verify |
|---|---:|---:|---:|---:|---:|---|
| `6:21:20:2:0` (64x) | 83.0 bits | 3.08 s | 10.30 s | 302,419 B | 9,116 MB | OK |
| `7:18:20:2:0` (128x) | 83.0 bits | 5.86 s | 20.06 s | 268,482 B | 16,635 MB | OK |
| `8:16:20:2:0` (256x) | 84.0 bits | 11.48 s | 39.62 s | 258,211 B | 31,626 MB | OK |
| `8:15:20:2:0` (256x) | 80.0 bits | 11.43 s | 39.54 s | 248,403 B | 31,641 MB | OK |
| `8:14:24:3:0` (256x) | 80.0 bits | 11.46 s | 39.77 s | 234,562 B | 31,672 MB | OK |
| `8:15:20:3:0` (256x) | 80.0 bits | 11.42 s | 39.28 s | 230,688 B | 31,620 MB | OK |

Note: `8:14:24:3:2` (`lfp=2`) panicked with `InputHeightTooSmall { log_input_height: 8, log_final_height: 10 }` because the 1-row `Statement` table (`log_deg=0`) has blow-up height `0 + 8 = 8 < 10`.

## Step 2 — Keccak Final Layer & Complete Solidity Verifier (Real 12-Header h353131–h353142 Root Proof)

### Prover Measurements

| Config | Host | Setup | Prove | Postcard `BatchProof` | Flat Solidity Proof | Peak RSS | Verify & Anchor Checks |
|---|---|---:|---:|---:|---:|---:|---|
| `lb=5, Q=22, pow=25, mla=3, lfp=0` | Box | 1.05–1.49 s | 3.42–4.90 s | 285,612–286,476 B | 286,700 B | 4,910–4,970 MB | OK; T1–T4 + 3 wrong anchors REJECTED |
| `lb=8, Q=15, pow=20, mla=3, lfp=0` | Brain | 2.85 s | 12.01 s | 228,400 B | 228,540 B | 31,511 MB | OK; 3 wrong anchors REJECTED |

Brain pause window for `lb=8` Keccak run: `19:45:48–19:49:38 GMT` (3 min 50 s), verified restored.

### Security Bits (Conjectured vs Provable)

Field: KoalaBear $p = 2^{31} - 2^{24} + 1$, quintic extension $|EF| = p^5 approx 2^{154.9}$, max trace degree $n = 2^{16}$, Keccak-256 commitments (128-bit collision resistance).

| Config | Conjectured (Capacity Bound, $\text{lb}\cdot Q + \text{pow}$, hash-capped) | Provable (Johnson / BCIKS20 List-Decoding, $\frac{\text{lb}}{2}\cdot Q + \text{pow}$) | Conservative Unique-Decoding Bound |
|---|---:|---:|---:|
| `lb=8, Q=15, pow=20` (recommended) | **128 bits** (FRI capacity $8\times 15 + 20 = 140$ bits, capped by Keccak-256 128-bit collision; AIR/DEEP $\approx 135$ bits) | **80.0 bits nominal** ($4\times 15 + 20 = 80.0$; **~76–79 bits** after BCIKS20 proximity-gap / folding-round $\log$ loss) | **~34.9 bits** ($15\times 0.994 + 20$) |
| `lb=5, Q=22, pow=25` | **128 bits** (FRI capacity $5\times 22 + 25 = 135$ bits, capped by Keccak-256 128-bit collision) | **80.0 bits nominal** ($2.5\times 22 + 25 = 80.0$; **~75–79 bits** after BCIKS20 $\log$ loss) | **~46.0 bits** ($22\times 0.955 + 25$) |

### Contract Sizes & Deployment Gas on Local Anvil (`--hardfork osaka`)

All 6 contracts are well under the 24,576-byte Spurious Dragon runtime code limit. The 6 AIR constraint DAGs (36,724 B total) are stored in 3 SSTORE2 data contracts whose exact `extcodehash` values are compile-time constants verified in `AirConstraintVerifier`'s constructor and pinned as `immutable` — callers can never supply or swap constraint data.

| Contract | Deployed Runtime Size | Limit (<= 24,576 B) | Deploy Gas |
|---|---:|---|---:|
| `DagBlob0124` (AIR tables 0, 1, 2, 4) | 8,487 B | PASS (16,089 B margin) | 1,905,319 |
| `DagBlob3` (AIR table 3) | 15,321 B | PASS (9,255 B margin) | 3,416,400 |
| `DagBlob5` (AIR table 5) | 12,919 B | PASS (11,657 B margin) | 2,877,299 |
| `AirConstraintVerifier` | 8,061 B | PASS (16,515 B margin) | 1,806,794 |
| `FriVerifier` | 16,685 B | PASS (7,891 B margin) | 3,659,259 |
| `FalconChainSessionVerifier` | 12,825 B | PASS (11,751 B margin) | 3,036,723 |
| **Total Deployment (all 6 contracts)** | **Max 16,685 B** | **ALL PASS** | **16,701,794** |

### Complete End-to-End Verification Gas on Local Anvil (`--hardfork osaka`, EIP-7825 Cap = 16,777,216 gas/tx, Tx Size Cap = 131,072 B)

#### `lb=8, Q=15, pow=20, mla=3` (228,540 B proof) — **5 Real Osaka Transactions (Fewest Passing)**

Why 2 transactions do not fit: full end-to-end cryptographic verification uses **63,255,073 gas** total (= 3.77× the 16,777,216 per-tx Osaka cap), so at least 4 transactions are mathematically required under Osaka; 4-tx packing (`start+b2`) reached 17,310,657 gas (103.2% of cap), making **5 transactions** the fewest real Osaka transactions that pass cleanly.

| Tx | Call | Calldata | Gas Used | Osaka Gas (<=16.77M) | Osaka Size (<=128 KB) |
|---|---|---:|---:|---|---|
| TX 1 | `startSession(mask=0x02)` (hdr+OOD+15-call transcript+PoW+sumAtZ+quot batch) | 72,228 B | 15,020,945 | PASS (89.5%) | PASS (55.1%) |
| TX 2 | `verifyAirConstraints(mask=0x00)` (all 6 AIR tables vs pinned DAGs) | 65,988 B | 12,236,520 | PASS (72.9%) | PASS (50.3%) |
| TX 3 | `continueSession(mask=0x05)` (main + preprocessed vs pinned PRE_ROOT + ro) | 65,604 B | 12,534,974 | PASS (74.7%) | PASS (50.1%) |
| TX 4 | `continueSession(mask=0x08)` (permutation batch + ro) | 65,412 B | 12,681,858 | PASS (75.6%) | PASS (49.9%) |
| TX 5 | `finalizeSession(mask=0x00)` (6-round FRI folding + final_poly + 6 commit Merkle roots) | 47,556 B | 10,780,776 | PASS (64.3%) | PASS (36.3%) |
| **Total** | **5 real Osaka txs (1-slot hash-chained session state)** | **316,788 B** | **63,255,073** | **Max 15,020,945 (89.5%)** | **Max 72,228 B (55.1%)** |

Note on `lb=5, Q=22, pow=25` (286,700 B proof): passes full Forge verification (both `FalconChainSessionVerifier` and single-tx `KeccakBatchStarkVerifier`), but on Osaka `batch 3` (`perm`, 85 KB, 22 queries × 660 cols) alone uses 17,590,395 gas (104.8% of the 16.77M per-tx cap), so **`lb=8` is the Osaka-compliant configuration**.

### Cryptographic Scope & Test Verification (27/27 Forge Tests Passing)

- **Verified end-to-end on-chain in Solidity (zero incomplete verifiers remaining in `src/`):**
  - Proof header shape, `degree_bits == [9, 9, 16, 15, 12, 0]`, canonical `< P` field checks, canonical-zero unused PoW witnesses.
  - Global LogUp lookup terminal balance `sum(lookup_terminals[0..5]) == 0` in `EF5`.
  - Complete 15-call Plonky3 Keccak-256 Fiat-Shamir transcript (`CALL[0..14]`) with exact `p3-challenger` rejection sampling, binding immutable `PREPROCESSED_ROOT`, all 131 `publicAnchors`, commitments, lookup terminals, 55,420 B OOD openings, FRI commit roots, `final_poly`, and `query_pow_witness`.
  - `POW_BITS` grinding check and deterministic query-index sampling.
  - Complete 6-table AIR OOD constraint evaluation at `zeta` (`Const`, `Public`, `Alu`, `Poseidon2`, `Recompose`, `Statement`) against compile-time `extcodehash`-pinned immutable SSTORE2 DAG contracts (`DagBlob0124`, `DagBlob3`, `DagBlob5`).
  - All 4 input-batch pruned Keccak Merkle multiproofs (`main`, `quotient`, `preprocessed` vs immutable `PREPROCESSED_ROOT`, `permutation`) with exact `rem_sibs == 0` and exact reduced-opening (`ro`) accumulation.
  - Full 6-round FRI commit-phase folding (`log_arities = [1, 3, 3, 3, 3, 3]`), `final_poly` equality on every query, and all 6 commit-round pruned Keccak Merkle root checks with duplicate-query consistency.
  - Hash-chained `ContinuationState` binding `sessionId`, `submitter`, `verifiedMask` (`0x1f` required), `headerHash`, `anchorsHash`, all roots, challenges, `sumAtZ`, and `ro` across transactions (prevents skipping, reordering, state tampering, cross-proof mixing, sender griefing, and replay).
- **Head-to-head Forgery Tests (accepted by `fff83ed`, rejected by new verifier):**
  - `testForgeryCommitSibValAcceptedByFff83edRejectedByNew`: flipping one canonical FRI sibling value in `commitPhaseData` (round 0, query 0) on the real `POW_BITS=20` `lb=8` proof is **ACCEPTED** by frozen `fff83ed` (`LegacySessionVerifierFff83ed`) and **REJECTED** by new `FalconChainSessionVerifier` (`FriFinalPolyMismatch(0)`).
  - `testForgeryCommitSibHashAcceptedByFff83edRejectedByNew`: flipping one byte of a commit-round Merkle sibling hash in `commitPhaseData` (round 0) is **ACCEPTED** by frozen `fff83ed` and **REJECTED** by new `FalconChainSessionVerifier` (`CommitMerkleRootMismatch(0)`).
- **Python Reference Helpers (`sol/ref/`):** `keccak_ref.py`, `koalabear.py`, `constraints_ref.py` (18/18 AIR tables passed across `NH=2`, `12h lb=5`, `12h lb=8`), `fri_ref.py` (all 22/22, 22/22, 15/15 FRI queries + 6/6 commit Merkle roots + `final_poly` passed), `gen_dag_blobs.py`, `measure_anvil_osaka.py`.
