# FM-31: Brain Size Run + Keccak Final Layer & Solidity Verifier Results

Date: 2026-12-22 (Europe/London, GMT / UTC+0)
Branch: `pq/fm31-plonky3-chain`

## Step 1 — Brain Final-Layer Size Run (Poseidon2 Wrap on Real 12-Header 2x6 Root Proof, h353131–h353142)

All runs verified against host anchors (`bits = Q * lb / 2 + pow`).
Brain pause window: `18:46:07–18:54:53 GMT` (8 min 46 s), verified restored (`brain-research-ai.service=active`, `brain-research-shadow.service=inactive`, all 3 research timers `active`, `gpt-oss:120b` + `qwen4:office` resident at `context_length=65536` / `keep_alive=-1`, gate `holds=[]`, `falcon-pl-node` untouched `MainPID=2006257`).

| Setting (`lb:Q:pow:mla:lfp`) | Security | Setup | Prove | Proof Size | Peak RSS | Verify |
|---|---:|---:|---:|---:|---:|---|
| `6:21:20:2:0` (64x) | 83.0 bits | 3.08 s | 10.30 s | 302,419 B | 9,116 MB | OK |
| `7:18:20:2:0` (128x) | 83.0 bits | 5.86 s | 20.06 s | 268,482 B | 16,635 MB | OK |
| `8:16:20:2:0` (256x) | 84.0 bits | 11.48 s | 39.62 s | 258,211 B | 31,626 MB | OK |
| `8:15:20:2:0` (256x) | 80.0 bits | 11.43 s | 39.54 s | 248,403 B | 31,641 MB | OK |
| `8:14:24:3:0` (256x) | 80.0 bits | 11.46 s | 39.77 s | 234,562 B | 31,672 MB | OK |
| `8:15:20:3:0` (256x) | 80.0 bits | 11.42 s | 39.28 s | 230,688 B | 31,620 MB | OK |

Note: `8:14:24:3:2` (`lfp=2`) panicked with `InputHeightTooSmall { log_input_height: 8, log_final_height: 10 }` because the 1-row `Statement` table (`log_deg=0`) has blow-up height `0 + 8 = 8 < 10`.

## Step 2 — Keccak Final Layer & Solidity Verifier (Real 12-Header h353131–h353142 Root Proof)

### Prover Measurements (80.0 bits)

| Config | Host | Setup | Prove | Postcard `BatchProof` | Flat Solidity Proof | Peak RSS | Verify & Anchor Checks |
|---|---|---:|---:|---:|---:|---:|---|
| `lb=5, Q=22, pow=25, mla=3, lfp=0` | Box | 1.05–1.49 s | 3.42–4.90 s | 285,612–286,476 B | 286,700 B | 4,910–4,970 MB | OK; T1–T4 + 3 wrong anchors REJECTED |
| `lb=8, Q=15, pow=20, mla=3, lfp=0` | Brain | 2.85 s | 12.01 s | 228,400 B | 228,540 B | 31,511 MB | OK; 3 wrong anchors REJECTED |

Brain pause window for `lb=8` Keccak run: `19:45:48–19:49:38 GMT` (3 min 50 s), verified restored (all 5 research units match before-state, `gpt-oss:120b` + `qwen4:office` resident at `context_length=65536` / `keep_alive=-1`, gate `holds=[]`, `falcon-pl-node` untouched `MainPID=2006257`).

### Solidity Verifier Gas on Local Anvil (`--hardfork osaka`, EIP-7825 Cap = 16,777,216 gas/tx, Tx Size Cap = 128 KB)

Zero-SSTORE-staging calldata session verifier (`FalconChainSessionVerifier.sol`). Every transaction verifies straight from calldata and binds to the TX 1 session (`submitter`, `PREPROCESSED_ROOT`, `publicAnchors`, Merkle roots, `out12` query seed, `verifiedMask`).

#### `lb=8, Q=15, pow=20, mla=3` (228,540 B proof) — Recommended
| Tx | Call | Calldata | Gas Used | EIP-7825 (<=16.77M) | Size (<=128 KB) |
|---|---|---:|---:|---|---|
| TX 1 | `startSession` (hdr+OOD+15-call transcript+PoW) | 60,196 B | 4,622,485 | PASS (27.6%) | PASS |
| TX 2 | `verifyMainBatch` (batch 0) | 33,892 B | 3,029,812 | PASS (18.1%) | PASS |
| TX 3 | `verifyQuotAndPreBatches` (batches 1+2 vs pinned PRE_ROOT) | 37,892 B | 3,706,585 | PASS (22.1%) | PASS |
| TX 4 | `verifyPermBatch` (batch 3) | 59,620 B | 5,235,800 | PASS (31.2%) | PASS |
| TX 5 | `finalizeSession` (commit phase) | 41,764 B | 1,990,680 | PASS (11.9%) | PASS |
| **Total** | **5 txs (zero proof SSTORE)** | **233,364 B** | **18,585,362** | **Max 5,235,800** | **Max 60,196 B** |

#### `lb=5, Q=22, pow=25, mla=3` (286,700 B proof)
| Tx | Call | Calldata | Gas Used | EIP-7825 (<=16.77M) | Size (<=128 KB) |
|---|---|---:|---:|---|---|
| TX 1 | `startSession` | 60,196 B | 4,622,377 | PASS (27.6%) | PASS |
| TX 2 | `verifyMainBatch` | 47,332 B | 4,292,620 | PASS (25.6%) | PASS |
| TX 3 | `verifyQuotAndPreBatches` | 50,916 B | 5,239,436 | PASS (31.2%) | PASS |
| TX 4 | `verifyPermBatch` | 85,092 B | 7,097,731 | PASS (42.3%) | PASS |
| TX 5 | `finalizeSession` | 47,972 B | 2,585,846 | PASS (15.4%) | PASS |
| **Total** | **5 txs (zero proof SSTORE)** | **291,508 B** | **23,838,010** | **Max 7,097,731** | **Max 85,092 B** |

### Cryptographic Scope (Honest Status)
- **Verified bit-for-bit on-chain in Solidity (23/23 Forge tests passing, including tamper/anchor/truncation/extension/skip/sender-replay rejections):**
  - Proof header shape, canonical `< P` field checks, canonical-zero unused PoW witnesses.
  - Global LogUp lookup terminal sum `sum(lookup_terminals[0..5]) == 0` in `EF`.
  - Complete 15-call Plonky3 Keccak-256 Fiat-Shamir transcript (`CALL[0..14]`) binding immutable `PREPROCESSED_ROOT`, all 131 `publicAnchors`, commitments, lookup terminals, 55,420 B OOD openings, FRI commit roots, `final_poly`, and `query_pow_witness`.
  - `POW_BITS` grinding check and deterministic query-index sampling.
  - All 4 pruned Keccak Merkle multiproofs (`main`, `quotient`, `preprocessed` against pinned immutable `PREPROCESSED_ROOT`, `permutation`) with exact `rem_sibs == 0`.
  - Commit-phase shape, canonical field elements, exact pruned sibling counts, and exact byte lengths.
- **Remaining for full end-to-end cryptographic closure (not yet in Solidity):**
  - FRI commit-phase folding arithmetic & 6 commit-round Merkle root checks against `final_poly`.
  - 6-table AIR OOD constraint evaluator at `zeta` (`Const`, `Public`, `Alu`, `Poseidon2`, `Recompose`, `Statement`).
