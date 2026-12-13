# Post-quantum STARK verifier for Falcon ETH headers

Status: **design and milestone 1 (M1)**, 13 Dec 2026. Local anvil only. **Not audited. Not for production.** Today's bridges stay on V3 (Groth16) until this work is complete and has been audited.

Goal: replace the four Groth16/BN254 header proofs (1,609,061 gas per header today) with **one** STARK per header, verified on Ethereum by **our own** contract with no Groth16 wrap. The statement is: at least 4 of the 6 committee members signed the v2 header statement with Falcon-512.

## 1. Targets

| Target | Value | Why |
|---|---|---|
| Security | at least 100 bits **conjectured**, with the provable level stated next to it (section 4) | PQ bridge; hash-based only |
| Verify gas, one transaction | below the 2^24 (16,777,216) per-tx cap; aim for at most 2× today's 1,609,061 | one-transaction header submit |
| Calldata | at most ~100 KB | The 128 KB tx-size limit in common clients (geth txpool) plus the EIP-7623 floor (section 5) |
| Prove time | **a few minutes or less** on the brain's CPU (32 threads) | RISC Zero took 1,281.6 s per header (pass 2) |
| Prover memory | at most 16 GB | RISC Zero peaked at ~9.6 GB; leaves headroom for other work on the brain |
| GPU | optional speed-up, never required | the brain's GPU is AMD (gfx1151); see section 7 |

## 2. Proof system choice

| Option | Fits one tx? | Prover | Verdict |
|---|---|---|---|
| Verify RISC Zero's succinct receipt directly | No. The seal is 222,668 B (measured), above the 128 KB tx-size limit. The receipt uses BabyBear with a degree-4 extension and Poseidon2 Merkle hashing, which is expensive on the EVM. | 1,281.6 s, ~9.6 GB (measured, pass 2) | rejected |
| Small-field STARK (Plonky3 / Stwo), Keccak commitments | likely, but every field operation in the verifier is a degree-4 extension operation (~16 mulmods) | fast on CPU (32-bit fields) | **fallback**, if M3 misses the prove-time target |
| **Custom AIR over the Stark252 field (p = 2^251 + 17·2^192 + 1) with Keccak-256 Merkle and FRI** | yes (M1 measurements below) | 256-bit field arithmetic: slower per operation than small fields, but each operation is a single EVM `mulmod`, with no extension field and no hash change | **chosen** |

Why Stark252 and Keccak:
- Field elements fit one EVM word, and `mulmod` / `addmod` are native.
- The field has a 2-adicity of 192, so any FFT size we need is available.
- At 251 bits it is large enough that FRI needs no extension field.
- Keccak-256 is the cheapest hash on the EVM (opcode `KECCAK256`). It is also the hash inside Falcon's SHAKE256, so one Keccak-f AIR component serves both jobs.
- This is the same field and hash family as StarkWare's Stone/StarkEx verifiers. That track record helps the audit.

The statement (the M3 AIR) is roughly:
- 4 × Falcon-512 verify:
  - SHAKE256 hash-to-point, about 12 Keccak-f permutations per signature;
  - the s2·h multiply mod q = 12289 by NTT;
  - the norm bound;
  - signature decoding.
- Plus the committee commitment and the 4-of-6 distinct-signer check.
- Public inputs: the statement hash, the committee root, and the next committee root.

## 3. Hash function

- **Keccak-256** is used for Merkle nodes, leaves (8 field elements per leaf, one per FRI coset) and the Fiat-Shamir transcript.
- Challenges are drawn by masking to 251 bits. This is uniform over [0, 2^251), which is a subset of the field.
- Merkle nodes are full 32 bytes in M1. Truncating nodes to 160 bits (as StarkEx did) would save about 35% of path calldata but caps collision security at about 80 bits, so it is **not** used.

## 4. Security level, stated honestly

M1 parameters: blowup 16 (rate ρ = 1/16), fold factor 8, **20 queries**, and **20 bits of proof-of-work grinding**.

- **Conjectured:** about Q·log2(1/ρ) + grinding = 20·4 + 20 = **100 bits**. This uses the ethSTARK-style "up to capacity" conjecture.
  - Recent work (2025) showed that the strongest form of that conjecture fails for some Reed–Solomon parameters. We therefore treat 100 conjectured bits as a floor, not a selling point.
- **Provable** (Johnson-bound regime): about Q·log2(1/ρ)/2 + grinding = 40 + 20 = **~60 bits** with these parameters.
  - A provable-100 profile needs about 40 queries at blowup 16, which roughly doubles the query part of gas and calldata.
  - We will measure that profile and let Scott choose. The default proposal for the audit is the provable-leaning profile if it fits the budget.
- **Hash:** Keccak-256 gives 128-bit collision resistance classically and about 85 bits against quantum collision search (BHT). The 251-bit field adds negligible soundness error.

## 5. Calldata and gas budget (EIP-7623, tx cap)

- Under EIP-7623 a tx pays max(standard, floor):
  - standard = 21,000 + 4 gas per calldata token + execution;
  - floor = 21,000 + 10 gas per token;
  - tokens = zero bytes + 4 × non-zero bytes.
- Proof bytes are almost all non-zero, so the floor binds only if execution gas < 6 × tokens. In every M1 run, execution was well above that, so we paid the standard rate (measured below).
- Budget:
  - ~100 KB of calldata is ~1.6M gas at the standard rate. The floor (~4M) does not bind while execution exceeds 6 × tokens.
  - Execution must stay below ~14M gas.
  - The tx-size limit (128 KB) is the harder constraint, more than gas.

## 6. M1: FRI + Merkle verifier, built and measured

Files are under `tools/pq-stark/`:
- `prover/fri_prove.py`: reference FRI prover, pure Python.
- `fri/src/FriVerifier.sol`: generated from `fri/FriVerifier.tmpl.sol` by `fri/gen.py`.
- `fri/test/FriVerifier.t.sol`: tests.
- `fri/script/SendFri.s.sol`: anvil transaction.
- `fri/proofs/`: a 2^16 honest proof and a cheating proof.

What the verifier checks:
- the Fiat-Shamir transcript (roots → betas → final polynomial → proof-of-work nonce → query indices);
- Keccak Merkle openings for every layer;
- the 8-to-1 fold at each layer, including the link to the next layer's opened value;
- the final polynomial at the last point.

All security parameters are fixed at deployment (immutables), so the prover cannot weaken them.

**Tests:** 7 of 7 passed at 2^16, 2^18 and 2^20.
- The honest proof verifies.
- These are all rejected:
  - a tampered opened value (`merkle`);
  - a tampered path node (`merkle`);
  - a tampered root;
  - a tampered final coefficient;
  - a wrong proof-of-work nonce;
  - **a polynomial 4× over the degree bound, committed honestly** (`final`). This is the real soundness test.

**Measured** on the brain: local anvil (`--hardfork prague`), solc 0.8.25 via-IR, Merkle path and fold in inline assembly.

| Domain N0 (degree bound D) | FRI layers | Proof bytes | Calldata bytes | anvil tx gasUsed | In-EVM verify gas (forge) | EIP-7623 floor | Python prover |
|---|---|---|---|---|---|---|---|
| 2^16 (D = 4,096) | 2 | 27,080 | 27,364 | **1,442,155** | 1,053,501 | 1,102,960 | 9.0 s, 22 MB |
| 2^18 (D = 16,384) | 3 | 39,528 | 39,812 | **1,820,019** | 1,263,134 | 1,598,420 | 5.7 s, 50 MB |
| 2^20 (D = 65,536) | 4 | 53,128 | 53,412 | **2,298,424** | 1,557,336 | 2,140,740 | 21.6 s, 159 MB |

- All runs used 20 queries and 20-bit grinding. Prover time includes the grinding search, which varies run to run. The Python prover is a reference implementation, not optimised.
- The first plain-Solidity version cost 4,046,634 gas at 2^20. Moving Merkle and fold into assembly brought it to 2,298,424.
- **Not yet built (M2):** the trace and composition commitments, the out-of-domain (DEEP) check, and constraint evaluation.
  - Each extra commitment adds one Merkle opening per query, of about the same size as an FRI layer opening.
  - **Estimated** full-STARK total, labelled as an estimate:
    - about 4–7M gas;
    - about 80–110 KB of calldata.
  - That is under the tx cap and inside the tx-size limit, but about 2.5–4× today's 1.61M.
  - Levers to get closer to 1.61M: a higher blowup with fewer queries; batching columns into one leaf; and Merkle cap / shared-path tricks.

## 7. Prover cost and the GPU trial

**Targets:** a few minutes or less on CPU, and at most 16 GB.

The heavy kernels of any STARK prover are the low-degree extension (NTT) and Merkle hashing. Both were measured on the brain in the same C++/HIP file (`tools/pq-stark/gpu/gpu_trial.hip`): Stark252 Montgomery NTT and Keccak-256 Merkle, CPU (OpenMP, 32 threads) versus the GPU (Radeon 8060S, gfx1151, ROCm 7.2.4 HIP). GPU and CPU outputs matched byte-for-byte at every size, and Keccak was checked against a known answer.

| Size | CPU NTT | GPU NTT | CPU Merkle | GPU Merkle | Upload / download |
|---|---|---|---|---|---|
| 2^20 | 0.044 s | 0.009 s (4.7×) | 0.024 s | 0.001 s (26.6×) | 0.007 / 0.009 s |
| 2^22 | 0.151 s | 0.088 s (1.7×) | 0.046 s | 0.004 s (11.9×) | 0.020 / 0.032 s |
| 2^24 | 0.555 s | 0.567 s (1.0×) | 0.203 s | 0.008 s (24.4×) | 0.071 / 0.083 s |

- The NTT is a naive radix-2 kernel with one launch per stage and no shared-memory tiling, so it is memory-bound at large sizes. An optimised kernel would do better; not measured.
- **Estimate for M3 (not measured):**
  - The Falcon AIR is expected at 2^16–2^18 rows × ~100–300 columns, with an LDE domain of 2^20–2^22 per column.
  - From the CPU numbers above, the NTT plus Merkle work is about 0.2 s per column at 2^22, so roughly 20–60 s per header on CPU.
  - Constraint evaluation and the composition polynomial come on top.
  - That puts a few minutes per header on CPU within reach, with memory in the low GB.
  - The GPU would mainly cut Merkle time (12–27× measured) and smaller NTTs.

GPU backend survey (checked 13 Dec 2026):

| Prover / library | GPU backends | AMD |
|---|---|---|
| RISC Zero | CUDA, Metal | none official (a third-party fork has an AMD branch; not tried) |
| SP1 | CUDA | no |
| Stwo | CPU SIMD; GPU via ICICLE-Stwo or Nethermind stwo-gpu, both CUDA | no |
| Plonky3 | CPU SIMD; ICICLE `air-icicle` (CUDA) | no |
| ICICLE | CUDA, Metal, and a listed Vulkan backend (backend binaries are distributed separately) | Vulkan in principle; not tried |
| Our own HIP kernels (this PR) | ROCm/HIP | **ran on gfx1151** |

The trial used the existing ROCm install. It did not change Ollama or its config, and ran for seconds only.

## 8. One transaction or several?

The design target is **one transaction**. If the full STARK lands above ~100 KB or ~14M gas, the fallback is StarkEx-style splitting:
- Merkle and FRI-layer "facts" are registered in earlier transactions (each stores `keccak(fact)`).
- The header transaction then checks the remaining queries against those stored facts.

That costs extra storage writes and a multi-block submit, so it is a fallback only.

## 9. Milestones and effort (honest estimates, one engineer)

1. **M1: FRI + Merkle verifier** (this PR). Done: tamper tests and anvil gas measured.
2. **M2: STARK core.** Done (see section 11; the toy AIR is proven end to end, and gas, calldata and prove time are measured).
   - Trace and composition commitments, DEEP/out-of-domain check, and a constraint-evaluation interface.
   - A toy AIR (Fibonacci, then a range check).
   - A Rust prover replacing the Python reference, CPU-parallel.
   - Measured end-to-end gas and calldata on anvil.
   - **1.5–2.5 weeks.**
3. **M3: Falcon AIR (4-of-6 Falcon-512).** The Keccak-f permutation AIR (the largest piece), the mod-q NTT multiply, the norm bound, decoding, and the committee and signer checks. Measure prove time and RAM against the targets; switch to the small-field fallback (section 2) if they are missed. **3–5 weeks.**
4. **M4: Bridge integration.** `FalconQcBridgeV4.submitHeaderWithStark`, the relayer fee and claim batching (roadmap 8.4), parameter selection (conjectured versus provable profile), and fuzz and differential tests against the Rust verifier. **1–2 weeks.**
5. **M5: External audit and fixes.** **3–6 weeks calendar**, plus fix time.

Total: about **2–3 months** of engineering before the audit starts.

## 10. Audit scope (M5)

- **AIR soundness:**
  - every Falcon-512 verify rule (hash-to-point, decoding, the mod-q arithmetic, the norm bound);
  - distinct signers;
  - binding to the committee root;
  - no under-constrained columns.
- **Verifier contract:**
  - the transcript (everything bound into Fiat-Shamir, in order);
  - the query index derivation;
  - Merkle/FRI index arithmetic;
  - the final polynomial degree;
  - the deployment parameters;
  - calldata parsing and length checks;
  - gas griefing.
- **Parameters:** query count, blowup, grinding, and the field and hash choices. The conjectured and provable bit levels are to be confirmed independently.
- **Prover/verifier agreement:** differential tests and fuzzing.
- **Bridge integration:** header chaining, committee rotation, and the relayer fee.


## 11. M2: full STARK core, measured (13 Dec 2026)

Built on top of M1, in `tools/pq-stark/m2`:

- **Rust prover** (`m2/prover`): our own Stark252 Montgomery field, NTT and LDE, Keccak Merkle, composition polynomial, DEEP/OOD and FRI, parallelised with rayon. Self-checks:
  - the composition polynomial must have degree < T;
  - the final FRI polynomial must fit its length.
- **Solidity verifier** (`m2/stark/src/StarkVerifier.sol`), checking in order:
  - trace commitment;
  - transcript challenges;
  - the AIR at the out-of-domain point z (transition constraints with the vanishing-polynomial quotient, plus boundary constraints);
  - the DEEP composition at each query's 8 coset points, with one batched inversion per query;
  - FRI from layer 1 onwards;
  - proof-of-work;
  - the final polynomial.
- **Toy AIR:** 2 columns, T rows, a degree-2 transition (a' = b; b' = a·b + a + b), and boundary values a0, b0 and bLast.

**Tests:** 9 of 9 pass with fixtures at T = 2^10, and again at T = 2^16 (Q = 40).
- The honest proof verifies.
- Each of these is rejected:
  - a wrong public output;
  - a tampered OOD value;
  - a tampered trace, composition or FRI value;
  - a tampered path node;
  - a bad proof-of-work nonce;
  - **a trace that breaks the AIR** (one cell changed, committed honestly, OOD value forged to pass the OOD check). FRI rejects it at `final`.

**Measured on anvil** (`--hardfork prague`, real transactions). Blowup 16, fold 8, 20-bit grinding. The prover ran on the brain's CPU with 32 threads.

| Trace rows T | Profile | Queries | Proof bytes | Calldata bytes | tx gasUsed | EIP-7623 floor | Prove time | Prover peak RAM |
|---|---|---|---|---|---|---|---|---|
| 2^12 | provable ~100 | 40 | 89,448 | 89,892 | **6,326,400** | 3,588,000 | 0.24 s | 45 MB |
| 2^12 | conjectured ~100 | 20 | 45,928 | 46,372 | **3,197,402** | 1,853,920 | 0.21 s | 44 MB |
| 2^16 | provable ~100 | 40 | 148,136 | 148,580 | **7,805,448** | 5,924,180 | 0.62 s | 688 MB |
| 2^16 | conjectured ~100 | 20 | 74,536 | 74,980 | **3,924,065** | 2,992,360 | 0.62 s | 687 MB |
| 2^20 | provable ~100 | 40 | 196,040 | 196,484 | **9,768,210** | 7,834,640 | 5.85 s | 10.5 GB |
| 2^20 | conjectured ~100 | 20 | 98,760 | 99,204 | **4,908,775** | 3,959,700 | 5.90 s | 10.4 GB |

- Prove time includes the grinding search, which took about 0.2 s.
- The prover is unoptimised for memory: it keeps several full copies of the LDE domain. The 10.5 GB at 2^20 is that, not an inherent cost.
- In-EVM verify gas (forge, excluding calldata and base cost): 4,085,366 at T = 2^10 (Q = 40), and 5,780,126 at T = 2^16 (Q = 40).

**What this means:**

1. **Gas** fits the 2^24 per-transaction cap in every case, but even the toy circuit is 2.0–6.1× today's 1,609,061. The EIP-7623 floor never applied.
2. **Calldata is the binding constraint.** The provable-100 profile (40 queries) passes 128 KB at T = 2^16, with only 2 columns. The Falcon AIR will have many more columns, and the verifier needs every column's value at every query point.
   - So **provable-100 in one transaction is not realistic** for the real statement.
   - The conjectured-100 profile (20 queries) is about 75–99 KB here and will also grow with columns.
3. Levers, in order of expected effect (none measured yet):
   - **Merkle caps / shared upper levels** across queries.
   - **Higher blowup** (32–64) with fewer queries. Provable bits per query go from 2 to 2.5–3, at the cost of prover time.
   - **Column batching** (commit to a random linear combination where the AIR allows it).
   - **Multi-transaction submit** (StarkEx-style fact registration of trace/FRI decommitments, then a final transaction). This is now the default plan for the provable profile.
   - Blobs (EIP-4844) are not an option: the EVM can only read them through KZG point evaluation, which is not post-quantum.
4. **Prover:** 2^20 rows in about 6 s on CPU for the toy circuit. That makes the "a few minutes per header" target look realistic for a Falcon AIR of 2^16–2^18 rows × ~100–300 columns. This is an **estimate**, to be measured in M3.

### 11.1 GPU NTT v2 (AMD 8060S, HIP)

The v1 kernel did one global pass per stage plus a separate bit-reversal pass. v2:
- fuses the bit-reversal into a shared-memory (LDS) kernel that runs the first 10 stages per 1,024-element tile;
- then runs radix-4 global passes, two stages each.

GPU output matched the CPU byte-for-byte in every run (`gpu/results-v2.txt`, two runs each):

| Size | CPU (32 threads) | GPU v1 | GPU v2 | v2 vs CPU |
|---|---|---|---|---|
| 2^20 | 0.035–0.040 s | 0.0095 s | 0.0060–0.0061 s | 5.8–6.7× |
| 2^22 | 0.085–0.096 s | 0.080–0.090 s | 0.053–0.060 s | 1.4–1.8× |
| 2^24 | 0.51–0.58 s | 1.02–1.45 s | 0.40 s | 1.3–1.5× |

At 2^22–2^24 the global passes are still memory-bound. Next steps (not yet built):
- a second LDS kernel for stages 10–19 with coalesced, strided tiles (four-step NTT);
- per-stage contiguous twiddle tables;
- keeping data on the GPU across the prover's steps (LDE → composition → Merkle), so that the upload and download (0.06–0.09 s each at 2^24) are paid once.

Merkle hashing on the GPU stays at 12–27× faster than the CPU (section 7).

### 11.2 Next milestone (M3) and effort

1. **Proof-size work first** (merkle caps, blowup sweep, multi-transaction fact registry), measured on the toy AIR. About 1 week.
2. **The Falcon AIR:** Keccak-f permutation, mod-q NTT multiply, norm bound, decoding, committee checks. Then measure prove time and RAM on CPU and with GPU NTT/Merkle. About 3–5 weeks.



## 12. M2b: proof size, blowup sweep, staged submit, prover RAM (13 Dec 2026)

Code is in `tools/pq-stark/m2b`: the Rust prover v0.2 and `StarkVerifierV3.sol`. It is the same toy AIR, transcript and field as M2. Changes from M2:

- **Merkle multi-proofs** for all trees (trace, composition, every FRI layer). Query leaves are de-duplicated and sorted, and sibling nodes the verifier can compute itself are not sent. The verifier rejects trailing or missing nodes.
- **Blowup is a deployment parameter** (16, 32 or 64).
- **Staged submit:**
  - `submitChunk` verifies one range of queries against the full transcript and records the range in `doneMask[transcript]`.
  - The header is accepted once every range is covered. Anyone can submit a chunk.
  - Each chunk carries the small common header: roots, OOD values, final polynomial, nonce.
  - `verifyTx` is the one-transaction path and requires the full range.
- **Prover RAM.** The prover no longer keeps:
  - copies of the leaves;
  - arrays of domain points or denominators (inversions are batched per 4,096-point chunk);
  - the composition interpolation (H(z) comes from the AIR formula; `--selfcheck` still interpolates and asserts it in tests);
  - the DEEP values (computed inside the first FRI fold).

**Tests:** 13 of 13 pass, covering:
- the honest proof;
- a wrong public output;
- a tampered OOD value, trace value, trace node, composition value, FRI value or FRI node;
- a bad nonce;
- a partial range submitted as full;
- an invalid trace, rejected at `final`;
- staged: two chunks accept, one chunk alone does not, and a tampered chunk is rejected.

**Security profiles.** Both use 20 bits of grinding.
- Provable ~100 bits: Q·log2(blowup)/2 + 20 ≥ 100.
- Conjectured ~100 bits: Q·log2(blowup) + 20 ≥ 100.

All rows below were measured on local anvil (`--hardfork prague`) with real transactions. "Fits one tx" means calldata at most 128 KB (131,072 B) **and** gas at most 2^24 (16,777,216).

### Provable ~100 bits

| Rows T | Blowup | Queries | Proof bytes | Calldata (1 tx) | Fits one tx | Gas, 1 tx | Gas, 2-tx staged (total) | Prove time | Prover peak RAM |
|---|---|---|---|---|---|---|---|---|---|
| 2^16 | 16 | 40 | 108,552 | 109,060 | yes | 9,280,033 | 9,066,991 (4,555,713 + 4,511,278) | 0.52 s | 262 MB |
| 2^16 | 32 | 32 | 93,992 | 94,500 | yes | 7,627,933 | – | 0.63 s | 380 MB |
| 2^16 | 64 | 27 | 84,616 | 85,124 | yes | 6,609,375 | – | 1.10 s | 623 MB |
| 2^18 | 16 | 40 | 122,920 | 123,428 | yes (tight) | 10,773,468 | 10,647,703 | 0.88 s | 628 MB |
| 2^18 | 32 | 32 | 103,528 | 104,036 | yes | 8,653,630 | – | 1.62 s | 1.1 GB |
| 2^18 | 64 | 27 | 95,560 | 96,068 | yes | 7,654,368 | – | 3.14 s | 2.0 GB |
| 2^20 | 16 | 40 | 148,712 | 149,220 | **no** (calldata) | (12,212,614 on local anvil) | **11,977,692** (5,999,756 + 5,977,936) | 3.34 s | 2.1 GB |
| 2^20 | 32 | 32 | 127,240 | 127,748 | yes (very tight) | 9,910,270 | 9,829,422 | 6.73 s | 4.0 GB |
| 2^20 | 64 | 27 | 115,112 | 115,620 | yes | 8,622,534 | 8,606,405 | 13.39 s | 7.7 GB |

### Conjectured ~100 bits

| Rows T | Blowup | Queries | Proof bytes | Calldata | Fits one tx | Gas, 1 tx | Prove time | Prover peak RAM |
|---|---|---|---|---|---|---|---|---|
| 2^16 | 16 | 20 | 57,800 | 58,308 | yes | 4,532,807 | 0.45 s | 262 MB |
| 2^16 | 32 | 16 | 50,088 | 50,596 | yes | 3,797,788 | 0.61 s | 376 MB |
| 2^16 | 64 | 14 | 46,568 | 47,076 | yes | 3,446,076 | 1.09 s | 615 MB |
| 2^18 | 16 | 20 | 65,992 | 66,500 | yes | 5,312,741 | 0.87 s | 627 MB |
| 2^18 | 32 | 16 | 55,304 | 55,812 | yes | 4,275,963 | 1.54 s | 1.1 GB |
| 2^18 | 64 | 14 | 53,256 | 53,764 | yes | 3,989,837 | 3.19 s | 2.0 GB |
| 2^20 | 16 | 20 | 79,368 | 79,876 | yes | 5,976,848 | 3.35 s | 2.1 GB |
| 2^20 | 32 | 16 | 68,360 | 68,868 | yes | 4,945,842 | 6.81 s | 4.0 GB |
| 2^20 | 64 | 14 | 62,376 | 62,884 | yes | 4,412,655 | 13.36 s | 7.7 GB |

The EIP-7623 floor never applied in any transaction. The per-transaction floors are in the run log.

### Findings

1. **Multi-proofs cut proof size by 24–30%.** At T = 2^16 with 40 queries, the proof went from 148,136 to 108,552 bytes; at T = 2^20, from 196,040 to 148,712 bytes.
   - Verify **gas went up** about 15–25% (for example 7,805,448 → 9,280,033), because the multi-proof, sort and slot lookups are plain Solidity with memory arrays.
   - Rewriting `_multi`/`_sortUnique` in assembly is the next gas step. Not measured yet.
2. **Higher blowup** cuts both proof size and gas at the same security level, at the cost of prover time and RAM. Blowup 64 versus 16 gives 19–23% fewer bytes and 24–29% less gas, with 2–4× the prove time and about 2.4–3.7× the RAM.
3. **Staged submit works and costs no more in total.** Two chunks came to 0.2–2.3% *less* total gas than one transaction, because the quadratic memory cost per transaction is smaller. Each chunk is about 58–80 KB and about 4.5–6.0M gas. This is the path for the provable profile once the real Falcon AIR adds columns.
4. **Prover RAM is about 5× lower.** At T = 2^20 with blowup 16 it went from 10.5 GB to 2.1 GB (`VmHWM`), and prove time from 5.9 s to 3.3 s.
5. **Both profiles fit under the 2^24 gas cap** everywhere measured. Gas is still 2.1–7.6× today's 1,609,061 on the toy AIR.

### Recommendation, to be confirmed on the real AIR in M3

- **Provable profile:** blowup 32–64, plus a 2–3 transaction staged submit (worst measured chunk about 80 KB and about 6M gas).
- **Conjectured profile:** blowup 32, one transaction.
- Next gas work, in this order: an assembly multi-proof, one batched inversion per transaction instead of one per query, and calldata packing.

