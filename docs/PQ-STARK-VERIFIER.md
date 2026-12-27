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



## 13. M2c gas cuts and M3 slice 1 (Falcon ring/range/norm AIR)

### 13.1 What changed in the verifier (StarkVerifierV4)
- The multiproof walk and sort/dedupe are in assembly.
- Layer 0 does one batched inversion per transaction (all DEEP denominators together).
- Calldata packing: FRI leaf values that the verifier already knows from the previous layer are not sent. They are inserted and bound by the Merkle hash. The prover (m2c, v0.3) omits them.
- The Proof struct and the public API (verify, verifyTx, submitChunk, accepted) are unchanged from V3.
- All 13 forge tests pass. Tampered FRI values now fail at "merkle fri". At 2^10 b16 Q40, in-EVM verify gas went from 4,667,339 to 3,148,001.

### 13.2 Measured on local anvil (all receipts status 1; 20-bit grinding)
Profiles: (a) provable ~100-bit, submitted as a 2-tx staged submit; (b) conjectured ~100-bit, submitted in 1 tx. Reference: 1,609,061 gas is the current native-attest header gas.

| Rows | Profile | Blowup/Q | Txs | Gas total (per tx) | Calldata B (per tx) | vs M2b 1-tx gas | x 1,609,061 | Prove s | Peak RAM |
|---|---|---|---|---|---|---|---|---|---|
| 2^18 | (a) provable | b32 Q32 | 2 | 6,963,624 (3,443,686 + 3,519,938) | 54,308 + 55,172 | 8,653,630 | 4.3x | 1.68 | 1.1 GB |
| 2^18 | (a) provable | b64 Q27 | 2 | 6,167,059 (2,990,648 + 3,176,411) | 48,900 + 51,556 | 7,654,368 | 3.8x | 3.18 | 2.0 GB |
| 2^18 | (b) conjectured | b32 Q16 | 1 | 3,420,781 | 54,308 | 4,275,963 (-20.0%) | 2.1x | 1.57 | 1.1 GB |
| 2^18 | (b) conjectured | b64 Q14 | 1 | 3,192,102 | 52,420 | 3,989,837 (-20.0%) | 2.0x | 3.16 | 2.0 GB |
| 2^20 | (a) provable | b32 Q32 | 2 | 7,932,033 (4,001,884 + 3,930,149) | 66,820 + 65,156 | 9,910,270 | 4.9x | 6.75 | 4.0 GB |
| 2^20 | (a) provable | b64 Q27 | 2 | 6,915,040 (3,336,265 + 3,578,775) | 57,476 + 61,604 | 8,622,534 | 4.3x | 13.39 | 7.7 GB |
| 2^20 | (b) conjectured | b32 Q16 | 1 | 3,978,977 | 66,820 | 4,945,842 (-19.5%) | 2.5x | 6.74 | 4.0 GB |
| 2^20 | (b) conjectured | b64 Q14 | 1 | 3,549,911 | 61,092 | 4,412,655 (-19.6%) | 2.2x | 13.33 | 7.7 GB |

The provable profile in 1 tx (V4) for comparison: 2^18 b32 6,878,597 gas / 100,996 B (-20.5% vs M2b); 2^18 b64 6,072,776 / 93,476 (-20.7%); 2^20 b32 7,910,676 / 123,652 (-20.2%); 2^20 b64 6,855,695 / 112,164 (-20.5%). The staged 2-tx submit costs +0.3% to +1.2% gas in total, and each tx stays below 4.1M gas and 67 KB. The EIP-7623 calldata floor never bound. The calldata packing saved about 2.5-3% of bytes. Most of the gas cut came from the assembly and the single inversion.

### 13.3 M3 slice 1: Falcon ring equation + range + norm (tools/pq-stark/m3)
- This is a 2-phase (RAP) AIR. There are 512 rows per signature (row i = coefficient i). It proves s1 + s2*h - c = q*k + (x^512+1)*m over Z at a random r drawn after the main commitment. Horner accumulators in aux columns do the evaluation. h and c are public, so the verifier evaluates H(r) and C(r) itself.
- Range checks use bits: s1 and s2 are 14-bit, k is 24-bit. m needs no range check, because the polynomial identity over F_p with small-coefficient integer terms forces a zero integer remainder. The norm accumulator N and a 26-bit slack prove L2BOUND - N >= 0.
- Size: 83 main columns + 5 aux columns per signature, and 121 constraints of max degree 2.
- Tests run against our Rust Falcon verify (a copy of fd-pl-snark native.rs) on the real 4-of-6 committee signatures over the real header message. All 10 pass:
  - 4 honest signatures are accepted.
  - These are rejected: wrong message, tampered s2, s1 shifted by q (ring-valid but out of range), norm bound one below ||s||^2, and wrong public key.
  - The bound set exactly at ||s||^2 is accepted.
- Composition degree test: the honest trace gives deg H < 2T (deg_ok). A cheat trace gives 15,360 non-zero high coefficients.

Measured on brain CPU: LDE + main/aux Merkle commits + composition evaluation + degree check. DEEP/FRI is not yet run for this AIR.

| Sigs | Columns (main+aux) | Rows | LDE size | Time | Peak RAM |
|---|---|---|---|---|---|
| 1 | 83+5 | 512 | 16,384 (b32) | 0.06 s | 58 MB |
| 4 | 332+20 | 512 | 16,384 (b32) | 0.15 s | 198 MB |
| 4 | 332+20 | 512 | 32,768 (b64) | 0.28 s | 389 MB |

GPU: not run for this slice. At 2^14-2^15 per column, the v2 NTT kernels are below the size where they won the CPU race (they won from 2^20). The plug-in points are the per-column coset NTT and the Merkle leaf hashing.

### 13.4 Key finding: trace width vs on-chain openings
The layer-0 leaf holds 8 coset points x all columns. With 352 columns, that is 8 x 352 x 32 B = 90 KB per query, which already exceeds the 128 KB per-tx budget at Q=2. So a wide Falcon AIR cannot be verified directly on chain with this leaf layout.

Options, with estimates only:
1. Narrow the AIR with logUp lookup range checks instead of bit columns. This gives roughly 15-20 columns per signature, still about 20 KB per query.
2. Recursion: an outer narrow STARK (our measured V4 verifier shape) proves the verification of the wide inner proof. The on-chain cost then stays at the 13.2 numbers.

Recommendation: option 2, plus option 1 to keep the inner prover cheap.

### 13.5 Full-circuit extrapolation (ESTIMATE, not measured)
Per 4-of-6 header:
- SHAKE256 HashToPoint is about 12 Keccak-f permutations per signature, so about 48 permutations. At 24 rows each that is about 1,152 rows, at about 2,600 columns with a bitwise Keccak AIR.
- Rejection sampling and compaction: about 717 rows x about 30 columns per signature.
- Signature decompression: about 5.3k bit-rows per signature.
- This slice: 512 rows x 88 columns per signature.

Total: about 2^12-2^13 rows x about 3,000 columns, which is about 1-2 x 10^7 cells, or about 60-110x this slice. Linear scaling of the measured slice gives about 10-30 s CPU for commit and composition. RAM would be about 12-40 GB if all LDE columns are held, so column-batched streaming (the M2b technique) is needed to stay under about 4 GB. A Keccak lookup AIR would cut the column count. The outer recursion proof adds about one toy-AIR proof at 2^18-2^20 rows: 1.6-13 s and 1-8 GB as measured in 13.2.


## 14. M3 slice 2: ring/norm piece end to end, logUp range checks, Keccak-f piece

The code is in tools/pq-stark/m3/prover. Run it with: fpl-stark-m3 test | bench <bits|logup> <logBlowup> <Q> <pow> <nsigs> | keccak test | keccak bench <logBlowup>.

### 14.1 End-to-end STARK for the ring/range/norm statement (Rust prover + Rust verifier)
This is a generic 2-phase (RAP) STARK. The steps are:
1. Commit the main trace and derive (r, beta).
2. Commit the aux trace and derive alpha.
3. Commit the composition, split as H0 + x^T H1 (deg H < 2T is checked).
4. Open out of domain at z and gz.
5. Combine with DEEP over all columns and H0/H1.
6. Run FRI with fold 8 (for T=512 that is one fold plus 64 final coefficients).
7. Apply PoW, then answer the queries with single Merkle paths. Multiproofs are not used here yet.

Tests (54 checks, all PASS, run on the brain, 2.8 s wall, 214 MB):
- Native Falcon verify accepts the 4 real 4-of-6 committee signatures and rejects a wrong message.
- For each AIR (bits and logUp), the trace-level checks are: 4 honest signatures accepted; rejected for wrong message, tampered s2, s1 shifted by q, norm bound - 1, and wrong public key; norm bound exactly at ||s||^2 accepted.
- For each AIR, the STARK-level checks are:
  - The honest 4-signature proof verifies.
  - The proof is rejected against a wrong-message public input.
  - A cheating prover is rejected, both with a wrong-message witness and with a tampered s2.
  - Tampered proofs are rejected for each of: OOD value, H(z), main/aux/comp leaf values, Merkle path node, FRI final coefficient, nonce, and main root.

### 14.2 Range checks by logUp lookup instead of bits (4 signatures, 512 rows; measured)
- Limbs are 9 bits, against a shared 512-entry table column (T[0]=0, T'=T+1) and a multiplicity column.
- Inverse columns are paired: g = 1/(beta-a) + 1/(beta-b), constrained by g(beta-a)(beta-b) = 2beta-a-b, which is degree 3.
- There is one running-sum column. The s1, s2 and k columns are dropped and recomposed from limbs inside the constraints.

| AIR | Main + aux columns | Layer-0 leaf (8 points x cols) | Bytes per query |
|---|---|---|---|
| bits (slice 1) | 332 + 20 = 352 | 90,624 B | 91,680-91,776 B |
| logUp | 50 + 39 = 89 | 23,296 B | 24,352-24,448 B |

Width goes from 352 to 89 columns (4.0x narrower). Peak RAM at b32 goes from 199 to 59 MB.

Both profiles side by side (4 signatures, 20-bit PoW; proof bytes use single-path openings; prove time includes the PoW grind, which is noisy):

| AIR | Profile | Blowup/Q | Proof bytes | Prove s | Verify s (Rust) | Peak RAM |
|---|---|---|---|---|---|---|
| bits | (a) provable | b32 Q32 | 2,958,504 | 0.245 | 0.009 | 199 MB |
| bits | (a) provable | b64 Q27 | 2,502,696 | 0.724 | 0.008 | 388 MB |
| bits | (b) conjectured | b32 Q16 | 1,491,624 | 0.177 | 0.005 | 200 MB |
| bits | (b) conjectured | b64 Q14 | 1,309,608 | 0.385 | 0.004 | 385 MB |
| logUp | (a) provable | b32 Q32 | 787,176 | 0.901 | 0.004 | 59 MB |
| logUp | (a) provable | b64 Q27 | 668,008 | 0.298 | 0.004 | 115 MB |
| logUp | (b) conjectured | b32 Q16 | 397,544 | 0.599 | 0.002 | 58 MB |
| logUp | (b) conjectured | b64 Q14 | 350,184 | 0.813 | 0.002 | 115 MB |

Even at logUp width, the inner proof is 350-790 KB, so it is not directly postable (128 KB per tx). This confirms section 13.4: the full circuit goes through a narrow outer layer.

### 14.3 Keccak-f piece for SHAKE256 hash-to-point (measured)
- One row is one round. A signature's absorb (132-byte nonce||msg fits one block) plus its 11 permutations form 264 chained rounds, because each squeeze is f applied to the previous state.
- Columns: A (1,600 state bits), C (320 parities) and B (1,600 bits after theta/rho/pi) = 3,520 columns, plus 7 periodic round-constant columns. There are 5,440 constraints, with max degree 4.

Tests (all PASS):
- The squeezed bytes read from the trace equal Falcon shake256(nonce||msg, 1434).
- The samples derived from them equal Falcon hash_to_point c on the real signature.
- The honest trace has 0 violations.
- A flipped state bit, parity bit or B bit, or a wrong absorbed message, is rejected.

| Rows | Columns | Blowup | LDE + commit | Total incl. composition + degree check | Peak RAM | Layer-0 leaf |
|---|---|---|---|---|---|---|
| 512 (1 signature, 264 rounds used) | 3,520 + 7 | b32 | 1.06 s | 1.34 s (1.48 s wall) | 1.86 GB | 901,888 B |
| 512 | 3,520 + 7 | b64 | 1.76 s | 2.33 s (2.51 s wall) | 3.63 GB | 901,888 B |

- Not yet done: DEEP/FRI for this piece. It plugs into the 14.1 prover unchanged except for a 3-way H split.
- GPU: not run. The plug-in points are the per-column NTT and the Merkle leaf hashing. At 3,520 columns x 2^14-2^15 points, batching all columns into one kernel launch is the obvious target.

### 14.4 Recursive outer layer: not built this pass (ESTIMATE / design only)
- The outer on-chain cost would be the measured V4 numbers in section 13.2, since the outer is a narrow toy-shaped AIR at 2^18-2^20 rows:
  - (a) provable 2-tx: 6.17-7.93M gas.
  - (b) conjectured 1-tx: 3.19-3.98M gas.
- Estimate: verifying the logUp inner proof needs about 23 KB / 136 B = about 170 Keccak-f per query just for layer-0 leaves. At Q=32 that is about 6,000 permutations, about 1.4 x 10^5 bitwise rows x 3,520 columns, which is too wide for an outer layer.
- Design consequence: the inner proof should use an algebraic hash (Poseidon2-style over Stark252) for its Merkle trees and transcript. Keccak stays only in the outer proof that Ethereum checks.
- Next step: Poseidon2 AIR plus inner commitments switched over, then the outer verifier AIR.


## 15. M3 slice 3: Poseidon over Stark252, inner proof switched to it, outer-layer sizing

### 15.1 Poseidon piece (tools/pq-stark/m3/prover/src/poseidon.rs)
- I used Starknet Poseidon (the Hades permutation: width 3, rate 2, 8 full + 83 partial rounds, x^3 S-box, MDS [[3,1,1],[1,-1,1],[1,1,-2]]). Stark252 is exactly the Starknet field, so the production parameters apply unchanged.
- The round keys come from poseidon-py poseidon_params.txt. Poseidon2 was asked for, but I found no published Poseidon2 instance with test vectors for this field, so I used the Starknet instance, which has reference vectors and production use.
- Tests: 24/24 PASS.
  - 5 random permutation vectors, 6 poseidon_hash vectors (including hash(1,2)) and 8 poseidon_hash_many vectors (lengths 0-7) all equal the poseidon-py reference (the CryptoExperts C implementation).
  - AIR checks: honest trace 0 violations; output rows equal perm(); tampered partial-round state, tampered output and a wrong round-type flag are all rejected.
- AIR layout: one row per round, 92 rows per permutation. It uses 3 state columns plus 5 preprocessed columns (3 round keys, a full-round flag, an active flag), with 3 constraints of degree 5.
- Security assumptions, stated plainly:
  - Collision and preimage resistance rest on the Hades/Poseidon design analysis and Starknet's production use. There is no proof.
  - The sponge capacity is 1 element (about 251 bits), and Merkle nodes are a 1-element truncated output, so generic collision security is about 125 bits.
  - Algebraic cryptanalysis of Poseidon is an active research area, and the published attacks so far are on reduced-round or small-field instances.
  - Our byte encoding is our own design and not reviewed. Field-element inputs are hashed directly; labels, nonces and raw bytes are length-tagged into 31-byte chunks and wrapped as hash2(marker, ...).
  - This should be reviewed before anything is relied on.

### 15.2 Inner proof with Poseidon Merkle trees and transcript (FPL_HASH=poseidon)
All 54 ring/norm tests from section 14 pass again in Poseidon mode, including the cheating-prover and tamper cases. Measured for 4 signatures with the logUp AIR, 20-bit PoW:

| Profile | Blowup/Q | Proof bytes | Prove s (Keccak / Poseidon) | Rust verify s (K / P) | Hash work to verify (Keccak blocks / Poseidon perms) |
|---|---|---|---|---|---|
| (a) provable | b32 Q32 | 787,176 | 0.19 / 0.31 | 0.006 / 0.067 | 6,951 / 13,327 |
| (a) provable | b64 Q27 | 668,008 | 0.15 / 0.62 | 0.004 / 0.058 | 5,997 / 11,403 |
| (b) conjectured | b32 Q16 | 397,544 | 0.13 / 0.29 | 0.002 / 0.035 | 3,639 / 6,911 |
| (b) conjectured | b64 Q14 | 350,184 | 0.21 / 0.59 | 0.002 / 0.032 | 3,267 / 6,151 |

Peak RAM is 58-115 MB in both modes. Prove times include the PoW grind.

### 15.3 Outer layer: hash sub-circuit measured; the full outer verifier is not built
The outer circuit's dominant work is the Poseidon permutations that the inner verifier performs (15.2). Measured Poseidon AIR (LDE at blowup 8 for the degree-5 composition, then commit + composition + degree check, brain CPU):

| Permutations | Rows | LDE | Time | Peak RAM | Covers |
|---|---|---|---|---|---|
| 1,024 | 2^17 | 2^20 | 0.62 s | 0.49 GB | - |
| 4,096 | 2^19 | 2^22 | 2.56 s | 1.67 GB | - |
| 8,192 | 2^20 | 2^23 | 5.31 s | 3.33 GB | (b) conjectured inner (6,151-6,911 perms) |
| 16,384 | 2^21 | 2^24 | 11.52 s | 6.49 GB | (a) provable inner (11,403-13,327 perms) |

On-chain gas, measured on local anvil. This is a proxy: our V4 verifier on the 2-column toy AIR at the same row count. A verifier contract for the Poseidon outer AIR is not written yet.

| Outer rows | Profile | Txs | Gas total (per tx) | Calldata B | Proxy prove s / RAM (toy AIR) |
|---|---|---|---|---|---|
| 2^21 | (a) provable b32 Q32 | 2 | 8,631,464 (4,317,403 + 4,314,061) | 70,308 + 70,660 | 13.0 s / 7.8 GB |
| 2^21 | (a) provable b64 Q27 | 2 | 7,504,994 (3,631,798 + 3,873,196) | 61,508 + 65,508 | 28.1 s / 15.3 GB |
| 2^20 | (b) conjectured b32 Q16 | 1 | 3,978,977 | 66,820 | 6.7 s / 4.0 GB (section 13) |
| 2^20 | (b) conjectured b64 Q14 | 1 | 3,549,911 | 61,092 | 13.3 s / 7.7 GB (section 13) |

ESTIMATE (not measured) for the real outer verifier:
- It has 3 state + 5 preprocessed columns versus the toy's 2. The extra layer-0 opening is about 8 x 6 x 32 B, roughly 1.5 KB per query, which adds roughly 10-20% calldata and gas.
- Two more things must be added: the wiring of permutation inputs and outputs (Merkle path links, leaf sponge chaining) by a permutation/lookup argument, and the inner verifier's field arithmetic (DEEP over 89 columns x 8 points, folds and OOD per query). By operation count that is about 10-25% more rows; it should stay within 2^21 for (a) and could push (b) from 2^20 to 2^21.

Not done this slice: the Solidity verifier for the Poseidon outer AIR, I/O wiring, the in-circuit DEEP/FRI arithmetic, Keccak DEEP/FRI, and the hash-to-point-to-c cross-piece lookup.


## 16. M4 slice 1: on-chain verifier for the Poseidon outer AIR (StarkVerifierP)

The code is in tools/pq-stark/m4 (prover/ = fpl-stark-pos, stark/ = StarkVerifierP template, tests, SendP script).

### 16.1 Design
- AIR: 3 Poseidon state columns, 128 rows per permutation (91 rounds + 37 idle), one constraint per column: act * (s' - MDS(sbox(s + rk))) = 0 over all rows (divisor x^T - 1).
- Round keys, the full-round flag and the active flag are 5 periodic columns (period 128). Both sides evaluate them as p_k(x^(T/128)) from 5 x 128 fixed coefficients.
- On chain, those coefficients live in a separate data contract (20,481 bytes of code). The verifier reads them with EXTCODECOPY and checks the code size at deployment. In production its code hash would be pinned as a constant.
- Composition degree is < 4T, split as H0..H3. The OOD check is H0 + z^T H1 + z^2T H2 + z^3T H3 == act(z) * sum alpha_i C_i(z) / (z^T - 1).
- Transcript, DEEP (3 columns at z and gz, plus 4 composition parts), FRI fold 8, packed FRI values, multiproofs and staged submit are the same as V4.

### 16.2 Tests
14/14 forge tests PASS. They cover:
- the honest proof;
- a wrong public input;
- tampered OOD, trace value, trace node, comp value, FRI value and FRI node;
- a bad nonce;
- a partial range submitted as full;
- an invalid trace (cheating prover);
- staged chunks accepted, and a staged tampered chunk rejected;
- wrong periodic data contract rejected ("ood").

### 16.3 Measured on local anvil (all receipts status 1; 20-bit PoW; brain CPU)
Each row is a proof of Poseidon permutations at the sizes the inner verifier needs (section 15.2). The permutation inputs are synthetic: there is no I/O wiring yet.

| Profile | Rows (perms) | Blowup/Q | Txs | Verify gas total (per tx) | Calldata B (per tx) | Proof bytes | Prove s | Peak RAM |
|---|---|---|---|---|---|---|---|---|
| (b) conjectured | 2^20 (8,192) | b32 Q16 | 1 | 5,008,521 | 83,236 | 82,728 | 20.2 | 11.3 GB |
| (b) conjectured | 2^20 (8,192) | b64 Q14 | 1 | 4,475,754 | 75,492 | 74,984 | 40.4 | 22.2 GB |
| (a) provable | 2^21 (16,384) | b32 Q32 | 2 | 10,685,335 (5,344,916 + 5,340,419) | 86,660 + 86,788 | 86,152 + 86,280 | 39.6 | 22.5 GB |
| (a) provable | 2^21 | b64 Q27 | - | not run | - | - | - | estimate about 45 GB |

- (a) b64 was not run. The brain had about 25 GB available because Ollama holds most of the RAM, and Ollama was not touched.
- One-time deployments: the periodic data contract costs 4,479,328 gas and the verifier 3,093,797-3,093,808 gas.
- Compared with the toy-AIR proxy (section 15.3), the real Poseidon-AIR verifier costs:
  - (b): +26% gas (b32) and +26% (b64);
  - (a) b32: +24%.
  - The causes are the wider trace and composition leaves (24 + 32 values per leaf instead of 2 + 8 per point x 8) and the periodic evaluation.
- Prover cost is now a real concern for the outer layer: 20-40 s and 11-23 GB per proof on CPU. The obvious levers are the GPU NTT/Merkle kernels at these sizes (2^25-2^27 LDE, where our kernels won) and streaming the composition parts.

### 16.4 Not done yet (step 2)
- I/O wiring: binding permutation inputs and outputs to Merkle paths, leaf sponges and the transcript.
- In-circuit DEEP/FRI field arithmetic.
- A full outer proof of a real ring/norm inner proof.

ESTIMATE: wiring adds a permutation/lookup argument (about 3-6 more columns) and the arithmetic adds about 10-25% rows. At the 2^21 row count, (b) would likely move from 1 tx to 2 txs, or would need b64.


## 17. M4 slice 2: outer prover RAM cut (streamed) + GPU NTT

### 17.1 What changed (fpl-stark-pos v0.5, tools/pq-stark/m4)
- **Streamed LDE.** The n = bl x T evaluation domain is processed as bl cosets of size T, one at a time. A Merkle leaf's 8 points (j + t*n/8) always lie in the same coset (j mod bl), so leaf hashes and the DEEP + first-fold values are produced coset by coset. No n-sized column is ever held. It takes three passes: trace leaves, composition leaves, then DEEP/fold.
- **Composition on an 8T sub-coset only** (deg H < 4T). The upper 4T coefficients double as the low-degree check. Periodic columns there come from a 1,024-entry table.
- **Query openings** are evaluated from coefficients (Horner) instead of read from stored LDE columns.
- **GPU (optional):** FPL_GPU_LIB at build time and FPL_GPU=1 at run time route NTTs of 2^16 points or more to libfplgpu.so. That library holds our v2 HIP kernels (LDS first stages + radix-4) plus an FFI entry point with cached on-device twiddles (gpu/fplgpu.hip).
  - Merkle leaf hashing stays on the CPU, because our GPU leaf kernel assumes contiguous 8-value leaves while these leaves are interleaved across columns.
- **Correctness:** proofs are byte-identical to the previous prover. Checked for p10 and p20 b32 Q16 (CPU streamed vs old), and for the GPU vs CPU-streamed outputs of p20 b32, p20 b64, p21 b32 (both chunks) and p21 b64 (both chunks). The 14/14 forge tests pass on the regenerated fixtures.

### 17.2 Measured (brain; 20-bit PoW; same proofs, so same calldata and gas as section 16)
- Gas for (a) b64 was measured on anvil this pass. The other gas figures are from section 16 for byte-identical proofs.
- The brain had about 25-29 GB free (Ollama untouched).

| Profile | Rows | Blowup/Q | Txs | Gas total | Calldata B | Old prove s / RAM (16.3) | Streamed CPU s / RAM | Streamed + GPU NTT s / RAM |
|---|---|---|---|---|---|---|---|---|
| (b) conjectured | 2^20 | b32 Q16 | 1 | 5,008,521 | 83,236 | 20.2 / 11.3 GB | 37.5 / 1.5 GB | 19.2 / 1.5 GB |
| (b) conjectured | 2^20 | b64 Q14 | 1 | 4,475,754 | 75,492 | 40.4 / 22.2 GB | 72.7 / 1.9 GB | 37.7 / 2.0 GB |
| (a) provable | 2^21 | b32 Q32 | 2 | 10,685,335 | 86,660 + 86,788 | 39.6 / 22.5 GB | 78.2 / 3.0 GB | 41.2 / 2.9 GB |
| (a) provable | 2^21 | b64 Q27 | 2 | 9,242,826 (4,473,807 + 4,769,019) | 74,468 + 79,012 | not run (about 45 GB) | 153.0 / 3.6 GB | 78.7 / 3.7 GB |

- RAM targets are met: (b) is at most 2.0 GB (target 8 GB) and (a) at most 3.7 GB (target 16 GB).
- Streaming alone doubles CPU time, because it runs bl x 14 NTTs of size T instead of 7 NTTs of size n and recomputes twiddles per call. The GPU NTT recovers that, so total time is back to the old in-memory prover's at a fraction of the RAM.
- Profile (a) at b64 now runs: 9.24M gas over 2 txs, versus 10.69M at b32.
- Remaining CPU cost is the Keccak leaf hashing and the DEEP arithmetic. The next levers are a GPU leaf kernel for interleaved leaves and moving the DEEP/fold step onto the GPU (estimate: roughly another 2x, not measured).

### 17.3 Step 2 (I/O wiring, in-circuit DEEP/FRI, outer proof of a real inner proof): not done this pass
Not started; the RAM cut and the GPU path took this pass. The design and estimate are in section 16.4.


## 18. M4 slice 3: outer-circuit I/O wiring against a real inner proof (trace level)

The code is tools/pq-stark/m3/prover/src/wire.rs. Run it with: FPL_HASH=poseidon fpl-stark-m3 wire <logBlowup> <Q> <pow>.

### 18.1 What it proves
- The outer trace chains Poseidon permutation blocks (128 rows each) through all of the inner verifier's Merkle work for every query:
  - the leaf sponge (hash_many over 8 x 50 main, 8 x 39 aux and 8 x 2 comp values, then the 1/0 padding);
  - the authentication path (hash2 per level, with left/right by a direction bit);
  - each path's final output checked equal to the inner commitment root, and the roots are public inputs.
- Columns: 15 (state 3, block inputs 2, op flags 4, end flags 3, roots 3) plus 7 periodic (round keys, full, active, idle, hand-off row).
- Hand-off constraints at row 127 -> next row 0: new / absorb / Merkle-left / Merkle-right. On top of those come the idle-row constancy, block-constancy of inputs and flags, the root binding, and the boundary at row 0.
- Op/end flags are fixed by the inner proof's shape, and the checker compares them against that layout, so they are meant to be preprocessed columns. The direction bit is a witness: it still has to be tied to the query index once the inner transcript is in-circuit.

### 18.2 Tests (real inner proof: Poseidon-mode logUp ring/norm proof of the 4 real committee signatures)
In all 4 configurations below: the inner proof verifies and the honest wiring trace has 0 violations. These are rejected:
- a tampered opened leaf value;
- a tampered Merkle sibling;
- a flipped direction bit;
- a dropped root check (the layout catches it);
- a wrong public root;
- a tampered permutation state;
- a tampered absorb column.

9/9 checks pass per config, at 20-bit inner PoW.

### 18.3 Measured outer sizes from real inner proofs

| Profile | Inner blowup/Q | Perm blocks | Rows (padded) | Trace gen | Check | Peak RAM |
|---|---|---|---|---|---|---|
| (a) provable | b32 Q32 | 12,800 | 2^21 | 0.32 s | 0.50 s | 1.96 GB |
| (a) provable | b64 Q27 | 10,881 | 2^21 | 0.32 s | 0.50 s | 1.95 GB |
| (b) conjectured | b32 Q16 | 6,400 | 2^20 | 0.16 s | 0.26 s | 1.00 GB |
| (b) conjectured | b64 Q14 | 5,642 | 2^20 | 0.16 s | 0.25 s | 0.99 GB |

The row counts match those used in sections 16-17, so the wiring does not change the outer size class.

### 18.4 Not done this pass
1. The wiring AIR is not yet in the streamed GPU prover or in a Solidity verifier. That needs 15 columns instead of 3, boundary constraints with public roots, and preprocessed layout columns committed at setup. Because of that, there are no anvil numbers for the wired outer circuit yet.
2. The in-circuit DEEP/FRI arithmetic and the in-circuit transcript are not built. The transcript is what derives z, gamma, beta and the query indices, and so it pins the direction bits.
3. There is no full outer proof of the inner proof yet.

ESTIMATE (not measured), based on the 16-17 measurements at the same rows:
- the 15-column trace raises layer-0 openings from 24 to 120 values per query leaf, about +3 KB per query;
- about +35-60% verify gas;
- (b) b64 Q14 at 2^20 would be about 6-7M gas, likely still 1 tx;
- (a) would be 3 txs at b32, or 2 at b64.


## 19. M4 slice 4: the wired outer circuit, proven and verified on anvil

This slice puts the 15-column wiring circuit from section 18 into the streamed GPU prover and an on-chain verifier
(StarkVerifierW). It is proven over real Poseidon-mode ring/norm inner proofs (4 real signatures) and measured on a local
anvil for all four configurations. Draft only. Local only. Not audited.

### What the circuit proves

Each 128-row block is one Poseidon permutation: 91 rounds, idle rows 91 to 126, and the hand-off at row 127. The blocks
are chained into the inner verifier's Merkle work: the leaf sponges over every opened leaf, then the authentication path
of every query in all three inner trees. Each path's last output must equal the matching inner commitment root.

The section 18 trace had 15 columns. Here they are split by who chooses them:

| group | columns | committed where |
|---|---|---|
| witness (prover) | s0 s1 s2 a0 a1 d (d = Merkle direction bit) | trace tree, root in the proof |
| setup (fixed by the inner proof's shape) | new abs path e0 e1 e2 | setup tree; **its root is an immutable of the verifier contract** (rootPre), so the prover cannot change the layout |
| periodic (fixed) | rk0..2 full act last (idle = 1 - act - last) | two coefficient data contracts (12,289 B each, under the code-size limit) |
| public | R0 R1 R2 = inner roots (pub[0..2]) | in the transcript |

The ml/mr flag pair from section 18 became path·(1-d) and path·d, so there are 6 committed witness columns.

Constraints (degree < 5T; H is split in 4):
- over x^T - 1 (14 constraints): Poseidon round (3), idle copy (3), block-constant a0 a1 d (3), d boolean (1), hand-off by
  the next block's op (3: new s'=(a0',a1',0); absorb s'=s+(a0',a1',0); path d'=0 -> (s0,a0',2), d'=1 -> (a0',s0,2)),
  and root binding last·(e0(s0-R0)+e1(s0-R1)+e2(s0-R2)) (1);
- over x - 1 (3 constraints): row 0 is a fresh sponge, s = (a0, a1, 0).

The transcript is keccak(logT, R0, R1, R2, rootPre, rootTrace), followed by 17 alphas, z, 28 OOD values (12 columns
at z and g·z, plus H0..H3), 28 gammas, then FRI as in V4. DEEP covers all 12 committed columns and both setup and
witness leaves are opened per query. The verifier checks two Merkle multiproofs at layer 0 plus the composition tree.

Prover: tools/pq-stark/m4/prover/src/wire_main.rs (binary fpl-stark-wire). It reads the block list that
fpl-stark-m3 wire ... --dump <file> writes from a real inner proof, then uses the same streamed coset-by-coset LDE as
section 17, with GPU NTTs (FPL_GPU=1, libfplgpu.so loaded; checked in /proc/<pid>/maps during the run).

### Tests (forge, StarkVerifierW.t.sol): 19 of 19 pass, on the fixture and on every real proof below

On the fixture (inner b16 Q1, 400 blocks, outer 2^16 rows, b16 Q16) and again with STARK_PROOF pointed at each real
proof file, the verifier:
- accepts the honest proof;
- rejects a wrong public root, swapped public roots, a wrong setup root (verifier deployed with rootPre xor 1), tampered
  OOD values (witness and setup columns), tampered trace, setup and composition values and nodes, tampered FRI values and
  nodes, a bad PoW nonce, a partial range sent as full, wrong periodic data, and a tampered staged chunk;
- rejects an invalid-wiring proof, where the prover wired a wrong opened leaf value. The chain no longer reaches the
  public root, so the composition is not low-degree (h_low=false) and verification reverts;
- accepts a staged submit: 2 chunks complete the session and 1 chunk alone does not.

The same invalid-wiring tamper was also proven and rejected at full size: see "Real-size cheat proofs" below.

### Measured: anvil gas, transactions, calldata, prove time and RAM (both profiles)

Outer proof PoW 20 in every row. Inner proofs: Poseidon mode, logUp, 4 real signatures, with the same profile as the
outer proof. Proving ran on beartec-brain (Ryzen AI MAX+ 395, Radeon 8060S, ROCm) with FPL_GPU=1 and other workloads
running alongside. Gas is the receipt gasUsed on a local anvil (cancun). Calldata is the transaction input size.

| profile | config | inner blocks (padded) | outer rows | prove s (wall) | peak RSS | txs | verify gas total | max gas / tx | calldata total (max / tx) |
|---|---|---|---|---|---|---|---|---|---|
| (b) conjectured, 1 tx | b32 Q16 | 6,400 (8,192) | 2^20 | 44.6 (46.2) | 4.35 GB | 1 | 7,427,224 | 7,427,224 | 127,588 B |
| (b) conjectured, 1 tx | b64 Q14 | 5,642 (8,192) | 2^20 | 83.7 (85.2) | 4.86 GB | 1 | 6,684,326 | 6,684,326 | 117,156 B |
| (a) provable, staged | b32 Q32 | 12,800 (16,384) | 2^21 | 97.4 (103.7) | 8.57 GB | 3 | 16,047,930 | 5,495,365 | 276,524 B (94,564 B) |
| (a) provable, staged | b64 Q27 | 10,881 (16,384) | 2^21 | 180.7 (186.1) | 9.60 GB | 3 | 13,906,904 | 4,658,662 | 242,828 B (81,220 B) |

All verify transactions had status 1. In the staged runs, the Accepted event was emitted only by the last chunk
(checked from the a64 receipts). One-off deployment cost: the two periodic data contracts cost 2,710,031 and 2,707,115 gas,
and the verifier about 3,168,200 gas. Fixture (2^16 rows, b16 Q16): 1 tx 6,300,770 gas, 106,596 B; or 2 chunks
3,332,476 + 3,293,187 gas.

Notes:
- (b) b32 Q16 is 127,588 B, which is 97% of the 128 KiB (131,072 B) transaction-size limit that common mempools enforce.
  It fits, but with almost no headroom. (b) b64 Q14 has about 14 KB of headroom.
- In profile (a), b64 Q27 would also fit in 2 transactions (about 121 KB each). We used 3 here.
- Prover RAM is now led by the 8T composition pass, which holds 12 columns × 8T values. Streaming it the same way as the
  LDE is the obvious next cut.

### Real-size cheat proofs
The tamper adds 1 to the opened value in block 5 (a leaf-sponge input). It was proven with the real prover at full size
for both profiles, and every proof was rejected by StarkVerifierW with revert "ood". The quotient is not low-degree
(h_low=false), so the committed H0..H3 do not match the constraint value at z:
- (b) b32 Q16, 2^20 rows: 1 tx proof, 127,560 B. Rejected ("ood").
- (a) b64 Q27, 2^21 rows: 3 chunks (80,072 / 79,336 / 79,816 B). Each chunk was rejected on its own ("ood").

### What this does NOT prove yet (honest gaps)
- The opened inner leaf values and the direction bits d are free witnesses. The circuit proves that they hash and chain
  to the public inner roots, but it does not yet tie d to the query indices derived from the inner transcript, and it
  does not run the inner DEEP/FRI arithmetic or the ring/norm AIR check over those values. That is the next slice:
  the in-circuit inner transcript (Poseidon sponge -> query indices -> d bits) and the in-circuit DEEP/FRI arithmetic.
- Poseidon security assumptions are as in section 15.
- Everything here is local: anvil plus the brain prover. No live service was touched.


## 20. M4 slice 5: the inner transcript in the circuit (query indices bound to the Merkle paths)

Item 1 of this pass is done end to end: AIR, streamed GPU prover, Solidity verifier, real inner proofs, anvil, and tamper
tests. Items 2 to 4 are written up at the end with labelled estimates; nothing in that part is measured.

### Inner-proof change (Poseidon mode only)
To let the circuit replay the inner transcript with the block types it already has, the Poseidon-mode inner transcript
now absorbs field elements as a hash2 chain (h <- hash2(h, v), one permutation per element). This applies to the OOD
values and the final FRI coefficients, and the nonce is hashed as a field element (u256). Keccak mode is unchanged.
The inner prover and verifier in m3 both use it (tabs()/nb()), and the m3 wire test still passes (tests_failed=0).

### What the circuit now proves (on top of section 19)
- **Transcript replay:** the circuit computes HF from H0 (public seed; see below) through R0, R1, R2 (bound to the
  public roots), every OOD value, every FRI root, every final coefficient and the nonce. HF is public and bound to the
  output of the nonce block.
- **Inner PoW:** HF < 2^(256-pow) is checked by a 2-bits-per-row decomposition in a 128-row range block.
- **Query indices:** for every query k the circuit computes H_k = hash2(HF, k) (fork block, k fixed by the setup) and
  decomposes H_k = lo + 2^D * hi with hi < 2^(251-D), where D = log2(inner leaf count). It then requires
  ix = lo * (1 + 2^D + 2^2D), where ix accumulates d * 2^(tD+depth) over the direction bits of the main, aux and comp
  paths. This holds only if all three paths use exactly the D-bit index the inner verifier derives.
- **Odd widths:** an odd bit count (251-D is odd for D = 12, i.e. inner b64) is handled by a single-bit top row.
- **Completeness caveat:** an honest H_k >= 2^251 cannot be decomposed this way. That happens with probability
  about 2^-55 per query, and the prover would have to retry the inner proof.

Columns. Witness (9): s0 s1 s2 a0 a1 d ix v acc. Setup (11): new abs path tr fork rng e0 e1 e2 e3 sv (sv holds the
path weight, the fork's k, or the per-row bit mask of a range block). Periodic (6), as in section 19. Constraints: 28
over x^T - 1, plus 5 at row 0 (s0 = H0, s1 = a0 = R0, s2 = 2, ix = 0). Max constraint degree 5T, H split in 4.
pub = [R0, R1, R2, HF, H0]. The prover is fpl-stark-wire2 (m4/prover/src/wire2_main.rs), the verifier is
StarkVerifierW2 (constructor also takes logC = D), and m3 writes the block list with --dump2.

H0 is the inner transcript seed. It is a Mode-B hash of the public statement (the signatures' public data and the
parameters). Here it is a public input. The bridge contract that consumes this proof must recompute it, or the next
slice must move it in-circuit.

### Tests (forge, StarkVerifierW2.t.sol): 24 of 24 pass
These ran on the fixture (inner b64 Q1, D = 12, outer 2^17 rows, b16 Q16) and again with the real (b) b64 proof. The
section 19 checks all carry over: wrong, swapped or stale roots, the setup root, every Merkle and FRI tamper,
nonce, range, periodic data, and staged chunks. New in this slice, the verifier rejects:
- a wrong HF or a wrong H0;
- a verifier deployed with the wrong index width (logC + 1);
- a proof where the prover **flipped one Merkle direction bit**, so the path no longer matches the transcript-derived
  index;
- a proof where the prover **changed one inner OOD value absorbed by the transcript**, so the chain no longer reaches HF;
- a proof with a wrong opened leaf value.

Full-size cheat proofs, proven with the real prover:
- (b) b64 Q14 with one Merkle direction bit flipped: h_low=false, and StarkVerifierW2 rejects it ("ood").
- The OOD-value tamper (the transcript chain no longer reaches HF) and the leaf-value tamper were proven and rejected at
  fixture size. The planned full-size (a) cheat run was dropped to make room for the 3-chunk (a) run.

### Measured on anvil, (b) b64 and (a) b64
Outer PoW is 20. The inner proofs are Poseidon/logUp, 4 real signatures, inner b64 with Q14 / Q27, inner pow 20.
Proving ran on the brain with FPL_GPU=1, with other workloads running alongside.

| profile | config | inner blocks (padded) | outer rows | prove s (wall) | peak RSS | txs | verify gas total | max gas / tx | calldata total (max / tx) |
|---|---|---|---|---|---|---|---|---|---|
| (b) conjectured | b64 Q14, 1 tx | 5,919 (8,192) | 2^20 | 125.0 (127.2) | 7.34 GB | 1 | 8,070,256 | 8,070,256 | 147,044 B (**over 128 KiB**) |
| (b) conjectured | b64 Q14, 2 chunks | 5,919 (8,192) | 2^20 | 128.8 | 7.16 GB | 2 | 8,429,071 | 4,219,489 | 153,576 B (76,868 B) |
| (a) provable | b64 Q27, 2 chunks | 11,184 (16,384) | 2^21 | 277.3 (285.5) | 14.55 GB | 2 | 16,154,624 | 8,370,984 | 289,576 B (150,180 B, **over 128 KiB**) |
| (a) provable | b64 Q27, 3 chunks | 11,184 (16,384) | 2^21 | 272.3 (280.3) | 14.55 GB | 3 | 16,521,740 | 5,511,465 | 298,124 B (99,492 B) |

All verify transactions had status 1. In both staged (a) runs, the Accepted event was emitted only by the last chunk.
One-off deployment: the data contracts cost 2,710,031 and 2,707,115 gas, and StarkVerifierW2 about 3,523,700 gas.
Section 19 at the same configs, for comparison: (b) b64 cost 6,684,326 gas with 117,156 B in 1 tx; (a) b64 cost
13,906,904 gas with 242,828 B in 3 chunks. **(a) does not fit 2 chunks** (139,396 and 150,180 B), so 3 chunks is the
measured answer for (a). The 2-chunk (b) run reports the prover's own timer only (it was not run under time).

The fixture is 2^17 rows, b16 Q16. It costs 6,141,269 gas inside the EVM test (forge), with a proof of 142,984 B.

Compared with section 19 at the same configs, the transcript and index layer adds about 230 blocks plus 2 blocks per
query. The trace sizes stay the same (2^20 / 2^21). The width grows from 12 to 20 committed columns, and that is what
drives the calldata increase.

**(b) no longer fits one standard transaction.** At 147,044 B, (b) b64 Q14 is over the 128 KiB (131,072 B)
transaction-size limit that common mempools enforce. Anvil accepted it because it has no such limit. The 2-chunk
version is in the table. Ways to bring (b) back to 1 tx (not done here, so not measured):
1. Fewer opened setup columns. Several flags could be merged into one value column with low-degree selectors.
2. Moving the setup columns into the periodic/data-contract path. Today that is limited by the per-period size.
3. A second, narrower recursion layer.

### Items 2 to 4: not built in this pass (design and ESTIMATES only)
- **Challenges in-circuit:** alpha, z, gamma and beta are hash2(h, k) branches off the transcript (fork blocks, already
  supported). The inner from_hash masks the top bit. Switching the Poseidon-mode inner to use h2f (identity on
  canonical output) avoids a decomposition. Estimate: about 2 + 2*ncol + nfolds fork blocks.
- **DEEP + first fold per query:** sum over about 2*89 inner columns at 8 coset points, plus the D-bit power y = s*wn^j
  from the same direction bits, plus fold8. ESTIMATE: about 1.5k multiply-add rows per query, with a new MAC row type
  needing about 4 extra columns (accumulator, operand, selector, carry).
- **FRI layers:** the inner FRI layer Merkle paths are not wired yet (only the three layer-0 trees are). ESTIMATE: about
  40 blocks per query (leaf sponge plus path per layer), plus fold8 arithmetic.
- **Ring/norm check at z:** evaluating the inner AIR constraints at z once per proof. ESTIMATE: a few thousand rows.
- **Size ESTIMATE:** (a) b64 goes from about 11.1k to about 12.6k blocks and stays at 2^21. (b) b64 goes from about 5.9k
  to about 6.6k blocks and stays at 2^20. Columns grow by about 4 to 6, so calldata per query grows by about 1 to 1.5 KB.
  (a) should still fit 2 chunks only if the per-chunk size stays under 128 KiB; that is borderline, and 3 chunks is
  the safe plan.
- **Composition RAM (item 4):** not done. The 8T composition holds NC*8T values, which is now the biggest RAM term
  (see the table).


## 21. Next pass: inner FRI layers, and what "complete recursion" still needs (status + plan, no new measurements)

### Item 1 (inner FRI-layer Merkle paths): there are none to wire
The inner trace has NN = 512 rows. With fold 8 and MIN_FINAL = 16, nfolds() = 1, so the inner FRI is one fold from the
DEEP layer straight to a final polynomial of 512/8 = 64 coefficients, which the transcript absorbs in clear. There are
no committed FRI layers, no FRI roots and no FRI Merkle paths. The three layer-0 trees (main, aux, comp) are the only
inner Merkle trees, and section 19/20 already wire all of them.

Checked on the measured slice-5 block lists. Transcript blocks = 3 roots + 180 OOD values (2 x 89 columns + 2) + 0 FRI
roots + 64 final coefficients + 1 nonce = 248, in all three dumps (fixture, (b) b64 and (a) b64).

So the remaining recursion work is arithmetic only. It is listed below with labelled ESTIMATES. None of it is built
yet. Item 3 (anvil at (b) 2 tx and (a) 3 tx with full-size cheats) has to wait for it.

### Item 2: design for the in-circuit DEEP, fold and final check, and the ring/norm check
1. **Challenges in-circuit:** ch1, ch2, alpha, z, gamma and beta0 are hash2(h_i, k) branches off the transcript chain.
   They use the fork block type that already exists, with the branch point held in a carried column. Two inner changes
   (Poseidon mode) make this cheap:
   - (a) use h2f (identity on canonical output) instead of from_hash's top-bit mask, so no decomposition is needed;
   - (b) derive the DEEP gammas as powers of one challenge g (gamma_k = g^(k+1)) instead of 2*89+2 independent
     hashes. The z-term and gz-term weights of a column then differ by a factor g, and the whole DEEP sum becomes one
     Horner-style accumulation.
2. **DEEP + fold + final check per query, using linearity:** fold8 is linear in the 8 DEEP values. So
   e = sum_t lambda_t * sum_c g^(2c+1) f_(t,c) - K, where:
   - lambda_t = kappa_t/(x_t - z) + g*kappa_t/(x_t - gz), with kappa_t the fold8 Lagrange weight at r = beta0/y;
   - y = s * wn^j comes from the same index bits (ix) that slice 5 already binds;
   - K is one per-proof constant made from the OOD values.

   The accumulation can run inside the existing leaf-sponge blocks, because they already carry every opened value
   (a0, a1). It needs extra columns: an accumulator, a running power, and the current lambda.

   A per-query prelude block computes y, the 8 x_t, the 16 inverses (witness inverse plus a product check), r, kappa_t and
   lambda_t. A closing block checks e == sum_m fin_m * (y^8)^m. That is a Horner pass over the 64 final coefficients,
   which are already in the transcript.
3. **Ring/norm check at z (inner comp_at):** evaluate the inner AIR's constraint groups at z over the 180 OOD values with
   ch1, ch2, alpha and the public statement polynomials. This is a fixed arithmetic circuit evaluated once per proof.
   The clean way is a small arithmetic-gate block type (out = a*b + c) whose operands are tied to earlier values. That
   needs either a copy/permutation argument (a second, challenge-dependent phase in the outer STARK, so a RAP with an
   aux commitment in prover and verifier) or carried registers for a hand-scheduled gate list.

### ESTIMATES (not measured)
- Blocks:
  - challenges: about 190 fork blocks;
  - per-query prelude and closing: about 4 blocks per query;
  - ring/norm gate list: a few thousand gates, about 20 to 40 blocks at 128 gates per block.

  (b) b64 grows from about 5.9k to about 6.3k blocks and stays at 2^20. (a) b64 grows from about 11.2k to about 11.6k and
  stays at 2^21.
- Columns: about +4 to +6 for the DEEP/fold accumulation, plus +2 to +4 for gates and copies. With the permutation
  argument, there is an aux trace and a second commitment.
- Calldata: about +1.5 to +3 KB per query. (b) at 2 transactions and (a) at 3 should still fit (today the largest chunks
  are 76.9 KB and 99.5 KB), but it will be close for (a). This is why the column packing step matters next.
- Work: in-circuit challenges with the gamma-powers change, then DEEP/fold/final, then the ring/norm gate block with a
  copy argument. Each step needs prover, verifier, tamper tests and anvil runs.

### Housekeeping in this commit
- Removed the two Cargo.lock files that slice 5 committed by accident.
- Removed the FPL_DBG debug hook from wire2_main.rs. The cleaned prover reproduces the fixture proof byte for byte.

## 22. M4 slice 6: inner challenges in the circuit (gamma powers + fixed-row bindings), measured

This pass did step 1 of the section 21 plan: put the challenges in the circuit and switch the inner proof to gamma powers. Step 2 is
**not done**: DEEP, fold and the final-polynomial check, accumulated in the leaf blocks. The challenges are now proven
and bound to public values, but no constraint uses them yet. So the outer proof still does **not** check the inner DEEP/FRI
arithmetic or the ring/norm gates. That means this is still not a complete recursive verification.

**Inner proof change (m3, Poseidon mode only).** In Poseidon mode, each challenge is now one field element, `h2f(keccak(h, k))`, and
the DEEP batching weights are powers of a single challenge: `gamma_k = g^(k+1)`, with `g = fh(h, 1000)`. Before, each weight
was a separate hash. With powers, the gz-weight is g times the z-weight, which is what lets the planned linear DEEP/fold
accumulation work (section 21). The extra soundness loss is at most about (2·ncol+2)/|F|, which is negligible at |F| ≈ 2^251. The
Keccak mode is unchanged. The inner self-tests still pass (`tests_failed=0` for lb6 Q1, Q14 and Q27).

**Outer circuit.**
- The public input grows from 5 to 10 values: R0 R1 R2 HF H0, then HR2 HOOD Z G B0.
- Three new "challenge fork" blocks (op 8, no flag columns) compute `hash2`-style Poseidon forks: `(HR2,4,2) -> Z`,
  `(HOOD,1000,2) -> G`, `(HOOD,5,2) -> B0`.
- Fixed-row boundary constraints `alpha_(33+i)·(col_i(x) - target_i)/(x - omega^row_i)` tie the cells together. They bind
  the transcript chain right after R2 to HR2, the chain right after the OOD values to HOOD, each fork's inputs to the
  public value or constant, and each fork's output to Z, G or B0. That is 14 bindings in total.
- No new columns were added, so the bytes opened per query are unchanged.
- The binding layout (row, column, public index or constant) is fixed at deployment in the verifier's constructor, the
  same way as rootPre. The prover does not choose it.

**Measured on anvil.** All runs used 4 real signatures, Poseidon/logUp inner proofs at inner b64 with pow 20, and outer pow 20.
Proving ran on the brain with FPL_GPU=1, with other load on the machine.

| profile | config | inner blocks (padded) | outer rows | prove s (wall) | peak RSS | txs | verify gas total | max gas / tx | calldata total (max / tx) |
|---|---|---|---|---|---|---|---|---|---|
| (b) conjectured | b64 Q14, 2 chunks | 5,922 (8,192) | 2^20 | 132.9 (135.1) | 7.45 GB | 2 | 8,795,035 | 4,411,037 | 152,296 B (76,356 B) |
| (a) provable | b64 Q27, 3 chunks | 11,187 (16,384) | 2^21 | 276.3 (284.3) | 14.66 GB | 3 | 17,089,775 | 5,716,564 | 298,636 B (99,748 B) |

- Every verify transaction had status 1. In the (a) run, only the last chunk emitted Accepted.
- Compared with section 20 at the same configs:
  - (b): +365,964 gas (+4.3%).
  - (a): +568,035 gas (+3.4%).
  - Calldata is about the same.
- The extra gas comes from the 14 binding terms in the OOD check. Each one costs an SLOAD plus a modexp inverse.
- Deploying StarkVerifierW2 now costs 4,732,621 gas, up from about 3,523,700, because the binding table is stored.
- Batch-inverting the binding denominators is an obvious later saving. It was not measured this pass.

**Tamper tests.** forge, test/StarkVerifierW2.t.sol, 33 tests in total:
- 32/32 pass on the 2^17 fixture.
- On the full-size (b) chunks, the honest, staged, tampered, binding and challenge tests pass.
- The new tests reject: a wrong HR2, HOOD, Z, G or B0 public value; a binding layout shifted by one row; and a full prover
  cheat that feeds a wrong Z into the fork. For that cheat the prover itself reports `h_low=false`, and the verifier rejects it.
- Full-size cheats:
  - (b): `--cheat 2` (wrong query index), one transaction, 145,736 B. The prover reported `h_low=false`, and the verifier rejected it.
  - (a): `--cheat 3` (wrong transcript input), 3 chunks. The prover reported `h_low=false`, and the verifier rejected each of the 3 chunks
    on its own.
  - On the 3-chunk (a) proof, `testStagedChunksAccept` correctly reports "not accepted", because it submits only 2 of the 3 chunks.
    The anvil run above submitted all 3, and only the third chunk emitted Accepted.

**Still open, in order:**
1. DEEP, fold and the final-polynomial check, accumulated in the leaf blocks, using the section 21 design. That design is
   now unblocked: Z, G and B0 are proven values in the circuit, and the weights are powers of G.
2. The ring/norm gate block.
3. Packing the fixed columns, aiming for 1 tx for (b).

## 23. M4 slice 7 (step 2A): query point y, y^8, inner fin as a public periodic column, Horner block per query

This is sub-slice A of step 2 (section 22). It does **not** yet check DEEP or the fold: that comes in B (inverses and fold
weights as checked hints) and C (leaf accumulation and the final equation e == fin(y^8)). After A the circuit computes,
for every query, y = 3·wn^j and fin(y^8) from the proven index bits and the transcript-bound fin, but nothing compares
fin(y^8) with a folded DEEP value yet.

**Inner proof (m3 dump2):** an "I" line with the inner final-polynomial coefficients, and one Horner block (op 9) per query
after the index-range block. The inner proof itself is unchanged.

**Outer circuit:**
- 2 new witness columns: YY (y) and Y8 (y^8).
- 6 new setup columns: WW and W8 (wn^(2^d) and its 8th power on main-tree path blocks, 1 elsewhere), YR (reset at the
  query's first leaf block and at row 0), HS (Horner rows), FN (fin transcript blocks), Z0 (accumulator zero start).
- 1 new periodic column FP (period 128). Rows 0..L-1 hold fin in Horner order, from the **public** fin list. The verifier
  evaluates it at z^(T/128) by barycentric interpolation, with one batched inversion.
- 8 new transition constraints (alpha 33..40):
  - YY and Y8 are constant inside a block. At a block boundary, y <- y·(1 + d·(W - 1)), reset to 3 and 3^8.
  - Horner: AC' = AC·Y8 + FP on the HS rows, with AC = 0 at Z0.
  - Fin binding accumulator: AC' = AC·rho + a0 across the fin transcript blocks.
- 1 new fixed-row binding (kind 254). It ties the accumulator at the last fin block to Horner(fin, rho), computed on-chain
  from the public fin. rho = keccak(pub, fin) is drawn after HF (which commits the in-circuit transcript cells) and fin are
  fixed. The public fin is also hashed into the outer transcript before the alphas.
- Proof struct: + innerFin (64 values). The verifier is now 28 committed columns (11 witness + 17 setup), and the ood
  vector has 60 entries.

**Measured on anvil.** All runs used 4 real signatures, Poseidon/logUp inner proofs at inner b64 with pow 20, and outer
pow 20. Proving ran on the brain with FPL_GPU=1. In this pass the full-size runs overlapped each other on the brain (the
b honest run shared the machine with the two cheat runs for its last minutes), so the prove times are wall-clock under
load, not clean timings.

| profile | config | inner blocks (padded) | outer rows | prove s (wall) | peak RSS | txs | verify gas total | max gas / tx | calldata total (max / tx) |
|---|---|---|---|---|---|---|---|---|---|
| (b) conjectured | b64 Q14, 2 chunks | 5,936 (8,192) | 2^20 | 420.8 (424.6) | 9.82 GB | 2 | 10,726,124 | 5,372,902 | 187,496 B (93,924 B) |

- Compared with section 22 at the same config, (b) costs +1,931,089 gas (+22%) and +35,200 B of calldata (8 more columns
  opened per query, plus fin).
- StarkVerifierW2 now costs 5,434,781 gas to deploy.

**Tamper tests (forge, 36 tests).**
- 36/36 pass on the 2^17 fixture, including the new tests: a wrong public fin coefficient, a fin list one coefficient
  short, a prover that flips one direction bit in the y product (index bits unchanged; the prover reports h_low=false),
  and a prover that publishes a wrong fin (h_low=false, and the binding fails).
- Full size: on the (b) chunks, the honest, staged, tampered, binding, challenge and wrong-inner-fin tests pass.
- Full-size cheat (b): `--cheat 5` (one flipped bit in the y product), 2 chunks. The prover reported h_low=false, and the verifier rejected
  each chunk.
- (a) b64 at 3 tx: see the addendum below.

One brain run note: the brain binary printed the wrong vector into the JSON "innerFin" field. A shadowed variable printed
the outer final coefficients instead; the proof itself used the inner fin. This is fixed in source, and the full-size JSONs
were restored from the dump's I line (tools: /workspace/pqw4/fixfin.py, not committed). The fixture proofs were regenerated
with the fixed binary.

**Next:** B (iz_t, igz_t, kappa_t as product-checked hints), then C (leaf accumulation and e == fin(y^8)).

**Addendum: (a) b64 at 3 tx (measured after the first slice 7 commit).**

| profile | config | inner blocks (padded) | outer rows | prove s (wall) | peak RSS | txs | verify gas total | max gas / tx | calldata total (max / tx) |
|---|---|---|---|---|---|---|---|---|---|
| (a) provable | b64 Q27, 3 chunks | 11,214 (16,384) | 2^21 | 406.3 (416.8) | 19.39 GB | 3 | 20,624,222 | 6,876,012 | 363,084 B (121,316 B) |

- Every verify transaction had status 1, and only the third chunk emitted Accepted.
- Compared with section 22, (a) costs +3,534,447 gas (+20.7%) and +64,448 B of calldata.
- Each chunk is still under 128 KiB, with 9,756 B of headroom at the largest.
- On each of the 3 (a) chunks, the honest, tampered, binding, challenge and wrong-inner-fin tests pass (21/21 per chunk).
  The wrong-inner-fin test is the full-size wrong-fin tamper.
- The full-size (a) prover cheat with a wrong fin (`--cheat 6`) was stopped by PID to leave time for the honest (a) run,
  so it was **not** measured. Wrong-fin is covered at full size by the public-fin tamper above, and at fixture size by
  the prover cheat.

## 24. M4 slice 8: packing the setup columns (17 -> 12), measured

This pass chose packing before B, because (a) had only 9,756 B of headroom under 128 KiB per transaction. B (inverse and
kappa hints) is **not** in this pass.

**What was packed (12 setup columns, down from 17; witness unchanged at 11):**
- **e0, e1, e2, e3 -> one column EB.**
  - The path-end root binding becomes last·path·eb·(s0 - Q(eb)). Q interpolates R0, R1, R2 at eb = 1, 2, 3, and eb = 0
    means no binding. The constraint degree is last + 4, the same bound as before.
  - The transcript checks that used e1, e2 (blocks 1 and 2 absorb R1, R2) and e3 (the nonce block ends at HF) are now 3
    fixed-row bindings. Block 0 was already bound by the row-0 boundary constraint.
- **YR -> NEW.** y and y^8 are now accumulated on the comp-tree path, the last of the three trees, so the reset can use
  the existing NEW flag (every leaf start). The prefix blocks carry the last query's y, so the wrap-around row stays
  consistent.
- **Z0 folded into HS and FN.**
  - HS = 2 on the first Horner row makes that step AC' = FP, with no zero start needed.
  - FN = 2 on the first fin block makes that step AC' = a0.
  - Both constraints stay at degree <= 4 (+ last).
- The bytes opened per query drop by 5 x 8 x 32 = 1,280 B. The ood vector drops from 60 to 50 values. There are now 18
  bindings.

**Measured on anvil.** All runs used 4 real signatures, inner b64, pow 20, outer pow 20, on the brain with FPL_GPU=1.
The honest runs ran one at a time with nothing else of mine on the brain (cheat jobs ran only after both honest runs), so
the prove times are clean wall-clock.

| profile | config | inner blocks (padded) | outer rows | prove s (wall) | peak RSS | txs | verify gas total | max gas / tx | calldata total (max / tx) |
|---|---|---|---|---|---|---|---|---|---|
| (b) conjectured | b64 Q14, 2 chunks | 5,936 (8,192) | 2^20 | 139.5 (141.8) | 8.37 GB | 2 | 9,922,212 | 4,971,139 | 169,384 B (84,772 B) |
| (a) provable | b64 Q27, 3 chunks | 11,214 (16,384) | 2^21 | 312.4 (321.1) | 16.46 GB | 3 | 19,060,288 | 6,358,993 | 328,428 B (109,732 B) |

- Against section 23, (b) costs -803,912 gas (-7.5%) and -18,112 B of calldata.
- Against section 23, (a) costs -1,563,934 gas (-7.6%) and -34,656 B of calldata. The largest (a) transaction is now
  109,732 B, which leaves **21,340 B of headroom** under 128 KiB for C (up from 9,756 B).
- Every verify transaction had status 1, and only the last (a) chunk emitted Accepted.
- Deploying the verifier costs 5,531,759 gas (+3 bindings in storage).
- (b) in 1 tx: not attempted. The two chunks total 169,384 B, and a single transaction saves only the second header and
  the shared Merkle nodes. By that arithmetic (an estimate, not measured), 1 tx would still be well over 131,072 B, so
  (b) stays at 2 tx.
- The slice 7 (b) prove time (420.8 s) was measured under load. The clean 139.5 s here is not a like-for-like speed-up.

**Tamper tests (forge, 36).**
- 36/36 pass on the regenerated 2^17 fixture. testTamperedSetupOodRejected now tampers sv at z (index 18 in the new
  layout), because index 19 (WW at z) only enters DEEP; that tamper is still rejected, just by a later check.
- Full size, on the (b) chunks: the honest, staged, tampered, binding, challenge, public-root and inner-fin tests pass
  (24/24).
- Full size, on each of the 3 (a) chunks: the same set passes (23/23 per chunk).
- Full-size prover cheats. Both ran only after the honest runs had finished.
  - (b): `--cheat 5` (one flipped bit in the y product), 2 chunks. The prover reported h_low=false, and the verifier
    rejected both chunks.
  - (a): `--cheat 6` (wrong public fin), 3 chunks. The prover reported h_low=false, and the verifier rejected all 3 chunks.

**Next:** B (iz_t, igz_t, kappa_t as product-checked hints). B will add witness columns, and the 21,340 B of headroom in
(a) is the budget for B and C together.

## 25. M4 slice 9 (step 2B): DEEP inverse and fold-weight hints with product checks, measured

This is sub-slice B of step 2. For every query, the prover now supplies the 24 per-point values that C will need, and
the circuit checks each one with a single product constraint:
- iz_t = 1/(x_t - Z) and igz_t = 1/(x_t - wi·Z), for t = 0..7, where x_t = y·zeta^t and wi is the inner trace root;
- kappa_t, the fold-8 weight of point t, from kappa_t·(r·zeta^(-t) - 1) = (r^8 - 1)/8 with r = B0/y. This is the closed
  form of fold8's sum over m of (r·zeta^(-t))^m / 8, checked against the inner verifier's fold8.

**No new columns.** The hints live in the existing Horner block of each query, in cells that were free:
- VV is unconstrained outside range blocks. Rows 0..7 hold iz_t, rows 8..15 hold igz_t, and rows 16..23 hold kappa_t.
- A0 and A1 are block constants and are not used by any other constraint in the Horner block. They hold 1/y and 1/y^8,
  checked by A0·y = 1 and A1·y^8 = 1 on row 24. That way r = B0·A0 and r^8 = B0^8·A1 stay at degree 1.
- The row patterns (zeta^t, zeta^(-t), wi and the row selectors) are 6 sparse **periodic** columns. The verifier
  evaluates them at z^(T/128) over 25 rows with one batched inversion, so they are not committed and not opened per query.
- The block selector is HS, the Horner-row flag, which is nonzero only in Horner blocks.
- There are 4 new transition constraints (alpha 41..44). The highest degree is 3 trace columns + 1 periodic, inside the
  existing bound. Bindings now start at alpha 45.
- The proof bytes are unchanged apart from Merkle and FRI variance, so (a) keeps its room for C.

After B, the values that C combines are all proven in the circuit: y, y^8, fin(y^8), iz_t, igz_t, kappa_t, Z, G, B0.
What is still missing is C: the weighted leaf accumulation and the per-query equation e == fin(y^8).

**Measured on anvil.** All runs used 4 real signatures, inner b64, pow 20, outer pow 20, on the brain with FPL_GPU=1.
The honest runs ran one at a time, with no other jobs of mine on the brain. The cheats ran afterwards.

| profile | config | inner blocks (padded) | outer rows | prove s (wall) | peak RSS | txs | verify gas total | max gas / tx | calldata total (max / tx) |
|---|---|---|---|---|---|---|---|---|---|
| (b) conjectured | b64 Q14, 2 chunks | 5,936 (8,192) | 2^20 | 143.5 (145.8) | 8.37 GB | 2 | 10,002,977 | 5,004,775 | 168,040 B (84,132 B) |
| (a) provable | b64 Q27, 3 chunks | 11,214 (16,384) | 2^21 | 314.1 (322.9) | 16.46 GB | 3 | 19,224,292 | 6,416,803 | 327,532 B (109,636 B) |

- Every verify transaction had status 1, and only the last (a) chunk emitted Accepted.
- Against section 24, B costs +80,765 gas for (b) (+0.8%) and +164,004 gas for (a) (+0.9%). That is the hint-column
  evaluation and 4 constraints in each transaction's OOD check.
- Calldata is unchanged within Merkle and FRI variance. The largest (a) transaction is 109,636 B, which leaves
  **21,436 B of headroom** under 128 KiB for C.
- Deploying the verifier costs 5,890,997 gas.

**Tamper tests (forge, 38).**
- 38/38 pass on the regenerated 2^17 fixture. The new prover cheats are a wrong inverse hint (`--cheat 7`: iz_0 + 1) and
  a wrong fold-weight hint (`--cheat 8`: kappa_0 + 1). Both report h_low=false and are rejected.
- Full size: the honest, staged, tampered, binding, challenge, public-root and inner-fin tests pass, 24/24 on the (b)
  chunks and 23/23 on each (a) chunk.

- Full-size prover cheats. Both ran only after the honest runs had finished.
  - (b): `--cheat 7` (wrong iz hint), 2 chunks. The prover reported h_low=false, and the verifier rejected both chunks.
  - (a): `--cheat 8` (wrong kappa hint), 3 chunks. The prover reported h_low=false, and the verifier rejected all 3 chunks.

**Next: C.** Accumulate S_t (the leaf values weighted by powers of G) and C_t in the leaf absorb blocks. The inner leaf
layout will need padding so that each point's values start at an even position. Then check
e = sum over t of kappa_t·v_t == fin(y^8) per query, where v_t comes from S_t, C_t, iz_t, igz_t and the per-proof
constants Kz, Kg, Kc.

## 26. M4 slice 10 (step 2C1): carried weight register, extra OOD points, inner gamma reversal + leaf padding, Kzc/Kg in the circuit, measured

C was split in two (approved). This is C1: everything C2 needs is now in place and checked, but the leaf accumulation
and the per-query equation e == fin(y^8) are not yet wired. As with A and B, the new values are bound but not yet used.

**Inner proof (m3) changes.** The inner verifier was updated to match. All inner self-tests pass (tests_failed=0) at lb 2, 3, 4, 6 and at the
two full-size dumps.
- **Gamma reversal.** gam[2c] = G^(2(ncol+1-c)+1), gam[2c+1] = G·gam[2c], comp gam[2ncol] = G^3, gam[2ncol+1] = G. Each leaf
  segment's weighted sum is now a Horner pass in G^2, so C2 needs no column of powers of G. All exponents are distinct, so the
  DEEP combination stays a random linear combination in G.
- **OOD transcript order** is now (oz, hz, ogz), so Kzc = Σ gam[2c]·oz_c + G^3·hz0 + G·hz1 is ONE Horner pass over
  ncol+2 consecutive transcript blocks, times G. Kg = Σ gam[2c]·ogz_c is G^5 times one Horner pass over the ogz blocks.
- **Leaf padding.** The main and aux trees get a zero column when their width is odd, so each point's values start at
  an even position, which lines them up with the outer 2-value absorb blocks. The inner verifier checks the pad slots are zero.

**Outer circuit (wire2) changes.**
- **Carried weight register RG** (new witness column). It has period 24 everywhere except Horner rows 104..127, where the gate
  KX = 1 switches it off, so each query has its own run. On Horner rows 0..7 (selector = HS times a row-0..7 mask built from
  the existing hint periodics, with no new periodic column):
  RG = kappa_t·(iz_t + G·igz_t) (lambda_t), RG(+8) = kappa_t·iz_t (mu_t), RG(+16) = kappa_t·igz_t (nu_t).
  The prover fills each run backwards to the previous Horner block, cyclically, so every row of the query (including its leaf
  blocks) sees all 24 weights at a fixed phase, which is what C2 reads.
- **Extra OOD points.** The register needs rows +8, +16 and +24, so VV is also opened at g^8·z and g^16·z, and RG at
  g^8·z, g^16·z and g^24·z. That adds 5 OOD values plus 5 for the new columns at z and 3 at gz, for 63 in total. The DEEP step
  now has 5 denominators per point (z, gz, g^8 z, g^16 z, g^24 z), still with one batched inversion per transaction. These are
  header values: they add no bytes per query.
- **Kzc and Kg in the circuit.** KZ and KG are new constant witness columns. Setup column KN (2 = segment start, 1 = continue)
  runs the Horner in G^2 in AC over the OOD transcript blocks. On the last row of each segment, KX = 2 binds KZ = G·AC and
  KX = 3 binds KG = G^5·AC. Those are the same transcript blocks that the sponge absorbs and that are bound to HOOD, so
  Kzc and Kg are derived from the inner transcript, not supplied by the prover.
- Columns: witness 11 -> 14 (RG, KZ, KG), setup 12 -> 14 (KX, KN). There are 10 new constraints (alpha 45..54), and
  bindings now start at alpha 55. The highest degree is 4 (KX^3·AC), inside the existing bound.

**Measured on anvil.** All runs used 4 real signatures, inner b64, pow 20, outer pow 20, on the brain with FPL_GPU=1.
The honest runs ran one at a time, with no other jobs of mine on the brain. The cheats ran afterwards.

| profile | config | outer blocks (padded) | outer rows | prove s (wall) | peak RSS | txs | verify gas total | max gas / tx | calldata total (max / tx) |
|---|---|---|---|---|---|---|---|---|---|
| (b) conjectured | b64 Q14, 2 chunks | 5,992 (8,192) | 2^20 | 169.2 (171.9) | 9.85 GB | 2 | 11,369,418 | 5,688,746 | 187,592 B (94,148 B) |
| (a) provable | b64 Q27, 3 chunks | 11,322 (16,384) | 2^21 | 364.0 (374.3) | 19.41 GB | 3 | 21,772,659 | 7,261,946 | 362,764 B (121,092 B) |

- Every verify transaction had status 1, and only the last chunk of each profile emitted Accepted.
- Against section 25: (b) +1,366,441 gas (+13.7%), (a) +2,548,367 gas (+13.3%). The main costs are 2 more leaf columns per tree (14 values each
  instead of 11 and 12) and 5 DEEP denominators instead of 2 per point.
- Bytes: the 5 new opened columns cost about 1.3 KB per query. The largest (a) transaction is 121,092 B, which leaves
  **9,980 B of headroom** under 128 KiB for C2.
- Deploying the verifier costs 6,499,160 gas.

**Tamper tests (forge, 41).**
- 41/41 pass on the regenerated 2^17 fixture (logC 12). The new tests are a wrong register value (`--cheat 9`: lambda_0 + 1,
  with the cycle kept consistent so that only the anchor check can catch it), a wrong Kzc (`--cheat 10`: KZ + 1), and a
  tampered RG(g^24 z) OOD value. The two cheats report h_low=false and are rejected, and the tampered OOD value reverts with "ood".
- Full size: 41/41 with the (b) chunks loaded as the main and staged proofs, and 41/41 with each of the 3 (a) chunks as the main proof.
- Full-size prover cheats, run after the honest runs had finished:
  - (b): `--cheat 9` (wrong register anchor), 2 chunks: the prover reported h_low=false, and the verifier rejected both chunks.
  - (a): `--cheat 10` (wrong Kzc), 3 chunks: the prover reported h_low=false, and the verifier rejected all 3 chunks.

**Next: C2.** Use the register in the leaf blocks. For each point t, accumulate the main/aux segment Horner sums S_t and the comp
term C_t, weighted by RG at the matching phase (lambda_t, mu_t). Accumulate Σmu_t and Σnu_t, then check, in the Horner block,
e = Σ(lambda_t·S_t + mu_t·C_t) − Kzc·Σmu_t − G·Kg·Σnu_t == fin(y^8). The padding zero in an odd segment shifts that segment's
Horner by a known factor of G^2. Room in (a) is the headroom above, and C2's extra columns will be measured against it.

## 27. M4 slice 11 (step 2C2): leaf accumulation with the carried register and e == fin(y^8) in the circuit, measured

With C2 in place, the outer circuit now does the inner query check end to end for every query: the inner leaf values,
Merkle paths, query point, DEEP quotients, fold-8 and the final polynomial. Each query must satisfy
e = sum over t of kappa_t·v_t == fin(y^8), where every input is either absorbed by the sponge or proven in the circuit.

**Inner proof (m3) change.** The pad column is now a LEADING zero (when a tree's width is odd), so a point's Horner sum in G^2 is exact.
The inner verifier was updated to match, and the inner self-tests pass (tests_failed=0) on the honest dumps. The dump header now
carries "mwp awp aw" (the padded main and aux widths and the aux width).

**Equation.** With the reversed gammas from section 26, for each point t:
e = sum_t [c1·lambda_t·HM_t + c2·lambda_t·HA_t + G·mu_t·HC_t] - sum_t [Kzc·mu_t + G·Kg·nu_t], where c1 = G^(5+2aw), c2 = G^5.
HM_t, HA_t and HC_t are point t's Horner sums in G^2 over the main, aux and comp leaf values.

**Circuit.**
- **Register.** The period is now 32 instead of 24, and the gate is off on Horner rows 96..127. Rows 0..7 hold c1·lambda_t,
  8..15 hold c2·lambda_t, 16..23 hold G·mu_t and 24..31 hold nu_t. Each is anchored on Horner rows 0..7 against the B hints.
  The cycle now uses RG at g^32·z (one more OOD value, so 6 DEEP denominators per point).
- **HH** (new witness): the per-point Horner over the leaf pair blocks, HH' = HH·G^4·(1 - SV') + G^2·a0' + a1'.
  It is constant inside the NEW and ABS blocks. SV was free in leaf blocks and now marks point starts, so no new flag column is needed.
- **EA** (new witness): EA' = EA·(1 - [KX = 1]) + ES·RG·HH. ES (new setup column) is 1 on row tau of each point-end leaf block,
  where tau is the register phase of that point's weight (t, 8+t or 16+t, and 32 for tau = 0). Because 128 ≡ 0 mod 32, the row is
  the same in every query. EA is forced to zero on the reset rows, so each query starts from 0.
- **T and the final check.** On Horner rows 0..7, HH accumulates T = sum(Kzc·mu_t + G·Kg·nu_t) from RG(+16) and RG(+24),
  starting from HH = 0 at row 0. On Horner row lf-1, ES = 2 checks EA - T == AC(next row), which is fin(y^8).
- Columns: witness 14 -> 16 (HH, EA), setup 14 -> 15 (ES). 6 new constraints (alpha 56..61), plus 1 for the 4th register
  anchor. NA = 62, and bindings start at alpha 62. The highest degree is 4 trace columns + 1 periodic, inside the existing bound.
- aw is fixed by the circuit shape, like rootPre. It is deployed packed in the constructor's logC argument (bits 8 and up), which
  keeps the constructor signature unchanged.

**Measured on anvil.** All runs used 4 real signatures, inner b64, pow 20, outer pow 20, on the brain with FPL_GPU=1.
The honest runs ran one at a time, with no other jobs of mine on the brain. The cheats ran afterwards.

| profile | config | outer blocks (padded) | outer rows | prove s (wall) | peak RSS | txs | verify gas total | max gas / tx | calldata total (max / tx) |
|---|---|---|---|---|---|---|---|---|---|
| (b) conjectured | b64 Q14, 2 chunks | 5,992 (8,192) | 2^20 | 451.0 (455.0) | 10.73 GB | 2 | 12,065,306 | 6,055,724 | 198,792 B (99,908 B) |
| (a) provable | b64 Q27, 3 chunks | 11,322 (16,384) | 2^21 | 875.4 (890.4) | 21.15 GB | 3 | 23,115,077 | 7,727,384 | 385,068 B (128,484 B) |

- (b) stays at **2 transactions**. Every verify transaction had status 1, and only the last chunk emitted Accepted.
- Against section 26, (b) costs +695,888 gas (+6.1%) and +11,200 B of calldata (max per tx 94,148 -> 99,908 B).
- **Prove time caveat:** the (b) prove time (451 s against 169 s in section 26) was measured while the brain was under memory pressure
  from processes that are not mine (about 103 to 110 GB of 123 GB in use, and swap full). No other job of mine was running. The time is
  as measured, but it is not comparable to section 26.
- **Contract size:** the verifier's runtime is now 25,474 B, over the EIP-170 limit of 24,576 B. Anvil was run with
  --disable-code-size-limit on the forge script (anvil itself already had a raised limit). Before a real deployment, the verifier has to be split,
  for example by moving the slice 10/11 OOD constraint functions into a library or a helper contract. Deploying it costs 6,931,916 gas ((b) run).
- **(a) stays at 3 transactions.** The largest is 128,484 B, which is **2,588 B under 128 KiB**, so packing was not needed and the
  chunk count did not change. Against section 26, (a) costs +1,342,418 gas (+6.2%). Every transaction had status 1, and only the last emitted Accepted.
  The (a) honest run was alone (none of my other jobs were running) but under the same external memory pressure: 875 s, against 364 s in section 26.

**Tamper tests (forge, 43).**
- 43/43 pass on the regenerated 2^17 fixture. New tests:
  - **Wrong leaf value with a valid Merkle path.** The inner prover runs with FPL_CHEAT_LEAF=1, which adds 1 to every even LDE
    position of main column 0 BEFORE committing, so every opened path is valid. The outer prover reports h_low=false and the proof is rejected.
  - **Tampered EA at z.** Reverts with "ood".
  - All the earlier prover cheats (1..10, including a wrong fin with `--cheat 6`) report h_low=false and are rejected.
- Full size: 43/43 pass with the (b) chunks loaded as the main and staged proofs, and 43/43 with each of the 3 (a) chunks as the main proof.
- Full-size prover cheats, run only after both honest runs had finished:
  - (b): wrong leaf value with a valid Merkle path (inner FPL_CHEAT_LEAF=1), 2 chunks. The prover reported h_low=false, and the verifier rejected both chunks.
  - (a): the wrong-fin cheat (--cheat 6) was started but stopped by exact PID before it finished, for time (the brain was under external
    memory pressure). The wrong fin was rejected on the small fixture only.

**What remains: the ring/norm gate block and its copy argument.** The outer circuit now checks that the inner FRI and DEEP
openings are consistent with the inner commitments and the inner final polynomial. It does NOT yet check the inner AIR itself
at the inner OOD point, that is, the inner verifier's "ood" step: comp_at(z) == hz0 + z^NN·hz1. That step needs:
1. **Inner AIR constraints at z, in the circuit.** The bits AIR (norm: bit decompositions of s1 and s2 and the squared-norm bound) and the
   logup AIR (ring: s1 + s2·h = c mod q via NTT-free products) evaluated over oz and ogz (89 columns at z and g·z). This is the
   ring/norm gate block: one or more fixed blocks per proof that take the oz/ogz values (already absorbed as transcript blocks and
   held in AC/KN Horner form) as gate inputs.
2. **Copy argument.** The gate block must read the SAME oz/ogz values that the transcript blocks absorb. The plan is a permutation/logup
   copy argument between the transcript blocks (where each value is absorbed) and the gate block's input cells, with a challenge drawn
   after both are committed. Alternatively, the gate inputs can be re-absorbed into a second sponge whose digest is bound to HOOD.
3. **Inner challenges ch0, ch1 (logup) and alpha (composition)** derived in the circuit from the transcript (like Z, G and B0 in
   section 22), plus the public-signature term pubs(sigs, ch0), z^NN, and the vanishing and boundary quotients at z.
4. **Measure the size.** Its cost is per proof, not per query (one gate block set per proof), so it should add rows rather than
   per-query bytes. The per-transaction calldata impact still has to be measured.

## 28. M4 slice 12 (step D1): inner challenges ch0, ch1 and alpha in the circuit, and the EIP-170 split, measured on the small fixture

**Ring/norm gate block split.** The remaining work, the inner verifier's "ood" step comp_at(z) == hz0 + z^NN·hz1 in the circuit, is split into:
- **D1 (this slice):** the inner logup challenges ch0 = fh(HR0, 1), ch1 = fh(HR0, 2) and the composition challenge alpha = fh(HR1, 3), derived in the circuit from the inner transcript.
- **D1b:** the public-signature term pubs(sigs, ch0) (per signature: h(ch0), c(ch0), bound; plus ch0^512 + 1) and z^NN. Both are per-proof scalars. z^NN and ch0^512 + 1 are 9 squarings each in the verifier, from the bound pubs Z and ch0. The per-signature Horner terms need the signature data (h, c) on-chain and bound to H0. H0 is a Poseidon hash over 8,224 bytes today, which would be far too expensive to recompute in Solidity. The plan is to make the inner seed h0 a Keccak hash reduced into the field (the outer circuit only starts from pub[4], so this costs nothing in the circuit), check it in the verifier, and run the Horner terms there. The calldata (about 8.2 KB) goes in one staged transaction, not in every chunk. Not built or measured yet.
- **D2:** the gate block that evaluates the inner bits and logup AIR over oz/ogz (89 columns at z and g·z) and checks comp_at(z) against hz0 + z^NN·hz1.
- **D3:** the copy argument.

**Copy-argument choice (D3).** Re-absorb the gate-input cells into a second Poseidon sponge and bind its digest to HOOD (pub[6]). The circuit already has the sponge, block-chaining and fixed-row binding machinery, so this adds no new argument type, no extra challenge round and no extra committed column. A logUp/permutation argument would need a challenge drawn after commitment, plus a new running-sum column with its own OOD values.

**Circuit change (D1).** It uses the same mechanism as section 22. pub grows from 10 to 15: pub[10..14] = HR0, HR1, ch0, ch1, alpha.
- HR0 and HR1 (the transcript state after absorbing R0, and after R1) are bound to row 127, column 0 of transcript blocks 0 and 1.
- Three fork blocks were added at the end: (HR0, 1) -> ch0, (HR0, 2) -> ch1, (HR1, 3) -> alpha. Each fork block has a first-row state binding, the k and capacity constants, and a last-row output binding.
- Result: 3 new blocks (the small fixture goes from 662 to 665 blocks, still padded to 1,024), 14 new fixed-row bindings, no new columns and no new constraint types. The verifier now accepts binding kinds up to 14.

**EIP-170 split.** The slice 10/11 OOD constraint groups (cK, cL) moved into a linked library, StarkW2Ood. Each is called once per verification, not per query.
- Verifier runtime: 23,950 B (626 B under the 24,576 B limit). Library: 2,742 B.
- It was deployed and verified on anvil WITHOUT --code-size-limit or --disable-code-size-limit.
- Before the split, the D1 verifier was 25,466 B. Setting optimizer_runs to 1 alone made it 25,513 B, so that did not help.

**Measured (small 2^17 fixture only: inner b64 Q1 pow 8, outer b16 Q16 pow 8, anvil, 2 chunks).** Baseline = the section 27 contract with the section 27 fixture chunks. After = D1 plus the split, with the regenerated fixture.

| | verify gas total | per tx | calldata total (per tx) | verifier deploy gas |
|---|---|---|---|---|
| section 27 | 12,448,125 | 6,242,196 / 6,205,929 | 201,704 B (101,220 / 100,484) | 6,931,924 |
| D1 + split | 12,953,699 | 6,488,553 / 6,465,146 | 203,048 B (101,732 / 101,316) | 7,570,816 + 646,470 library |

- That is +505,574 gas (+4.1%) and +1,344 B of calldata over 2 transactions. D1 and the split were not measured separately.
- Single-transaction small honest proof: 11,766,047 gas, 193,092 B, status 1.
- **Full-size (a) and (b) were NOT measured in this pass.** The brain had only 26 to 27 GB available, because qwen4:office was loaded again by another client and gpt-oss:120b is serving the researcher. The rule for this pass was to keep about 25 GB free, so no full-size prove ran. The full-size (a) wrong-fin cheat (--cheat 6) from section 27 is also still outstanding. Expect about 160 B of extra header per chunk (5 more pub words), plus the binding words in the header. Whether (a) still fits in 3 chunks (2,588 B of room) must be measured.

**Tamper tests (forge).** 49/49 pass on the regenerated 2^17 fixture (43 earlier tests plus 6 new):
- wrong HR0, HR1, ch0, ch1 or alpha public (each rejected)
- a prover cheat that feeds ch0 + 1 (the dump's pub[12] changed): the prover reports h_low=false and the verifier rejects it.

All 11 earlier prover cheats were regenerated against the new layout. Each reports h_low=false and is rejected, and the staged 2-chunk honest proof is accepted.


## 29. M4 slice 13 (step D1b): Keccak inner seed checked on-chain, staged signature data and the public-signature terms, measured

**Inner seed.** In Poseidon mode the inner transcript seed is now h0 = keccak256("fpl-m3-ring" || "logup" || u256(lb) || u256(nq) || u256(pow) || pub_bytes(sigs)) mod 2^251, which is canonical because it is below P. The outer circuit only starts from pub[4] = H0, so this costs nothing in the circuit. Inner self-tests pass (tests_failed=0) on the honest dumps.

**Staged signature transaction.** The new function `stageSigs(bytes sigs, ch0, Z)` takes the 8,224 B of signature data (4 x 2,056 B: 512 x u16 h, 512 x u16 c, and an i64 bound) in ONE transaction. It:
- recomputes H0 from the bytes;
- computes the public-signature terms, per signature h(ch0), c(ch0) and the bound, then ch0^512 + 1, then Z^512 (14 values);
- stores them under key = keccak(H0, ch0, Z).

Every chunk now requires keccak(pub[4], pub[12], pub[7]) to be staged ("sigs"), which ties the in-circuit seed and ch0 to these exact signatures. The inner parameters are packed into the constructor's logC argument: aw in bits 8.., inner pow in bits 24.., inner nq in bits 32.., and inner lb = logC - 6. The terms are stored for D2. Nothing in the outer constraints reads them yet.

**EIP-170.** The signature code is in a linked library, StarkW2Sig. The slice 7 and slice 9 constraint groups (cE, cH) moved into StarkW2Ood, so the verifier stays under the limit.

| contract | runtime size |
|---|---|
| StarkVerifierW2 | 23,692 B (884 B under 24,576) |
| StarkW2Ood | 4,297 B |
| StarkW2Sig | 1,096 B |

Deploy gas: verifier 7,515,537; StarkW2Ood 983,470; StarkW2Sig 290,789.

**Measured on anvil.** Every transaction had status 1, and no code-size flags were used.

| run | txs | verify gas total | per tx | calldata total (per tx) | stage tx |
|---|---|---|---|---|---|
| small 2^17, 2 chunks (section 28: 12,953,699) | 2 | 13,048,693 | 6,549,498 / 6,499,195 | 201,384 B (101,284 / 100,100) | 1,027,079 gas, 8,356 B |
| small 2^17, 1 tx | 1 | 11,821,179 | | 191,780 B | 1,027,079 gas |
| **(b) full size**, b64 Q14, 2 chunks (section 27: 12,065,306) | 2 | **12,665,285** | 6,340,723 / 6,324,562 | 198,408 B (99,204 / 99,204; 31,868 B under 128 KiB) | 1,027,091 gas, 8,356 B |

- (b) prove: 187.4 s (190.3 s wall), peak RSS 10.79 GB, 5,995 blocks (8,192 padded), 2^20 rows, on the brain with FPL_GPU=1. gpt-oss:120b was loaded and serving at the same time.
- Against section 27, (b) is +599,979 gas (+5.0%). That covers D1, the library calls and the "sigs" check together.
- **(a) full size was not measured.** The (a) honest run was stopped by exact PID after about 3 to 5 minutes. While it was running, another client reloaded qwen4:office, and Ollama evicted and then reloaded gpt-oss:120b. To protect the brain-trader model, no further large runs were made. The (a) wrong-fin cheat (--cheat 6) is still outstanding.

**Tamper tests.**
- **forge: 54/54** on the regenerated 2^17 fixture. The 5 new tests are: signature terms equal the prover's pubs(sigs, ch0) and Z^512; unstaged signatures rejected ("sigs"); one flipped signature byte rejected ("sigs"); staged under a wrong ch0 rejected; short signature data rejected. All 12 prover cheats were regenerated and rejected (h_low=false).
- **Full-size (b):** the wrong-ch0 prover cheat (the dump's pub[12] + 1, 2 chunks) reported h_low=false, and the verifier rejected both chunks. The honest (b) chunks pass the signature-term match, the unstaged and wrong-signature rejections, and the wrong-ch0 public rejection.

**Not done in this pass:** D2 (the in-circuit gate block for the inner AIR at z and g·z, and comp_at(z) == hz0 + z^NN·hz1) and D3 (the second-sponge copy argument bound to HOOD). D1b supplies their per-proof constants: the signature terms, ch0^512 + 1 and Z^512.


## 30. M4 slice 14 (steps D2 + D3): the inner AIR check at the inner OOD point, and the copy binding of the inner OOD values, measured

With this slice the verifier performs the inner verifier's "ood" step, comp_at(z) == hz0 + z^512·hz1, for the inner logup AIR. Together with sections 20 to 29, every check of the inner verifier is now enforced.

**D3, the copy argument (changed from the section 28 plan).** Each inner OOD value is absorbed by exactly one transcript block: oz, then hz, then ogz, in blocks 3.., with the value in A0 on row 0. The prover now publishes the list innerOod (2(mw + aw) + 2 values, 180 for 4 signatures), and every entry is bound to its absorbing cell by a fixed-row boundary constraint: alpha_k (A0(z) - innerOod_i) / (z - omega^(128(3+i))). This uses the same mechanism as the 28 existing bindings, with no storage reads, positions computed from omega^128, and one batch inversion for all 180 denominators.
- The section 28 plan was a second Poseidon sponge bound to HOOD. Binding each cell gives the same guarantee (the checked values ARE the absorbed values, and the absorbed values are chained into HOOD and the inner query challenges), with no new columns, no extra sponge rows and no extra challenge round.
- Cost: 5,760 B of calldata per chunk, plus the binding gas.
- Prover cheat 13 publishes one value that differs from its absorbed cell. It reports h_low=false and is rejected.

**D2, the inner AIR check.** Instead of an in-circuit gate block, the verifier evaluates LookupAir::eval over the bound innerOod values at z and g·z (main, aux, and the pair, Horner, ring and table constraints) in a new linked library, StarkW2Inner. It composes them exactly like the inner prover's comp_at (all-rows / transition / first-row / last-row groups, alpha powers in push order, denominators from z^512 - 1). The inputs are:
- the in-circuit challenges ch0, ch1 and alpha (pub[12..14]) and the inner z (pub[7]);
- the staged public-signature terms from section 29 (h(ch0), c(ch0), bound, ch0^512 + 1).

The inner main width is packed into logC (bits 48..). The verifier checks the shape (mw = 12·ns + 2, aw = 9·ns + 3, the staged term count is 3·ns + 2) and the innerOod length.
- An in-circuit gate block would add rows to every proof plus a copy argument. The evaluation is about 90 constraints over values that are already bound, so doing it in the verifier is cheaper and much simpler, at the cost of the per-chunk calldata above.

**Contract sizes (EIP-170 limit 24,576 B).** The slice 4 constraint groups (cC, cD) moved into StarkW2Ood to make room.

| contract | runtime size | deploy gas |
|---|---|---|
| StarkVerifierW2 | 23,830 B (746 B under) | 7,543,694 |
| StarkW2Ood | 5,511 B | 1,211,161 |
| StarkW2Inner | 5,347 B | 1,246,057 |
| StarkW2Sig | 1,096 B | 290,789 |

**Measured on anvil.** Every transaction had status 1, no code-size flags were used, and the stage transaction is unchanged (1,027,097 gas).

| run | txs | verify gas total | per tx | calldata total (per tx) | vs section 29 |
|---|---|---|---|---|---|
| small 2^17, 2 chunks | 2 | 14,478,016 | 7,259,318 / 7,218,698 | 213,960 B (107,332 / 106,628) | +1,429,323 gas (+11.0%) |
| small 2^17, 1 tx | 1 | 12,526,251 | | 197,892 B | +705,072 gas |
| **(b) full size**, b64 Q14, 2 chunks | 2 | **14,085,121** | 7,045,688 / 7,039,433 | 210,696 B (105,284 / 105,412; **25,660 B under 128 KiB**) | +1,419,836 gas (+11.2%) |

- (b) prove: 180.1 s (182.9 s wall), peak RSS 12.32 GB, 5,995 blocks (8,192 padded), FPL_GPU=1. Both Ollama models were loaded and gpt-oss:120b was serving at the same time.
- D2 and D3 gas were not measured separately. The increase is per chunk: the 180-value binding sum, the inner AIR evaluation, and about 5.8 KB of calldata.
- (a) is not measured with D2/D3 (see section 31). With 3 chunks it had 2,588 B of room, so adding about 5.8 KB per chunk means (a) is expected to need 4 chunks unless the innerOod calldata is moved into the staged transaction (planned for the compression pass).

**Tamper tests.**
- **forge: 60/60** on the regenerated 2^17 fixture (54 earlier tests plus 6 new): innerOod first (oz), last (ogz) and hz entries tampered, each rejected; short innerOod rejected ("inner ood len"); cheat 13 (wrong copy binding) rejected; and the inner AIR cheat rejected.
- **Inner AIR cheat:** the inner prover runs with FPL_CHEAT_AIR=1, which adds 1 to one main-trace cell before commitment, so the commitments, DEEP and FRI stay consistent and only comp_at(z) fails. The inner self-test reports tests_failed=1. The OUTER proof is honest (h_low=true), so only D2 can catch it, and it is rejected with "inner ood".
- **Full size (b):**
  - The honest chunks pass the honest, signature-term and inner-OOD tamper tests (6/6 per chunk).
  - The inner AIR cheat (outer h_low=true, 2 chunks) was rejected on both chunks with "inner ood".
- All 12 earlier prover cheats were regenerated and are rejected (h_low=false).

## 31. Full-size (a): blocked (14 Dec 2026), and what reloads qwen4:office

Section 29 and this slice were not measured at full-size (a). The (a) honest run needs about 21 GB with a 12 GiB margin, which means unloading qwen4:office. Within about 35 s of an unload, qwen4:office is loaded again:
- With the ollama-gate PINNED list temporarily reduced to gpt-oss:120b, an unload at 06:12:11 UK was followed by POST /api/generate from 127.0.0.1 at the upstream port at 06:12:46 (a 13.46 s load).
- Ollama logged "llama-server model predicted to exceed available memory, evicting" (predicted 36.0 GiB against 28.4 GiB available in its Vulkan accounting) and evicted gpt-oss:120b, which was reloaded at 06:13:00 to 06:14:04.
- The gate's journal showed no request at that time, and no established connection to 11435 was visible afterwards.
- The active services configured for qwen4:office are brain.service (LOCAL_OPENAI_MODEL=qwen4:office, through 11434/v1) and voice-trial.service (VOICE_TRIAL_MODEL=qwen4:office, through 11434). ollama-preload.service (a oneshot that preloads both models) is inactive.
- The exact caller was not identified. (a) and the (a) wrong-fin cheat (--cheat 6) remain pending until the reloader is found.



## 32. Compression pass, experiment 1 (slice 15): inner OOD values staged once per proof

The inner OOD values (oz | hz | ogz, 182 values) and the D3 copy-binding sums used to travel in every verify chunk (about 5.8 KB each).
They now go in one new staged transaction per proof, `stageInner(pub, innerFin, rootTrace, rootComp, v)`, which:
- requires the signatures for `(pub[4], pub[12], pub[7])` to be staged (D1b);
- range-checks v and runs the D2 inner AIR check once (`StarkW2Inner.check`, "inner ood" on failure);
- recomputes the outer transcript prefix h0 = keccak(logT, pub, innerFin, rootPre, rootTrace), hk = keccak(h0, rootComp) and the outer z;
- computes the D3 sums A = sum_k alpha_k / (z - w^row_k) and B = sum_k alpha_k * v_k / (z - w^row_k) with ONE batch inversion (`oodAB`), and stores (A, B) under hk.

Each chunk then requires `innerStaged[hk]` for exactly its own transcript (else "inner") and adds ood[3]*A - B to the binding sum, so a chunk can
only verify against inner OOD values that passed D2 for this exact proof. The Proof struct no longer has innerOod.

Measured (anvil, no code-size flags, existing proofs re-sent):

| run | before (section 30) | after exp 1 | change |
|---|---|---|---|
| small 2^17, 2 chunks | 14,478,016 gas, 107,332 / 106,628 B | 13,166,228 gas, 101,508 / 100,804 B | -1,311,788 gas (-9.1%), -5,824 B per tx |
| small 2^17, 1 tx | 12,526,251 gas, 197,892 B | 11,870,153 gas, 192,068 B | -656,098 gas |

The new stageInner transaction costs 712,924 to 717,239 gas (8,484 B of calldata at full size), once per proof, so it pays for itself at 2 chunks and more so at 3+.
Tests: the harness stages sigs then inner; new tests "unstaged inner rejected" and "inner staged for another proof rejected"; the inner AIR cheat is
now rejected at stageInner ("inner ood") and at verify ("inner").

## 33. Compression pass, experiment 4: hot-loop gas

Three changes, all with the same checks:
1. **Binding table in code.** The 28 generic fixed-row bindings were 4 storage arrays (4 cold SLOADs each) and one modexp per binding. The constructor
   now writes them (x = w^row, col<<8|kind, constant) into a code-only data contract read with one EXTCODECOPY, and `StarkW2Inner.bindSum`
   does one batch inversion for all denominators. Small 2 chunks: 13,166,228 -> 12,420,516 (-372,856 per chunk).
2. **DEEP sums in assembly.** The per-query DEEP composition (23 base columns at z and g*z, 4 composition columns, the slice 10 extension columns)
   was Solidity with a bounds check on every element. It is now one assembly block per query over calldata row pointers; the whole row ranges
   (128 / 120 / 32 values, 48 denominators) are checked once per query with a require ("dv"). Small 2 chunks: 12,420,516 -> 9,064,424.
3. Measured but not changed: Merkle verification is already an assembly multiproof over keccak (355k gas for 3 trees x 16 queries), and the FRI layers
   cost about 1.64M for 16 queries (fill 0.40M, Merkle 0.19M, fold and x-power 0.79M). The FRI fill loop is the next candidate but _fri is at the
   via-IR stack limit, so it was left for later. (There is no Poseidon on-chain; the outer commitments are keccak.)

## 34. Compression pass, experiment 3: queries vs proof-of-work at the same claimed security

Conjectured bits = Q * logBlowup + pow. Blowup was not raised: lb7 would double prover RAM (about 24 GB at full size), which breaks the brain's 12 GiB margin.

| run | config (bits) | verify gas | txs | bytes per tx | prove | peak RAM |
|---|---|---|---|---|---|---|
| small 2^17 | Q16 lb4 pow8 (72) | 9,064,424 | 2 | 101,508 / 100,804 | (not re-run) | |
| small 2^17 | **Q14 lb4 pow16 (72)** | **8,115,117** | 2 | 88,644 / 88,900 | 14.0 s | 3.29 GB |
| (b) full | Q14 lb6 pow20 (104) | 9,093,204 | 2 | 99,460 / 99,588 | 180.1 s (section 30) | 12.32 GB |
| (b) full | **Q12 lb6 pow32 (104)** | **8,051,729** | 2 | 86,564 / 86,532 | 209.7 s (212.4 s wall) | 12.32 GB |

The 2^32 keccak grind adds about 30 s on the brain (32 threads, FPL_GPU=1 for the rest). Caveat: this keeps the conjectured bits equal; under the
provable (Johnson-bound) analysis each query is worth less than logBlowup bits, so trading queries for grinding lowers provable bits slightly.

## 35. Compression pass, experiment 2: calldata shaping (not adopted)

- Merkle auth paths are already deduplicated across queries (sorted unique multiproofs per tree and per FRI layer), and FRI leaves already omit the
  values the verifier knows.
- A full-size (b) chunk is 99,460 B with only 1,456 zero bytes (1.5%): the payload is uniformly random 252-bit field elements and hashes, so zero-byte-friendly
  encodings cannot help.
- Packing 252-bit elements tightly would save 4 bits per word, about 1,554 B per chunk (about 25k gas at 16 gas/byte), and would add unpacking on every read.
- With EIP-7623 the calldata floor for a (b) chunk is about 3.93M gas against 4.0-4.5M used, so bytes are the binding cost; the effective byte cut is fewer
  queries (section 34), not encoding.

## 36. Compression pass summary (14 Dec 2026)

| run | before | after | txs | max bytes per tx | prove | peak RAM |
|---|---|---|---|---|---|---|
| small 2^17, 2 chunks | 14,478,016 | 9,064,424 (Q16), 8,115,117 (Q14 pow16) | 2 | 107,332 -> 88,900 | 14.0 s (Q14) | 3.29 GB |
| small 2^17, 1 tx | 12,526,251 | 8,130,644 | 1 | 197,892 -> 192,068 | | |
| **(b) full, 2 chunks** | **14,085,121** | **8,051,729** (Q12 pow32) | 2 | 105,412 -> 86,564 | 180.1 -> 209.7 s | 12.32 GB (same) |

Per proof including the staged transactions, (b) goes from 15,112,218 (verify + stageSigs) to 9,795,906 (verify + stageSigs 1,027,089 + stageInner 717,088).
Deploy: verifier 7,543,694 -> 5,963,706 gas. Runtime sizes: StarkVerifierW2 23,714 B (862 B under EIP-170), StarkW2Inner 6,006, StarkW2Ood 5,511, StarkW2Sig 1,096.
Checks: forge 62/62 on the 2^17 fixture (all 14 prover cheats including cheat 13 and the inner AIR cheat, plus the tamper tests); full-size (b) inner AIR cheat
at Q12 pow32 rejected with "inner ood" at stageInner.

**Recommended configuration:** contract with slices 15 (staged inner OOD, bind table in code, assembly DEEP); outer (b) Q12 lb6 pow32 (104 conjectured bits),
2 chunks; small test fixtures Q14 lb4 pow16.



## 37. Gas round 2 (14 Dec 2026): security accounting used

Two bit counts are stated for every configuration (section 4 formulas):
- conjectured = Q * logBlowup + pow;
- provable (Johnson-bound regime) = Q * logBlowup / 2 + pow.

The floor for this round is the strict baseline (outer Q14 lb6 pow20 and inner lb6 Q14 pow20): **conjectured 104, provable 62** for both layers.

| layer | config | conjectured | provable | meets floor |
|---|---|---|---|---|
| outer | Q14 lb6 pow20 (strict baseline) | 104 | 62 | yes |
| outer | Q12 lb6 pow32 | 104 | 68 | yes |
| outer | Q14 lb5 pow34 (tried for 4 headers) | 104 | 69 | yes |
| inner | lb6 Q14 pow20 (baseline) | 104 | 62 | yes |
| inner | lb10 Q9 pow20 | 110 | 65 | yes |

Grinding counts in full under both formulas, so Q12 pow32 keeps the conjectured bits and raises the provable bits from 62 to 68. This corrects the
caveat in section 34, which had it the wrong way round.

## 38. Round 2, experiment 5: FRI fill loop in assembly (kept)

The FRI layer fill (unique leaves, insert the known folded values, read the rest from friVals) is now `_friFill`, an assembly function split out of
_fri, which is at the via-IR stack limit. It keeps the same checks: a revert if a slot is missing, a position above 7, or friVals runs out, plus the "trailing" check.

| (b) full, 1 header | before | after |
|---|---|---|
| strict Q14 pow20 | 9,093,204 | 8,875,345 (-217,859) |
| Q12 pow32 | 8,051,729 | 7,866,592 (-185,137) |

Small 2^17 2-chunk: 9,064,424 -> 8,876,102. forge 62/62. StarkVerifierW2 is 23,576 B.

Tight 252-bit packing was not built. It saves 4 bits per word, about 1.3 KB per (b) chunk, worth roughly 21k gas at 16 gas/B. Unpacking adds shifts and
masks on every read of about 2,700 words per chunk (about 20k gas), so the net is about zero.

## 39. Round 2, experiment 1: headers per proof (amortisation)

The inner LookupAir is 512 rows with the signatures side by side (12 main and 9 aux columns per signature). N headers therefore means 4N signatures, and the width
grows linearly: mw = 12*4N + 2 and aw = 9*4N + 3. The outer circuit absorbs every opened inner leaf, so outer blocks grow linearly in N. Fewer inner queries
at a higher inner blowup shrink the outer circuit at the same or higher inner security.

Only one real header exists, so N headers are measured with `FPL_DUP=N` (m3): N copies of the real 4-of-6 signature set. The costs are representative, but
binding N distinct header messages in the public inputs is not implemented yet.

Outer blocks (m3 dump; the outer must fit 8,192 blocks = 2^20 rows at lb6 within the RAM margin):

| inner config (provable) | N=1 | N=2 | N=3 |
|---|---|---|---|
| lb6 Q14 pow20 (62) | 5,995 | 10,867 | 15,739 |
| lb8 Q11 pow20 (64) | 4,831 | 8,695 | 12,559 |
| lb9 Q10 pow20 (65) | 4,445 | 7,973 | 11,501 |
| lb10 Q9 pow20 (65) | **4,053** (fits 2^19) | **7,245** | 10,437 |

Inner prove at lb10 Q9: 12.3 s (N=1), 22.8 s (N=2), 33.4 s (N=3); peak RSS 1.8 / 3.3 / 4.7 GB.

Measured on anvil (outer Q12 lb6 pow32, 2 chunks, every tx status 1):

| N | outer rows | verify gas | per-tx bytes | stageSigs | stageInner | total | **per header** | outer prove | peak RAM |
|---|---|---|---|---|---|---|---|---|---|
| 1 (lb6 Q14 inner, section 38) | 2^20 | 7,866,592 | 86,564 / 86,532 | 1,027,089 | 717,088 | 9,610,769 | 9,610,769 | 209.7 s | 12.32 GB |
| 1 (lb10 Q9 inner) | 2^19 | 7,711,670 | 85,380 / 85,124 | 1,027,086 | 717,028 | 9,455,784 | 9,455,784 | 248.2 s | 7.59 GB |
| **2 (lb10 Q9 inner)** | 2^20 | 7,859,466 | 86,340 / 86,404 | 1,933,489 (16,580 B) | 1,225,409 (13,860 B) | 11,018,364 | **5,509,182** | 215.9 s | 13.78 GB |
| 4 (lb10 Q9 inner, outer Q14 lb5 pow34) | 2^21 | aborted: MemAvailable fell to 9 GB and the watchdog killed the prover by PID | | | | | | | |

- The N=1 2^19 prove time is dominated by the 2^32 grind, which varies from run to run.
- Per header including the stage transactions, against the 1-header baselines: strict 10,837,381 -> 5,509,182 (-49.2%), and Q12 9,795,906 -> 5,509,182 (-43.8%).
- Verify gas alone per header: 3,929,733, against 9,093,204 strict and 8,051,729 Q12.
- **Sweet spot within the margin: N = 2.** N >= 3 needs a 2^21 outer: at lb6 that is about 24 GB, and at lb5 the run broke the 12 GiB margin. An lb4 2^21 outer would
  need Q18 pow32 (3 chunks). That estimates to about the same per-header gas as N = 2 and carries RAM risk, so it was not run.
- The per-header floor is the staged data: about 0.9M gas of signatures and about 0.5M of inner OOD per header.

Cheats at the N=2 configuration (full size):
- inner AIR cheat (FPL_CHEAT_AIR=1; inner tests_failed=1, outer h_low=true): rejected with "inner ood";
- cheat 13 (wrong copy binding; h_low=false): rejected with "inner ood" at stageInner.

## 40. Round 2, experiments 2 to 4: FRI arity, leaf packing and caps, one more recursion layer (estimates, not built)

Byte breakdown of one N=2 (b) chunk (6 queries, 84,832 B of proof words):
- layer-0 opened values 53,760 B (trace 128 + pre 120 + comp 32 values per query, which is 8 coset points x 35 columns);
- layer-0 auth paths 11,232 B;
- FRI values 5,376 B and FRI paths 9,184 B (3 layers);
- final polynomial 1,024 B, OOD 2,208 B, innerFin 2,048 B.

- **Higher arity (16) makes it worse.** The layer-0 coset is the leaf, so arity 16 doubles the opened values (8 coset points to 16, about +54 KB per chunk) to save one
  FRI layer (about 2-3 KB). An earlier stop is also a loser: one fewer layer saves about 3 KB, while 8x the final polynomial adds 7 KB.
- **Lower arity at layer 0 is the win.** Fold 2 at layer 0, then 8: about -1,145 words (-36.6 KB, -43%) per chunk, and the DEEP work per query drops 4x.
  - Estimate: about -1.0M gas per chunk, so verify about 5.8M for an N=2 batch. That could fit in one transaction (about 97 KB), giving about 4.4M per header including stages.
  - This needs the outer prover's layer-0 leaf layout and first fold, plus the verifier's layer 0, DEEP and fold. **Recommended next change.**
- **Leaf packing and caps.** Layer-0 leaves are already multi-value (8 points x all columns). With 6 queries per chunk, the top 2-3 levels of each tree are already shared,
  so a 16-node cap costs more than it saves. Merging the trace and setup trees would drop the fixed setup root. Not adopted.
- **One more recursion layer.** The outer commitments are keccak, and a keccak AIR is about 2,600 columns, so wrapping the outer proof is far beyond the RAM margin.
  With a Poseidon-committed outer instead, the wrapper's on-chain verifier would have the same narrow shape (about 35 columns) and about the same logT, so no gain is expected
  for several minutes more proving. Not prototyped.

## 41. Round 2 summary and recommended configuration

| | before (strict) | before (Q12) | after, 1 header | after, **2 headers per proof** |
|---|---|---|---|---|
| verify gas per proof | 9,093,204 | 8,051,729 | 7,711,670 | 7,859,466 |
| gas per header incl. stages | 10,837,381 | 9,795,906 | 9,455,784 | **5,509,182** |
| txs (stage + verify) | 2 + 2 | 2 + 2 | 2 + 2 | 2 + 2 |
| max bytes per verify tx | 99,588 | 86,564 | 85,380 | 86,404 |
| prove (inner + outer) | 4 s + 180.1 s | 4 s + 209.7 s | 21.3 s + 248.2 s | 26.6 s + 215.9 s |
| peak RAM | 12.32 GB | 12.32 GB | 7.59 GB | 13.78 GB |
| bits (conj / provable), outer; inner | 104/62; 104/62 | 104/68; 104/62 | 104/68; 110/65 | 104/68; 110/65 |

**Recommended:** 2 headers per proof, with inner lb10 Q9 pow20 and outer 2^20 lb6 Q12 pow32 in 2 chunks, plus stageSigs and stageInner. For a single header,
use the same inner with a 2^19 outer, which halves the RAM. Next step: fold 2 at layer 0 (section 40), then bind N distinct header messages in the public inputs.
Contracts: StarkVerifierW2 23,576 B, StarkW2Inner 6,006, StarkW2Ood 5,511, StarkW2Sig 1,096 (all under EIP-170). forge 62/62.


## 42. Round 3 (14 Dec 2026): header messages bound in the public inputs

**The gap.** Up to round 2, stageSigs published c (the hashed message polynomial, 512 coefficients per signature) as plain bytes. Nothing tied c
to a Falcon chain header, so a proof could stand for signatures over any message. The FPL_DUP batching in section 39 was only a stand-in for this reason.

**Fix: stageHeaders replaces stageSigs.** One staging tx per proof carries:
- the N header statements (76 B each after the 16-byte prefix "fpl-falcon-qc-v2": height u64, parent 32, hash 32, network u32; N = 1 or 2);
- per signature, the member index (1 B), the nonce (40 B) and h (1,024 B).

The contract then does four things:
1. It recomputes c = HashToPoint(nonce ‖ "fpl-falcon-qc-v2" ‖ header) on chain with SHAKE256 (library StarkW2Hdr, generated by
   'm4/stark/gen_hdr.py'). Four Keccak-f[1600] instances run in parallel, one 64-bit lane of each per 256-bit word. Sampling follows Falcon's
   hash_to_point: 16-bit big-endian samples, accept w < 61445, c_i = w mod 12289, until 512 coefficients.
2. It checks every h against the committee: keccak(h as 512 × u16 BE) = committee[idx]. The six key hashes are constructor immutables. Each header
   needs 4 strictly increasing member indices below 6, so a key can't be used twice and a non-member key fails.
3. It rebuilds the inner public bytes (h ‖ c ‖ bound per signature) and derives the inner seed H0 from them (StarkW2Sig.terms).
4. It stores keccak(header statements) in 'headersOf[key]' and emits 'HeadersStaged(key, headersHash, headers)'.

The binding chain is: header → c → H0 → staged key = keccak(H0, ch0, Z). stageInner and every verify/submitChunk call require the key
keccak(pub[4], pub[12], pub[7]), so a proof only verifies for signatures over exactly the staged headers.

Other changes in this round:
- The signature terms (3n + 2 field elements) are no longer stored. stageHeaders stores only keccak(terms) in 'sigTH[key]', and stageInner takes
  the terms as calldata and checks the hash. This saves 26 storage slots for 8 signatures.
- New constructor argument: 'bytes32[6] _com' (the committee key hashes).

## 43. Round 3: a second genuine header from test committee keys

Only one real signed header exists, so the forge fixtures use a test committee:
- 'tools/pq-stark/testsign' (pqcrypto-falcon) makes 6 fresh Falcon-512 test keypairs and writes only the public keys. The secret keys stay in memory
  and are dropped.
- It writes two chained test headers: h1 at height 900001, and h2 at height 900002 with parent = h1's hash, network 2300. Each is signed 4-of-6
  by members 1, 2, 4 and 5, using the same layout as the real header directory.
- The m3 prover takes 'FPL_HEADERS=dir1,dir2', which replaced FPL_DUP. It emits the header statements (M), the staged signature blob (N) and the
  committee hashes (K), and wire2 passes them into the proof JSON (hdrData, sigBlob, committee).

The real committee's secret material was never read or copied.

## 44. Round 3: header cheats

All of these were run on the small fixtures and on the full-size 2-header proof ('STARK_H2'):

| cheat | where it fails | result |
|---|---|---|
| header 2's block hash altered by one byte | c changes, so H0 and the staged key change; verify reverts "inner" | rejected |
| headers 1 and 2 swapped | same | rejected |
| header 2's height changed | same | rejected |
| header 2 replaced by a copy of header 1 | same | rejected |
| a non-committee key in the signature blob | stageHeaders (committee hash check) | rejected |
| a duplicate member index | stageHeaders (indices must be strictly increasing) | rejected |
| verifier deployed with a different committee | stageHeaders | rejected |
| testTwoHeadersVerify (honest) | checks headersOf = keccak(both headers), that the two headers differ, and that on-chain terms match the prover's | passes |

## 45. Round 3: fold by 2 at layer 0, then by 8

- **Prover (wire2).** Each layer-0 leaf holds the 2 points (y, −y), so there are N/2 leaves. DEEP uses 12 denominators per pair plus y. The fold is
  (f(y) + f(−y))/2 + beta0/y · (f(y) − f(−y))/2. FRI then folds by 8 over s²·<wn²>.
- **Number of FRI layers.** nf is the largest l with ((t/2) >> 3l) ≥ 16, and the final length is (t/2) >> 3nf. For t = 2^20 this gives nf = 5 and
  final length 16. There are nf FRI roots and nf + 1 betas.
- **Verifier.** Query index mask is 2^(logN−1) − 1 and the tree depth is logN − 1. Per query it opens traceVals 32, preVals 30 and compVals 8.
  _layer0 uses one batched inversion over 13 terms per query (y included, so 1/y needs no extra exponentiation). _fri starts at s = SHIFT²,
  w = omegaN² and lg = logN − 1.
- **Security.** Unchanged: claimed bits = Q·lb + pow and provable bits = Q·lb/2 + pow, per layer. Outer Q12 lb6 pow32 gives 104/68; inner lb10 Q9
  pow20 gives 110/65.

## 46. Round 3: gas work on the staging path

Each step below was measured with forge on the same fixture:
- **Signature terms in calldata instead of storage** (section 42). This saves about 0.3M (1 header) to 0.55M (2 headers).
- **Word-wise Horner in StarkW2Sig.terms**: 16 coefficients per mload with lazy reduction. terms for 1 header went from 586,054 to 215,574 gas.
- **StarkW2Inner.oodAB rewritten in assembly**, with no per-step abi.encodePacked allocation. 2-header stageInner went from 1,170,219 to 867,541 in forge.
- **HashToPoint squeeze made branch-free.** Each lane gives 4 samples; ck only advances on accept, and the bound is written after the squeeze.
  build() for 1 header went from 1,736,037 to 1,436,011.
- **Theta D through a small memory scratch**, which cuts stack pressure in the Keccak round. build() went from 2,375,397 to 1,736,037.
- **optimizer_runs 200 → 1000** (via-IR, cancun). At 200 runs the constant optimiser rebuilt the 256-bit rotation masks at run time.
  build() at 1000 runs is 1,147,711 for 1 header. StarkVerifierW2 is 23,884 B at 1000 runs (still under EIP-170). **Build these contracts with
  optimizer_runs = 1000.**
- **Not adopted:** absolute-address Keccak state, both 2-round unrolled and with an mcopy per round. Under via-IR it measured 15.8M to 2.34M per
  header, all worse.

## 47. Round 3 results (full size, anvil, 14 Dec 2026)

Setup: inner lb10 Q9 pow20 (m3), outer lb6 Q12 pow32 (wire2) with fold 2+8, one verify tx (--chunks 1). Two distinct test headers use a 2^20
outer; the single real header uses 2^19. Gas comes from anvil receipts. RAM is maxrss from /usr/bin/time for the outer prover, the largest step.

| | round 2, 2 headers (FPL_DUP stand-in) | **round 3, 2 distinct headers** | round 2, 1 header | **round 3, 1 header** |
|---|---|---|---|---|
| gas per header incl. staging | 5,509,182 | **4,109,042** | 9,455,784 | **6,432,315** |
| verify gas | 7,859,466 (2 chunks) | 4,528,147 (1 tx) | 7,711,670 (2 chunks) | 4,433,369 (1 tx) |
| staging gas | 3,158,898 | 2,826,331 + 863,606 | 1,744,114 | 1,468,358 + 530,588 |
| txs (stage + verify) | 2 + 2 | 2 + 1 | 2 + 2 | 2 + 1 |
| largest tx | verify chunk, 86,404 B | verifyTx 4,528,147 gas, 91,716 B | verify chunk, 85,380 B | verifyTx 4,433,369 gas, 87,012 B |
| prove (inner + outer) | 26.6 s + 215.9 s | 22.5 s + 233.3 s | 21.3 s + 248.2 s | 12.4 s + 312.5 s |
| peak RAM | 13.78 GB | 17.33 GB | 7.59 GB | 9.25 GB |
| bits (claimed/provable) outer; inner | 104/68; 110/65 | 104/68; 110/65 | 104/68; 110/65 | 104/68; 110/65 |

**Cheats at full size**, all rejected:
- AIR cheat: FPL_CHEAT_AIR inner with an honest outer. stageInner reverts "inner ood" and verify reverts "inner".
- Cheat 13: stageInner reverts "inner ood".
- All header cheats from section 44.

**forge:** 70/70 on the small fixtures, and 70/70 with STARK_PROOF = the full real-header proof, STARK_H2 = the full 2-header proof, and
STARK_CHEAT13/14 = the full cheats. The memory watchdog (gpt-oss on 11434, MemAvailable ≥ 12 GB) never fired.

**Still needed before batching ships:**
1. The bridge must read 'headersOf' and 'accepted' and check header chaining (parent/height) against its own state. The verifier only proves "these
   headers were signed 4-of-6 by this committee".
2. Committee rotation: the committee is a constructor immutable today.
3. A second real signed header to replace the test committee in an end-to-end run.
4. HashToPoint still costs about 1.15M gas per header. Doing it inside the inner proof would remove most of it.
5. Outer peak RAM is now 17.3 GB for 2 headers, up from 13.8 GB, because the layer-0 vector is 4× longer. That still leaves room on the brain
   (MemAvailable about 36 GB with both models resident), but 4 headers would not fit at this size.
6. An external review, plus the single Copilot review only once the PR is ready for Scott.

Contracts at optimizer_runs 1000: StarkVerifierW2 23,884 B, StarkW2Hdr 6,491, StarkW2Inner 6,091, StarkW2Ood 6,848, StarkW2Sig 1,446 (all under EIP-170).


## 48. Round 4 (14 Dec 2026): verifier records for the bridge, one committee per header

The real chain seals a new committee C(h) at every height (lottery order; C(h+1) is attested as next_committee_root). So:
- stageHeaders now takes the committee as an argument: 'stageHeaders(hdrs, sb, bytes32[] com, ch0, z)', with 6 key hashes per header
  (keccak(h as 512 x u16 BE), members v1..v6 of that header's committee). The verifier checks every signing key against its own header's 6 hashes
  and records 'comOf[key] = keccak(all key hashes)'. The constructor no longer takes a committee; which committee is valid is the bridge's call.
- 'keyOf[session]' maps an accepted session to its staged key, and verifyTx now also sets 'doneMask', so 'accepted(session)' is true for
  single-tx proofs too (before, only submitChunk sessions were marked).
- m3 emits one committee per header (K line, 6 hashes per header).

## 49. Round 4: FalconStarkBridge (code and tests only, not deployed)

'm4/stark/FalconStarkBridge.sol' reads the verifier's records and checks the chain itself:
- 'submitHeaders(session, hdrs, com)': session unused (replay), verifier.accepted(session), headersOf(keyOf(session)) = keccak(hdrs),
  comOf = keccak(com); then per header in order: network = 2300, height = previous + 1, parent = previous hash (the first header against the
  bridge tip), and keccak(that header's 6 key hashes) = the committee in force at that height. Stores headerAt[height] and the new tip.
- Genesis (constructor): trusted tip (height, hash) and a committee schedule [(from, committee)], set once by the deployer.
- Rotation: 'submitHandover(session, rec, com, newKeys)'. The record is a 76-byte statement in the header layout, signed 4-of-6 and proven like a
  header: height = first height of the new committee, parent = keccak(current committee), hash = keccak("fpl-committee-handover", network, from,
  keccak(newKeys)), network = 0x484f4e44 ("HOND", never a chain id). It must be signed by the newest committee in the schedule, start above the tip
  and above that committee's own start. From then on 'committeeAt(h)' returns the new committee for h >= from, so old-committee headers there fail.
- Limits, stated plainly: the live Falcon node does not sign handover records today; it rotates through next_committee_root, which this bridge
  does not open. Using this rotation live needs either the committee to sign handover records, or a proof that opens next_committee_root. The
  genesis schedule is trusted. Any live use needs Scott's OK.

Tests ('test/FalconStarkBridge.t.sol', 21 unit tests against a mock of the verifier's records, plus 2 end-to-end tests with the real
StarkVerifierW2 and a real proof):

| case | result |
|---|---|
| 2-header chain, then a third header | accepted |
| broken parent inside the batch / from the tip | rejected "parent" |
| skipped height inside the batch / from the tip | rejected "height" |
| replay: same session / same headers re-proven under a new session | rejected "replay" / "height" |
| unverified session, headers not the proven ones, wrong network | rejected "not accepted" / "headers" / "network" |
| committee not in force, committee set differs from the proven one | rejected "committee" / "committee set" |
| valid handover; old committee before 'from', new committee from 'from'; handover in the middle of one 2-header proof | accepted |
| old committee's headers after the handover | rejected "committee" |
| forged handover signed by another committee | rejected "signer" |
| forged handover: submitter claims different new keys | rejected "handover hash" |
| ordinary header passed as a handover, handover into the past, handover replay, unproven handover | rejected |
| E2E: real verifier + proof, bridge accepts, then replay | accepted, then "replay" |
| E2E: altered header bytes | rejected "headers" |

## 50. Round 4: two real consecutive Falcon testnet headers

Read-only from falcon1 ('keys/falcon-qc/sigs-v2' attestations and 'keys/falcon-qc/*.pub.json' public keys only; no secret key, seed or .env
file was opened): heights 353131 and 353132, each with all six members of its sealed committee signing.
- 353131: parent a782b02e…, hash ce9bcfe3…, C(h) = [v1, v11, v9, v6, v12, v3]
- 353132: parent ce9bcfe3… (= 353131's hash), hash b508d9bc…, C(h) = [v3, v1, v6, v11, v10, v12]
- 353131's next_committee_root = 353132's current_committee_root (1aacee70…), as the chain expects.
Signers used per header: committee positions 1, 2, 4, 5. The pair has two different committees, which is why section 48 moved to one committee
per header. The m3 inner prover checked all 8 signatures (inner proof verifies, tests_failed = 0), and the contract recomputed c on chain from the
real headers.

## 51. Round 4: HashToPoint inside the inner proof (estimate, not built)

What it would remove from the chain: StarkW2Hdr.build (about 1.15M gas per header at optimizer_runs 1000) and the Horner pass over c in
StarkW2Sig.terms (about half of terms). Then c becomes a witness, and the public inputs become (nonce, header, h).

What it would cost:
- SHAKE256 for 4 signatures needs about 9 Keccak-f[1600] permutations each, so roughly 36 per header and 72 for two headers.
- The inner prover works in the 252-bit STARK field. Keccak there needs bit-decomposed lanes. Even at a lean ~1,600 bit cells × 24 rounds per
  permutation, that is about 2.8M extra trace cells for 2 headers, against today's 2^20 rows × 15 columns (15.7M cells).
- The inner AIR, its logUp layout and the outer recursion wiring (D1–D3 bindings) all change. A larger inner proof means more outer blocks. The
  2-header outer is already at 2^20 with 17.0–17.3 GB peak. A step to 2^21 is the configuration that broke the RAM margin in round 2.
- So the 20 GB RAM ceiling is likely to be exceeded, and the build is several days of AIR work plus a fresh soundness review.

**Not built in this round.** The cheaper next step is keeping HashToPoint on chain and trimming Keccak further (it is now about 30% of total gas).

## 52. Round 4 results (full size, anvil receipts, 14 Dec 2026)

Same configuration as section 47: inner lb10 Q9 pow20, outer lb6 Q12 pow32, fold 2+8, one verify tx. "Real" means headers 353131/353132 from
falcon1 with their own committees.

| | round 3, 2 test headers | **round 4, 2 real headers** | round 4, 2 test headers | round 3, 1 header | **round 4, 1 real header** |
|---|---|---|---|---|---|
| gas per header incl. staging (stage + verify) | 4,109,042 | **4,168,422** | 4,147,699 | 6,432,315 | **6,441,920** |
| ... plus bridge submitHeaders | – | 4,240,112 | 4,217,171 | – | 6,550,448 |
| stageHeaders / stageInner | 2,826,331 / 863,606 | 2,857,771 / 863,126 | 2,858,913 / 863,606 | 1,468,358 / 530,588 | 1,490,449 / 530,672 |
| verifyTx | 4,528,147 | 4,615,946 | 4,572,878 | 4,433,369 | 4,420,799 |
| bridge submitHeaders | – | 143,381 | 138,945 | – | 108,528 |
| txs | 2 + 1 | 2 + 1 (+1 bridge) | 2 + 1 (+1 bridge) | 2 + 1 | 2 + 1 (+1 bridge) |
| largest tx | 4,528,147 gas, 91,716 B | 4,615,946 gas, 92,964 B | 4,572,878 gas, 91,716 B | 4,433,369 gas, 87,012 B | 4,420,799 gas, 85,124 B |
| prove (inner + outer) | 22.5 s + 233.3 s | 22.6 s + 198.4 s | (round 3 proof) | 12.4 s + 312.5 s | 12.2 s + 80.1 s |
| peak RAM (maxrss) | 17.33 GB | 16.96 GB | (round 3 proof) | 9.25 GB | 9.20 GB |
| bits (claimed/provable) outer; inner | 104/68; 110/65 | 104/68; 110/65 | 104/68; 110/65 | 104/68; 110/65 | 104/68; 110/65 |

The +30k to +45k per proof comes from the committee now being calldata, plus three new storage writes: comOf, keyOf and the verifyTx doneMask.

**Cheats.** The four header cheats (header 2 altered, swapped, height changed, replaced by header 1) were run on the full-size real pair and all
were rejected. Also rejected:
- non-committee key, duplicate member, wrong committee;
- cheat 13 on the real pair (stageInner "inner ood"; verify "inner");
- the AIR cheat (round 3 full-size proof).

**forge:**
- 113/113 on the small fixtures (70 verifier W2, 23 bridge, 19 verifier W, 1 gas harness).
- 70/70 (W2) and 23/23 (bridge) with STARK_H2 = STARK_BRIDGE_PROOF = the real full-size pair and STARK_CHEAT13 = the real-pair cheat 13.
- 69/69 W2 with the real single header as STARK_PROOF. testWrongCommitteeRejected is excluded there, because both files carry the same real
  committee.
- 2/2 bridge E2E on the real single header.

The memory watchdog never fired.

**Still needs Scott's OK before any live use:**
- deploying StarkVerifierW2 or FalconStarkBridge;
- choosing the genesis tip and committee schedule;
- getting the committee to sign handover records, or opening next_committee_root on chain instead;
- external review, then the single Copilot review.


## 53. Round 5 (14 Dec 2026): three gas experiments, each one measured

Every number in sections 53 to 57 is a measured result unless it is labelled as an estimate. The setup is the same as section 52: inner lb10 Q9 pow20, outer lb6 Q12 pow32, fold 2+8, one verify tx, anvil receipts, optimizer_runs = 1000. Proofs were made on the brain under the memory watchdog, which aborts a run if gpt-oss leaves 11434 or MemAvailable drops below 12 GB. All the round-5 code is **experimental** and opt-in:
- prover: FPL_AGG=1, FPL_PAD_COLS=n, FPL_SET=dir;
- contract: stageHeadersSampled and the aw = 6 ns + 4 inner shape;
- test-key tool: testsign --set N.

When no flag is set, the default proofs and contract paths behave exactly as in round 4.

Between proofs, verifyTx varies by about ±40k gas because the query positions differ. Differences smaller than that are noise.

## 54. Experiment 1: HashToPoint inside the inner proof — hits a memory wall

**Approach.** Real Keccak was not built. The test used a sizing stand-in (PadAir, FPL_PAD_COLS): n constant main columns with the constraint next = cur. This is **not** Keccak. It only reproduces the trace width.
- A one-round-per-row Keccak-f[1600] AIR needs about 2,633 columns (the published plonky3 layout).
- With 512 rows, that width holds 21 permutations. That covers about 2 signatures of HashToPoint.
- One full header needs about 36 permutations, which is about 5,266 columns.
- All runs used 1 real header (353131).

| pad columns | what it stands for | inner m3 | outer wire2 |
|---|---|---|---|
| 1,024 | about 39% of one Keccak row (scaling point) | OK: prove 140.2 s, wall 165.5 s, maxrss 18.75 GB. Outer needs 40,635 blocks, padded to 65,536 (logT 23; baseline 1 header is logT 19). | **wall**: watchdog abort after 16 s at MemAvailable 11 GB |
| 2,633 | about half a header's HashToPoint (about 2 sigs) | **wall**: watchdog abort after 9 s at MemAvailable 9 GB. A retry with 33.5 GB free aborted after 8 s (MemAvailable fell to 11 GB). | not reached |
| 5,266 | 1 full header | not attempted (2,633 already hits the wall) | – |

**Why it walls (estimate).**
- The inner LDE costs 512 × 1024 × 32 B = 16.8 MB per column. That is about 44 GB for 2,633 columns before any Merkle work.
- The outer prover grows with the number of inner columns × Q. At logT 23 it would need about 16 times the 8.5 GB measured at logT 19.
- With both models loaded, the brain had 15 to 33 GB free during these runs.

**Conclusion.** HashToPoint-in-proof can't run on this machine at the current shape. It would need a different inner design: a Keccak AIR spread over more rows (NN of 4,096 or more with a narrower layout), a SNARK-friendly XOF in the protocol, or a larger prover box. It saves about 1.15M gas per header only if it can be proven.

## 55. Experiment 2: aggregated ring checks (AggAir, FPL_AGG=1) — works

**How it works.**
- Each signature keeps only the A_s2 accumulator, because it gets multiplied by h_s(r).
- The s1, k and m terms of all signatures share one accumulator, A_lin.
- The 8 per-signature ring identities become one random linear combination with ρ = β (the logUp challenge).
- Inner aux columns drop from 75 to 52 (aw = 1 + 6·ns + 3). Main columns are unchanged.
- The contract mirror is StarkW2Inner._sigA. It detects agg mode from aw.

**Soundness.** The E_s(r) are fixed by the main commitment before (r, β) are drawn. So Σ β^s E_s = 0 with some E_s ≠ 0 has probability at most 7/p (below 2^-247). The bits are unchanged: outer 104 claimed / 68 provable, inner 110 / 65.

| | round 4 baseline, 2 real headers | **agg, 2 real headers** | round 4, 1 real header | **agg, 1 real header** |
|---|---|---|---|---|
| gas per header (stage + inner + verify) | 4,168,422 | **4,113,586** | 6,441,920 | **6,430,565** |
| ... plus submitHeaders | 4,240,112 | **4,185,299** | 6,550,448 | **6,539,125** |
| stageHeaders / stageInner | 2,857,771 / 863,126 | 2,857,973 / 760,696 | 1,490,449 / 530,672 | 1,490,551 / 482,050 |
| verifyTx (gas, bytes) | 4,615,946, 92,964 B | 4,608,503, 92,836 B | 4,420,799, 85,124 B | 4,457,964, 86,244 B |
| submitHeaders | 143,381 | 143,425 | 108,528 | 108,560 |
| outer blocks (padded) | 7,245 (8,192) | 5,931 (8,192) | 4,053 (4,096) | 3,339 (4,096) |
| prove inner + outer (wall) | 22.6 s + 198.4 s | 22.9 s + 309.8 s* | 12.2 s + 80.1 s | 12.8 s + 185.1 s* |
| peak RAM (maxrss) | 16.96 GB | 16.69 GB | 9.20 GB | 8.52 GB |

\* The brain's GPU and CPU were shared during these runs (load average about 19), so the outer wall times are not comparable with round 4. The outer trace size is the same, padded to 8,192 / 4,096.

**Result.** The measured saving is about 55k gas per header on the pair, almost all of it in stageInner (−102k per proof). On 1 header the saving is about 11k, which is inside verifyTx noise.

**Cheats on the full-size agg pair (all rejected).**
- AIR cheat: stageInner reverts with "inner ood" and verify with "inner".
- Cheat 13.
- The 4 header cheats.
- Wrong committee.
- The box-side test mode and the small proofs also rejected the wrong message, tampered s2 and the cheat prover.

## 56. Experiment 3: threshold sampling over a committed signer set — works, but costs gas

**Design.**
- The signer set is one keccak Merkle root over N key hashes, keccak(h bytes), zero-padded to 2^depth.
- For each header, exactly t = 4 signers are sampled: x_c = keccak(keccak(height | parent) | c) mod N, taking the first 4 distinct values, sorted.
- stageHeadersSampled checks a depth-d path for each sampled signer, through StarkW2Sample.checkSet (an external library, so the verifier stays at 24,412 B).
- Filler slots 0 and 3 must be zero, so a signature blob can't use an unchecked slot.
- The verifier records the committee per header as keccak(root | N | 0 0 0 0). The bridge is unchanged and holds one id for the whole set (one epoch).

**Why membership is checked on chain and not in the proof.** The contract needs the h bytes anyway, for on-chain HashToPoint and the inner seed. So proving membership in the proof would not remove any calldata, and keccak paths on chain are cheaper.

Test sets were made with testsign --set N. Only public keys were written. Real chain data does not map, because the chain picks its 6-seat committee by its own lottery and not by this sampling.

| | round 4, 2 test headers (4-of-6) | **sampled, N = 32, t = 4** | **sampled, N = 128, t = 4** | **sampled N = 128 + agg** |
|---|---|---|---|---|
| gas per header (stage + inner + verify) | 4,147,699 | **4,196,704** | **4,187,938** | **4,153,245** |
| ... plus submitHeaders | 4,217,171 | **4,264,285** | **4,255,525** | **4,220,832** |
| stage / stageInner | 2,858,913 / 863,606 | 2,919,987 / 863,886 | 2,937,399 / 863,682 | 2,937,399 / 761,032 |
| stage calldata | 9,348 B (real pair) | 10,756 B | 11,268 B | 11,268 B |
| verifyTx (gas, bytes) | 4,572,878, 91,716 B | 4,609,535, 93,060 B | 4,574,795, 92,676 B | 4,608,059, 92,708 B |
| submitHeaders | 138,945 | 135,161 | 135,173 | 135,173 |
| prove inner + outer (wall) | – | 26.5 s + 230.4 s | 26.4 s + 393.9 s* | 24.0 s + 261.4 s* |
| peak RAM | – | 17.30 GB | 17.31 GB | 16.90 GB |

\* Shared GPU, as in section 55.

**Result.** Sampling adds about 60k to 80k gas per proof at staging: the paths, the sampling and the bigger calldata. Prover cost is unchanged, because the signature count is the same. The gain is structural, not in gas: the committee can stay fixed for an epoch instead of changing at every height, so there are no per-height handovers.

**forge SampledW2 (7/7 on each of N = 32, N = 128 and N = 128 + agg).**
- Verify plus bridge E2E.
- Wrong root, wrong path, non-zero filler slot, non-sampled set member (with its own valid path), wrong N and altered header are all rejected.

**What the real chain would need (not changed).**
- One registry root per epoch over all registered seat keys, as keccak(h bytes) leaves. The chain uses Poseidon committee roots today.
- t = 4 signers drawn from an unbiasable seed. keccak(height | parent) can be ground by the parent's proposer, so the chain needs a VRF or beacon.
- Nodes must sign only when sampled.
- A safety argument for 4 random signers out of N in place of 4-of-6.

## 57. Round 5 summary

| experiment | gas/header | + submit | verifyTx | proof bytes | bits outer; inner | peak RAM | prove (inner + outer) | status |
|---|---|---|---|---|---|---|---|---|
| baseline, round 4, 2 real headers | 4,168,422 | 4,240,112 | 4,615,946 | 92,964 | 104/68; 110/65 | 16.96 GB | 22.6 s + 198.4 s | – |
| 1: HashToPoint in proof (1,024-column stand-in, 1 header) | – | – | – | – | – | inner 18.75 GB; outer >12 GB-headroom abort | inner 140.2 s; outer aborted at 16 s | **wall** |
| 1: (2,633 columns) | – | – | – | – | – | aborted at 8 to 9 s | – | **wall** |
| 2: agg, 2 real headers | **4,113,586** | **4,185,299** | 4,608,503 | 92,836 | 104/68; 110/65 | 16.69 GB | 22.9 s + 309.8 s | **works** |
| 3: sampled N = 128, t = 4 (test set) | 4,187,938 | 4,255,525 | 4,574,795 | 92,676 | 104/68; 110/65 | 17.31 GB | 26.4 s + 393.9 s | **works** (+gas) |
| 2 + 3 combined, N = 128 (test set) | 4,153,245 | 4,220,832 | 4,608,059 | 92,708 | 104/68; 110/65 | 16.90 GB | 24.0 s + 261.4 s | **works** |

**Best measured result.** Experiment 2 alone on the real pair: 4,113,586 gas per header, or 4,185,299 with the bridge submit. That is 1.3% below round 4.

**forge.**
- 120/120 on the default box fixtures (70 W2, 21 + 2 bridge, 7 sampled, 19 W, 1 gas harness).
- On the full-size agg pair: 70/70 W2 (with the AIR cheat and cheat 13) and 23/23 bridge.
- Agg single header: 64/64 W2 and 18/18 bridge (2-header tests excluded).
- SampledW2: 7/7 on each of three fixtures.
- 69/69 W2 on the combined proof.

The watchdog aborted only the experiment-1 runs. Both models stayed loaded.


## 58. Round 6 (14 Dec 2026): experiment 1 rerun with the Ollama models unloaded — stopped after a global OOM

Scott approved unloading the brain's models for this experiment only.

**Ollama state recorded before the run.** Both models were pinned, with keep_alive -1 (expires 2319), context 65,536, size_vram 64.5 GB (gpt-oss:120b) and 22.9 GB (qwen4:office). The pin is set three ways:
- the gate's PINNED and PIN_CTXS settings;
- the ollama-preload warm-up (keep_alive -1, num_ctx 65,536);
- the server setting OLLAMA_KEEP_ALIVE=-1.

**Unload.** Both models were unloaded on 11435 with keep_alive 0, which raised MemAvailable from 23 GB to 114 GB. The gate and its file were not changed. After a reload, both models were also paused through the gate's own hold lease (/_gate/hold), so gate traffic could not wake them.

**What went wrong.**
- A client calling Ollama directly on 11435 still reloaded qwen4 at 14:03 and gpt-oss at 14:04, 14:08 and onwards (UTC+0, Europe/London). I logged 54 reload sightings, about 80 GB of models.
- The 1-second watchdog (MemAvailable < 8 GB) could not react fast enough. At 14:20:26 the kernel's global OOM killer killed our outer prover (fpl-stark-wire2, anon RSS 61.2 GB). No other process was killed: falcon-pl-node, bitcoind, ckpool and the user services stayed up.
- The run was then stopped by exact PID, and both models were restored and pinned again as before.

**Measured, stand-in widths only (1 real header 353131; constant columns, not Keccak):**

| pad columns | headers | inner peak RAM / time | outer | status |
|---|---|---|---|---|
| 768 | 1 | 14.50 GB / 122.1 s wall (prove 108.6 s) | 31,419 blocks, padded 32,768 (logT 22). OOM-killed after 949 s at 61.2 GB anon RSS, while about 80 GB of models had been reloaded beside it. | wall (not a clean measurement) |
| 1,024 | 1 | 18.38 GB by 134 s, then stopped by the operator (round 5 full run: 18.75 GB / 165.5 s) | not run (logT 23) | stopped |
| 2,633 and 5,266 | 1 and 2 | not run | – | not run |

**Estimate, not measured.** The outer prover's RAM roughly doubles with each step in logT: 8.5 GB at logT 19 and 17 GB at logT 20 in round 4. That projects to about 67 GB at logT 22 (768 columns, which would fit beside an empty box) and about 134 GB at logT 23 (1,024 columns and up, which won't fit in 123 GB).
- A full header's HashToPoint (about 5,266 columns) would need about 190,000 outer blocks, logT 25, and over 500 GB.
- On chain it would also need about 10.5k extra inner OOD values per proof (about 337 KB of calldata, which is over one transaction).
- So the estimated net gas against the ~1.15M saved per header is negative under the current design.

**GPU note.** All the outer runs already use the experimental HIP library (libfplgpu.so, FPL_GPU=1). It speeds up proving but does not change RAM, so it does not move this wall.

**Next step if this is retried.** Stop or redirect the direct 11435 client first, or run on a box without the models. Use a faster watchdog, or a cgroup memory limit (for example systemd-run -p MemoryMax) so the kernel kills only the prover.


## 59. Round 7 (15 Dec 2026): committee rotation through the signed next_committee_root (no handover record, no node change)

Scott chose the recommended route. The handover record and the epoch schedule are gone from 'FalconStarkBridge.sol'. Rotation now follows what the chain already signs.

**How the chain commits the next committee.** Each header's ledger hash is sha256("pl-ledger:v4-seal" | inner_hash | next_committee_root | claim_root) (fd-pl 'qc_header::outer_hash_hex'). The committee signs that hash (4-of-6) inside the header statement, so the opening is covered by the signature.

**What submitHeaders now does.**
- It takes 'opens' as three words per header: inner_hash, next_committee_root and claim_root.
- It checks the sha256 opening against the header's hash. A mismatch reverts with "opening".
- It computes the committee root of that header's 6 key hashes and requires it to equal the previous header's opened next_committee_root. For the first header it uses the genesis value. A mismatch reverts with "committee". The previous header can sit inside the same batch.
- The root is computed exactly as the chain computes current_committee_root:
  - MiMC-7 over BN254, 91 rounds, constants sha256("falcon-pl-mimc7-bn254-v1|i");
  - pk_leaf = mimc2 fold over 32 words of 16 coefficients;
  - merkle8 with pk_leaf(0) padding;
  - the 6 keys in lottery order (library 'FalconCommitteeRoot', all rounds unrolled).
- Height, parent, network, replay and the verifier records (accepted, headersOf, comOf) are checked as before. The claim root is emitted in the event.

**Keys and genesis.**
- Keys enter once through 'registerKey(h)'. Anyone can call it, because the leaf is a pure function of the public key, and coefficients must be below q.
- Genesis is trusted: the tip (height and hash) and the tip's next_committee_root.

**Checked against real chain data** (falcon1 sigs-v2 records for 353131 and 353132, public fields only):
- The opened sha256 equals both header hashes.
- The Solidity root of 353131's committee is 072ed285…, its current_committee_root.
- The Solidity root of 353132's committee is 1aacee70… That equals 353131's next_committee_root, so the real pair goes through the rotation check.

**Gas (anvil receipts, full-size agg real pair, section 55 proof).**

| | old bridge (section 55) | rotation bridge |
|---|---|---|
| submitHeaders, 2 headers | 143,425 | 342,623 |
| gas per header incl. submit | 4,185,299 | 4,284,898 |
| registerKey (once per new key) | – | 689,773 to 692,144 (≈44k if already registered) |

The +100k per header is the two MiMC merkle8 trees (14 MiMC-7 calls each) plus the opening calldata. A loop-based first version cost 650,039 for the 2-header submit; unrolling the rounds and dropping the claim-root storage write brought it to 342,623.

**Tests.**
- 'test/FalconStarkBridge.t.sol': 20 unit tests with synthetic registered committees.
  - Accepted: rotation across batches, rotation inside one batch.
  - Rejected: wrong committee, old committee after rotation, committee order swapped, forged next root ("opening"), unregistered key, bad coefficient, broken parent (batch and tip), skipped height (batch and tip), same-session replay, re-proven headers, unverified session, headers not proven, wrong network, committee set mismatch, opens length.
- 4 end-to-end tests with the real verifier and a real full-size proof of 353131→353132:
  - accepted with rotation, then replay rejected;
  - wrong genesis committee rejected;
  - forged next root rejected;
  - altered headers rejected.
- Results: 121/121 on the default fixtures; 70/70 W2 + 20/20 + 4/4 bridge on the agg real pair with AIR cheat and cheat 13 still rejected.

Not deployed. Any live use needs Scott's OK.

## 60. Round 7 (15 Dec 2026): further gas experiments

Same setup as section 55 (inner lb10 Q9 pow20, outer lb6 Q12 pow32, fold 2+8, one verify tx, AggAir) unless stated. Baseline: 4,113,586 gas per header
(2 real headers 353131/353132, stage + inner + verify), 4,284,898 with the rotation bridge's submitHeaders (section 59). Measured means anvil receipts or m3 output;
anything else is labelled as an estimate. Models stayed loaded and pinned all round (MemAvailable about 22.9 GB with both resident).

### 60.1 Experiment e: assembly fold in the FRI loop — kept

- `_foldMemArr` (the per-query fold by 8 at every FRI layer) was an 8-point inverse DFT plus Horner: 56 mulmods through a fresh memory twiddle array per call.
  It is now three radix-2 butterflies with challenges r, r², r⁴ (r = beta·y⁻¹), twiddles as immediates, the 1/2 per level folded into INV8.
  Same value: Σ_m (beta·y⁻¹)^m · y^m F_m = Σ_m beta^m F_m, and points t, t+4 of the coset are negatives.
- **verifyTx (agg real pair, r5_a2): 4,608,503 → 3,940,032 (−668,471 gas, −14.5%)**, same 92,836 B calldata, status 1.
- Per header: **3,779,351** (was 4,113,586, −8.1%); with submitHeaders 342,623: **3,950,662** (was 4,284,898).
- Tests: 121/121 on the default fixtures; on the agg real pair W2 70/70 (AIR cheat and cheat 13 rejected), bridge 20/20 + 4/4, Sampled 7/7.
- Security unchanged (verifier arithmetic only): outer 104 claimed / 68 provable, inner 110 / 65.
- StarkVerifierW2 runtime is 24,567 B (9 B under EIP-170).
- **Tried, not adopted:** final-polynomial Horner in calldata assembly. It took StarkVerifierW2 to 24,809 B, over EIP-170, so anvil refused the deploy. To use it, code has to move out first.

### 60.2 Experiment a: 3–4 headers per proof — inner side measured, outer blocked by RAM

Outer blocks from m3 (agg, real headers 353131–353134, 4 signers each at committee positions 1, 2, 4, 5). The outer fits 2^20 rows when blocks ≤ 8,192:

| headers | inner (claimed / provable bits) | outer blocks (padded) | inner prove | inner peak RSS |
|---|---|---|---|---|
| 2 (control) | lb10 Q9 pow20 (110 / 65) | 5,931 (8,192) | 24.5 s | 2.87 GB |
| 3 | lb10 Q9 pow20 (110 / 65) | 8,523 (16,384) | 35.7 s | 4.06 GB |
| **3** | **lb10 Q8 pow26 (106 / 66)** | **7,576 (8,192)** | 37.4 s | 4.05 GB |
| 3 | lb11 Q7 pow28 (105 / 66.5) | 6,650 (8,192) | 73.4 s | 8.07 GB |
| 4 | lb10 Q8 pow26 (106 / 66) | 9,880 (16,384) | 45.8 s | 5.20 GB |
| 4 | lb11 Q7 pow28 (105 / 66.5) | 8,666 (16,384) | 103.2 s | 10.44 GB |

- **3 headers fit the same 2^20 outer as 2 headers** if the inner swaps one query for 6 more grinding bits (Q8 pow26). That keeps ≥104 claimed bits and raises provable bits from 65 to 66. Grinding added about 2 s.
- 4 headers needs a 2^21 outer (about 34 GB) in every configuration that stays at or above 104/65 within the inner RAM margin. Skipped under the about 30 GB rule.
- **Outer proof and gas not measured.** The 2^20 outer peaks at about 16.7 GB. With both models pinned MemAvailable is about 22.9 GB, so it would fall to about 6 GB, below the 8 GB abort line. mhr-spec-worker reloads unloaded models within about 60 s, so unloading them doesn't help unless the worker is paused.
- Estimate (not measured), 3 headers at Q8 pow26: stageHeaders about 4.23M (+1.37M per header, from the 1- and 2-header receipts), stageInner about 1.04M (+0.28M per header),
  verifyTx about 3.94M (same 2^20 outer, with 60.1). That is **about 3.07M per header**, plus submitHeaders. Prover RAM is the same as now.
- The contract's `nh <= 2` check would need raising to 3, and the 3-header proof would need its own cheat run before adoption.

### 60.3 Experiments b, c, d: not run this round

- **b, fold by 8/16 in the final stage**, and **c, more values per leaf with an earlier stop**: both change the outer proof layout, so each needs a new 2^20 outer proof (about 16.7 GB). That is blocked by RAM for the same reason as 60.2.
  Section 40's byte accounting still holds: arity 16 doubles the opened coset to save one layer, and an earlier stop grows the final polynomial more than it saves in paths. Expected effect is ±0, not a win.
- **d, one more recursion layer**: needs a new wrapper AIR over a Poseidon-committed outer. That can't be built in one pass, and section 40 expects no gain, since the wrapper's on-chain shape matches the current outer. Not built.

### 60.4 Round 7 summary

| | gas per header | + submitHeaders | verifyTx | peak prover RAM | security outer / inner (claimed / provable) |
|---|---|---|---|---|---|
| baseline (section 55, 2 headers) | 4,113,586 | 4,284,898 | 4,608,503 | 16.69 GB | 104/68 · 110/65 |
| **e: assembly fold (kept), 2 headers** | **3,779,351** | **3,950,662** | **3,940,032** | 16.69 GB (prover unchanged) | 104/68 · 110/65 |
| a: 3 headers, inner Q8 pow26 + e | about 3.07M (estimate) | not measured | about 3.94M (estimate) | about 16.7 GB (estimate; inner 4.05 GB measured) | 104/68 · 106/66 |
| a: 4 headers | skipped (2^21 outer, about 34 GB) | | | | |
| b, c, d | not run (see 60.3) | | | | |

## 61. Round 8 (15 Dec 2026): full-resource push — headers per proof, earlier FRI stop, recursion scope

Every number in this section is measured: anvil receipts (--hardfork prague) or prover output on the brain, with `/usr/bin/time -v` maxrss.
Setup: outer lb6 Q12 pow32 (104 claimed / 68 provable), with the section 60.1 assembly fold. For N ≥ 3 the inner is AggAir lb10 Q8 pow26
(106 / 66); the 2-header baseline is inner lb10 Q9 pow20 (110 / 65). Inputs are the real consecutive Falcon testnet headers 353131–353141
(public fields from falcon1 sigs-v2; signers at committee positions 1, 2, 4, 5). Every batch goes through the rotation bridge: genesis 353130 plus 353131's
committee root, then each header's committee root equals the previous header's opened next_committee_root.

Brain resources: mhr-spec-worker stopped and disabled (Scott, t366u). brain-research-ai paused during the runs, then restarted. Both models unloaded
through the Ollama API (keep_alive 0). The 2^22 run held both pinned models through the gate's /_gate/hold lease API, so no queued request could reload them.
Every run had a cgroup MemoryMax and a 0.5 s MemAvailable < 8 GB watchdog; no watchdog abort happened.

### 61.1 Results

Tx count per batch: stageHeaders + stageInner + verifyTx (+ submitHeaders on the bridge). registerKey is a one-time cost of about 690k per new key.

| variant | headers | stageHeaders | stageInner | verifyTx (calldata B) | total | **per header** | + submitHeaders | **per header with submit** | outer rows | prove inner + outer | peak RAM (outer) | result |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| baseline (60.1 fold) | 2 | 2,857,973 | 760,696 | 3,940,032 (92,836) | 7,558,701 | 3,779,351 | 342,623 | 3,950,662 | 2^20 | 24.5 s + about 310 s | 16.69 GB | pass |
| **a, N=3** | 3 | 4,227,709 | 1,040,093 | 3,945,826 (93,220) | 9,213,628 | **3,071,209** | 468,174 | **3,227,267** | 2^20 (8,121 blocks) | 36.3 + 425.2 s | 17.67 GB | pass |
| **a, N=4** | 4 | 5,600,864 | 1,320,084 | 4,106,745 (95,524) | 11,027,693 | **2,756,923** | 593,638 | **2,905,333** | 2^21 (10,569) | 38.7 + 438.4 s | 32.42 GB | pass |
| **a, N=6** | 6 | 8,366,418 | 1,880,816 | 4,129,878 (96,196) | 14,377,112 | **2,396,185** | 844,688 | **2,536,967** | 2^21 (15,465) | 57.9 + 522.9 s | 34.79 GB | pass |
| **a, N=11** | 11 | 15,275,202 | 3,290,756 | 4,437,292 (100,708) | 23,003,250 | **2,091,205** | 1,472,252 | **2,225,046** | 2^22 (27,705) | 103.7 + 1,176.1 s | 67.89 GB | pass |
| c, earlier stop (4 FRI layers, 128 final coeffs), N=2 | 2 | 2,857,955 | 760,686 | 4,399,378 (91,172) | 8,018,019 | 4,009,010 | 342,595 | 4,180,307 | 2^20 | 20.1 + 354.8 s | 16.98 GB | **fail: +459k** |
| c, N=3 | 3 | 4,227,709 | 1,040,093 | 4,383,416 (90,564) | 9,651,218 | 3,217,073 | 468,174 | 3,373,131 | 2^20 | 36.3 + 285.9 s | 18.08 GB | **fail: +438k** |

Notes:
- **Every N fits one verify tx.** At N=11 the verify calldata is 100,708 B and stageHeaders is 15.28M gas, which is 91% of the 2^24 per-tx cap. **N = 11 is the most per batch**
  without splitting stageHeaders. With N = 12 stageHeaders would pass the cap (about 1.39M per header).
- **The curve flattens toward about 1.8M per header.** From N=6 to N=11 the marginal cost is 1,725,228 per header (1,850,740 with submit). Staged signatures (about 1.39M) and inner OOD
  (about 0.28M) are paid per header, and the verify tx (3.9–4.4M) is shared. Halving the per-header cost again would need cheaper signature staging, not a cheaper verifier.
- verifyTx sits close to the EIP-7623 calldata floor: at N=11, 4,437,292 gas against a 4,008,100 floor. Verifier compute cuts beyond about 0.4M can't help.
- **Cheats at N=3 (all rejected):** inner AIR cheat (FPL_CHEAT_AIR, honest outer) reverts with "inner ood"; cheat 13 (wrong copy binding) is rejected.
  StarkVerifierW2 70/70 with the 3-header proof as the honest fixture (tampered values and nodes, header cheats, transcript cheats). FalconStarkBridgeE2E 4/4 at N=3 (real rotation
  over 3 headers, replay, wrong genesis committee, forged next root, altered headers). N=4/6/11 were accepted end to end on anvil, bridge included.
- Contract changes kept: header cap `nh <= 16`, signature cap `n <= 64`, and the E2E test and SendW2 take the openings file from env (STARK_BRIDGE_JSON / BRIDGE_JSON).
  StarkVerifierW2 is still 24,567 B (9 B under EIP-170).

### 61.2 Experiments b and c (FRI final stage)

- **c (earlier stop) fails.** MIN_FINAL 128 (prover and verifier) drops one FRI layer and saves 1,664 B of verify calldata. But the 128-coefficient final check at 12 queries costs
  more than it saves: verifyTx +459,346 (N=2) and +437,590 (N=3).
- With the final Horner loop in calldata assembly, measured with the size limit disabled:
  - fold 2+8 with 16 final coefficients: verifyTx **3,880,193** (−59,839);
  - c: 3,910,763.
  So c still loses by 30,570 even with assembly. The assembly Horner needs StarkVerifierW2 at 24,804 B, **228 B over EIP-170**. It is not committed, and would need about 230 B moved into a library first.
- **b (fold by 16 in the final stage) was not built.** An exact multiproof model of this proof's FRI layout matches the real proof: 419 values and 695 nodes modelled, against 420 and 691 real.
  It gives −19 words for 8,8,8,16 (final 64), which is less than c's measured −52 words, and c already loses on gas. b would also need new fold-16 code in a verifier that has 9 B of room.

### 61.3 Experiment d: one more recursion layer (scope, not prototyped)

Scope:
1. A Poseidon-committed variant of the outer (trace, setup, composition and FRI trees). Today they are keccak, and a keccak AIR (about 2,600 columns) can't be wrapped within RAM.
2. A wrapper AIR that verifies that outer proof: 12 queries × (3 trees about 25 deep + 5 FRI layers) of Poseidon paths, the leaf hashes of about 35 columns × 2 points, the DEEP and fold arithmetic, and the transcript. That is a circuit of about the same size as wire2 itself.
3. A wrapper prover and its on-chain verifier.

Estimated effort: about 2–3 weeks for one engineer, plus a new audit surface. Estimated cost: about +17 GB and +5–8 min of proving.

Expected gain: none on verify gas. The wrapper's on-chain verifier has the same shape as the current outer verifier (Q12 lb6, about 35 columns), and verifyTx is already close to the calldata floor.
The per-header cost is dominated by staging (61.1), which recursion doesn't touch. A smaller final proof would need a non-post-quantum SNARK wrapper, which is excluded. **Not recommended.**

### 61.4 Best combination

**Assembly fold (60.1) + 11 real headers per proof + inner Q8 pow26: 2,091,205 gas per header, 2,225,046 with the rotation bridge's submitHeaders.**
That is −49.2% against the 4,113,586 baseline (−48.1% against 4,284,898 with submit). Security: outer 104/68, inner 106/66. One batch is 4 txs, every one under the 2^24 cap and 128 KB.
For lower latency, N=6 gives 2,536,967 with submit using a 2^21 outer (34.8 GB).

## 62. Decision (15 Dec 2026): N = 6 headers per proof is the canonical batch

Scott chose 6 headers per batch for the STARK bridge ("Go with 6 headers per batch").

**Measured N=6 figures** (section 61.1, anvil receipts, real headers 353131–353136, inner AggAir lb10 Q8 pow26, outer lb6 Q12 pow32):
- **2,536,967 gas per header including the rotation bridge's submitHeaders** (2,396,185 before submit).
  stageHeaders 8,366,418, stageInner 1,880,816, verifyTx 4,129,878, submitHeaders 844,688. Re-measured unchanged after this change.
- **Prove time about 9.7 min** (inner 57.9 s + outer 522.9 s).
- **Peak RAM 34.79 GB** (outer, maxrss).
- **Proof about 124 KB** (prover proof_bytes 123,656 B; verifyTx calldata 96,196 B). It fits in one verify tx, but not by much.
- Security: outer 104 claimed / 68 provable bits, inner 106 / 66.

**What changed**
- Contracts: comments record the canonical batch. The header cap stays at 16 and the signature cap at 64, so batches of 1..16 still work.
  Named constants were tried, but they put StarkVerifierW2 67 B over EIP-170, so they were dropped. Sizes now: StarkVerifierW2 24,567 B, FalconStarkBridge 8,975 B.
- Tests: the header-batch tests (STARK_HN, formerly STARK_H2) and the bridge end-to-end tests default to the N=6 fixtures (proofs/r8_n6.json, proofs/rb_6.json).
  The end-to-end test checks that the default batch has 6 headers. The header tests now work for any batch of 2 or more.
  Other sizes stay selectable through env; the 2-header pair still passes 4/4 with STARK_REAL_PAIR=proofs/r5_a2.json STARK_BRIDGE_JSON=proofs/real_bridge.json.
- Scripts: `tools/pq-stark/m4/stark/batch_n6.sh` proves a batch with N=6 by default. SendW2's default openings file is proofs/rb_6.json.
- Fixtures are not tracked in git, as before. They live in the local forge project.

## 63. Round 9 (15 Dec 2026): full-size N=6 cheat matrix

All proofs here are full size and use the canonical N=6 batch (real Falcon testnet headers 353131–353136, inner AggAir lb10 Q8 pow26, outer lb6 Q12 pow32, one chunk, 2^21 outer rows).
They were generated on the brain, 3 at a time, with the Ollama models unloaded and held at the gate, a MemAvailable < 8 GB watchdog (never fired), and a cgroup MemoryMax per run.
Each cheat proof was also sent to a local anvil chain (--hardfork prague): honest staging first, then `stageInner` and `verifyTx` as real transactions. The revert reason was read back by replaying the failed transaction.

### 63.1 Prover cheats at N=6 (14 classes, all rejected)

| # | cheat (prover side) | forge test | anvil: rejected at | reason | outer prove / peak RSS |
|---|---|---|---|---|---|
| 1 | wrong opened leaf value in the wiring | testInvalidWiringRejected | verifyTx | ood | 1,011 s / 33.9 GB |
| 2 | flipped Merkle direction (query index no longer matches the transcript) | testWrongQueryIndexRejected | verifyTx | ood | 749 s / 33.9 GB |
| 3 | wrong inner OOD value absorbed by the transcript | testWrongTranscriptInputRejected | stageInner | inner ood | 845 s / 33.8 GB |
| 4 | wrong in-circuit challenge Z + 1 | testWrongChallengeCheatRejected | stageInner | sig terms | 840 s / 33.5 GB |
| 5 | wrong direction bit in the y product | testWrongBitCheatRejected | verifyTx | ood | 829 s / 33.9 GB |
| 6 | wrong public inner fin coefficient | testWrongFinCheatRejected | verifyTx | ood | 898 s / 33.7 GB |
| 7 | wrong inverse hint | testWrongInverseHintCheatRejected | verifyTx | ood | 1,324 s / 33.4 GB |
| 8 | wrong fold-weight (kappa) hint | testWrongKappaHintCheatRejected | verifyTx | ood | 1,416 s / 33.7 GB |
| 9 | wrong carried register | testWrongRegisterCheatRejected | verifyTx | ood | 844 s / 33.3 GB |
| 10 | wrong Kz value | testWrongKzCheatRejected | verifyTx | ood | 642 s / 33.9 GB |
| 11 | wrong leaf with a valid Merkle path (FPL_CHEAT_LEAF) | testWrongLeafValidPathCheatRejected | stageInner | inner ood | 856 s / 33.7 GB |
| 12 | wrong inner logup challenge ch0 + 1 | testWrongInnerChallengeCheatRejected | stageInner | sig terms | 914 s / 33.9 GB |
| 13 | wrong inner OOD copy binding | testWrongInnerOodBindingCheatRejected | stageInner | inner ood | 995 s / 33.8 GB |
| 14 | inner trace breaks the AIR, outer proof honest (FPL_CHEAT_AIR; h_low true) | testInnerAirCheatRejected | stageInner | inner ood | 813 s / 33.8 GB |

Prove times are higher than the 523 s of the honest N=6 run because 3 proofs shared the CPU and GPU. Peak RSS is the outer maxrss.

### 63.2 Honest N=6

- Honest proof (r8_n6.json) accepted on anvil: stageHeaders 8,366,418, stageInner 1,880,816, verifyTx 4,129,878, submitHeaders 844,688, every transaction status 1 (section 61/62 figures, re-run).
- Honest 2-chunk N=6 proof (prove 527 s, 34.0 GB; chunks 80,328 B and 80,264 B): accepted by testStagedChunksAccept, and a tampered chunk is rejected by testStagedTamperedChunkRejected.

### 63.3 Header, signature and bridge cheats at N=6 (new forge tests, real N=6 fixture)

Verifier (StarkVerifierW2): each of the 6 headers altered in turn, two middle headers swapped, one header dropped (5 against a proof of 6), a duplicated header, the nonce of the last signature flipped,
the public key of the last signature flipped (not the committee member), two signers swapped between headers, and the staged signature terms tampered. All rejected.
Existing tests now run at N=6 as well: header 2 altered, headers swapped, height changed, header replaced by header 1, non-committee key, duplicate member, wrong committee, wrong signature data and challenge, short or unstaged data.
Bridge (FalconStarkBridge, E2E over the 6 real headers with rotation): replay, wrong genesis committee, forged next root (first, middle and last opening), altered headers, skipped height ("height"), wrong network ("network"), short openings ("opens len"). All rejected.

### 63.4 Totals

forge: **134 tests, 0 failed** (StarkVerifierW2 78, bridge unit 20, bridge E2E 9, sampled 7, older verifier 19, header gas 1). StarkVerifierW2 24,567 B (9 B under EIP-170), FalconStarkBridge 8,975 B.
Fixtures (the proofs and openings under proofs/) are local and not tracked in git. The cheat proofs are env-selectable (STARK_CHEAT, STARK_CHEAT2..14), defaulting to proofs/n6_c<N>.json; the honest chunks are proofs/n6_k.c0.json and n6_k.c1.json.
SendW2 has a TRY=true mode that sends stageInner and verifyTx with a fixed gas limit so a rejection is recorded on chain (used for 63.1).

## 64. Round 10 (15 Dec 2026): stageHeaders + verifyTx in one transaction (live Sepolia saving)

### 64.1 Why

On Sepolia's current fork, a transaction pays at least 15,000 + 64 gas per calldata byte (the calldata floor). The first live run (section 63, report 3.1) showed verifyTx (96,196 B) and stageInner (33,252 B) paying that floor rather than their execution gas: 6,171,544 and 2,143,128. stageHeaders is computation-heavy (8.7M gas, small calldata), so carrying the proof in the same transaction hides the floor.

### 64.2 Change (security checks unchanged)

stageInner previously had to come after stageHeaders (it checked keccak(d) against the on-chain sigTH). It can now come first:
- The inner AIR check still runs over the supplied signature terms d, exactly as before.
- Its result is filed under keccak(hk, keccak(d)), where hk is the existing inner key (bound to the proof's public inputs). An entry for different terms, or for another transcript, is a different key, so nobody can overwrite or reuse a pending entry.
- _transcript (verifyTx / submitChunk) looks the result up under keccak(hk, sigTH[sk]), where sigTH is what stageHeaders computed on chain from the real headers and signatures. So inner work only counts when its d equals the on-chain terms; otherwise verify reverts "inner".
- If headers are already staged, stageInner still rejects wrong terms early ("sig terms"). The old order (headers, inner, verify) keeps working.
- New stateless router StarkW2Batch.stageAndVerify(verifier, stageCall, verifyCall): checks the two selectors ("sel"), calls stageHeaders then verifyTx on the verifier, and bubbles any revert, so the transaction is all-or-nothing.
- Helper _sk() replaces the repeated keccak(pub[4], pub[12], pub[7]). StarkVerifierW2 stays 24,567 B (9 B under EIP-170); StarkW2Batch 712 B.

### 64.3 Tests

test/BatchW2.t.sol (8 new): inner-first + batch accepted (key and headers hash checked); old order still accepted; inner-first without headers rejected "inner"; inner-first with tampered terms rejected "inner"; each of the 6 headers altered in the batch rejected; reuse of an inner result for another transcript rejected "inner"; router selector guard; all 14 full-size N=6 cheat proofs (section 63) rejected in the new order.
forge: **142 tests, 0 failed** (134 existing + 8).

### 64.4 Measurements

Local anvil fork of Sepolia (same 6-header proof, heights 353131-353136): all 42 transactions succeeded; merged transaction 13,044,583 gas, 123,876 B calldata.
Limits: 13.04M is under the 2^24 = 16,777,216 per-transaction cap (about 3.7M headroom). The transaction is about 124 KB against geth's ~128 KB (131,072 B) transaction-size limit, about 7 KB headroom. The N=6 proof has a fixed shape so this size does not vary, but a larger batch would not fit this way.

Sepolia (chain 11155111), deployer 0x36d0Eb37b9F738c2b246fe1D5C2dCD9bf744A24E, libraries and periodic tables reused from the first deployment (identical code):

| Step | Contract | Tx | Gas |
|---|---|---|---|
| deploy | StarkVerifierW2 0x1935a3bb0d303fade92102b06960f8890adf7873 | [tx](https://sepolia.etherscan.io/tx/0x875fed42cec03518897f6c67a32fb53cb6d37003a43212a4b858f6e4704f6ac9) | 43,221,767 |
| deploy | StarkW2Batch 0x871d37d66e89a42ead15a94c5cb1ba2f28253ff4 | [tx](https://sepolia.etherscan.io/tx/0xb3cd052007b52ce2a1beb26621ca9895c25f3665b42454e93f3c54a1d3f450cc) | 1,306,678 |
| stageInner | StarkVerifierW2 | [tx](https://sepolia.etherscan.io/tx/0x9253549c4246760547bdca1e7e7c4d168d8e677cbd56d6c7e1422d6be83f4322) | 2,143,128 |
| stageHeaders + verifyTx | StarkW2Batch.stageAndVerify | [tx](https://sepolia.etherscan.io/tx/0xd24d50777908a0a712003a73e183aebaf4e646fda20f5b416aabc0461c98faa2) | 13,044,595 |
| deploy | FalconStarkBridge 0x55438edb8b8cd383f3388051eb35dbb7196d8d8a | [tx](https://sepolia.etherscan.io/tx/0x8d7625445d52fa3ec7b5057112aca9860f4052cb1ef7260f06a3a15906f2b022) | 15,008,683 |
| submitHeaders | FalconStarkBridge | [tx](https://sepolia.etherscan.io/tx/0xacb692e49f3060b324cd536b40d0d9e8474ff819de83587ff2ba57ab74b9c254) | 1,476,228 |

Plus 36 registerKey. All 42 succeeded.
Per header, live: (2,143,128 + 13,044,595 + 1,476,228) / 6 = **2,777,325 gas**, down from 3,083,983 in the first live run (-306,658, about 9.9%). The local (pre-fork pricing) test figure stays 2,536,967.

SendW2: BATCH=true runs this order; PER_A / PER_B reuse deployed periodic tables; pass --libraries to reuse deployed libraries.
