# PQ STARK verifier (milestone 1)

Design and measured numbers: docs/PQ-STARK-VERIFIER.md. Local test only, not audited.

- prover/fri_prove.py: reference FRI prover (pure Python; needs pycryptodome). Usage: `fri_prove.py <logN0> <queries> <pow_bits> <out.json> [--cheat]`
- fri/: Foundry project. Run `forge install foundry-rs/forge-std --no-git` once, then `forge test -vv`. Default fixtures are proofs/p16.json and proofs/c16.json; set FRI_PROOF and FRI_CHEAT to use others. src/FriVerifier.sol is generated from FriVerifier.tmpl.sol with `python3 gen.py FriVerifier.tmpl.sol src/FriVerifier.sol`.
- gpu/gpu_trial.hip: CPU (OpenMP) versus AMD GPU (HIP) benchmark of the Stark252 NTT and the Keccak Merkle tree. Build with `hipcc -O3 -fopenmp --offload-arch=gfx1151 gpu_trial.hip -o gpu_trial`, then run `./gpu_trial 16 20 22 24`. results.txt holds the brain run.
