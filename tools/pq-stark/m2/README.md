# M2: STARK core (toy AIR)

- prover/: Rust prover. Build with cargo build --release, then run target/release/fpl-stark-toy <logT> <queries> <pow_bits> <out.json> [--cheat].
- stark/: Foundry project. Run forge install foundry-rs/forge-std --no-git once, then forge test -vv. The default fixtures are proofs/t10.json and proofs/t10c.json (cheat); set STARK_PROOF and STARK_CHEAT to use others. src/StarkVerifier.sol is generated with python3 gen.py StarkVerifier.tmpl.sol src/StarkVerifier.sol. To send a real tx to a local anvil: STARK_PROOF=... forge script script/SendStark.s.sol --broadcast.
