# M2b: proof size and prover RAM (toy AIR)

- prover/: build with cargo build --release, then run target/release/fpl-stark-toy <logT> <queries> <pow_bits> <logBlowup> <out.json> [--cheat] [--selfcheck] [--chunks n]. With --chunks n it writes out.c0.json ... out.c(n-1).json, one per query range, for the staged submit.
- stark/: Foundry project. Run forge install foundry-rs/forge-std --no-git once, then forge test -vv. Generate src/StarkVerifierV3.sol with python3 gen.py StarkVerifierV3.tmpl.sol src/StarkVerifierV3.sol. To send to a local anvil: STARK_FILES=a.json[,b.json,...] forge script script/SendV3.s.sol --broadcast. One file uses verifyTx; several files use submitChunk.
