// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {FM31Seeds} from "./FM31Seeds.sol";
import {KeccakMerkle} from "./KeccakMerkle.sol";
import {KoalaBear} from "./KoalaBear.sol";
import {AirConstraintVerifier} from "./AirConstraintVerifier.sol";
import {FriVerifier} from "./FriVerifier.sol";

/// @title FalconChainSessionVerifier
/// @notice Complete, EIP-7825 / Osaka-compliant (<= 16,777,216 gas/tx AND <= 131,072 bytes/tx)
///         cryptographic verifier for the FM-31 Keccak-committed Plonky3 recursive chain proof.
///
/// @dev Full end-to-end cryptographic checks enforced on-chain before `verifiedProofs[sessionId] = true`:
///   1. Proof shape, degree_bits == [9, 9, 16, 15, 12, 0], canonical < P field checks, zero unused PoW witnesses.
///   2. Global LogUp lookup terminal balance: sum(lookup_terminals[0..5]) == 0 in EF5.
///   3. Complete 15-call Plonky3 Keccak-256 Fiat-Shamir transcript binding immutable PREPROCESSED_ROOT,
///      all 131 publicAnchors, main/perm/quot roots, 6 lookup terminals, all 55,420 B OOD openings,
///      all 6 FRI commit roots, final_poly, and query_pow_witness.
///   4. POW_BITS grinding check and deterministic query-index sampling.
///   5. Complete 6-table AIR OOD constraint evaluation at zeta via immutable AirConstraintVerifier
///      against compile-time codehash-pinned SSTORE2 DAG contracts (bit 4 of verifiedMask).
///   6. All 4 input-batch pruned Keccak Merkle multiproofs (bits 0..3: main, quotient, preprocessed vs
///      immutable PREPROCESSED_ROOT, permutation) + exact reduced-opening accumulation (ro).
///   7. Full 6-round FRI commit-phase folding (log_arities = [1,3,3,3,3,3]), final_poly equality
///      for every query, and all 6 commit-round pruned Keccak Merkle root checks.
///
///   Cross-transaction binding:
///   - ContinuationState (including sessionId, submitter, headerHash, anchorsHash, all roots, all
///     challenges, verifiedMask, sumAtZ, and ro) is hash-committed into `sessionStateHash[sessionId]`.
///   - Every subsequent tx verifies `stateIn.sessionId == sessionId`, `stateIn.submitter == msg.sender`,
///     and `keccak256(abi.encode(stateIn)) == sessionStateHash[sessionId]`.
///   - `finalizeSession` requires `verifiedMask == 0x1f` (all 4 batches + all 6 AIR tables verified),
///     verifies full FRI folding + 6 commit Merkle roots, deletes `sessionStateHash[sessionId]`, and sets
///     `verifiedProofs[sessionId] = true`.
contract FalconChainSessionVerifier {
    uint256 internal constant P = 0x7f000001;
    uint8 internal constant MASK_ALL = 0x1f; // bit0=main, bit1=quot, bit2=pre, bit3=perm, bit4=air

    bytes32 public immutable PREPROCESSED_ROOT;
    uint8 public immutable LOG_BLOWUP;
    uint8 public immutable NUM_QUERIES;
    uint8 public immutable POW_BITS;
    uint8 public immutable LOG_MAX_HEIGHT;
    AirConstraintVerifier public immutable AIR_VERIFIER;
    FriVerifier public immutable FRI_VERIFIER;
    bytes private _friSeed;

    struct ContinuationState {
        bytes32 sessionId;
        address submitter;
        uint8 verifiedMask; // bit0=main, bit1=quot, bit2=pre, bit3=perm, bit4=air
        uint32 headerCount;
        bytes32 headerHash;
        bytes32 anchorsHash;
        bytes32 mainRoot;
        bytes32 quotRoot;
        bytes32 permRoot;
        bytes32 out12;
        uint256 busAlpha;
        uint256 busBeta;
        uint256 alphaAir;
        uint256 zeta;
        uint256 alphaFri;
        uint256[6] betas;
        bytes32[6] commitRoots;
        uint256 finalPoly;
        uint256[36] aOff;
        uint256[36] sZ;
        uint256[] ro;
    }

    struct TranscriptOut {
        bytes32 out12;
        uint256 busAlpha;
        uint256 busBeta;
        uint256 alphaAir;
        uint256 zeta;
        uint256 alphaFri;
        uint256[6] betas;
        bytes32[6] commitRoots;
        uint256 finalPoly;
    }

    mapping(bytes32 => bytes32) public sessionStateHash;
    mapping(bytes32 => bool) public verifiedProofs;

    event SessionStarted(bytes32 indexed sessionId, address indexed submitter, bytes32 indexed anchorsHash, uint32 headerCount, uint8 verifiedMask);
    event SessionContinued(bytes32 indexed sessionId, uint8 verifiedMask);
    event ChainProofVerified(bytes32 indexed sessionId, bytes32 indexed anchorsHash, uint32 headerCount);

    error InvalidProofLength();
    error InvalidHeaderShape();
    error NonZeroUnusedPow();
    error NonCanonicalAnchor();
    error NonCanonicalField();
    error LookupTerminalSumNonZero();
    error InvalidPowWitness();
    error SessionAlreadyExists();
    error InvalidSessionState();
    error UnauthorizedSubmitter();
    error InvalidBatchMask();
    error BatchCountMismatch();
    error AirAlreadyVerified();
    error HeaderOrAnchorHashMismatch();
    error MissingChecks(uint8 mask);

    constructor(
        bytes32 preprocessedRoot_,
        uint8 logBlowup_,
        uint8 numQueries_,
        uint8 powBits_,
        bytes memory friSeed_,
        address airVerifier_,
        address friVerifier_
    ) {
        PREPROCESSED_ROOT = preprocessedRoot_;
        LOG_BLOWUP = logBlowup_;
        NUM_QUERIES = numQueries_;
        POW_BITS = powBits_;
        LOG_MAX_HEIGHT = 16 + logBlowup_;
        _friSeed = friSeed_;
        AIR_VERIFIER = AirConstraintVerifier(airVerifier_);
        FRI_VERIFIER = FriVerifier(friVerifier_);
    }

    /// @notice TX 1: Verify header, LogUp terminals, 15-call Keccak transcript, PoW grinding,
    ///         OOD sum_at_z, and any initial input batches in `initialBatchMask` (bits 0..3).
    function startSession(
        bytes calldata headerAndOOD,
        uint32[131] calldata publicAnchors,
        uint256 nonce,
        uint8 initialBatchMask,
        bytes[] calldata initialBatches
    ) external returns (bytes32 sessionId, ContinuationState memory state) {
        if (headerAndOOD.length != 55900) revert InvalidProofLength();
        if ((initialBatchMask & 0xf0) != 0) revert InvalidBatchMask();

        bytes32 mainRoot = _readB32(headerAndOOD, 0);
        bytes32 permRoot = _readB32(headerAndOOD, 32);
        bytes32 quotRoot = _readB32(headerAndOOD, 64);

        _checkHeaderAndTerminals(headerAndOOD);

        TranscriptOut memory tr = _replayTranscript(headerAndOOD, publicAnchors, mainRoot, permRoot, quotRoot);

        uint32 powVal = uint32(uint256(tr.out12));
        if ((powVal & ((uint32(1) << POW_BITS) - 1)) != 0) revert InvalidPowWitness();

        bytes32 headerHash = keccak256(headerAndOOD);
        bytes32 anchorsHash = keccak256(abi.encodePacked(publicAnchors));
        sessionId = keccak256(abi.encodePacked(msg.sender, nonce, mainRoot, permRoot, quotRoot, anchorsHash, tr.out12));
        if (sessionStateHash[sessionId] != bytes32(0) || verifiedProofs[sessionId]) revert SessionAlreadyExists();

        (uint256[36] memory aOff, uint256[36] memory sZ) = FRI_VERIFIER.computeSumAtZ(headerAndOOD, tr.alphaFri);

        state.sessionId = sessionId;
        state.submitter = msg.sender;
        state.verifiedMask = 0;
        state.headerCount = publicAnchors[130];
        state.headerHash = headerHash;
        state.anchorsHash = anchorsHash;
        state.mainRoot = mainRoot;
        state.quotRoot = quotRoot;
        state.permRoot = permRoot;
        state.out12 = tr.out12;
        state.busAlpha = tr.busAlpha;
        state.busBeta = tr.busBeta;
        state.alphaAir = tr.alphaAir;
        state.zeta = tr.zeta;
        state.alphaFri = tr.alphaFri;
        state.betas = tr.betas;
        state.commitRoots = tr.commitRoots;
        state.finalPoly = tr.finalPoly;
        state.aOff = aOff;
        state.sZ = sZ;
        state.ro = new uint256[](uint256(NUM_QUERIES) * 5);

        if (initialBatchMask != 0) {
            _applyBatches(state, initialBatchMask, initialBatches);
        }

        sessionStateHash[sessionId] = keccak256(abi.encode(state));
        emit SessionStarted(sessionId, msg.sender, anchorsHash, state.headerCount, state.verifiedMask);
    }

    /// @notice Verify all 6 AIR OOD tables against compile-time pinned immutable DAGs (sets bit 4 = 0x10),
    ///         optionally also verifying input batches in `batchMask` (bits 0..3) in the same tx.
    function verifyAirConstraints(
        bytes32 sessionId,
        ContinuationState calldata stateIn,
        bytes calldata headerAndOOD,
        uint32[131] calldata publicAnchors,
        uint8 batchMask,
        bytes[] calldata batches
    ) external returns (ContinuationState memory stateOut) {
        bytes32 expected = sessionStateHash[sessionId];
        if (expected == bytes32(0) || stateIn.sessionId != sessionId || expected != keccak256(abi.encode(stateIn))) {
            revert InvalidSessionState();
        }
        if (stateIn.submitter != msg.sender) revert UnauthorizedSubmitter();
        if ((stateIn.verifiedMask & 0x10) != 0) revert AirAlreadyVerified();
        if ((batchMask & 0xf0) != 0 || (stateIn.verifiedMask & batchMask) != 0) revert InvalidBatchMask();
        if (keccak256(headerAndOOD) != stateIn.headerHash || keccak256(abi.encodePacked(publicAnchors)) != stateIn.anchorsHash) {
            revert HeaderOrAnchorHashMismatch();
        }

        AIR_VERIFIER.verifyAllConstraints(
            headerAndOOD,
            publicAnchors,
            stateIn.busAlpha,
            stateIn.busBeta,
            stateIn.alphaAir,
            stateIn.zeta
        );

        stateOut = stateIn;
        stateOut.verifiedMask |= 0x10;
        if (batchMask != 0) {
            _applyBatches(stateOut, batchMask, batches);
        }
        sessionStateHash[sessionId] = keccak256(abi.encode(stateOut));
        emit SessionContinued(sessionId, stateOut.verifiedMask);
    }

    /// @notice Verify additional input batches (bits 0..3) and update hash-committed continuation state.
    function continueSession(
        bytes32 sessionId,
        ContinuationState calldata stateIn,
        uint8 batchMask,
        bytes[] calldata batches
    ) external returns (ContinuationState memory stateOut) {
        bytes32 expected = sessionStateHash[sessionId];
        if (expected == bytes32(0) || stateIn.sessionId != sessionId || expected != keccak256(abi.encode(stateIn))) {
            revert InvalidSessionState();
        }
        if (stateIn.submitter != msg.sender) revert UnauthorizedSubmitter();
        if (batchMask == 0 || (batchMask & 0xf0) != 0 || (stateIn.verifiedMask & batchMask) != 0) revert InvalidBatchMask();

        stateOut = stateIn;
        _applyBatches(stateOut, batchMask, batches);
        sessionStateHash[sessionId] = keccak256(abi.encode(stateOut));
        emit SessionContinued(sessionId, stateOut.verifiedMask);
    }

    /// @notice Final tx: verify any remaining input batches, require ALL checks complete (verifiedMask == 0x1f),
    ///         run full 6-round FRI folding + final_poly + 6 commit Merkle roots, and mark proof verified.
    function finalizeSession(
        bytes32 sessionId,
        ContinuationState calldata stateIn,
        uint8 finalBatchMask,
        bytes[] calldata finalBatches,
        bytes calldata commitPhaseData
    ) external returns (bool) {
        bytes32 expected = sessionStateHash[sessionId];
        if (expected == bytes32(0) || stateIn.sessionId != sessionId || expected != keccak256(abi.encode(stateIn))) {
            revert InvalidSessionState();
        }
        if (stateIn.submitter != msg.sender) revert UnauthorizedSubmitter();
        if ((finalBatchMask & 0xf0) != 0 || (stateIn.verifiedMask & finalBatchMask) != 0) revert InvalidBatchMask();

        ContinuationState memory st = stateIn;
        if (finalBatchMask != 0) {
            _applyBatches(st, finalBatchMask, finalBatches);
        }
        if (st.verifiedMask != MASK_ALL) revert MissingChecks(st.verifiedMask);

        uint32[] memory qs = _sampleQueries(st.out12);
        FRI_VERIFIER.verifyCommitAndFold(
            commitPhaseData,
            st.commitRoots,
            st.betas,
            st.finalPoly,
            qs,
            LOG_BLOWUP,
            st.ro
        );

        delete sessionStateHash[sessionId];
        verifiedProofs[sessionId] = true;
        emit ChainProofVerified(sessionId, st.anchorsHash, st.headerCount);
        return true;
    }

    function _applyBatches(
        ContinuationState memory st,
        uint8 batchMask,
        bytes[] calldata batches
    ) private view {
        uint32[] memory qs = _sampleQueries(st.out12);
        uint256 bCursor = 0;
        for (uint8 bi = 0; bi < 4; bi++) {
            uint8 bit = uint8(1) << bi;
            if ((batchMask & bit) != 0) {
                if (bCursor >= batches.length) revert BatchCountMismatch();
                bytes32 root = (bi == 0) ? st.mainRoot : (bi == 1) ? st.quotRoot : (bi == 2) ? PREPROCESSED_ROOT : st.permRoot;
                st.ro = FRI_VERIFIER.verifyBatchAndAccumulateRo(
                    bi,
                    batches[bCursor],
                    root,
                    qs,
                    LOG_BLOWUP,
                    st.alphaFri,
                    st.zeta,
                    st.aOff,
                    st.sZ,
                    st.ro
                );
                st.verifiedMask |= bit;
                bCursor++;
            }
        }
        if (bCursor != batches.length) revert BatchCountMismatch();
    }

    function _checkHeaderAndTerminals(bytes calldata headerAndOOD) private view {
        if (
            KeccakMerkle.readU32LE(headerAndOOD, 96) != 0 ||
            KeccakMerkle.readU32LE(headerAndOOD, 100) != 0 ||
            KeccakMerkle.readU32LE(headerAndOOD, 104) != 0
        ) revert NonZeroUnusedPow();

        if (
            KeccakMerkle.readU16LE(headerAndOOD, 112) != 6 ||
            KeccakMerkle.readU16LE(headerAndOOD, 114) != NUM_QUERIES ||
            KeccakMerkle.readU16LE(headerAndOOD, 116) != 1 ||
            uint8(headerAndOOD[118]) != 9 ||
            uint8(headerAndOOD[119]) != 9 ||
            uint8(headerAndOOD[120]) != 16 ||
            uint8(headerAndOOD[121]) != 15 ||
            uint8(headerAndOOD[122]) != 12 ||
            uint8(headerAndOOD[123]) != 0
        ) revert InvalidHeaderShape();

        for (uint256 r = 0; r < 6; r++) {
            if (KeccakMerkle.readU32LE(headerAndOOD, 55856 + r * 4) != 0) revert NonZeroUnusedPow();
        }

        uint256 s0; uint256 s1; uint256 s2; uint256 s3; uint256 s4;
        for (uint256 t = 0; t < 6; t++) {
            uint256 base = 124 + t * 20;
            uint32 c0 = KeccakMerkle.readU32LE(headerAndOOD, base);
            uint32 c1 = KeccakMerkle.readU32LE(headerAndOOD, base + 4);
            uint32 c2 = KeccakMerkle.readU32LE(headerAndOOD, base + 8);
            uint32 c3 = KeccakMerkle.readU32LE(headerAndOOD, base + 12);
            uint32 c4 = KeccakMerkle.readU32LE(headerAndOOD, base + 16);
            if (c0 >= P || c1 >= P || c2 >= P || c3 >= P || c4 >= P) revert NonCanonicalField();
            s0 += c0; s1 += c1; s2 += c2; s3 += c3; s4 += c4;
        }
        if ((s0 % P) != 0 || (s1 % P) != 0 || (s2 % P) != 0 || (s3 % P) != 0 || (s4 % P) != 0) {
            revert LookupTerminalSumNonZero();
        }
    }

    function _replayTranscript(
        bytes calldata proof,
        uint32[131] calldata publicAnchors,
        bytes32 mainRoot,
        bytes32 permRoot,
        bytes32 quotRoot
    ) private view returns (TranscriptOut memory tr) {
        bytes32 state;
        {
            bytes memory buf0 = new bytes(1088);
            bytes memory prefix = FM31Seeds.BATCH_PREFIX;
            bytes32 preRoot = PREPROCESSED_ROOT;
            assembly ("memory-safe") {
                let dst := add(buf0, 32)
                let src := add(prefix, 32)
                for { let i := 0 } lt(i, 468) { i := add(i, 32) } {
                    mstore(add(dst, i), mload(add(src, i)))
                }
                mstore(add(dst, 468), mainRoot)
            }
            uint256 dstPub;
            assembly ("memory-safe") { dstPub := add(add(buf0, 32), 500) }
            for (uint256 i = 0; i < 131; i++) {
                uint32 v = publicAnchors[i];
                if (v >= P) revert NonCanonicalAnchor();
                uint256 m = mulmod(v, 0x01fffffe, P);
                uint256 mle = ((m & 0xff) << 24) | (((m >> 8) & 0xff) << 16) | (((m >> 16) & 0xff) << 8) | ((m >> 24) & 0xff);
                assembly ("memory-safe") { mstore(dstPub, shl(224, mle)) }
                dstPub += 4;
            }
            assembly ("memory-safe") {
                mstore(add(add(buf0, 32), 1024), preRoot)
                state := keccak256(add(buf0, 32), 1056)
            }
        }

        (tr.busAlpha, tr.busBeta, state) = _sampleTwoEF(state);

        {
            bytes memory buf2 = new bytes(216);
            uint256 ptr;
            assembly ("memory-safe") {
                ptr := add(buf2, 32)
                mstore(ptr, state)
                mstore(add(ptr, 32), permRoot)
            }
            KeccakMerkle.copyCanonicalToMontLE(proof, 124, ptr + 64, 30);
            assembly ("memory-safe") { state := keccak256(ptr, 184) }
        }
        (tr.alphaAir, state) = _sampleEF(state);

        state = KeccakMerkle.hashPair(state, quotRoot);
        (tr.zeta, state) = _sampleEF(state);

        {
            bytes memory buf4 = new bytes(56120);
            bytes memory pcsSeed = FM31Seeds.PCS_SEED;
            uint256 ptr;
            assembly ("memory-safe") {
                ptr := add(buf4, 32)
                mstore(ptr, state)
                let src := add(pcsSeed, 32)
                let dst := add(ptr, 32)
                for { let i := 0 } lt(i, 636) { i := add(i, 32) } {
                    mstore(add(dst, i), mload(add(src, i)))
                }
            }
            KeccakMerkle.copyCanonicalToMontLE(proof, 244, ptr + 668, 13855);
            assembly ("memory-safe") { state := keccak256(ptr, 56088) }
        }
        (tr.alphaFri, state) = _sampleEF(state);

        {
            bytes memory friSeed = _friSeed;
            uint256 fLen = friSeed.length;
            uint256 total5 = 32 + fLen + 32;
            bytes memory buf5 = new bytes(total5 + 32);
            bytes32 c0 = _readB32(proof, 55664);
            tr.commitRoots[0] = c0;
            assembly ("memory-safe") {
                let ptr := add(buf5, 32)
                mstore(ptr, state)
                let src := add(friSeed, 32)
                let dst := add(ptr, 32)
                for { let i := 0 } lt(i, fLen) { i := add(i, 32) } {
                    mstore(add(dst, i), mload(add(src, i)))
                }
                mstore(add(ptr, add(32, fLen)), c0)
                state := keccak256(ptr, total5)
            }
            (tr.betas[0], state) = _sampleEF(state);
        }

        for (uint256 r = 1; r < 6; r++) {
            bytes32 cr = _readB32(proof, 55664 + r * 32);
            tr.commitRoots[r] = cr;
            state = KeccakMerkle.hashPair(state, cr);
            (tr.betas[r], state) = _sampleEF(state);
        }

        {
            bytes memory buf11 = new bytes(84);
            uint256 ptr;
            assembly ("memory-safe") { ptr := add(buf11, 32) mstore(ptr, state) }
            KeccakMerkle.copyCanonicalToMontLE(proof, 55880, ptr + 32, 5);
            assembly ("memory-safe") { state := keccak256(ptr, 52) }
            tr.finalPoly = KoalaBear.readEFCalldataLE(proof, 55880);
        }

        {
            bytes memory buf12 = new bytes(68);
            uint256 ptr;
            assembly ("memory-safe") { ptr := add(buf12, 32) mstore(ptr, state) }
            KeccakMerkle.copyCanonicalToMontLE(proof, 108, ptr + 32, 1);
            assembly ("memory-safe") { state := keccak256(ptr, 36) }
            tr.out12 = state;
        }
    }

    function _sampleEF(bytes32 state) private pure returns (uint256 ef, bytes32 nextState) {
        uint256 w = uint256(state);
        uint256 bufIdx = 0;
        uint256[5] memory cs;
        unchecked {
            for (uint256 k = 0; k < 5; k++) {
                while (true) {
                    if (bufIdx == 8) { state = _hash32(state); w = uint256(state); bufIdx = 0; }
                    uint256 v = (w >> (32 * bufIdx)) & 0x7fffffff;
                    bufIdx++;
                    if (v < P) { cs[k] = v; break; }
                }
            }
        }
        ef = KoalaBear.packEF(cs[0], cs[1], cs[2], cs[3], cs[4]);
        nextState = state;
    }

    function _sampleTwoEF(bytes32 state) private pure returns (uint256 ef0, uint256 ef1, bytes32 nextState) {
        uint256 w = uint256(state);
        uint256 bufIdx = 0;
        uint256[10] memory cs;
        unchecked {
            for (uint256 k = 0; k < 10; k++) {
                while (true) {
                    if (bufIdx == 8) { state = _hash32(state); w = uint256(state); bufIdx = 0; }
                    uint256 v = (w >> (32 * bufIdx)) & 0x7fffffff;
                    bufIdx++;
                    if (v < P) { cs[k] = v; break; }
                }
            }
        }
        ef0 = KoalaBear.packEF(cs[0], cs[1], cs[2], cs[3], cs[4]);
        ef1 = KoalaBear.packEF(cs[5], cs[6], cs[7], cs[8], cs[9]);
        nextState = state;
    }

    function _sampleQueries(bytes32 out12) private view returns (uint32[] memory qs) {
        uint256 nQ = NUM_QUERIES;
        qs = new uint32[](nQ);
        uint256 mask = (uint256(1) << LOG_MAX_HEIGHT) - 1;
        uint256 w0 = uint256(out12);
        uint256 idx = 0;
        for (uint256 i = 0; i < 7 && idx < nQ; i++) qs[idx++] = uint32((w0 >> (32 * (i + 1))) & mask);
        if (idx < nQ) {
            bytes32 out13 = _hash32(out12);
            uint256 w1 = uint256(out13);
            for (uint256 i = 0; i < 8 && idx < nQ; i++) qs[idx++] = uint32((w1 >> (32 * i)) & mask);
            if (idx < nQ) {
                bytes32 out14 = _hash32(out13);
                uint256 w2 = uint256(out14);
                for (uint256 i = 0; i < 7 && idx < nQ; i++) qs[idx++] = uint32((w2 >> (32 * i)) & mask);
            }
        }
    }

    function _hash32(bytes32 x) private pure returns (bytes32 h) {
        assembly ("memory-safe") { mstore(0x00, x) h := keccak256(0x00, 0x20) }
    }

    function _readB32(bytes calldata data, uint256 off) private pure returns (bytes32 v) {
        assembly ("memory-safe") { v := calldataload(add(data.offset, off)) }
    }
}
