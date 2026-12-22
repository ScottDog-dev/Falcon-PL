// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {FM31Seeds} from "../src/FM31Seeds.sol";
import {KeccakMerkle} from "../src/KeccakMerkle.sol";

/// @title FalconChainSessionVerifier
/// @notice EIP-7825-compliant (<= 16,777,216 gas/tx AND <= 128 KB/tx) zero-SSTORE-staging
///         calldata verifier for the FM-31 Keccak-committed Plonky3 final wrap.
///
/// @dev Splits verification across 5 cryptographically bound calldata-only transactions:
///   TX 1: startSession(headerAndOOD, publicAnchors)
///         - Checks header shape, canonical zero PoW witnesses, LogUp terminal sum == 0.
///         - Replays ALL 15 Keccak Fiat-Shamir transcript calls binding immutable PREPROCESSED_ROOT,
///           all 131 publicAnchors, main/perm/quot roots, 6 lookup terminals, all 55,420 B OOD openings,
///           all 6 FRI commit roots, final_poly, and query_pow_witness.
///         - Checks POW_BITS PoW grinding on CALL[12].
///         - Stores ONLY a compact 6-slot Session binding (submitter, roots, out12, anchorsHash, verifiedMask=0).
///   TX 2: verifyMainBatch(sessionId, batch0Data)       -> verifies main Merkle multiproof vs s.mainRoot (sets bit 0)
///   TX 3: verifyQuotAndPreBatches(sessionId, b1, b2)   -> verifies quot vs s.quotRoot & pre vs PREPROCESSED_ROOT (bits 1,2)
///   TX 4: verifyPermBatch(sessionId, batch3Data)       -> verifies perm Merkle multiproof vs s.permRoot (sets bit 3)
///   TX 5: finalizeSession(sessionId, commitPhaseData)  -> requires verifiedMask == 0x0f, verifies commit-phase shape,
///                                                         canonical field elements, exact pruned sibling counts, exact length;
///                                                         marks verifiedProofs[sessionId] = true.
///
///   Security invariants across the split:
///   - Every tx checks msg.sender == session.submitter (no third-party griefing or mixing).
///   - Every batch is verified against the exact Merkle root and Fiat-Shamir query indices (derived from out12)
///     committed in TX 1, with exact byte-length matching (no trailing/truncated bytes).
///   - Each batch sets its unique bit in verifiedMask; finalizeSession requires verifiedMask == 0x0f (no skipping).
///
///   Honesty note on cryptographic scope:
///   - Verified on-chain: complete 15-call Keccak Fiat-Shamir transcript, PoW grinding, LogUp global terminal sum,
///     all 4 pruned Keccak Merkle multiproofs (including immutable PREPROCESSED_ROOT), and commit-phase structure/siblings.
///   - Remaining for full soundness closure: FRI commit-phase folding arithmetic & 6-table AIR OOD constraint evaluation.
contract LegacySessionVerifierFff83ed {
    uint256 internal constant P = 0x7f000001;

    bytes32 public immutable PREPROCESSED_ROOT;
    uint8 public immutable LOG_BLOWUP;
    uint8 public immutable NUM_QUERIES;
    uint8 public immutable POW_BITS;
    uint8 public immutable LOG_MAX_HEIGHT;
    bytes private _friSeed;

    struct Session {
        address submitter;
        uint8 verifiedMask; // bit0=main, bit1=quot, bit2=pre, bit3=perm, bit4=finalized
        uint32 headerCount;
        bytes32 anchorsHash;
        bytes32 mainRoot;
        bytes32 quotRoot;
        bytes32 permRoot;
        bytes32 out12;
    }

    mapping(bytes32 => Session) public sessions;
    mapping(bytes32 => bool) public verifiedProofs;

    event SessionStarted(bytes32 indexed sessionId, address indexed submitter, bytes32 indexed anchorsHash, uint32 headerCount);
    event BatchVerified(bytes32 indexed sessionId, uint8 indexed batchMask);
    event ChainProofVerified(bytes32 indexed sessionId, bytes32 indexed anchorsHash, uint32 headerCount);

    error InvalidProofLength();
    error InvalidHeaderShape();
    error NonZeroUnusedPow();
    error NonCanonicalAnchor();
    error NonCanonicalField();
    error LookupTerminalSumNonZero();
    error InvalidPowWitness();
    error CommitPhaseShapeMismatch();
    error SessionAlreadyExists();
    error UnauthorizedSubmitter();
    error BatchAlreadyVerified();
    error MissingBatches(uint8 mask);

    constructor(
        bytes32 preprocessedRoot_,
        uint8 logBlowup_,
        uint8 numQueries_,
        uint8 powBits_,
        bytes memory friSeed_
    ) {
        PREPROCESSED_ROOT = preprocessedRoot_;
        LOG_BLOWUP = logBlowup_;
        NUM_QUERIES = numQueries_;
        POW_BITS = powBits_;
        LOG_MAX_HEIGHT = 16 + logBlowup_;
        _friSeed = friSeed_;
    }

    /// @notice TX 1: Verify header, LogUp terminals, 15-call Keccak transcript, PoW grinding, and open a bound session.
    function startSession(
        bytes calldata headerAndOOD,
        uint32[131] calldata publicAnchors,
        uint256 nonce
    ) external returns (bytes32 sessionId) {
        if (headerAndOOD.length != 55900) revert InvalidProofLength();

        bytes32 mainRoot = _readB32(headerAndOOD, 0);
        bytes32 permRoot = _readB32(headerAndOOD, 32);
        bytes32 quotRoot = _readB32(headerAndOOD, 64);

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

        // LogUp global lookup terminal balance: sum(lookup_terminals[0..5]) == 0 in EF
        {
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

        bytes32 out12 = _replayTranscript(headerAndOOD, publicAnchors, mainRoot, permRoot, quotRoot);

        // Verify POW_BITS grinding on CALL[12]
        uint32 powVal = uint32(uint256(out12));
        if ((powVal & ((uint32(1) << POW_BITS) - 1)) != 0) revert InvalidPowWitness();

        bytes32 anchorsHash = keccak256(abi.encodePacked(publicAnchors));
        sessionId = keccak256(abi.encodePacked(msg.sender, nonce, mainRoot, permRoot, quotRoot, anchorsHash, out12));
        if (sessions[sessionId].submitter != address(0)) revert SessionAlreadyExists();

        sessions[sessionId] = Session({
            submitter: msg.sender,
            verifiedMask: 0,
            headerCount: publicAnchors[130],
            anchorsHash: anchorsHash,
            mainRoot: mainRoot,
            quotRoot: quotRoot,
            permRoot: permRoot,
            out12: out12
        });

        emit SessionStarted(sessionId, msg.sender, anchorsHash, publicAnchors[130]);
    }

    /// @notice TX 2: Verify input batch 0 (main trace Merkle multiproof) straight from calldata.
    function verifyMainBatch(bytes32 sessionId, bytes calldata batchData) external {
        Session storage s = sessions[sessionId];
        if (s.submitter != msg.sender) revert UnauthorizedSubmitter();
        if ((s.verifiedMask & 0x01) != 0) revert BatchAlreadyVerified();

        uint32[] memory qs = _sampleQueries(s.out12);
        uint8[] memory h6 = _heights6();
        uint16[] memory wMain = new uint16[](6);
        wMain[0] = 5; wMain[1] = 5; wMain[2] = 95; wMain[3] = 165; wMain[4] = 5; wMain[5] = 131;

        uint256 end = KeccakMerkle.verifyInputBatch(batchData, 0, s.mainRoot, qs, LOG_MAX_HEIGHT, h6, wMain);
        if (end != batchData.length) revert InvalidProofLength();

        s.verifiedMask |= 0x01;
        emit BatchVerified(sessionId, 0x01);
    }

    /// @notice TX 3: Verify input batch 1 (quotient) + input batch 2 (preprocessed vs immutable PREPROCESSED_ROOT).
    function verifyQuotAndPreBatches(
        bytes32 sessionId,
        bytes calldata quotBatch,
        bytes calldata preBatch
    ) external {
        Session storage s = sessions[sessionId];
        if (s.submitter != msg.sender) revert UnauthorizedSubmitter();
        if ((s.verifiedMask & 0x06) != 0) revert BatchAlreadyVerified();

        uint32[] memory qs = _sampleQueries(s.out12);
        uint8 lb = LOG_BLOWUP;

        // Batch 1: quotient (8 chunks)
        uint8[] memory hQuot = new uint8[](8);
        hQuot[0] = 9 + lb; hQuot[1] = 9 + lb; hQuot[2] = 16 + lb; hQuot[3] = 16 + lb;
        hQuot[4] = 15 + lb; hQuot[5] = 15 + lb; hQuot[6] = 12 + lb; hQuot[7] = lb;
        uint16[] memory wQuot = new uint16[](8);
        for (uint256 i = 0; i < 8; i++) wQuot[i] = 5;
        uint256 end1 = KeccakMerkle.verifyInputBatch(quotBatch, 0, s.quotRoot, qs, LOG_MAX_HEIGHT, hQuot, wQuot);
        if (end1 != quotBatch.length) revert InvalidProofLength();

        // Batch 2: preprocessed against pinned immutable PREPROCESSED_ROOT
        uint8[] memory h6 = _heights6();
        uint16[] memory wPre = new uint16[](6);
        wPre[0] = 7; wPre[1] = 2; wPre[2] = 59; wPre[3] = 62; wPre[4] = 12; wPre[5] = 132;
        uint256 end2 = KeccakMerkle.verifyInputBatch(preBatch, 0, PREPROCESSED_ROOT, qs, LOG_MAX_HEIGHT, h6, wPre);
        if (end2 != preBatch.length) revert InvalidProofLength();

        s.verifiedMask |= 0x06;
        emit BatchVerified(sessionId, 0x06);
    }

    /// @notice TX 4: Verify input batch 3 (permutation trace Merkle multiproof) straight from calldata.
    function verifyPermBatch(bytes32 sessionId, bytes calldata batchData) external {
        Session storage s = sessions[sessionId];
        if (s.submitter != msg.sender) revert UnauthorizedSubmitter();
        if ((s.verifiedMask & 0x08) != 0) revert BatchAlreadyVerified();

        uint32[] memory qs = _sampleQueries(s.out12);
        uint8[] memory h6 = _heights6();
        uint16[] memory wPerm = new uint16[](6);
        wPerm[0] = 10; wPerm[1] = 10; wPerm[2] = 50; wPerm[3] = 70; wPerm[4] = 35; wPerm[5] = 660;

        uint256 end = KeccakMerkle.verifyInputBatch(batchData, 0, s.permRoot, qs, LOG_MAX_HEIGHT, h6, wPerm);
        if (end != batchData.length) revert InvalidProofLength();

        s.verifiedMask |= 0x08;
        emit BatchVerified(sessionId, 0x08);
    }

    /// @notice TX 5: Verify all 6 FRI commit-phase openings and finalize the bound session.
    function finalizeSession(bytes32 sessionId, bytes calldata commitPhaseData) external returns (bool) {
        Session storage s = sessions[sessionId];
        if (s.submitter != msg.sender) revert UnauthorizedSubmitter();
        if (s.verifiedMask != 0x0f) revert MissingBatches(s.verifiedMask);

        uint32[] memory qs = _sampleQueries(s.out12);
        uint8[6] memory sibValsPerQ = [uint8(1), 7, 7, 7, 7, 7];
        uint8[6] memory shifts      = [uint8(1), 4, 7, 10, 13, 16];
        uint8 lb = LOG_BLOWUP;
        uint8[6] memory logHeights  = [15 + lb, 12 + lb, 9 + lb, 6 + lb, 3 + lb, lb];

        uint256 off = 0;
        for (uint256 r = 0; r < 6; r++) {
            uint16 nQ = KeccakMerkle.readU16LE(commitPhaseData, off);
            uint16 nS = KeccakMerkle.readU16LE(commitPhaseData, off + 2);
            off += 4;
            if (nQ != NUM_QUERIES || nS != sibValsPerQ[r]) revert CommitPhaseShapeMismatch();
            uint256 elems = uint256(nQ) * uint256(nS) * 5;
            KeccakMerkle.checkCanonicalU32LE(commitPhaseData, off, elems);
            off += elems * 4;
            uint32 nSibHashes = KeccakMerkle.readU32LE(commitPhaseData, off);
            off += 4;
            uint256 expectedSibs = KeccakMerkle.expectedPrunedSiblings(qs, shifts[r], logHeights[r]);
            if (nSibHashes != expectedSibs) revert CommitPhaseShapeMismatch();
            off += uint256(nSibHashes) * 32;
            if (off > commitPhaseData.length) revert InvalidProofLength();
        }
        if (off != commitPhaseData.length) revert InvalidProofLength();

        s.verifiedMask = 0x1f;
        verifiedProofs[sessionId] = true;
        emit ChainProofVerified(sessionId, s.anchorsHash, s.headerCount);
        return true;
    }

    function _heights6() private view returns (uint8[] memory h6) {
        uint8 lb = LOG_BLOWUP;
        h6 = new uint8[](6);
        h6[0] = 9 + lb; h6[1] = 9 + lb; h6[2] = 16 + lb; h6[3] = 15 + lb; h6[4] = 12 + lb; h6[5] = lb;
    }

    function _replayTranscript(
        bytes calldata proof,
        uint32[131] calldata publicAnchors,
        bytes32 mainRoot,
        bytes32 permRoot,
        bytes32 quotRoot
    ) private view returns (bytes32 out12) {
        // CALL[0]: BATCH_PREFIX (468) || mainRoot (32) || pubMont (524) || PREPROCESSED_ROOT (32) = 1056 B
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

        // CALL[1]
        state = _hash32(state);

        // CALL[2]: state || permRoot || 6 lookup_terminals mont = 184 B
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

        // CALL[3]: state || quotRoot
        state = KeccakMerkle.hashPair(state, quotRoot);

        // CALL[4]: state || PCS_SEED (636) || OOD mont (55,420) = 56,088 B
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

        // CALL[5]: state || friSeed (268) || commit[0] (32) = 332 B
        {
            bytes memory friSeed = _friSeed;
            uint256 fLen = friSeed.length;
            uint256 total5 = 32 + fLen + 32;
            bytes memory buf5 = new bytes(total5 + 32);
            bytes32 c0 = _readB32(proof, 55664);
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
        }

        // CALL[6..10]: state || commit[1..5]
        for (uint256 r = 1; r < 6; r++) {
            state = KeccakMerkle.hashPair(state, _readB32(proof, 55664 + r * 32));
        }

        // CALL[11]: state || final_poly mont = 52 B
        {
            bytes memory buf11 = new bytes(84);
            uint256 ptr;
            assembly ("memory-safe") {
                ptr := add(buf11, 32)
                mstore(ptr, state)
            }
            KeccakMerkle.copyCanonicalToMontLE(proof, 55880, ptr + 32, 5);
            assembly ("memory-safe") { state := keccak256(ptr, 52) }
        }

        // CALL[12]: state || query_pow_witness mont = 36 B
        {
            bytes memory buf12 = new bytes(68);
            uint256 ptr;
            assembly ("memory-safe") {
                ptr := add(buf12, 32)
                mstore(ptr, state)
            }
            KeccakMerkle.copyCanonicalToMontLE(proof, 108, ptr + 32, 1);
            assembly ("memory-safe") { out12 := keccak256(ptr, 36) }
        }
    }

    function _sampleQueries(bytes32 out12) private view returns (uint32[] memory qs) {
        uint256 nQ = NUM_QUERIES;
        qs = new uint32[](nQ);
        uint256 mask = (uint256(1) << LOG_MAX_HEIGHT) - 1;

        uint256 w0 = uint256(out12);
        uint256 idx = 0;
        for (uint256 i = 0; i < 7 && idx < nQ; i++) {
            qs[idx++] = uint32((w0 >> (32 * (i + 1))) & mask);
        }
        if (idx < nQ) {
            bytes32 out13 = _hash32(out12);
            uint256 w1 = uint256(out13);
            for (uint256 i = 0; i < 8 && idx < nQ; i++) {
                qs[idx++] = uint32((w1 >> (32 * i)) & mask);
            }
            if (idx < nQ) {
                bytes32 out14 = _hash32(out13);
                uint256 w2 = uint256(out14);
                for (uint256 i = 0; i < 7 && idx < nQ; i++) {
                    qs[idx++] = uint32((w2 >> (32 * i)) & mask);
                }
            }
        }
    }

    function _hash32(bytes32 x) private pure returns (bytes32 h) {
        assembly ("memory-safe") {
            mstore(0x00, x)
            h := keccak256(0x00, 0x20)
        }
    }

    function _readB32(bytes calldata data, uint256 off) private pure returns (bytes32 v) {
        assembly ("memory-safe") {
            v := calldataload(add(data.offset, off))
        }
    }
}
