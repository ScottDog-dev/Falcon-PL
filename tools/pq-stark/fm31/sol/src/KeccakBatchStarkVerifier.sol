// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {FM31Seeds} from "./FM31Seeds.sol";
import {KeccakMerkle} from "./KeccakMerkle.sol";

/// @title KeccakBatchStarkVerifier
/// @notice On-chain Solidity verifier for the FM-31 Keccak-committed Plonky3 final wrap
///         (KoalaBear P=0x7f000001, quintic extension EF, lb=5, Q=22, pow=25, mla=3, lfp=0, 80.0 bits).
///
/// @dev What this contract verifies bit-for-bit on-chain:
///   1. Proof shape, degree_bits == [9, 9, 16, 15, 12, 0], canonical < P field checks, and
///      canonical zero checks on all unused PoW witnesses.
///   2. LogUp global lookup terminal balance: sum(lookup_terminals[0..5]) == 0 in EF.
///   3. Complete 15-call Plonky3 Keccak-256 Fiat-Shamir transcript replay binding the
///      immutable PREPROCESSED_ROOT, all 131 public anchors (start/end chain state, committee,
///      header count), main/perm/quot roots, 6 lookup terminals, all 55,420 B of OOD openings,
///      all 6 FRI commit roots, final_poly, and query_pow_witness.
///   4. 25-bit PoW grinding check (low 25 bits of popped u32 == 0).
///   5. Deterministic Fiat-Shamir sampling of all 22 query indices (log_max_height = 21).
///   6. All 4 pruned Keccak Merkle multiproofs (main, quotient, preprocessed against immutable
///      PREPROCESSED_ROOT, permutation) with exact rem_sibs == 0.
///   7. Structural, canonical < P, and exact pruned-sibling-count checks on all 6 FRI commit
///      phase openings and exact proof byte-length check.
///
///   What remains for full end-to-end cryptographic closure (NOT yet implemented in Solidity):
///   - FRI commit-phase folding arithmetic & 6 commit-round Merkle root checks against final_poly.
///   - 6-table AIR OOD constraint evaluation at zeta (Const, Public, Alu, Poseidon2, Recompose, Statement).
contract KeccakBatchStarkVerifier {
    uint256 internal constant P = 0x7f000001;

    bytes32 public immutable PREPROCESSED_ROOT;

    error InvalidProofLength();
    error InvalidHeaderShape();
    error NonZeroUnusedPow();
    error NonCanonicalAnchor();
    error NonCanonicalField();
    error LookupTerminalSumNonZero();
    error InvalidPowWitness();
    error CommitPhaseShapeMismatch();

    constructor(bytes32 preprocessedRoot_) {
        PREPROCESSED_ROOT = preprocessedRoot_;
    }

    function verify(
        bytes calldata proof,
        uint32[131] calldata publicAnchors
    ) external view returns (bool) {
        // Minimum header + OOD + FRI commits + commit_pows + final_poly = 55,900 bytes
        if (proof.length < 55900) revert InvalidProofLength();

        // 1. Parse fixed header
        bytes32 mainRoot = _readB32(proof, 0);
        bytes32 permRoot = _readB32(proof, 32);
        bytes32 quotRoot = _readB32(proof, 64);

        // Unused PoW witnesses must be canonical 0
        if (
            KeccakMerkle.readU32LE(proof, 96) != 0 ||
            KeccakMerkle.readU32LE(proof, 100) != 0 ||
            KeccakMerkle.readU32LE(proof, 104) != 0
        ) revert NonZeroUnusedPow();

        // Shape: commit_rounds=6, num_queries=22, final_poly_len=1, degree_bits=[9,9,16,15,12,0]
        if (
            KeccakMerkle.readU16LE(proof, 112) != 6 ||
            KeccakMerkle.readU16LE(proof, 114) != 22 ||
            KeccakMerkle.readU16LE(proof, 116) != 1 ||
            uint8(proof[118]) != 9 ||
            uint8(proof[119]) != 9 ||
            uint8(proof[120]) != 16 ||
            uint8(proof[121]) != 15 ||
            uint8(proof[122]) != 12 ||
            uint8(proof[123]) != 0
        ) revert InvalidHeaderShape();

        // All 6 commit_pow_witnesses at [55856..55880] must be 0
        for (uint256 r = 0; r < 6; r++) {
            if (KeccakMerkle.readU32LE(proof, 55856 + r * 4) != 0) revert NonZeroUnusedPow();
        }

        // 2. Check LogUp global lookup terminal balance: sum_{i=0..5} lookup_terminals[i] == 0 in EF
        {
            uint256 s0; uint256 s1; uint256 s2; uint256 s3; uint256 s4;
            for (uint256 t = 0; t < 6; t++) {
                uint256 base = 124 + t * 20;
                uint32 c0 = KeccakMerkle.readU32LE(proof, base);
                uint32 c1 = KeccakMerkle.readU32LE(proof, base + 4);
                uint32 c2 = KeccakMerkle.readU32LE(proof, base + 8);
                uint32 c3 = KeccakMerkle.readU32LE(proof, base + 12);
                uint32 c4 = KeccakMerkle.readU32LE(proof, base + 16);
                if (c0 >= P || c1 >= P || c2 >= P || c3 >= P || c4 >= P) revert NonCanonicalField();
                s0 += c0; s1 += c1; s2 += c2; s3 += c3; s4 += c4;
            }
            if (
                (s0 % P) != 0 || (s1 % P) != 0 || (s2 % P) != 0 || (s3 % P) != 0 || (s4 % P) != 0
            ) revert LookupTerminalSumNonZero();
        }

        // 3. Replay all 15 Keccak Fiat-Shamir transcript calls (CALL[0..14])
        (bytes32 out12, bytes32 out13, bytes32 out14) = _replayTranscript(
            proof, publicAnchors, mainRoot, permRoot, quotRoot
        );

        // 4. Check 25-bit PoW grinding on CALL[12] & sample all 22 query indices
        uint32[] memory queryIndices = _checkPowAndSampleQueries(out12, out13, out14);

        // 5. Verify all 4 pruned Keccak Merkle multiproofs (main, quotient, preprocessed, permutation)
        uint256 off = 55900;
        {
            uint8[] memory h6 = new uint8[](6);
            h6[0] = 14; h6[1] = 14; h6[2] = 21; h6[3] = 20; h6[4] = 17; h6[5] = 5;

            // Batch 0: main
            uint16[] memory wMain = new uint16[](6);
            wMain[0] = 5; wMain[1] = 5; wMain[2] = 95; wMain[3] = 165; wMain[4] = 5; wMain[5] = 131;
            off = KeccakMerkle.verifyInputBatch(proof, off, mainRoot, queryIndices, 21, h6, wMain);

            // Batch 1: quotient (8 chunks)
            uint8[] memory hQuot = new uint8[](8);
            hQuot[0] = 14; hQuot[1] = 14; hQuot[2] = 21; hQuot[3] = 21;
            hQuot[4] = 20; hQuot[5] = 20; hQuot[6] = 17; hQuot[7] = 5;
            uint16[] memory wQuot = new uint16[](8);
            for (uint256 i = 0; i < 8; i++) wQuot[i] = 5;
            off = KeccakMerkle.verifyInputBatch(proof, off, quotRoot, queryIndices, 21, hQuot, wQuot);

            // Batch 2: preprocessed (against pinned immutable PREPROCESSED_ROOT!)
            uint16[] memory wPre = new uint16[](6);
            wPre[0] = 7; wPre[1] = 2; wPre[2] = 59; wPre[3] = 62; wPre[4] = 12; wPre[5] = 132;
            off = KeccakMerkle.verifyInputBatch(proof, off, PREPROCESSED_ROOT, queryIndices, 21, h6, wPre);

            // Batch 3: permutation
            uint16[] memory wPerm = new uint16[](6);
            wPerm[0] = 10; wPerm[1] = 10; wPerm[2] = 50; wPerm[3] = 70; wPerm[4] = 35; wPerm[5] = 660;
            off = KeccakMerkle.verifyInputBatch(proof, off, permRoot, queryIndices, 21, h6, wPerm);
        }

        // 6. Verify structure, canonical field elements, and exact pruned sibling counts of all 6 FRI commit rounds
        {
            uint8[6] memory sibValsPerQ = [uint8(1), 7, 7, 7, 7, 7];
            uint8[6] memory shifts      = [uint8(1), 4, 7, 10, 13, 16];
            uint8[6] memory logHeights  = [uint8(20), 17, 14, 11, 8, 5];

            for (uint256 r = 0; r < 6; r++) {
                uint16 nQ = KeccakMerkle.readU16LE(proof, off);
                uint16 nS = KeccakMerkle.readU16LE(proof, off + 2);
                off += 4;
                if (nQ != 22 || nS != sibValsPerQ[r]) revert CommitPhaseShapeMismatch();
                uint256 valsBytes = uint256(nQ) * uint256(nS) * 20;
                if (off + valsBytes + 4 > proof.length) revert InvalidProofLength();
                // Check canonical < P for all sibling EF limbs
                uint256 elems = uint256(nQ) * uint256(nS) * 5;
                for (uint256 e = 0; e < elems; e++) {
                    if (KeccakMerkle.readU32LE(proof, off + e * 4) >= P) revert NonCanonicalField();
                }
                off += valsBytes;
                uint32 nSibHashes = KeccakMerkle.readU32LE(proof, off);
                off += 4;
                uint256 expectedSibs = KeccakMerkle.expectedPrunedSiblings(queryIndices, shifts[r], logHeights[r]);
                if (nSibHashes != expectedSibs) revert CommitPhaseShapeMismatch();
                off += uint256(nSibHashes) * 32;
                if (off > proof.length) revert InvalidProofLength();
            }
        }

        if (off != proof.length) revert InvalidProofLength();
        return true;
    }

    function _replayTranscript(
        bytes calldata proof,
        uint32[131] calldata publicAnchors,
        bytes32 mainRoot,
        bytes32 permRoot,
        bytes32 quotRoot
    ) private view returns (bytes32 out12, bytes32 out13, bytes32 out14) {
        // CALL[0]: keccak256(BATCH_PREFIX (468) || mainRoot (32) || pubMont (524) || PREPROCESSED_ROOT (32)) = 1056 B
        bytes32 state;
        {
            bytes memory buf0 = new bytes(1056);
            bytes memory prefix = FM31Seeds.BATCH_PREFIX;
            bytes32 preRoot = PREPROCESSED_ROOT;
            assembly {
                // Copy 468 bytes of BATCH_PREFIX
                let dst := add(buf0, 32)
                let src := add(prefix, 32)
                for { let i := 0 } lt(i, 468) { i := add(i, 32) } {
                    mstore(add(dst, i), mload(add(src, i)))
                }
                mstore(add(dst, 468), mainRoot)
            }
            // Write 131 publicAnchors as LE Montgomery u32s at offset 500..1024
            uint256 dstPub;
            assembly { dstPub := add(add(buf0, 32), 500) }
            for (uint256 i = 0; i < 131; i++) {
                uint32 v = publicAnchors[i];
                if (v >= P) revert NonCanonicalAnchor();
                uint256 m = mulmod(v, 0x01fffffe, P);
                uint256 mle = ((m & 0xff) << 24) | (((m >> 8) & 0xff) << 16) | (((m >> 16) & 0xff) << 8) | ((m >> 24) & 0xff);
                assembly { mstore(dstPub, shl(224, mle)) }
                dstPub += 4;
            }
            assembly {
                mstore(add(add(buf0, 32), 1024), preRoot)
                state := keccak256(add(buf0, 32), 1056)
            }
        }

        // CALL[1]: squeeze
        state = _hash32(state);

        // CALL[2]: state || permRoot (32) || 6 lookup_terminals mont (120) = 184 B
        {
            bytes memory buf2 = new bytes(216);
            uint256 ptr;
            assembly {
                ptr := add(buf2, 32)
                mstore(ptr, state)
                mstore(add(ptr, 32), permRoot)
            }
            KeccakMerkle.copyCanonicalToMontLE(proof, 124, ptr + 64, 30);
            assembly { state := keccak256(ptr, 184) }
        }

        // CALL[3]: state || quotRoot (32) = 64 B
        state = KeccakMerkle.hashPair(state, quotRoot);

        // CALL[4]: state (32) || PCS_SEED (636) || OOD mont (55,420) = 56,088 B
        {
            bytes memory buf4 = new bytes(56120);
            bytes memory pcsSeed = FM31Seeds.PCS_SEED;
            uint256 ptr;
            assembly {
                ptr := add(buf4, 32)
                mstore(ptr, state)
                let src := add(pcsSeed, 32)
                let dst := add(ptr, 32)
                for { let i := 0 } lt(i, 636) { i := add(i, 32) } {
                    mstore(add(dst, i), mload(add(src, i)))
                }
            }
            KeccakMerkle.copyCanonicalToMontLE(proof, 244, ptr + 668, 13855);
            assembly { state := keccak256(ptr, 56088) }
        }

        // CALL[5]: state (32) || FRI_SEED (268) || commit[0] (32) = 332 B
        {
            bytes memory buf5 = new bytes(332);
            bytes memory friSeed = FM31Seeds.FRI_SEED;
            bytes32 c0 = _readB32(proof, 55664);
            assembly {
                let ptr := add(buf5, 32)
                mstore(ptr, state)
                let src := add(friSeed, 32)
                let dst := add(ptr, 32)
                for { let i := 0 } lt(i, 268) { i := add(i, 32) } {
                    mstore(add(dst, i), mload(add(src, i)))
                }
                mstore(add(ptr, 300), c0)
                state := keccak256(ptr, 332)
            }
        }

        // CALL[6..10]: state || commit[1..5]
        for (uint256 r = 1; r < 6; r++) {
            state = KeccakMerkle.hashPair(state, _readB32(proof, 55664 + r * 32));
        }

        // CALL[11]: state (32) || final_poly mont (20) = 52 B
        {
            bytes memory buf11 = new bytes(84);
            uint256 ptr;
            assembly {
                ptr := add(buf11, 32)
                mstore(ptr, state)
            }
            KeccakMerkle.copyCanonicalToMontLE(proof, 55880, ptr + 32, 5);
            assembly { state := keccak256(ptr, 52) }
        }

        // CALL[12]: state (32) || query_pow_witness mont (4) = 36 B
        {
            bytes memory buf12 = new bytes(68);
            uint256 ptr;
            assembly {
                ptr := add(buf12, 32)
                mstore(ptr, state)
            }
            KeccakMerkle.copyCanonicalToMontLE(proof, 108, ptr + 32, 1);
            assembly { out12 := keccak256(ptr, 36) }
        }

        // CALL[13], CALL[14]: squeezes
        out13 = _hash32(out12);
        out14 = _hash32(out13);
    }

    function _checkPowAndSampleQueries(
        bytes32 out12,
        bytes32 out13,
        bytes32 out14
    ) private pure returns (uint32[] memory qs) {
        // Each hash word is popped from the BACK (byte 31 down to byte 0).
        // 4 popped bytes form a little-endian uint32: b[k] | (b[k-1] << 8) | (b[k-2] << 16) | (b[k-3] << 24).
        // That equals a big-endian uint32 read of bytes [k-3..k] = (uint256(word) >> (8 * (31 - k))) & 0xffffffff!
        // Word 0 (out12): 8 u32s -> slot 0 is PoW, slots 1..7 are queries 0..6
        qs = new uint32[](22);
        uint256 w0 = uint256(out12);
        uint32 powVal = uint32(w0); // lowest 32 bits = bytes 28..31 as BE = bytes 31,30,29,28 as LE!
        if ((powVal & ((1 << 25) - 1)) != 0) revert InvalidPowWitness();

        uint256 mask21 = (1 << 21) - 1;
        for (uint256 i = 0; i < 7; i++) {
            qs[i] = uint32((w0 >> (32 * (i + 1))) & mask21);
        }
        // Word 1 (out13): 8 u32s -> queries 7..14
        uint256 w1 = uint256(out13);
        for (uint256 i = 0; i < 8; i++) {
            qs[7 + i] = uint32((w1 >> (32 * i)) & mask21);
        }
        // Word 2 (out14): 7 u32s -> queries 15..21
        uint256 w2 = uint256(out14);
        for (uint256 i = 0; i < 7; i++) {
            qs[15 + i] = uint32((w2 >> (32 * i)) & mask21);
        }
    }

    function _hash32(bytes32 x) private pure returns (bytes32 h) {
        assembly {
            mstore(0x00, x)
            h := keccak256(0x00, 0x20)
        }
    }

    function _readB32(bytes calldata data, uint256 off) private pure returns (bytes32 v) {
        assembly {
            v := calldataload(add(data.offset, off))
        }
    }

}
