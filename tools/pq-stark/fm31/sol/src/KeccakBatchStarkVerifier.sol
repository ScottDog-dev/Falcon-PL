// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {FM31Seeds} from "./FM31Seeds.sol";
import {KeccakMerkle} from "./KeccakMerkle.sol";
import {KoalaBear} from "./KoalaBear.sol";
import {AirConstraintVerifier} from "./AirConstraintVerifier.sol";
import {FriVerifier} from "./FriVerifier.sol";

/// @title KeccakBatchStarkVerifier
/// @notice Complete single-call on-chain Solidity verifier for the FM-31 Keccak-committed Plonky3 final wrap
///         (KoalaBear P=0x7f000001, quintic extension EF5, lb=5, Q=22, pow=25, mla=3, lfp=0).
contract KeccakBatchStarkVerifier {
    uint256 internal constant P = 0x7f000001;

    bytes32 public immutable PREPROCESSED_ROOT;
    AirConstraintVerifier public immutable AIR_VERIFIER;
    FriVerifier public immutable FRI_VERIFIER;

    error InvalidProofLength();
    error InvalidHeaderShape();
    error NonZeroUnusedPow();
    error NonCanonicalAnchor();
    error NonCanonicalField();
    error LookupTerminalSumNonZero();
    error InvalidPowWitness();

    constructor(bytes32 preprocessedRoot_, address airVerifier_, address friVerifier_) {
        PREPROCESSED_ROOT = preprocessedRoot_;
        AIR_VERIFIER = AirConstraintVerifier(airVerifier_);
        FRI_VERIFIER = FriVerifier(friVerifier_);
    }

    function verify(
        bytes calldata proof,
        uint32[131] calldata publicAnchors
    ) external view returns (bool) {
        if (proof.length < 55900) revert InvalidProofLength();

        bytes32 mainRoot = _readB32(proof, 0);
        bytes32 permRoot = _readB32(proof, 32);
        bytes32 quotRoot = _readB32(proof, 64);

        if (
            KeccakMerkle.readU32LE(proof, 96) != 0 ||
            KeccakMerkle.readU32LE(proof, 100) != 0 ||
            KeccakMerkle.readU32LE(proof, 104) != 0
        ) revert NonZeroUnusedPow();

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

        for (uint256 r = 0; r < 6; r++) {
            if (KeccakMerkle.readU32LE(proof, 55856 + r * 4) != 0) revert NonZeroUnusedPow();
        }

        // Global LogUp lookup terminal sum == 0 in EF5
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
            if ((s0 % P) != 0 || (s1 % P) != 0 || (s2 % P) != 0 || (s3 % P) != 0 || (s4 % P) != 0) {
                revert LookupTerminalSumNonZero();
            }
        }

        // Replay 15-call Keccak Fiat-Shamir transcript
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

        uint256 busAlpha; uint256 busBeta;
        (busAlpha, busBeta, state) = _sampleTwoEF(state);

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
        uint256 alphaAir;
        (alphaAir, state) = _sampleEF(state);

        state = KeccakMerkle.hashPair(state, quotRoot);
        uint256 zeta;
        (zeta, state) = _sampleEF(state);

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
        uint256 alphaFri;
        (alphaFri, state) = _sampleEF(state);

        bytes32[6] memory commitRoots;
        uint256[6] memory betas;
        {
            bytes memory friSeed = FM31Seeds.FRI_SEED;
            bytes memory buf5 = new bytes(364);
            bytes32 c0 = _readB32(proof, 55664);
            commitRoots[0] = c0;
            assembly ("memory-safe") {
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
            (betas[0], state) = _sampleEF(state);
        }
        for (uint256 r = 1; r < 6; r++) {
            bytes32 cr = _readB32(proof, 55664 + r * 32);
            commitRoots[r] = cr;
            state = KeccakMerkle.hashPair(state, cr);
            (betas[r], state) = _sampleEF(state);
        }

        uint256 finalPoly;
        {
            bytes memory buf11 = new bytes(84);
            uint256 ptr;
            assembly ("memory-safe") { ptr := add(buf11, 32) mstore(ptr, state) }
            KeccakMerkle.copyCanonicalToMontLE(proof, 55880, ptr + 32, 5);
            assembly ("memory-safe") { state := keccak256(ptr, 52) }
            finalPoly = KoalaBear.readEFCalldataLE(proof, 55880);
        }

        bytes32 out12;
        {
            bytes memory buf12 = new bytes(68);
            uint256 ptr;
            assembly ("memory-safe") { ptr := add(buf12, 32) mstore(ptr, state) }
            KeccakMerkle.copyCanonicalToMontLE(proof, 108, ptr + 32, 1);
            assembly ("memory-safe") { out12 := keccak256(ptr, 36) }
        }

        uint32 powVal = uint32(uint256(out12));
        if ((powVal & ((uint32(1) << 25) - 1)) != 0) revert InvalidPowWitness();

        // 6-table AIR OOD constraints
        AIR_VERIFIER.verifyAllConstraints(proof[:55900], publicAnchors, busAlpha, busBeta, alphaAir, zeta);

        // FRI sum_at_z + 4 input batches + commit-phase folding + 6 commit Merkle roots
        uint32[] memory qs = _sampleQueries22(out12);
        (uint256[36] memory aOff, uint256[36] memory sZ) = FRI_VERIFIER.computeSumAtZ(proof[:55900], alphaFri);

        uint256 off0 = 55900;
        uint256 off1 = _batchEnd(proof, off0);
        uint256 off2 = _batchEnd(proof, off1);
        uint256 off3 = _batchEnd(proof, off2);
        uint256 offC = _batchEnd(proof, off3);

        uint256[] memory ro = new uint256[](0);
        ro = FRI_VERIFIER.verifyBatchAndAccumulateRo(0, proof[off0:off1], mainRoot, qs, 5, alphaFri, zeta, aOff, sZ, ro);
        ro = FRI_VERIFIER.verifyBatchAndAccumulateRo(1, proof[off1:off2], quotRoot, qs, 5, alphaFri, zeta, aOff, sZ, ro);
        ro = FRI_VERIFIER.verifyBatchAndAccumulateRo(2, proof[off2:off3], PREPROCESSED_ROOT, qs, 5, alphaFri, zeta, aOff, sZ, ro);
        ro = FRI_VERIFIER.verifyBatchAndAccumulateRo(3, proof[off3:offC], permRoot, qs, 5, alphaFri, zeta, aOff, sZ, ro);

        FRI_VERIFIER.verifyCommitAndFold(proof[offC:], commitRoots, betas, finalPoly, qs, 5, ro);
        return true;
    }

    function _batchEnd(bytes calldata proof, uint256 off) private pure returns (uint256) {
        uint256 nQ = KeccakMerkle.readU16LE(proof, off);
        uint256 nM = KeccakMerkle.readU16LE(proof, off + 2);
        off += 4;
        for (uint256 q = 0; q < nQ; q++) {
            for (uint256 m = 0; m < nM; m++) {
                uint256 w = KeccakMerkle.readU16LE(proof, off);
                off += 2 + w * 4;
            }
        }
        uint256 nS = KeccakMerkle.readU32LE(proof, off);
        return off + 4 + nS * 32;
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

    function _sampleQueries22(bytes32 out12) private pure returns (uint32[] memory qs) {
        qs = new uint32[](22);
        uint256 mask = (uint256(1) << 21) - 1;
        uint256 w0 = uint256(out12);
        for (uint256 i = 0; i < 7; i++) qs[i] = uint32((w0 >> (32 * (i + 1))) & mask);
        bytes32 out13 = _hash32(out12);
        uint256 w1 = uint256(out13);
        for (uint256 i = 0; i < 8; i++) qs[7 + i] = uint32((w1 >> (32 * i)) & mask);
        bytes32 out14 = _hash32(out13);
        uint256 w2 = uint256(out14);
        for (uint256 i = 0; i < 7; i++) qs[15 + i] = uint32((w2 >> (32 * i)) & mask);
    }

    function _hash32(bytes32 x) private pure returns (bytes32 h) {
        assembly ("memory-safe") { mstore(0x00, x) h := keccak256(0x00, 0x20) }
    }

    function _readB32(bytes calldata data, uint256 off) private pure returns (bytes32 v) {
        assembly ("memory-safe") { v := calldataload(add(data.offset, off)) }
    }
}
