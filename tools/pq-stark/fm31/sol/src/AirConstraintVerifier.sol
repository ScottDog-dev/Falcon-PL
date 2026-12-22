// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {KoalaBear} from "./KoalaBear.sol";
import {DagConstants} from "./DagBlobs.sol";

/// @title AirConstraintVerifier
/// @notice Evaluates all 6 FM-31 Plonky3 AIR tables at OOD point zeta against compile-time pinned
///         immutable SSTORE2 DAG bytecode contracts (DagBlob0124, DagBlob3, DagBlob5).
///         Reverts if any table's folded constraint evaluation != quotient(zeta) * Z_H(zeta).
contract AirConstraintVerifier {
    address public immutable DAG_0124;
    address public immutable DAG_3;
    address public immutable DAG_5;

    error InvalidDagCodeHash(uint8 blobId);
    error AirConstraintMismatch(uint8 tableIdx);
    error UnknownDagOp(uint8 op);
    error UnknownVarKind(uint8 kind);

    constructor(address dag0124_, address dag3_, address dag5_) {
        if (dag0124_.codehash != DagConstants.HASH_0124) revert InvalidDagCodeHash(0);
        if (dag3_.codehash != DagConstants.HASH_3) revert InvalidDagCodeHash(1);
        if (dag5_.codehash != DagConstants.HASH_5) revert InvalidDagCodeHash(2);
        DAG_0124 = dag0124_;
        DAG_3 = dag3_;
        DAG_5 = dag5_;
    }

    struct TableOffsets {
        uint256 mainL;
        uint256 mainN;
        uint256 quot;
        uint256 preL;
        uint256 preN;
        uint256 permL;
        uint256 permN;
        uint16 permCols; // perm_w / 5
        uint8 quotChunks;
        uint8 degreeBits;
    }

    /// @notice Verify all 6 AIR tables at OOD point `zeta`.
    function verifyAllConstraints(
        bytes calldata headerAndOOD,
        uint32[131] calldata publicAnchors,
        uint256 busAlpha,
        uint256 busBeta,
        uint256 alphaAir,
        uint256 zeta
    ) external view {
        uint256 gamma = KoalaBear.efPow(busBeta, 6);
        uint256 busPrefix0 = KoalaBear.efAdd(busAlpha, gamma);

        // Reusable scratch buffers across all 6 tables
        uint256[] memory regs = new uint256[](3000);
        bytes memory dagBuf = new bytes(DagConstants.LEN_T3);

        // Precompute (zeta - 1)^{-1} once, and (zeta - g_inv)^{-1} for each distinct degree_bits
        // Table degree_bits = [9, 9, 16, 15, 12, 0]
        uint256[] memory denoms = new uint256[](6);
        denoms[0] = KoalaBear.efSub(zeta, 1);
        uint256[6] memory gInvs;
        uint8[6] memory dbs = [uint8(9), 9, 16, 15, 12, 0];
        unchecked {
            for (uint256 ti = 0; ti < 6; ti++) {
                gInvs[ti] = KoalaBear.fInv(KoalaBear.twoAdicGenerator(dbs[ti]));
            }
            denoms[1] = KoalaBear.efSub(zeta, gInvs[0]); // db=9
            denoms[2] = KoalaBear.efSub(zeta, gInvs[2]); // db=16
            denoms[3] = KoalaBear.efSub(zeta, gInvs[3]); // db=15
            denoms[4] = KoalaBear.efSub(zeta, gInvs[4]); // db=12
            denoms[5] = KoalaBear.efSub(zeta, gInvs[5]); // db=0 (same as zeta-1)
        }
        KoalaBear.efBatchInvInPlace(denoms, 6);

        TableOffsets[6] memory tbls = _tableOffsets();
        uint8[6] memory invIdx = [uint8(1), 1, 2, 3, 4, 5];

        for (uint8 ti = 0; ti < 6; ti++) {
            TableOffsets memory t = tbls[ti];
            uint256 n = uint256(1) << t.degreeBits;
            uint256 zetaN = KoalaBear.efPow(zeta, n);
            uint256 zH = KoalaBear.efSub(zetaN, 1);

            uint256[3] memory sels;
            sels[0] = KoalaBear.efMul(zH, denoms[0]);          // is_first
            sels[1] = KoalaBear.efMul(zH, denoms[invIdx[ti]]); // is_last
            sels[2] = KoalaBear.efSub(zeta, gInvs[ti]);        // is_trans

            uint256 pval0 = KoalaBear.readEFCalldataLE(headerAndOOD, 124 + uint256(ti) * 20);

            // Recompose permutation columns (permL, permN)
            uint256[] memory permL = new uint256[](t.permCols);
            uint256[] memory permN = new uint256[](t.permCols);
            unchecked {
                for (uint256 j = 0; j < t.permCols; j++) {
                    permL[j] = KoalaBear.recompose5Calldata(headerAndOOD, t.permL + j * 100);
                    permN[j] = KoalaBear.recompose5Calldata(headerAndOOD, t.permN + j * 100);
                }
            }

            uint256 dagLen = _loadDag(ti, dagBuf);
            uint256 folded = _evalDag(
                dagBuf,
                dagLen,
                regs,
                headerAndOOD,
                t,
                permL,
                permN,
                publicAnchors,
                busPrefix0,
                busBeta,
                pval0,
                sels,
                alphaAir
            );

            uint256 qVal;
            if (t.quotChunks == 1) {
                qVal = KoalaBear.recompose5Calldata(headerAndOOD, t.quot);
            } else {
                uint256 g2n = KoalaBear.twoAdicGenerator(uint256(t.degreeBits) + 1);
                uint256 s0 = KoalaBear.fPow(KoalaBear.GENERATOR, n);
                uint256 s1 = KoalaBear.fPow(KoalaBear.fMul(KoalaBear.GENERATOR, g2n), n);
                uint256 q0 = KoalaBear.recompose5Calldata(headerAndOOD, t.quot);
                uint256 q1 = KoalaBear.recompose5Calldata(headerAndOOD, t.quot + 100);
                uint256 w0 = KoalaBear.efMulBase(KoalaBear.efSub(zetaN, s1), KoalaBear.fInv(KoalaBear.fSub(s0, s1)));
                uint256 w1 = KoalaBear.efMulBase(KoalaBear.efSub(zetaN, s0), KoalaBear.fInv(KoalaBear.fSub(s1, s0)));
                qVal = KoalaBear.efAdd(KoalaBear.efMul(q0, w0), KoalaBear.efMul(q1, w1));
            }

            uint256 rhs = KoalaBear.efMul(qVal, zH);
            if (folded != rhs) revert AirConstraintMismatch(ti);
        }
    }

    function _loadDag(uint8 ti, bytes memory dst) private view returns (uint256 len) {
        address blob;
        uint256 off;
        if (ti == 0) { blob = DAG_0124; off = DagConstants.OFF_T0; len = DagConstants.LEN_T0; }
        else if (ti == 1) { blob = DAG_0124; off = DagConstants.OFF_T1; len = DagConstants.LEN_T1; }
        else if (ti == 2) { blob = DAG_0124; off = DagConstants.OFF_T2; len = DagConstants.LEN_T2; }
        else if (ti == 3) { blob = DAG_3;    off = DagConstants.OFF_T3; len = DagConstants.LEN_T3; }
        else if (ti == 4) { blob = DAG_0124; off = DagConstants.OFF_T4; len = DagConstants.LEN_T4; }
        else              { blob = DAG_5;    off = DagConstants.OFF_T5; len = DagConstants.LEN_T5; }
        assembly ("memory-safe") {
            extcodecopy(blob, add(dst, 32), off, len)
        }
    }

    function _evalDag(
        bytes memory dag,
        uint256 dagLen,
        uint256[] memory regs,
        bytes calldata headerAndOOD,
        TableOffsets memory t,
        uint256[] memory permL,
        uint256[] memory permN,
        uint32[131] calldata publicAnchors,
        uint256 busPrefix0,
        uint256 busBeta,
        uint256 pval0,
        uint256[3] memory sels,
        uint256 alphaAir
    ) private pure returns (uint256 acc) {
        uint256 cursor = 0;
        uint256 rIdx = 0;
        uint256 dagPtr;
        uint256 regsPtr;
        assembly ("memory-safe") {
            dagPtr := add(dag, 32)
            regsPtr := add(regs, 32)
        }

        unchecked {
            while (cursor < dagLen) {
                uint8 op;
                assembly ("memory-safe") {
                    op := byte(0, mload(add(dagPtr, cursor)))
                }
                cursor += 1;

                if (op == 6) {
                    // MUL(a, b)
                    uint256 a;
                    uint256 b;
                    assembly ("memory-safe") {
                        let w := mload(add(dagPtr, cursor))
                        let b0 := byte(0, w)
                        let b1 := byte(1, w)
                        let b2 := byte(2, w)
                        let b3 := byte(3, w)
                        a := mload(add(regsPtr, shl(5, or(b0, shl(8, b1)))))
                        b := mload(add(regsPtr, shl(5, or(b2, shl(8, b3)))))
                    }
                    cursor += 4;
                    uint256 res = KoalaBear.efMul(a, b);
                    assembly ("memory-safe") { mstore(add(regsPtr, shl(5, rIdx)), res) }
                    rIdx += 1;
                } else if (op == 3) {
                    // ADD(a, b)
                    uint256 a;
                    uint256 b;
                    assembly ("memory-safe") {
                        let w := mload(add(dagPtr, cursor))
                        a := mload(add(regsPtr, shl(5, or(byte(0, w), shl(8, byte(1, w))))))
                        b := mload(add(regsPtr, shl(5, or(byte(2, w), shl(8, byte(3, w))))))
                    }
                    cursor += 4;
                    uint256 res = KoalaBear.efAdd(a, b);
                    assembly ("memory-safe") { mstore(add(regsPtr, shl(5, rIdx)), res) }
                    rIdx += 1;
                } else if (op == 4) {
                    // SUB(a, b)
                    uint256 a;
                    uint256 b;
                    assembly ("memory-safe") {
                        let w := mload(add(dagPtr, cursor))
                        a := mload(add(regsPtr, shl(5, or(byte(0, w), shl(8, byte(1, w))))))
                        b := mload(add(regsPtr, shl(5, or(byte(2, w), shl(8, byte(3, w))))))
                    }
                    cursor += 4;
                    uint256 res = KoalaBear.efSub(a, b);
                    assembly ("memory-safe") { mstore(add(regsPtr, shl(5, rIdx)), res) }
                    rIdx += 1;
                } else if (op == 2) {
                    // VAR(kind, idx)
                    uint8 kind;
                    uint256 idx;
                    assembly ("memory-safe") {
                        let w := mload(add(dagPtr, cursor))
                        kind := byte(0, w)
                        idx := or(byte(1, w), shl(8, byte(2, w)))
                    }
                    cursor += 3;
                    uint256 val;
                    if (kind == 0) val = KoalaBear.readEFCalldataLE(headerAndOOD, t.preL + idx * 20);
                    else if (kind == 1) val = KoalaBear.readEFCalldataLE(headerAndOOD, t.preN + idx * 20);
                    else if (kind == 2) val = KoalaBear.readEFCalldataLE(headerAndOOD, t.mainL + idx * 20);
                    else if (kind == 3) val = KoalaBear.readEFCalldataLE(headerAndOOD, t.mainN + idx * 20);
                    else if (kind == 4) val = permL[idx];
                    else if (kind == 5) val = permN[idx];
                    else if (kind == 6) val = uint256(publicAnchors[idx]);
                    else if (kind == 7) val = ((idx & 1) == 0) ? busPrefix0 : busBeta;
                    else if (kind == 8) val = pval0;
                    else if (kind == 9) val = sels[idx];
                    else revert UnknownVarKind(kind);
                    assembly ("memory-safe") { mstore(add(regsPtr, shl(5, rIdx)), val) }
                    rIdx += 1;
                } else if (op == 7) {
                    // FOLD(a)
                    uint256 a;
                    assembly ("memory-safe") {
                        let w := mload(add(dagPtr, cursor))
                        a := mload(add(regsPtr, shl(5, or(byte(0, w), shl(8, byte(1, w))))))
                    }
                    cursor += 2;
                    acc = KoalaBear.efAdd(KoalaBear.efMul(acc, alphaAir), a);
                } else if (op == 1) {
                    // CONST_F(u32 LE)
                    uint256 v;
                    assembly ("memory-safe") {
                        let w := mload(add(dagPtr, cursor))
                        v := or(or(byte(0, w), shl(8, byte(1, w))), or(shl(16, byte(2, w)), shl(24, byte(3, w))))
                    }
                    cursor += 4;
                    assembly ("memory-safe") { mstore(add(regsPtr, shl(5, rIdx)), v) }
                    rIdx += 1;
                } else if (op == 5) {
                    // NEG(a)
                    uint256 a;
                    assembly ("memory-safe") {
                        let w := mload(add(dagPtr, cursor))
                        a := mload(add(regsPtr, shl(5, or(byte(0, w), shl(8, byte(1, w))))))
                    }
                    cursor += 2;
                    uint256 res = KoalaBear.efNeg(a);
                    assembly ("memory-safe") { mstore(add(regsPtr, shl(5, rIdx)), res) }
                    rIdx += 1;
                } else if (op == 8) {
                    // CONST_EF(5 x u32 LE)
                    uint256 v;
                    assembly ("memory-safe") {
                        let w := mload(add(dagPtr, cursor))
                        let c0 := or(or(byte(0, w), shl(8, byte(1, w))), or(shl(16, byte(2, w)), shl(24, byte(3, w))))
                        let c1 := or(or(byte(4, w), shl(8, byte(5, w))), or(shl(16, byte(6, w)), shl(24, byte(7, w))))
                        let c2 := or(or(byte(8, w), shl(8, byte(9, w))), or(shl(16, byte(10, w)), shl(24, byte(11, w))))
                        let c3 := or(or(byte(12, w), shl(8, byte(13, w))), or(shl(16, byte(14, w)), shl(24, byte(15, w))))
                        let c4 := or(or(byte(16, w), shl(8, byte(17, w))), or(shl(16, byte(18, w)), shl(24, byte(19, w))))
                        v := or(or(or(or(c0, shl(32, c1)), shl(64, c2)), shl(96, c3)), shl(128, c4))
                    }
                    cursor += 20;
                    assembly ("memory-safe") { mstore(add(regsPtr, shl(5, rIdx)), v) }
                    rIdx += 1;
                } else {
                    revert UnknownDagOp(op);
                }
            }
        }
    }

    function _tableOffsets() private pure returns (TableOffsets[6] memory t) {
        // Exact byte offsets inside headerAndOOD (OOD begins at 244):
        // main_w = [(5,0), (5,0), (95,95), (165,165), (5,0), (131,0)] -> total 666 EF = 13,320 B (244..13564)
        // quot_n = [1, 1, 2, 2, 1, 1] x 5 EF                          -> total  40 EF =    800 B (13564..14364)
        // pre_w  = [(7,0), (2,0), (59,59), (62,62), (12,0), (132,0)]  -> total 395 EF =  7,900 B (14364..22264)
        // perm_w = [10, 10, 50, 70, 35, 660] x 2 (local + next)       -> total 1670 EF = 33,400 B (22264..55664)
        t[0] = TableOffsets({ mainL: 244,   mainN: 0,     quot: 13564, preL: 14364, preN: 0,     permL: 22264, permN: 22464, permCols: 2,   quotChunks: 1, degreeBits: 9  });
        t[1] = TableOffsets({ mainL: 344,   mainN: 0,     quot: 13664, preL: 14504, preN: 0,     permL: 22664, permN: 22864, permCols: 2,   quotChunks: 1, degreeBits: 9  });
        t[2] = TableOffsets({ mainL: 444,   mainN: 2344,  quot: 13764, preL: 14544, preN: 15724, permL: 23064, permN: 24064, permCols: 10,  quotChunks: 2, degreeBits: 16 });
        t[3] = TableOffsets({ mainL: 4244,  mainN: 7544,  quot: 13964, preL: 16904, preN: 18144, permL: 25064, permN: 26464, permCols: 14,  quotChunks: 2, degreeBits: 15 });
        t[4] = TableOffsets({ mainL: 10844, mainN: 0,     quot: 14164, preL: 19384, preN: 0,     permL: 27864, permN: 28564, permCols: 7,   quotChunks: 1, degreeBits: 12 });
        t[5] = TableOffsets({ mainL: 10944, mainN: 0,     quot: 14264, preL: 19624, preN: 0,     permL: 29264, permN: 42464, permCols: 132, quotChunks: 1, degreeBits: 0  });
    }
}
