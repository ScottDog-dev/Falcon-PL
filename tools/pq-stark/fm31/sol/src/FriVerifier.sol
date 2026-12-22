// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {KoalaBear} from "./KoalaBear.sol";
import {KeccakMerkle} from "./KeccakMerkle.sol";

/// @title FriVerifier
/// @notice Full Plonky3 TwoAdicFriPcs verifier:
///         1) OOD sum_at_z precomputation (computeSumAtZ)
///         2) Input-batch Merkle verification + reduced-opening accumulation (verifyBatchAndAccumulateRo)
///         3) Full 6-round FRI folding (log_arities = [1,3,3,3,3,3]), final_poly check,
///            and all 6 commit-round pruned Keccak Merkle root checks (verifyCommitAndFold).
contract FriVerifier {
    uint256 internal constant P = 0x7f000001;
    uint256 internal constant MONT_R = 0x01fffffe;
    uint256 internal constant INV_2 = 0x3f800001; // 2^{-1} mod P

    error InvalidBatchIndex(uint8 batchIdx);
    error InvalidBatchLength();
    error InvalidRoLength();
    error CommitPhaseShapeMismatch();
    error FriFinalPolyMismatch(uint256 queryIdx);
    error DuplicateQueryLeafMismatch(uint8 round);
    error CommitMerkleRootMismatch(uint8 round);
    error CommitMerkleSiblingCountMismatch(uint8 round);

    /// @notice Precompute (aOff[k], sZ[k]) for all 36 (batch, matrix, point) OOD entries.
    ///         Layout: batch 0 = [0..7], batch 1 = [8..15], batch 2 = [16..23], batch 3 = [24..35].
    function computeSumAtZ(
        bytes calldata headerAndOOD,
        uint256 alphaFri
    ) external pure returns (uint256[36] memory aOff, uint256[36] memory sZ) {
        // Height slots: 0 -> db=16, 1 -> db=15, 2 -> db=12, 3 -> db=9, 4 -> db=0
        uint256[5] memory runningPow = [uint256(1), 1, 1, 1, 1];
        uint256 off = 244;
        uint256 k = 0;

        // Batch 0: main [(5,0), (5,0), (95,95), (165,165), (5,0), (131,0)]
        uint16[8] memory b0W = [uint16(5), 5, 95, 95, 165, 165, 5, 131];
        uint8[8]  memory b0H = [uint8(3),  3, 0,  0,  1,   1,   2, 4];
        unchecked {
            for (uint256 i = 0; i < 8; i++) {
                uint256 w = b0W[i];
                uint8 hs = b0H[i];
                uint256 ao = runningPow[hs];
                uint256 sz = _hornerEFCalldata(headerAndOOD, off, w, alphaFri);
                aOff[k] = ao;
                sZ[k] = KoalaBear.efMul(sz, ao);
                runningPow[hs] = KoalaBear.efMul(ao, KoalaBear.efPow(alphaFri, w));
                off += w * 20;
                k++;
            }

            // Batch 1: quot (8 chunks of width 5)
            // tables [0, 1, 2, 2, 3, 3, 4, 5] -> hSlots [3, 3, 0, 0, 1, 1, 2, 4]
            uint8[8] memory b1H = [uint8(3), 3, 0, 0, 1, 1, 2, 4];
            uint256 alpha5 = KoalaBear.efPow(alphaFri, 5);
            for (uint256 i = 0; i < 8; i++) {
                uint8 hs = b1H[i];
                uint256 ao = runningPow[hs];
                uint256 sz = _hornerEFCalldata(headerAndOOD, off, 5, alphaFri);
                aOff[k] = ao;
                sZ[k] = KoalaBear.efMul(sz, ao);
                runningPow[hs] = KoalaBear.efMul(ao, alpha5);
                off += 100;
                k++;
            }

            // Batch 2: pre [(7,0), (2,0), (59,59), (62,62), (12,0), (132,0)]
            uint16[8] memory b2W = [uint16(7), 2, 59, 59, 62, 62, 12, 132];
            uint8[8]  memory b2H = [uint8(3),  3, 0,  0,  1,  1,  2,  4];
            for (uint256 i = 0; i < 8; i++) {
                uint256 w = b2W[i];
                uint8 hs = b2H[i];
                uint256 ao = runningPow[hs];
                uint256 sz = _hornerEFCalldata(headerAndOOD, off, w, alphaFri);
                aOff[k] = ao;
                sZ[k] = KoalaBear.efMul(sz, ao);
                runningPow[hs] = KoalaBear.efMul(ao, KoalaBear.efPow(alphaFri, w));
                off += w * 20;
                k++;
            }

            // Batch 3: perm [10, 10, 50, 70, 35, 660] x 2 pts each
            uint16[12] memory b3W = [uint16(10), 10, 10, 10, 50, 50, 70, 70, 35, 35, 660, 660];
            uint8[12]  memory b3H = [uint8(3),   3,  3,  3,  0,  0,  1,  1,  2,  2,  4,   4];
            for (uint256 i = 0; i < 12; i++) {
                uint256 w = b3W[i];
                uint8 hs = b3H[i];
                uint256 ao = runningPow[hs];
                uint256 sz = _hornerEFCalldata(headerAndOOD, off, w, alphaFri);
                aOff[k] = ao;
                sZ[k] = KoalaBear.efMul(sz, ao);
                runningPow[hs] = KoalaBear.efMul(ao, KoalaBear.efPow(alphaFri, w));
                off += w * 20;
                k++;
            }
        }
    }

    /// @notice Verify one input batch Merkle multiproof AND accumulate its reduced openings into `ro`.
    function verifyBatchAndAccumulateRo(
        uint8 batchIdx,
        bytes calldata batchData,
        bytes32 expectedRoot,
        uint32[] calldata qs,
        uint8 logBlowup,
        uint256 alphaFri,
        uint256 zeta,
        uint256[36] calldata aOff,
        uint256[36] calldata sZ,
        uint256[] calldata roIn
    ) external pure returns (uint256[] memory roOut) {
        if (batchIdx > 3) revert InvalidBatchIndex(batchIdx);
        uint256 nQ = qs.length;
        roOut = new uint256[](nQ * 5);
        if (roIn.length == nQ * 5) {
            unchecked {
                for (uint256 i = 0; i < nQ * 5; i++) roOut[i] = roIn[i];
            }
        } else if (roIn.length != 0) {
            revert InvalidRoLength();
        }

        uint32[] memory qsMem = new uint32[](nQ);
        unchecked {
            for (uint256 i = 0; i < nQ; i++) qsMem[i] = qs[i];
        }

        uint8 logMaxH = 16 + logBlowup;
        (uint8[] memory logHeights, uint16[] memory widths, uint8[] memory hSlots, uint8[] memory nPts, uint8[] memory dbs, uint256 entryBase, uint256 maxW) =
            _batchSpec(batchIdx, logBlowup);

        // 1. Verify exact pruned Keccak Merkle multiproof against expectedRoot
        uint256 end = KeccakMerkle.verifyInputBatch(batchData, 0, expectedRoot, qsMem, logMaxH, logHeights, widths);
        if (end != batchData.length) revert InvalidBatchLength();

        // 2. Precompute alphaFri^0 .. alphaFri^(maxW-1) for fast unreduced base-field inner products
        uint256[] memory alphaPows = new uint256[](maxW);
        alphaPows[0] = 1;
        unchecked {
            for (uint256 i = 1; i < maxW; i++) {
                alphaPows[i] = KoalaBear.efMul(alphaPows[i - 1], alphaFri);
            }
        }

        // 3. Parse row offsets (guaranteed valid by verifyInputBatch above)
        uint256 nM = widths.length;
        uint256[] memory rowOffsets = new uint256[](nQ * nM);
        uint256 cursor = 4;
        unchecked {
            for (uint256 qi = 0; qi < nQ; qi++) {
                for (uint256 mi = 0; mi < nM; mi++) {
                    cursor += 2; // skip u16 width
                    rowOffsets[qi * nM + mi] = cursor;
                    cursor += uint256(widths[mi]) * 4;
                }
            }
        }

        // 4. Collect all (z - x) denominators across all (qi, mi, pi) and batch-invert ONCE
        uint256 ptsPerQ = (batchIdx == 3) ? 12 : 8;
        uint256[] memory denoms = new uint256[](nQ * ptsPerQ);
        uint256[] memory sXs = new uint256[](nQ * nM);

        // Precompute zeta * g_db for each matrix's second point
        uint256[] memory zetaNext = new uint256[](nM);
        unchecked {
            for (uint256 mi = 0; mi < nM; mi++) {
                if (nPts[mi] == 2) {
                    zetaNext[mi] = KoalaBear.efMulBase(zeta, KoalaBear.twoAdicGenerator(dbs[mi]));
                }
            }
        }

        // Precompute domain x(qi, lh) for the 5 distinct heights
        uint256[] memory xTable = new uint256[](nQ * 5);
        uint8[5] memory distinctLhs = [16 + logBlowup, 15 + logBlowup, 12 + logBlowup, 9 + logBlowup, logBlowup];
        unchecked {
            for (uint256 hs = 0; hs < 5; hs++) {
                uint8 lh = distinctLhs[hs];
                uint256 gen = KoalaBear.twoAdicGenerator(lh);
                uint256 shift = uint256(logMaxH) - uint256(lh);
                for (uint256 qi = 0; qi < nQ; qi++) {
                    uint256 idx = uint256(qsMem[qi]) >> shift;
                    xTable[qi * 5 + hs] = KoalaBear.fMul(3, KoalaBear.fPow(gen, KoalaBear.bitRev(idx, lh)));
                }
            }

            uint256 dIdx = 0;
            for (uint256 qi = 0; qi < nQ; qi++) {
                for (uint256 mi = 0; mi < nM; mi++) {
                    sXs[qi * nM + mi] = _dotBaseAlpha(batchData, rowOffsets[qi * nM + mi], widths[mi], alphaPows);
                    uint256 x = xTable[qi * 5 + hSlots[mi]];
                    denoms[dIdx++] = KoalaBear.efSub(zeta, x);
                    if (nPts[mi] == 2) {
                        denoms[dIdx++] = KoalaBear.efSub(zetaNext[mi], x);
                    }
                }
            }
        }

        KoalaBear.efBatchInvInPlace(denoms, nQ * ptsPerQ);

        // 5. Accumulate reduced openings into roOut
        unchecked {
            uint256 dIdx = 0;
            for (uint256 qi = 0; qi < nQ; qi++) {
                uint256 eIdx = entryBase;
                for (uint256 mi = 0; mi < nM; mi++) {
                    uint256 sx = sXs[qi * nM + mi];
                    uint256 roSlot = qi * 5 + hSlots[mi];
                    uint256 acc = roOut[roSlot];
                    // pt 0 (zeta)
                    uint256 term0 = KoalaBear.efMul(
                        KoalaBear.efSub(sZ[eIdx], KoalaBear.efMul(aOff[eIdx], sx)),
                        denoms[dIdx++]
                    );
                    acc = KoalaBear.efAdd(acc, term0);
                    eIdx++;
                    if (nPts[mi] == 2) {
                        uint256 term1 = KoalaBear.efMul(
                            KoalaBear.efSub(sZ[eIdx], KoalaBear.efMul(aOff[eIdx], sx)),
                            denoms[dIdx++]
                        );
                        acc = KoalaBear.efAdd(acc, term1);
                        eIdx++;
                    }
                    roOut[roSlot] = acc;
                }
            }
        }
    }

    /// @notice Verify all 6 FRI commit rounds (folding arithmetic, final_poly match, and all 6 commit Merkle roots).
    function verifyCommitAndFold(
        bytes calldata commitPhaseData,
        bytes32[6] calldata commitRoots,
        uint256[6] calldata betas,
        uint256 finalPoly,
        uint32[] calldata qs,
        uint8 logBlowup,
        uint256[] calldata ro
    ) external pure {
        uint256 nQ = qs.length;
        if (ro.length != nQ * 5) revert InvalidRoLength();

        uint32[] memory qsMem = new uint32[](nQ);
        unchecked {
            for (uint256 i = 0; i < nQ; i++) qsMem[i] = qs[i];
        }

        uint8[6] memory sibValsPerQ = [uint8(1), 7, 7, 7, 7, 7];
        uint8[6] memory shifts      = [uint8(1), 4, 7, 10, 13, 16];
        uint8[6] memory logHeights  = [15 + logBlowup, 12 + logBlowup, 9 + logBlowup, 6 + logBlowup, 3 + logBlowup, logBlowup];

        uint256[6] memory sibValBase;
        uint256[6] memory sibHashBase;
        uint256[6] memory nSibHashes;

        // 1. Validate shape, canonical field elements, exact pruned sibling counts, and exact total length
        uint256 off = 0;
        for (uint256 r = 0; r < 6; r++) {
            uint16 rQ = KeccakMerkle.readU16LE(commitPhaseData, off);
            uint16 rS = KeccakMerkle.readU16LE(commitPhaseData, off + 2);
            off += 4;
            if (rQ != nQ || rS != sibValsPerQ[r]) revert CommitPhaseShapeMismatch();
            sibValBase[r] = off;
            uint256 elems = uint256(rQ) * uint256(rS) * 5;
            KeccakMerkle.checkCanonicalU32LE(commitPhaseData, off, elems);
            off += elems * 4;
            uint32 nSh = KeccakMerkle.readU32LE(commitPhaseData, off);
            off += 4;
            uint256 expectedSibs = KeccakMerkle.expectedPrunedSiblings(qsMem, shifts[r], logHeights[r]);
            if (nSh != expectedSibs) revert CommitPhaseShapeMismatch();
            sibHashBase[r] = off;
            nSibHashes[r] = nSh;
            off += uint256(nSh) * 32;
            if (off > commitPhaseData.length) revert CommitPhaseShapeMismatch();
        }
        if (off != commitPhaseData.length) revert CommitPhaseShapeMismatch();

        // 2. Precompute beta^arity for each round and bit-reversed 8th roots of unity
        uint256[6] memory betaPow;
        betaPow[0] = KoalaBear.efMul(betas[0], betas[0]); // beta^2
        uint256[8] memory g8BitRev;
        {
            uint256 g8 = KoalaBear.twoAdicGenerator(3);
            unchecked {
                for (uint256 r = 1; r < 6; r++) {
                    uint256 b2 = KoalaBear.efMul(betas[r], betas[r]);
                    uint256 b4 = KoalaBear.efMul(b2, b2);
                    betaPow[r] = KoalaBear.efMul(b4, b4); // beta^8
                }
                for (uint256 k = 0; k < 8; k++) {
                    g8BitRev[k] = KoalaBear.fPow(g8, KoalaBear.bitRev(k, 3));
                }
            }
        }

        // 3. Fold all nQ queries and collect commit-round leaf hashes & group indices
        uint32[] memory groupIndices = new uint32[](6 * nQ);
        bytes32[] memory leafHashes = new bytes32[](6 * nQ);
        uint256[] memory denoms40 = new uint256[](40);
        uint256[40] memory xs40;
        uint256[5] memory s8Arr;
        uint256[8] memory evals;
        bytes memory leafBuf = new bytes(160); // max 8 EF5 * 20 B = 160 B

        for (uint256 qi = 0; qi < nQ; qi++) {
            uint256 q = qsMem[qi];
            // Precompute all 40 (beta_r - x_k) denominators for rounds 1..5 of this query
            unchecked {
                uint256 tmpIdx = q >> 1; // after round 0
                for (uint256 r = 1; r < 6; r++) {
                    uint8 lh = logHeights[r];
                    uint256 gIdx = tmpIdx >> 3;
                    tmpIdx = gIdx;
                    uint256 s = KoalaBear.fPow(KoalaBear.twoAdicGenerator(uint256(lh) + 3), KoalaBear.bitRev(gIdx, lh));
                    uint256 s2 = KoalaBear.fMul(s, s);
                    uint256 s4 = KoalaBear.fMul(s2, s2);
                    s8Arr[r - 1] = KoalaBear.fMul(s4, s4);
                    uint256 base = (r - 1) * 8;
                    uint256 br = betas[r];
                    for (uint256 k = 0; k < 8; k++) {
                        uint256 xk = KoalaBear.fMul(s, g8BitRev[k]);
                        xs40[base + k] = xk;
                        denoms40[base + k] = KoalaBear.efSub(br, xk);
                    }
                }
            }
            KoalaBear.efBatchInvInPlace(denoms40, 40);

            uint256 folded = ro[qi * 5]; // height 16 + lb
            uint256 idx = q;

            // Round 0: arity = 2 (la = 1)
            {
                uint256 pos = idx & 1;
                uint256 sib = KoalaBear.readEFCalldataLE(commitPhaseData, sibValBase[0] + qi * 20);
                uint256 lo = (pos == 0) ? folded : sib;
                uint256 hi = (pos == 0) ? sib : folded;
                evals[0] = lo;
                evals[1] = hi;
                idx >>= 1;
                groupIndices[qi] = uint32(idx);
                leafHashes[qi] = _hashCommitLeaf(evals, 2, leafBuf);

                uint8 lh0 = logHeights[0];
                uint256 s0 = KoalaBear.fPow(KoalaBear.twoAdicGenerator(uint256(lh0) + 1), KoalaBear.bitRev(idx, lh0));
                uint256 inv2s0 = KoalaBear.fInv(KoalaBear.fMul(2, s0));
                folded = KoalaBear.efAdd(
                    KoalaBear.efMulBase(KoalaBear.efAdd(lo, hi), INV_2),
                    KoalaBear.efMulBase(KoalaBear.efMul(KoalaBear.efSub(lo, hi), betas[0]), inv2s0)
                );
                // Mix in ro at 15 + lb (slot 1)
                folded = KoalaBear.efAdd(folded, KoalaBear.efMul(betaPow[0], ro[qi * 5 + 1]));
            }

            // Rounds 1..5: arity = 8 (la = 3)
            unchecked {
                for (uint256 r = 1; r < 6; r++) {
                    uint256 pos = idx & 7;
                    uint256 svOff = sibValBase[r] + qi * 140; // 7 * 20 = 140
                    uint256 sCur = 0;
                    for (uint256 k = 0; k < 8; k++) {
                        if (k == pos) {
                            evals[k] = folded;
                        } else {
                            evals[k] = KoalaBear.readEFCalldataLE(commitPhaseData, svOff + sCur * 20);
                            sCur++;
                        }
                    }
                    idx >>= 3;
                    groupIndices[r * nQ + qi] = uint32(idx);
                    leafHashes[r * nQ + qi] = _hashCommitLeaf(evals, 8, leafBuf);

                    uint256 s8 = s8Arr[r - 1];
                    uint256 num = KoalaBear.efSub(betaPow[r], s8);
                    uint256 inv8s8 = KoalaBear.fInv(KoalaBear.fMul(8, s8));
                    uint256 acc = 0;
                    uint256 base = (r - 1) * 8;
                    for (uint256 k = 0; k < 8; k++) {
                        uint256 term = KoalaBear.efMul(
                            KoalaBear.efMulBase(evals[k], xs40[base + k]),
                            denoms40[base + k]
                        );
                        acc = KoalaBear.efAdd(acc, term);
                    }
                    folded = KoalaBear.efMul(KoalaBear.efMulBase(num, inv8s8), acc);

                    if (r == 1) {
                        folded = KoalaBear.efAdd(folded, KoalaBear.efMul(betaPow[1], ro[qi * 5 + 2]));
                    } else if (r == 2) {
                        folded = KoalaBear.efAdd(folded, KoalaBear.efMul(betaPow[2], ro[qi * 5 + 3]));
                    } else if (r == 5) {
                        folded = KoalaBear.efAdd(folded, KoalaBear.efMul(betaPow[5], ro[qi * 5 + 4]));
                    }
                }
            }

            if (folded != finalPoly) revert FriFinalPolyMismatch(qi);
        }

        // 4. Verify all 6 commit-round pruned Keccak Merkle roots
        for (uint8 r = 0; r < 6; r++) {
            _verifyCommitMerkleRound(
                r,
                commitRoots[r],
                groupIndices,
                leafHashes,
                uint256(r) * nQ,
                nQ,
                commitPhaseData,
                sibHashBase[r],
                nSibHashes[r],
                logHeights[r]
            );
        }
    }

    function _hornerEFCalldata(
        bytes calldata data,
        uint256 off,
        uint256 count,
        uint256 alpha
    ) private pure returns (uint256 acc) {
        unchecked {
            for (uint256 i = count; i > 0; i--) {
                uint256 v = KoalaBear.readEFCalldataLE(data, off + (i - 1) * 20);
                acc = KoalaBear.efAdd(KoalaBear.efMul(acc, alpha), v);
            }
        }
    }

    /// @notice Fast unreduced inner product sum_{i=0}^{w-1} alphaPows[i] * fv_i (mod P once at end).
    ///         Safe from overflow: max w = 660, 660 * P^2 < 2^72 << 2^256.
    function _dotBaseAlpha(
        bytes calldata data,
        uint256 rowOff,
        uint256 w,
        uint256[] memory alphaPows
    ) private pure returns (uint256 r) {
        assembly ("memory-safe") {
            let p := 0x7f000001
            let m := 0xffffffff
            let s := add(data.offset, rowOff)
            let ap := add(alphaPows, 32)
            let acc0 := 0
            let acc1 := 0
            let acc2 := 0
            let acc3 := 0
            let acc4 := 0
            for { let i := 0 } lt(i, w) { i := add(i, 1) } {
                let raw := shr(224, calldataload(s))
                let fv := or(
                    or(shl(24, and(raw, 0xff)), shl(16, and(shr(8, raw), 0xff))),
                    or(shl(8, and(shr(16, raw), 0xff)), and(shr(24, raw), 0xff))
                )
                let a := mload(ap)
                acc0 := add(acc0, mul(and(a, m), fv))
                acc1 := add(acc1, mul(and(shr(32, a), m), fv))
                acc2 := add(acc2, mul(and(shr(64, a), m), fv))
                acc3 := add(acc3, mul(and(shr(96, a), m), fv))
                acc4 := add(acc4, mul(and(shr(128, a), m), fv))
                s := add(s, 4)
                ap := add(ap, 32)
            }
            r := or(
                or(or(mod(acc0, p), shl(32, mod(acc1, p))), shl(64, mod(acc2, p))),
                or(shl(96, mod(acc3, p)), shl(128, mod(acc4, p)))
            )
        }
    }

    function _hashCommitLeaf(
        uint256[8] memory evals,
        uint256 arity,
        bytes memory buf
    ) private pure returns (bytes32 h) {
        assembly ("memory-safe") {
            let p := 0x7f000001
            let r := 0x01fffffe
            let dst := add(buf, 32)
            let d := dst
            for { let k := 0 } lt(k, arity) { k := add(k, 1) } {
                let ef := mload(add(evals, shl(5, k)))
                for { let j := 0 } lt(j, 5) { j := add(j, 1) } {
                    let c := and(shr(mul(j, 32), ef), 0xffffffff)
                    let m := mulmod(c, r, p)
                    let mle := or(
                        or(shl(24, and(m, 0xff)), shl(16, and(shr(8, m), 0xff))),
                        or(shl(8, and(shr(16, m), 0xff)), and(shr(24, m), 0xff))
                    )
                    mstore(d, shl(224, mle))
                    d := add(d, 4)
                }
            }
            h := keccak256(dst, mul(arity, 20))
        }
    }

    function _verifyCommitMerkleRound(
        uint8 round,
        bytes32 expectedRoot,
        uint32[] memory allIdx,
        bytes32[] memory allHash,
        uint256 base,
        uint256 nQ,
        bytes calldata sibData,
        uint256 sibBase,
        uint256 nSibs,
        uint8 logHeight
    ) private pure {
        uint32[] memory fIdx = new uint32[](nQ);
        bytes32[] memory fHash = new bytes32[](nQ);
        unchecked {
            for (uint256 i = 0; i < nQ; i++) {
                fIdx[i] = allIdx[base + i];
                fHash[i] = allHash[base + i];
            }
            // Insertion sort by fIdx ascending (nQ <= 22)
            for (uint256 i = 1; i < nQ; i++) {
                uint32 ki = fIdx[i];
                bytes32 kh = fHash[i];
                uint256 j = i;
                while (j > 0 && fIdx[j - 1] > ki) {
                    fIdx[j] = fIdx[j - 1];
                    fHash[j] = fHash[j - 1];
                    j--;
                }
                fIdx[j] = ki;
                fHash[j] = kh;
            }
        }
        // Deduplicate, ensuring identical leaf hash for duplicate indices
        uint256 fLen = 0;
        for (uint256 i = 0; i < nQ; i++) {
            if (fLen > 0 && fIdx[fLen - 1] == fIdx[i]) {
                if (fHash[fLen - 1] != fHash[i]) revert DuplicateQueryLeafMismatch(round);
            } else {
                fIdx[fLen] = fIdx[i];
                fHash[fLen] = fHash[i];
                fLen++;
            }
        }

        uint256 sibPos = 0;
        for (uint256 lv = 0; lv < logHeight; lv++) {
            uint256 nxtLen = 0;
            uint256 i = 0;
            while (i < fLen) {
                uint32 idx = fIdx[i];
                bytes32 h = fHash[i];
                bytes32 nh;
                if ((idx & 1) == 0 && i + 1 < fLen && fIdx[i + 1] == idx + 1) {
                    nh = KeccakMerkle.hashPair(h, fHash[i + 1]);
                    i += 2;
                } else {
                    if (sibPos >= nSibs) revert CommitMerkleSiblingCountMismatch(round);
                    bytes32 sib;
                    uint256 sOff = sibBase + sibPos * 32;
                    assembly ("memory-safe") {
                        sib := calldataload(add(sibData.offset, sOff))
                    }
                    sibPos++;
                    nh = ((idx & 1) == 0) ? KeccakMerkle.hashPair(h, sib) : KeccakMerkle.hashPair(sib, h);
                    i += 1;
                }
                fIdx[nxtLen] = idx >> 1;
                fHash[nxtLen] = nh;
                nxtLen++;
            }
            fLen = nxtLen;
        }
        if (sibPos != nSibs) revert CommitMerkleSiblingCountMismatch(round);
        if (fLen != 1 || fHash[0] != expectedRoot) revert CommitMerkleRootMismatch(round);
    }

    function _batchSpec(uint8 batchIdx, uint8 lb)
        private
        pure
        returns (
            uint8[] memory logHeights,
            uint16[] memory widths,
            uint8[] memory hSlots,
            uint8[] memory nPts,
            uint8[] memory dbs,
            uint256 entryBase,
            uint256 maxW
        )
    {
        if (batchIdx == 1) {
            logHeights = new uint8[](8);
            widths = new uint16[](8);
            hSlots = new uint8[](8);
            nPts = new uint8[](8);
            dbs = new uint8[](8);
            uint8[8] memory qDb = [uint8(9), 9, 16, 16, 15, 15, 12, 0];
            uint8[8] memory qHs = [uint8(3), 3, 0,  0,  1,  1,  2,  4];
            for (uint256 i = 0; i < 8; i++) {
                logHeights[i] = qDb[i] + lb;
                widths[i] = 5;
                hSlots[i] = qHs[i];
                nPts[i] = 1;
                dbs[i] = qDb[i];
            }
            return (logHeights, widths, hSlots, nPts, dbs, 8, 5);
        }

        logHeights = new uint8[](6);
        widths = new uint16[](6);
        hSlots = new uint8[](6);
        nPts = new uint8[](6);
        dbs = new uint8[](6);
        uint8[6] memory tDb = [uint8(9), 9, 16, 15, 12, 0];
        uint8[6] memory tHs = [uint8(3), 3, 0,  1,  2,  4];
        for (uint256 i = 0; i < 6; i++) {
            logHeights[i] = tDb[i] + lb;
            hSlots[i] = tHs[i];
            dbs[i] = tDb[i];
        }

        if (batchIdx == 0) {
            widths[0] = 5; widths[1] = 5; widths[2] = 95; widths[3] = 165; widths[4] = 5; widths[5] = 131;
            nPts[0] = 1; nPts[1] = 1; nPts[2] = 2; nPts[3] = 2; nPts[4] = 1; nPts[5] = 1;
            return (logHeights, widths, hSlots, nPts, dbs, 0, 165);
        } else if (batchIdx == 2) {
            widths[0] = 7; widths[1] = 2; widths[2] = 59; widths[3] = 62; widths[4] = 12; widths[5] = 132;
            nPts[0] = 1; nPts[1] = 1; nPts[2] = 2; nPts[3] = 2; nPts[4] = 1; nPts[5] = 1;
            return (logHeights, widths, hSlots, nPts, dbs, 16, 132);
        } else {
            widths[0] = 10; widths[1] = 10; widths[2] = 50; widths[3] = 70; widths[4] = 35; widths[5] = 660;
            for (uint256 i = 0; i < 6; i++) nPts[i] = 2;
            return (logHeights, widths, hSlots, nPts, dbs, 24, 660);
        }
    }
}
