// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

/// @title KeccakMerkle
/// @notice Exact Plonky3 MerkleTreeMmcs<KoalaBear, u8, SerializingHasher<Keccak256Hash>, CompressionFunctionFromHasher<Keccak256Hash, 2, 32>, 2, 32>
///         pruned multiproof verifier (walk_pruned_frontier), supporting configurable numQueries (<= 22) and logMaxHeight.
library KeccakMerkle {
    uint256 internal constant P = 0x7f000001;
    uint256 internal constant MONT_R = 0x01fffffe; // 2^32 mod P

    error NonCanonicalFieldElement();
    error BadBatchShape();
    error SiblingCountMismatch();
    error MerkleRootMismatch();

    function readU16LE(bytes calldata data, uint256 off) internal pure returns (uint16 v) {
        if (off + 2 > data.length) revert BadBatchShape();
        v = uint16(uint256(uint8(data[off])) | (uint256(uint8(data[off + 1])) << 8));
    }

    function readU32LE(bytes calldata data, uint256 off) internal pure returns (uint32 v) {
        if (off + 4 > data.length) revert BadBatchShape();
        v = uint32(
            uint256(uint8(data[off]))
                | (uint256(uint8(data[off + 1])) << 8)
                | (uint256(uint8(data[off + 2])) << 16)
                | (uint256(uint8(data[off + 3])) << 24)
        );
    }

    function checkCanonicalU32LE(bytes calldata src, uint256 srcOff, uint256 count) internal pure {
        if (srcOff + count * 4 > src.length) revert BadBatchShape();
        assembly ("memory-safe") {
            let p := 0x7f000001
            let s := add(src.offset, srcOff)
            for { let i := 0 } lt(i, count) { i := add(i, 1) } {
                let w := shr(224, calldataload(s))
                let v := or(
                    or(shl(24, and(w, 0xff)), shl(16, and(shr(8, w), 0xff))),
                    or(shl(8, and(shr(16, w), 0xff)), and(shr(24, w), 0xff))
                )
                if iszero(lt(v, p)) {
                    mstore(0x00, 0x7f3d539000000000000000000000000000000000000000000000000000000000)
                    revert(0x00, 0x04)
                }
                s := add(s, 4)
            }
        }
    }

    function copyCanonicalToMontLE(
        bytes calldata src,
        uint256 srcOff,
        uint256 dst,
        uint256 count
    ) internal pure {
        if (srcOff + count * 4 > src.length) revert BadBatchShape();
        assembly ("memory-safe") {
            let p := 0x7f000001
            let r := 0x01fffffe
            let s := add(src.offset, srcOff)
            let d := dst
            for { let i := 0 } lt(i, count) { i := add(i, 1) } {
                let w := shr(224, calldataload(s))
                let v := or(
                    or(shl(24, and(w, 0xff)), shl(16, and(shr(8, w), 0xff))),
                    or(shl(8, and(shr(16, w), 0xff)), and(shr(24, w), 0xff))
                )
                if iszero(lt(v, p)) {
                    mstore(0x00, 0x7f3d539000000000000000000000000000000000000000000000000000000000)
                    revert(0x00, 0x04)
                }
                let m := mulmod(v, r, p)
                let mle := or(
                    or(shl(24, and(m, 0xff)), shl(16, and(shr(8, m), 0xff))),
                    or(shl(8, and(shr(16, m), 0xff)), and(shr(24, m), 0xff))
                )
                mstore(d, shl(224, mle))
                s := add(s, 4)
                d := add(d, 4)
            }
        }
    }

    function hashPair(bytes32 left, bytes32 right) internal pure returns (bytes32 h) {
        assembly ("memory-safe") {
            mstore(0x00, left)
            mstore(0x20, right)
            h := keccak256(0x00, 0x40)
        }
    }

    struct BatchCtx {
        uint256 nQ;
        uint256 nM;
        uint8 logMaxH;
        uint256 sibBase;
        uint256 nSib;
        uint256[] rowOffsets;
        uint8[] logHeights;
        uint16[] expectedWidths;
    }

    /// @notice Verify one input batch slice (starting at offset `off` in `proof`).
    function verifyInputBatch(
        bytes calldata proof,
        uint256 off,
        bytes32 expectedRoot,
        uint32[] memory queryIndices,
        uint8 logMaxH,
        uint8[] memory logHeights,
        uint16[] memory expectedWidths
    ) internal pure returns (uint256 nextOff) {
        uint256 nQ = readU16LE(proof, off);
        uint256 nM = readU16LE(proof, off + 2);
        off += 4;
        if (nQ != queryIndices.length || nM != logHeights.length) revert BadBatchShape();

        BatchCtx memory ctx;
        ctx.nQ = nQ;
        ctx.nM = nM;
        ctx.logMaxH = logMaxH;
        ctx.logHeights = logHeights;
        ctx.expectedWidths = expectedWidths;
        ctx.rowOffsets = new uint256[](nQ * nM);

        for (uint256 q = 0; q < nQ; q++) {
            for (uint256 m = 0; m < nM; m++) {
                uint16 w = readU16LE(proof, off);
                if (w != expectedWidths[m]) revert BadBatchShape();
                off += 2;
                ctx.rowOffsets[q * nM + m] = off;
                off += uint256(w) * 4;
            }
        }

        ctx.nSib = readU32LE(proof, off);
        off += 4;
        ctx.sibBase = off;
        off += ctx.nSib * 32;
        if (off > proof.length) revert BadBatchShape();

        bytes32 root = _walkPruned(proof, ctx, queryIndices);
        if (root != expectedRoot) revert MerkleRootMismatch();
        return off;
    }

    function _walkPruned(
        bytes calldata proof,
        BatchCtx memory ctx,
        uint32[] memory queryIndices
    ) private pure returns (bytes32) {
        uint32[] memory fIdx = new uint32[](ctx.nQ);
        bytes32[] memory fHash = new bytes32[](ctx.nQ);
        uint256 fLen = _initFrontier(proof, ctx, queryIndices, fIdx, fHash);

        uint256 sibCursor = 0;
        for (uint256 k = 0; k < ctx.logMaxH; k++) {
            uint8 curLogH = uint8(ctx.logMaxH - k);
            if (k > 0 && _hasHeight(ctx.logHeights, curLogH)) {
                _injectLevel(proof, ctx, queryIndices, fIdx, fHash, fLen, k, curLogH);
            }
            (fLen, sibCursor) = _pairLevel(proof, ctx.sibBase, ctx.nSib, fIdx, fHash, fLen, sibCursor);
        }

        if (sibCursor != ctx.nSib) revert SiblingCountMismatch();
        if (fLen != 1 || fIdx[0] != 0) revert MerkleRootMismatch();
        return fHash[0];
    }

    function _initFrontier(
        bytes calldata proof,
        BatchCtx memory ctx,
        uint32[] memory queryIndices,
        uint32[] memory fIdx,
        bytes32[] memory fHash
    ) private pure returns (uint256 fLen) {
        uint256 nQ = ctx.nQ;
        uint32[] memory sIdx = new uint32[](nQ);
        uint8[] memory sQ = new uint8[](nQ);
        for (uint256 i = 0; i < nQ; i++) {
            uint32 key = queryIndices[i];
            uint256 j = i;
            while (j > 0 && sIdx[j - 1] > key) {
                sIdx[j] = sIdx[j - 1];
                sQ[j] = sQ[j - 1];
                j--;
            }
            sIdx[j] = key;
            sQ[j] = uint8(i);
        }
        for (uint256 i = 0; i < nQ; i++) {
            if (i > 0 && sIdx[i] == sIdx[i - 1]) continue;
            fIdx[fLen] = sIdx[i];
            fHash[fLen] = _hashMatricesAtHeight(proof, ctx, sQ[i], ctx.logMaxH);
            fLen++;
        }
    }

    function _injectLevel(
        bytes calldata proof,
        BatchCtx memory ctx,
        uint32[] memory queryIndices,
        uint32[] memory fIdx,
        bytes32[] memory fHash,
        uint256 fLen,
        uint256 k,
        uint8 curLogH
    ) private pure {
        uint256 nQ = ctx.nQ;
        for (uint256 i = 0; i < fLen; i++) {
            uint256 qFound = nQ;
            for (uint256 q = 0; q < nQ; q++) {
                if ((queryIndices[q] >> k) == fIdx[i]) {
                    qFound = q;
                    break;
                }
            }
            bytes32 lh = _hashMatricesAtHeight(proof, ctx, qFound, curLogH);
            fHash[i] = hashPair(fHash[i], lh);
        }
    }

    function _pairLevel(
        bytes calldata proof,
        uint256 sibBase,
        uint256 nSib,
        uint32[] memory fIdx,
        bytes32[] memory fHash,
        uint256 fLen,
        uint256 sibCursor
    ) private pure returns (uint256 nextLen, uint256 nextSib) {
        nextSib = sibCursor;
        uint256 i = 0;
        while (i < fLen) {
            uint32 idx = fIdx[i];
            bytes32 left;
            bytes32 right;
            if ((idx & 1) == 0) {
                left = fHash[i];
                if (i + 1 < fLen && fIdx[i + 1] == idx + 1) {
                    right = fHash[i + 1];
                    i += 2;
                } else {
                    if (nextSib >= nSib) revert SiblingCountMismatch();
                    right = _readBytes32(proof, sibBase + nextSib * 32);
                    nextSib++;
                    i += 1;
                }
            } else {
                if (nextSib >= nSib) revert SiblingCountMismatch();
                left = _readBytes32(proof, sibBase + nextSib * 32);
                nextSib++;
                right = fHash[i];
                i += 1;
            }
            fIdx[nextLen] = idx >> 1;
            fHash[nextLen] = hashPair(left, right);
            nextLen++;
        }
    }

    function expectedPrunedSiblings(
        uint32[] memory queryIndices,
        uint8 shift,
        uint8 logH
    ) internal pure returns (uint256 sibCount) {
        uint256 nQ = queryIndices.length;
        uint32[] memory sIdx = new uint32[](nQ);
        for (uint256 i = 0; i < nQ; i++) {
            uint32 key = queryIndices[i] >> shift;
            uint256 j = i;
            while (j > 0 && sIdx[j - 1] > key) {
                sIdx[j] = sIdx[j - 1];
                j--;
            }
            sIdx[j] = key;
        }
        uint256 fLen = 0;
        for (uint256 i = 0; i < nQ; i++) {
            if (i > 0 && sIdx[i] == sIdx[i - 1]) continue;
            sIdx[fLen++] = sIdx[i];
        }
        for (uint256 k = 0; k < logH; k++) {
            uint256 nextLen = 0;
            uint256 i = 0;
            while (i < fLen) {
                uint32 idx = sIdx[i];
                if ((idx & 1) == 0) {
                    if (i + 1 < fLen && sIdx[i + 1] == idx + 1) {
                        i += 2;
                    } else {
                        sibCount++;
                        i += 1;
                    }
                } else {
                    sibCount++;
                    i += 1;
                }
                sIdx[nextLen++] = idx >> 1;
            }
            fLen = nextLen;
        }
    }

    function _hasHeight(uint8[] memory logHeights, uint8 target) private pure returns (bool) {
        for (uint256 m = 0; m < logHeights.length; m++) {
            if (logHeights[m] == target) return true;
        }
        return false;
    }

    function _hashMatricesAtHeight(
        bytes calldata proof,
        BatchCtx memory ctx,
        uint256 q,
        uint8 targetHeight
    ) private pure returns (bytes32 h) {
        uint256 totalElems = 0;
        for (uint256 m = 0; m < ctx.nM; m++) {
            if (ctx.logHeights[m] == targetHeight) totalElems += ctx.expectedWidths[m];
        }
        uint256 byteLen = totalElems * 4;
        uint256 buf;
        assembly ("memory-safe") {
            buf := mload(0x40)
            mstore(0x40, add(buf, and(add(byteLen, 63), not(31))))
        }
        uint256 dst = buf;
        for (uint256 m = 0; m < ctx.nM; m++) {
            if (ctx.logHeights[m] == targetHeight) {
                uint256 w = ctx.expectedWidths[m];
                copyCanonicalToMontLE(proof, ctx.rowOffsets[q * ctx.nM + m], dst, w);
                dst += w * 4;
            }
        }
        assembly ("memory-safe") {
            h := keccak256(buf, byteLen)
        }
    }

    function _readBytes32(bytes calldata data, uint256 off) private pure returns (bytes32 v) {
        assembly ("memory-safe") {
            v := calldataload(add(data.offset, off))
        }
    }
}
