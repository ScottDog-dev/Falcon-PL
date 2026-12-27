// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

/// SHA-256 MMR inclusion verifier matching Rust fd-pl/src/header_mmr.rs:
///   leaf = sha256(0x00 || height_be64 || ledger_hash)
///   node = sha256(0x01 || left || right)
///   root = right-fold sha256(0x02 || peak || acc) from acc = sha256(0x02 || size_be64)
contract MmrVerify {
    bool public lastOk;

    function verify(
        uint64 size,
        uint64 index,
        bytes32 ledgerHash,
        bytes32[] calldata siblings,
        bytes calldata isRight,
        uint8 peakIndex,
        bytes32[] calldata otherPeaks,
        bytes32 root
    ) public pure returns (bool) {
        if (size == 0 || index >= size) return false;
        uint256 nPeaks;
        uint8 mtnHeight;
        uint256 seen;
        uint64 start;
        bool found;
        for (uint256 b = 39; b < 64; b--) {
            if ((size >> b) & 1 == 1) {
                uint64 s = uint64(1) << uint8(b);
                if (!found && index < start + s) {
                    mtnHeight = uint8(b);
                    found = true;
                    if (peakIndex != seen) return false;
                }
                if (!found) start += s;
                seen++;
            }
            if (b == 0) break;
        }
        nPeaks = seen;
        if (!found || siblings.length != mtnHeight || isRight.length != mtnHeight) return false;
        if (otherPeaks.length + 1 != nPeaks) return false;

        bytes32 node = sha256(abi.encodePacked(bytes1(0x00), index, ledgerHash));
        for (uint256 i = 0; i < mtnHeight; i++) {
            bytes1 flag = isRight[i];
            if (flag == 0x01) {
                node = sha256(abi.encodePacked(bytes1(0x01), siblings[i], node));
            } else if (flag == 0x00) {
                node = sha256(abi.encodePacked(bytes1(0x01), node, siblings[i]));
            } else {
                return false;
            }
        }

        bytes32 acc = sha256(abi.encodePacked(bytes1(0x02), size));
        uint256 oi = otherPeaks.length;
        for (uint256 j = nPeaks; j > 0; j--) {
            uint256 p = j - 1;
            bytes32 pk = p == peakIndex ? node : otherPeaks[--oi];
            acc = sha256(abi.encodePacked(bytes1(0x02), pk, acc));
        }
        return acc == root;
    }

    function verifyTx(
        uint64 size,
        uint64 index,
        bytes32 ledgerHash,
        bytes32[] calldata siblings,
        bytes calldata isRight,
        uint8 peakIndex,
        bytes32[] calldata otherPeaks,
        bytes32 root
    ) external returns (bool) {
        bool ok = verify(size, index, ledgerHash, siblings, isRight, peakIndex, otherPeaks, root);
        require(ok, "bad proof");
        lastOk = ok;
        return ok;
    }
}
