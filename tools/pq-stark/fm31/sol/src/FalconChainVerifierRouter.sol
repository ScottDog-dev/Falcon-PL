// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {KeccakBatchStarkVerifier} from "./KeccakBatchStarkVerifier.sol";

/// @title FalconChainVerifierRouter
/// @notice Supports both single-tx verification and SSTORE2 chunked multi-tx verification
///         (<= 128 KB per tx, e.g., 3 x ~96 KB chunks for a 286 KB proof or 2 x ~115 KB for a 231 KB proof).
contract FalconChainVerifierRouter {
    KeccakBatchStarkVerifier public immutable verifier;

    // proofId => chunkIndex => SSTORE2 bytecode pointer
    mapping(bytes32 => mapping(uint8 => address)) public chunkPointers;
    mapping(bytes32 => mapping(uint8 => uint32)) public chunkLengths;
    mapping(bytes32 => bool) public verifiedProofs;

    event ChunkStaged(bytes32 indexed proofId, uint8 indexed chunkIndex, uint32 byteLength, address pointer);
    event ChainProofVerified(bytes32 indexed proofId, bytes32 indexed anchorsHash, uint32 headerCount);

    error ChunkAlreadyStaged();
    error MissingChunk(uint8 index);
    error Sstore2Failed();

    constructor(KeccakBatchStarkVerifier verifier_) {
        verifier = verifier_;
    }

    /// @notice Verify a proof in a single transaction.
    function verifySingleTx(
        bytes calldata proof,
        uint32[131] calldata publicAnchors
    ) external returns (bytes32 proofId) {
        verifier.verify(proof, publicAnchors);
        proofId = keccak256(abi.encodePacked(proof, publicAnchors));
        verifiedProofs[proofId] = true;
        emit ChainProofVerified(proofId, keccak256(abi.encodePacked(publicAnchors)), publicAnchors[130]);
    }

    /// @notice Stage one chunk (<= 24 KB or up to network max-code-size; for SSTORE2 EIP-170 limit is 24,575 B per pointer,
    ///         so we split automatically into <= 24,500 B SSTORE2 sub-pointers OR accept up to 128 KB calldata per tx!).
    /// @dev One tx can carry up to 128 KB of calldata and writes it into multiple SSTORE2 data contracts (<= 24,500 B each)
    ///      so we stay strictly under EIP-170 (24 KB max contract size) while needing only 3 txs for 286 KB!
    function stageChunk(
        bytes32 proofId,
        uint8 chunkIndex,
        bytes calldata data
    ) external {
        if (chunkPointers[proofId][chunkIndex] != address(0)) revert ChunkAlreadyStaged();
        // Pack into SSTORE2 sub-chunks if > 24,500 B; store pointer list in a tiny index pointer if needed.
        // Simpler: store sub-pointers under (proofId, chunkIndex) via a secondary mapping!
        _storeChunkData(proofId, chunkIndex, data);
        chunkLengths[proofId][chunkIndex] = uint32(data.length);
        emit ChunkStaged(proofId, chunkIndex, uint32(data.length), chunkPointers[proofId][chunkIndex]);
    }

    mapping(bytes32 => mapping(uint8 => address[])) private _subPointers;

    function _storeChunkData(bytes32 proofId, uint8 chunkIndex, bytes calldata data) private {
        uint256 maxSub = 24500;
        uint256 off = 0;
        address firstPtr;
        while (off < data.length) {
            uint256 len = data.length - off;
            if (len > maxSub) len = maxSub;
            address ptr = _sstore2Write(data[off : off + len]);
            if (firstPtr == address(0)) firstPtr = ptr;
            _subPointers[proofId][chunkIndex].push(ptr);
            off += len;
        }
        chunkPointers[proofId][chunkIndex] = firstPtr;
    }

    /// @notice Reassemble staged chunks in memory and verify the full proof.
    function verifyStaged(
        bytes32 proofId,
        uint8 totalChunks,
        uint32[131] calldata publicAnchors
    ) external returns (bool) {
        uint256 totalLen = 0;
        for (uint8 i = 0; i < totalChunks; i++) {
            if (chunkPointers[proofId][i] == address(0)) revert MissingChunk(i);
            totalLen += chunkLengths[proofId][i];
        }

        bytes memory assembled = new bytes(totalLen);
        uint256 dst;
        assembly { dst := add(assembled, 32) }

        for (uint8 i = 0; i < totalChunks; i++) {
            address[] storage ptrs = _subPointers[proofId][i];
            uint256 n = ptrs.length;
            for (uint256 j = 0; j < n; j++) {
                address ptr = ptrs[j];
                uint256 codeLen;
                assembly {
                    codeLen := sub(extcodesize(ptr), 1)
                    extcodecopy(ptr, dst, 1, codeLen)
                }
                dst += codeLen;
            }
        }

        // Call external verifier with assembled proof
        verifier.verify(assembled, publicAnchors);
        verifiedProofs[proofId] = true;
        emit ChainProofVerified(proofId, keccak256(abi.encodePacked(publicAnchors)), publicAnchors[130]);
        return true;
    }

    /// @dev Deploy a data-only contract prefixed with 0x00 (STOP) using SSTORE2 pattern.
    function _sstore2Write(bytes calldata slice) private returns (address ptr) {
        // Init code:
        //   PUSH2 (len+1)  [0x61, hi, lo]
        //   DUP1           [0x80]
        //   PUSH1 0x0a     [0x60, 0x0a]  (offset of runtime code = 10 bytes)
        //   RETURNDATASIZE [0x3d]
        //   CODECOPY       [0x39]
        //   RETURNDATASIZE [0x3d]
        //   RETURN         [0xf3]
        //   STOP           [0x00]        (1-byte prefix so contract cannot be executed)
        //   <slice bytes>
        uint256 runtimeLen = slice.length + 1;
        bytes memory initCode = new bytes(10 + runtimeLen);
        assembly {
            let p := add(initCode, 32)
            mstore8(p, 0x61)
            mstore8(add(p, 1), shr(8, runtimeLen))
            mstore8(add(p, 2), and(runtimeLen, 0xff))
            mstore8(add(p, 3), 0x80)
            mstore8(add(p, 4), 0x60)
            mstore8(add(p, 5), 0x0a)
            mstore8(add(p, 6), 0x3d)
            mstore8(add(p, 7), 0x39)
            mstore8(add(p, 8), 0x3d)
            mstore8(add(p, 9), 0xf3)
            mstore8(add(p, 10), 0x00)
            calldatacopy(add(p, 11), slice.offset, slice.length)
            ptr := create(0, p, add(10, runtimeLen))
        }
        if (ptr == address(0)) revert Sstore2Failed();
    }
}
