// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {ICheckpointVerifier} from "./ICheckpointVerifier.sol";
import {IStarkW2Headers, FalconCommitteeRoot} from "./FalconStarkBridge.sol";

/// Stage 1 checkpoint verifier adapter backed by the REAL 2-tx Falcon STARK verifier (StarkVerifierW2).
/// Verifies:
///   1. StarkVerifierW2.accepted(session) == true (real Falcon-512 4-of-6 STARK proof verified on-chain)
///   2. headersOf(key) == keccak256(hdrs) and comOf(key) == keccak256(abi.encodePacked(com))
///   3. MiMC-7 merkle8 committeeRoot(com, idx) == expectedCommitteeRoot over registered Falcon-512 keys
///   4. SHA-256 outer seal opening (v4 pre-activation or v5 post-activation binding headerMmrRoot)
contract StarkW2CheckpointAdapter is ICheckpointVerifier {
    uint256 internal constant HB = 76;

    IStarkW2Headers public immutable verifier;
    uint32 public immutable network;
    uint256 public immutable dummyLeaf;

    mapping(bytes32 => bool) public sessionUsed;
    mapping(bytes32 => uint256) public leafOf; // keccak256(pk_bytes) -> MiMC pk_leaf

    event KeyRegistered(bytes32 indexed keyHash, uint256 leaf);

    constructor(IStarkW2Headers _verifier, uint32 _network) {
        verifier = _verifier;
        network = _network;
        dummyLeaf = FalconCommitteeRoot.dummyLeaf();
    }

    function registerKey(bytes calldata h) external returns (bytes32 kh) {
        kh = keccak256(h);
        if (leafOf[kh] != 0) return kh;
        uint256 l = FalconCommitteeRoot.leaf(h);
        require(l != 0, "leaf");
        leafOf[kh] = l;
        emit KeyRegistered(kh, l);
    }

    function committeeRoot(bytes32[] memory com, uint256 j) public view returns (bytes32) {
        uint256[8] memory l;
        uint256 d = dummyLeaf;
        l[6] = d;
        l[7] = d;
        for (uint256 i = 0; i < 6; i++) {
            uint256 x = leafOf[com[6 * j + i]];
            require(x != 0, "key not registered");
            l[i] = x;
        }
        return FalconCommitteeRoot.root(l);
    }

    function _parse(bytes memory s, uint256 j) internal pure returns (uint64 h, bytes32 parent, bytes32 hash, uint32 net) {
        uint256 o = j * HB;
        assembly ("memory-safe") {
            let p := add(add(s, 32), o)
            h := shr(192, mload(p))
            parent := mload(add(p, 8))
            hash := mload(add(p, 40))
            net := shr(224, mload(add(p, 72)))
        }
    }

    function _checkSession(
        bytes32 session,
        bytes memory hdrs,
        bytes32[] memory com,
        uint256 idx
    ) internal view returns (uint64 h, bytes32 hash, uint32 net) {
        require(verifier.accepted(session), "not accepted");
        bytes32 key = verifier.keyOf(session);
        require(key != bytes32(0) && verifier.headersOf(key) == keccak256(hdrs), "headers");
        require(verifier.comOf(key) == keccak256(abi.encodePacked(com)), "committee set");
        uint256 n = hdrs.length / HB;
        require(n >= 1 && n * HB == hdrs.length && com.length == 6 * n && idx < n, "len");
        (h, , hash, net) = _parse(hdrs, idx);
        require(net == network, "network");
    }

    /// proofData = abi.encode(bytes32 session, bytes hdrs, bytes32[] com, bytes32[3] opens, uint256 idx, bool isV5)
    /// opens = [inner_hash, next_committee_root_in_seal, claim_root]
    function verifyCheckpoint(
        uint64 epoch,
        uint64 height,
        uint64 mmrSize,
        bytes32 ledgerHash,
        bytes32 headerMmrRoot,
        bytes32 nextCommitteeRoot,
        bytes32 expectedCommitteeRoot,
        bytes calldata proofData
    ) external override returns (bool) {
        (
            bytes32 session,
            bytes memory hdrs,
            bytes32[] memory com,
            bytes32[3] memory opens,
            uint256 idx,
            bool isV5
        ) = abi.decode(proofData, (bytes32, bytes, bytes32[], bytes32[3], uint256, bool));

        require(!sessionUsed[session], "replay");
        sessionUsed[session] = true;

        (uint64 h, bytes32 hash, ) = _checkSession(session, hdrs, com, idx);
        require(h == height, "height");
        // The checkpoint committee signs the QC statement (height, parent = epoch, hash = checkpoint digest),
        // so epoch, mmrSize, ledgerHash, headerMmrRoot and nextCommitteeRoot are all bound by the signatures.
        require(
            hash == sha256(abi.encodePacked("falcon-checkpoint:v1", epoch, height, mmrSize, ledgerHash, headerMmrRoot, nextCommitteeRoot)),
            "checkpoint digest"
        );
        bytes32 stmtParent;
        assembly ("memory-safe") {
            stmtParent := mload(add(add(hdrs, 32), add(mul(idx, HB), 8)))
        }
        require(stmtParent == bytes32(uint256(epoch)), "epoch binding");
        require(committeeRoot(com, idx) == expectedCommitteeRoot, "committee");

        if (isV5) {
            // the checkpoint's ledger hash must be the v5 seal of the checkpoint's header MMR root
            require(
                sha256(abi.encodePacked("pl-ledger:v5-seal", opens[0], opens[1], opens[2], headerMmrRoot)) == ledgerHash,
                "v5 opening"
            );
        } else {
            require(
                sha256(abi.encodePacked("pl-ledger:v4-seal", opens[0], opens[1], opens[2])) == ledgerHash,
                "v4 opening"
            );
        }
        return true;
    }

    /// proofData = abi.encode(bytes32 session, bytes hdrs, bytes32[] com, uint256 idx)
    function verifyEquivocation(
        bytes32 expectedCommitteeRoot,
        bytes calldata proofData
    ) external view override returns (bool ok, uint64 height, bytes32 ledgerHash) {
        (bytes32 session, bytes memory hdrs, bytes32[] memory com, uint256 idx) =
            abi.decode(proofData, (bytes32, bytes, bytes32[], uint256));
        (height, ledgerHash, ) = _checkSession(session, hdrs, com, idx);
        require(committeeRoot(com, idx) == expectedCommitteeRoot, "committee");
        return (true, height, ledgerHash);
    }
}
