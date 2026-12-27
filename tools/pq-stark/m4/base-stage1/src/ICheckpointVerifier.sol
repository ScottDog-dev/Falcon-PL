// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

/// Clean adapter seam between CheckpointBridge and the underlying proof verifier.
/// Stage 1 uses StarkW2CheckpointAdapter (original 2-tx Falcon STARK verifier, ~5.91M gas for N=1).
/// Stage 2 swaps ONLY the contract implementing this interface to the recursive Plonky3 verifier;
/// CheckpointBridge storage, header_mmr_root, and proveWithdrawal stay unchanged.
interface ICheckpointVerifier {
    /// Verify a checkpoint proof for (height, ledgerHash, headerMmrRoot, nextCommitteeRoot)
    /// signed by expectedCommitteeRoot. Must enforce replay protection on proofData.
    function verifyCheckpoint(
        uint64 epoch,
        uint64 height,
        uint64 mmrSize,
        bytes32 ledgerHash,
        bytes32 headerMmrRoot,
        bytes32 nextCommitteeRoot,
        bytes32 expectedCommitteeRoot,
        bytes calldata proofData
    ) external returns (bool);

    /// Verify a conflicting proof signed by expectedCommitteeRoot for equivocation fraud.
    /// Returns (true, height, ledgerHash) if and only if expectedCommitteeRoot validly signed (height, ledgerHash).
    function verifyEquivocation(
        bytes32 expectedCommitteeRoot,
        bytes calldata proofData
    ) external view returns (bool ok, uint64 height, bytes32 ledgerHash);
}
