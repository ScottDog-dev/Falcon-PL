// SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
pragma solidity ^0.8.25;

import {ICheckpointVerifier} from "./ICheckpointVerifier.sol";
import {MmrVerify} from "./MmrVerify.sol";

/// Stage 1 Falcon -> Base optimistic checkpoint bridge (pipelined).
/// - Accepts sequential epoch checkpoints verified through ICheckpointVerifier (Stage 1: StarkW2CheckpointAdapter
///   wrapping the real 2-tx Falcon STARK verifier; Stage 2: swap ONLY the ICheckpointVerifier contract
///   to the recursive Plonky3 verifier without changing CheckpointBridge storage or proveWithdrawal).
/// - Pipelining: epoch e+1 may be submitted while epoch e is still in its challenge window, chained to
///   epoch e's proven nextCommitteeRoot. Finalization remains strictly in epoch order after each checkpoint's
///   challenge window closes, so throughput matches Falcon (~1 epoch/hour) while keeping the full 6-hour
///   challenge window on every checkpoint.
/// - Enforces two real, zero-trust cryptographic challenge paths:
///     1. challengeEquivocation: proves the checkpoint's signing committee (prev.nextCommitteeRoot) signed
///        a conflicting header/checkpoint.
///     2. challengeInvalidMmr: proves via two valid SHA-256 MMR inclusion proofs that a pending checkpoint's
///        headerMmrRoot rewrote a historical leaf committed by its predecessor's headerMmrRoot.
///   Any proven fraud freezes the bridge globally, blocking all further submissions and finalizations.
/// - Unlocks historical withdrawals via MmrVerify against any finalized, unfrozen checkpoint covering the height.
contract CheckpointBridge {
    uint8 public constant REASON_EQUIVOCATION = 1;
    uint8 public constant REASON_INVALID_MMR = 2;

    ICheckpointVerifier public immutable verifier;
    MmrVerify public immutable mmr;
    uint256 public immutable challengeWindow;

    struct Checkpoint {
        uint64 epoch;
        uint64 height;
        uint64 mmrSize;
        bytes32 ledgerHash;
        bytes32 headerMmrRoot;
        bytes32 nextCommitteeRoot;
        uint64 submittedAt;
        bool finalized;
        bool frozen;
    }

    struct MmrOpening {
        bytes32 ledgerHash;
        bytes32[] siblings;
        bytes isRight;
        uint8 peakIndex;
        bytes32[] otherPeaks;
    }

    bytes32 public checkpointCommitteeRoot;
    bool public frozen;
    uint256 public latestFinalizedIndex;
    Checkpoint[] internal _cps; // index 0 = genesis checkpoint (finalized)
    mapping(uint64 => uint256) public indexOfEpoch; // epoch -> index + 1
    mapping(bytes32 => bool) public withdrawn;

    event CheckpointSubmitted(
        uint64 indexed epoch,
        uint64 height,
        uint64 mmrSize,
        bytes32 ledgerHash,
        bytes32 headerMmrRoot,
        bytes32 nextCommitteeRoot,
        uint256 finalizeAfter
    );
    event CheckpointFinalized(uint64 indexed epoch, uint64 height, bytes32 headerMmrRoot);
    event CheckpointFrozen(uint64 indexed epoch, uint8 reason, address indexed challenger, bytes32 evidenceHash);
    event SlashableEquivocation(
        uint64 indexed epoch,
        bytes32 indexed committeeRoot,
        uint64 pendingHeight,
        bytes32 pendingHash,
        uint64 conflictHeight,
        bytes32 conflictHash
    );
    event MmrFraudProven(uint64 indexed epoch, uint64 index, bytes32 finalizedLeaf, bytes32 conflictingLeaf);
    event CheckpointCommitteeRotated(bytes32 oldRoot, bytes32 newRoot);
    event WithdrawalProven(uint64 indexed height, bytes32 ledgerHash, bytes32 indexed withdrawalId);

    constructor(
        ICheckpointVerifier _verifier,
        MmrVerify _mmr,
        uint256 _window,
        uint64 genesisHeight,
        uint64 genesisMmrSize,
        bytes32 genesisHash,
        bytes32 genesisMmrRoot,
        bytes32 genesisCommittee,
        uint64 initialEpoch
    ) {
        require(address(_verifier) != address(0) && address(_mmr) != address(0), "zero addr");
        require(genesisHash != bytes32(0) && genesisMmrRoot != bytes32(0) && genesisCommittee != bytes32(0), "zero genesis");
        require(genesisMmrSize > 0, "zero mmr");
        verifier = _verifier;
        mmr = _mmr;
        challengeWindow = _window;
        checkpointCommitteeRoot = genesisCommittee;
        _cps.push(
            Checkpoint({
                epoch: initialEpoch,
                height: genesisHeight,
                mmrSize: genesisMmrSize,
                ledgerHash: genesisHash,
                headerMmrRoot: genesisMmrRoot,
                nextCommitteeRoot: genesisCommittee,
                submittedAt: uint64(block.timestamp),
                finalized: true,
                frozen: false
            })
        );
        indexOfEpoch[initialEpoch] = 1;
        latestFinalizedIndex = 0;
    }

    /// Epoch of the genesis checkpoint stored at index 0. The first submitted checkpoint must be this + 1.
    function genesisEpoch() external view returns (uint64) {
        return _cps[0].epoch;
    }

    function checkpointCount() external view returns (uint256) {
        return _cps.length;
    }

    function checkpoint(uint256 i) external view returns (Checkpoint memory) {
        return _cps[i];
    }

    function pendingCount() external view returns (uint256) {
        return _cps.length - 1 - latestFinalizedIndex;
    }

    /// Next pending epoch waiting to finalize, or 0 if no checkpoints are pending.
    function nextFinalizableEpoch() external view returns (uint64) {
        if (latestFinalizedIndex + 1 >= _cps.length) return 0;
        return _cps[latestFinalizedIndex + 1].epoch;
    }

    function latestFinalized() public view returns (Checkpoint memory) {
        Checkpoint memory c = _cps[latestFinalizedIndex];
        require(c.finalized && !c.frozen, "none");
        return c;
    }

    function digestOf(Checkpoint memory c) public pure returns (bytes32) {
        return sha256(
            abi.encodePacked(
                "falcon-checkpoint:v1",
                c.epoch,
                c.height,
                c.mmrSize,
                c.ledgerHash,
                c.headerMmrRoot,
                c.nextCommitteeRoot
            )
        );
    }

    /// Submit a checkpoint backed by a real ICheckpointVerifier proof.
    /// May be pipelined while the previous checkpoint is still in its challenge window; the proof must
    /// verify against the previous checkpoint's proven nextCommitteeRoot.
    function submitCheckpoint(
        uint64 epoch,
        uint64 height,
        uint64 mmrSize,
        bytes32 ledgerHash,
        bytes32 headerMmrRoot,
        bytes32 nextCommitteeRoot,
        bytes calldata proofData
    ) external {
        require(!frozen, "frozen");
        require(indexOfEpoch[epoch] == 0, "epoch exists");
        Checkpoint storage last = _cps[_cps.length - 1];
        require(!last.frozen, "frozen");
        require(epoch == last.epoch + 1, "epoch order");
        require(height > last.height, "height order");
        require(mmrSize > last.mmrSize, "mmr size order");
        require(ledgerHash != bytes32(0) && headerMmrRoot != bytes32(0) && nextCommitteeRoot != bytes32(0), "zero field");

        bool ok = verifier.verifyCheckpoint(
            epoch,
            height,
            mmrSize,
            ledgerHash,
            headerMmrRoot,
            nextCommitteeRoot,
            last.nextCommitteeRoot,
            proofData
        );
        require(ok, "proof failed");

        _cps.push(
            Checkpoint({
                epoch: epoch,
                height: height,
                mmrSize: mmrSize,
                ledgerHash: ledgerHash,
                headerMmrRoot: headerMmrRoot,
                nextCommitteeRoot: nextCommitteeRoot,
                submittedAt: uint64(block.timestamp),
                finalized: false,
                frozen: false
            })
        );
        indexOfEpoch[epoch] = _cps.length;
        emit CheckpointSubmitted(
            epoch,
            height,
            mmrSize,
            ledgerHash,
            headerMmrRoot,
            nextCommitteeRoot,
            block.timestamp + challengeWindow
        );
    }

    function _finalizeAt(uint256 arrayIdx) internal {
        Checkpoint storage c = _cps[arrayIdx];
        c.finalized = true;
        latestFinalizedIndex = arrayIdx;
        bytes32 old = checkpointCommitteeRoot;
        if (c.nextCommitteeRoot != old) {
            checkpointCommitteeRoot = c.nextCommitteeRoot;
            emit CheckpointCommitteeRotated(old, c.nextCommitteeRoot);
        }
        emit CheckpointFinalized(c.epoch, c.height, c.headerMmrRoot);
    }

    function finalizeCheckpoint(uint64 epoch) external {
        uint256 idx = indexOfEpoch[epoch];
        require(idx >= 2, "unknown");
        Checkpoint storage c = _cps[idx - 1];
        require(!c.finalized && !c.frozen, "state");
        require(!frozen, "frozen");
        Checkpoint storage prev = _cps[idx - 2];
        require(prev.finalized && !prev.frozen, "previous pending");
        require(block.timestamp >= uint256(c.submittedAt) + challengeWindow, "window open");

        _finalizeAt(idx - 1);
    }

    /// Finalize up to maxCount consecutive pending checkpoints whose challenge window has elapsed.
    /// Pass maxCount == 0 to finalize all currently ready pending checkpoints.
    function finalizeReady(uint256 maxCount) external returns (uint256 count) {
        require(!frozen, "frozen");
        uint256 limit = maxCount == 0 ? type(uint256).max : maxCount;
        while (count < limit && latestFinalizedIndex + 1 < _cps.length) {
            uint256 nextIdx = latestFinalizedIndex + 1;
            Checkpoint storage c = _cps[nextIdx];
            if (c.frozen || block.timestamp < uint256(c.submittedAt) + challengeWindow) {
                break;
            }
            _finalizeAt(nextIdx);
            count++;
        }
    }

    /// Challenge 1 (Equivocation): proves via ICheckpointVerifier that the checkpoint's signing committee
    /// (prev.nextCommitteeRoot) validly signed a conflicting header/checkpoint during this epoch.
    function challengeEquivocation(uint64 epoch, bytes calldata conflictingProofData) external {
        uint256 idx = indexOfEpoch[epoch];
        require(idx >= 2, "unknown");
        Checkpoint storage c = _cps[idx - 1];
        Checkpoint storage prev = _cps[idx - 2];
        require(!c.finalized && !c.frozen, "not challengeable");
        require(block.timestamp < uint256(c.submittedAt) + challengeWindow, "window closed");

        bytes32 signingCommittee = prev.nextCommitteeRoot;
        (bool ok, uint64 conflictHeight, bytes32 conflictHash) =
            verifier.verifyEquivocation(signingCommittee, conflictingProofData);
        require(ok, "conflict not proven");
        require(conflictHeight > prev.height, "stale height");
        // The STARK statement hash is the checkpoint digest (falcon-checkpoint:v1 over epoch, height, mmrSize,
        // ledgerHash, headerMmrRoot, nextCommitteeRoot), not the bare ledger hash.
        require(conflictHash != bytes32(0) && conflictHash != digestOf(c), "not conflicting");

        c.frozen = true;
        frozen = true;
        emit CheckpointFrozen(epoch, REASON_EQUIVOCATION, msg.sender, conflictHash);
        emit SlashableEquivocation(epoch, signingCommittee, c.height, c.ledgerHash, conflictHeight, conflictHash);
    }

    /// Challenge 2 (Invalid MMR / History Rewrite): zero-trust cryptographic fraud proof.
    /// Proves that some historical leaf index < prev.mmrSize opens to one ledgerHash in the predecessor
    /// checkpoint's headerMmrRoot and to a DIFFERENT ledgerHash in the pending checkpoint's headerMmrRoot.
    function challengeInvalidMmr(
        uint64 epoch,
        uint64 index,
        MmrOpening calldata prevOpening,
        MmrOpening calldata pendingOpening
    ) external {
        uint256 idx = indexOfEpoch[epoch];
        require(idx >= 2, "unknown");
        Checkpoint storage c = _cps[idx - 1];
        Checkpoint storage prev = _cps[idx - 2];
        require(!c.finalized && !c.frozen, "not challengeable");
        require(block.timestamp < uint256(c.submittedAt) + challengeWindow, "window closed");
        require(index < prev.mmrSize, "index not finalized");
        require(prevOpening.ledgerHash != pendingOpening.ledgerHash, "hashes match");

        require(
            mmr.verify(
                prev.mmrSize,
                index,
                prevOpening.ledgerHash,
                prevOpening.siblings,
                prevOpening.isRight,
                prevOpening.peakIndex,
                prevOpening.otherPeaks,
                prev.headerMmrRoot
            ),
            "bad prev proof"
        );
        require(
            mmr.verify(
                c.mmrSize,
                index,
                pendingOpening.ledgerHash,
                pendingOpening.siblings,
                pendingOpening.isRight,
                pendingOpening.peakIndex,
                pendingOpening.otherPeaks,
                c.headerMmrRoot
            ),
            "bad pending proof"
        );

        c.frozen = true;
        frozen = true;
        emit CheckpointFrozen(epoch, REASON_INVALID_MMR, msg.sender, pendingOpening.ledgerHash);
        emit MmrFraudProven(epoch, index, prevOpening.ledgerHash, pendingOpening.ledgerHash);
    }

    /// Read-only form of the proveWithdrawal checks, without the replay check and without marking
    /// anything. The token vault uses this so a third party calling proveWithdrawal first cannot
    /// block a legitimate payout; the vault keeps its own paid mapping for replay protection.
    function verifyWithdrawal(
        uint256 cpIndex,
        uint64 index,
        bytes32 ledgerHash,
        bytes32[] calldata siblings,
        bytes calldata isRight,
        uint8 peakIndex,
        bytes32[] calldata otherPeaks
    ) external view returns (bool) {
        if (cpIndex >= _cps.length) return false;
        Checkpoint storage c = _cps[cpIndex];
        if (!c.finalized || c.frozen) return false;
        return mmr.verify(c.mmrSize, index, ledgerHash, siblings, isRight, peakIndex, otherPeaks, c.headerMmrRoot);
    }

    /// Prove a historical Falcon header is in the header MMR committed by a finalized, unfrozen checkpoint.
    function proveWithdrawal(
        uint256 cpIndex,
        uint64 index,
        bytes32 ledgerHash,
        bytes32[] calldata siblings,
        bytes calldata isRight,
        uint8 peakIndex,
        bytes32[] calldata otherPeaks,
        bytes32 withdrawalId
    ) external returns (bool) {
        require(cpIndex < _cps.length, "bad cp");
        Checkpoint storage c = _cps[cpIndex];
        require(c.finalized && !c.frozen, "not finalized");
        require(!withdrawn[withdrawalId], "replay");
        require(
            mmr.verify(c.mmrSize, index, ledgerHash, siblings, isRight, peakIndex, otherPeaks, c.headerMmrRoot),
            "bad mmr proof"
        );
        withdrawn[withdrawalId] = true;
        emit WithdrawalProven(index, ledgerHash, withdrawalId);
        return true;
    }
}
