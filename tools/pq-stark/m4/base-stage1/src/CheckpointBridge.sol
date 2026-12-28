// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {ICheckpointVerifier} from "./ICheckpointVerifier.sol";
import {MmrVerify} from "./MmrVerify.sol";

/// Stage 1 Falcon -> Base daily checkpoint bridge.
/// - Accepts daily checkpoints verified through ICheckpointVerifier (Stage 1: StarkW2CheckpointAdapter
///   wrapping the real 2-tx Falcon STARK verifier; Stage 2: swap ONLY the ICheckpointVerifier contract
///   to the recursive Plonky3 verifier without changing CheckpointBridge storage or proveWithdrawal).
/// - Enforces a 6-hour challenge window with TWO real, zero-trust cryptographic challenge paths:
///     1. challengeEquivocation: proves the active checkpoint committee signed a conflicting header/checkpoint.
///     2. challengeInvalidMmr: proves via two valid SHA-256 MMR inclusion proofs that the pending checkpoint's
///        headerMmrRoot rewrote a historical leaf committed by the last finalized checkpoint's headerMmrRoot.
/// - Unlocks historical withdrawals via MmrVerify once a checkpoint is finalized and not frozen.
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

    function latestFinalized() public view returns (Checkpoint memory) {
        for (uint256 i = _cps.length; i > 0; i--) {
            if (_cps[i - 1].finalized && !_cps[i - 1].frozen) return _cps[i - 1];
        }
        revert("none");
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

    /// Submit a daily checkpoint backed by a real ICheckpointVerifier proof.
    function submitCheckpoint(
        uint64 epoch,
        uint64 height,
        uint64 mmrSize,
        bytes32 ledgerHash,
        bytes32 headerMmrRoot,
        bytes32 nextCommitteeRoot,
        bytes calldata proofData
    ) external {
        require(indexOfEpoch[epoch] == 0, "epoch exists");
        Checkpoint storage last = _cps[_cps.length - 1];
        require(!last.frozen, "frozen");
        require(last.finalized, "previous pending");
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
            checkpointCommitteeRoot,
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

    function finalizeCheckpoint(uint64 epoch) external {
        uint256 idx = indexOfEpoch[epoch];
        require(idx != 0, "unknown");
        Checkpoint storage c = _cps[idx - 1];
        require(!c.finalized && !c.frozen, "state");
        require(block.timestamp >= uint256(c.submittedAt) + challengeWindow, "window open");

        c.finalized = true;
        bytes32 old = checkpointCommitteeRoot;
        if (c.nextCommitteeRoot != old) {
            checkpointCommitteeRoot = c.nextCommitteeRoot;
            emit CheckpointCommitteeRotated(old, c.nextCommitteeRoot);
        }
        emit CheckpointFinalized(epoch, c.height, c.headerMmrRoot);
    }

    /// Challenge 1 (Equivocation): proves via ICheckpointVerifier that the active checkpoint committee
    /// validly signed a conflicting header/checkpoint during this epoch.
    function challengeEquivocation(uint64 epoch, bytes calldata conflictingProofData) external {
        uint256 idx = indexOfEpoch[epoch];
        require(idx >= 2, "unknown");
        Checkpoint storage c = _cps[idx - 1];
        Checkpoint storage prev = _cps[idx - 2];
        require(!c.finalized && !c.frozen, "not challengeable");
        require(block.timestamp < uint256(c.submittedAt) + challengeWindow, "window closed");

        (bool ok, uint64 conflictHeight, bytes32 conflictHash) =
            verifier.verifyEquivocation(checkpointCommitteeRoot, conflictingProofData);
        require(ok, "conflict not proven");
        require(conflictHeight > prev.height, "stale height");
        // The STARK statement hash is the checkpoint digest (falcon-checkpoint:v1 over epoch, height, mmrSize,
        // ledgerHash, headerMmrRoot, nextCommitteeRoot), not the bare ledger hash.
        require(conflictHash != bytes32(0) && conflictHash != digestOf(c), "not conflicting");

        c.frozen = true;
        emit CheckpointFrozen(epoch, REASON_EQUIVOCATION, msg.sender, conflictHash);
        emit SlashableEquivocation(epoch, checkpointCommitteeRoot, c.height, c.ledgerHash, conflictHeight, conflictHash);
    }

    /// Challenge 2 (Invalid MMR / History Rewrite): zero-trust cryptographic fraud proof.
    /// Proves that some historical leaf index < prev.mmrSize opens to one ledgerHash in the last finalized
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
