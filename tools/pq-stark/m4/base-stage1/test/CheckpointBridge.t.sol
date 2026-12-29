// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {StarkVerifierW2} from "../src/StarkVerifierW2.sol";
import {StarkW2Batch} from "../src/StarkW2Batch.sol";
import {IStarkW2Headers} from "../src/FalconStarkBridge.sol";
import {ICheckpointVerifier} from "../src/ICheckpointVerifier.sol";
import {StarkW2CheckpointAdapter} from "../src/StarkW2CheckpointAdapter.sol";
import {MmrVerify} from "../src/MmrVerify.sol";
import {CheckpointBridge} from "../src/CheckpointBridge.sol";
import {LoaderW2} from "./LoaderW2.sol";

/// Thin test helper ONLY for testing equivocation/v5 seal cases where no real malicious committee
/// equivocated on testnet (we still test real StarkVerifierW2 in all primary lifecycle & fraud tests).
contract ControlledVerifier is ICheckpointVerifier {
    mapping(bytes32 => bool) public allowSubmit;
    mapping(bytes32 => bool) public allowEquiv;
    mapping(bytes32 => uint64) public equivHeight;
    mapping(bytes32 => bytes32) public equivHash;

    function setSubmit(bytes32 id, bool ok) external { allowSubmit[id] = ok; }
    function setEquiv(bytes32 id, bool ok, uint64 h, bytes32 lh) external {
        allowEquiv[id] = ok; equivHeight[id] = h; equivHash[id] = lh;
    }

    function verifyCheckpoint(
        uint64, uint64, uint64, bytes32, bytes32, bytes32, bytes32, bytes calldata proofData
    ) external view override returns (bool) {
        return allowSubmit[keccak256(proofData)];
    }

    function verifyEquivocation(
        bytes32, bytes calldata proofData
    ) external view override returns (bool ok, uint64 height, bytes32 ledgerHash) {
        bytes32 id = keccak256(proofData);
        return (allowEquiv[id], equivHeight[id], equivHash[id]);
    }
}


/// Verifier helper that enforces expectedCommitteeRoot matching for both submitCheckpoint and verifyEquivocation,
/// used to verify committee handoff across pipelined pending checkpoints.
contract CommitteeAwareVerifier is ICheckpointVerifier {
    mapping(bytes32 => bytes32) public submitCommittee;
    mapping(bytes32 => bytes32) public equivCommittee;
    mapping(bytes32 => uint64) public equivHeight;
    mapping(bytes32 => bytes32) public equivHash;

    function allowSubmitFor(bytes32 id, bytes32 committee) external {
        submitCommittee[id] = committee;
    }

    function allowEquivFor(bytes32 id, bytes32 committee, uint64 h, bytes32 lh) external {
        equivCommittee[id] = committee;
        equivHeight[id] = h;
        equivHash[id] = lh;
    }

    function verifyCheckpoint(
        uint64, uint64, uint64, bytes32, bytes32, bytes32, bytes32 expectedCommitteeRoot, bytes calldata proofData
    ) external view override returns (bool) {
        bytes32 req = submitCommittee[keccak256(proofData)];
        return req != bytes32(0) && req == expectedCommitteeRoot;
    }

    function verifyEquivocation(
        bytes32 expectedCommitteeRoot, bytes calldata proofData
    ) external view override returns (bool ok, uint64 height, bytes32 ledgerHash) {
        bytes32 id = keccak256(proofData);
        bytes32 req = equivCommittee[id];
        if (req == bytes32(0) || req != expectedCommitteeRoot) return (false, 0, bytes32(0));
        return (true, equivHeight[id], equivHash[id]);
    }
}

contract CheckpointBridgeTest is Test, LoaderW2 {
    StarkVerifierW2 internal stark;
    StarkW2Batch internal batcher;
    StarkW2CheckpointAdapter internal adapter;
    MmrVerify internal mmr;
    CheckpointBridge internal bridge;

    bytes32 internal session1;
    bytes internal hdrData1;
    bytes32[] internal com1;
    bytes32[3] internal open1;
    uint64 internal height1;
    bytes32 internal ledgerHash1;
    bytes32 internal root0;
    bytes32 internal nextRoot1;
    uint64 internal cpMmrSize1;
    bytes32 internal cpRoot1;

    // 1.41M-block real MMR proof from proofs/mmr_proofs.json
    uint64 internal mmrSize;
    uint64 internal mmrIndex;
    bytes32 internal mmrLeaf;
    bytes32[] internal mmrSiblings;
    bytes internal mmrIsRight;
    uint8 internal mmrPeakIndex;
    bytes32[] internal mmrOtherPeaks;
    bytes32 internal mmrRoot;

    // Fraud proof fixture (prev size 16, bad size 24 rewriting leaf 3)
    bytes32 internal fraudPrevRoot;
    bytes32 internal fraudBadRoot;
    CheckpointBridge.MmrOpening internal fraudPrevOp;
    CheckpointBridge.MmrOpening internal fraudBadOp;

    function _loadMmrProof(string memory path, string memory prefix)
        internal
        view
        returns (
            uint64 size,
            uint64 index,
            bytes32 leaf,
            bytes32[] memory sib,
            bytes memory ir,
            uint8 pi,
            bytes32[] memory op,
            bytes32 root
        )
    {
        string memory j = vm.readFile(path);
        size = uint64(vm.parseJsonUint(j, string.concat(prefix, ".size")));
        index = uint64(vm.parseJsonUint(j, string.concat(prefix, ".index")));
        leaf = vm.parseJsonBytes32(j, string.concat(prefix, ".leaf"));
        sib = vm.parseJsonBytes32Array(j, string.concat(prefix, ".siblings"));
        ir = vm.parseJsonBytes(j, string.concat(prefix, ".isRight"));
        pi = uint8(vm.parseJsonUint(j, string.concat(prefix, ".peakIndex")));
        op = vm.parseJsonBytes32Array(j, string.concat(prefix, ".otherPeaks"));
        root = vm.parseJsonBytes32(j, string.concat(prefix, ".root"));
    }

    function _parseHdr0(bytes memory h) internal pure returns (uint64 ht, bytes32 parent, bytes32 lh, uint32 net) {
        assembly {
            ht := shr(192, mload(add(h, 32)))
            parent := mload(add(h, 40))
            lh := mload(add(h, 72))
            net := shr(224, mload(add(h, 104)))
        }
    }

    function setUp() public {
        // 1. Load the fresh post-activation v5 epoch-1 checkpoint STARK proof (10-validator local chain)
        (StarkVerifierW2.Proof memory p1, uint256[4] memory prm) = _load("proofs/e2e_epoch1.json");
        hdrData1 = hdrData;
        com1 = com;

        // 2. Deploy REAL StarkVerifierW2 + StarkW2Batch + StarkW2CheckpointAdapter + MmrVerify
        stark = new StarkVerifierW2(
            prm[0], prm[1], prm[2], prm[3],
            _deployPer(perCoA), _deployPer(perCoB),
            rootPre, logC, bindW, bindC
        );
        batcher = new StarkW2Batch();
        adapter = new StarkW2CheckpointAdapter(IStarkW2Headers(address(stark)), 9101);
        mmr = new MmrVerify();

        // 3. Run REAL 2-tx STARK verification on-chain (stageInner + stageHeaders & verifyTx)
        stark.stageInner(p1.pub, p1.innerFin, p1.rootTrace, p1.rootComp, innerOod, sigTerms);
        batcher.stageAndVerify(
            address(stark),
            abi.encodeCall(stark.stageHeaders, (hdrData1, sigBlob, com1, p1.pub[12], p1.pub[7])),
            abi.encodeCall(stark.verifyTx, (p1))
        );
        session1 = stark.verify(p1);
        assertTrue(stark.accepted(session1), "real STARK proof must be accepted");

        // 4. Register the epoch-1 checkpoint committee keys (decoded 1024-byte form) from the chain export
        string memory jb = vm.readFile("proofs/e2e_summary.json");
        string[] memory ids = vm.parseJsonStringArray(jb, ".checkpoints[0].committee");
        for (uint256 i = 0; i < ids.length; i++) {
            adapter.registerKey(vm.parseJsonBytes(jb, string.concat(".keys.", ids[i])));
        }
        open1 = [
            vm.parseJsonBytes32(jb, ".checkpoints[0].opens.inner_hash"),
            vm.parseJsonBytes32(jb, ".checkpoints[0].opens.next_committee_root"),
            vm.parseJsonBytes32(jb, ".checkpoints[0].opens.claim_root")
        ];
        root0 = vm.parseJsonBytes32(jb, ".checkpoints[0].committee_root");
        nextRoot1 = vm.parseJsonBytes32(jb, ".checkpoints[0].next_committee_root");
        ledgerHash1 = vm.parseJsonBytes32(jb, ".checkpoints[0].ledger_hash");
        (height1, , , ) = _parseHdr0(hdrData1);
        cpMmrSize1 = uint64(vm.parseJsonUint(jb, ".checkpoints[0].mmr_size"));
        cpRoot1 = vm.parseJsonBytes32(jb, ".checkpoints[0].header_mmr_root");

        // 5. Real withdrawal inclusion proof (block 2) generated by the Rust chain for the epoch-1 tree
        (mmrSize, mmrIndex, mmrLeaf, mmrSiblings, mmrIsRight, mmrPeakIndex, mmrOtherPeaks, mmrRoot) =
            _loadMmrProof("proofs/e2e_summary.json", ".checkpoints[0].withdrawal");
        require(mmrRoot == cpRoot1 && mmrSize == cpMmrSize1, "withdrawal fixture");

        // 6. Load real Rust-generated MMR fraud proof fixture
        {
            uint64 pSz; uint64 pIx; bytes32 pLf; bytes32[] memory pSb; bytes memory pIr; uint8 pPi; bytes32[] memory pOp;
            (pSz, pIx, pLf, pSb, pIr, pPi, pOp, fraudPrevRoot) = _loadMmrProof("proofs/mmr_fraud.json", ".prev");
            fraudPrevOp = CheckpointBridge.MmrOpening(pLf, pSb, pIr, pPi, pOp);
            (pSz, pIx, pLf, pSb, pIr, pPi, pOp, fraudBadRoot) = _loadMmrProof("proofs/mmr_fraud.json", ".bad");
            fraudBadOp = CheckpointBridge.MmrOpening(pLf, pSb, pIr, pPi, pOp);
        }

        // 7. Deploy CheckpointBridge with 6-hour challenge window
        bridge = new CheckpointBridge(
            ICheckpointVerifier(address(adapter)),
            mmr,
            6 hours,
            0,
            1,
            keccak256("genesis-hash"),
            fraudPrevRoot,
            root0,
            0
        );
    }

    function _proofData1() internal view returns (bytes memory) {
        return abi.encode(session1, hdrData1, com1, open1, uint256(0), true);
    }

    function test_RealStark_FullLifecycle_SubmitFinalizeWithdraw() public {
        bridge.submitCheckpoint(1, height1, cpMmrSize1, ledgerHash1, cpRoot1, nextRoot1, _proofData1());
        assertEq(bridge.checkpointCount(), 2);
        CheckpointBridge.Checkpoint memory c = bridge.checkpoint(1);
        assertFalse(c.finalized);
        assertFalse(c.frozen);

        // Fast-forward 6 hours & finalize
        vm.warp(block.timestamp + 6 hours);
        bridge.finalizeCheckpoint(1);
        c = bridge.checkpoint(1);
        assertTrue(c.finalized);
        assertEq(bridge.checkpointCommitteeRoot(), nextRoot1);

        // Prove historical withdrawal against 1.41M-block MMR
        bytes32 wid = keccak256("wd-1");
        bool ok = bridge.proveWithdrawal(1, mmrIndex, mmrLeaf, mmrSiblings, mmrIsRight, mmrPeakIndex, mmrOtherPeaks, wid);
        assertTrue(ok);
        assertTrue(bridge.withdrawn(wid));
    }

    function test_Cheat_EarlyFinalizeReverts() public {
        bridge.submitCheckpoint(1, height1, cpMmrSize1, ledgerHash1, cpRoot1, nextRoot1, _proofData1());
        vm.warp(block.timestamp + 6 hours - 1);
        vm.expectRevert("window open");
        bridge.finalizeCheckpoint(1);
    }

    function test_Cheat_WithdrawBeforeFinalizeReverts() public {
        bridge.submitCheckpoint(1, height1, cpMmrSize1, ledgerHash1, cpRoot1, nextRoot1, _proofData1());
        vm.expectRevert("not finalized");
        bridge.proveWithdrawal(1, mmrIndex, mmrLeaf, mmrSiblings, mmrIsRight, mmrPeakIndex, mmrOtherPeaks, keccak256("early"));
    }

    function test_Cheat_ReplayWithdrawalReverts() public {
        bridge.submitCheckpoint(1, height1, cpMmrSize1, ledgerHash1, cpRoot1, nextRoot1, _proofData1());
        vm.warp(block.timestamp + 6 hours);
        bridge.finalizeCheckpoint(1);
        bytes32 wid = keccak256("wd-replay");
        bridge.proveWithdrawal(1, mmrIndex, mmrLeaf, mmrSiblings, mmrIsRight, mmrPeakIndex, mmrOtherPeaks, wid);
        vm.expectRevert("replay");
        bridge.proveWithdrawal(1, mmrIndex, mmrLeaf, mmrSiblings, mmrIsRight, mmrPeakIndex, mmrOtherPeaks, wid);
    }

    function test_Cheat_TamperedMmrLeafSiblingIsRightPeakRevert() public {
        bridge.submitCheckpoint(1, height1, cpMmrSize1, ledgerHash1, cpRoot1, nextRoot1, _proofData1());
        vm.warp(block.timestamp + 6 hours);
        bridge.finalizeCheckpoint(1);

        // 1. Tampered leaf
        vm.expectRevert("bad mmr proof");
        bridge.proveWithdrawal(1, mmrIndex, bytes32(uint256(mmrLeaf) ^ 1), mmrSiblings, mmrIsRight, mmrPeakIndex, mmrOtherPeaks, keccak256("t1"));

        // 2. Tampered sibling
        bytes32[] memory badSib = new bytes32[](mmrSiblings.length);
        for (uint256 i = 0; i < mmrSiblings.length; i++) badSib[i] = mmrSiblings[i];
        badSib[0] = bytes32(uint256(badSib[0]) ^ 1);
        vm.expectRevert("bad mmr proof");
        bridge.proveWithdrawal(1, mmrIndex, mmrLeaf, badSib, mmrIsRight, mmrPeakIndex, mmrOtherPeaks, keccak256("t2"));

        // 3. Flipped isRight
        bytes memory badIr = bytes.concat(mmrIsRight);
        badIr[0] = badIr[0] == 0x01 ? bytes1(0x00) : bytes1(0x01);
        vm.expectRevert("bad mmr proof");
        bridge.proveWithdrawal(1, mmrIndex, mmrLeaf, mmrSiblings, badIr, mmrPeakIndex, mmrOtherPeaks, keccak256("t3"));

        // 4. Wrong leaf index
        vm.expectRevert("bad mmr proof");
        bridge.proveWithdrawal(1, mmrIndex + 1, mmrLeaf, mmrSiblings, mmrIsRight, mmrPeakIndex, mmrOtherPeaks, keccak256("t4"));
    }

    function test_Cheat_ForgedOrUnauthorizedCheckpointReverts() public {
        // 1. Forged session id (not accepted by StarkVerifierW2)
        bytes memory badSess = abi.encode(keccak256("fake-session"), hdrData1, com1, open1, uint256(0), true);
        vm.expectRevert("not accepted");
        bridge.submitCheckpoint(1, height1, mmrSize, ledgerHash1, mmrRoot, nextRoot1, badSess);

        // 2. Wrong ledgerHash against real session
        vm.expectRevert("checkpoint digest");
        bridge.submitCheckpoint(1, height1, mmrSize, bytes32(uint256(ledgerHash1) ^ 1), mmrRoot, nextRoot1, _proofData1());

        // 3. Tampered opening preimage
        bytes32[3] memory badOpen = [bytes32(uint256(open1[0]) ^ 1), open1[1], open1[2]];
        bytes memory badOpenData = abi.encode(session1, hdrData1, com1, badOpen, uint256(0), true);
        vm.expectRevert("v5 opening");
        bridge.submitCheckpoint(1, height1, mmrSize, ledgerHash1, mmrRoot, nextRoot1, badOpenData);

        // 4. Wrong committee (bridge expects different genesis committee)
        CheckpointBridge wrongComBridge = new CheckpointBridge(
            ICheckpointVerifier(address(adapter)), mmr, 6 hours, 0, 1,
            keccak256("g"), fraudPrevRoot, keccak256("wrong-committee"),
            0
        );
        vm.expectRevert("committee");
        wrongComBridge.submitCheckpoint(1, height1, cpMmrSize1, ledgerHash1, cpRoot1, nextRoot1, _proofData1());

        // 5. Session replay across epochs reverts
        bridge.submitCheckpoint(1, height1, cpMmrSize1, ledgerHash1, cpRoot1, nextRoot1, _proofData1());
        vm.warp(block.timestamp + 6 hours);
        bridge.finalizeCheckpoint(1);
        vm.expectRevert("replay");
        bridge.submitCheckpoint(2, height1 + 1, cpMmrSize1 + 1, ledgerHash1, cpRoot1, nextRoot1, _proofData1());
    }

    function test_Challenge2_InvalidMmr_RealCryptographicFraudFreezesAndBlocks() public {
        // A rewritten root cannot ride an honest checkpoint signature any more (digest binds the root).
        vm.expectRevert("checkpoint digest");
        bridge.submitCheckpoint(1, height1, 24, ledgerHash1, fraudBadRoot, nextRoot1, _proofData1());

        // Bad pending checkpoint placed through the adapter seam (committee that signed a bad root).
        ControlledVerifier cv = new ControlledVerifier();
        bridge = new CheckpointBridge(
            ICheckpointVerifier(address(cv)), mmr, 6 hours, 0, 16,
            keccak256("genesis-hash"), fraudPrevRoot, root0,
            0
        );
        bytes memory pSub = abi.encode("bad-root");
        cv.setSubmit(keccak256(pSub), true);
        bridge.submitCheckpoint(1, height1, 24, ledgerHash1, fraudBadRoot, nextRoot1, pSub);

        // Bogus fraud challenge (same hashes) must revert
        vm.expectRevert("hashes match");
        bridge.challengeInvalidMmr(1, 3, fraudPrevOp, fraudPrevOp);

        // Bogus fraud challenge (tampered prev proof) must revert
        CheckpointBridge.MmrOpening memory badPrev = fraudPrevOp;
        badPrev.ledgerHash = keccak256("fake-prev");
        vm.expectRevert("bad prev proof");
        bridge.challengeInvalidMmr(1, 3, badPrev, fraudBadOp);

        // REAL zero-trust cryptographic MMR history-rewrite fraud proof freezes epoch 1!
        bridge.challengeInvalidMmr(1, 3, fraudPrevOp, fraudBadOp);

        CheckpointBridge.Checkpoint memory c = bridge.checkpoint(1);
        assertTrue(c.frozen);
        assertFalse(c.finalized);

        // Frozen checkpoint cannot be finalized even after 6 hours
        vm.warp(block.timestamp + 6 hours);
        vm.expectRevert("state");
        bridge.finalizeCheckpoint(1);

        // Frozen checkpoint blocks withdrawals
        vm.expectRevert("not finalized");
        bridge.proveWithdrawal(1, 3, fraudBadOp.ledgerHash, fraudBadOp.siblings, fraudBadOp.isRight, fraudBadOp.peakIndex, fraudBadOp.otherPeaks, keccak256("w-frozen"));

        // Frozen bridge blocks submitting next epoch
        vm.expectRevert("frozen");
        bridge.submitCheckpoint(2, height1 + 1, 25, ledgerHash1, fraudBadRoot, nextRoot1, _proofData1());
    }

    function test_Challenge1_Equivocation_FreezesAndBlocks() public {
        ControlledVerifier cv = new ControlledVerifier();
        CheckpointBridge cb = new CheckpointBridge(
            ICheckpointVerifier(address(cv)), mmr, 6 hours, 100, 16,
            keccak256("g"), fraudPrevRoot, root0,
            0
        );
        bytes memory pSub = abi.encode("ep1");
        cv.setSubmit(keccak256(pSub), true);
        cb.submitCheckpoint(1, 200, 24, keccak256("hdr-A"), fraudBadRoot, nextRoot1, pSub);

        // Non-conflicting: the proven statement is the pending checkpoint's own digest
        bytes32 pendingDigest = cb.digestOf(cb.checkpoint(1));
        bytes memory pSame = abi.encode("same");
        cv.setEquiv(keccak256(pSame), true, 200, pendingDigest);
        vm.expectRevert("not conflicting");
        cb.challengeEquivocation(1, pSame);

        // Stale height (<= prev.height) reverts
        bytes memory pStale = abi.encode("stale");
        cv.setEquiv(keccak256(pStale), true, 100, keccak256("hdr-B"));
        vm.expectRevert("stale height");
        cb.challengeEquivocation(1, pStale);

        // A proof of the bare ledger hash keccak256("hdr-A") is NOT the digest, so it is a different statement;
        // the digest comparison is what decides "conflicting". A genuinely different digest freezes epoch 1.
        bytes memory pConflict = abi.encode("conflict");
        cv.setEquiv(keccak256(pConflict), true, 200, keccak256("hdr-B"));
        require(keccak256("hdr-B") != pendingDigest, "fixture");
        cb.challengeEquivocation(1, pConflict);

        assertTrue(cb.checkpoint(1).frozen);
        vm.warp(block.timestamp + 6 hours);
        vm.expectRevert("state");
        cb.finalizeCheckpoint(1);
    }

    function test_Cheat_ChallengesRevertAfterWindowCloses() public {
        ControlledVerifier cv = new ControlledVerifier();
        bridge = new CheckpointBridge(
            ICheckpointVerifier(address(cv)), mmr, 6 hours, 0, 16,
            keccak256("genesis-hash"), fraudPrevRoot, root0,
            0
        );
        bytes memory pSub = abi.encode("bad-root");
        cv.setSubmit(keccak256(pSub), true);
        bridge.submitCheckpoint(1, height1, 24, ledgerHash1, fraudBadRoot, nextRoot1, pSub);
        vm.warp(block.timestamp + 6 hours);
        vm.expectRevert("window closed");
        bridge.challengeInvalidMmr(1, 3, fraudPrevOp, fraudBadOp);
    }

    function test_RealStark_EquivocationAdapterRejectsWrongCommitteeAndAcceptsMatching() public {
        // Real StarkVerifierW2 proof for r5_a1 verifies under root0 via verifyEquivocation
        bytes memory eqData = abi.encode(session1, hdrData1, com1, uint256(0));
        (bool ok, uint64 h, bytes32 lh) = adapter.verifyEquivocation(root0, eqData);
        assertTrue(ok);
        assertEq(h, height1);
        assertEq(lh, vm.parseJsonBytes32(vm.readFile("proofs/e2e_summary.json"), ".checkpoints[0].digest"));

        // Wrong committee root reverts
        vm.expectRevert("committee");
        adapter.verifyEquivocation(keccak256("other-com"), eqData);
    }

    function test_RealStark_ChallengeEquivocation_DigestConflictFreezes() public {
        // Accept the epoch-1 checkpoint, whose proven statement hash is the checkpoint digest.
        bridge.submitCheckpoint(1, height1, cpMmrSize1, ledgerHash1, cpRoot1, nextRoot1, _proofData1());
        bytes32 pendingDigest = bridge.digestOf(bridge.checkpoint(1));
        assertEq(pendingDigest, vm.parseJsonBytes32(vm.readFile("proofs/e2e_summary.json"), ".checkpoints[0].digest"));

        // Same committee, same epoch, different checkpoint digest: a real second STARK proof.
        (StarkVerifierW2.Proof memory pc, ) = _load("proofs/e2e_epoch1_conflict.json");
        bytes memory hdrC = hdrData;
        bytes32[] memory comC = com;
        stark.stageInner(pc.pub, pc.innerFin, pc.rootTrace, pc.rootComp, innerOod, sigTerms);
        batcher.stageAndVerify(
            address(stark),
            abi.encodeCall(stark.stageHeaders, (hdrC, sigBlob, comC, pc.pub[12], pc.pub[7])),
            abi.encodeCall(stark.verifyTx, (pc))
        );
        bytes32 sessionC = stark.verify(pc);
        assertTrue(stark.accepted(sessionC), "conflicting STARK proof must be accepted");

        bytes32 conflictDigest = vm.parseJsonBytes32(vm.readFile("proofs/e2e_summary.json"), ".epoch1_conflict.digest");
        assertTrue(conflictDigest != pendingDigest, "conflict digest differs");
        (bool ok, uint64 hc, bytes32 proven) = adapter.verifyEquivocation(root0, abi.encode(sessionC, hdrC, comC, uint256(0)));
        assertTrue(ok);
        assertEq(hc, height1);
        assertEq(proven, conflictDigest);

        // Replaying the pending checkpoint's own proof is the same digest, so it is not equivocation.
        vm.expectRevert("not conflicting");
        bridge.challengeEquivocation(1, abi.encode(session1, hdrData1, com1, uint256(0)));

        // The conflicting digest, signed by the same epoch-1 checkpoint committee, freezes the checkpoint.
        bridge.challengeEquivocation(1, abi.encode(sessionC, hdrC, comC, uint256(0)));
        assertTrue(bridge.checkpoint(1).frozen);

        vm.warp(block.timestamp + 6 hours);
        vm.expectRevert("state");
        bridge.finalizeCheckpoint(1);
    }

    // ------------------------------------------------------------ pipelined checkpoints

    function test_Pipeline_SubmitMultiplePendingAndFinalizeInOrder() public {
        CommitteeAwareVerifier cav = new CommitteeAwareVerifier();
        bytes32 com0 = keccak256("com-0");
        bytes32 com1r = keccak256("com-1");
        bytes32 com2r = keccak256("com-2");
        bytes32 com3r = keccak256("com-3");

        CheckpointBridge cb = new CheckpointBridge(
            ICheckpointVerifier(address(cav)), mmr, 6 hours,
            1000, 10, keccak256("g"), keccak256("g-mmr"), com0, 1264
        );

        bytes memory p1 = abi.encode("ep-1265");
        bytes memory p2 = abi.encode("ep-1266");
        bytes memory p2WrongCom = abi.encode("ep-1266-wrong-com");
        bytes memory p3 = abi.encode("ep-1267");
        cav.allowSubmitFor(keccak256(p1), com0);
        cav.allowSubmitFor(keccak256(p2), com1r);
        cav.allowSubmitFor(keccak256(p2WrongCom), com0); // stale genesis committee
        cav.allowSubmitFor(keccak256(p3), com2r);

        // Submit epoch 1265 (signed by com0, rotates to com1r)
        cb.submitCheckpoint(1265, 2200, 1210, keccak256("h1"), keccak256("m1"), com1r, p1);
        assertEq(cb.pendingCount(), 1);
        assertEq(cb.nextFinalizableEpoch(), 1265);

        // Out-of-order epoch rejected
        vm.expectRevert("epoch order");
        cb.submitCheckpoint(1267, 4600, 3610, keccak256("h3"), keccak256("m3"), com3r, p3);

        // Duplicate epoch rejected
        vm.expectRevert("epoch exists");
        cb.submitCheckpoint(1265, 2200, 1210, keccak256("h1"), keccak256("m1"), com1r, p1);

        // Epoch 1266 signed by stale genesis committee (instead of pending epoch 1265's nextCommitteeRoot) rejected
        vm.expectRevert("proof failed");
        cb.submitCheckpoint(1266, 3400, 2410, keccak256("h2"), keccak256("m2"), com2r, p2WrongCom);

        // Pipeline epoch 1266 and 1267 while epoch 1265 is still pending!
        vm.warp(block.timestamp + 1 hours);
        cb.submitCheckpoint(1266, 3400, 2410, keccak256("h2"), keccak256("m2"), com2r, p2);
        vm.warp(block.timestamp + 1 hours);
        cb.submitCheckpoint(1267, 4600, 3610, keccak256("h3"), keccak256("m3"), com3r, p3);

        assertEq(cb.checkpointCount(), 4);
        assertEq(cb.pendingCount(), 3);
        assertEq(cb.latestFinalizedIndex(), 0);
        assertEq(cb.checkpointCommitteeRoot(), com0);

        // After 6h from epoch 1265 submission, 1265 is ready but 1266 is still inside its window
        vm.warp(block.timestamp + 4 hours);
        // Out-of-order finalize of 1266 reverts ("previous pending")
        vm.expectRevert("previous pending");
        cb.finalizeCheckpoint(1266);

        // finalizeReady finalizes only 1265 (1266 window still open)
        assertEq(cb.finalizeReady(0), 1);
        assertEq(cb.latestFinalizedIndex(), 1);
        assertEq(cb.checkpointCommitteeRoot(), com1r);
        assertEq(cb.pendingCount(), 2);
        assertEq(cb.nextFinalizableEpoch(), 1266);

        // Warp past 1266 and 1267 windows; finalizeReady finalizes both in order
        vm.warp(block.timestamp + 2 hours);
        assertEq(cb.finalizeReady(0), 2);
        assertEq(cb.latestFinalizedIndex(), 3);
        assertEq(cb.checkpointCommitteeRoot(), com3r);
        assertEq(cb.pendingCount(), 0);
        assertEq(cb.nextFinalizableEpoch(), 0);
        assertEq(cb.latestFinalized().epoch, 1267);
    }

    function test_Pipeline_EquivocationOnLaterPendingUsesPredecessorNextCommittee() public {
        CommitteeAwareVerifier cav = new CommitteeAwareVerifier();
        bytes32 com0 = keccak256("com-0");
        bytes32 com1r = keccak256("com-1");
        bytes32 com2r = keccak256("com-2");

        CheckpointBridge cb = new CheckpointBridge(
            ICheckpointVerifier(address(cav)), mmr, 6 hours,
            1000, 10, keccak256("g"), keccak256("g-mmr"), com0, 100
        );

        bytes memory p1 = abi.encode("ep-101");
        bytes memory p2 = abi.encode("ep-102");
        bytes memory p3 = abi.encode("ep-103");
        cav.allowSubmitFor(keccak256(p1), com0);
        cav.allowSubmitFor(keccak256(p2), com1r);
        cav.allowSubmitFor(keccak256(p3), com2r);

        cb.submitCheckpoint(101, 2200, 1210, keccak256("h1"), keccak256("m1"), com1r, p1);
        cb.submitCheckpoint(102, 3400, 2410, keccak256("h2"), keccak256("m2"), com2r, p2);

        // Equivocation proof signed by com0 (wrong committee for epoch 102) must fail
        bytes memory eqWrong = abi.encode("eq-102-com0");
        cav.allowEquivFor(keccak256(eqWrong), com0, 3400, keccak256("conflict-digest"));
        vm.expectRevert("conflict not proven");
        cb.challengeEquivocation(102, eqWrong);

        // Equivocation proof signed by com1r (epoch 101's nextCommitteeRoot) freezes epoch 102 & the bridge
        bytes memory eqRight = abi.encode("eq-102-com1");
        cav.allowEquivFor(keccak256(eqRight), com1r, 3400, keccak256("conflict-digest"));
        cb.challengeEquivocation(102, eqRight);

        assertTrue(cb.frozen());
        assertTrue(cb.checkpoint(2).frozen);

        // No further checkpoints can be submitted
        vm.expectRevert("frozen");
        cb.submitCheckpoint(103, 4600, 3610, keccak256("h3"), keccak256("m3"), keccak256("com-3"), p3);

        // After challenge window, bridge remains frozen and refuses finalization
        vm.warp(block.timestamp + 6 hours);
        vm.expectRevert("frozen");
        cb.finalizeReady(0);
    }

    function test_Pipeline_InvalidMmrOnEarlierPendingBlocksLaterFinalization() public {
        ControlledVerifier cv = new ControlledVerifier();
        CheckpointBridge cb = new CheckpointBridge(
            ICheckpointVerifier(address(cv)), mmr, 6 hours,
            0, 16, keccak256("genesis-hash"), fraudPrevRoot, root0, 0
        );

        bytes memory p1 = abi.encode("bad-ep1");
        bytes memory p2 = abi.encode("child-ep2");
        bytes memory p3 = abi.encode("child-ep3");
        cv.setSubmit(keccak256(p1), true);
        cv.setSubmit(keccak256(p2), true);
        cv.setSubmit(keccak256(p3), true);

        // Submit fraudulent epoch 1 and a pipelined epoch 2 on top of it
        cb.submitCheckpoint(1, 100, 24, keccak256("h1"), fraudBadRoot, nextRoot1, p1);
        cb.submitCheckpoint(2, 200, 32, keccak256("h2"), keccak256("m2"), keccak256("com-2"), p2);
        assertEq(cb.pendingCount(), 2);

        // Prove MMR rewrite fraud on epoch 1 while epoch 2 is already pipelined
        cb.challengeInvalidMmr(1, 3, fraudPrevOp, fraudBadOp);
        assertTrue(cb.frozen());
        assertTrue(cb.checkpoint(1).frozen);

        // Cannot submit epoch 3 even though checkpoint(2).frozen == false
        vm.expectRevert("frozen");
        cb.submitCheckpoint(3, 300, 40, keccak256("h3"), keccak256("m3"), keccak256("com-3"), p3);

        // After challenge window, neither epoch 1 nor epoch 2 can finalize
        vm.warp(block.timestamp + 6 hours);
        vm.expectRevert("state");
        cb.finalizeCheckpoint(1);
        vm.expectRevert("frozen");
        cb.finalizeCheckpoint(2);
        vm.expectRevert("frozen");
        cb.finalizeReady(0);
    }
}
