// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Script, console} from "forge-std/Script.sol";
import {StarkVerifierW2} from "../src/StarkVerifierW2.sol";
import {StarkW2Batch} from "../src/StarkW2Batch.sol";
import {IStarkW2Headers} from "../src/FalconStarkBridge.sol";
import {ICheckpointVerifier} from "../src/ICheckpointVerifier.sol";
import {StarkW2CheckpointAdapter} from "../src/StarkW2CheckpointAdapter.sol";
import {MmrVerify} from "../src/MmrVerify.sol";
import {CheckpointBridge} from "../src/CheckpointBridge.sol";
import {LoaderW2} from "../test/LoaderW2.sol";

contract MeasureBaseStage1 is Script, LoaderW2 {
    struct MmrFix {
        uint64 size;
        uint64 index;
        bytes32 leaf;
        bytes32[] sib;
        bytes ir;
        uint8 pi;
        bytes32[] op;
        bytes32 root;
    }

    function _loadMmr(string memory path, string memory prefix) internal view returns (MmrFix memory f) {
        string memory j = vm.readFile(path);
        f.size = uint64(vm.parseJsonUint(j, string.concat(prefix, ".size")));
        f.index = uint64(vm.parseJsonUint(j, string.concat(prefix, ".index")));
        f.leaf = vm.parseJsonBytes32(j, string.concat(prefix, ".leaf"));
        f.sib = vm.parseJsonBytes32Array(j, string.concat(prefix, ".siblings"));
        f.ir = vm.parseJsonBytes(j, string.concat(prefix, ".isRight"));
        f.pi = uint8(vm.parseJsonUint(j, string.concat(prefix, ".peakIndex")));
        f.op = vm.parseJsonBytes32Array(j, string.concat(prefix, ".otherPeaks"));
        f.root = vm.parseJsonBytes32(j, string.concat(prefix, ".root"));
    }

    function _parseHdr0(bytes memory h) internal pure returns (uint64 ht, bytes32 lh) {
        assembly ("memory-safe") {
            ht := shr(192, mload(add(h, 32)))
            lh := mload(add(h, 72))
        }
    }

    function run() external {
        (StarkVerifierW2.Proof memory p1, uint256[4] memory prm) = _load("proofs/r5_a1.json");
        string memory jb = vm.readFile("proofs/rb_2.json");
        bytes[] memory hs = vm.parseJsonBytesArray(jb, ".h");
        bytes32[] memory opens = vm.parseJsonBytes32Array(jb, ".open");
        bytes32 root0 = vm.parseJsonBytes32(jb, ".root0");
        (uint64 height1, bytes32 ledgerHash1) = _parseHdr0(hdrData);

        MmrFix memory wd = _loadMmr("proofs/mmr_proofs.json", "$[3]");
        MmrFix memory fPrev = _loadMmr("proofs/mmr_fraud.json", ".prev");
        MmrFix memory fBad = _loadMmr("proofs/mmr_fraud.json", ".bad");

        vm.startBroadcast();

        // --- Deployments ---
        address perA = _deployPer(perCoA);
        address perB = _deployPer(perCoB);
        StarkVerifierW2 stark = new StarkVerifierW2(prm[0], prm[1], prm[2], prm[3], perA, perB, rootPre, logC, bindW, bindC);
        StarkW2Batch batcher = new StarkW2Batch();
        StarkW2CheckpointAdapter adapter = new StarkW2CheckpointAdapter(IStarkW2Headers(address(stark)), 2300);
        MmrVerify mmr = new MmrVerify();
        CheckpointBridge bridge = new CheckpointBridge(
            ICheckpointVerifier(address(adapter)),
            mmr,
            0, // 0 window in local measurement script so finalize + withdraw run in one broadcast
            height1 - 1000,
            16,
            keccak256("genesis-hash"),
            fPrev.root,
            root0,
            0
        );

        for (uint256 i = 0; i < 6; i++) {
            adapter.registerKey(hs[i]);
        }

        // --- Daily Stage 1 update (REAL N=1 Falcon-512 STARK proof) ---
        stark.stageInner(p1.pub, p1.innerFin, p1.rootTrace, p1.rootComp, innerOod, sigTerms);
        batcher.stageAndVerify(
            address(stark),
            abi.encodeCall(stark.stageHeaders, (hdrData, sigBlob, com, p1.pub[12], p1.pub[7])),
            abi.encodeCall(stark.verifyTx, (p1))
        );
        bytes32 session1 = stark.verify(p1);
        bytes memory proofData1 = abi.encode(session1, hdrData, com, [opens[0], opens[1], opens[2]], uint256(0), false);

        bridge.submitCheckpoint(1, height1, wd.size, ledgerHash1, wd.root, opens[1], proofData1);
        bridge.finalizeCheckpoint(1);

        // --- Historical withdrawal (1.41M-block MMR proof) ---
        _doWithdraw(bridge, wd);

        // --- Challenge 2 (challengeInvalidMmr) with real Rust-generated history-rewrite proofs ---
        _measureFraud(stark, mmr, hs, root0, height1, ledgerHash1, opens[1], proofData1, fPrev, fBad);

        vm.stopBroadcast();
        console.log("Measured Base Stage 1 on local Anvil OK");
    }

    function _doWithdraw(CheckpointBridge bridge, MmrFix memory wd) internal {
        bridge.proveWithdrawal(1, wd.index, wd.leaf, wd.sib, wd.ir, wd.pi, wd.op, keccak256("wd-anvil-1"));
    }

    function _measureFraud(
        StarkVerifierW2 stark,
        MmrVerify mmr,
        bytes[] memory hs,
        bytes32 root0,
        uint64 height1,
        bytes32 ledgerHash1,
        bytes32 nextRoot,
        bytes memory proofData1,
        MmrFix memory fPrev,
        MmrFix memory fBad
    ) internal {
        StarkW2CheckpointAdapter adapter2 = new StarkW2CheckpointAdapter(IStarkW2Headers(address(stark)), 2300);
        for (uint256 i = 0; i < 6; i++) adapter2.registerKey(hs[i]);
        CheckpointBridge bridgeFraud = new CheckpointBridge(
            ICheckpointVerifier(address(adapter2)),
            mmr,
            6 hours,
            height1 - 1000,
            16,
            keccak256("genesis-hash"),
            fPrev.root,
            root0,
            0
        );
        bridgeFraud.submitCheckpoint(1, height1, 24, ledgerHash1, fBad.root, nextRoot, proofData1);
        bridgeFraud.challengeInvalidMmr(
            1,
            3,
            CheckpointBridge.MmrOpening(fPrev.leaf, fPrev.sib, fPrev.ir, fPrev.pi, fPrev.op),
            CheckpointBridge.MmrOpening(fBad.leaf, fBad.sib, fBad.ir, fBad.pi, fBad.op)
        );
    }
}
