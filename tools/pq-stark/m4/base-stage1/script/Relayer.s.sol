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

/// Local Anvil relayer for Stage 1 (FM-36). PHASE selects one broadcast step:
///  deploy | reg1 | epoch1 | fin1 | reg2 | epoch2 | fin2 | withdraw
/// Addresses are passed in via env (written by relayer.sh from previous broadcasts).
contract Relayer is Script, LoaderW2 {
    struct Cp {
        uint64 epoch;
        uint64 height;
        uint64 mmrSize;
        bytes32 ledgerHash;
        bytes32 mmrRoot;
        bytes32 nextRoot;
        bytes32 committeeRoot;
        bytes32 inner;
        bytes32 sealNext;
        bytes32 claim;
    }

    function _cp(uint256 e) internal view returns (Cp memory c) {
        string memory j = vm.readFile("proofs/e2e_summary.json");
        string memory b = string.concat(".checkpoints[", vm.toString(e - 1), "]");
        c.epoch = uint64(vm.parseJsonUint(j, string.concat(b, ".epoch")));
        c.height = uint64(vm.parseJsonUint(j, string.concat(b, ".height")));
        c.mmrSize = uint64(vm.parseJsonUint(j, string.concat(b, ".mmr_size")));
        c.ledgerHash = vm.parseJsonBytes32(j, string.concat(b, ".ledger_hash"));
        c.mmrRoot = vm.parseJsonBytes32(j, string.concat(b, ".header_mmr_root"));
        c.nextRoot = vm.parseJsonBytes32(j, string.concat(b, ".next_committee_root"));
        c.committeeRoot = vm.parseJsonBytes32(j, string.concat(b, ".committee_root"));
        c.inner = vm.parseJsonBytes32(j, string.concat(b, ".opens.inner_hash"));
        c.sealNext = vm.parseJsonBytes32(j, string.concat(b, ".opens.next_committee_root"));
        c.claim = vm.parseJsonBytes32(j, string.concat(b, ".opens.claim_root"));
    }

    function _keys(uint256 e) internal view returns (bytes[] memory) {
        string memory j = vm.readFile("proofs/e2e_summary.json");
        string[] memory ids = vm.parseJsonStringArray(j, string.concat(".checkpoints[", vm.toString(e - 1), "].committee"));
        bytes[] memory out = new bytes[](ids.length);
        for (uint256 i = 0; i < ids.length; i++) {
            out[i] = vm.parseJsonBytes(j, string.concat("$.keys.", ids[i]));
        }
        return out;
    }

    function run() external {
        string memory phase = vm.envString("PHASE");
        if (keccak256(bytes(phase)) == keccak256("deploy")) return _deploy();
        if (keccak256(bytes(phase)) == keccak256("reg1")) return _register(1);
        if (keccak256(bytes(phase)) == keccak256("reg2")) return _register(2);
        if (keccak256(bytes(phase)) == keccak256("epoch1")) return _epoch(1);
        if (keccak256(bytes(phase)) == keccak256("epoch2")) return _epoch(2);
        if (keccak256(bytes(phase)) == keccak256("fin1")) return _finalize(1);
        if (keccak256(bytes(phase)) == keccak256("fin2")) return _finalize(2);
        if (keccak256(bytes(phase)) == keccak256("withdraw")) return _withdraw();
        revert("phase");
    }

    function _deploy() internal {
        (, uint256[4] memory prm) = _load("proofs/e2e_epoch1.json");
        Cp memory g = _cp(1);
        vm.startBroadcast();
        StarkVerifierW2 stark = new StarkVerifierW2(prm[0], prm[1], prm[2], prm[3], _deployPer(perCoA), _deployPer(perCoB), rootPre, logC, bindW, bindC);
        new StarkW2Batch();
        StarkW2CheckpointAdapter adapter = new StarkW2CheckpointAdapter(IStarkW2Headers(address(stark)), uint32(vm.envUint("NETWORK")));
        MmrVerify mmr = new MmrVerify();
        // genesis checkpoint: epoch 0, before the first v5 checkpoint; its committee is the epoch-1 signing committee
        new CheckpointBridge(
            ICheckpointVerifier(address(adapter)), mmr, 6 hours,
            0, 1, keccak256("genesis-hash"), keccak256("genesis-mmr-root"), g.committeeRoot,
            0
        );
        vm.stopBroadcast();
    }

    /// Register only keys not yet registered (already-registered keys are reused, no tx sent).
    function _register(uint256 e) internal {
        StarkW2CheckpointAdapter adapter = StarkW2CheckpointAdapter(vm.envAddress("ADAPTER"));
        bytes[] memory ks = _keys(e);
        vm.startBroadcast();
        for (uint256 i = 0; i < ks.length; i++) {
            if (adapter.leafOf(keccak256(ks[i])) == 0) adapter.registerKey(ks[i]);
        }
        vm.stopBroadcast();
    }

    function _epoch(uint256 e) internal {
        (StarkVerifierW2.Proof memory p, ) = _load(e == 1 ? "proofs/e2e_epoch1.json" : "proofs/e2e_epoch2.json");
        StarkVerifierW2 stark = StarkVerifierW2(vm.envAddress("STARK"));
        StarkW2Batch batcher = StarkW2Batch(vm.envAddress("BATCH"));
        CheckpointBridge bridge = CheckpointBridge(vm.envAddress("BRIDGE"));
        Cp memory c = _cp(e);
        vm.startBroadcast();
        stark.stageInner(p.pub, p.innerFin, p.rootTrace, p.rootComp, innerOod, sigTerms);
        batcher.stageAndVerify(
            address(stark),
            abi.encodeCall(stark.stageHeaders, (hdrData, sigBlob, com, p.pub[12], p.pub[7])),
            abi.encodeCall(stark.verifyTx, (p))
        );
        bytes32 session = stark.verify(p);
        bytes memory proofData = abi.encode(session, hdrData, com, [c.inner, c.sealNext, c.claim], uint256(0), true);
        bridge.submitCheckpoint(c.epoch, c.height, c.mmrSize, c.ledgerHash, c.mmrRoot, c.nextRoot, proofData);
        vm.stopBroadcast();
    }

    function _finalize(uint256 e) internal {
        CheckpointBridge bridge = CheckpointBridge(vm.envAddress("BRIDGE"));
        vm.startBroadcast();
        bridge.finalizeCheckpoint(uint64(e));
        vm.stopBroadcast();
    }

    function _withdraw() internal {
        CheckpointBridge bridge = CheckpointBridge(vm.envAddress("BRIDGE"));
        string memory j = vm.readFile("proofs/e2e_summary.json");
        string memory b = ".checkpoints[1].withdrawal";
        vm.startBroadcast();
        bridge.proveWithdrawal(
            2,
            uint64(vm.parseJsonUint(j, string.concat(b, ".index"))),
            vm.parseJsonBytes32(j, string.concat(b, ".leaf")),
            vm.parseJsonBytes32Array(j, string.concat(b, ".siblings")),
            vm.parseJsonBytes(j, string.concat(b, ".isRight")),
            uint8(vm.parseJsonUint(j, string.concat(b, ".peakIndex"))),
            vm.parseJsonBytes32Array(j, string.concat(b, ".otherPeaks")),
            keccak256("fm36-withdrawal-h2")
        );
        vm.stopBroadcast();
    }
}
