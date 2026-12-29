// SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
pragma solidity ^0.8.25;

import {Script, console} from "forge-std/Script.sol";
import {StarkVerifierW2} from "../src/StarkVerifierW2.sol";
import {StarkW2Batch} from "../src/StarkW2Batch.sol";
import {StarkW2CheckpointAdapter} from "../src/StarkW2CheckpointAdapter.sol";
import {CheckpointBridge} from "../src/CheckpointBridge.sol";
import {LoaderW2} from "../test/LoaderW2.sol";

/// FM-37 live relayer phases, driven by relayer/falcon_base_relayer.py.
/// PHASE = register | epoch | finalize | finalize_ready.
/// Env: PROOF (proof JSON path under proofs/), ADAPTER, STARK, BATCH, BRIDGE,
/// KEYS (semicolon-separated Falcon public keys hex for register),
/// EPOCH, HEIGHT, MMR_SIZE, LEDGER_HASH, MMR_ROOT, NEXT_ROOT, INNER, SEAL_NEXT, CLAIM,
/// MAX_FINALIZE (optional cap for finalize_ready; default 32).
contract LiveRelayer is Script, LoaderW2 {
    function run() external {
        string memory phase = vm.envString("PHASE");
        if (keccak256(bytes(phase)) == keccak256("register")) return _register();
        if (keccak256(bytes(phase)) == keccak256("epoch")) return _epoch();
        if (keccak256(bytes(phase)) == keccak256("finalize")) return _finalize();
        if (keccak256(bytes(phase)) == keccak256("finalize_ready")) return _finalizeReady();
        revert("phase");
    }

    function _register() internal {
        StarkW2CheckpointAdapter adapter = StarkW2CheckpointAdapter(vm.envAddress("ADAPTER"));
        string memory keys = vm.envString("KEYS");
        if (bytes(keys).length == 0) return;
        string[] memory parts = vm.split(keys, ";");
        vm.startBroadcast();
        for (uint256 i = 0; i < parts.length; i++) {
            bytes memory pk = vm.parseBytes(parts[i]);
            if (adapter.leafOf(keccak256(pk)) == 0) adapter.registerKey(pk);
        }
        vm.stopBroadcast();
    }

    function _epoch() internal {
        (StarkVerifierW2.Proof memory p,) = _load(vm.envString("PROOF"));
        StarkVerifierW2 stark = StarkVerifierW2(vm.envAddress("STARK"));
        StarkW2Batch batcher = StarkW2Batch(vm.envAddress("BATCH"));
        CheckpointBridge bridge = CheckpointBridge(vm.envAddress("BRIDGE"));
        vm.startBroadcast();
        stark.stageInner(p.pub, p.innerFin, p.rootTrace, p.rootComp, innerOod, sigTerms);
        batcher.stageAndVerify(
            address(stark),
            abi.encodeCall(stark.stageHeaders, (hdrData, sigBlob, com, p.pub[12], p.pub[7])),
            abi.encodeCall(stark.verifyTx, (p))
        );
        bytes32 session = stark.verify(p);
        bytes memory proofData = abi.encode(
            session,
            hdrData,
            com,
            [vm.envBytes32("INNER"), vm.envBytes32("SEAL_NEXT"), vm.envBytes32("CLAIM")],
            uint256(0),
            true
        );
        bridge.submitCheckpoint(
            uint64(vm.envUint("EPOCH")),
            uint64(vm.envUint("HEIGHT")),
            uint64(vm.envUint("MMR_SIZE")),
            vm.envBytes32("LEDGER_HASH"),
            vm.envBytes32("MMR_ROOT"),
            vm.envBytes32("NEXT_ROOT"),
            proofData
        );
        vm.stopBroadcast();
    }

    function _finalize() internal {
        CheckpointBridge bridge = CheckpointBridge(vm.envAddress("BRIDGE"));
        vm.startBroadcast();
        bridge.finalizeCheckpoint(uint64(vm.envUint("EPOCH")));
        vm.stopBroadcast();
    }

    function _finalizeReady() internal {
        CheckpointBridge bridge = CheckpointBridge(vm.envAddress("BRIDGE"));
        uint256 maxFinalize = vm.envOr("MAX_FINALIZE", uint256(32));
        vm.startBroadcast();
        bridge.finalizeReady(maxFinalize);
        vm.stopBroadcast();
    }
}
