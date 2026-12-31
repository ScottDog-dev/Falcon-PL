// SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
// Copyright (c) 2025-2026 Scott Thomas Reynolds. All rights reserved. See LICENSE.
pragma solidity ^0.8.25;

import {Script, console} from "forge-std/Script.sol";
import {StarkVerifierW2} from "../src/StarkVerifierW2.sol";
import {StarkW2Batch} from "../src/StarkW2Batch.sol";
import {IStarkW2Headers} from "../src/FalconStarkBridge.sol";
import {ICheckpointVerifier} from "../src/ICheckpointVerifier.sol";
import {StarkW2CheckpointAdapter} from "../src/StarkW2CheckpointAdapter.sol";
import {MmrVerify} from "../src/MmrVerify.sol";
import {EthCheckpointBridge} from "../src/EthCheckpointBridge.sol";
import {FalconEthVault} from "../src/FalconEthVault.sol";

/// Ethereum Sepolia (chain 11155111) deploy for the daily PQ checkpoint bridge + vault.
/// Refuses to broadcast on mainnet (chainid == 1).
contract DeployEthSepolia is Script {
    function _deployPer(uint256[] memory co) internal returns (address a) {
        bytes memory code = abi.encodePacked(hex"61300180600c6000396000f300", co);
        assembly { a := create(0, add(code, 32), mload(code)) }
        require(a != address(0), "per deploy");
    }

    function run() external {
        require(block.chainid == 11155111 || block.chainid == 31337, "sepolia or anvil only");
        uint256 pk = vm.envUint("DEPLOYER_PRIVATE_KEY");
        address deployer = vm.addr(pk);
        console.log("deployer", deployer);
        console.log("chainid", block.chainid);

        string memory params = vm.envOr("VERIFIER_PARAMS", string("proofs/verifier_params.json"));
        string memory j = vm.readFile(params);
        uint256[] memory perCoA = vm.parseJsonUintArray(j, ".periodicA");
        uint256[] memory perCoB = vm.parseJsonUintArray(j, ".periodicB");
        uint256[] memory bindW = vm.parseJsonUintArray(j, ".bind");
        uint256[] memory bindC = vm.parseJsonUintArray(j, ".bindConst");
        bytes32 rootPre = vm.parseJsonBytes32(j, ".rootPre");
        uint256 logC = vm.parseJsonUint(j, ".logC");
        uint256[4] memory prm = [
            vm.parseJsonUint(j, ".logT"),
            vm.parseJsonUint(j, ".logBlowup"),
            vm.parseJsonUint(j, ".nQueries"),
            vm.parseJsonUint(j, ".powBits")
        ];

        uint32 network = uint32(vm.envOr("FALCON_NETWORK", uint256(2300)));
        uint256 window = vm.envOr("CHALLENGE_WINDOW", uint256(6 hours));
        bytes32 genesisCommittee = vm.envBytes32("GENESIS_COMMITTEE");
        bytes32 genesisHash = vm.envBytes32("GENESIS_HASH");
        bytes32 genesisMmr = vm.envBytes32("GENESIS_MMR");
        uint64 genesisEpoch = uint64(vm.envOr("FALCON_GENESIS_EPOCH", uint256(0)));
        uint64 genesisHeight = uint64(vm.envOr("GENESIS_HEIGHT", uint256(0)));
        uint64 genesisMmrSize = uint64(vm.envOr("GENESIS_MMR_SIZE", uint256(1)));
        address ethUsdc = vm.envAddress("ETH_USDC");

        vm.startBroadcast(pk);
        address perA = _deployPer(perCoA);
        address perB = _deployPer(perCoB);
        StarkVerifierW2 stark = new StarkVerifierW2(prm[0], prm[1], prm[2], prm[3], perA, perB, rootPre, logC, bindW, bindC);
        StarkW2Batch batcher = new StarkW2Batch();
        StarkW2CheckpointAdapter adapter = new StarkW2CheckpointAdapter(IStarkW2Headers(address(stark)), network);
        MmrVerify mmr = new MmrVerify();
        EthCheckpointBridge bridge = new EthCheckpointBridge(
            ICheckpointVerifier(address(adapter)),
            mmr,
            window,
            genesisHeight,
            genesisMmrSize,
            genesisHash,
            genesisMmr,
            genesisCommittee,
            genesisEpoch
        );
        FalconEthVault vault = new FalconEthVault(bridge, ethUsdc);
        vm.stopBroadcast();

        console.log("StarkVerifierW2", address(stark));
        console.log("StarkW2Batch", address(batcher));
        console.log("StarkW2CheckpointAdapter", address(adapter));
        console.log("MmrVerify", address(mmr));
        console.log("EthCheckpointBridge", address(bridge));
        console.log("FalconEthVault", address(vault));
        console.log("genesisEpoch", genesisEpoch);
        console.log("periodicA", perA);
        console.log("periodicB", perB);
    }
}
