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
import {FalconBaseVault} from "../src/FalconBaseVault.sol";

/// Base Sepolia (chain 84532) deploy for the Stage 1 checkpoint bridge.
/// Reads DEPLOYER_PRIVATE_KEY from the environment. Never hardcode a key.
/// Default is simulation only. Broadcasting is refused unless ALLOW_BASE_SEPOLIA_BROADCAST=yes
/// AND the RPC chain id is 84532. This prep run must stay a dry run.
contract DeployBaseSepolia is Script {
    function _deployPer(uint256[] memory co) internal returns (address a) {
        bytes memory code = abi.encodePacked(hex"61300180600c6000396000f300", co);
        assembly { a := create(0, add(code, 32), mload(code)) }
        require(a != address(0), "per deploy");
    }

    function run() external {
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

        uint32 network = uint32(vm.envOr("FALCON_NETWORK_ID", uint256(9101)));
        uint256 window = vm.envOr("CHALLENGE_WINDOW", uint256(6 hours));
        bytes32 genesisCommittee = vm.envOr("GENESIS_COMMITTEE_ROOT", bytes32(0));
        require(genesisCommittee != bytes32(0), "set GENESIS_COMMITTEE_ROOT");
        bytes32 genesisHash = vm.envOr("GENESIS_LEDGER_HASH", keccak256("genesis-hash"));
        bytes32 genesisMmr = vm.envOr("GENESIS_MMR_ROOT", keccak256("genesis-mmr-root"));
        // Epoch stored in the genesis checkpoint (index 0). The first checkpoint the relayer
        // submits must be FALCON_GENESIS_EPOCH + 1. Live Falcon testnet epochs are height / 1200
        // (about 1256), so set this to the epoch just before the first one to relay.
        uint64 genesisEpoch = uint64(vm.envOr("FALCON_GENESIS_EPOCH", uint256(0)));
        uint64 genesisHeight = uint64(vm.envOr("GENESIS_HEIGHT", uint256(0)));
        uint64 genesisMmrSize = uint64(vm.envOr("GENESIS_MMR_SIZE", uint256(1)));

        vm.startBroadcast(pk);
        address perA = _deployPer(perCoA);
        address perB = _deployPer(perCoB);
        StarkVerifierW2 stark = new StarkVerifierW2(prm[0], prm[1], prm[2], prm[3], perA, perB, rootPre, logC, bindW, bindC);
        StarkW2Batch batcher = new StarkW2Batch();
        StarkW2CheckpointAdapter adapter = new StarkW2CheckpointAdapter(IStarkW2Headers(address(stark)), network);
        MmrVerify mmr = new MmrVerify();
        CheckpointBridge bridge = new CheckpointBridge(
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
        // Optional token vault (ETH + USDC peg-in, checkpoint-proven peg-out). Deployed only when
        // BASE_USDC names the USDC token on the target chain, so existing checkpoint-only deploys are unchanged.
        address baseUsdc = vm.envOr("BASE_USDC", address(0));
        FalconBaseVault vault;
        if (baseUsdc != address(0)) {
            vault = new FalconBaseVault(bridge, baseUsdc);
        }
        vm.stopBroadcast();

        console.log("StarkVerifierW2", address(stark));
        console.log("StarkW2Batch", address(batcher));
        console.log("StarkW2CheckpointAdapter", address(adapter));
        console.log("MmrVerify", address(mmr));
        console.log("CheckpointBridge", address(bridge));
        console.log("genesisEpoch", genesisEpoch);
        if (baseUsdc != address(0)) console.log("FalconBaseVault", address(vault));
        console.log("periodicA", perA);
        console.log("periodicB", perB);
    }
}
