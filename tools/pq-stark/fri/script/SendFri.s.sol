// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;
import {Script} from "forge-std/Script.sol";
import {FriVerifier} from "../src/FriVerifier.sol";
contract SendFri is Script {
    function run() external {
        string memory j = vm.readFile(vm.envOr("FRI_PROOF", string("proofs/p16.json")));
        bytes32[] memory roots = vm.parseJsonBytes32Array(j, ".roots");
        uint256[] memory fin = vm.parseJsonUintArray(j, ".finalCoeffs");
        uint64 nonce = uint64(vm.parseJsonUint(j, ".nonce"));
        uint256[] memory vals = vm.parseJsonUintArray(j, ".vals");
        bytes32[] memory path = vm.parseJsonBytes32Array(j, ".path");
        vm.startBroadcast();
        FriVerifier v = new FriVerifier(vm.parseJsonUint(j, ".logN0"), vm.parseJsonUint(j, ".nQueries"), vm.parseJsonUint(j, ".powBits"));
        v.verifyTx(roots, fin, nonce, vals, path);
        vm.stopBroadcast();
    }
}
