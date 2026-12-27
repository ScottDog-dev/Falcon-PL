// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;
import {Script} from "forge-std/Script.sol";
import {StarkVerifier} from "../src/StarkVerifier.sol";
import {StarkVerifierTest} from "../test/StarkVerifier.t.sol";
contract SendStark is Script, StarkVerifierTest {
    function run() external {
        (StarkVerifier.Proof memory p, uint256 lt, uint256 q, uint256 pw) = _load(vm.envString("STARK_PROOF"));
        vm.startBroadcast();
        StarkVerifier v = new StarkVerifier(lt, q, pw);
        v.verifyTx(p);
        vm.stopBroadcast();
    }
}
