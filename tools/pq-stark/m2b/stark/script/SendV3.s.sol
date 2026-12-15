// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;
import {Script} from "forge-std/Script.sol";
import {StarkVerifierV3} from "../src/StarkVerifierV3.sol";
import {Loader} from "../test/StarkVerifierV3.t.sol";
/// STARK_FILES = comma-separated proof files. One file: verifyTx (single tx). Several: submitChunk each (staged).
contract SendV3 is Script, Loader {
    function run() external {
        string[] memory fs = vm.split(vm.envString("STARK_FILES"), ",");
        StarkVerifierV3.Proof[] memory ps = new StarkVerifierV3.Proof[](fs.length);
        uint256[4] memory prm;
        for (uint256 i = 0; i < fs.length; i++) (ps[i], prm) = _load(fs[i]);
        vm.startBroadcast();
        StarkVerifierV3 v = new StarkVerifierV3(prm[0], prm[1], prm[2], prm[3]);
        if (fs.length == 1) v.verifyTx(ps[0]);
        else for (uint256 i = 0; i < fs.length; i++) v.submitChunk(ps[i]);
        vm.stopBroadcast();
    }
}
