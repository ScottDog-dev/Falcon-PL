// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;
import {Script} from "forge-std/Script.sol";
import {StarkVerifierW} from "../src/StarkVerifierW.sol";
import {LoaderW} from "../test/StarkVerifierW.t.sol";
/// STARK_FILES = comma-separated proof files. One file: verifyTx (single tx). Several: submitChunk each (staged).
contract SendW is Script, LoaderW {
    function run() external {
        string[] memory fs = vm.split(vm.envString("STARK_FILES"), ",");
        StarkVerifierW.Proof[] memory ps = new StarkVerifierW.Proof[](fs.length);
        uint256[4] memory prm;
        for (uint256 i = 0; i < fs.length; i++) (ps[i], prm) = _load(fs[i]);
        vm.startBroadcast();
        StarkVerifierW v = new StarkVerifierW(prm[0], prm[1], prm[2], prm[3], _deployPer(perCoA), _deployPer(perCoB), rootPre);
        if (fs.length == 1) v.verifyTx(ps[0]);
        else for (uint256 i = 0; i < fs.length; i++) v.submitChunk(ps[i]);
        vm.stopBroadcast();
    }
}
