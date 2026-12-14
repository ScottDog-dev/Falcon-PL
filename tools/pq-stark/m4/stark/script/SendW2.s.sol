// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;
import {Script} from "forge-std/Script.sol";
import {StarkVerifierW2} from "../src/StarkVerifierW2.sol";
import {LoaderW2} from "../test/StarkVerifierW2.t.sol";
/// STARK_FILES = comma-separated proof files. One file: verifyTx (single tx). Several: submitChunk each (staged).
contract SendW2 is Script, LoaderW2 {
    function run() external {
        string[] memory fs = vm.split(vm.envString("STARK_FILES"), ",");
        StarkVerifierW2.Proof[] memory ps = new StarkVerifierW2.Proof[](fs.length);
        uint256[4] memory prm;
        for (uint256 i = 0; i < fs.length; i++) (ps[i], prm) = _load(fs[i]);
        vm.startBroadcast();
        StarkVerifierW2 v = new StarkVerifierW2(prm[0], prm[1], prm[2], prm[3], _deployPer(perCoA), _deployPer(perCoB), rootPre, logC, bindW, bindC, com);
        v.stageHeaders(hdrData, sigBlob, ps[0].pub[12], ps[0].pub[7]);
        v.stageInner(ps[0].pub, ps[0].innerFin, ps[0].rootTrace, ps[0].rootComp, innerOod, sigTerms);
        if (fs.length == 1) v.verifyTx(ps[0]);
        else for (uint256 i = 0; i < fs.length; i++) v.submitChunk(ps[i]);
        vm.stopBroadcast();
    }
}
