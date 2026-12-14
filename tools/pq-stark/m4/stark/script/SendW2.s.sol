// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;
import {Script} from "forge-std/Script.sol";
import {StarkVerifierW2} from "../src/StarkVerifierW2.sol";
import {FalconStarkBridge, IStarkW2Headers} from "../src/FalconStarkBridge.sol";
import {LoaderW2} from "../test/StarkVerifierW2.t.sol";
/// Local anvil measurement only. STARK_FILES = comma-separated proof files. One file: verifyTx (single tx). Several: submitChunk each (staged).
/// BRIDGE=true (one file): also deploys FalconStarkBridge with the proof's headers as genesis schedule and submits the headers.
contract SendW2 is Script, LoaderW2 {
    function run() external {
        string[] memory fs = vm.split(vm.envString("STARK_FILES"), ",");
        StarkVerifierW2.Proof[] memory ps = new StarkVerifierW2.Proof[](fs.length);
        uint256[4] memory prm;
        for (uint256 i = 0; i < fs.length; i++) (ps[i], prm) = _load(fs[i]);
        vm.startBroadcast();
        StarkVerifierW2 v = new StarkVerifierW2(prm[0], prm[1], prm[2], prm[3], _deployPer(perCoA), _deployPer(perCoB), rootPre, logC, bindW, bindC);
        v.stageHeaders(hdrData, sigBlob, com, ps[0].pub[12], ps[0].pub[7]);
        v.stageInner(ps[0].pub, ps[0].innerFin, ps[0].rootTrace, ps[0].rootComp, innerOod, sigTerms);
        if (fs.length == 1) v.verifyTx(ps[0]);
        else for (uint256 i = 0; i < fs.length; i++) v.submitChunk(ps[i]);
        if (fs.length == 1 && vm.envOr("BRIDGE", false)) {
            bytes32 session = v.verify(ps[0]);
            uint256 n = hdrData.length / 76; bytes memory h = hdrData;
            uint64 h0; bytes32 p0; assembly { h0 := shr(192, mload(add(h, 32))) p0 := mload(add(h, 40)) }
            uint64[] memory fr = new uint64[](n); bytes32[] memory cs = new bytes32[](n); uint256 k = 0;
            for (uint256 j = 0; j < n; j++) {
                bytes32[] memory c6 = new bytes32[](6); for (uint256 i = 0; i < 6; i++) c6[i] = com[6 * j + i];
                bytes32 c = keccak256(abi.encodePacked(c6));
                if (k == 0 || cs[k - 1] != c) { fr[k] = h0 + uint64(j); cs[k] = c; k++; }
            }
            assembly { mstore(fr, k) mstore(cs, k) }
            FalconStarkBridge br = new FalconStarkBridge(IStarkW2Headers(address(v)), 2300, h0 - 1, p0, fr, cs);
            br.submitHeaders(session, hdrData, com);
        }
        vm.stopBroadcast();
    }
}
