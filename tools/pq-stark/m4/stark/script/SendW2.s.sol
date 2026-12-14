// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;
import {Script} from "forge-std/Script.sol";
import {StarkVerifierW2, StarkW2Sample} from "../src/StarkVerifierW2.sol";
import {FalconStarkBridge, IStarkW2Headers} from "../src/FalconStarkBridge.sol";
import {LoaderW2} from "../test/StarkVerifierW2.t.sol";
/// Local anvil measurement only. STARK_FILES = comma-separated proof files. One file: verifyTx (single tx). Several: submitChunk each (staged).
/// SAMPLED_SET=<proof>.set.json (round 5 EXPERIMENTAL): stage with stageHeadersSampled (Merkle root over the set, sampled t = 4).
/// BRIDGE=true (one file): also deploys FalconStarkBridge with the proof's headers as genesis schedule and submits the headers.
contract SendW2 is Script, LoaderW2 {
    function run() external {
        string[] memory fs = vm.split(vm.envString("STARK_FILES"), ",");
        StarkVerifierW2.Proof[] memory ps = new StarkVerifierW2.Proof[](fs.length);
        uint256[4] memory prm;
        for (uint256 i = 0; i < fs.length; i++) (ps[i], prm) = _load(fs[i]);
        vm.startBroadcast();
        StarkVerifierW2 v = new StarkVerifierW2(prm[0], prm[1], prm[2], prm[3], _deployPer(perCoA), _deployPer(perCoB), rootPre, logC, bindW, bindC);
        string memory ss = vm.envOr("SAMPLED_SET", string(""));
        if (bytes(ss).length == 0) v.stageHeaders(hdrData, sigBlob, com, ps[0].pub[12], ps[0].pub[7]);
        else _stageSampled(v, ss, ps[0].pub[12], ps[0].pub[7]);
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
    /// local only: build the set tree and paths, zero the filler slots, then stage; com becomes [root, N, 0, 0, 0, 0] per header
    function _stageSampled(StarkVerifierW2 v, string memory ss, uint256 ch0, uint256 z) internal {
        bytes32[] memory lv = vm.parseJsonBytes32Array(vm.readFile(ss), ".leaves"); uint256 n = lv.length; uint256 dep = StarkW2Sample.depth(n);
        bytes32[][] memory lvl = new bytes32[][](dep + 1); lvl[0] = new bytes32[](1 << dep); for (uint256 i = 0; i < n; i++) lvl[0][i] = lv[i];
        for (uint256 d = 1; d <= dep; d++) { lvl[d] = new bytes32[](1 << (dep - d)); for (uint256 i = 0; i < lvl[d].length; i++) lvl[d][i] = keccak256(abi.encodePacked(lvl[d - 1][2 * i], lvl[d - 1][2 * i + 1])); }
        bytes32 rt = lvl[dep][0]; uint256 nh = hdrData.length / 76;
        bytes32[] memory leaves = new bytes32[](6 * nh); bytes32[] memory paths = new bytes32[](4 * nh * dep);
        for (uint256 j = 0; j < nh; j++) {
            bytes memory hp = new bytes(40); for (uint256 b = 0; b < 40; b++) hp[b] = hdrData[76 * j + b];
            uint256[4] memory ix = StarkW2Sample.sample(keccak256(hp), n);
            for (uint256 k = 0; k < 4; k++) { uint256 slot = k < 2 ? k + 1 : k + 2; leaves[6 * j + slot] = com[6 * j + slot];
                require(lv[ix[k]] == com[6 * j + slot], "fixture signer is not the sampled member");
                for (uint256 d = 0; d < dep; d++) paths[(4 * j + k) * dep + d] = lvl[d][(ix[k] >> d) ^ 1]; }
            for (uint256 i = 0; i < 6; i++) com[6 * j + i] = i == 0 ? rt : (i == 1 ? bytes32(n) : bytes32(0));
        }
        v.stageHeadersSampled(hdrData, sigBlob, rt, n, leaves, paths, ch0, z);
    }
}
