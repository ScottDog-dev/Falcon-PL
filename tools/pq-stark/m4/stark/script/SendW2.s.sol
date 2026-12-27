// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;
import {Script} from "forge-std/Script.sol";
import {StarkVerifierW2, StarkW2Sample} from "../src/StarkVerifierW2.sol";
import {FalconStarkBridge, IStarkW2Headers} from "../src/FalconStarkBridge.sol";
import {LoaderW2} from "../test/StarkVerifierW2.t.sol";
import {StarkW2Batch} from "../src/StarkW2Batch.sol";
/// Local anvil measurement only. STARK_FILES = comma-separated proof files. One file: verifyTx (single tx). Several: submitChunk each (staged).
/// SAMPLED_SET=<proof>.set.json (round 5 EXPERIMENTAL): stage with stageHeadersSampled (Merkle root over the set, sampled t = 4).
/// BRIDGE=true (one file, real pair): also deploys FalconStarkBridge (genesis = 353130 tip + 353131 committee root), registers the keys and submits.
contract SendW2 is Script, LoaderW2 {
    function run() external {
        string[] memory fs = vm.split(vm.envString("STARK_FILES"), ",");
        StarkVerifierW2.Proof[] memory ps = new StarkVerifierW2.Proof[](fs.length);
        uint256[4] memory prm;
        for (uint256 i = 0; i < fs.length; i++) (ps[i], prm) = _load(fs[i]);
        vm.startBroadcast();
        address pa = vm.envOr("PER_A", address(0)); address pb = vm.envOr("PER_B", address(0)); // reuse already deployed periodic tables
        StarkVerifierW2 v = new StarkVerifierW2(prm[0], prm[1], prm[2], prm[3], pa == address(0) ? _deployPer(perCoA) : pa, pb == address(0) ? _deployPer(perCoB) : pb, rootPre, logC, bindW, bindC);
        if (vm.envOr("BATCH", false)) {   // round 10: stageInner first, then stageHeaders + verifyTx in one transaction
            StarkW2Batch bt = new StarkW2Batch();
            v.stageInner(ps[0].pub, ps[0].innerFin, ps[0].rootTrace, ps[0].rootComp, innerOod, sigTerms);
            // FM-29 round 8: several chunk files = stageHeaders + submitChunk(c0) in one transaction, then submitChunk for the rest
            bt.stageAndVerify(address(v), abi.encodeCall(v.stageHeaders, (hdrData, sigBlob, com, ps[0].pub[12], ps[0].pub[7])),
                fs.length == 1 ? abi.encodeCall(v.verifyTx, (ps[0])) : abi.encodeCall(v.submitChunk, (ps[0])));
            for (uint256 i = 1; i < fs.length; i++) v.submitChunk(ps[i]);
            _bridge(v, ps[0]); vm.stopBroadcast(); return;
        }
        string memory ss = vm.envOr("SAMPLED_SET", string(""));
        if (bytes(ss).length == 0) v.stageHeaders(hdrData, sigBlob, com, ps[0].pub[12], ps[0].pub[7]);
        else _stageSampled(v, ss, ps[0].pub[12], ps[0].pub[7]);
        if (vm.envOr("TRY", false)) {   // round 9 (cheat proofs): send each step as its own transaction and keep going when one is rejected
            // an explicit gas limit makes forge send the call as a transaction even though it reverts (no gas estimation)
            (bool ok1,) = address(v).call{gas: 16_000_000}(abi.encodeCall(v.stageInner, (ps[0].pub, ps[0].innerFin, ps[0].rootTrace, ps[0].rootComp, innerOod, sigTerms))); ok1;
            (bool ok2,) = address(v).call{gas: 16_000_000}(abi.encodeCall(v.verifyTx, (ps[0]))); ok2;
            vm.stopBroadcast(); return;
        }
        v.stageInner(ps[0].pub, ps[0].innerFin, ps[0].rootTrace, ps[0].rootComp, innerOod, sigTerms);
        if (fs.length == 1) v.verifyTx(ps[0]);
        else for (uint256 i = 0; i < fs.length; i++) v.submitChunk(ps[i]);
        if (fs.length == 1) _bridge(v, ps[0]);
        vm.stopBroadcast();
    }
    function _bridge(StarkVerifierW2 v, StarkVerifierW2.Proof memory p0) internal {
        if (vm.envOr("BRIDGE", false)) {   // real pair only: openings + committee keys from proofs/real_bridge.json
            bytes32 session = v.verify(p0);
            string memory jb = vm.readFile(vm.envOr("BRIDGE_JSON", string("proofs/rb_6.json"))); bytes[] memory hs = vm.parseJsonBytesArray(jb, ".h");
            bytes memory h = hdrData; uint64 h0; bytes32 p0; assembly { h0 := shr(192, mload(add(h, 32))) p0 := mload(add(h, 40)) }
            FalconStarkBridge br = new FalconStarkBridge(IStarkW2Headers(address(v)), 2300, h0 - 1, p0, vm.parseJsonBytes32(jb, ".root0"));
            for (uint256 i = 0; i < hs.length; i++) br.registerKey(hs[i]);
            br.submitHeaders(session, hdrData, com, vm.parseJsonBytes32Array(jb, ".open"));
        }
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
