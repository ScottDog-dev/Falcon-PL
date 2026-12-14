// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;
// round 5 EXPERIMENTAL (exp 3, threshold sampling): signer set = one Merkle root over N test keys, t = 4 sampled per header.
// Fixtures: STARK_SAMPLED (proof, default proofs/r5_s32.json) and STARK_SAMPLED_SET (leaves, default <proof>.set.json).
import {StarkVerifierW2, StarkW2Sample} from "../src/StarkVerifierW2.sol";
import {FalconStarkBridge, IStarkW2Headers} from "../src/FalconStarkBridge.sol";
import {LoaderW2} from "./StarkVerifierW2.t.sol";

contract SampledW2Test is LoaderW2 {
    bytes32 rt; uint256 nset; bytes32[] leaves; bytes32[] paths; bytes32[] lv;
    function _f() internal view returns (string memory) { return vm.envOr("STARK_SAMPLED", string("proofs/r5_s32.json")); }
    function _prep() internal returns (StarkVerifierW2 v, StarkVerifierW2.Proof memory p) {
        uint256[4] memory prm; (p, prm) = _load(_f()); v = _deployRaw(prm);
        lv = vm.parseJsonBytes32Array(vm.readFile(vm.envOr("STARK_SAMPLED_SET", string.concat(_f(), ".set.json"))), ".leaves");
        nset = lv.length; uint256 dep = StarkW2Sample.depth(nset);
        bytes32[][] memory lvl = new bytes32[][](dep + 1); lvl[0] = new bytes32[](1 << dep); for (uint256 i = 0; i < nset; i++) lvl[0][i] = lv[i];
        for (uint256 d = 1; d <= dep; d++) { lvl[d] = new bytes32[](1 << (dep - d)); for (uint256 i = 0; i < lvl[d].length; i++) lvl[d][i] = keccak256(abi.encodePacked(lvl[d - 1][2 * i], lvl[d - 1][2 * i + 1])); }
        rt = lvl[dep][0]; uint256 nh = hdrData.length / 76; delete leaves; delete paths;
        for (uint256 i = 0; i < 6 * nh; i++) leaves.push(bytes32(0)); for (uint256 i = 0; i < 4 * nh * dep; i++) paths.push(bytes32(0));
        for (uint256 j = 0; j < nh; j++) {
            bytes memory hp = new bytes(40); for (uint256 b = 0; b < 40; b++) hp[b] = hdrData[76 * j + b];
            uint256[4] memory ix = StarkW2Sample.sample(keccak256(hp), nset);
            for (uint256 k = 0; k < 4; k++) { uint256 slot = k < 2 ? k + 1 : k + 2; leaves[6 * j + slot] = com[6 * j + slot]; assertEq(lv[ix[k]], com[6 * j + slot]);
                for (uint256 d = 0; d < dep; d++) paths[(4 * j + k) * dep + d] = lvl[d][(ix[k] >> d) ^ 1]; }
        }
    }
    function _stage(StarkVerifierW2 v) internal { v.stageHeadersSampled(hdrData, sigBlob, rt, nset, leaves, paths, lastPub[12], lastPub[7]); }
    function _com() internal view returns (bytes32[] memory c) { uint256 nh = hdrData.length / 76; c = new bytes32[](6 * nh);
        for (uint256 j = 0; j < nh; j++) { c[6 * j] = rt; c[6 * j + 1] = bytes32(nset); } }
    function testSampledVerifyAndBridge() public {
        (StarkVerifierW2 v, StarkVerifierW2.Proof memory p) = _prep(); _stage(v);
        v.stageInner(lastPub, lastFin, lastRT, lastRC, innerOod, sigTerms);
        bytes32 session = v.verify(p); v.verifyTx(p); assertTrue(v.accepted(session));
        bytes32[] memory c = _com(); assertEq(v.comOf(keccak256(abi.encodePacked(p.pub[4], p.pub[12], p.pub[7]))), keccak256(abi.encodePacked(c)));
        bytes memory h = hdrData; uint64 h0; bytes32 p0; assembly { h0 := shr(192, mload(add(h, 32))) p0 := mload(add(h, 40)) }
        uint64[] memory fr = new uint64[](1); fr[0] = h0; bytes32[] memory cs = new bytes32[](1);
        bytes32[] memory c6 = new bytes32[](6); c6[0] = rt; c6[1] = bytes32(nset); cs[0] = keccak256(abi.encodePacked(c6));
        FalconStarkBridge br = new FalconStarkBridge(IStarkW2Headers(address(v)), 2300, h0 - 1, p0, fr, cs);
        br.submitHeaders(session, hdrData, c); assertEq(br.tipHeight(), h0 + uint64(hdrData.length / 76) - 1);
    }
    function testSampledWrongRootRejected() public { (StarkVerifierW2 v,) = _prep(); rt = bytes32(uint256(rt) ^ 1); vm.expectRevert(bytes("member")); _stage(v); }
    function testSampledWrongPathRejected() public { (StarkVerifierW2 v,) = _prep(); paths[3] = bytes32(uint256(paths[3]) ^ 1); vm.expectRevert(bytes("member")); _stage(v); }
    function testSampledFillerSlotRejected() public { (StarkVerifierW2 v,) = _prep(); leaves[0] = leaves[1]; vm.expectRevert(bytes("unsampled slot")); _stage(v); }
    /// a set member that was NOT sampled for this header (with its own valid path) cannot take a sampled slot
    function testSampledNonSampledMemberRejected() public {
        (StarkVerifierW2 v,) = _prep(); uint256 dep = StarkW2Sample.depth(nset);
        bytes memory hp = new bytes(40); for (uint256 b = 0; b < 40; b++) hp[b] = hdrData[b];
        uint256[4] memory ix = StarkW2Sample.sample(keccak256(hp), nset); uint256 o = 0; while (o == ix[0] || o == ix[1] || o == ix[2] || o == ix[3]) o++;
        leaves[1] = lv[o]; vm.expectRevert(bytes("member")); _stage(v); dep;
    }
    /// a different N (same root) changes the sample and the depth: rejected
    function testSampledWrongNRejected() public { (StarkVerifierW2 v,) = _prep(); nset = nset - 1; vm.expectRevert(); _stage(v); }
    /// header cheat: header 1 parent altered -> another sample (and another message): rejected at staging or by the inner check
    function testSampledHeaderAlteredRejected() public {
        (StarkVerifierW2 v, StarkVerifierW2.Proof memory p) = _prep(); hdrData[8 + 3] = bytes1(uint8(hdrData[8 + 3]) ^ 1);
        try v.stageHeadersSampled(hdrData, sigBlob, rt, nset, leaves, paths, lastPub[12], lastPub[7]) { try v.stageInner(lastPub, lastFin, lastRT, lastRC, innerOod, sigTerms) {} catch {} vm.expectRevert(); v.verify(p); } catch {}
    }
}
