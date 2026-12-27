// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;
import {Test, console} from "forge-std/Test.sol";
import {StarkVerifierP} from "../src/StarkVerifierP.sol";

contract Loader is Test {
    uint256[] internal perCo;
    address internal perAddr;
    function _deployPer(uint256[] memory co) internal returns (address a) {
        bytes memory code = abi.encodePacked(hex"61500180600c6000396000f300", co);
        assembly { a := create(0, add(code, 32), mload(code)) }
        require(a != address(0), "per deploy");
    }
    function _load(string memory f) internal returns (StarkVerifierP.Proof memory p, uint256[4] memory prm) {
        string memory j = vm.readFile(f);
        uint256[] memory pub = vm.parseJsonUintArray(j, ".pub");
        uint256[] memory ood = vm.parseJsonUintArray(j, ".ood");
        for (uint256 i = 0; i < 3; i++) p.pub[i] = pub[i];
        for (uint256 i = 0; i < 10; i++) p.ood[i] = ood[i];
        perCo = vm.parseJsonUintArray(j, ".periodic");
        p.rootTrace = vm.parseJsonBytes32(j, ".rootTrace");
        p.rootComp = vm.parseJsonBytes32(j, ".rootComp");
        p.friRoots = vm.parseJsonBytes32Array(j, ".friRoots");
        p.finalCoeffs = vm.parseJsonUintArray(j, ".finalCoeffs");
        p.nonce = uint64(vm.parseJsonUint(j, ".nonce"));
        p.k0 = vm.parseJsonUint(j, ".k0"); p.k1 = vm.parseJsonUint(j, ".k1");
        p.traceVals = vm.parseJsonUintArray(j, ".traceVals");
        p.traceNodes = vm.parseJsonBytes32Array(j, ".traceNodes");
        p.compVals = vm.parseJsonUintArray(j, ".compVals");
        p.compNodes = vm.parseJsonBytes32Array(j, ".compNodes");
        p.friVals = vm.parseJsonUintArray(j, ".friVals");
        p.friNodes = vm.parseJsonBytes32Array(j, ".friNodes");
        prm = [vm.parseJsonUint(j, ".logT"), vm.parseJsonUint(j, ".logBlowup"), vm.parseJsonUint(j, ".nQueries"), vm.parseJsonUint(j, ".powBits")];
    }
    function _deploy(uint256[4] memory prm) internal returns (StarkVerifierP) { if (perAddr == address(0)) perAddr = _deployPer(perCo);
        return new StarkVerifierP(prm[0], prm[1], prm[2], prm[3], perAddr); }
}

contract StarkVerifierPTest is Loader {
    function _f() internal view returns (string memory) { return vm.envOr("STARK_PROOF", string("proofs/p10.json")); }
    function _s() internal returns (StarkVerifierP v, StarkVerifierP.Proof memory p) { uint256[4] memory prm; (p, prm) = _load(_f()); v = _deploy(prm); }

    function testHonestProofVerifies() public {
        (StarkVerifierP v, StarkVerifierP.Proof memory p) = _s();
        uint256 g = gasleft(); v.verify(p); console.log("verify gas (in-EVM)", g - gasleft());
    }
    function testWrongPublicOutputRejected() public {
        (StarkVerifierP v, StarkVerifierP.Proof memory p) = _s();
        p.pub[2] = addmod(p.pub[2], 1, 0x800000000000011000000000000000000000000000000000000000000000001);
        vm.expectRevert(); v.verify(p);
    }
    function testTamperedOodRejected() public {
        (StarkVerifierP v, StarkVerifierP.Proof memory p) = _s(); p.ood[0] ^= 1;
        vm.expectRevert(bytes("ood")); v.verify(p);
    }
    function testTamperedTraceValueRejected() public {
        (StarkVerifierP v, StarkVerifierP.Proof memory p) = _s(); p.traceVals[5] ^= 1;
        vm.expectRevert(bytes("merkle trace")); v.verify(p);
    }
    function testTamperedTraceNodeRejected() public {
        (StarkVerifierP v, StarkVerifierP.Proof memory p) = _s(); p.traceNodes[3] = bytes32(uint256(p.traceNodes[3]) ^ 1);
        vm.expectRevert(bytes("merkle trace")); v.verify(p);
    }
    function testTamperedCompValueRejected() public {
        (StarkVerifierP v, StarkVerifierP.Proof memory p) = _s(); p.compVals[3] ^= 1;
        vm.expectRevert(bytes("merkle comp")); v.verify(p);
    }
    function testTamperedFriValueRejected() public {
        (StarkVerifierP v, StarkVerifierP.Proof memory p) = _s(); p.friVals[2] ^= 1;
        vm.expectRevert(); v.verify(p);
    }
    function testTamperedFriNodeRejected() public {
        (StarkVerifierP v, StarkVerifierP.Proof memory p) = _s(); p.friNodes[1] = bytes32(uint256(p.friNodes[1]) ^ 1);
        vm.expectRevert(bytes("merkle fri")); v.verify(p);
    }
    function testBadNonceRejected() public {
        (StarkVerifierP v, StarkVerifierP.Proof memory p) = _s(); p.nonce += 1;
        vm.expectRevert(); v.verify(p);
    }
    function testPartialRangeNotAcceptedAsFull() public {
        (StarkVerifierP v, StarkVerifierP.Proof memory p) = _s(); p.k1 = p.k1 - 1;
        vm.expectRevert(); v.verifyTx(p);
    }
    function testInvalidTraceRejected() public {
        uint256[4] memory prm; StarkVerifierP.Proof memory p;
        (p, prm) = _load(vm.envOr("STARK_CHEAT", string("proofs/p10c.json"))); StarkVerifierP v = _deploy(prm);
        vm.expectRevert(); v.verify(p);
    }
    /// Staged submit: two chunk transactions complete the session; one chunk alone does not.
    function testStagedChunksAccept() public {
        uint256[4] memory prm; StarkVerifierP.Proof memory p0; StarkVerifierP.Proof memory p1;
        (p0, prm) = _load(vm.envOr("STARK_CHUNK0", string("proofs/p10k.c0.json")));
        (p1, prm) = _load(vm.envOr("STARK_CHUNK1", string("proofs/p10k.c1.json")));
        StarkVerifierP v = _deploy(prm);
        bytes32 h = v.verify(p0);
        v.submitChunk(p0);
        assertFalse(v.accepted(h));
        v.submitChunk(p1);
        assertTrue(v.accepted(h));
    }
    function testStagedTamperedChunkRejected() public {
        uint256[4] memory prm; StarkVerifierP.Proof memory p1;
        (p1, prm) = _load(vm.envOr("STARK_CHUNK1", string("proofs/p10k.c1.json")));
        StarkVerifierP v = _deploy(prm);
        p1.friVals[0] ^= 1;
        vm.expectRevert(); v.submitChunk(p1);
    }
}

contract StarkVerifierPPeriodicTest is Loader {
    function testWrongPeriodicDataRejected() public {
        StarkVerifierP.Proof memory p; uint256[4] memory prm;
        (p, prm) = _load("proofs/p10.json");
        perCo[5] = addmod(perCo[5], 1, 0x800000000000011000000000000000000000000000000000000000000000001);
        address bad = _deployPer(perCo);
        StarkVerifierP v = new StarkVerifierP(prm[0], prm[1], prm[2], prm[3], bad);
        vm.expectRevert(bytes("ood")); v.verify(p);
    }
}
