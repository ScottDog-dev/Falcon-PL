// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;
import {console} from "forge-std/Test.sol";
import {StarkVerifierW2} from "../src/StarkVerifierW2.sol";
import {StarkW2Batch} from "../src/StarkW2Batch.sol";
import {LoaderW2} from "./StarkVerifierW2.t.sol";

/// Round 10: stageInner first, then stageHeaders + verifyTx in one transaction through StarkW2Batch.
/// The verifier's checks are unchanged; these tests show the new order accepts the honest N=6 proof and rejects the same cheats.
contract BatchW2Test is LoaderW2 {
    StarkW2Batch internal batch;
    function setUp() public { batch = new StarkW2Batch(); }
    function _f() internal view returns (string memory) { return vm.envOr("STARK_PROOF", string("proofs/r8_n6.json")); }
    function _calls(StarkVerifierW2.Proof memory p, bytes memory hdrs) internal view returns (bytes memory a, bytes memory b) {
        a = abi.encodeCall(StarkVerifierW2.stageHeaders, (hdrs, sigBlob, com, lastPub[12], lastPub[7]));
        b = abi.encodeCall(StarkVerifierW2.verifyTx, (p));
    }

    function testInnerFirstBatchAccepts() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p; (p, prm) = _load(_f()); StarkVerifierW2 v = _deployRaw(prm);
        v.stageInner(lastPub, lastFin, lastRT, lastRC, innerOod, sigTerms);
        (bytes memory a, bytes memory b) = _calls(p, hdrData);
        uint256 g = gasleft(); batch.stageAndVerify(address(v), a, b); console.log("stageHeaders+verifyTx batch gas (in-EVM)", g - gasleft());
        bytes32 s = v.verify(p);
        assertTrue(v.accepted(s));
        assertEq(v.keyOf(s), keccak256(abi.encodePacked(p.pub[4], p.pub[12], p.pub[7])));
        assertEq(v.headersOf(v.keyOf(s)), keccak256(hdrData));
    }
    /// the old order (headers, inner, verify) still works with the same contract
    function testOldOrderStillAccepts() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p; (p, prm) = _load(_f()); StarkVerifierW2 v = _deploy(prm);
        v.verifyTx(p); assertTrue(v.accepted(v.verify(p)));
    }
    function testInnerFirstWithoutHeadersRejected() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p; (p, prm) = _load(_f()); StarkVerifierW2 v = _deployRaw(prm);
        v.stageInner(lastPub, lastFin, lastRT, lastRC, innerOod, sigTerms);
        vm.expectRevert(bytes("inner")); v.verify(p);
    }
    /// inner staged with signature terms that differ from what stageHeaders computes: never counts
    function testInnerFirstWrongTermsRejected() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p; (p, prm) = _load(_f()); StarkVerifierW2 v = _deployRaw(prm);
        uint256[] memory t2 = new uint256[](sigTerms.length); for (uint256 i = 0; i < t2.length; i++) t2[i] = sigTerms[i];
        t2[t2.length - 3] = addmod(t2[t2.length - 3], 1, PP);
        try v.stageInner(lastPub, lastFin, lastRT, lastRC, innerOod, t2) {} catch {}
        (bytes memory a, bytes memory b) = _calls(p, hdrData);
        vm.expectRevert(bytes("inner")); batch.stageAndVerify(address(v), a, b);
    }
    /// honest inner first, then each header altered in turn in the batch: rejected
    function testInnerFirstAlteredHeadersRejected() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p; (p, prm) = _load(_f());
        uint256 nh = hdrData.length / 76;
        for (uint256 j = 0; j < nh; j++) {
            StarkVerifierW2 v = _deployRaw(prm);
            v.stageInner(lastPub, lastFin, lastRT, lastRC, innerOod, sigTerms);
            bytes memory h = hdrData; bytes memory h2 = new bytes(h.length); for (uint256 i = 0; i < h.length; i++) h2[i] = h[i];
            h2[76 * j + 20] = bytes1(uint8(h2[76 * j + 20]) ^ 1);
            (bytes memory a, bytes memory b) = _calls(p, h2);
            vm.expectRevert(); batch.stageAndVerify(address(v), a, b);
        }
    }
    /// a stageInner result filed for honest terms cannot be reused for a different proof transcript
    function testInnerFirstOtherTranscriptRejected() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p; (p, prm) = _load(_f()); StarkVerifierW2 v = _deployRaw(prm);
        v.stageInner(lastPub, lastFin, lastRT, lastRC, innerOod, sigTerms);
        p.rootComp = bytes32(uint256(p.rootComp) ^ 1);
        (bytes memory a, bytes memory b) = _calls(p, hdrData);
        vm.expectRevert(bytes("inner")); batch.stageAndVerify(address(v), a, b);
    }
    function testBatchSelectorGuard() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p; (p, prm) = _load(_f()); StarkVerifierW2 v = _deployRaw(prm);
        (bytes memory a, bytes memory b) = _calls(p, hdrData);
        vm.expectRevert(bytes("sel")); batch.stageAndVerify(address(v), b, a);
    }
    /// the 14 full-size N=6 cheat proofs (round 9) in the new order: every one rejected
    function testInnerFirstCheatProofsRejected() public {
        for (uint256 k = 1; k <= 14; k++) {
            string memory f = string.concat("proofs/n6_c", vm.toString(k), ".json");
            uint256[4] memory prm; StarkVerifierW2.Proof memory p; (p, prm) = _load(f); StarkVerifierW2 v = _deployRaw(prm);
            try v.stageInner(lastPub, lastFin, lastRT, lastRC, innerOod, sigTerms) {} catch {}
            (bytes memory a, bytes memory b) = _calls(p, hdrData);
            vm.expectRevert(); batch.stageAndVerify(address(v), a, b);
        }
    }

    // ---- FM-29 round 8: two-transaction path (stageHeaders + submitChunk(c0) through the router, then submitChunk(c1)) ----
    function _c0() internal view returns (string memory) { return vm.envOr("STARK_CHUNK0", string("proofs/n6_k.c0.json")); }
    function _c1() internal view returns (string memory) { return vm.envOr("STARK_CHUNK1", string("proofs/n6_k.c1.json")); }
    function testChunkedBatchAccepts() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p0; StarkVerifierW2.Proof memory p1;
        (p1, prm) = _load(_c1()); (p0, prm) = _load(_c0()); StarkVerifierW2 v = _deployRaw(prm);
        v.stageInner(lastPub, lastFin, lastRT, lastRC, innerOod, sigTerms);
        bytes memory a = abi.encodeCall(StarkVerifierW2.stageHeaders, (hdrData, sigBlob, com, lastPub[12], lastPub[7]));
        bytes memory b = abi.encodeCall(StarkVerifierW2.submitChunk, (p0));
        uint256 g = gasleft(); batch.stageAndVerify(address(v), a, b); console.log("tx1 stageHeaders+submitChunk(c0) gas (in-EVM)", g - gasleft());
        bytes32 s = v.verify(p0);
        assertFalse(v.accepted(s));
        g = gasleft(); v.submitChunk(p1); console.log("tx2 submitChunk(c1) gas (in-EVM)", g - gasleft());
        assertTrue(v.accepted(s));
        assertEq(v.keyOf(s), keccak256(abi.encodePacked(p0.pub[4], p0.pub[12], p0.pub[7])));
        assertEq(v.headersOf(v.keyOf(s)), keccak256(hdrData));
    }
    /// the same chunk sent twice never completes the session
    function testChunkedSameChunkTwiceNotAccepted() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p0; (p0, prm) = _load(_c0()); StarkVerifierW2 v = _deployRaw(prm);
        v.stageInner(lastPub, lastFin, lastRT, lastRC, innerOod, sigTerms);
        batch.stageAndVerify(address(v), abi.encodeCall(StarkVerifierW2.stageHeaders, (hdrData, sigBlob, com, lastPub[12], lastPub[7])), abi.encodeCall(StarkVerifierW2.submitChunk, (p0)));
        v.submitChunk(p0);
        assertFalse(v.accepted(v.verify(p0)));
    }
    /// second chunk before any headers are staged: rejected "inner"
    function testChunkedSecondChunkWithoutHeadersRejected() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p1; (p1, prm) = _load(_c1()); StarkVerifierW2 v = _deployRaw(prm);
        v.stageInner(lastPub, lastFin, lastRT, lastRC, innerOod, sigTerms);
        vm.expectRevert(bytes("inner")); v.submitChunk(p1);
    }
    /// tampered second chunk after an honest first transaction: rejected, session stays unaccepted
    function testChunkedTamperedSecondChunkRejected() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p0; StarkVerifierW2.Proof memory p1;
        (p1, prm) = _load(_c1()); (p0, prm) = _load(_c0()); StarkVerifierW2 v = _deployRaw(prm);
        v.stageInner(lastPub, lastFin, lastRT, lastRC, innerOod, sigTerms);
        batch.stageAndVerify(address(v), abi.encodeCall(StarkVerifierW2.stageHeaders, (hdrData, sigBlob, com, lastPub[12], lastPub[7])), abi.encodeCall(StarkVerifierW2.submitChunk, (p0)));
        p1.friVals[0] ^= 1;
        vm.expectRevert(); v.submitChunk(p1);
        assertFalse(v.accepted(v.verify(p0)));
    }
    /// router still refuses any other second call (e.g. stageInner)
    function testChunkedRouterSelectorGuard() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p0; (p0, prm) = _load(_c0()); StarkVerifierW2 v = _deployRaw(prm);
        bytes memory a = abi.encodeCall(StarkVerifierW2.stageHeaders, (hdrData, sigBlob, com, lastPub[12], lastPub[7]));
        bytes memory c = abi.encodeCall(StarkVerifierW2.stageInner, (lastPub, lastFin, lastRT, lastRC, innerOod, sigTerms));
        vm.expectRevert(bytes("sel")); batch.stageAndVerify(address(v), a, c);
    }
    /// the 14 full-size N=6 cheat proofs sent through the router as submitChunk (full range): every one rejected
    function testChunkedCheatProofsRejected() public {
        for (uint256 k = 1; k <= 14; k++) {
            string memory f = string.concat("proofs/n6_c", vm.toString(k), ".json");
            uint256[4] memory prm; StarkVerifierW2.Proof memory p; (p, prm) = _load(f); StarkVerifierW2 v = _deployRaw(prm);
            try v.stageInner(lastPub, lastFin, lastRT, lastRC, innerOod, sigTerms) {} catch {}
            bytes memory a = abi.encodeCall(StarkVerifierW2.stageHeaders, (hdrData, sigBlob, com, lastPub[12], lastPub[7]));
            vm.expectRevert(); batch.stageAndVerify(address(v), a, abi.encodeCall(StarkVerifierW2.submitChunk, (p)));
        }
    }
}
