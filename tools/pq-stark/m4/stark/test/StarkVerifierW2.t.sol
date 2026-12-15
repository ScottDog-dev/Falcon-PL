// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;
import {Test, console} from "forge-std/Test.sol";
import {StarkVerifierW2} from "../src/StarkVerifierW2.sol";

contract LoaderW2 is Test {
    uint256 internal constant PP = 0x800000000000011000000000000000000000000000000000000000000000001;
    uint256[] internal perCoA;
    uint256[] internal perCoB;
    bytes32 internal rootPre;
    uint256 internal logC;
    uint256[] internal bindW;
    uint256[] internal bindC;
    bytes internal sigData;
    bytes internal hdrData;
    bytes internal sigBlob;
    bytes32[] internal com; // 6 committee key hashes per header
    uint256[] internal sigTerms;
    uint256[15] internal lastPub;
    uint256[] internal innerOod;
    uint256[] internal lastFin;
    bytes32 internal lastRT;
    bytes32 internal lastRC;
    function _deployPer(uint256[] memory co) internal returns (address a) {
        bytes memory code = abi.encodePacked(hex"61300180600c6000396000f300", co);
        assembly { a := create(0, add(code, 32), mload(code)) }
        require(a != address(0), "per deploy");
    }
    function _load(string memory f) internal returns (StarkVerifierW2.Proof memory p, uint256[4] memory prm) {
        string memory j = vm.readFile(f);
        uint256[] memory pub = vm.parseJsonUintArray(j, ".pub");
        uint256[] memory ood = vm.parseJsonUintArray(j, ".ood");
        for (uint256 i = 0; i < 15; i++) { p.pub[i] = pub[i]; lastPub[i] = pub[i]; }
        sigData = vm.parseJsonBytes(j, ".sigData"); sigTerms = vm.parseJsonUintArray(j, ".sigTerms");
        hdrData = vm.parseJsonBytes(j, ".hdrData"); sigBlob = vm.parseJsonBytes(j, ".sigBlob");
        { bytes32[] memory cm = vm.parseJsonBytes32Array(j, ".committee"); uint256 nh = hdrData.length / 76; delete com;
          for (uint256 i = 0; i < 6 * nh; i++) com.push(cm.length == 6 * nh ? cm[i] : cm[i % 6]); } // older fixtures list one committee for all headers
        for (uint256 i = 0; i < 69; i++) p.ood[i] = ood[i];
        perCoA = vm.parseJsonUintArray(j, ".periodicA");
        perCoB = vm.parseJsonUintArray(j, ".periodicB");
        rootPre = vm.parseJsonBytes32(j, ".rootPre");
        logC = vm.parseJsonUint(j, ".logC");
        bindW = vm.parseJsonUintArray(j, ".bind");
        bindC = vm.parseJsonUintArray(j, ".bindConst");
        p.rootTrace = vm.parseJsonBytes32(j, ".rootTrace");
        p.rootComp = vm.parseJsonBytes32(j, ".rootComp");
        p.friRoots = vm.parseJsonBytes32Array(j, ".friRoots");
        p.finalCoeffs = vm.parseJsonUintArray(j, ".finalCoeffs");
        p.nonce = uint64(vm.parseJsonUint(j, ".nonce"));
        p.k0 = vm.parseJsonUint(j, ".k0"); p.k1 = vm.parseJsonUint(j, ".k1");
        p.traceVals = vm.parseJsonUintArray(j, ".traceVals");
        p.traceNodes = vm.parseJsonBytes32Array(j, ".traceNodes");
        p.preVals = vm.parseJsonUintArray(j, ".preVals");
        p.preNodes = vm.parseJsonBytes32Array(j, ".preNodes");
        p.compVals = vm.parseJsonUintArray(j, ".compVals");
        p.compNodes = vm.parseJsonBytes32Array(j, ".compNodes");
        p.friVals = vm.parseJsonUintArray(j, ".friVals");
        p.friNodes = vm.parseJsonBytes32Array(j, ".friNodes");
        p.innerFin = vm.parseJsonUintArray(j, ".innerFin");
        innerOod = vm.parseJsonUintArray(j, ".innerOod"); lastFin = p.innerFin; lastRT = p.rootTrace; lastRC = p.rootComp;
        prm = [vm.parseJsonUint(j, ".logT"), vm.parseJsonUint(j, ".logBlowup"), vm.parseJsonUint(j, ".nQueries"), vm.parseJsonUint(j, ".powBits")];
    }
    function _deployRaw(uint256[4] memory prm) internal returns (StarkVerifierW2) {
        return new StarkVerifierW2(prm[0], prm[1], prm[2], prm[3], _deployPer(perCoA), _deployPer(perCoB), rootPre, logC, bindW, bindC);
    }
    /// deploy + the staged signature transaction (slice 13)
    function _deploy(uint256[4] memory prm) internal returns (StarkVerifierW2 v) {
        v = _deployRaw(prm); v.stageHeaders(hdrData, sigBlob, com, lastPub[12], lastPub[7]);
        try v.stageInner(lastPub, lastFin, lastRT, lastRC, innerOod, sigTerms) {} catch {} // a cheat proof may fail the inner check here; verify then reverts "inner"
    }
}

contract StarkVerifierW2Test is LoaderW2 {
    function _f() internal view returns (string memory) { return vm.envOr("STARK_PROOF", string("proofs/r8_n6.json")); }
    function _s() internal returns (StarkVerifierW2 v, StarkVerifierW2.Proof memory p) { uint256[4] memory prm; (p, prm) = _load(_f()); v = _deploy(prm); }

    function testHonestProofVerifies() public {
        (StarkVerifierW2 v, StarkVerifierW2.Proof memory p) = _s();
        uint256 g = gasleft(); v.verify(p); console.log("verify gas (in-EVM)", g - gasleft());
    }
    function testWrongPublicRootRejected() public {
        (StarkVerifierW2 v, StarkVerifierW2.Proof memory p) = _s(); p.pub[1] = addmod(p.pub[1], 1, PP);
        vm.expectRevert(); v.verify(p);
    }
    function testSwappedPublicRootsRejected() public {
        (StarkVerifierW2 v, StarkVerifierW2.Proof memory p) = _s(); (p.pub[0], p.pub[2]) = (p.pub[2], p.pub[0]);
        vm.expectRevert(); v.verify(p);
    }
    function testWrongSetupRootRejected() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p; (p, prm) = _load(_f());
        StarkVerifierW2 v = new StarkVerifierW2(prm[0], prm[1], prm[2], prm[3], _deployPer(perCoA), _deployPer(perCoB), bytes32(uint256(rootPre) ^ 1), logC, bindW, bindC);
        vm.expectRevert(); v.verify(p);
    }
    function testTamperedOodRejected() public {
        (StarkVerifierW2 v, StarkVerifierW2.Proof memory p) = _s(); p.ood[0] ^= 1;
        vm.expectRevert(bytes("ood")); v.verify(p);
    }
    function testTamperedSetupOodRejected() public {
        (StarkVerifierW2 v, StarkVerifierW2.Proof memory p) = _s(); p.ood[18] ^= 1; // sv at z (slice 8 layout)
        vm.expectRevert(bytes("ood")); v.verify(p);
    }
    function testTamperedTraceValueRejected() public {
        (StarkVerifierW2 v, StarkVerifierW2.Proof memory p) = _s(); p.traceVals[5] ^= 1;
        vm.expectRevert(bytes("merkle trace")); v.verify(p);
    }
    function testTamperedTraceNodeRejected() public {
        (StarkVerifierW2 v, StarkVerifierW2.Proof memory p) = _s(); p.traceNodes[3] = bytes32(uint256(p.traceNodes[3]) ^ 1);
        vm.expectRevert(bytes("merkle trace")); v.verify(p);
    }
    function testTamperedSetupValueRejected() public {
        (StarkVerifierW2 v, StarkVerifierW2.Proof memory p) = _s(); p.preVals[7] ^= 1;
        vm.expectRevert(bytes("merkle pre")); v.verify(p);
    }
    function testTamperedSetupNodeRejected() public {
        (StarkVerifierW2 v, StarkVerifierW2.Proof memory p) = _s(); p.preNodes[2] = bytes32(uint256(p.preNodes[2]) ^ 1);
        vm.expectRevert(bytes("merkle pre")); v.verify(p);
    }
    function testTamperedCompValueRejected() public {
        (StarkVerifierW2 v, StarkVerifierW2.Proof memory p) = _s(); p.compVals[3] ^= 1;
        vm.expectRevert(bytes("merkle comp")); v.verify(p);
    }
    function testTamperedFriValueRejected() public {
        (StarkVerifierW2 v, StarkVerifierW2.Proof memory p) = _s(); p.friVals[2] ^= 1;
        vm.expectRevert(); v.verify(p);
    }
    function testTamperedFriNodeRejected() public {
        (StarkVerifierW2 v, StarkVerifierW2.Proof memory p) = _s(); p.friNodes[1] = bytes32(uint256(p.friNodes[1]) ^ 1);
        vm.expectRevert(bytes("merkle fri")); v.verify(p);
    }
    function testBadNonceRejected() public {
        (StarkVerifierW2 v, StarkVerifierW2.Proof memory p) = _s(); p.nonce += 1;
        vm.expectRevert(); v.verify(p);
    }
    function testPartialRangeNotAcceptedAsFull() public {
        (StarkVerifierW2 v, StarkVerifierW2.Proof memory p) = _s(); p.k1 = p.k1 - 1;
        vm.expectRevert(); v.verifyTx(p);
    }
    /// prover wired a wrong opened leaf value (chain no longer reaches the public root): must be rejected
    function testInvalidWiringRejected() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p;
        (p, prm) = _load(vm.envOr("STARK_CHEAT", string("proofs/n6_c1.json"))); StarkVerifierW2 v = _deploy(prm);
        vm.expectRevert(); v.verify(p);
    }
    function testStagedChunksAccept() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p0; StarkVerifierW2.Proof memory p1;
        (p0, prm) = _load(vm.envOr("STARK_CHUNK0", string("proofs/n6_k.c0.json")));
        (p1, prm) = _load(vm.envOr("STARK_CHUNK1", string("proofs/n6_k.c1.json")));
        StarkVerifierW2 v = _deploy(prm);
        bytes32 h = v.verify(p0);
        v.submitChunk(p0);
        assertFalse(v.accepted(h));
        v.submitChunk(p1);
        assertTrue(v.accepted(h));
    }
    function testStagedTamperedChunkRejected() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p1;
        (p1, prm) = _load(vm.envOr("STARK_CHUNK1", string("proofs/n6_k.c1.json")));
        StarkVerifierW2 v = _deploy(prm);
        p1.preVals[0] ^= 1;
        vm.expectRevert(); v.submitChunk(p1);
    }
    function testWrongPeriodicDataRejected() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p; (p, prm) = _load(_f());
        perCoB[300] = addmod(perCoB[300], 1, PP);
        StarkVerifierW2 v = _deploy(prm);
        vm.expectRevert(bytes("ood")); v.verify(p);
    }
    function testWrongTranscriptEndRejected() public {
        (StarkVerifierW2 v, StarkVerifierW2.Proof memory p) = _s(); p.pub[3] = addmod(p.pub[3], 1, PP);
        vm.expectRevert(); v.verify(p);
    }
    function testWrongTranscriptSeedRejected() public {
        (StarkVerifierW2 v, StarkVerifierW2.Proof memory p) = _s(); p.pub[4] = addmod(p.pub[4], 1, PP);
        vm.expectRevert(); v.verify(p);
    }
    function testWrongIndexWidthRejected() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p; (p, prm) = _load(_f());
        StarkVerifierW2 v = new StarkVerifierW2(prm[0], prm[1], prm[2], prm[3], _deployPer(perCoA), _deployPer(perCoB), rootPre, logC + 1, bindW, bindC);
        vm.expectRevert(); v.verify(p);
    }
    /// prover flipped one Merkle direction bit: the path no longer matches the index derived from the inner transcript
    function testWrongQueryIndexRejected() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p;
        (p, prm) = _load(vm.envOr("STARK_CHEAT2", string("proofs/n6_c2.json"))); StarkVerifierW2 v = _deploy(prm);
        vm.expectRevert(); v.verify(p);
    }
    /// prover changed one inner OOD value absorbed by the transcript: the chain no longer reaches HF
    function testWrongTranscriptInputRejected() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p;
        (p, prm) = _load(vm.envOr("STARK_CHEAT3", string("proofs/n6_c3.json"))); StarkVerifierW2 v = _deploy(prm);
        vm.expectRevert(); v.verify(p);
    }

    /// challenge slice: each in-circuit challenge public is bound to a fixed trace cell
    function _wrongPub(uint256 k) internal {
        (StarkVerifierW2 v, StarkVerifierW2.Proof memory p) = _s(); p.pub[k] = addmod(p.pub[k], 1, PP);
        vm.expectRevert(); v.verify(p);
    }
    function testWrongChallengeHR2Rejected() public { _wrongPub(5); }
    function testWrongChallengeHOODRejected() public { _wrongPub(6); }
    function testWrongChallengeZRejected() public { _wrongPub(7); }
    function testWrongChallengeGammaRejected() public { _wrongPub(8); }
    function testWrongChallengeBeta0Rejected() public { _wrongPub(9); }
    function testWrongBindingLayoutRejected() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p; (p, prm) = _load(_f());
        uint256[] memory bw = new uint256[](bindW.length);
        for (uint256 i = 0; i < bw.length; i++) bw[i] = bindW[i];
        bw[0] = bw[0] + (1 << 72);
        StarkVerifierW2 v = new StarkVerifierW2(prm[0], prm[1], prm[2], prm[3], _deployPer(perCoA), _deployPer(perCoB), rootPre, logC, bw, bindC);
        vm.expectRevert(); v.verify(p);
    }
    /// slice 13 (D1b): the verifier's signature terms equal the prover's pubs(sigs, ch0) and Z^512
    function testSigTermsMatchProver() public {
        (StarkVerifierW2 v, StarkVerifierW2.Proof memory p) = _s();
        bytes32 key = keccak256(abi.encodePacked(p.pub[4], p.pub[12], p.pub[7]));
        assertTrue(v.sigStaged(key)); assertEq(sigTerms.length, 3 * (sigData.length / 2056) + 2);
        assertEq(v.sigTH(key), keccak256(abi.encodePacked(sigTerms)));
    }
    function testUnstagedSigsRejected() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p; (p, prm) = _load(_f()); StarkVerifierW2 v = _deployRaw(prm);
        vm.expectRevert(bytes("inner")); v.verify(p);
    }
    function testWrongSigDataRejected() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p; (p, prm) = _load(_f()); StarkVerifierW2 v = _deployRaw(prm);
        bytes memory s = sigBlob; s[5] = bytes1(uint8(s[5]) ^ 1); v.stageHeaders(hdrData, s, com, lastPub[12], lastPub[7]); // another nonce: another c
        vm.expectRevert(bytes("inner")); v.verify(p);
    }
    function testWrongSigChallengeRejected() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p; (p, prm) = _load(_f()); StarkVerifierW2 v = _deployRaw(prm);
        v.stageHeaders(hdrData, sigBlob, com, addmod(lastPub[12], 1, PP), lastPub[7]);
        vm.expectRevert(bytes("inner")); v.verify(p);
    }
    function testShortSigDataRejected() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p; (p, prm) = _load(_f()); StarkVerifierW2 v = _deployRaw(prm);
        bytes memory s = new bytes(1064); vm.expectRevert(bytes("hdr len")); v.stageHeaders(hdrData, s, com, lastPub[12], lastPub[7]);
    }
    /// slice 14 (D2/D3): the public inner OOD values are bound to the absorbed transcript cells and checked against the inner AIR
    function _stageTampered(uint256 k, bool shorten) internal returns (StarkVerifierW2 v, StarkVerifierW2.Proof memory p) {
        uint256[4] memory prm; (p, prm) = _load(_f()); v = _deployRaw(prm); v.stageHeaders(hdrData, sigBlob, com, lastPub[12], lastPub[7]);
        uint256[] memory o = new uint256[](shorten ? innerOod.length - 2 : innerOod.length);
        for (uint256 i = 0; i < o.length; i++) o[i] = innerOod[i];
        if (!shorten) { uint256 kk = k == 0 ? 0 : (k == 1 ? o.length - 1 : o.length / 2 - 1); o[kk] = addmod(o[kk], 1, PP); }
        try v.stageInner(lastPub, lastFin, lastRT, lastRC, o, sigTerms) {} catch {}
    }
    function testTamperedInnerOodFirstRejected() public { (StarkVerifierW2 v, StarkVerifierW2.Proof memory p) = _stageTampered(0, false); vm.expectRevert(); v.verify(p); }
    function testTamperedInnerOodLastRejected() public { (StarkVerifierW2 v, StarkVerifierW2.Proof memory p) = _stageTampered(1, false); vm.expectRevert(); v.verify(p); }
    function testTamperedInnerHzRejected() public { (StarkVerifierW2 v, StarkVerifierW2.Proof memory p) = _stageTampered(2, false); vm.expectRevert(); v.verify(p); }
    function testShortInnerOodRejected() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p; (p, prm) = _load(_f()); StarkVerifierW2 v = _deployRaw(prm); v.stageHeaders(hdrData, sigBlob, com, lastPub[12], lastPub[7]);
        uint256[] memory o = new uint256[](innerOod.length - 2); for (uint256 i = 0; i < o.length; i++) o[i] = innerOod[i];
        vm.expectRevert(bytes("inner ood len")); v.stageInner(lastPub, lastFin, lastRT, lastRC, o, sigTerms);
    }
    function testUnstagedInnerRejected() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p; (p, prm) = _load(_f()); StarkVerifierW2 v = _deployRaw(prm); v.stageHeaders(hdrData, sigBlob, com, lastPub[12], lastPub[7]);
        vm.expectRevert(bytes("inner")); v.verify(p);
    }
    /// a valid inner staging does not carry over to a different outer transcript
    function testInnerStagedForOtherProofRejected() public {
        (StarkVerifierW2 v, StarkVerifierW2.Proof memory p) = _s(); p.rootComp = bytes32(uint256(p.rootComp) ^ 1); vm.expectRevert(bytes("inner")); v.verify(p);
    }
    /// prover cheat 13: one public inner OOD value differs from the transcript cell that absorbed it (copy binding breaks)
    function testWrongInnerOodBindingCheatRejected() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p;
        (p, prm) = _load(vm.envOr("STARK_CHEAT13", string("proofs/n6_c13.json"))); StarkVerifierW2 v = _deploy(prm);
        vm.expectRevert(); v.verify(p);
    }
    /// inner proof whose committed trace breaks the inner AIR (FPL_CHEAT_AIR): the outer proof itself is honest (h_low = true),
    /// so only the D2 check rejects it
    function testInnerAirCheatRejected() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p;
        (p, prm) = _load(vm.envOr("STARK_CHEAT14", string("proofs/n6_c14.json"))); StarkVerifierW2 v = _deployRaw(prm);
        v.stageHeaders(hdrData, sigBlob, com, lastPub[12], lastPub[7]);
        vm.expectRevert(bytes("inner ood")); v.stageInner(lastPub, lastFin, lastRT, lastRC, innerOod, sigTerms);
        vm.expectRevert(bytes("inner")); v.verify(p);
    }
    function testBindingsPresent() public { _s(); assertGe(bindW.length, 28); }
    /// slice 12 (D1): inner challenge states HR0 / HR1 and the derived ch0, ch1, alpha are each bound to a fixed cell
    function testWrongChallengeHR0Rejected() public { _wrongPub(10); }
    function testWrongChallengeHR1Rejected() public { _wrongPub(11); }
    function testWrongChallengeCh0Rejected() public { _wrongPub(12); }
    function testWrongChallengeCh1Rejected() public { _wrongPub(13); }
    function testWrongChallengeAlphaRejected() public { _wrongPub(14); }
    /// prover feeds a wrong inner logup challenge (ch0 + 1): the ch0 fork block no longer ends at pub[12]
    function testWrongInnerChallengeCheatRejected() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p;
        (p, prm) = _load(vm.envOr("STARK_CHEAT12", string("proofs/n6_c12.json"))); StarkVerifierW2 v = _deploy(prm);
        vm.expectRevert(); v.verify(p);
    }
    /// prover feeds a wrong in-circuit challenge (Z + 1): the fork block no longer ends at pub[7]
    function testWrongChallengeCheatRejected() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p;
        (p, prm) = _load(vm.envOr("STARK_CHEAT4", string("proofs/n6_c4.json"))); StarkVerifierW2 v = _deploy(prm);
        vm.expectRevert(); v.verify(p);
    }
    /// slice 7: the public fin list is bound to the fin transcript cells; a changed coefficient breaks the binding
    function testWrongInnerFinRejected() public {
        (StarkVerifierW2 v, StarkVerifierW2.Proof memory p) = _s(); p.innerFin[0] = addmod(p.innerFin[0], 1, PP);
        vm.expectRevert(); v.verify(p);
    }
    function testShortInnerFinRejected() public {
        (StarkVerifierW2 v, StarkVerifierW2.Proof memory p) = _s(); uint256[] memory f = new uint256[](p.innerFin.length - 1);
        for (uint256 i = 0; i < f.length; i++) f[i] = p.innerFin[i]; p.innerFin = f;
        vm.expectRevert(); v.verify(p);
    }
    /// prover flips one direction bit in the y running product (index bits unchanged)
    function testWrongBitCheatRejected() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p;
        (p, prm) = _load(vm.envOr("STARK_CHEAT5", string("proofs/n6_c5.json"))); StarkVerifierW2 v = _deploy(prm);
        vm.expectRevert(); v.verify(p);
    }
    /// prover publishes a wrong fin coefficient (and runs Horner over it)
    function testWrongFinCheatRejected() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p;
        (p, prm) = _load(vm.envOr("STARK_CHEAT6", string("proofs/n6_c6.json"))); StarkVerifierW2 v = _deploy(prm);
        vm.expectRevert(); v.verify(p);
    }
    /// slice 9: prover puts a wrong DEEP inverse hint (iz_0 + 1) in the Horner block
    function testWrongInverseHintCheatRejected() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p;
        (p, prm) = _load(vm.envOr("STARK_CHEAT7", string("proofs/n6_c7.json"))); StarkVerifierW2 v = _deploy(prm);
        vm.expectRevert(); v.verify(p);
    }

    function testWrongLeafValidPathCheatRejected() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p;
        (p, prm) = _load(vm.envOr("STARK_CHEAT11", string("proofs/n6_c11.json"))); StarkVerifierW2 v = _deploy(prm);
        vm.expectRevert(); v.verify(p);
    }

    function testTamperedAccumulatorOodRejected() public {
        (StarkVerifierW2 v, StarkVerifierW2.Proof memory p) = _s(); p.ood[65] ^= 1; // EA at z (slice 11)
        vm.expectRevert(bytes("ood")); v.verify(p);
    }

    function testWrongRegisterCheatRejected() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p;
        (p, prm) = _load(vm.envOr("STARK_CHEAT9", string("proofs/n6_c9.json"))); StarkVerifierW2 v = _deploy(prm);
        vm.expectRevert(); v.verify(p);
    }

    function testWrongKzCheatRejected() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p;
        (p, prm) = _load(vm.envOr("STARK_CHEAT10", string("proofs/n6_c10.json"))); StarkVerifierW2 v = _deploy(prm);
        vm.expectRevert(); v.verify(p);
    }

    function testTamperedRegisterOodRejected() public {
        (StarkVerifierW2 v, StarkVerifierW2.Proof memory p) = _s(); p.ood[62] ^= 1; // RG at g^24 z (slice 10)
        vm.expectRevert(bytes("ood")); v.verify(p);
    }
    /// slice 9: prover puts a wrong fold weight hint (kappa_0 + 1)
    function testWrongKappaHintCheatRejected() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p;
        (p, prm) = _load(vm.envOr("STARK_CHEAT8", string("proofs/n6_c8.json"))); StarkVerifierW2 v = _deploy(prm);
        vm.expectRevert(); v.verify(p);
    }

    // ---------------- round 3: header binding (2 distinct test headers, test committee) ----------------
    function _h2() internal returns (StarkVerifierW2 v, StarkVerifierW2.Proof memory p) {
        uint256[4] memory prm; (p, prm) = _load(vm.envOr("STARK_HN", string("proofs/r8_n6.json"))); v = _deploy(prm);
    }
    function _h2raw(bytes memory h) internal returns (StarkVerifierW2 v, StarkVerifierW2.Proof memory p) {
        uint256[4] memory prm; (p, prm) = _load(vm.envOr("STARK_HN", string("proofs/r8_n6.json"))); v = _deployRaw(prm);
        v.stageHeaders(h, sigBlob, com, lastPub[12], lastPub[7]);
        try v.stageInner(lastPub, lastFin, lastRT, lastRC, innerOod, sigTerms) {} catch {}
    }
    function _hd() internal returns (bytes memory) { _load(vm.envOr("STARK_HN", string("proofs/r8_n6.json"))); return hdrData; }
    function testBatchHeadersVerify() public {
        (StarkVerifierW2 v, StarkVerifierW2.Proof memory p) = _h2(); uint256 nh = hdrData.length / 76; assertGe(nh, 2);
        assertEq(hdrData.length, 76 * nh); assertEq(sigBlob.length, 4 * nh * 1065); // default fixture: the canonical N=6 batch
        v.verify(p);
        bytes32 key = keccak256(abi.encodePacked(p.pub[4], p.pub[12], p.pub[7]));
        assertEq(v.headersOf(key), keccak256(hdrData));
        bytes memory h = hdrData; bytes32 a; bytes32 b; assembly { a := keccak256(add(h, 32), 76) b := keccak256(add(h, 108), 76) } assertTrue(a != b);
        assertEq(v.sigTH(key), keccak256(abi.encodePacked(sigTerms))); // on-chain HashToPoint == prover's c
    }
    /// header cheat (a): header 2's message altered (one byte of its block hash): c changes, H0 changes, the proof is rejected
    function testHeader2AlteredRejected() public {
        bytes memory h = _hd(); h[76 + 8 + 32 + 5] = bytes1(uint8(h[76 + 8 + 32 + 5]) ^ 1);
        (StarkVerifierW2 v, StarkVerifierW2.Proof memory p) = _h2raw(h); vm.expectRevert(bytes("inner")); v.verify(p);
    }
    /// header cheat (b): the two header statements swapped
    function testHeadersSwappedRejected() public {
        bytes memory h = _hd(); bytes memory first = new bytes(76); // swap the first and last headers of the batch
        for (uint256 i = 0; i < 76; i++) { first[i] = h[i]; h[i] = h[h.length - 76 + i]; h[h.length - 76 + i] = first[i]; }
        (StarkVerifierW2 v, StarkVerifierW2.Proof memory p) = _h2raw(h); vm.expectRevert(bytes("inner")); v.verify(p);
    }
    /// header cheat (c): header 2 at a different height
    function testHeader2HeightChangedRejected() public {
        bytes memory h = _hd(); h[76 + 7] = bytes1(uint8(h[76 + 7]) ^ 1);
        (StarkVerifierW2 v, StarkVerifierW2.Proof memory p) = _h2raw(h); vm.expectRevert(bytes("inner")); v.verify(p);
    }
    /// header cheat (d): header 2 replaced by a copy of header 1 (both slots claim the same header)
    function testHeader2ReplacedByHeader1Rejected() public {
        bytes memory h = _hd(); for (uint256 i = 0; i < 76; i++) h[76 + i] = h[i];
        (StarkVerifierW2 v, StarkVerifierW2.Proof memory p) = _h2raw(h); vm.expectRevert(bytes("inner")); v.verify(p);
    }
    /// a key outside the committee is rejected at staging
    // ---- round 9: N=6 header and signature cheats (the default fixture is the canonical 6-header batch) ----
    /// any single header of the batch altered after proving (parent, hash, height, network bytes): the inner message no longer matches
    function testEachHeaderAlteredRejected() public {
        uint256 nh = _hd().length / 76; assertEq(nh, 6);
        for (uint256 j = 0; j < nh; j++) {
            bytes memory h = _hd(); h[76 * j + 8 + 3] = bytes1(uint8(h[76 * j + 8 + 3]) ^ 1); // inside the parent hash
            (StarkVerifierW2 v, StarkVerifierW2.Proof memory p) = _h2raw(h); vm.expectRevert(bytes("inner")); v.verify(p);
        }
    }
    /// two middle headers swapped (linkage order broken)
    function testMiddleHeadersSwappedRejected() public {
        bytes memory h = _hd(); bytes memory t = new bytes(76);
        for (uint256 i = 0; i < 76; i++) { t[i] = h[2 * 76 + i]; h[2 * 76 + i] = h[3 * 76 + i]; h[3 * 76 + i] = t[i]; }
        (StarkVerifierW2 v, StarkVerifierW2.Proof memory p) = _h2raw(h); vm.expectRevert(bytes("inner")); v.verify(p);
    }
    /// a header dropped from the batch (5 headers against a proof of 6)
    function testDroppedHeaderRejected() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p; (p, prm) = _load(_f()); StarkVerifierW2 v = _deployRaw(prm);
        bytes memory h = hdrData; bytes memory h5 = new bytes(h.length - 76); for (uint256 i = 0; i < h5.length; i++) h5[i] = h[i];
        vm.expectRevert(); v.stageHeaders(h5, sigBlob, com, lastPub[12], lastPub[7]);
    }
    /// a header repeated in place of another (duplicate height)
    function testDuplicateHeaderInBatchRejected() public {
        bytes memory h = _hd(); for (uint256 i = 0; i < 76; i++) h[5 * 76 + i] = h[4 * 76 + i];
        (StarkVerifierW2 v, StarkVerifierW2.Proof memory p) = _h2raw(h); vm.expectRevert(bytes("inner")); v.verify(p);
    }
    /// bad signature material: the nonce of the last signature of the last header flipped (another HashToPoint c)
    function testLastSignatureNonceTamperedRejected() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p; (p, prm) = _load(_f()); StarkVerifierW2 v = _deployRaw(prm);
        bytes memory s = sigBlob; s[s.length - 1065 + 5] = bytes1(uint8(s[s.length - 1065 + 5]) ^ 1); v.stageHeaders(hdrData, s, com, lastPub[12], lastPub[7]);
        vm.expectRevert(bytes("inner")); v.verify(p);
    }
    /// bad signature material: the public key h of the last signature of the last header is not the committee member's
    function testLastSignatureKeyTamperedRejected() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p; (p, prm) = _load(_f()); StarkVerifierW2 v = _deployRaw(prm);
        bytes memory s = sigBlob; s[s.length - 1065 + 41 + 3] = bytes1(uint8(s[s.length - 1065 + 41 + 3]) ^ 1);
        vm.expectRevert(); v.stageHeaders(hdrData, s, com, lastPub[12], lastPub[7]);
    }
    /// bad signature material: a signer of header 4 replaced by another member's signature block (wrong member index for that key)
    function testSignerSwappedBetweenHeadersRejected() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p; (p, prm) = _load(_f()); StarkVerifierW2 v = _deployRaw(prm);
        bytes memory s = sigBlob; for (uint256 i = 0; i < 1065; i++) { bytes1 t = s[i]; s[i] = s[(4 * 4 + 1) * 1065 + i]; s[(4 * 4 + 1) * 1065 + i] = t; }
        vm.expectRevert(); v.stageHeaders(hdrData, s, com, lastPub[12], lastPub[7]);
    }
    /// staged signature terms tampered: stageInner must refuse
    function testSigTermsTamperedRejected() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p; (p, prm) = _load(_f()); StarkVerifierW2 v = _deploy(prm);
        uint256[] memory t = sigTerms; uint256[] memory t2 = new uint256[](t.length); for (uint256 i = 0; i < t.length; i++) t2[i] = t[i];
        t2[t2.length - 3] = addmod(t2[t2.length - 3], 1, PP);
        StarkVerifierW2 v2 = _deployRaw(prm); v2.stageHeaders(hdrData, sigBlob, com, lastPub[12], lastPub[7]);
        vm.expectRevert(); v2.stageInner(lastPub, lastFin, lastRT, lastRC, innerOod, t2); v;
    }

    function testNonCommitteeKeyRejected() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p; (p, prm) = _load(vm.envOr("STARK_HN", string("proofs/r8_n6.json"))); StarkVerifierW2 v = _deployRaw(prm);
        bytes memory sbl = sigBlob; sbl[1065 + 41 + 3] = bytes1(uint8(sbl[1065 + 41 + 3]) ^ 1);
        vm.expectRevert(); v.stageHeaders(hdrData, sbl, com, lastPub[12], lastPub[7]);
    }
    /// the same member twice in one header (fewer than 4 distinct signers) is rejected
    function testDuplicateMemberRejected() public {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p; (p, prm) = _load(vm.envOr("STARK_HN", string("proofs/r8_n6.json"))); StarkVerifierW2 v = _deployRaw(prm);
        bytes memory sbl = sigBlob; sbl[1065] = sbl[0];
        vm.expectRevert(); v.stageHeaders(hdrData, sbl, com, lastPub[12], lastPub[7]);
    }
    /// the real header's signatures are rejected by a verifier configured with the test committee
    function testWrongCommitteeRejected() public {
        _load(vm.envOr("STARK_HN", string("proofs/r8_n6.json"))); bytes32[] memory c2 = com;
        uint256[4] memory prm; StarkVerifierW2.Proof memory p; (p, prm) = _load(_f()); StarkVerifierW2 v = _deployRaw(prm);
        bytes32[] memory cw = new bytes32[](com.length); for (uint256 i = 0; i < cw.length; i++) cw[i] = c2[i % 6];
        vm.expectRevert(); v.stageHeaders(hdrData, sigBlob, cw, lastPub[12], lastPub[7]);
    }
}
