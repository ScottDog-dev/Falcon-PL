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

