// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;
import {Test, console} from "forge-std/Test.sol";
import {StarkVerifier} from "../src/StarkVerifier.sol";

contract StarkVerifierTest is Test {
    function _load(string memory f) internal view returns (StarkVerifier.Proof memory p, uint256 logT, uint256 q, uint256 pw) {
        string memory j = vm.readFile(f);
        uint256[] memory pub = vm.parseJsonUintArray(j, ".pub");
        uint256[] memory ood = vm.parseJsonUintArray(j, ".ood");
        for (uint256 i = 0; i < 3; i++) p.pub[i] = pub[i];
        for (uint256 i = 0; i < 5; i++) p.ood[i] = ood[i];
        p.rootTrace = vm.parseJsonBytes32(j, ".rootTrace");
        p.rootComp = vm.parseJsonBytes32(j, ".rootComp");
        p.friRoots = vm.parseJsonBytes32Array(j, ".friRoots");
        p.finalCoeffs = vm.parseJsonUintArray(j, ".finalCoeffs");
        p.nonce = uint64(vm.parseJsonUint(j, ".nonce"));
        p.traceVals = vm.parseJsonUintArray(j, ".traceVals");
        p.compVals = vm.parseJsonUintArray(j, ".compVals");
        p.friVals = vm.parseJsonUintArray(j, ".friVals");
        p.path = vm.parseJsonBytes32Array(j, ".path");
        logT = vm.parseJsonUint(j, ".logT"); q = vm.parseJsonUint(j, ".nQueries"); pw = vm.parseJsonUint(j, ".powBits");
    }
    function _setup(string memory f) internal returns (StarkVerifier v, StarkVerifier.Proof memory p) {
        (StarkVerifier.Proof memory pp, uint256 lt, uint256 q, uint256 pw) = _load(f);
        p = pp; v = new StarkVerifier(lt, q, pw);
    }
    function _f() internal view returns (string memory) { return vm.envOr("STARK_PROOF", string("proofs/t10.json")); }

    function testHonestProofVerifies() public {
        (StarkVerifier v, StarkVerifier.Proof memory p) = _setup(_f());
        uint256 g = gasleft();
        v.verify(p);
        console.log("verify gas (in-EVM, excl. calldata/base)", g - gasleft());
    }
    function testWrongPublicOutputRejected() public {
        (StarkVerifier v, StarkVerifier.Proof memory p) = _setup(_f());
        p.pub[2] = addmod(p.pub[2], 1, 0x800000000000011000000000000000000000000000000000000000000000001);
        vm.expectRevert(); v.verify(p); // transcript changes -> OOD check fails
    }
    function testTamperedOodRejected() public {
        (StarkVerifier v, StarkVerifier.Proof memory p) = _setup(_f());
        p.ood[0] = p.ood[0] ^ 1;
        vm.expectRevert(bytes("ood")); v.verify(p);
    }
    function testTamperedTraceValueRejected() public {
        (StarkVerifier v, StarkVerifier.Proof memory p) = _setup(_f());
        p.traceVals[5] = p.traceVals[5] ^ 1;
        vm.expectRevert(bytes("merkle trace")); v.verify(p);
    }
    function testTamperedCompValueRejected() public {
        (StarkVerifier v, StarkVerifier.Proof memory p) = _setup(_f());
        p.compVals[3] = p.compVals[3] ^ 1;
        vm.expectRevert(bytes("merkle comp")); v.verify(p);
    }
    function testTamperedFriValueRejected() public {
        (StarkVerifier v, StarkVerifier.Proof memory p) = _setup(_f());
        p.friVals[2] = p.friVals[2] ^ 1;
        vm.expectRevert(); v.verify(p); // fold or merkle fri
    }
    function testTamperedPathRejected() public {
        (StarkVerifier v, StarkVerifier.Proof memory p) = _setup(_f());
        p.path[7] = bytes32(uint256(p.path[7]) ^ 1);
        vm.expectRevert(); v.verify(p);
    }
    function testBadNonceRejected() public {
        (StarkVerifier v, StarkVerifier.Proof memory p) = _setup(_f());
        p.nonce = p.nonce + 1;
        vm.expectRevert(); v.verify(p);
    }
    /// Trace that breaks the AIR (one cell changed), committed honestly, OOD value forged to pass: FRI must reject.
    function testInvalidTraceRejected() public {
        (StarkVerifier v, StarkVerifier.Proof memory p) = _setup(vm.envOr("STARK_CHEAT", string("proofs/t10c.json")));
        vm.expectRevert(bytes("final")); v.verify(p);
    }
}
