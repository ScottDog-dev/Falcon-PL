// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;
import {Test, console} from "forge-std/Test.sol";
import {FriVerifier} from "../src/FriVerifier.sol";

contract FriVerifierTest is Test {
    struct Pf { bytes32[] roots; uint256[] fin; uint64 nonce; uint256[] vals; bytes32[] path; uint256 logN0; uint256 q; uint256 pw; }
    function _load(string memory f) internal view returns (Pf memory p) {
        string memory j = vm.readFile(f);
        p.roots = vm.parseJsonBytes32Array(j, ".roots");
        p.fin = vm.parseJsonUintArray(j, ".finalCoeffs");
        p.nonce = uint64(vm.parseJsonUint(j, ".nonce"));
        p.vals = vm.parseJsonUintArray(j, ".vals");
        p.path = vm.parseJsonBytes32Array(j, ".path");
        p.logN0 = vm.parseJsonUint(j, ".logN0"); p.q = vm.parseJsonUint(j, ".nQueries"); p.pw = vm.parseJsonUint(j, ".powBits");
    }
    function _v(Pf memory p) internal returns (FriVerifier v) { v = new FriVerifier(p.logN0, p.q, p.pw); }
    function _f() internal view returns (string memory) { return vm.envOr("FRI_PROOF", string("proofs/p16.json")); }

    function testHonestProofVerifies() public {
        Pf memory p = _load(_f()); FriVerifier v = _v(p);
        uint256 g = gasleft();
        v.verify(p.roots, p.fin, p.nonce, p.vals, p.path);
        console.log("verify gas (in-EVM, excl. calldata/base)", g - gasleft());
    }
    function testTamperedValueRejected() public {
        Pf memory p = _load(_f()); FriVerifier v = _v(p);
        p.vals[3] = p.vals[3] ^ 1;
        vm.expectRevert(bytes("merkle")); v.verify(p.roots, p.fin, p.nonce, p.vals, p.path);
    }
    function testTamperedPathRejected() public {
        Pf memory p = _load(_f()); FriVerifier v = _v(p);
        p.path[5] = bytes32(uint256(p.path[5]) ^ 1);
        vm.expectRevert(bytes("merkle")); v.verify(p.roots, p.fin, p.nonce, p.vals, p.path);
    }
    function testTamperedFinalPolyRejected() public {
        Pf memory p = _load(_f()); FriVerifier v = _v(p);
        p.fin[0] = p.fin[0] ^ 1;
        vm.expectRevert(); v.verify(p.roots, p.fin, p.nonce, p.vals, p.path); // pow or merkle/fold
    }
    function testTamperedRootRejected() public {
        Pf memory p = _load(_f()); FriVerifier v = _v(p);
        p.roots[0] = bytes32(uint256(p.roots[0]) ^ 1);
        vm.expectRevert(); v.verify(p.roots, p.fin, p.nonce, p.vals, p.path);
    }
    function testBadNonceRejected() public {
        Pf memory p = _load(_f()); FriVerifier v = _v(p);
        p.nonce = p.nonce + 1;
        vm.expectRevert(); v.verify(p.roots, p.fin, p.nonce, p.vals, p.path);
    }
    function testHighDegreeCheatRejected() public {
        Pf memory p = _load(vm.envOr("FRI_CHEAT", string("proofs/c16.json"))); FriVerifier v = _v(p);
        vm.expectRevert(bytes("final")); v.verify(p.roots, p.fin, p.nonce, p.vals, p.path);
    }
}
