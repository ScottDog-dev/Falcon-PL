// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;
import {Test} from "forge-std/Test.sol";
import {FalconStarkBridge, IStarkW2Headers} from "../src/FalconStarkBridge.sol";
import {StarkVerifierW2} from "../src/StarkVerifierW2.sol";
import {LoaderW2} from "./StarkVerifierW2.t.sol";

/// stands in for StarkVerifierW2's records: what a verified proof leaves behind (accepted session, key, headers hash, committee hash)
contract MockW2 is IStarkW2Headers {
    mapping(bytes32 => bool) public accepted;
    mapping(bytes32 => bytes32) public keyOf;
    mapping(bytes32 => bytes32) public headersOf;
    mapping(bytes32 => bytes32) public comOf;
    function prove(bytes32 session, bytes memory stmts, bytes32[] memory com) external {
        bytes32 key = keccak256(abi.encode(session, "key"));
        accepted[session] = true; keyOf[session] = key; headersOf[key] = keccak256(stmts); comOf[key] = keccak256(abi.encodePacked(com));
    }
}

contract FalconStarkBridgeTest is Test {
    MockW2 m; FalconStarkBridge b;
    bytes32[6] A; bytes32[6] B; bytes32 cA; bytes32 cB;
    bytes32 constant G = keccak256("genesis");
    uint32 constant NET = 2300;

    function setUp() public {
        for (uint256 i = 0; i < 6; i++) { A[i] = keccak256(abi.encode("A", i)); B[i] = keccak256(abi.encode("B", i)); }
        cA = keccak256(abi.encodePacked(A)); cB = keccak256(abi.encodePacked(B));
        m = new MockW2();
        uint64[] memory f = new uint64[](1); f[0] = 0; bytes32[] memory c = new bytes32[](1); c[0] = cA;
        b = new FalconStarkBridge(m, NET, 100, G, f, c);
    }
    function _h(uint64 h, bytes32 parent, bytes32 hash) internal pure returns (bytes memory) { return abi.encodePacked(h, parent, hash, NET); }
    function _hash(uint64 h) internal pure returns (bytes32) { return keccak256(abi.encode("blk", h)); }
    function _com(bytes32[6] memory k, uint256 n) internal pure returns (bytes32[] memory c) { c = new bytes32[](6 * n); for (uint256 i = 0; i < c.length; i++) c[i] = k[i % 6]; }
    function _com2(bytes32[6] memory k1, bytes32[6] memory k2) internal pure returns (bytes32[] memory c) { c = new bytes32[](12); for (uint256 i = 0; i < 6; i++) { c[i] = k1[i]; c[6 + i] = k2[i]; } }
    function _submit(bytes32 s, bytes memory hd, bytes32[] memory c) internal { m.prove(s, hd, c); b.submitHeaders(s, hd, c); }
    function _two(uint64 h0, bytes32 p0) internal view returns (bytes memory) { return abi.encodePacked(_h(h0, p0, _hash(h0)), _h(h0 + 1, _hash(h0), _hash(h0 + 1))); }

    function testChainOfTwoAccepted() public {
        _submit("s1", _two(101, G), _com(A, 2));
        assertEq(b.tipHeight(), 102); assertEq(b.tipHash(), _hash(102)); assertEq(b.headerAt(101), _hash(101));
        _submit("s2", _h(103, _hash(102), _hash(103)), _com(A, 1)); assertEq(b.tipHeight(), 103);
    }
    function testBrokenChainInBatchRejected() public {
        bytes memory hd = abi.encodePacked(_h(101, G, _hash(101)), _h(102, keccak256("other"), _hash(102)));
        m.prove("s", hd, _com(A, 2)); vm.expectRevert(bytes("parent")); b.submitHeaders("s", hd, _com(A, 2));
    }
    function testBrokenChainFromTipRejected() public {
        bytes memory hd = _two(101, keccak256("fork")); m.prove("s", hd, _com(A, 2));
        vm.expectRevert(bytes("parent")); b.submitHeaders("s", hd, _com(A, 2));
    }
    function testSkippedHeightRejected() public {
        bytes memory hd = abi.encodePacked(_h(101, G, _hash(101)), _h(103, _hash(101), _hash(103)));
        m.prove("s", hd, _com(A, 2)); vm.expectRevert(bytes("height")); b.submitHeaders("s", hd, _com(A, 2));
    }
    function testSkippedHeightFromTipRejected() public {
        bytes memory hd = _h(102, G, _hash(102)); m.prove("s", hd, _com(A, 1));
        vm.expectRevert(bytes("height")); b.submitHeaders("s", hd, _com(A, 1));
    }
    function testReplaySameSessionRejected() public {
        bytes memory hd = _two(101, G); _submit("s", hd, _com(A, 2));
        vm.expectRevert(bytes("replay")); b.submitHeaders("s", hd, _com(A, 2));
    }
    function testReplayReprovedHeadersRejected() public {
        bytes memory hd = _two(101, G); _submit("s1", hd, _com(A, 2));
        m.prove("s2", hd, _com(A, 2)); vm.expectRevert(bytes("height")); b.submitHeaders("s2", hd, _com(A, 2));
    }
    function testUnverifiedSessionRejected() public {
        vm.expectRevert(bytes("not accepted")); b.submitHeaders("nope", _two(101, G), _com(A, 2));
    }
    function testHeadersNotProvenRejected() public {
        bytes memory hd = _two(101, G); m.prove("s", hd, _com(A, 2));
        bytes memory other = _two(101, G); other[50] = bytes1(uint8(other[50]) ^ 1);
        vm.expectRevert(bytes("headers")); b.submitHeaders("s", other, _com(A, 2));
    }
    function testWrongNetworkRejected() public {
        bytes memory hd = abi.encodePacked(uint64(101), G, _hash(101), uint32(2301)); m.prove("s", hd, _com(A, 1));
        vm.expectRevert(bytes("network")); b.submitHeaders("s", hd, _com(A, 1));
    }
    function testUnknownCommitteeRejected() public {
        bytes memory hd = _two(101, G); m.prove("s", hd, _com(B, 2));
        vm.expectRevert(bytes("committee")); b.submitHeaders("s", hd, _com(B, 2));
    }
    function testCommitteeSetMismatchRejected() public {
        bytes memory hd = _two(101, G); m.prove("s", hd, _com(B, 2));
        vm.expectRevert(bytes("committee set")); b.submitHeaders("s", hd, _com(A, 2));
    }

    // ---------------- committee rotation ----------------
    function _handover(bytes32 s, uint64 from, bytes32[6] memory signer, bytes32 oldCom, bytes32[6] memory nk) internal returns (bytes memory rec) {
        rec = b.handoverRecord(from, oldCom, keccak256(abi.encodePacked(nk)));
        m.prove(s, rec, _com(signer, 1));
    }
    function testValidHandover() public {
        bytes memory rec = _handover("h", 103, A, cA, B); b.submitHandover("h", rec, _com(A, 1), B);
        assertEq(b.epochCount(), 2); assertEq(b.committeeAt(102), cA); assertEq(b.committeeAt(103), cB);
        _submit("s1", _two(101, G), _com(A, 2));                       // 101, 102: old committee still in force
        _submit("s2", _h(103, _hash(102), _hash(103)), _com(B, 1));   // 103: new committee
        assertEq(b.tipHeight(), 103);
    }
    function testHandoverAcrossABatch() public {
        bytes memory rec = _handover("h", 102, A, cA, B); b.submitHandover("h", rec, _com(A, 1), B);
        _submit("s", _two(101, G), _com2(A, B)); assertEq(b.tipHeight(), 102);   // 101 by A, 102 by B in one proof
    }
    function testOldCommitteeAfterHandoverRejected() public {
        bytes memory rec = _handover("h", 102, A, cA, B); b.submitHandover("h", rec, _com(A, 1), B);
        bytes memory hd = _two(101, G); m.prove("s", hd, _com(A, 2));
        vm.expectRevert(bytes("committee")); b.submitHeaders("s", hd, _com(A, 2));
    }
    function testForgedHandoverByOtherCommitteeRejected() public {
        bytes memory rec = _handover("h", 103, B, cA, B);   // signed by B, not by the committee in force
        vm.expectRevert(bytes("signer")); b.submitHandover("h", rec, _com(B, 1), B);
    }
    function testForgedHandoverWrongNewKeysRejected() public {
        bytes32[6] memory C; for (uint256 i = 0; i < 6; i++) C[i] = keccak256(abi.encode("C", i));
        bytes memory rec = _handover("h", 103, A, cA, B);  // A signed a handover to B
        vm.expectRevert(bytes("handover hash")); b.submitHandover("h", rec, _com(A, 1), C);   // submitter claims C
    }
    function testHandoverFromHeaderStatementRejected() public {
        bytes memory hd = _h(103, cA, _hash(103)); m.prove("h", hd, _com(A, 1));   // an ordinary header is not a handover
        vm.expectRevert(bytes("not handover")); b.submitHandover("h", hd, _com(A, 1), B);
    }
    function testHandoverIntoThePastRejected() public {
        _submit("s1", _two(101, G), _com(A, 2));
        bytes memory rec = _handover("h", 102, A, cA, B);
        vm.expectRevert(bytes("from")); b.submitHandover("h", rec, _com(A, 1), B);
    }
    function testHandoverReplayRejected() public {
        bytes memory rec = _handover("h", 103, A, cA, B); b.submitHandover("h", rec, _com(A, 1), B);
        vm.expectRevert(bytes("replay")); b.submitHandover("h", rec, _com(A, 1), B);
        m.prove("h2", rec, _com(A, 1)); vm.expectRevert(bytes("signer")); b.submitHandover("h2", rec, _com(A, 1), B);   // A is no longer the newest
    }
    function testUnprovenHandoverRejected() public {
        bytes memory rec = b.handoverRecord(103, cA, cB);
        vm.expectRevert(bytes("not accepted")); b.submitHandover("x", rec, _com(A, 1), B);
    }
}

/// end to end with the real StarkVerifierW2 and a real proof (default: the 2-header test-committee fixture; STARK_BRIDGE_PROOF to override)
contract FalconStarkBridgeE2E is LoaderW2 {
    function _e2e(string memory f) internal returns (FalconStarkBridge br, bytes32 session) {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p; (p, prm) = _load(f);
        StarkVerifierW2 v = _deploy(prm); session = v.verify(p); v.verifyTx(p);
        assertTrue(v.accepted(session));
        uint256 n = hdrData.length / 76; bytes memory h = hdrData;
        uint64 h0; bytes32 p0; assembly { h0 := shr(192, mload(add(h, 32))) p0 := mload(add(h, 40)) }
        uint64[] memory fr = new uint64[](n); bytes32[] memory cs = new bytes32[](n);
        for (uint256 j = 0; j < n; j++) { fr[j] = h0 + uint64(j); bytes32[] memory c6 = new bytes32[](6); for (uint256 i = 0; i < 6; i++) c6[i] = com[6 * j + i]; cs[j] = keccak256(abi.encodePacked(c6)); }
        uint256 k = 1; for (uint256 j = 1; j < n; j++) if (cs[j] != cs[k - 1]) { fr[k] = fr[j]; cs[k] = cs[j]; k++; }
        assembly { mstore(fr, k) mstore(cs, k) }
        br = new FalconStarkBridge(IStarkW2Headers(address(v)), 2300, h0 - 1, p0, fr, cs);
    }
    function testE2EBridgeAcceptsVerifiedHeaders() public {
        (FalconStarkBridge br, bytes32 s) = _e2e(vm.envOr("STARK_BRIDGE_PROOF", string("proofs/w2h2.json")));
        uint256 g = gasleft(); br.submitHeaders(s, hdrData, com); emit log_named_uint("bridge submitHeaders gas (in-EVM)", g - gasleft());
        assertEq(br.tipHeight() + 1, uint64(bytes8(_slice8(hdrData, 0))) + hdrData.length / 76);
        vm.expectRevert(bytes("replay")); br.submitHeaders(s, hdrData, com);
    }
    function testE2EBridgeRejectsAlteredHeaders() public {
        (FalconStarkBridge br, bytes32 s) = _e2e(vm.envOr("STARK_BRIDGE_PROOF", string("proofs/w2h2.json")));
        bytes memory h = hdrData; h[50] = bytes1(uint8(h[50]) ^ 1);
        vm.expectRevert(bytes("headers")); br.submitHeaders(s, h, com);
    }
    function _slice8(bytes memory b, uint256 o) internal pure returns (bytes8 r) { assembly { r := mload(add(add(b, 32), o)) } }
}
