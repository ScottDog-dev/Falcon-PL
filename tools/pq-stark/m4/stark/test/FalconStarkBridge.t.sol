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

/// round 7: rotation through the opened next_committee_root (synthetic committees A, B, C of registered test polynomials)
contract FalconStarkBridgeTest is Test {
    MockW2 m; FalconStarkBridge b;
    bytes32[6] A; bytes32[6] B; bytes32[6] C; bytes32 rA; bytes32 rB; bytes32 rC;
    bytes32 constant G = keccak256("genesis");
    bytes32 constant CLAIM = keccak256("claim");
    uint32 constant NET = 2300;

    function _poly(uint256 seed) internal pure returns (bytes memory h) {
        h = new bytes(1024); for (uint256 i = 0; i < 512; i++) { uint16 v = uint16((seed * 7919 + i * 31 + i * i) % 12289); h[2 * i] = bytes1(uint8(v >> 8)); h[2 * i + 1] = bytes1(uint8(v)); }
    }
    function _root(bytes32[6] memory k) internal view returns (bytes32) { bytes32[] memory c = new bytes32[](6); for (uint256 i = 0; i < 6; i++) c[i] = k[i]; return b.committeeRoot(c, 0); }
    function setUp() public {
        m = new MockW2();
        b = new FalconStarkBridge(m, NET, 100, G, bytes32(0));
        for (uint256 i = 0; i < 6; i++) { A[i] = b.registerKey(_poly(i)); B[i] = b.registerKey(_poly(10 + i)); C[i] = b.registerKey(_poly(20 + i)); }
        rA = _root(A); rB = _root(B); rC = _root(C);
        b = new FalconStarkBridge(m, NET, 100, G, rA);
        for (uint256 i = 0; i < 6; i++) { b.registerKey(_poly(i)); b.registerKey(_poly(10 + i)); b.registerKey(_poly(20 + i)); }
    }
    function _hash(bytes32 inner, bytes32 nxt) internal pure returns (bytes32) { return sha256(abi.encodePacked("pl-ledger:v4-seal", inner, nxt, CLAIM)); }
    function _in(uint64 h) internal pure returns (bytes32) { return keccak256(abi.encode("inner", h)); }
    /// a chain segment from h0: header i is signed by sig[i] and commits next_committee_root = nxt[i]
    function _seg(uint64 h0, bytes32 p0, bytes32[] memory nxt) internal pure returns (bytes memory hd, bytes32[] memory op) {
        op = new bytes32[](3 * nxt.length); bytes32 p = p0;
        for (uint256 i = 0; i < nxt.length; i++) { bytes32 hs = _hash(_in(h0 + uint64(i)), nxt[i]); hd = abi.encodePacked(hd, h0 + uint64(i), p, hs, NET);
            op[3 * i] = _in(h0 + uint64(i)); op[3 * i + 1] = nxt[i]; op[3 * i + 2] = CLAIM; p = hs; }
    }
    function _com(bytes32[6] memory k1, bytes32[6] memory k2, uint256 n) internal pure returns (bytes32[] memory c) {
        c = new bytes32[](6 * n); for (uint256 i = 0; i < 6; i++) { c[i] = k1[i]; if (n > 1) c[6 + i] = k2[i]; }
    }
    function _n(bytes32 a) internal pure returns (bytes32[] memory x) { x = new bytes32[](1); x[0] = a; }
    function _n2(bytes32 a, bytes32 c) internal pure returns (bytes32[] memory x) { x = new bytes32[](2); x[0] = a; x[1] = c; }
    function _submit(bytes32 s, bytes memory hd, bytes32[] memory c, bytes32[] memory op) internal { m.prove(s, hd, c); b.submitHeaders(s, hd, c, op); }

    function testRootsMatchChainFormat() public view { assertTrue(rA != rB && rB != rC && rA != bytes32(0)); assertEq(b.nextRoot(), rA); }
    function testRotationAcrossBatches() public {
        (bytes memory hd, bytes32[] memory op) = _seg(101, G, _n2(rA, rB));          // 101 by A (-> A), 102 by A (-> B)
        _submit("s1", hd, _com(A, A, 2), op); assertEq(b.tipHeight(), 102); assertEq(b.nextRoot(), rB);
        (hd, op) = _seg(103, b.tipHash(), _n(rC)); _submit("s2", hd, _com(B, B, 1), op);  // 103 by B (-> C)
        assertEq(b.nextRoot(), rC);
    }
    function testRotationInsideOneBatch() public {
        (bytes memory hd, bytes32[] memory op) = _seg(101, G, _n2(rB, rC));          // 101 by A (-> B), 102 by B (-> C)
        _submit("s", hd, _com(A, B, 2), op); assertEq(b.nextRoot(), rC);
    }
    function testWrongCommitteeRejected() public {
        (bytes memory hd, bytes32[] memory op) = _seg(101, G, _n(rB)); m.prove("s", hd, _com(B, B, 1));
        vm.expectRevert(bytes("committee")); b.submitHeaders("s", hd, _com(B, B, 1), op);
    }
    function testOldCommitteeAfterRotationRejected() public {
        (bytes memory hd, bytes32[] memory op) = _seg(101, G, _n2(rB, rC)); m.prove("s", hd, _com(A, A, 2));   // 102 must be signed by B
        vm.expectRevert(bytes("committee")); b.submitHeaders("s", hd, _com(A, A, 2), op);
    }
    function testCommitteeOrderMatters() public {
        bytes32[6] memory A2 = A; (A2[0], A2[1]) = (A[1], A[0]);
        (bytes memory hd, bytes32[] memory op) = _seg(101, G, _n(rA)); m.prove("s", hd, _com(A2, A2, 1));
        vm.expectRevert(bytes("committee")); b.submitHeaders("s", hd, _com(A2, A2, 1), op);
    }
    function testForgedNextRootRejected() public {
        (bytes memory hd, bytes32[] memory op) = _seg(101, G, _n(rA)); op[1] = rC;   // submitter claims a different next committee
        m.prove("s", hd, _com(A, A, 1)); vm.expectRevert(bytes("opening")); b.submitHeaders("s", hd, _com(A, A, 1), op);
    }
    function testUnregisteredKeyRejected() public {
        bytes32[6] memory X = A; X[3] = keccak256("unregistered");
        (bytes memory hd, bytes32[] memory op) = _seg(101, G, _n(rA)); m.prove("s", hd, _com(X, X, 1));
        vm.expectRevert(bytes("key not registered")); b.submitHeaders("s", hd, _com(X, X, 1), op);
    }
    function testBadCoefficientKeyRejected() public { bytes memory h = _poly(99); h[0] = 0xff; vm.expectRevert(bytes("coef")); b.registerKey(h); }
    function testBrokenChainInBatchRejected() public {
        (bytes memory hd, bytes32[] memory op) = _seg(101, G, _n2(rA, rA)); hd[76 + 8] = bytes1(uint8(hd[76 + 8]) ^ 1);
        m.prove("s", hd, _com(A, A, 2)); vm.expectRevert(bytes("parent")); b.submitHeaders("s", hd, _com(A, A, 2), op);
    }
    function testBrokenChainFromTipRejected() public {
        (bytes memory hd, bytes32[] memory op) = _seg(101, keccak256("fork"), _n(rA)); m.prove("s", hd, _com(A, A, 1));
        vm.expectRevert(bytes("parent")); b.submitHeaders("s", hd, _com(A, A, 1), op);
    }
    function testSkippedHeightRejected() public {
        (bytes memory hd, bytes32[] memory op) = _seg(101, G, _n2(rA, rA)); hd[76 + 7] = bytes1(uint8(103));
        m.prove("s", hd, _com(A, A, 2)); vm.expectRevert(bytes("height")); b.submitHeaders("s", hd, _com(A, A, 2), op);
    }
    function testSkippedHeightFromTipRejected() public {
        (bytes memory hd, bytes32[] memory op) = _seg(102, G, _n(rA)); m.prove("s", hd, _com(A, A, 1));
        vm.expectRevert(bytes("height")); b.submitHeaders("s", hd, _com(A, A, 1), op);
    }
    function testReplaySameSessionRejected() public {
        (bytes memory hd, bytes32[] memory op) = _seg(101, G, _n(rA)); _submit("s", hd, _com(A, A, 1), op);
        vm.expectRevert(bytes("replay")); b.submitHeaders("s", hd, _com(A, A, 1), op);
    }
    function testReplayReprovedHeadersRejected() public {
        (bytes memory hd, bytes32[] memory op) = _seg(101, G, _n(rA)); _submit("s1", hd, _com(A, A, 1), op);
        m.prove("s2", hd, _com(A, A, 1)); vm.expectRevert(bytes("height")); b.submitHeaders("s2", hd, _com(A, A, 1), op);
    }
    function testUnverifiedSessionRejected() public {
        (bytes memory hd, bytes32[] memory op) = _seg(101, G, _n(rA)); vm.expectRevert(bytes("not accepted")); b.submitHeaders("nope", hd, _com(A, A, 1), op);
    }
    function testHeadersNotProvenRejected() public {
        (bytes memory hd, bytes32[] memory op) = _seg(101, G, _n(rA)); m.prove("s", hd, _com(A, A, 1));
        bytes memory other = abi.encodePacked(hd); other[50] = bytes1(uint8(other[50]) ^ 1);
        vm.expectRevert(bytes("headers")); b.submitHeaders("s", other, _com(A, A, 1), op);
    }
    function testWrongNetworkRejected() public {
        bytes32 hs = _hash(_in(101), rA); bytes memory hd = abi.encodePacked(uint64(101), G, hs, uint32(2301));
        bytes32[] memory op = new bytes32[](3); op[0] = _in(101); op[1] = rA; op[2] = CLAIM;
        m.prove("s", hd, _com(A, A, 1)); vm.expectRevert(bytes("network")); b.submitHeaders("s", hd, _com(A, A, 1), op);
    }
    function testCommitteeSetMismatchRejected() public {
        (bytes memory hd, bytes32[] memory op) = _seg(101, G, _n(rA)); m.prove("s", hd, _com(B, B, 1));
        vm.expectRevert(bytes("committee set")); b.submitHeaders("s", hd, _com(A, A, 1), op);
    }
    function testOpensLengthRejected() public {
        (bytes memory hd,) = _seg(101, G, _n(rA)); m.prove("s", hd, _com(A, A, 1));
        vm.expectRevert(bytes("opens len")); b.submitHeaders("s", hd, _com(A, A, 1), new bytes32[](2));
    }
}

/// end to end with the real StarkVerifierW2, a real full-size proof of Falcon testnet headers 353131 -> 353132 and their real openings and
/// committee keys (proofs/real_bridge.json: public h polynomials, inner_hash / next_committee_root / claim_root, genesis root = 353131's
/// current_committee_root). Defaults are the canonical N=6 batch (353131..353136): STARK_REAL_PAIR selects the proof (default proofs/r8_n6.json) and STARK_BRIDGE_JSON the openings (default proofs/rb_6.json). Other sizes: e.g. the 2-header pair is proofs/r4_r2r.json + proofs/real_bridge.json.
contract FalconStarkBridgeE2E is LoaderW2 {
    bytes32[] op;
    function _e2e() internal returns (FalconStarkBridge br, bytes32 session) {
        uint256[4] memory prm; StarkVerifierW2.Proof memory p; (p, prm) = _load(vm.envOr("STARK_REAL_PAIR", string("proofs/r8_n6.json")));
        StarkVerifierW2 v = _deploy(prm); session = v.verify(p); v.verifyTx(p); assertTrue(v.accepted(session));
        string memory j = vm.readFile(vm.envOr("STARK_BRIDGE_JSON", string("proofs/rb_6.json")));
        bytes[] memory hs = vm.parseJsonBytesArray(j, ".h"); op = vm.parseJsonBytes32Array(j, ".open");
        bytes memory h = hdrData; uint64 h0; bytes32 p0; assembly { h0 := shr(192, mload(add(h, 32))) p0 := mload(add(h, 40)) }
        assertEq(h0, 353131);
        if (keccak256(bytes(vm.envOr("STARK_REAL_PAIR", string("proofs/r8_n6.json")))) == keccak256("proofs/r8_n6.json"))
            assertEq(hdrData.length / 76, 6, "canonical batch is 6 headers");
        br = new FalconStarkBridge(IStarkW2Headers(address(v)), 2300, h0 - 1, p0, vm.parseJsonBytes32(j, ".root0"));
        for (uint256 i = 0; i < hs.length; i++) assertEq(br.registerKey(hs[i]), com[i]);   // the proof's committee key hashes = these real keys
    }
    function testE2ECanonicalBatchAcceptedWithRotation() public {
        (FalconStarkBridge br, bytes32 s) = _e2e();
        assertEq(br.committeeRoot(com, 1), op[1]);   // 353132's committee root = 353131's opened next_committee_root (1aacee70..)
        uint256 g = gasleft(); br.submitHeaders(s, hdrData, com, op); emit log_named_uint("bridge submitHeaders gas (in-EVM)", g - gasleft());
        uint256 nh = hdrData.length / 76; assertEq(br.tipHeight(), 353130 + nh); assertEq(br.nextRoot(), op[3 * nh - 2]);
        vm.expectRevert(bytes("replay")); br.submitHeaders(s, hdrData, com, op);
    }
    function testE2EWrongGenesisCommitteeRejected() public {
        (FalconStarkBridge br, bytes32 s) = _e2e();
        FalconStarkBridge b2 = new FalconStarkBridge(br.verifier(), 2300, 353130, br.tipHash(), op[1]);   // claims 353132's committee signs 353131
        bytes[] memory hs = vm.parseJsonBytesArray(vm.readFile(vm.envOr("STARK_BRIDGE_JSON", string("proofs/rb_6.json"))), ".h"); for (uint256 i = 0; i < hs.length; i++) b2.registerKey(hs[i]);
        vm.expectRevert(bytes("committee")); b2.submitHeaders(s, hdrData, com, op); br;
    }
    function testE2EForgedNextRootRejected() public {
        (FalconStarkBridge br, bytes32 s) = _e2e(); op[1] = op[4];
        vm.expectRevert(bytes("opening")); br.submitHeaders(s, hdrData, com, op);
    }
    // ---- round 9: N=6 bridge cheats ----
    function testE2EMiddleOpeningForgedRejected() public {
        (FalconStarkBridge br, bytes32 s) = _e2e(); op[3 * 3 + 1] = op[1];   // header 4's next_committee_root replaced
        vm.expectRevert(); br.submitHeaders(s, hdrData, com, op);
    }
    function testE2ELastOpeningForgedRejected() public {
        (FalconStarkBridge br, bytes32 s) = _e2e(); op[3 * 5] = op[0];   // last header's inner_hash replaced
        vm.expectRevert(bytes("opening")); br.submitHeaders(s, hdrData, com, op);
    }
    function testE2ESkippedHeightRejected() public {
        (FalconStarkBridge br, bytes32 s) = _e2e();
        FalconStarkBridge b2 = new FalconStarkBridge(br.verifier(), 2300, 353131, bytes32(hdrData.length), vm.parseJsonBytes32(vm.readFile(vm.envOr("STARK_BRIDGE_JSON", string("proofs/rb_6.json"))), ".root0"));
        vm.expectRevert(bytes("height")); b2.submitHeaders(s, hdrData, com, op);   // tip is already 353131: the batch starts at 353131
    }
    function testE2EWrongNetworkRejected() public {
        (FalconStarkBridge br, bytes32 s) = _e2e();
        bytes memory h = hdrData; uint64 h0; bytes32 p0; assembly { h0 := shr(192, mload(add(h, 32))) p0 := mload(add(h, 40)) }
        FalconStarkBridge b2 = new FalconStarkBridge(br.verifier(), 9999, h0 - 1, p0, vm.parseJsonBytes32(vm.readFile(vm.envOr("STARK_BRIDGE_JSON", string("proofs/rb_6.json"))), ".root0"));
        vm.expectRevert(bytes("network")); b2.submitHeaders(s, hdrData, com, op);
    }
    function testE2EShortOpeningsRejected() public {
        (FalconStarkBridge br, bytes32 s) = _e2e(); bytes32[] memory o2 = new bytes32[](op.length - 3); for (uint256 i = 0; i < o2.length; i++) o2[i] = op[i];
        vm.expectRevert(bytes("opens len")); br.submitHeaders(s, hdrData, com, o2);
    }
    function testE2ERejectsAlteredHeaders() public {
        (FalconStarkBridge br, bytes32 s) = _e2e(); bytes memory h = hdrData; h[50] = bytes1(uint8(h[50]) ^ 1);
        vm.expectRevert(bytes("headers")); br.submitHeaders(s, h, com, op);
    }
}
