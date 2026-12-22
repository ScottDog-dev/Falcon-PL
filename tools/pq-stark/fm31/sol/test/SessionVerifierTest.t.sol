// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {DagBlob0124, DagBlob3, DagBlob5} from "../src/DagBlobs.sol";
import {AirConstraintVerifier} from "../src/AirConstraintVerifier.sol";
import {FriVerifier} from "../src/FriVerifier.sol";
import {FalconChainSessionVerifier} from "../src/FalconChainSessionVerifier.sol";
import {FM31Seeds} from "../src/FM31Seeds.sol";
import {KeccakMerkle} from "../src/KeccakMerkle.sol";
import {LegacySessionVerifierFff83ed} from "./LegacySessionVerifierFff83ed.sol";

interface Vm {
    function readFileBinary(string calldata path) external view returns (bytes memory);
    function expectRevert() external;
    function expectRevert(bytes4 revertData) external;
    function expectRevert(bytes calldata revertData) external;
    function prank(address msgSender) external;
}

contract SessionVerifierTest {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    bytes32 internal constant PRE_ROOT_12_LB5 = 0x19355fccd2d97d561c30c8a011a63285377a576807d74b6cff277cb020b41428;
    bytes32 internal constant PRE_ROOT_12_LB8 = 0x60fc023bc8f5c3c8729e1e36fe77fae427d8f246250d6836cdb1d864f884f97d;
    bytes32 internal constant PRE_ROOT_NH2    = 0x66b3d5bcada59d75d480a904ccba84d3fb9ed450c2d89ec0767a615a922570d2;
    bytes internal constant FRI_SEED_LB8 = hex"73feff0ca050985f7366190c2dffff52000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000090ad675ea634e15ee64aa10c6eb143919f4dd653589f14a3d554a4109e65f7503cd2f7cc0afa63fea82dc14000000003fffff40e0efff1f0000000000000000f0ffff0fe0efff1f0000000000000000faffff05e0efff1f0000000000000000feffff01e0efff1f0000000000000000faffff05e0efff1f0000000000000000faffff05e0efff1f0000000000000000faffff05e0efff1f0000000000000000faffff05e0efff1f0000000000000000f6fdfe09";

    AirConstraintVerifier internal air;
    FriVerifier internal fri;
    FalconChainSessionVerifier internal vLb8;
    FalconChainSessionVerifier internal vLb5;
    FalconChainSessionVerifier internal vNh2;
    LegacySessionVerifierFff83ed internal legacyLb8;

    struct ProofParts {
        bytes hdr;
        bytes b0;
        bytes b1;
        bytes b2;
        bytes b3;
        bytes commit;
        uint32[131] anchors;
    }

    function setUp() public {
        air = new AirConstraintVerifier(address(new DagBlob0124()), address(new DagBlob3()), address(new DagBlob5()));
        fri = new FriVerifier();
        vLb8 = new FalconChainSessionVerifier(PRE_ROOT_12_LB8, 8, 15, 20, FRI_SEED_LB8, address(air), address(fri));
        vLb5 = new FalconChainSessionVerifier(PRE_ROOT_12_LB5, 5, 22, 25, FM31Seeds.FRI_SEED, address(air), address(fri));
        vNh2 = new FalconChainSessionVerifier(PRE_ROOT_NH2,    5, 22, 25, FM31Seeds.FRI_SEED, address(air), address(fri));
        legacyLb8 = new LegacySessionVerifierFff83ed(PRE_ROOT_12_LB8, 8, 15, 20, FRI_SEED_LB8);
    }

    function _slice(bytes memory src, uint256 off, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i = 0; i < len; i++) out[i] = src[off + i];
    }

    function _u16LE(bytes memory b, uint256 off) internal pure returns (uint16) {
        return uint16(uint256(uint8(b[off])) | (uint256(uint8(b[off + 1])) << 8));
    }

    function _u32LE(bytes memory b, uint256 off) internal pure returns (uint32) {
        return uint32(
            uint256(uint8(b[off]))
                | (uint256(uint8(b[off + 1])) << 8)
                | (uint256(uint8(b[off + 2])) << 16)
                | (uint256(uint8(b[off + 3])) << 24)
        );
    }

    function _batchEnd(bytes memory proof, uint256 off) internal pure returns (uint256) {
        uint256 nQ = _u16LE(proof, off);
        uint256 nM = _u16LE(proof, off + 2);
        off += 4;
        for (uint256 q = 0; q < nQ; q++) {
            for (uint256 m = 0; m < nM; m++) {
                uint256 w = _u16LE(proof, off);
                off += 2 + w * 4;
            }
        }
        uint256 nS = _u32LE(proof, off);
        return off + 4 + nS * 32;
    }

    function _loadParts(string memory dir) internal view returns (ProofParts memory p) {
        bytes memory proof = vm.readFileBinary(string.concat(dir, "/honest_proof.bin"));
        bytes memory ancRaw = vm.readFileBinary(string.concat(dir, "/public_anchors.bin"));
        require(ancRaw.length == 524, "bad anchors len");
        for (uint256 i = 0; i < 131; i++) p.anchors[i] = _u32LE(ancRaw, i * 4);
        uint256 off0 = 55900;
        uint256 off1 = _batchEnd(proof, off0);
        uint256 off2 = _batchEnd(proof, off1);
        uint256 off3 = _batchEnd(proof, off2);
        uint256 offC = _batchEnd(proof, off3);
        p.hdr    = _slice(proof, 0, off0);
        p.b0     = _slice(proof, off0, off1 - off0);
        p.b1     = _slice(proof, off1, off2 - off1);
        p.b2     = _slice(proof, off2, off3 - off2);
        p.b3     = _slice(proof, off3, offC - off3);
        p.commit = _slice(proof, offC, proof.length - offC);
    }

    // 1. Honest proofs accepted (5-tx Osaka-safe lb=8, 5-tx lb=5, 5-tx NH=2)
    function testSessionHonest12HeaderLb8() public {
        ProofParts memory p = _loadParts("vectors_lb8");
        bytes[] memory one = new bytes[](1);
        bytes[] memory two = new bytes[](2);
        bytes[] memory empty = new bytes[](0);

        one[0] = p.b1;
        (bytes32 sid, FalconChainSessionVerifier.ContinuationState memory st1) =
            vLb8.startSession(p.hdr, p.anchors, 1, 0x02, one);
        require(!vLb8.verifiedProofs(sid), "must not accept early");

        FalconChainSessionVerifier.ContinuationState memory st2 =
            vLb8.verifyAirConstraints(sid, st1, p.hdr, p.anchors, 0x00, empty);

        two[0] = p.b0; two[1] = p.b2;
        FalconChainSessionVerifier.ContinuationState memory st3 =
            vLb8.continueSession(sid, st2, 0x05, two);

        one[0] = p.b3;
        FalconChainSessionVerifier.ContinuationState memory st4 =
            vLb8.continueSession(sid, st3, 0x08, one);

        bool ok = vLb8.finalizeSession(sid, st4, 0x00, empty, p.commit);
        require(ok && vLb8.verifiedProofs(sid), "lb=8 failed");
        require(vLb8.sessionStateHash(sid) == bytes32(0), "session not cleared");
    }

    function testSessionHonest12HeaderLb5() public {
        ProofParts memory p = _loadParts("vectors");
        bytes[] memory one = new bytes[](1);
        bytes[] memory empty = new bytes[](0);

        one[0] = p.b1;
        (bytes32 sid, FalconChainSessionVerifier.ContinuationState memory st1) =
            vLb5.startSession(p.hdr, p.anchors, 1, 0x02, one);
        FalconChainSessionVerifier.ContinuationState memory st2 =
            vLb5.verifyAirConstraints(sid, st1, p.hdr, p.anchors, 0x00, empty);
        one[0] = p.b0;
        FalconChainSessionVerifier.ContinuationState memory st3 =
            vLb5.continueSession(sid, st2, 0x01, one);
        one[0] = p.b2;
        FalconChainSessionVerifier.ContinuationState memory st4 =
            vLb5.continueSession(sid, st3, 0x04, one);
        one[0] = p.b3;
        FalconChainSessionVerifier.ContinuationState memory st5 =
            vLb5.continueSession(sid, st4, 0x08, one);
        bool ok = vLb5.finalizeSession(sid, st5, 0x00, empty, p.commit);
        require(ok && vLb5.verifiedProofs(sid), "lb=5 failed");
    }

    function testSessionHonest2HeaderNh2() public {
        ProofParts memory p = _loadParts("vectors_nh2");
        bytes[] memory two = new bytes[](2);
        bytes[] memory empty = new bytes[](0);

        two[0] = p.b0; two[1] = p.b1;
        (bytes32 sid, FalconChainSessionVerifier.ContinuationState memory st1) =
            vNh2.startSession(p.hdr, p.anchors, 1, 0x03, two);
        FalconChainSessionVerifier.ContinuationState memory st2 =
            vNh2.verifyAirConstraints(sid, st1, p.hdr, p.anchors, 0x00, empty);
        two[0] = p.b2; two[1] = p.b3;
        FalconChainSessionVerifier.ContinuationState memory st3 =
            vNh2.continueSession(sid, st2, 0x0c, two);
        bool ok = vNh2.finalizeSession(sid, st3, 0x00, empty, p.commit);
        require(ok && vNh2.verifiedProofs(sid), "NH=2 failed");
    }

    // 2. Forgeries accepted by fff83ed and rejected by new code
    function testForgeryCommitSibValAcceptedByFff83edRejectedByNew() public {
        ProofParts memory p = _loadParts("vectors_lb8");
        bytes memory forgedCommit = _slice(p.commit, 0, p.commit.length);
        uint32 bad = (_u32LE(forgedCommit, 4) + 1) % 0x7f000001;
        forgedCommit[4] = bytes1(uint8(bad));
        forgedCommit[5] = bytes1(uint8(bad >> 8));
        forgedCommit[6] = bytes1(uint8(bad >> 16));
        forgedCommit[7] = bytes1(uint8(bad >> 24));

        // Legacy fff83ed ACCEPTS
        bytes32 lSid = legacyLb8.startSession(p.hdr, p.anchors, 99);
        legacyLb8.verifyMainBatch(lSid, p.b0);
        legacyLb8.verifyQuotAndPreBatches(lSid, p.b1, p.b2);
        legacyLb8.verifyPermBatch(lSid, p.b3);
        require(legacyLb8.finalizeSession(lSid, forgedCommit) && legacyLb8.verifiedProofs(lSid), "fff83ed should accept");

        // New verifier REJECTS
        bytes[] memory three = new bytes[](3);
        three[0] = p.b0; three[1] = p.b1; three[2] = p.b2;
        (bytes32 sid, FalconChainSessionVerifier.ContinuationState memory st1) =
            vLb8.startSession(p.hdr, p.anchors, 99, 0x07, three);
        bytes[] memory one = new bytes[](1);
        one[0] = p.b3;
        FalconChainSessionVerifier.ContinuationState memory st2 =
            vLb8.verifyAirConstraints(sid, st1, p.hdr, p.anchors, 0x08, one);
        bytes[] memory empty = new bytes[](0);
        vm.expectRevert(abi.encodeWithSelector(FriVerifier.FriFinalPolyMismatch.selector, uint256(0)));
        vLb8.finalizeSession(sid, st2, 0x00, empty, forgedCommit);
    }

    function testForgeryCommitSibHashAcceptedByFff83edRejectedByNew() public {
        ProofParts memory p = _loadParts("vectors_lb8");
        bytes memory forgedCommit = _slice(p.commit, 0, p.commit.length);
        forgedCommit[308] ^= bytes1(0x01);

        // Legacy fff83ed ACCEPTS
        bytes32 lSid = legacyLb8.startSession(p.hdr, p.anchors, 100);
        legacyLb8.verifyMainBatch(lSid, p.b0);
        legacyLb8.verifyQuotAndPreBatches(lSid, p.b1, p.b2);
        legacyLb8.verifyPermBatch(lSid, p.b3);
        require(legacyLb8.finalizeSession(lSid, forgedCommit) && legacyLb8.verifiedProofs(lSid), "fff83ed should accept");

        // New verifier REJECTS
        bytes[] memory three = new bytes[](3);
        three[0] = p.b0; three[1] = p.b1; three[2] = p.b2;
        (bytes32 sid, FalconChainSessionVerifier.ContinuationState memory st1) =
            vLb8.startSession(p.hdr, p.anchors, 100, 0x07, three);
        bytes[] memory one = new bytes[](1);
        one[0] = p.b3;
        FalconChainSessionVerifier.ContinuationState memory st2 =
            vLb8.verifyAirConstraints(sid, st1, p.hdr, p.anchors, 0x08, one);
        bytes[] memory empty = new bytes[](0);
        vm.expectRevert(abi.encodeWithSelector(FriVerifier.CommitMerkleRootMismatch.selector, uint8(0)));
        vLb8.finalizeSession(sid, st2, 0x00, empty, forgedCommit);
    }

    // 3. Tampering at each stage & state-machine invariants
    function testRejectTamperedHeaderAndAnchors() public {
        ProofParts memory p = _loadParts("vectors_lb8");
        bytes[] memory empty = new bytes[](0);

        vm.expectRevert(FalconChainSessionVerifier.InvalidProofLength.selector);
        vLb8.startSession(_slice(p.hdr, 0, 55899), p.anchors, 1, 0x00, empty);

        uint32 orig0 = p.anchors[0];
        p.anchors[0] = 0x7f000001;
        vm.expectRevert(FalconChainSessionVerifier.NonCanonicalAnchor.selector);
        vLb8.startSession(p.hdr, p.anchors, 2, 0x00, empty);
        p.anchors[0] = orig0;

        uint32 orig130 = p.anchors[130];
        p.anchors[130] = 99;
        vm.expectRevert(FalconChainSessionVerifier.InvalidPowWitness.selector);
        vLb8.startSession(p.hdr, p.anchors, 3, 0x00, empty);
        p.anchors[130] = orig130;

        bytes memory badTerm = _slice(p.hdr, 0, p.hdr.length);
        badTerm[124] ^= bytes1(0x01);
        vm.expectRevert(FalconChainSessionVerifier.LookupTerminalSumNonZero.selector);
        vLb8.startSession(badTerm, p.anchors, 4, 0x00, empty);
    }

    function testRejectTamperedBatchesAndAirBinding() public {
        ProofParts memory p = _loadParts("vectors_lb8");
        bytes[] memory empty = new bytes[](0);
        (bytes32 sid, FalconChainSessionVerifier.ContinuationState memory st) =
            vLb8.startSession(p.hdr, p.anchors, 10, 0x00, empty);

        // Wrong header passed to verifyAirConstraints -> HeaderOrAnchorHashMismatch
        bytes memory badHdr = _slice(p.hdr, 0, p.hdr.length);
        badHdr[244] ^= bytes1(0x01);
        vm.expectRevert(FalconChainSessionVerifier.HeaderOrAnchorHashMismatch.selector);
        vLb8.verifyAirConstraints(sid, st, badHdr, p.anchors, 0x00, empty);

        // Tampered preprocessed opening (batch 2)
        bytes memory badPre = _slice(p.b2, 0, p.b2.length);
        badPre[6] ^= bytes1(0x01);
        bytes[] memory one = new bytes[](1);
        one[0] = badPre;
        vm.expectRevert(KeccakMerkle.MerkleRootMismatch.selector);
        vLb8.continueSession(sid, st, 0x04, one);

        // Extended main batch
        bytes memory extB0 = new bytes(p.b0.length + 1);
        for (uint256 i = 0; i < p.b0.length; i++) extB0[i] = p.b0[i];
        one[0] = extB0;
        vm.expectRevert(FriVerifier.InvalidBatchLength.selector);
        vLb8.continueSession(sid, st, 0x01, one);
    }

    function testRejectSkippingAirOrBatchesStateTamperAndReplay() public {
        ProofParts memory p = _loadParts("vectors_lb8");
        bytes[] memory two = new bytes[](2);
        bytes[] memory empty = new bytes[](0);
        two[0] = p.b0; two[1] = p.b1;
        (bytes32 sid, FalconChainSessionVerifier.ContinuationState memory st1) =
            vLb8.startSession(p.hdr, p.anchors, 20, 0x03, two);

        two[0] = p.b2; two[1] = p.b3;
        FalconChainSessionVerifier.ContinuationState memory stAllBatches =
            vLb8.continueSession(sid, st1, 0x0c, two);

        // 1. Skipping AIR constraints (mask == 0x0f, missing 0x10) -> MissingChecks(0x0f)
        vm.expectRevert(abi.encodeWithSelector(FalconChainSessionVerifier.MissingChecks.selector, uint8(0x0f)));
        vLb8.finalizeSession(sid, stAllBatches, 0x00, empty, p.commit);

        // 2. Tampered ContinuationState (forged verifiedMask = 0x1f or tampered ro)
        stAllBatches.verifiedMask = 0x1f;
        vm.expectRevert(FalconChainSessionVerifier.InvalidSessionState.selector);
        vLb8.finalizeSession(sid, stAllBatches, 0x00, empty, p.commit);
        stAllBatches.verifiedMask = 0x0f;

        stAllBatches.ro[0] ^= 1;
        vm.expectRevert(FalconChainSessionVerifier.InvalidSessionState.selector);
        vLb8.finalizeSession(sid, stAllBatches, 0x00, empty, p.commit);
        stAllBatches.ro[0] ^= 1;

        // 3. Wrong sender on verifyAirConstraints
        vm.prank(address(0xBEEF));
        vm.expectRevert(FalconChainSessionVerifier.UnauthorizedSubmitter.selector);
        vLb8.verifyAirConstraints(sid, stAllBatches, p.hdr, p.anchors, 0x00, empty);

        // 4. Cross-proof session mixing
        (bytes32 sid2,) = vLb8.startSession(p.hdr, p.anchors, 21, 0x00, empty);
        vm.expectRevert(FalconChainSessionVerifier.InvalidSessionState.selector);
        vLb8.verifyAirConstraints(sid2, stAllBatches, p.hdr, p.anchors, 0x00, empty);

        // 5. Legitimate AIR + finalize succeeds, then replay fails
        FalconChainSessionVerifier.ContinuationState memory stReady =
            vLb8.verifyAirConstraints(sid, stAllBatches, p.hdr, p.anchors, 0x00, empty);
        require(vLb8.finalizeSession(sid, stReady, 0x00, empty, p.commit), "legit finalize failed");

        vm.expectRevert(FalconChainSessionVerifier.InvalidSessionState.selector);
        vLb8.finalizeSession(sid, stReady, 0x00, empty, p.commit);
    }
}
