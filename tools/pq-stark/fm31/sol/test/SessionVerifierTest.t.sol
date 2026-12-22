// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {FM31Seeds} from "../src/FM31Seeds.sol";
import {KeccakMerkle} from "../src/KeccakMerkle.sol";
import {FalconChainSessionVerifier} from "../src/FalconChainSessionVerifier.sol";

interface Vm {
    function readFileBinary(string calldata path) external view returns (bytes memory);
    function expectRevert() external;
    function expectRevert(bytes4 revertData) external;
    function prank(address msgSender) external;
}

contract SessionVerifierTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    bytes32 constant PRE_ROOT_12 = 0x19355fccd2d97d561c30c8a011a63285377a576807d74b6cff277cb020b41428;

    FalconChainSessionVerifier sv;
    bytes proof12;
    uint32[131] anchors12;

    // Sliced sections of proof12
    bytes secHeaderOOD;
    bytes secBatch0;
    bytes secBatch1;
    bytes secBatch2;
    bytes secBatch3;
    bytes secCommit;

    function setUp() public {
        sv = new FalconChainSessionVerifier(PRE_ROOT_12, 5, 22, 25, FM31Seeds.FRI_SEED);
        proof12 = vm.readFileBinary("vectors/honest_proof.bin");
        bytes memory ancRaw = vm.readFileBinary("vectors/public_anchors.bin");
        for (uint256 i = 0; i < 131; i++) {
            uint256 aOff = i * 4;
            anchors12[i] = uint32(uint8(ancRaw[aOff]))
                | (uint32(uint8(ancRaw[aOff + 1])) << 8)
                | (uint32(uint8(ancRaw[aOff + 2])) << 16)
                | (uint32(uint8(ancRaw[aOff + 3])) << 24);
        }
        secHeaderOOD = _slice(proof12, 0, 55900);
        uint256 off = 55900;
        uint256 b0End = _skipInputBatch(proof12, off);
        secBatch0 = _slice(proof12, off, b0End); off = b0End;
        uint256 b1End = _skipInputBatch(proof12, off);
        secBatch1 = _slice(proof12, off, b1End); off = b1End;
        uint256 b2End = _skipInputBatch(proof12, off);
        secBatch2 = _slice(proof12, off, b2End); off = b2End;
        uint256 b3End = _skipInputBatch(proof12, off);
        secBatch3 = _slice(proof12, off, b3End); off = b3End;
        secCommit = _slice(proof12, off, proof12.length);
    }

    function testSessionFullHonest12Header() public {
        bytes32 sid = sv.startSession(secHeaderOOD, anchors12, 1);
        sv.verifyMainBatch(sid, secBatch0);
        sv.verifyQuotAndPreBatches(sid, secBatch1, secBatch2);
        sv.verifyPermBatch(sid, secBatch3);
        require(sv.finalizeSession(sid, secCommit), "finalize failed");
        require(sv.verifiedProofs(sid), "not verified");
    }

    function testSessionRejectTruncatedAndExtendedHeader() public {
        bytes memory trunc = _slice(secHeaderOOD, 0, secHeaderOOD.length - 1);
        vm.expectRevert(FalconChainSessionVerifier.InvalidProofLength.selector);
        sv.startSession(trunc, anchors12, 2);

        bytes memory ext = bytes.concat(secHeaderOOD, hex"00");
        vm.expectRevert(FalconChainSessionVerifier.InvalidProofLength.selector);
        sv.startSession(ext, anchors12, 3);
    }

    function testSessionRejectTruncatedAndExtendedBatch() public {
        bytes32 sid = sv.startSession(secHeaderOOD, anchors12, 4);
        bytes memory trunc = _slice(secBatch0, 0, secBatch0.length - 1);
        vm.expectRevert();
        sv.verifyMainBatch(sid, trunc);

        bytes memory ext = bytes.concat(secBatch0, hex"00");
        vm.expectRevert(FalconChainSessionVerifier.InvalidProofLength.selector);
        sv.verifyMainBatch(sid, ext);
    }

    function testSessionRejectTruncatedAndExtendedCommit() public {
        bytes32 sid = sv.startSession(secHeaderOOD, anchors12, 5);
        sv.verifyMainBatch(sid, secBatch0);
        sv.verifyQuotAndPreBatches(sid, secBatch1, secBatch2);
        sv.verifyPermBatch(sid, secBatch3);

        bytes memory trunc = _slice(secCommit, 0, secCommit.length - 1);
        vm.expectRevert();
        sv.finalizeSession(sid, trunc);

        bytes memory ext = bytes.concat(secCommit, hex"00");
        vm.expectRevert(FalconChainSessionVerifier.InvalidProofLength.selector);
        sv.finalizeSession(sid, ext);
    }

    function testSessionRejectSkippingBatch() public {
        bytes32 sid = sv.startSession(secHeaderOOD, anchors12, 6);
        sv.verifyMainBatch(sid, secBatch0);
        // Skip quot/pre and perm -> must revert!
        vm.expectRevert();
        sv.finalizeSession(sid, secCommit);
    }

    function testSessionRejectWrongSenderAndReplay() public {
        bytes32 sid = sv.startSession(secHeaderOOD, anchors12, 7);
        vm.prank(address(0xdead));
        vm.expectRevert(FalconChainSessionVerifier.UnauthorizedSubmitter.selector);
        sv.verifyMainBatch(sid, secBatch0);

        sv.verifyMainBatch(sid, secBatch0);
        vm.expectRevert(FalconChainSessionVerifier.BatchAlreadyVerified.selector);
        sv.verifyMainBatch(sid, secBatch0);
    }

    function testSessionRejectTamperedPreprocessedOpening() public {
        bytes32 sid = sv.startSession(secHeaderOOD, anchors12, 8);
        bytes memory badPre = _slice(secBatch2, 0, secBatch2.length);
        badPre[100] = bytes1(uint8(badPre[100]) ^ 0x01);
        vm.expectRevert();
        sv.verifyQuotAndPreBatches(sid, secBatch1, badPre);
    }

    
    function testSessionFullHonest12HeaderLb8() public {
        bytes memory friSeed8 = hex"73feff0ca050985f7366190c2dffff52000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000090ad675ea634e15ee64aa10c6eb143919f4dd653589f14a3d554a4109e65f7503cd2f7cc0afa63fea82dc14000000003fffff40e0efff1f0000000000000000f0ffff0fe0efff1f0000000000000000faffff05e0efff1f0000000000000000feffff01e0efff1f0000000000000000faffff05e0efff1f0000000000000000faffff05e0efff1f0000000000000000faffff05e0efff1f0000000000000000faffff05e0efff1f0000000000000000f6fdfe09";
        FalconChainSessionVerifier sv8 = new FalconChainSessionVerifier(0x60fc023bc8f5c3c8729e1e36fe77fae427d8f246250d6836cdb1d864f884f97d, 8, 15, 20, friSeed8);
        bytes memory p8 = vm.readFileBinary("vectors_lb8/honest_proof.bin");
        bytes memory ancRaw = vm.readFileBinary("vectors_lb8/public_anchors.bin");
        uint32[131] memory anc8;
        for (uint256 i = 0; i < 131; i++) {
            uint256 aOff = i * 4;
            anc8[i] = uint32(uint8(ancRaw[aOff]))
                | (uint32(uint8(ancRaw[aOff + 1])) << 8)
                | (uint32(uint8(ancRaw[aOff + 2])) << 16)
                | (uint32(uint8(ancRaw[aOff + 3])) << 24);
        }
        bytes memory hdr = _slice(p8, 0, 55900);
        uint256 o = 55900;
        uint256 e0 = _skipInputBatch(p8, o); bytes memory b0 = _slice(p8, o, e0); o = e0;
        uint256 e1 = _skipInputBatch(p8, o); bytes memory b1 = _slice(p8, o, e1); o = e1;
        uint256 e2 = _skipInputBatch(p8, o); bytes memory b2 = _slice(p8, o, e2); o = e2;
        uint256 e3 = _skipInputBatch(p8, o); bytes memory b3 = _slice(p8, o, e3); o = e3;
        bytes memory com = _slice(p8, o, p8.length);

        bytes32 sid = sv8.startSession(hdr, anc8, 100);
        sv8.verifyMainBatch(sid, b0);
        sv8.verifyQuotAndPreBatches(sid, b1, b2);
        sv8.verifyPermBatch(sid, b3);
        require(sv8.finalizeSession(sid, com), "lb8 finalize failed");
        require(sv8.verifiedProofs(sid), "lb8 not verified");
    }

    function _slice(bytes memory src, uint256 start, uint256 end) private pure returns (bytes memory out) {
        out = new bytes(end - start);
        for (uint256 i = 0; i < end - start; i++) out[i] = src[start + i];
    }

    function _u16(bytes memory b, uint256 off) private pure returns (uint256) {
        return uint256(uint8(b[off])) | (uint256(uint8(b[off + 1])) << 8);
    }

    function _u32(bytes memory b, uint256 off) private pure returns (uint256) {
        return uint256(uint8(b[off])) | (uint256(uint8(b[off + 1])) << 8)
            | (uint256(uint8(b[off + 2])) << 16) | (uint256(uint8(b[off + 3])) << 24);
    }

    function _skipInputBatch(bytes memory b, uint256 off) private pure returns (uint256) {
        uint256 nQ = _u16(b, off);
        uint256 nM = _u16(b, off + 2);
        off += 4;
        for (uint256 q = 0; q < nQ; q++) {
            for (uint256 m = 0; m < nM; m++) {
                uint256 w = _u16(b, off);
                off += 2 + w * 4;
            }
        }
        uint256 nSib = _u32(b, off);
        off += 4 + nSib * 32;
        return off;
    }
}
