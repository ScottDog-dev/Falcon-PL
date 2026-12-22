// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {FriVerifier} from "../src/FriVerifier.sol";
import {FM31Seeds} from "../src/FM31Seeds.sol";
import {KoalaBear} from "../src/KoalaBear.sol";

interface Vm {
    function readFileBinary(string calldata path) external view returns (bytes memory);
}

contract FriVerifierTest {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    FriVerifier internal fri;

    function setUp() public {
        fri = new FriVerifier();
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

    function _toMontLE(bytes memory raw, uint256 off, uint256 count) internal pure returns (bytes memory out) {
        out = new bytes(count * 4);
        for (uint256 i = 0; i < count; i++) {
            uint256 o = off + i * 4;
            uint256 v = uint256(uint8(raw[o]))
                | (uint256(uint8(raw[o + 1])) << 8)
                | (uint256(uint8(raw[o + 2])) << 16)
                | (uint256(uint8(raw[o + 3])) << 24);
            uint256 m = mulmod(v, 0x01fffffe, 0x7f000001);
            out[i * 4] = bytes1(uint8(m));
            out[i * 4 + 1] = bytes1(uint8(m >> 8));
            out[i * 4 + 2] = bytes1(uint8(m >> 16));
            out[i * 4 + 3] = bytes1(uint8(m >> 24));
        }
    }

    function _sampleEF(bytes32 state) internal pure returns (uint256 ef) {
        uint256 w = uint256(state);
        uint256 bufIdx = 0;
        uint256[5] memory cs;
        for (uint256 k = 0; k < 5; k++) {
            while (true) {
                if (bufIdx == 8) {
                    state = keccak256(abi.encodePacked(state));
                    w = uint256(state);
                    bufIdx = 0;
                }
                uint256 v = (w >> (32 * bufIdx)) & 0x7fffffff;
                bufIdx++;
                if (v < KoalaBear.P) { cs[k] = v; break; }
            }
        }
        ef = KoalaBear.packEF(cs[0], cs[1], cs[2], cs[3], cs[4]);
    }

    function _sampleQueries(bytes32 out12, uint256 nQ, uint8 logMaxH) internal pure returns (uint32[] memory qs) {
        qs = new uint32[](nQ);
        uint256 mask = (uint256(1) << logMaxH) - 1;
        uint256 w0 = uint256(out12);
        uint256 idx = 0;
        for (uint256 i = 0; i < 7 && idx < nQ; i++) qs[idx++] = uint32((w0 >> (32 * (i + 1))) & mask);
        if (idx < nQ) {
            bytes32 out13 = keccak256(abi.encodePacked(out12));
            uint256 w1 = uint256(out13);
            for (uint256 i = 0; i < 8 && idx < nQ; i++) qs[idx++] = uint32((w1 >> (32 * i)) & mask);
            if (idx < nQ) {
                bytes32 out14 = keccak256(abi.encodePacked(out13));
                uint256 w2 = uint256(out14);
                for (uint256 i = 0; i < 7 && idx < nQ; i++) qs[idx++] = uint32((w2 >> (32 * i)) & mask);
            }
        }
    }

    function _verifyFriVector(string memory dir, bytes32 preRoot, uint8 lb, uint8 nQ, bytes memory friSeed) internal view {
        bytes memory proof = vm.readFileBinary(string.concat(dir, "/honest_proof.bin"));
        bytes memory pubRaw = vm.readFileBinary(string.concat(dir, "/public_anchors.bin"));
        bytes memory hdr = _slice(proof, 0, 55900);

        bytes32 mainRoot; bytes32 permRoot; bytes32 quotRoot;
        assembly ("memory-safe") {
            mainRoot := mload(add(hdr, 32))
            permRoot := mload(add(hdr, 64))
            quotRoot := mload(add(hdr, 96))
        }
        bytes32[6] memory commitRoots;
        for (uint256 r = 0; r < 6; r++) {
            bytes32 cr;
            assembly ("memory-safe") { cr := mload(add(add(hdr, 32), add(55664, mul(r, 32)))) }
            commitRoots[r] = cr;
        }
        uint256 finalPoly = KoalaBear.packEF(
            _u32LE(hdr, 55880), _u32LE(hdr, 55884), _u32LE(hdr, 55888), _u32LE(hdr, 55892), _u32LE(hdr, 55896)
        );

        bytes32 out0 = keccak256(abi.encodePacked(FM31Seeds.BATCH_PREFIX, mainRoot, _toMontLE(pubRaw, 0, 131), preRoot));
        bytes32 out1 = keccak256(abi.encodePacked(out0));
        bytes32 out2 = keccak256(abi.encodePacked(out1, permRoot, _toMontLE(hdr, 124, 30)));
        bytes32 out3 = keccak256(abi.encodePacked(out2, quotRoot));
        uint256 zeta = _sampleEF(out3);
        bytes32 out4 = keccak256(abi.encodePacked(out3, FM31Seeds.PCS_SEED, _toMontLE(hdr, 244, 13855)));
        uint256 alphaFri = _sampleEF(out4);

        uint256[6] memory betas;
        bytes32 st = keccak256(abi.encodePacked(out4, friSeed, commitRoots[0]));
        betas[0] = _sampleEF(st);
        for (uint256 r = 1; r < 6; r++) {
            st = keccak256(abi.encodePacked(st, commitRoots[r]));
            betas[r] = _sampleEF(st);
        }
        bytes32 out11 = keccak256(abi.encodePacked(st, _toMontLE(hdr, 55880, 5)));
        bytes32 out12 = keccak256(abi.encodePacked(out11, _toMontLE(hdr, 108, 1)));

        uint32[] memory qs = _sampleQueries(out12, nQ, 16 + lb);

        (uint256[36] memory aOff, uint256[36] memory sZ) = fri.computeSumAtZ(hdr, alphaFri);

        uint256 off0 = 55900;
        uint256 off1 = _batchEnd(proof, off0);
        uint256 off2 = _batchEnd(proof, off1);
        uint256 off3 = _batchEnd(proof, off2);
        uint256 offC = _batchEnd(proof, off3);

        uint256[] memory ro = new uint256[](0);
        ro = fri.verifyBatchAndAccumulateRo(0, _slice(proof, off0, off1 - off0), mainRoot, qs, lb, alphaFri, zeta, aOff, sZ, ro);
        ro = fri.verifyBatchAndAccumulateRo(1, _slice(proof, off1, off2 - off1), quotRoot, qs, lb, alphaFri, zeta, aOff, sZ, ro);
        ro = fri.verifyBatchAndAccumulateRo(2, _slice(proof, off2, off3 - off2), preRoot,  qs, lb, alphaFri, zeta, aOff, sZ, ro);
        ro = fri.verifyBatchAndAccumulateRo(3, _slice(proof, off3, offC - off3), permRoot, qs, lb, alphaFri, zeta, aOff, sZ, ro);

        fri.verifyCommitAndFold(_slice(proof, offC, proof.length - offC), commitRoots, betas, finalPoly, qs, lb, ro);
    }

    function testFriAll3HonestVectors() public view {
        _verifyFriVector("vectors_nh2", 0x66b3d5bcada59d75d480a904ccba84d3fb9ed450c2d89ec0767a615a922570d2, 5, 22, FM31Seeds.FRI_SEED);
        _verifyFriVector("vectors",     0x19355fccd2d97d561c30c8a011a63285377a576807d74b6cff277cb020b41428, 5, 22, FM31Seeds.FRI_SEED);
        bytes memory friSeed8 = hex"73feff0ca050985f7366190c2dffff52000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000090ad675ea634e15ee64aa10c6eb143919f4dd653589f14a3d554a4109e65f7503cd2f7cc0afa63fea82dc14000000003fffff40e0efff1f0000000000000000f0ffff0fe0efff1f0000000000000000faffff05e0efff1f0000000000000000feffff01e0efff1f0000000000000000faffff05e0efff1f0000000000000000faffff05e0efff1f0000000000000000faffff05e0efff1f0000000000000000faffff05e0efff1f0000000000000000f6fdfe09";
        _verifyFriVector("vectors_lb8", 0x60fc023bc8f5c3c8729e1e36fe77fae427d8f246250d6836cdb1d864f884f97d, 8, 15, friSeed8);
    }
}
