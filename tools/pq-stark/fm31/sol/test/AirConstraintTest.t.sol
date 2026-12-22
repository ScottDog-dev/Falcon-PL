// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {DagBlob0124, DagBlob3, DagBlob5} from "../src/DagBlobs.sol";
import {AirConstraintVerifier} from "../src/AirConstraintVerifier.sol";
import {FM31Seeds} from "../src/FM31Seeds.sol";
import {KoalaBear} from "../src/KoalaBear.sol";

interface Vm {
    function readFileBinary(string calldata path) external view returns (bytes memory);
    function expectRevert(bytes calldata revertData) external;
}

contract AirConstraintTest {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    AirConstraintVerifier internal air;
    event GasMeasured(string label, uint256 gasUsed);

    function setUp() public {
        address b0124 = address(new DagBlob0124());
        address b3    = address(new DagBlob3());
        address b5    = address(new DagBlob5());
        air = new AirConstraintVerifier(b0124, b3, b5);
    }

    function _loadAnchors(string memory path) internal view returns (uint32[131] memory a) {
        bytes memory raw = vm.readFileBinary(path);
        require(raw.length == 524, "anchors len");
        for (uint256 i = 0; i < 131; i++) {
            uint256 o = i * 4;
            a[i] = uint32(
                uint256(uint8(raw[o]))
                    | (uint256(uint8(raw[o + 1])) << 8)
                    | (uint256(uint8(raw[o + 2])) << 16)
                    | (uint256(uint8(raw[o + 3])) << 24)
            );
        }
    }

    function _sampleEF(bytes32 state) internal pure returns (uint256 ef, bytes32 nextState) {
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
        nextState = state;
    }

    function _sampleTwoEF(bytes32 state) internal pure returns (uint256 ef0, uint256 ef1, bytes32 nextState) {
        uint256 w = uint256(state);
        uint256 bufIdx = 0;
        uint256[10] memory cs;
        for (uint256 k = 0; k < 10; k++) {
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
        ef0 = KoalaBear.packEF(cs[0], cs[1], cs[2], cs[3], cs[4]);
        ef1 = KoalaBear.packEF(cs[5], cs[6], cs[7], cs[8], cs[9]);
        nextState = state;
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

    function _verifyVector(string memory dir, bytes32 preRoot) internal {
        bytes memory proof = vm.readFileBinary(string.concat(dir, "/honest_proof.bin"));
        bytes memory hdr = new bytes(55900);
        for (uint256 i = 0; i < 55900; i++) hdr[i] = proof[i];
        uint32[131] memory anchors = _loadAnchors(string.concat(dir, "/public_anchors.bin"));
        bytes memory pubRaw = vm.readFileBinary(string.concat(dir, "/public_anchors.bin"));

        bytes32 mainRoot;
        bytes32 permRoot;
        bytes32 quotRoot;
        assembly {
            mainRoot := mload(add(hdr, 32))
            permRoot := mload(add(hdr, 64))
            quotRoot := mload(add(hdr, 96))
        }
        bytes32 out0 = keccak256(abi.encodePacked(FM31Seeds.BATCH_PREFIX, mainRoot, _toMontLE(pubRaw, 0, 131), preRoot));
        (uint256 busAlpha, uint256 busBeta, bytes32 out1) = _sampleTwoEF(out0);
        bytes32 out2 = keccak256(abi.encodePacked(out1, permRoot, _toMontLE(hdr, 124, 30)));
        (uint256 alphaAir,) = _sampleEF(out2);
        bytes32 out3 = keccak256(abi.encodePacked(out2, quotRoot));
        (uint256 zeta,) = _sampleEF(out3);

        uint256 g0 = gasleft();
        air.verifyAllConstraints(hdr, anchors, busAlpha, busBeta, alphaAir, zeta);
        uint256 g1 = gasleft();
        emit GasMeasured(dir, g0 - g1);
    }

    function testAirAll3HonestVectors() public {
        _verifyVector("vectors_nh2", 0x66b3d5bcada59d75d480a904ccba84d3fb9ed450c2d89ec0767a615a922570d2);
        _verifyVector("vectors",     0x19355fccd2d97d561c30c8a011a63285377a576807d74b6cff277cb020b41428);
        _verifyVector("vectors_lb8", 0x60fc023bc8f5c3c8729e1e36fe77fae427d8f246250d6836cdb1d864f884f97d);
    }

    function testAirRejectsTamperedOodAndPublicAnchor() public {
        bytes memory proof = vm.readFileBinary("vectors_lb8/honest_proof.bin");
        bytes memory hdr = new bytes(55900);
        for (uint256 i = 0; i < 55900; i++) hdr[i] = proof[i];
        uint32[131] memory anchors = _loadAnchors("vectors_lb8/public_anchors.bin");
        bytes memory pubRaw = vm.readFileBinary("vectors_lb8/public_anchors.bin");
        bytes32 preRoot = 0x60fc023bc8f5c3c8729e1e36fe77fae427d8f246250d6836cdb1d864f884f97d;

        bytes32 mainRoot; bytes32 permRoot; bytes32 quotRoot;
        assembly { mainRoot := mload(add(hdr, 32)) permRoot := mload(add(hdr, 64)) quotRoot := mload(add(hdr, 96)) }
        bytes32 out0 = keccak256(abi.encodePacked(FM31Seeds.BATCH_PREFIX, mainRoot, _toMontLE(pubRaw, 0, 131), preRoot));
        (uint256 busAlpha, uint256 busBeta, bytes32 out1) = _sampleTwoEF(out0);
        bytes32 out2 = keccak256(abi.encodePacked(out1, permRoot, _toMontLE(hdr, 124, 30)));
        (uint256 alphaAir,) = _sampleEF(out2);
        bytes32 out3 = keccak256(abi.encodePacked(out2, quotRoot));
        (uint256 zeta,) = _sampleEF(out3);

        // 1. Tamper table 0 main OOD opening (offset 244) -> reverts AirConstraintMismatch(0)
        hdr[244] ^= bytes1(0x01);
        vm.expectRevert(abi.encodeWithSelector(AirConstraintVerifier.AirConstraintMismatch.selector, uint8(0)));
        air.verifyAllConstraints(hdr, anchors, busAlpha, busBeta, alphaAir, zeta);
        hdr[244] ^= bytes1(0x01);

        // 2. Tamper publicAnchor[0] (used by table 5 Statement AIR) -> reverts AirConstraintMismatch(5)
        anchors[0] ^= 1;
        vm.expectRevert(abi.encodeWithSelector(AirConstraintVerifier.AirConstraintMismatch.selector, uint8(5)));
        air.verifyAllConstraints(hdr, anchors, busAlpha, busBeta, alphaAir, zeta);
    }

    function testAirRejectsWrongDagHash() public {
        address b0124 = address(new DagBlob0124());
        address b3    = address(new DagBlob3());
        vm.expectRevert(abi.encodeWithSelector(AirConstraintVerifier.InvalidDagCodeHash.selector, uint8(2)));
        new AirConstraintVerifier(b0124, b3, b0124);
    }
}
