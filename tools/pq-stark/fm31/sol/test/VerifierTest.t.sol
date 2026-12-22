// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.28;

import {KeccakBatchStarkVerifier} from "../src/KeccakBatchStarkVerifier.sol";
import {FalconChainVerifierRouter} from "../src/FalconChainVerifierRouter.sol";
import {DagBlob0124, DagBlob3, DagBlob5} from "../src/DagBlobs.sol";
import {AirConstraintVerifier} from "../src/AirConstraintVerifier.sol";
import {FriVerifier} from "../src/FriVerifier.sol";

interface Vm {
    function readFileBinary(string calldata path) external view returns (bytes memory);
    function expectRevert() external;
    function expectRevert(bytes4 revertData) external;
}

contract VerifierTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    bytes32 constant PRE_ROOT_12 = 0x19355fccd2d97d561c30c8a011a63285377a576807d74b6cff277cb020b41428;
    bytes32 constant PRE_ROOT_2  = 0x66b3d5bcada59d75d480a904ccba84d3fb9ed450c2d89ec0767a615a922570d2;

    AirConstraintVerifier air;
    FriVerifier fri;
    KeccakBatchStarkVerifier verifier12;
    FalconChainVerifierRouter router12;
    bytes proof12;
    uint32[131] anchors12;

    event LogGas(string label, uint256 val);

    function setUp() public {
        air = new AirConstraintVerifier(address(new DagBlob0124()), address(new DagBlob3()), address(new DagBlob5()));
        fri = new FriVerifier();
        verifier12 = new KeccakBatchStarkVerifier(PRE_ROOT_12, address(air), address(fri));
        router12 = new FalconChainVerifierRouter(verifier12);
        proof12 = vm.readFileBinary("vectors/honest_proof.bin");
        bytes memory ancRaw = vm.readFileBinary("vectors/public_anchors.bin");
        require(ancRaw.length == 524, "bad anchors len");
        for (uint256 i = 0; i < 131; i++) {
            uint256 off = i * 4;
            anchors12[i] = uint32(uint8(ancRaw[off]))
                | (uint32(uint8(ancRaw[off + 1])) << 8)
                | (uint32(uint8(ancRaw[off + 2])) << 16)
                | (uint32(uint8(ancRaw[off + 3])) << 24);
        }
    }

    function testHonest12HeaderSingleTx() public {
        uint256 g0 = gasleft();
        bool ok = verifier12.verify(proof12, anchors12);
        uint256 gVerify = g0 - gasleft();
        require(ok, "verify failed");
        emit LogGas("12h_proof_bytes", proof12.length);
        emit LogGas("12h_verify_gas", gVerify);

        uint256 g1 = gasleft();
        bytes32 pid = router12.verifySingleTx(proof12, anchors12);
        uint256 gRouter = g1 - gasleft();
        require(router12.verifiedProofs(pid), "not marked verified");
        emit LogGas("12h_router_single_tx_gas", gRouter);
    }

    function testHonest12HeaderChunked3Tx() public {
        bytes32 pid = keccak256("fm31-12-header-h353131-h353142");
        uint256 cLen = (proof12.length + 2) / 3;
        uint256 totalStageGas = 0;
        for (uint8 i = 0; i < 3; i++) {
            uint256 start = uint256(i) * cLen;
            uint256 end = start + cLen;
            if (end > proof12.length) end = proof12.length;
            bytes memory chunk = new bytes(end - start);
            for (uint256 k = 0; k < end - start; k++) chunk[k] = proof12[start + k];

            uint256 g0 = gasleft();
            router12.stageChunk(pid, i, chunk);
            uint256 gChunk = g0 - gasleft();
            totalStageGas += gChunk;
            emit LogGas("chunk_bytes", chunk.length);
            emit LogGas("chunk_stage_gas", gChunk);
        }

        uint256 gV0 = gasleft();
        bool ok = router12.verifyStaged(pid, 3, anchors12);
        uint256 gVerifyStaged = gV0 - gasleft();
        require(ok, "verifyStaged failed");
        require(router12.verifiedProofs(pid), "not marked verified");
        emit LogGas("total_stage_gas_3tx", totalStageGas);
        emit LogGas("verifyStaged_gas_tx4", gVerifyStaged);
        emit LogGas("total_chunked_gas", totalStageGas + gVerifyStaged);
    }

    function testHonest2HeaderProof() public {
        KeccakBatchStarkVerifier verifier2 = new KeccakBatchStarkVerifier(PRE_ROOT_2, address(air), address(fri));
        bytes memory proof2 = vm.readFileBinary("vectors_nh2/honest_proof.bin");
        bytes memory ancRaw = vm.readFileBinary("vectors_nh2/public_anchors.bin");
        uint32[131] memory anc2;
        for (uint256 i = 0; i < 131; i++) {
            uint256 off = i * 4;
            anc2[i] = uint32(uint8(ancRaw[off]))
                | (uint32(uint8(ancRaw[off + 1])) << 8)
                | (uint32(uint8(ancRaw[off + 2])) << 16)
                | (uint32(uint8(ancRaw[off + 3])) << 24);
        }
        require(verifier2.verify(proof2, anc2), "2h verify failed");
    }

    function testRejectTamperedMainRoot() public {
        bytes memory bad = proof12;
        bad[0] = bytes1(uint8(bad[0]) ^ 0x01);
        vm.expectRevert();
        verifier12.verify(bad, anchors12);
    }

    function testRejectTamperedOOD() public {
        bytes memory bad = proof12;
        bad[300] = bytes1(uint8(bad[300]) ^ 0x01);
        vm.expectRevert();
        verifier12.verify(bad, anchors12);
    }

    function testRejectTamperedLookupTerminal() public {
        bytes memory bad = proof12;
        bad[124] = bytes1(uint8(bad[124]) ^ 0x01);
        vm.expectRevert(KeccakBatchStarkVerifier.LookupTerminalSumNonZero.selector);
        verifier12.verify(bad, anchors12);
    }

    function testRejectTamperedPowWitness() public {
        bytes memory bad = proof12;
        bad[108] = bytes1(uint8(bad[108]) ^ 0x01);
        vm.expectRevert(KeccakBatchStarkVerifier.InvalidPowWitness.selector);
        verifier12.verify(bad, anchors12);
    }

    function testRejectTamperedMerkleSibling() public {
        bytes memory bad = proof12;
        bad[100000] = bytes1(uint8(bad[100000]) ^ 0x01);
        vm.expectRevert();
        verifier12.verify(bad, anchors12);
    }

    function testRejectTamperedCommitRoot() public {
        bytes memory bad = proof12;
        bad[55664] = bytes1(uint8(bad[55664]) ^ 0x01);
        vm.expectRevert(KeccakBatchStarkVerifier.InvalidPowWitness.selector);
        verifier12.verify(bad, anchors12);
    }

    function testRejectWrongStartAnchor() public {
        uint32[131] memory badAnc = anchors12;
        badAnc[0] ^= 1;
        vm.expectRevert();
        verifier12.verify(proof12, badAnc);
    }

    function testRejectWrongEndAnchor() public {
        uint32[131] memory badAnc = anchors12;
        badAnc[64] ^= 1;
        vm.expectRevert();
        verifier12.verify(proof12, badAnc);
    }

    function testRejectWrongHeaderCount() public {
        uint32[131] memory badAnc = anchors12;
        badAnc[130] = 11;
        vm.expectRevert();
        verifier12.verify(proof12, badAnc);
    }

    function testRejectNonCanonicalAnchor() public {
        uint32[131] memory badAnc = anchors12;
        badAnc[0] = 0x7f000001;
        vm.expectRevert(KeccakBatchStarkVerifier.NonCanonicalAnchor.selector);
        verifier12.verify(proof12, badAnc);
    }

}
