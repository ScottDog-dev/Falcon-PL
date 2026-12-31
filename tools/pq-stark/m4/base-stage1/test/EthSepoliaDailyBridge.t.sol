// SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
// Copyright (c) 2025-2026 Scott Thomas Reynolds. All rights reserved. See LICENSE.
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {ICheckpointVerifier} from "../src/ICheckpointVerifier.sol";
import {MmrVerify} from "../src/MmrVerify.sol";
import {EthCheckpointBridge} from "../src/EthCheckpointBridge.sol";
import {FalconEthVault} from "../src/FalconEthVault.sol";

contract MockEthUsdc {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amt) external { balanceOf[to] += amt; }
    function approve(address sp, uint256 amt) external returns (bool) {
        allowance[msg.sender][sp] = amt;
        return true;
    }
    function transfer(address to, uint256 amt) external returns (bool) {
        require(balanceOf[msg.sender] >= amt, "bal");
        balanceOf[msg.sender] -= amt;
        balanceOf[to] += amt;
        return true;
    }
    function transferFrom(address from, address to, uint256 amt) external returns (bool) {
        require(balanceOf[from] >= amt && allowance[from][msg.sender] >= amt, "allow");
        balanceOf[from] -= amt;
        allowance[from][msg.sender] -= amt;
        balanceOf[to] += amt;
        return true;
    }
}

contract DailyMockVerifier is ICheckpointVerifier {
    mapping(bytes32 => bytes32) public allowedCommittee;
    mapping(bytes32 => bytes32) public equivCommittee;
    mapping(bytes32 => uint64) public equivHeight;
    mapping(bytes32 => bytes32) public equivHash;

    function allowSubmit(bytes memory proof, bytes32 committee) external {
        allowedCommittee[keccak256(proof)] = committee;
    }
    function allowEquiv(bytes memory proof, bytes32 committee, uint64 h, bytes32 lh) external {
        bytes32 id = keccak256(proof);
        equivCommittee[id] = committee;
        equivHeight[id] = h;
        equivHash[id] = lh;
    }

    function verifyCheckpoint(
        uint64, uint64, uint64, bytes32, bytes32, bytes32, bytes32 expectedCommitteeRoot, bytes calldata proofData
    ) external view override returns (bool) {
        bytes32 req = allowedCommittee[keccak256(proofData)];
        return req != bytes32(0) && req == expectedCommitteeRoot;
    }

    function verifyEquivocation(
        bytes32 expectedCommitteeRoot, bytes calldata proofData
    ) external view override returns (bool ok, uint64 height, bytes32 ledgerHash) {
        bytes32 id = keccak256(proofData);
        bytes32 req = equivCommittee[id];
        if (req == bytes32(0) || req != expectedCommitteeRoot) return (false, 0, bytes32(0));
        return (true, equivHeight[id], equivHash[id]);
    }
}

contract EthSepoliaDailyBridgeTest is Test {
    DailyMockVerifier internal verifier;
    MmrVerify internal mmr;
    EthCheckpointBridge internal bridge;
    MockEthUsdc internal usdc;
    FalconEthVault internal vault;

    bytes32 internal constant COMM_A = keccak256("committee-A");
    bytes32 internal constant COMM_B = keccak256("committee-B");
    uint256 internal constant WINDOW = 6 hours;

    address internal alice = address(0xA11CE);
    address internal bob = address(0xB0B);
    address internal carol = address(0xCA201);

    // Helper: SHA-256 MMR helpers for small power-of-two / 4-leaf / 8-leaf trees matching MmrVerify.
    function _node(bytes32 l, bytes32 r) internal pure returns (bytes32) {
        return sha256(abi.encodePacked(bytes1(0x01), l, r));
    }
    function _leaf(uint64 idx, bytes32 h) internal pure returns (bytes32) {
        return sha256(abi.encodePacked(bytes1(0x00), idx, h));
    }
    function _bag(uint64 n, bytes32[] memory peaks) internal pure returns (bytes32) {
        bytes32 acc = sha256(abi.encodePacked(bytes1(0x02), n));
        for (uint256 j = peaks.length; j > 0; j--) {
            acc = sha256(abi.encodePacked(bytes1(0x02), peaks[j - 1], acc));
        }
        return acc;
    }

    function _makeHeader(bytes32 inner, bytes32 claimRoot) internal pure returns (FalconEthVault.HeaderOpening memory h, bytes32 lh) {
        h = FalconEthVault.HeaderOpening({
            innerHash: inner,
            nextCommitteeRoot: COMM_A,
            claimRoot: claimRoot,
            headerMmrRoot: keccak256(abi.encodePacked("mmr", inner))
        });
        lh = sha256(abi.encodePacked("pl-ledger:v5-seal", h.innerHash, h.nextCommitteeRoot, h.claimRoot, h.headerMmrRoot));
    }

    function setUp() public {
        vm.warp(1_767_200_000);
        verifier = new DailyMockVerifier();
        mmr = new MmrVerify();
        usdc = new MockEthUsdc();

        // Genesis MMR with 1 leaf (index 0) at epoch 1316, height 1_579_200
        bytes32 l0 = _leaf(0, keccak256("genesis-hdr"));
        bytes32[] memory p0 = new bytes32[](1);
        p0[0] = l0;
        bytes32 r0 = _bag(1, p0);

        bridge = new EthCheckpointBridge(
            verifier,
            mmr,
            WINDOW,
            1_579_200,
            1,
            keccak256("genesis-hdr"),
            r0,
            COMM_A,
            1316
        );
        vault = new FalconEthVault(bridge, address(usdc));

        vm.deal(alice, 10 ether);
        vm.deal(bob, 10 ether);
        usdc.mint(alice, 10_000e6);
        usdc.mint(bob, 10_000e6);
    }

    /// Daily checkpoint skipping 19 epochs (1316 -> 1335), then proving and claiming withdrawals
    /// committed in THREE DIFFERENT skipped epochs (leaves 1, 2, 3 in the 4-leaf MMR: ETH, USDC, and a refund).
    function test_DailyCheckpointAfterSkippedEpochs_ClaimsFromMultipleSkippedEpochs() public {
        // Fund pool via fundPool (v3 recovery style, emits PoolFunded, not Deposit) + a user deposit to refund
        vault.fundPool{value: 2 ether}(0);
        vm.startPrank(alice);
        usdc.approve(address(vault), 500e6);
        vault.fundPool(500e6);
        bytes32 depId = vault.depositEth{value: 0.25 ether}(bytes20(keccak256("unregistered")));
        vm.stopPrank();
        assertEq(vault.ethPool(), 2.25 ether);
        assertEq(vault.usdcPool(), 500e6);

        // Build 3 withdrawals in 3 skipped epochs:
        //  - leaf 1 (skipped epoch 1318): bob withdraws 0.4 ETH
        //  - leaf 2 (skipped epoch 1325): carol withdraws 125 USDC
        //  - leaf 3 (skipped epoch 1334): alice gets 0.25 ETH deposit refund
        bytes32 note1 = keccak256("eth-wd-skipped-1318");
        bytes32 note2 = keccak256("usdc-wd-skipped-1325");
        bytes32 note3 = vault.refundNoteId(depId);

        bytes32 wLeaf1 = vault.withdrawalLeaf(note1, bob, 0.4 ether, false);
        bytes32 wLeaf2 = vault.withdrawalLeaf(note2, carol, 125e6, true);
        bytes32 wLeaf3 = vault.withdrawalLeaf(note3, alice, 0.25 ether, false);

        (FalconEthVault.HeaderOpening memory h1, bytes32 lh1) = _makeHeader(keccak256("h1"), wLeaf1);
        (FalconEthVault.HeaderOpening memory h2, bytes32 lh2) = _makeHeader(keccak256("h2"), wLeaf2);
        (FalconEthVault.HeaderOpening memory h3, bytes32 lh3) = _makeHeader(keccak256("h3"), wLeaf3);

        // 4-leaf MMR: leaves 0 (genesis), 1 (epoch 1318), 2 (epoch 1325), 3 (epoch 1334)
        bytes32 m0 = _leaf(0, keccak256("genesis-hdr"));
        bytes32 m1 = _leaf(1, lh1);
        bytes32 m2 = _leaf(2, lh2);
        bytes32 m3 = _leaf(3, lh3);
        bytes32 n01 = _node(m0, m1);
        bytes32 n23 = _node(m2, m3);
        bytes32 peak4 = _node(n01, n23);
        bytes32[] memory peaks = new bytes32[](1);
        peaks[0] = peak4;
        bytes32 mmrRootDaily = _bag(4, peaks);

        // Submit ONE daily checkpoint at epoch 1335 (skipping epochs 1317..1334!)
        bytes memory proofDaily = abi.encode("daily-1335");
        verifier.allowSubmit(proofDaily, COMM_A);
        bridge.submitCheckpoint(1335, 1_602_000, 4, lh3, mmrRootDaily, COMM_A, proofDaily);
        assertEq(bridge.checkpointCount(), 2);
        assertEq(bridge.pendingCount(), 1);

        // Before 6h challenge window closes, claim must revert
        FalconEthVault.MmrProof memory p1;
        p1.cpIndex = 1;
        p1.index = 1;
        p1.siblings = new bytes32[](2);
        p1.siblings[0] = m0;
        p1.siblings[1] = n23;
        p1.isRight = hex"0100"; // leaf 1 is right child of n01; n01 is left child of peak4
        p1.peakIndex = 0;
        p1.otherPeaks = new bytes32[](0);

        vm.expectRevert("not finalized");
        vault.claimWithdrawal(note1, bob, 0.4 ether, false, h1, p1, 1, 0, new bytes32[](0));

        // Finalize after 6h challenge window
        vm.warp(block.timestamp + WINDOW);
        assertEq(bridge.finalizeReady(0), 1);

        // Claim 1: ETH withdrawal from skipped epoch 1318
        uint256 bobBefore = bob.balance;
        vault.claimWithdrawal(note1, bob, 0.4 ether, false, h1, p1, 1, 0, new bytes32[](0));
        assertEq(bob.balance - bobBefore, 0.4 ether);

        // Replay must fail
        vm.expectRevert("replay");
        vault.claimWithdrawal(note1, bob, 0.4 ether, false, h1, p1, 1, 0, new bytes32[](0));

        // Claim 2: USDC withdrawal from skipped epoch 1325 (index 2)
        FalconEthVault.MmrProof memory p2;
        p2.cpIndex = 1;
        p2.index = 2;
        p2.siblings = new bytes32[](2);
        p2.siblings[0] = m3;
        p2.siblings[1] = n01;
        p2.isRight = hex"0001"; // leaf 2 is left child of n23; n23 is right child of peak4
        p2.peakIndex = 0;
        p2.otherPeaks = new bytes32[](0);

        vault.claimWithdrawal(note2, carol, 125e6, true, h2, p2, 1, 0, new bytes32[](0));
        assertEq(usdc.balanceOf(carol), 125e6);

        // Claim 3: Deposit refund from skipped epoch 1334 (index 3)
        FalconEthVault.MmrProof memory p3;
        p3.cpIndex = 1;
        p3.index = 3;
        p3.siblings = new bytes32[](2);
        p3.siblings[0] = m2;
        p3.siblings[1] = n01;
        p3.isRight = hex"0101"; // leaf 3 is right child of n23; n23 is right child of peak4
        p3.peakIndex = 0;
        p3.otherPeaks = new bytes32[](0);

        uint256 aliceBefore = alice.balance;
        vault.claimWithdrawal(note3, alice, 0.25 ether, false, h3, p3, 1, 0, new bytes32[](0));
        assertEq(alice.balance - aliceBefore, 0.25 ether);

        // Submit second daily checkpoint (1335 -> 1354)
        bytes memory proofDay2 = abi.encode("daily-1354");
        verifier.allowSubmit(proofDay2, COMM_A);
        bridge.submitCheckpoint(1354, 1_624_800, 8, keccak256("lh-1354"), keccak256("mmr-1354"), COMM_A, proofDay2);
        assertEq(bridge.checkpointCount(), 3);
    }

    function test_RejectsNonIncreasingEpoch() public {
        bytes memory p1 = abi.encode("e1335");
        verifier.allowSubmit(p1, COMM_A);
        bridge.submitCheckpoint(1335, 1_602_000, 4, keccak256("lh1"), keccak256("m1"), COMM_A, p1);

        bytes memory pOld = abi.encode("e1330");
        verifier.allowSubmit(pOld, COMM_A);
        vm.expectRevert("epoch order");
        bridge.submitCheckpoint(1330, 1_603_000, 5, keccak256("lh2"), keccak256("m2"), COMM_A, pOld);
    }

    /// Committee rotation during skipped epochs: cannot skip past rotation without submitting rotation epoch.
    function test_CommitteeRotationAcrossSkippedEpochs() public {
        // Suppose committee rotated to COMM_B at epoch 1322.
        // Trying to jump directly to 1335 (signed by COMM_B) must fail because bridge expects COMM_A.
        bytes memory p1335 = abi.encode("e1335-commB");
        verifier.allowSubmit(p1335, COMM_B);
        vm.expectRevert("proof failed");
        bridge.submitCheckpoint(1335, 1_602_000, 4, keccak256("lh35"), keccak256("m35"), COMM_B, p1335);

        // Submit rotation epoch 1322 (signed by COMM_A, handing off to COMM_B).
        bytes memory p1322 = abi.encode("e1322-rot");
        verifier.allowSubmit(p1322, COMM_A);
        bridge.submitCheckpoint(1322, 1_586_400, 2, keccak256("lh22"), keccak256("m22"), COMM_B, p1322);

        // Now 1335 (signed by COMM_B) pipelines cleanly!
        bridge.submitCheckpoint(1335, 1_602_000, 4, keccak256("lh35"), keccak256("m35"), COMM_B, p1335);
        assertEq(bridge.checkpointCount(), 3);
    }

    /// Base ("base-wd-v1|") and legacy v3 ("evm-wd-v1|") leaves must never be accepted by FalconEthVault.
    function test_CrossBridgeLeafIsolation() public {
        vault.fundPool{value: 1 ether}(0);
        bytes32 note = keccak256("cross-chain-note");
        bytes32 baseLeaf = sha256(abi.encodePacked("base-wd-v1|", note, bob, uint64(0.1 ether), bytes1(0x00)));
        bytes32 v3Leaf = sha256(abi.encodePacked("evm-wd-v1|", note, bob, uint64(0.1 ether), bytes1(0x00)));

        (FalconEthVault.HeaderOpening memory hBase, bytes32 lhBase) = _makeHeader(keccak256("hb"), baseLeaf);
        (FalconEthVault.HeaderOpening memory hV3, bytes32 lhV3) = _makeHeader(keccak256("hv3"), v3Leaf);

        bytes32 m0 = _leaf(0, keccak256("genesis-hdr"));
        bytes32 m1 = _leaf(1, lhBase);
        bytes32 m2 = _leaf(2, lhV3);
        bytes32 n01 = _node(m0, m1);
        bytes32[] memory peaks = new bytes32[](2);
        peaks[0] = n01;
        peaks[1] = m2;
        bytes32 root = _bag(3, peaks);

        bytes memory p = abi.encode("iso");
        verifier.allowSubmit(p, COMM_A);
        bridge.submitCheckpoint(1335, 1_602_000, 3, lhV3, root, COMM_A, p);
        vm.warp(block.timestamp + WINDOW);
        bridge.finalizeReady(0);

        FalconEthVault.MmrProof memory pBase;
        pBase.cpIndex = 1;
        pBase.index = 1;
        pBase.siblings = new bytes32[](1);
        pBase.siblings[0] = m0;
        pBase.isRight = hex"01";
        pBase.peakIndex = 0;
        pBase.otherPeaks = new bytes32[](1);
        pBase.otherPeaks[0] = m2;

        vm.expectRevert("bad claim proof");
        vault.claimWithdrawal(note, bob, 0.1 ether, false, hBase, pBase, 1, 0, new bytes32[](0));

        FalconEthVault.MmrProof memory pV3;
        pV3.cpIndex = 1;
        pV3.index = 2;
        pV3.siblings = new bytes32[](0);
        pV3.isRight = hex"";
        pV3.peakIndex = 1;
        pV3.otherPeaks = new bytes32[](1);
        pV3.otherPeaks[0] = n01;

        vm.expectRevert("bad claim proof");
        vault.claimWithdrawal(note, bob, 0.1 ether, false, hV3, pV3, 1, 0, new bytes32[](0));
    }

    function test_ChallengeInvalidMmrAcrossSkippedEpochsFreezesBridge() public {
        // Submit fraudulent daily checkpoint that rewrote leaf 0
        bytes32 fakeM0 = _leaf(0, keccak256("rewritten-genesis"));
        bytes32 m1 = _leaf(1, keccak256("h1"));
        bytes32[] memory peaks = new bytes32[](1);
        peaks[0] = _node(fakeM0, m1);
        bytes32 fakeRoot = _bag(2, peaks);

        bytes memory p = abi.encode("fraud-mmr");
        verifier.allowSubmit(p, COMM_A);
        bridge.submitCheckpoint(1335, 1_602_000, 2, keccak256("h1"), fakeRoot, COMM_A, p);

        EthCheckpointBridge.MmrOpening memory prevOpen = EthCheckpointBridge.MmrOpening({
            ledgerHash: keccak256("genesis-hdr"),
            siblings: new bytes32[](0),
            isRight: hex"",
            peakIndex: 0,
            otherPeaks: new bytes32[](0)
        });
        bytes32[] memory sibs = new bytes32[](1);
        sibs[0] = m1;
        EthCheckpointBridge.MmrOpening memory pendOpen = EthCheckpointBridge.MmrOpening({
            ledgerHash: keccak256("rewritten-genesis"),
            siblings: sibs,
            isRight: hex"00",
            peakIndex: 0,
            otherPeaks: new bytes32[](0)
        });

        bridge.challengeInvalidMmr(1335, 0, prevOpen, pendOpen);
        assertTrue(bridge.frozen());
    }

    function test_ChallengeEquivocationAcrossSkippedEpochsFreezesBridge() public {
        bytes memory p = abi.encode("daily-1335");
        verifier.allowSubmit(p, COMM_A);
        bridge.submitCheckpoint(1335, 1_602_000, 4, keccak256("lh1"), keccak256("m1"), COMM_A, p);

        // An intermediate hourly checkpoint at a different height must NOT falsely freeze the daily checkpoint.
        bytes memory hourly = abi.encode("hourly-1317");
        verifier.allowEquiv(hourly, COMM_A, 1_580_400, keccak256("hourly-digest"));
        vm.expectRevert("height mismatch");
        bridge.challengeEquivocation(1335, hourly);
        assertFalse(bridge.frozen());

        // A true conflicting checkpoint at the same height DOES freeze the bridge.
        bytes memory eq = abi.encode("equiv-1335");
        verifier.allowEquiv(eq, COMM_A, 1_602_000, keccak256("conflicting-digest"));
        bridge.challengeEquivocation(1335, eq);
        assertTrue(bridge.frozen());
    }
}
