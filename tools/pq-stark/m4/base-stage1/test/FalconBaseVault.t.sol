// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {ICheckpointVerifier} from "../src/ICheckpointVerifier.sol";
import {MmrVerify} from "../src/MmrVerify.sol";
import {CheckpointBridge} from "../src/CheckpointBridge.sol";
import {FalconBaseVault} from "../src/FalconBaseVault.sol";

contract VaultControlledVerifier is ICheckpointVerifier {
    function verifyCheckpoint(uint64, uint64, uint64, bytes32, bytes32, bytes32, bytes32, bytes calldata)
        external
        pure
        override
        returns (bool)
    {
        return true;
    }

    function verifyEquivocation(bytes32, bytes calldata)
        external
        pure
        override
        returns (bool, uint64, bytes32)
    {
        return (true, 5000, keccak256("conflict"));
    }
}

contract MockUsdc {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 a) external {
        balanceOf[to] += a;
    }

    function approve(address s, uint256 a) external returns (bool) {
        allowance[msg.sender][s] = a;
        return true;
    }

    function transfer(address to, uint256 a) external returns (bool) {
        require(balanceOf[msg.sender] >= a, "bal");
        balanceOf[msg.sender] -= a;
        balanceOf[to] += a;
        return true;
    }

    function transferFrom(address f, address to, uint256 a) external returns (bool) {
        require(balanceOf[f] >= a, "bal");
        require(allowance[f][msg.sender] >= a, "allow");
        allowance[f][msg.sender] -= a;
        balanceOf[f] -= a;
        balanceOf[to] += a;
        return true;
    }
}

contract FalconBaseVaultTest is Test {
    VaultControlledVerifier verifier;
    MmrVerify mmr;
    CheckpointBridge bridge;
    FalconBaseVault vault;
    MockUsdc usdc;

    uint64 constant GENESIS_EPOCH = 1255;
    address alice = address(0xA11CE);
    address bob = address(0xB0B);
    bytes20 constant DEST20 = bytes20(hex"1111111111111111111111111111111111111111");

    // MMR with two leaves: index 0 = dummy, index 1 = the withdrawal header ledger hash.
    bytes32 dummyLeafHash = keccak256("dummy-ledger");
    bytes32 ledgerHash;
    bytes32 mmrRoot;
    bytes32[] noPeaks;

    FalconBaseVault.HeaderOpening header;
    FalconBaseVault.MmrProof internal cachedProof;

    function setUp() public {
        verifier = new VaultControlledVerifier();
        mmr = new MmrVerify();
        bridge = new CheckpointBridge(
            ICheckpointVerifier(address(verifier)),
            mmr,
            6 hours,
            0,
            1,
            keccak256("genesis-hash"),
            keccak256("genesis-mmr"),
            keccak256("committee"),
            GENESIS_EPOCH
        );
        usdc = new MockUsdc();
        vault = new FalconBaseVault(bridge, address(usdc));
        vm.deal(alice, 10 ether);
        usdc.mint(alice, 1_000_000_000);
    }

    // ------------------------------------------------------------ helpers

    function _mmrLeaf(uint64 index, bytes32 lh) internal pure returns (bytes32) {
        return sha256(abi.encodePacked(bytes1(0x00), index, lh));
    }

    /// Build a size-2 MMR root over leaves 0 and 1.
    function _root2(bytes32 l0, bytes32 l1) internal pure returns (bytes32) {
        bytes32 peak = sha256(abi.encodePacked(bytes1(0x01), _mmrLeaf(0, l0), _mmrLeaf(1, l1)));
        return sha256(abi.encodePacked(bytes1(0x02), peak, sha256(abi.encodePacked(bytes1(0x02), uint64(2)))));
    }

    function _claimRoot(bytes32[] memory leaves) internal pure returns (bytes32) {
        if (leaves.length == 1) return leaves[0];
        bytes32[] memory layer = leaves;
        while (layer.length > 1) {
            uint256 n = layer.length;
            uint256 m = (n + 1) / 2;
            bytes32[] memory next = new bytes32[](m);
            for (uint256 i = 0; i < m; i++) {
                bytes32 l = layer[2 * i];
                bytes32 r = 2 * i + 1 < n ? layer[2 * i + 1] : layer[n - 1];
                next[i] = sha256(abi.encodePacked(l, r));
            }
            layer = next;
        }
        return layer[0];
    }

    function _seal(bytes32 claimRoot) internal pure returns (FalconBaseVault.HeaderOpening memory h) {
        h = FalconBaseVault.HeaderOpening({
            innerHash: keccak256("inner"),
            nextCommitteeRoot: keccak256("next"),
            claimRoot: claimRoot,
            headerMmrRoot: keccak256("hdr-mmr")
        });
    }

    function _ledger(FalconBaseVault.HeaderOpening memory h) internal pure returns (bytes32) {
        return sha256(
            abi.encodePacked("pl-ledger:v5-seal", h.innerHash, h.nextCommitteeRoot, h.claimRoot, h.headerMmrRoot)
        );
    }

    /// Commit leaves as the claim tree of header index 1 and submit + optionally finalize epoch 1256.
    function _commit(bytes32[] memory leaves, bool finalize) internal {
        header = _seal(_claimRoot(leaves));
        ledgerHash = _ledger(header);
        mmrRoot = _root2(dummyLeafHash, ledgerHash);
        bridge.submitCheckpoint(GENESIS_EPOCH + 1, 1_507_200, 2, keccak256("cp-ledger"), mmrRoot, keccak256("committee2"), "");
        if (finalize) {
            vm.warp(block.timestamp + 6 hours);
            bridge.finalizeCheckpoint(GENESIS_EPOCH + 1);
        }
        cachedProof = _mmrProof();
    }

    function _mmrProof() internal view returns (FalconBaseVault.MmrProof memory p) {
        bytes32[] memory sib = new bytes32[](1);
        sib[0] = _mmrLeaf(0, dummyLeafHash);
        p = FalconBaseVault.MmrProof({
            cpIndex: 1,
            index: 1,
            siblings: sib,
            isRight: hex"01",
            peakIndex: 0,
            otherPeaks: noPeaks
        });
    }

    function _one(bytes32 leaf) internal pure returns (bytes32[] memory a) {
        a = new bytes32[](1);
        a[0] = leaf;
    }

    function _claim(bytes32 noteId, address dest, uint256 amount, bool isUsdc, uint256 leafCount, uint256 idx, bytes32[] memory sibs)
        internal
    {
        // Build the proof first: its sha256 staticcalls would otherwise consume a pending vm.expectRevert.
        vault.claimWithdrawal(noteId, dest, amount, isUsdc, header, cachedProof, leafCount, idx, sibs);
    }

    // ------------------------------------------------------------ epoch

    function test_InitialEpoch_LiveEpochAcceptedSequentially() public {
        assertEq(bridge.genesisEpoch(), GENESIS_EPOCH);
        CheckpointBridge.Checkpoint memory g = bridge.checkpoint(0);
        assertEq(g.epoch, GENESIS_EPOCH);
        assertTrue(g.finalized);

        vm.expectRevert(bytes("epoch order"));
        bridge.submitCheckpoint(1, 1_507_200, 2, keccak256("x"), keccak256("y"), keccak256("z"), "");

        bridge.submitCheckpoint(GENESIS_EPOCH + 1, 1_507_200, 2, keccak256("x"), keccak256("y"), keccak256("z"), "");
        assertEq(bridge.checkpoint(1).epoch, GENESIS_EPOCH + 1);
        vm.warp(block.timestamp + 6 hours);
        bridge.finalizeCheckpoint(GENESIS_EPOCH + 1);
        bridge.submitCheckpoint(GENESIS_EPOCH + 2, 1_508_400, 3, keccak256("x2"), keccak256("y2"), keccak256("z2"), "");
        assertEq(bridge.checkpoint(2).epoch, GENESIS_EPOCH + 2);
    }

    // ------------------------------------------------------------ deposits

    function test_DepositEth_RecordsAndEmits() public {
        vm.prank(alice);
        bytes32 id = vault.depositEth{value: 1 ether}(DEST20);
        assertEq(id, vault.deriveDepositId(0));
        assertEq(vault.ethPool(), 1 ether);
        (address sender, bytes20 d, address token, uint256 amount,, bool resolved) = vault.pegIns(id);
        assertEq(sender, alice);
        assertEq(d, DEST20);
        assertEq(token, address(0));
        assertEq(amount, 1 ether);
        assertFalse(resolved);
    }

    function test_DepositUsdc_RecordsAndEmits() public {
        vm.startPrank(alice);
        usdc.approve(address(vault), 250_000_000);
        bytes32 id = vault.depositUsdc(DEST20, 250_000_000);
        vm.stopPrank();
        assertEq(vault.usdcPool(), 250_000_000);
        assertEq(usdc.balanceOf(address(vault)), 250_000_000);
        (, , address token, uint256 amount,,) = vault.pegIns(id);
        assertEq(token, address(usdc));
        assertEq(amount, 250_000_000);
    }

    function test_DepositRejectsZero() public {
        vm.prank(alice);
        vm.expectRevert(bytes("zero"));
        vault.depositEth{value: 0}(DEST20);
        vm.prank(alice);
        vm.expectRevert(bytes("dest"));
        vault.depositEth{value: 1}(bytes20(0));
    }

    // ------------------------------------------------------------ withdrawals

    function test_WithdrawEth_FinalizedCheckpointPays() public {
        vm.prank(alice);
        vault.depositEth{value: 2 ether}(DEST20);

        bytes32 note = keccak256("wd-eth");
        bytes32 leaf = vault.withdrawalLeaf(note, bob, 0.5 ether, false);
        _commit(_one(leaf), true);

        uint256 before = bob.balance;
        _claim(note, bob, 0.5 ether, false, 1, 0, new bytes32[](0));
        assertEq(bob.balance - before, 0.5 ether);
        assertEq(vault.ethPool(), 1.5 ether);
        assertTrue(vault.paid(note));
        assertTrue(bridge.withdrawn(note));
    }

    function test_WithdrawUsdc_ThreeLeafTreePays() public {
        vm.startPrank(alice);
        usdc.approve(address(vault), 500_000_000);
        vault.depositUsdc(DEST20, 500_000_000);
        vm.stopPrank();

        bytes32 note = keccak256("wd-usdc");
        bytes32 leaf = vault.withdrawalLeaf(note, bob, 120_000_000, true);
        bytes32[] memory leaves = new bytes32[](3);
        leaves[0] = keccak256("other-a");
        leaves[1] = keccak256("other-b");
        leaves[2] = leaf;
        _commit(leaves, true);

        bytes32[] memory sib = new bytes32[](2);
        sib[0] = leaf;
        sib[1] = sha256(abi.encodePacked(leaves[0], leaves[1]));
        _claim(note, bob, 120_000_000, true, 3, 2, sib);
        assertEq(usdc.balanceOf(bob), 120_000_000);
        assertEq(vault.usdcPool(), 380_000_000);
    }

    function test_WithdrawReplayRejected() public {
        vm.prank(alice);
        vault.depositEth{value: 2 ether}(DEST20);
        bytes32 note = keccak256("wd-replay");
        bytes32 leaf = vault.withdrawalLeaf(note, bob, 0.5 ether, false);
        _commit(_one(leaf), true);
        _claim(note, bob, 0.5 ether, false, 1, 0, new bytes32[](0));
        vm.expectRevert(bytes("replay"));
        _claim(note, bob, 0.5 ether, false, 1, 0, new bytes32[](0));
        assertEq(bob.balance, 0.5 ether);
    }

    function test_ThirdPartyProveWithdrawalCannotBlockPayout() public {
        vm.prank(alice);
        vault.depositEth{value: 2 ether}(DEST20);
        bytes32 note = keccak256("wd-grief");
        bytes32 leaf = vault.withdrawalLeaf(note, bob, 0.5 ether, false);
        _commit(_one(leaf), true);

        FalconBaseVault.MmrProof memory p = _mmrProof();
        bridge.proveWithdrawal(p.cpIndex, p.index, ledgerHash, p.siblings, p.isRight, p.peakIndex, p.otherPeaks, note);
        assertTrue(bridge.withdrawn(note));

        _claim(note, bob, 0.5 ether, false, 1, 0, new bytes32[](0));
        assertEq(bob.balance, 0.5 ether);
    }

    function test_WithdrawBeforeChallengeWindowRejected() public {
        vm.prank(alice);
        vault.depositEth{value: 2 ether}(DEST20);
        bytes32 note = keccak256("wd-early");
        bytes32 leaf = vault.withdrawalLeaf(note, bob, 0.5 ether, false);
        _commit(_one(leaf), false);
        vm.expectRevert(bytes("not finalized"));
        _claim(note, bob, 0.5 ether, false, 1, 0, new bytes32[](0));
        assertEq(bob.balance, 0);
    }

    function test_WithdrawAgainstFrozenCheckpointRejected() public {
        vm.prank(alice);
        vault.depositEth{value: 2 ether}(DEST20);
        bytes32 note = keccak256("wd-frozen");
        bytes32 leaf = vault.withdrawalLeaf(note, bob, 0.5 ether, false);
        _commit(_one(leaf), false);
        bridge.challengeEquivocation(GENESIS_EPOCH + 1, abi.encode("conflict"));
        assertTrue(bridge.checkpoint(1).frozen);
        vm.warp(block.timestamp + 6 hours);
        vm.expectRevert(bytes("not finalized"));
        _claim(note, bob, 0.5 ether, false, 1, 0, new bytes32[](0));
    }

    function test_WithdrawTamperedAmountRejected() public {
        vm.prank(alice);
        vault.depositEth{value: 2 ether}(DEST20);
        bytes32 note = keccak256("wd-tamper");
        bytes32 leaf = vault.withdrawalLeaf(note, bob, 0.5 ether, false);
        _commit(_one(leaf), true);
        vm.expectRevert(bytes("bad claim proof"));
        _claim(note, bob, 1.5 ether, false, 1, 0, new bytes32[](0));
    }

    function test_SepoliaLeafPrefixNotAccepted() public {
        vm.prank(alice);
        vault.depositEth{value: 2 ether}(DEST20);
        bytes32 note = keccak256("wd-sepolia");
        bytes32 sepoliaLeaf = sha256(abi.encodePacked("evm-wd-v1|", note, bob, uint64(0.5 ether), bytes1(0x00)));
        _commit(_one(sepoliaLeaf), true);
        vm.expectRevert(bytes("bad claim proof"));
        _claim(note, bob, 0.5 ether, false, 1, 0, new bytes32[](0));
    }

    function test_HeaderNotBindingClaimRootRejected() public {
        vm.prank(alice);
        vault.depositEth{value: 2 ether}(DEST20);
        bytes32 note = keccak256("wd-bind");
        bytes32 leaf = vault.withdrawalLeaf(note, bob, 0.5 ether, false);
        _commit(_one(leaf), true);
        header.claimRoot = keccak256("forged");
        vm.expectRevert(bytes("not finalized"));
        _claim(note, bob, 0.5 ether, false, 1, 0, new bytes32[](0));
    }

    // ------------------------------------------------------------ refunds

    function test_RefundPaidOnlyToOriginalSender() public {
        vm.prank(alice);
        bytes32 id = vault.depositEth{value: 1 ether}(DEST20);
        bytes32 note = vault.refundNoteId(id);
        // Falcon committed a refund leaf naming bob, who is not the depositor: rejected.
        bytes32 badLeaf = vault.withdrawalLeaf(note, bob, 1 ether, false);
        bytes32 goodLeaf = vault.withdrawalLeaf(note, alice, 1 ether, false);
        bytes32[] memory leaves = new bytes32[](2);
        leaves[0] = badLeaf;
        leaves[1] = goodLeaf;
        _commit(leaves, true);

        bytes32[] memory sibBad = new bytes32[](1);
        sibBad[0] = goodLeaf;
        vm.expectRevert(bytes("refund-dest"));
        _claim(note, bob, 1 ether, false, 2, 0, sibBad);

        bytes32[] memory sibGood = new bytes32[](1);
        sibGood[0] = badLeaf;

        uint256 before = alice.balance;
        _claim(note, alice, 1 ether, false, 2, 1, sibGood);
        assertEq(alice.balance - before, 1 ether);
        (, , , , , bool resolved) = vault.pegIns(id);
        assertTrue(resolved);
    }
}
