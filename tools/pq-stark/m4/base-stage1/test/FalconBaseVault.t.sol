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

    // ------------------------------------------------------------ Rust -> Solidity cross-language vector

    function _claimFromJson(string memory raw, string memory prefix, uint256 cpIndexOverride) internal {
        bytes32 noteId = vm.parseJsonBytes32(raw, string.concat(prefix, ".noteId"));
        address dest = vm.parseJsonAddress(raw, string.concat(prefix, ".dest"));
        uint256 amount = vm.parseUint(vm.parseJsonString(raw, string.concat(prefix, ".amount")));
        bool isUsdc = vm.parseJsonBool(raw, string.concat(prefix, ".isUsdc"));

        FalconBaseVault.HeaderOpening memory hdr = FalconBaseVault.HeaderOpening({
            innerHash: vm.parseJsonBytes32(raw, string.concat(prefix, ".header.innerHash")),
            nextCommitteeRoot: vm.parseJsonBytes32(raw, string.concat(prefix, ".header.nextCommitteeRoot")),
            claimRoot: vm.parseJsonBytes32(raw, string.concat(prefix, ".header.claimRoot")),
            headerMmrRoot: vm.parseJsonBytes32(raw, string.concat(prefix, ".header.headerMmrRoot"))
        });

        FalconBaseVault.MmrProof memory mp = FalconBaseVault.MmrProof({
            cpIndex: cpIndexOverride,
            index: uint64(vm.parseJsonUint(raw, string.concat(prefix, ".mmrProof.index"))),
            siblings: vm.parseJsonBytes32Array(raw, string.concat(prefix, ".mmrProof.siblings")),
            isRight: vm.parseJsonBytes(raw, string.concat(prefix, ".mmrProof.isRight")),
            peakIndex: uint8(vm.parseJsonUint(raw, string.concat(prefix, ".mmrProof.peakIndex"))),
            otherPeaks: vm.parseJsonBytes32Array(raw, string.concat(prefix, ".mmrProof.otherPeaks"))
        });

        uint256 leafCount = vm.parseJsonUint(raw, string.concat(prefix, ".leafCount"));
        uint256 claimIndex = vm.parseJsonUint(raw, string.concat(prefix, ".claimIndex"));
        bytes32[] memory claimSiblings = vm.parseJsonBytes32Array(raw, string.concat(prefix, ".claimSiblings"));

        vault.claimWithdrawal(noteId, dest, amount, isUsdc, hdr, mp, leafCount, claimIndex, claimSiblings);
    }

    function test_RustGeneratedProofBundlesClaimEthUsdcAndRefund() public {
        string memory raw = vm.readFile("test/fixtures/rust_base_claim_vector.json");

        // Fund vault pools with ETH and USDC
        vm.startPrank(alice);
        usdc.approve(address(vault), 500_000_000);
        vault.fundPool{value: 2 ether}(500_000_000);
        vm.stopPrank();

        // Deploy a CheckpointBridge anchored at epoch = cp.epoch - 1 so submitting cp.epoch lands at cpIndex 1
        uint64 cpEpoch = uint64(vm.parseJsonUint(raw, ".checkpoint.epoch"));
        uint64 cpHeight = uint64(vm.parseJsonUint(raw, ".checkpoint.height"));
        uint64 cpMmrSize = uint64(vm.parseJsonUint(raw, ".checkpoint.mmrSize"));
        bytes32 cpLedgerHash = vm.parseJsonBytes32(raw, ".checkpoint.ledgerHash");
        bytes32 cpMmrRoot = vm.parseJsonBytes32(raw, ".checkpoint.headerMmrRoot");
        bytes32 cpNextComm = vm.parseJsonBytes32(raw, ".checkpoint.nextCommitteeRoot");

        CheckpointBridge rustBridge = new CheckpointBridge(
            ICheckpointVerifier(address(verifier)),
            mmr,
            6 hours,
            0,
            1,
            keccak256("genesis-hash"),
            keccak256("genesis-mmr"),
            keccak256("committee"),
            cpEpoch - 1
        );
        vault = new FalconBaseVault(rustBridge, address(usdc));

        vm.startPrank(alice);
        usdc.approve(address(vault), 500_000_000);
        vault.fundPool{value: 2 ether}(500_000_000);
        vm.stopPrank();

        rustBridge.submitCheckpoint(cpEpoch, cpHeight, cpMmrSize, cpLedgerHash, cpMmrRoot, cpNextComm, "");
        vm.warp(block.timestamp + 6 hours);
        rustBridge.finalizeCheckpoint(cpEpoch);

        // 1. Claim Rust-generated ETH withdrawal (0.5 ETH -> bob)
        uint256 bobEthBefore = bob.balance;
        _claimFromJson(raw, ".ethWithdrawal", 1);
        assertEq(bob.balance - bobEthBefore, 0.5 ether);

        // 2. Claim Rust-generated USDC withdrawal (100 USDC -> bob)
        uint256 bobUsdcBefore = usdc.balanceOf(bob);
        _claimFromJson(raw, ".usdcWithdrawal", 1);
        assertEq(usdc.balanceOf(bob) - bobUsdcBefore, 100_000_000);

        // 3. Claim Rust-generated ETH refund leaf (0.25 ETH -> alice, odd-leaf 3-leaf claim tree)
        bytes32 refundDepId = vm.parseJsonBytes32(raw, ".refundDepositId");
        bytes32 refundNoteId = vm.parseJsonBytes32(raw, ".ethRefund.noteId");
        assertEq(vault.refundNoteId(refundDepId), refundNoteId, "refundNoteId mismatch between Rust and Solidity");
        uint256 aliceEthBefore = alice.balance;
        _claimFromJson(raw, ".ethRefund", 1);
        assertEq(alice.balance - aliceEthBefore, 0.25 ether);
    }

    /// Cross-language regression test for snapshot-loaded nodes using `header_mmr_base_height > 0`:
    /// verifies that a CheckpointBridge anchored at the base epoch (`mmrSize = 1`, leaf 0 = anchor block)
    /// accepts the subsequent anchored checkpoint (`mmrSize = height - base_height`) and pays out
    /// ETH withdrawal, USDC withdrawal, and ETH refund proofs whose MMR leaf index is `height - base_height`.
    function test_RustGeneratedAnchoredSnapshotProofBundlesClaimEthUsdcAndRefund() public {
        string memory raw = vm.readFile("test/fixtures/rust_anchored_base_claim_vector.json");

        uint64 genHeight = uint64(vm.parseJsonUint(raw, ".anchorCheckpoint.height"));
        uint64 genMmrSize = uint64(vm.parseJsonUint(raw, ".anchorCheckpoint.mmrSize"));
        bytes32 genLedgerHash = vm.parseJsonBytes32(raw, ".anchorCheckpoint.ledgerHash");
        bytes32 genMmrRoot = vm.parseJsonBytes32(raw, ".anchorCheckpoint.headerMmrRoot");
        bytes32 genComm = vm.parseJsonBytes32(raw, ".anchorCheckpoint.nextCommitteeRoot");

        uint64 cpEpoch = uint64(vm.parseJsonUint(raw, ".checkpoint.epoch"));
        uint64 cpHeight = uint64(vm.parseJsonUint(raw, ".checkpoint.height"));
        uint64 cpMmrSize = uint64(vm.parseJsonUint(raw, ".checkpoint.mmrSize"));
        bytes32 cpLedgerHash = vm.parseJsonBytes32(raw, ".checkpoint.ledgerHash");
        bytes32 cpMmrRoot = vm.parseJsonBytes32(raw, ".checkpoint.headerMmrRoot");
        bytes32 cpNextComm = vm.parseJsonBytes32(raw, ".checkpoint.nextCommitteeRoot");

        assertEq(genMmrSize, 1, "anchor genesis mmrSize must be 1");
        assertGt(cpMmrSize, genMmrSize, "anchored checkpoint mmrSize must grow");

        CheckpointBridge anchoredBridge = new CheckpointBridge(
            ICheckpointVerifier(address(verifier)),
            mmr,
            6 hours,
            genHeight,
            genMmrSize,
            genLedgerHash,
            genMmrRoot,
            genComm,
            cpEpoch - 1
        );
        vault = new FalconBaseVault(anchoredBridge, address(usdc));

        vm.startPrank(alice);
        usdc.approve(address(vault), 500_000_000);
        vault.fundPool{value: 2 ether}(500_000_000);
        vm.stopPrank();

        anchoredBridge.submitCheckpoint(cpEpoch, cpHeight, cpMmrSize, cpLedgerHash, cpMmrRoot, cpNextComm, "");
        vm.warp(block.timestamp + 6 hours);
        anchoredBridge.finalizeCheckpoint(cpEpoch);

        uint256 bobEthBefore = bob.balance;
        _claimFromJson(raw, ".ethWithdrawal", 1);
        assertEq(bob.balance - bobEthBefore, 0.5 ether);

        uint256 bobUsdcBefore = usdc.balanceOf(bob);
        _claimFromJson(raw, ".usdcWithdrawal", 1);
        assertEq(usdc.balanceOf(bob) - bobUsdcBefore, 100_000_000);

        bytes32 refundDepId = vm.parseJsonBytes32(raw, ".refundDepositId");
        bytes32 refundNoteId = vm.parseJsonBytes32(raw, ".ethRefund.noteId");
        assertEq(vault.refundNoteId(refundDepId), refundNoteId, "refundNoteId mismatch");
        uint256 aliceEthBefore = alice.balance;
        _claimFromJson(raw, ".ethRefund", 1);
        assertEq(alice.balance - aliceEthBefore, 0.25 ether);
    }

    function test_WithdrawAgainstLaterFinalizedPipelinedCheckpoint() public {
        vm.prank(alice);
        vault.depositEth{value: 2 ether}(DEST20);

        bytes32 note = keccak256("wd-later-cp");
        bytes32 leaf = vault.withdrawalLeaf(note, bob, 0.5 ether, false);

        // Build a 4-leaf domain-separated SHA-256 MMR (matching MmrVerify.sol):
        // leaf 0 = genesis, leaf 1 = our withdrawal header, leaves 2..3 = later epoch headers.
        header = FalconBaseVault.HeaderOpening({
            innerHash: keccak256("inner-later"),
            nextCommitteeRoot: keccak256("next-later"),
            claimRoot: leaf,
            headerMmrRoot: keccak256("prev-mmr-later")
        });
        bytes32 wdLedgerHash = vault.v5LedgerHash(header);
        bytes32 l0 = sha256(abi.encodePacked(bytes1(0x00), uint64(0), keccak256("leaf0")));
        bytes32 l1 = sha256(abi.encodePacked(bytes1(0x00), uint64(1), wdLedgerHash));
        bytes32 l2 = sha256(abi.encodePacked(bytes1(0x00), uint64(2), keccak256("leaf2")));
        bytes32 l3 = sha256(abi.encodePacked(bytes1(0x00), uint64(3), keccak256("leaf3")));

        // Epoch 1 (mmrSize = 2): single peak = node(l0, l1)
        bytes32 peak01 = sha256(abi.encodePacked(bytes1(0x01), l0, l1));
        bytes32 cp1MmrRoot = sha256(abi.encodePacked(bytes1(0x02), peak01, sha256(abi.encodePacked(bytes1(0x02), uint64(2)))));
        // Epoch 2 (mmrSize = 4): single peak = node(peak01, node(l2, l3))
        bytes32 peak23 = sha256(abi.encodePacked(bytes1(0x01), l2, l3));
        bytes32 peak03 = sha256(abi.encodePacked(bytes1(0x01), peak01, peak23));
        bytes32 cp2MmrRoot = sha256(abi.encodePacked(bytes1(0x02), peak03, sha256(abi.encodePacked(bytes1(0x02), uint64(4)))));

        // Pipeline BOTH epoch 1 and epoch 2 while both are pending!
        bridge.submitCheckpoint(
            GENESIS_EPOCH + 1, 200, 2, wdLedgerHash, cp1MmrRoot, keccak256("com-1"), abi.encode("p1")
        );
        bridge.submitCheckpoint(
            GENESIS_EPOCH + 2, 300, 4, keccak256("leaf3"), cp2MmrRoot, keccak256("com-2"), abi.encode("p2")
        );
        assertEq(bridge.pendingCount(), 2);

        // MMR proof for leaf index 1 against checkpoint 2 (cpIndex = 2, mmrSize = 4)
        bytes32[] memory sibs = new bytes32[](2);
        sibs[0] = l0;
        sibs[1] = peak23;
        bytes memory isRight = hex"0100"; // level 0: l1 is right of l0; level 1: peak01 is left of peak23
        FalconBaseVault.MmrProof memory mpLater = FalconBaseVault.MmrProof({
            cpIndex: 2,
            index: 1,
            siblings: sibs,
            isRight: isRight,
            peakIndex: 0,
            otherPeaks: new bytes32[](0)
        });

        // Reverts while checkpoint 2 is still pending
        vm.expectRevert(bytes("not finalized"));
        vault.claimWithdrawal(note, bob, 0.5 ether, false, header, mpLater, 1, 0, new bytes32[](0));

        // Finalize both pipelined checkpoints in one call, then claim against checkpoint 2!
        vm.warp(block.timestamp + 6 hours);
        assertEq(bridge.finalizeReady(0), 2);

        vault.claimWithdrawal(note, bob, 0.5 ether, false, header, mpLater, 1, 0, new bytes32[](0));
        assertEq(bob.balance, 0.5 ether);
        assertTrue(vault.paid(note));
    }
}
