// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {CheckpointBridge} from "./CheckpointBridge.sol";

interface IERC20Minimal {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
}

/// @title FalconBaseVault
/// @notice Base Sepolia token bridge for fETH and fUSDC, settled only through CheckpointBridge.
///
/// Deposits (Base -> Falcon): depositEth / depositUsdc lock funds here and emit a Deposit event
/// with the Falcon recipient (dest20 = sha256(lowercase Falcon account)[:20], same as v3), the
/// asset, the amount and a depositId. A Falcon watcher mints fETH / fUSDC from that event.
///
/// Withdrawals (Falcon -> Base): claimWithdrawal pays ETH or USDC when
///   1. the Falcon header is in the header MMR of a finalized, unfrozen CheckpointBridge checkpoint
///      (CheckpointBridge.verifyWithdrawal, the read-only form of proveWithdrawal),
///   2. that header's v5 seal binds its claim_root:
///      ledger_hash = sha256("pl-ledger:v5-seal" || inner || nextCommitteeRoot || claimRoot || headerMmrRoot),
///   3. the withdrawal leaf sha256("base-wd-v1|" || noteId || dest20 || uint64_be(amount) || flag)
///      is in the claim tree under claimRoot (sha256 pairs, odd level repeats its last node).
/// The leaf prefix "base-wd-v1|" is deliberately different from the Sepolia v3 prefix "evm-wd-v1|",
/// so a Sepolia withdrawal leaf can never be paid out on Base.
///
/// Refunds: a deposit that Falcon does not mint is refunded only when Falcon commits a refund leaf
/// for sha256("refund|" || depositId) paying the original sender the original amount and asset.
/// There is no automatic timeout refund, because without a Falcon-committed outcome that could
/// pay a deposit that was already minted.
///
/// Replay: each noteId is paid at most once (paid mapping). proveWithdrawal is recorded on
/// CheckpointBridge afterwards on a best-effort basis; its replay flag is not the payout gate,
/// because anyone can call proveWithdrawal and a third party must not be able to block a payout.
///
/// No owner, no guardian, no pause, no rescue, no upgrade.
contract FalconBaseVault {
    bytes public constant LEAF_PREFIX = "base-wd-v1|";
    bytes public constant SEAL_PREFIX_V5 = "pl-ledger:v5-seal";
    /// @notice Unminted deposits become refundable on Falcon after this long (same as v3).
    uint64 public constant REFUND_AFTER = 3 days;

    CheckpointBridge public immutable checkpoints;
    address public immutable usdc;

    struct PegIn {
        address sender;
        bytes20 dest20;
        address token; // address(0) = ETH
        uint256 amount;
        uint64 timestamp;
        bool resolved;
    }

    /// @notice Header opening that binds claimRoot into the ledger hash proven in the MMR.
    struct HeaderOpening {
        bytes32 innerHash;
        bytes32 nextCommitteeRoot;
        bytes32 claimRoot;
        bytes32 headerMmrRoot;
    }

    /// @notice MMR inclusion proof of the header ledger hash in a checkpoint.
    struct MmrProof {
        uint256 cpIndex;
        uint64 index;
        bytes32[] siblings;
        bytes isRight;
        uint8 peakIndex;
        bytes32[] otherPeaks;
    }

    uint256 public depositNonce;
    uint256 public ethPool;
    uint256 public usdcPool;

    mapping(bytes32 => PegIn) public pegIns;
    /// @notice refund note id -> depositId.
    mapping(bytes32 => bytes32) public refundNoteDeposit;
    /// @notice noteId -> paid.
    mapping(bytes32 => bool) public paid;

    event Deposit(
        bytes32 indexed depositId,
        address indexed sender,
        bytes20 dest20,
        address token,
        uint256 amount,
        uint64 timestamp
    );
    event PoolFunded(address indexed sender, address indexed token, uint256 amount);
    event WithdrawalPaid(bytes32 indexed noteId, address indexed dest, uint256 amount, bool usdc, uint64 headerIndex);
    event DepositRefunded(bytes32 indexed depositId, bytes32 indexed noteId, address indexed sender, uint256 amount, bool usdc);
    event CheckpointRecordFailed(bytes32 indexed noteId);

    constructor(CheckpointBridge _checkpoints, address _usdc) {
        require(address(_checkpoints) != address(0) && _usdc != address(0), "zero addr");
        checkpoints = _checkpoints;
        usdc = _usdc;
    }

    // ---------------------------------------------------------------- deposits

    /// @notice depositId = keccak256(abi.encode(block.chainid, address(this), nonce)), as in v3.
    function deriveDepositId(uint256 nonce) public view returns (bytes32) {
        return keccak256(abi.encode(block.chainid, address(this), nonce));
    }

    function refundNoteId(bytes32 depositId) public pure returns (bytes32) {
        return sha256(abi.encodePacked("refund|", depositId));
    }

    /// @notice Peg-in ETH for fETH. msg.sender is the refund address.
    function depositEth(bytes20 dest20) external payable returns (bytes32 depositId) {
        require(msg.value > 0, "zero");
        require(msg.value <= type(uint64).max, "amount");
        require(dest20 != bytes20(0), "dest");
        depositId = _record(dest20, address(0), msg.value);
        ethPool += msg.value;
    }

    /// @notice Peg-in USDC for fUSDC. msg.sender is the refund address.
    function depositUsdc(bytes20 dest20, uint256 amount) external returns (bytes32 depositId) {
        require(amount > 0, "zero");
        require(amount <= type(uint64).max, "amount");
        require(dest20 != bytes20(0), "dest");
        _pullExactUsdc(amount);
        depositId = _record(dest20, usdc, amount);
        usdcPool += amount;
    }

    /// @notice Add payout liquidity. Emits no Deposit, so nothing is minted on Falcon.
    function fundPool(uint256 usdcAmount) external payable {
        require(msg.value > 0 || usdcAmount > 0, "zero");
        if (msg.value > 0) {
            ethPool += msg.value;
            emit PoolFunded(msg.sender, address(0), msg.value);
        }
        if (usdcAmount > 0) {
            _pullExactUsdc(usdcAmount);
            usdcPool += usdcAmount;
            emit PoolFunded(msg.sender, usdc, usdcAmount);
        }
    }

    function _record(bytes20 dest20, address token, uint256 amount) internal returns (bytes32 depositId) {
        depositId = deriveDepositId(depositNonce);
        depositNonce += 1;
        bytes32 refundId = refundNoteId(depositId);
        require(refundNoteDeposit[refundId] == bytes32(0), "note");
        refundNoteDeposit[refundId] = depositId;
        pegIns[depositId] = PegIn({
            sender: msg.sender,
            dest20: dest20,
            token: token,
            amount: amount,
            timestamp: uint64(block.timestamp),
            resolved: false
        });
        emit Deposit(depositId, msg.sender, dest20, token, amount, uint64(block.timestamp));
    }

    function _pullExactUsdc(uint256 amount) internal {
        uint256 before = IERC20Minimal(usdc).balanceOf(address(this));
        require(IERC20Minimal(usdc).transferFrom(msg.sender, address(this), amount), "xfer");
        require(IERC20Minimal(usdc).balanceOf(address(this)) - before == amount, "fee");
    }

    // ---------------------------------------------------------------- withdrawals

    /// @notice Leaf committed by Falcon for a Base withdrawal or refund.
    function withdrawalLeaf(bytes32 noteId, address dest, uint256 amount, bool isUsdc) public pure returns (bytes32) {
        return sha256(abi.encodePacked(LEAF_PREFIX, noteId, dest, uint64(amount), isUsdc ? bytes1(0x01) : bytes1(0x00)));
    }

    /// @notice v5 ledger hash that the header MMR commits as its leaf.
    function v5LedgerHash(HeaderOpening calldata h) public pure returns (bytes32) {
        return sha256(
            abi.encodePacked(SEAL_PREFIX_V5, h.innerHash, h.nextCommitteeRoot, h.claimRoot, h.headerMmrRoot)
        );
    }

    /// @notice Permissionless claim of a Falcon -> Base withdrawal, or of a Falcon-issued deposit refund.
    /// @param leafCount number of leaves in the claim tree (needed because odd nodes are promoted).
    /// @param claimIndex index of this leaf in the claim tree.
    /// @param claimSiblings one entry per tree level.
    function claimWithdrawal(
        bytes32 noteId,
        address dest,
        uint256 amount,
        bool isUsdc,
        HeaderOpening calldata header,
        MmrProof calldata mmrProof,
        uint256 leafCount,
        uint256 claimIndex,
        bytes32[] calldata claimSiblings
    ) external {
        require(dest != address(0) && amount > 0 && amount <= type(uint64).max, "args");
        require(noteId != bytes32(0), "note");
        require(!paid[noteId], "replay");

        bytes32 ledgerHash = v5LedgerHash(header);
        require(
            checkpoints.verifyWithdrawal(
                mmrProof.cpIndex,
                mmrProof.index,
                ledgerHash,
                mmrProof.siblings,
                mmrProof.isRight,
                mmrProof.peakIndex,
                mmrProof.otherPeaks
            ),
            "not finalized"
        );

        bytes32 leaf = withdrawalLeaf(noteId, dest, amount, isUsdc);
        require(_inClaimTree(leaf, header.claimRoot, leafCount, claimIndex, claimSiblings), "bad claim proof");

        // A refund leaf must pay the recorded sender the original amount and asset, and it
        // resolves the deposit so it cannot be refunded twice.
        bytes32 depositId = refundNoteDeposit[noteId];
        if (depositId != bytes32(0)) {
            PegIn storage p = pegIns[depositId];
            require(!p.resolved, "resolved");
            require(dest == p.sender, "refund-dest");
            require(amount == p.amount, "refund-amt");
            require(isUsdc == (p.token != address(0)), "refund-asset");
            p.resolved = true;
        }

        paid[noteId] = true;
        if (isUsdc) {
            require(usdcPool >= amount, "pool");
            usdcPool -= amount;
            require(IERC20Minimal(usdc).transfer(dest, amount), "xfer");
        } else {
            require(ethPool >= amount, "pool");
            ethPool -= amount;
            (bool ok, ) = dest.call{value: amount}("");
            require(ok, "eth");
        }

        // Public record on CheckpointBridge. Not a payout gate (see contract notes).
        try checkpoints.proveWithdrawal(
            mmrProof.cpIndex,
            mmrProof.index,
            ledgerHash,
            mmrProof.siblings,
            mmrProof.isRight,
            mmrProof.peakIndex,
            mmrProof.otherPeaks,
            noteId
        ) returns (bool) {} catch {
            emit CheckpointRecordFailed(noteId);
        }

        if (depositId != bytes32(0)) {
            emit DepositRefunded(depositId, noteId, dest, amount, isUsdc);
        } else {
            emit WithdrawalPaid(noteId, dest, amount, isUsdc, mmrProof.index);
        }
    }

    /// @dev Claim tree used by Falcon (evm_spv::build_tree): parent = sha256(left || right);
    ///      an odd-sized level repeats its last node, so that node's sibling is itself.
    ///      claimSiblings has one entry per level, ordered by index bits (same as merkle_root_binary).
    function _inClaimTree(
        bytes32 leaf,
        bytes32 root,
        uint256 leafCount,
        uint256 index,
        bytes32[] calldata siblings
    ) internal pure returns (bool) {
        if (leafCount == 0 || index >= leafCount || root == bytes32(0)) return false;
        bytes32 h = leaf;
        uint256 n = leafCount;
        uint256 i = index;
        uint256 k = 0;
        while (n > 1) {
            if (k >= siblings.length) return false;
            bytes32 s = siblings[k];
            k++;
            h = i % 2 == 0 ? sha256(abi.encodePacked(h, s)) : sha256(abi.encodePacked(s, h));
            i /= 2;
            n = (n + 1) / 2;
        }
        return k == siblings.length && h == root;
    }
}
