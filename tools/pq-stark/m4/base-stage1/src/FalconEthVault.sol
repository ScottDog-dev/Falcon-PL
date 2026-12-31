// SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
// Copyright (c) 2025-2026 Scott Thomas Reynolds. All rights reserved. See LICENSE.
pragma solidity ^0.8.25;

import {EthCheckpointBridge} from "./EthCheckpointBridge.sol";

interface IERC20MinimalEth {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
}

/// @title FalconEthVault
/// @notice Ethereum Sepolia post-quantum token bridge for fETH and fUSDC, settled only through EthCheckpointBridge.
///
/// Deposits (Ethereum -> Falcon): depositEth / depositUsdc lock funds here and emit a Deposit event
/// with the Falcon recipient (dest20 = sha256(lowercase Falcon account)[:20]), the asset, the amount,
/// and a depositId. A Falcon watcher mints fETH / fUSDC from that event.
///
/// Pool funding (v3 recovery / liquidity): fundPool adds ETH and/or USDC to payout pools without
/// emitting a Deposit event (so nothing is minted on Falcon).
///
/// Withdrawals (Falcon -> Ethereum): claimWithdrawal pays ETH or USDC when
///   1. the Falcon header is in the cumulative header MMR of a finalized, unfrozen EthCheckpointBridge
///      daily checkpoint (covering every skipped epoch since the previous checkpoint),
///   2. that header's v5 seal binds its claim_root,
///   3. the withdrawal leaf sha256("eth-wd-v2|" || noteId || dest20 || uint64_be(amount) || flag)
///      is in the claim tree under claimRoot.
/// The leaf prefix "eth-wd-v2|" is distinct from both Base ("base-wd-v1|") and legacy Sepolia v3
/// ("evm-wd-v1|"), preventing any cross-bridge replay.
///
/// Completely non-custodial: no owner, no guardian, no pause, no rescue, no upgrade.
contract FalconEthVault {
    bytes public constant LEAF_PREFIX = "eth-wd-v2|";
    bytes public constant SEAL_PREFIX_V5 = "pl-ledger:v5-seal";
    uint64 public constant REFUND_AFTER = 3 days;

    EthCheckpointBridge public immutable checkpoints;
    address public immutable usdc;

    struct PegIn {
        address sender;
        bytes20 dest20;
        address token; // address(0) = ETH
        uint256 amount;
        uint64 timestamp;
        bool resolved;
    }

    struct HeaderOpening {
        bytes32 innerHash;
        bytes32 nextCommitteeRoot;
        bytes32 claimRoot;
        bytes32 headerMmrRoot;
    }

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
    mapping(bytes32 => bytes32) public refundNoteDeposit;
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
    event WithdrawalPaid(
        bytes32 indexed noteId,
        address indexed dest,
        uint256 amount,
        bool isUsdc,
        uint64 headerIndex
    );
    event DepositRefunded(
        bytes32 indexed depositId,
        bytes32 indexed noteId,
        address indexed sender,
        uint256 amount,
        bool isUsdc
    );
    event CheckpointRecordFailed(bytes32 indexed noteId);

    constructor(EthCheckpointBridge _checkpoints, address _usdc) {
        require(address(_checkpoints) != address(0) && _usdc != address(0), "zero addr");
        checkpoints = _checkpoints;
        usdc = _usdc;
    }

    function deriveDepositId(uint256 nonce) public view returns (bytes32) {
        return keccak256(abi.encode(block.chainid, address(this), nonce));
    }

    function refundNoteId(bytes32 depositId) public pure returns (bytes32) {
        return sha256(abi.encodePacked("refund|", depositId));
    }

    function depositEth(bytes20 dest20) external payable returns (bytes32 depositId) {
        require(msg.value > 0, "zero");
        require(msg.value <= type(uint64).max, "amount");
        require(dest20 != bytes20(0), "dest");
        depositId = _record(dest20, address(0), msg.value);
        ethPool += msg.value;
    }

    function depositUsdc(bytes20 dest20, uint256 amount) external returns (bytes32 depositId) {
        require(amount > 0, "zero");
        require(amount <= type(uint64).max, "amount");
        require(dest20 != bytes20(0), "dest");
        _pullExactUsdc(amount);
        depositId = _record(dest20, usdc, amount);
        usdcPool += amount;
    }

    /// @notice Add payout liquidity (e.g. funds recovered from legacy v3). Emits no Deposit, so nothing is minted.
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
        uint256 before = IERC20MinimalEth(usdc).balanceOf(address(this));
        require(IERC20MinimalEth(usdc).transferFrom(msg.sender, address(this), amount), "xfer");
        require(IERC20MinimalEth(usdc).balanceOf(address(this)) - before == amount, "fee");
    }

    function withdrawalLeaf(bytes32 noteId, address dest, uint256 amount, bool isUsdc) public pure returns (bytes32) {
        return sha256(abi.encodePacked(LEAF_PREFIX, noteId, dest, uint64(amount), isUsdc ? bytes1(0x01) : bytes1(0x00)));
    }

    function v5LedgerHash(HeaderOpening calldata h) public pure returns (bytes32) {
        return sha256(
            abi.encodePacked(SEAL_PREFIX_V5, h.innerHash, h.nextCommitteeRoot, h.claimRoot, h.headerMmrRoot)
        );
    }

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
            require(IERC20MinimalEth(usdc).transfer(dest, amount), "xfer");
        } else {
            require(ethPool >= amount, "pool");
            ethPool -= amount;
            (bool ok, ) = dest.call{value: amount}("");
            require(ok, "eth");
        }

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
