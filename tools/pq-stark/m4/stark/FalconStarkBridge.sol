// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

/// The part of StarkVerifierW2 the bridge reads.
interface IStarkW2Headers {
    function accepted(bytes32 session) external view returns (bool);
    function keyOf(bytes32 session) external view returns (bytes32);
    function headersOf(bytes32 key) external view returns (bytes32);
    function comOf(bytes32 key) external view returns (bytes32);
}

/// round 4: bridge-side header acceptance for the STARK verifier (code and tests only; not deployed anywhere).
/// - StarkVerifierW2 proves "these N header statements were each signed 4-of-6 (Falcon-512) by these committees".
/// - This contract decides whether that is a valid extension of its own chain: network id, parent hash = previous hash, height = previous + 1
///   (inside the batch and from the bridge tip), each header's committee = the committee in force at that height, and each session once.
/// - Committee rotation: the committee in force signs a handover record (a 76-byte statement in the header layout with network = HANDOVER_NET):
///   height = first height of the new committee, parent = keccak(current committee), hash = keccak("fpl-committee-handover", network, from,
///   new committee). From that height on, only the new committee's headers are accepted.
/// Committee id = keccak256(abi.encodePacked(6 key hashes)), each key hash = keccak(h as 512 x u16 BE).
contract FalconStarkBridge {
    uint32 public constant HANDOVER_NET = 0x484f4e44; // "HOND": never a chain network id
    uint256 internal constant HB = 76;
    IStarkW2Headers public immutable verifier;
    uint32 public immutable network;

    bytes32 public tipHash;
    uint64 public tipHeight;
    struct Epoch { uint64 from; bytes32 com; }
    Epoch[] public epochs;
    mapping(bytes32 => bool) public sessionUsed;
    mapping(uint64 => bytes32) public headerAt;

    event HeaderAccepted(uint64 indexed height, bytes32 hash, bytes32 committee);
    event CommitteeHandover(uint64 indexed from, bytes32 oldCommittee, bytes32 newCommittee);

    /// genesis: the trusted starting point (tip) and committee schedule, set once by the deployer
    constructor(IStarkW2Headers _verifier, uint32 _network, uint64 _tipHeight, bytes32 _tipHash, uint64[] memory _from, bytes32[] memory _com) {
        require(_from.length == _com.length && _from.length >= 1 && _from[0] <= _tipHeight + 1, "genesis");
        for (uint256 i = 0; i < _from.length; i++) { require(i == 0 || _from[i] > _from[i - 1], "genesis order"); epochs.push(Epoch(_from[i], _com[i])); }
        verifier = _verifier; network = _network; tipHeight = _tipHeight; tipHash = _tipHash; headerAt[_tipHeight] = _tipHash;
    }

    function epochCount() external view returns (uint256) { return epochs.length; }

    function committeeAt(uint64 h) public view returns (bytes32) {
        for (uint256 i = epochs.length; i > 0; i--) if (epochs[i - 1].from <= h) return epochs[i - 1].com;
        revert("no committee");
    }

    function _proven(bytes32 session, bytes calldata stmts, bytes32[] calldata com) internal returns (uint256 n) {
        require(!sessionUsed[session], "replay");
        sessionUsed[session] = true;
        require(verifier.accepted(session), "not accepted");
        bytes32 key = verifier.keyOf(session);
        require(key != bytes32(0) && verifier.headersOf(key) == keccak256(stmts), "headers");
        require(verifier.comOf(key) == keccak256(abi.encodePacked(com)), "committee set");
        n = stmts.length / HB;
        require(n >= 1 && n * HB == stmts.length && com.length == 6 * n, "len");
    }

    function _parse(bytes calldata s, uint256 j) internal pure returns (uint64 h, bytes32 parent, bytes32 hash, uint32 net) {
        uint256 o = j * HB;
        h = uint64(bytes8(s[o:o + 8])); parent = bytes32(s[o + 8:o + 40]); hash = bytes32(s[o + 40:o + 72]); net = uint32(bytes4(s[o + 72:o + 76]));
    }

    function _comId(bytes32[] calldata com, uint256 j) internal pure returns (bytes32) { return keccak256(abi.encodePacked(com[6 * j:6 * j + 6])); }

    /// accept the headers of one verified proof, in order, on top of the current tip
    function submitHeaders(bytes32 session, bytes calldata hdrs, bytes32[] calldata com) external {
        uint256 n = _proven(session, hdrs, com);
        uint64 th = tipHeight; bytes32 tp = tipHash;
        for (uint256 j = 0; j < n; j++) {
            (uint64 h, bytes32 parent, bytes32 hash, uint32 net) = _parse(hdrs, j);
            require(net == network, "network");
            require(h == th + 1, "height");
            require(parent == tp, "parent");
            bytes32 c = _comId(com, j);
            require(c == committeeAt(h), "committee");
            th = h; tp = hash; headerAt[h] = hash;
            emit HeaderAccepted(h, hash, c);
        }
        tipHeight = th; tipHash = tp;
    }

    /// accept a committee handover signed 4-of-6 by the newest committee in the schedule
    function submitHandover(bytes32 session, bytes calldata rec, bytes32[] calldata com, bytes32[6] calldata newKeys) external {
        require(_proven(session, rec, com) == 1, "one record");
        (uint64 from, bytes32 parent, bytes32 hash, uint32 net) = _parse(rec, 0);
        require(net == HANDOVER_NET, "not handover");
        Epoch memory last = epochs[epochs.length - 1];
        bytes32 signer = _comId(com, 0);
        require(signer == last.com && parent == last.com, "signer");
        require(from > tipHeight && from > last.from, "from");
        bytes32 nc = keccak256(abi.encodePacked(newKeys));
        require(hash == keccak256(abi.encodePacked("fpl-committee-handover", network, from, nc)), "handover hash");
        epochs.push(Epoch(from, nc));
        emit CommitteeHandover(from, last.com, nc);
    }

    /// helper for signers and tests: the 76-byte handover statement the current committee signs
    function handoverRecord(uint64 from, bytes32 oldCom, bytes32 newCom) external view returns (bytes memory) {
        return abi.encodePacked(from, oldCom, keccak256(abi.encodePacked("fpl-committee-handover", network, from, newCom)), HANDOVER_NET);
    }
}
