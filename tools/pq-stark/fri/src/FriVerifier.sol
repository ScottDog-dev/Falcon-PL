// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

/// @title FriVerifier (milestone 1 of the Falcon post-quantum STARK header verifier)
/// @notice Verifies a FRI low-degree proof over the Stark252 field (p = 2^251 + 17*2^192 + 1) with Keccak-256
///         Merkle commitments, fold factor 8, blowup 16 and Fiat-Shamir proof-of-work. No pairing, no trusted
///         setup: security rests on Keccak-256 and the FRI soundness conjecture. NOT AUDITED. Local test only.
contract FriVerifier {
    uint256 internal constant P = 0x800000000000011000000000000000000000000000000000000000000000001;
    uint256 internal constant MASK = (1 << 251) - 1;
    uint256 internal constant G = 3;
    uint256 internal constant SHIFT = 3;
    uint256 internal constant SHIFT_INV = 0x2aaaaaaaaaaaab0555555555555555555555555555555555555555555555556;
    uint256 internal constant INV8 = 0x70000000000000ee00000000000000000000000000000000000000000000001;
    uint256 internal constant LOG_BLOWUP = 4;
    uint256 internal constant LOG_FOLD = 3;
    uint256 internal constant MIN_FINAL = 16;
    uint256 internal constant ZI0 = 0x1;
    uint256 internal constant ZI1 = 0x446ed3ce295dda2b5ea677394813e6eab8bfbc55397aacac8e6df6f4bc9ca34;
    uint256 internal constant ZI2 = 0x1dafdc6d65d66b5accedf99bcd607383ad971a9537cdf25d59e99d90becc81e;
    uint256 internal constant ZI3 = 0x1cc9a01f2178b3736f524e1d06398916739deaa1bbed178c525a1e211901146;
    uint256 internal constant ZI4 = 0x800000000000011000000000000000000000000000000000000000000000000;
    uint256 internal constant ZI5 = 0x3b912c31d6a226e4a15988c6b7ec1915474043aac68553537192090b43635cd;
    uint256 internal constant ZI6 = 0x625023929a2995b533120664329f8c7c5268e56ac8320da2a616626f41337e3;
    uint256 internal constant ZI7 = 0x63365fe0de874d9c90adb1e2f9c676e98c62155e4412e873ada5e1dee6feebb;

    uint256 public immutable logN0;
    uint256 public immutable nQueries;
    uint256 public immutable powBits;
    uint256 public immutable nLayers;
    uint256 public immutable finalLen;
    uint256 public immutable omega0;

    event Verified(bytes32 transcript);

    constructor(uint256 _logN0, uint256 _nQueries, uint256 _powBits) {
        require(_logN0 >= 8 && _logN0 <= 40, "logN0");
        logN0 = _logN0; nQueries = _nQueries; powBits = _powBits;
        uint256 d = 1 << (_logN0 - LOG_BLOWUP);
        uint256 l = 0;
        while ((d >> (LOG_FOLD * (l + 1))) >= MIN_FINAL) l++;
        nLayers = l;
        finalLen = d >> (LOG_FOLD * l);
        omega0 = _expmod(G, (P - 1) >> _logN0);
    }

    struct Ctx { bytes32 h; uint256 vi; uint256 pi; }

    /// @return transcript the final Fiat-Shamir state (binds the whole proof)
    function verify(bytes32[] calldata roots, uint256[] calldata finalCoeffs, uint64 nonce,
                    uint256[] calldata vals, bytes32[] calldata path) public view returns (bytes32 transcript) {
        uint256 L = nLayers;
        require(roots.length == L && finalCoeffs.length == finalLen, "shape");
        uint256[] memory betas = new uint256[](L);
        bytes32 h = keccak256(abi.encodePacked(logN0, roots[0]));
        betas[0] = uint256(h) & MASK;
        for (uint256 i = 1; i < L; i++) { h = keccak256(abi.encodePacked(h, roots[i])); betas[i] = uint256(h) & MASK; }
        h = keccak256(abi.encodePacked(h, finalCoeffs));
        h = keccak256(abi.encodePacked(h, nonce));
        require(uint256(h) >> (256 - powBits) == 0, "pow");
        uint256 depthSum = 0;
        for (uint256 i = 0; i < L; i++) depthSum += logN0 - LOG_FOLD * (i + 1);
        require(vals.length == nQueries * L * 8 && path.length == nQueries * depthSum, "len");
        Ctx memory c = Ctx(h, 0, 0);
        uint256 c0mask = (1 << (logN0 - LOG_FOLD)) - 1;
        for (uint256 k = 0; k < nQueries; k++) {
            uint256 j = uint256(keccak256(abi.encodePacked(h, k))) & c0mask;
            _query(c, j, roots, finalCoeffs, vals, path, betas);
        }
        return h;
    }

    /// Same as verify, as a state-changing call so the gas of a real transaction can be measured.
    function verifyTx(bytes32[] calldata roots, uint256[] calldata finalCoeffs, uint64 nonce,
                      uint256[] calldata vals, bytes32[] calldata path) external {
        emit Verified(verify(roots, finalCoeffs, nonce, vals, path));
    }

    function _query(Ctx memory c, uint256 j, bytes32[] calldata roots, uint256[] calldata finalCoeffs,
                    uint256[] calldata vals, bytes32[] calldata path, uint256[] memory betas) internal view {
        uint256 s = SHIFT; uint256 sinv = SHIFT_INV; uint256 w = omega0;
        uint256 lg = logN0; uint256 g = 0;
        for (uint256 i = 0; i < roots.length; i++) {
            uint256 depth = lg - LOG_FOLD;            // leaves in this layer = 2^depth
            uint256 leaf = j & ((1 << depth) - 1);
            if (i > 0) {
                uint256 pos = j >> depth;
                require(vals[c.vi + pos] == g, "fold");
            }
            // Merkle: leaf = keccak(8 values), then the authentication path (assembly, scratch space)
            bytes32 node = _merkle(vals, c.vi, path, c.pi, leaf, depth);
            require(node == roots[i], "merkle");
            c.pi += depth;
            // fold: y = s * w^leaf ; yinv = sinv * w^(N - leaf)
            uint256 n = 1 << lg;
            uint256 yinv = mulmod(sinv, _powSmall(w, (n - leaf) & (n - 1)), P);
            g = _fold(vals, c.vi, mulmod(betas[i], yinv, P));
            c.vi += 8;
            // next layer
            s = _pow8(s); sinv = _pow8(sinv); w = _pow8(w); lg -= LOG_FOLD; j = leaf;
        }
        // final: x = s * w^j in the last domain (size 2^lg)
        uint256 x = mulmod(s, _powSmall(w, j), P);
        uint256 acc = 0;
        for (uint256 k = finalCoeffs.length; k > 0; k--) acc = addmod(mulmod(acc, x, P), finalCoeffs[k - 1], P);
        require(acc == g, "final");
    }

    function _merkle(uint256[] calldata v, uint256 vi, bytes32[] calldata pth, uint256 pi, uint256 idx, uint256 depth)
        internal pure returns (bytes32 node)
    {
        assembly ("memory-safe") {
            let vOff := add(v.offset, mul(vi, 32))
            let pOff := add(pth.offset, mul(pi, 32))
            let fp := mload(0x40)
            calldatacopy(fp, vOff, 256)
            node := keccak256(fp, 256)
            for { let d := 0 } lt(d, depth) { d := add(d, 1) } {
                let sib := calldataload(add(pOff, mul(d, 32)))
                switch and(idx, 1)
                case 0 { mstore(0, node) mstore(32, sib) }
                default { mstore(0, sib) mstore(32, node) }
                node := keccak256(0, 64)
                idx := shr(1, idx)
            }
        }
    }

    /// g = (1/8) * sum_m r^m * sum_t v_t * zeta^(-t*m), r = beta / y
    function _fold(uint256[] calldata v, uint256 o, uint256 r) internal pure returns (uint256 res) {
        uint256[8] memory z = [ZI0, ZI1, ZI2, ZI3, ZI4, ZI5, ZI6, ZI7];
        assembly ("memory-safe") {
            let base := add(v.offset, mul(o, 32))
            let p := P
            let acc := 0
            for { let m := 8 } gt(m, 0) { m := sub(m, 1) } {
                let mm := sub(m, 1)
                let a := calldataload(base)
                for { let t := 1 } lt(t, 8) { t := add(t, 1) } {
                    let zz := mload(add(z, mul(and(mul(t, mm), 7), 32)))
                    a := addmod(a, mulmod(calldataload(add(base, mul(t, 32))), zz, p), p)
                }
                acc := addmod(mulmod(acc, r, p), a, p)
            }
            res := mulmod(acc, INV8, p)
        }
    }

    function _pow8(uint256 a) internal pure returns (uint256) {
        a = mulmod(a, a, P); a = mulmod(a, a, P); return mulmod(a, a, P);
    }

    function _powSmall(uint256 b, uint256 e) internal pure returns (uint256 r) {
        r = 1;
        while (e > 0) { if (e & 1 == 1) r = mulmod(r, b, P); b = mulmod(b, b, P); e >>= 1; }
    }

    function _expmod(uint256 b, uint256 e) internal view returns (uint256 r) {
        bytes memory out = new bytes(32);
        (bool ok, bytes memory res) = address(5).staticcall(abi.encodePacked(uint256(32), uint256(32), uint256(32), b, e, P));
        require(ok, "modexp"); out = res; r = abi.decode(out, (uint256));
    }
}
