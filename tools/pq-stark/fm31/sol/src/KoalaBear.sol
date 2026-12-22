// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title KoalaBear base field (p = 2^31 - 2^24 + 1) and quintic trinomial extension F[X]/(X^5 + X^2 - 1)
/// @notice Extension field elements are packed into one uint256:
///         c0 | (c1 << 32) | (c2 << 64) | (c3 << 96) | (c4 << 128), each ci in [0, P).
library KoalaBear {
    uint256 internal constant P = 0x7f000001; // 2130706433
    uint256 internal constant MASK32 = 0xffffffff;

    // Generator of F* (for coset shift in TwoAdicFriPcs): g = 3
    uint256 internal constant GENERATOR = 3;

    // Two-adic generators for 2^k roots of unity (k = 0..24), matching Plonky3 KoalaBearParameters::TWO_ADIC_GENERATORS
    function twoAdicGenerator(uint256 k) internal pure returns (uint256) {
        if (k == 0) return 0x1;
        if (k == 1) return 0x7f000000;
        if (k == 2) return 0x7e010002;
        if (k == 3) return 0x6832fe4a;
        if (k == 4) return 0x08dbd69c;
        if (k == 5) return 0x0a28f031;
        if (k == 6) return 0x5c4a5b99;
        if (k == 7) return 0x29b75a80;
        if (k == 8) return 0x17668b8a;
        if (k == 9) return 0x27ad539b;
        if (k == 10) return 0x334d48c7;
        if (k == 11) return 0x7744959c;
        if (k == 12) return 0x768fc6fa;
        if (k == 13) return 0x303964b2;
        if (k == 14) return 0x3e687d4d;
        if (k == 15) return 0x45a60e61;
        if (k == 16) return 0x6e2f4d7a;
        if (k == 17) return 0x163bd499;
        if (k == 18) return 0x6c4a8a45;
        if (k == 19) return 0x143ef899;
        if (k == 20) return 0x514ddcad;
        if (k == 21) return 0x484ef19b;
        if (k == 22) return 0x205d63c3;
        if (k == 23) return 0x68e7dd49;
        if (k == 24) return 0x6ac49f88;
        revert("KB: k>24");
    }

    function fAdd(uint256 a, uint256 b) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            r := add(a, b)
            if iszero(lt(r, 0x7f000001)) { r := sub(r, 0x7f000001) }
        }
    }

    function fSub(uint256 a, uint256 b) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            r := sub(add(a, 0x7f000001), b)
            if iszero(lt(r, 0x7f000001)) { r := sub(r, 0x7f000001) }
        }
    }

    function fNeg(uint256 a) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            r := mul(iszero(iszero(a)), sub(0x7f000001, a))
        }
    }

    function fMul(uint256 a, uint256 b) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            r := mod(mul(a, b), 0x7f000001)
        }
    }

    function fPow(uint256 base, uint256 exp) internal pure returns (uint256 res) {
        res = 1;
        uint256 b = base % P;
        while (exp > 0) {
            if ((exp & 1) != 0) res = fMul(res, b);
            b = fMul(b, b);
            exp >>= 1;
        }
    }

    function fInv(uint256 a) internal pure returns (uint256) {
        require(a != 0, "KB: div0");
        return fPow(a, P - 2);
    }

    function bitRev(uint256 x, uint256 bits) internal pure returns (uint256 r) {
        unchecked {
            for (uint256 i = 0; i < bits; i++) {
                r = (r << 1) | (x & 1);
                x >>= 1;
            }
        }
    }

    function packEF(uint256 c0, uint256 c1, uint256 c2, uint256 c3, uint256 c4) internal pure returns (uint256) {
        return c0 | (c1 << 32) | (c2 << 64) | (c3 << 96) | (c4 << 128);
    }

    function fromBase(uint256 c0) internal pure returns (uint256) {
        return c0;
    }

    /// @notice Read a canonical packed EF5 (5 little-endian uint32s = 20 bytes) from calldata at byte offset `off`.
    function readEFCalldataLE(bytes calldata data, uint256 off) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            let s := add(data.offset, off)
            let w := calldataload(s)
            // Bytes 0..19 are in top 160 bits of w (big-endian word)
            let b0 := shr(224, w)
            let c0 := or(or(shl(24, and(b0, 0xff)), shl(16, and(shr(8, b0), 0xff))), or(shl(8, and(shr(16, b0), 0xff)), and(shr(24, b0), 0xff)))
            let b1 := and(shr(192, w), 0xffffffff)
            let c1 := or(or(shl(24, and(b1, 0xff)), shl(16, and(shr(8, b1), 0xff))), or(shl(8, and(shr(16, b1), 0xff)), and(shr(24, b1), 0xff)))
            let b2 := and(shr(160, w), 0xffffffff)
            let c2 := or(or(shl(24, and(b2, 0xff)), shl(16, and(shr(8, b2), 0xff))), or(shl(8, and(shr(16, b2), 0xff)), and(shr(24, b2), 0xff)))
            let b3 := and(shr(128, w), 0xffffffff)
            let c3 := or(or(shl(24, and(b3, 0xff)), shl(16, and(shr(8, b3), 0xff))), or(shl(8, and(shr(16, b3), 0xff)), and(shr(24, b3), 0xff)))
            let b4 := and(shr(96, w), 0xffffffff)
            let c4 := or(or(shl(24, and(b4, 0xff)), shl(16, and(shr(8, b4), 0xff))), or(shl(8, and(shr(16, b4), 0xff)), and(shr(24, b4), 0xff)))
            r := or(or(or(or(c0, shl(32, c1)), shl(64, c2)), shl(96, c3)), shl(128, c4))
        }
    }

    function efAdd(uint256 a, uint256 b) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            let p := 0x7f000001
            let m := 0xffffffff
            let s0 := add(and(a, m), and(b, m))
            if iszero(lt(s0, p)) { s0 := sub(s0, p) }
            let s1 := add(and(shr(32, a), m), and(shr(32, b), m))
            if iszero(lt(s1, p)) { s1 := sub(s1, p) }
            let s2 := add(and(shr(64, a), m), and(shr(64, b), m))
            if iszero(lt(s2, p)) { s2 := sub(s2, p) }
            let s3 := add(and(shr(96, a), m), and(shr(96, b), m))
            if iszero(lt(s3, p)) { s3 := sub(s3, p) }
            let s4 := add(and(shr(128, a), m), and(shr(128, b), m))
            if iszero(lt(s4, p)) { s4 := sub(s4, p) }
            r := or(or(or(or(s0, shl(32, s1)), shl(64, s2)), shl(96, s3)), shl(128, s4))
        }
    }

    function efSub(uint256 a, uint256 b) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            let p := 0x7f000001
            let m := 0xffffffff
            let s0 := sub(add(and(a, m), p), and(b, m))
            if iszero(lt(s0, p)) { s0 := sub(s0, p) }
            let s1 := sub(add(and(shr(32, a), m), p), and(shr(32, b), m))
            if iszero(lt(s1, p)) { s1 := sub(s1, p) }
            let s2 := sub(add(and(shr(64, a), m), p), and(shr(64, b), m))
            if iszero(lt(s2, p)) { s2 := sub(s2, p) }
            let s3 := sub(add(and(shr(96, a), m), p), and(shr(96, b), m))
            if iszero(lt(s3, p)) { s3 := sub(s3, p) }
            let s4 := sub(add(and(shr(128, a), m), p), and(shr(128, b), m))
            if iszero(lt(s4, p)) { s4 := sub(s4, p) }
            r := or(or(or(or(s0, shl(32, s1)), shl(64, s2)), shl(96, s3)), shl(128, s4))
        }
    }

    function efNeg(uint256 a) internal pure returns (uint256) {
        return efSub(0, a);
    }

    function efMulBase(uint256 a, uint256 s) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            let p := 0x7f000001
            let m := 0xffffffff
            let r0 := mod(mul(and(a, m), s), p)
            let r1 := mod(mul(and(shr(32, a), m), s), p)
            let r2 := mod(mul(and(shr(64, a), m), s), p)
            let r3 := mod(mul(and(shr(96, a), m), s), p)
            let r4 := mod(mul(and(shr(128, a), m), s), p)
            r := or(or(or(or(r0, shl(32, r1)), shl(64, r2)), shl(96, r3)), shl(128, r4))
        }
    }

    function efMul(uint256 a, uint256 b) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            let p := 0x7f000001
            let m := 0xffffffff
            let a0 := and(a, m)
            let a1 := and(shr(32, a), m)
            let a2 := and(shr(64, a), m)
            let a3 := and(shr(96, a), m)
            let a4 := and(shr(128, a), m)

            let b0 := and(b, m)
            let b1 := and(shr(32, b), m)
            let b2 := and(shr(64, b), m)
            let b3 := and(shr(96, b), m)
            let b4 := and(shr(128, b), m)

            let d0 := mul(a0, b0)
            let d1 := add(mul(a0, b1), mul(a1, b0))
            let d2 := add(add(mul(a0, b2), mul(a1, b1)), mul(a2, b0))
            let d3 := add(add(add(mul(a0, b3), mul(a1, b2)), mul(a2, b1)), mul(a3, b0))
            let d4 := add(add(add(add(mul(a0, b4), mul(a1, b3)), mul(a2, b2)), mul(a3, b1)), mul(a4, b0))
            let d5 := add(add(add(mul(a1, b4), mul(a2, b3)), mul(a3, b2)), mul(a4, b1))
            let d6 := add(add(mul(a2, b4), mul(a3, b3)), mul(a4, b2))
            let d7 := add(mul(a3, b4), mul(a4, b3))
            let d8 := mul(a4, b4)

            let p4 := mul(p, 0x10000000000000000)
            let r0 := mod(sub(add(add(d0, d5), p4), d8), p)
            let r1 := mod(add(d1, d6), p)
            let r2 := mod(sub(add(add(add(d2, d7), d8), p4), d5), p)
            let r3 := mod(sub(add(add(d3, d8), p4), d6), p)
            let r4 := mod(sub(add(d4, p4), d7), p)

            r := or(or(or(or(r0, shl(32, r1)), shl(64, r2)), shl(96, r3)), shl(128, r4))
        }
    }

    /// @notice Multiply an EF5 element by X: (c0,c1,c2,c3,c4)*X = (c4, c0, c1 - c4, c2, c3)
    function efMulX(uint256 a) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            let p := 0x7f000001
            let m := 0xffffffff
            let c0 := and(a, m)
            let c1 := and(shr(32, a), m)
            let c2 := and(shr(64, a), m)
            let c3 := and(shr(96, a), m)
            let c4 := and(shr(128, a), m)
            let n2 := sub(add(c1, p), c4)
            if iszero(lt(n2, p)) { n2 := sub(n2, p) }
            r := or(or(or(or(c4, shl(32, c0)), shl(64, n2)), shl(96, c2)), shl(128, c3))
        }
    }

    /// @notice Recompose 5 EF5 chunks from calldata at `off` as sum_{k=0}^4 chunks[k] * X^k (Horner with efMulX).
    function recompose5Calldata(bytes calldata data, uint256 off) internal pure returns (uint256 acc) {
        acc = readEFCalldataLE(data, off + 80);
        acc = efAdd(efMulX(acc), readEFCalldataLE(data, off + 60));
        acc = efAdd(efMulX(acc), readEFCalldataLE(data, off + 40));
        acc = efAdd(efMulX(acc), readEFCalldataLE(data, off + 20));
        acc = efAdd(efMulX(acc), readEFCalldataLE(data, off));
    }

    function efPow(uint256 base, uint256 exp) internal pure returns (uint256 res) {
        res = 1;
        uint256 b = base;
        while (exp > 0) {
            if ((exp & 1) != 0) res = efMul(res, b);
            b = efMul(b, b);
            exp >>= 1;
        }
    }

    function efFrob(uint256 a) internal pure returns (uint256) {
        uint256 a0 = a & MASK32;
        uint256 a1 = (a >> 32) & MASK32;
        uint256 a2 = (a >> 64) & MASK32;
        uint256 a3 = (a >> 96) & MASK32;
        uint256 a4 = (a >> 128) & MASK32;
        uint256 res = fromBase(a0);
        res = efAdd(res, efMulBase(packEF(1576402667, 1173144480, 1567662457, 1206866823, 2428146), a1));
        res = efAdd(res, efMulBase(packEF(1680345488, 1381986, 615237464, 1380104858, 295431824), a2));
        res = efAdd(res, efMulBase(packEF(441230756, 323126830, 704986542, 1445620072, 503505220), a3));
        res = efAdd(res, efMulBase(packEF(1364444097, 1144738982, 2008416047, 143367062, 1027410849), a4));
        return res;
    }

    function efInv(uint256 a) internal pure returns (uint256) {
        require(a != 0, "KB: efDiv0");
        uint256 f1 = efFrob(a);
        uint256 f2 = efFrob(f1);
        uint256 f3 = efFrob(f2);
        uint256 f4 = efFrob(f3);
        uint256 conj = efMul(efMul(f1, f2), efMul(f3, f4));
        uint256 norm = efMul(a, conj);
        return efMulBase(conj, fInv(norm & MASK32));
    }

    /// @notice Montgomery batch inversion in EF5: replaces xs[i] with xs[i]^{-1} using a single efInv.
    function efBatchInvInPlace(uint256[] memory xs, uint256 len) internal pure {
        if (len == 0) return;
        uint256[] memory pref = new uint256[](len);
        uint256 acc = 1;
        unchecked {
            for (uint256 i = 0; i < len; i++) {
                pref[i] = acc;
                acc = efMul(acc, xs[i]);
            }
            uint256 invAcc = efInv(acc);
            for (uint256 i = len; i > 0; i--) {
                uint256 idx = i - 1;
                uint256 orig = xs[idx];
                xs[idx] = efMul(invAcc, pref[idx]);
                invAcc = efMul(invAcc, orig);
            }
        }
    }
}
