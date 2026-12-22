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
        assembly {
            r := add(a, b)
            if iszero(lt(r, 0x7f000001)) { r := sub(r, 0x7f000001) }
        }
    }

    function fSub(uint256 a, uint256 b) internal pure returns (uint256 r) {
        assembly {
            r := sub(add(a, 0x7f000001), b)
            if iszero(lt(r, 0x7f000001)) { r := sub(r, 0x7f000001) }
        }
    }

    function fNeg(uint256 a) internal pure returns (uint256 r) {
        assembly {
            r := mul(iszero(iszero(a)), sub(0x7f000001, a))
        }
    }

    function fMul(uint256 a, uint256 b) internal pure returns (uint256 r) {
        assembly {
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

    // ---- Packed Quintic Extension EF = F[X] / (X^5 + X^2 - 1), so X^5 = 1 - X^2 ----
    // X^5 = 1 - X^2
    // X^6 = X - X^3
    // X^7 = X^2 - X^4
    // X^8 = X^3 - X^5 = X^3 - 1 + X^2 = -1 + X^2 + X^3

    function packEF(uint256 c0, uint256 c1, uint256 c2, uint256 c3, uint256 c4) internal pure returns (uint256) {
        return c0 | (c1 << 32) | (c2 << 64) | (c3 << 96) | (c4 << 128);
    }

    function fromBase(uint256 c0) internal pure returns (uint256) {
        return c0;
    }

    function efAdd(uint256 a, uint256 b) internal pure returns (uint256 r) {
        assembly {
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
        assembly {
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
        assembly {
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
        assembly {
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

            // Unreduced products (max 5 * (2^31)^2 < 2^65, zero overflow in uint256)
            let d0 := mul(a0, b0)
            let d1 := add(mul(a0, b1), mul(a1, b0))
            let d2 := add(add(mul(a0, b2), mul(a1, b1)), mul(a2, b0))
            let d3 := add(add(add(mul(a0, b3), mul(a1, b2)), mul(a2, b1)), mul(a3, b0))
            let d4 := add(add(add(add(mul(a0, b4), mul(a1, b3)), mul(a2, b2)), mul(a3, b1)), mul(a4, b0))
            let d5 := add(add(add(mul(a1, b4), mul(a2, b3)), mul(a3, b2)), mul(a4, b1))
            let d6 := add(add(mul(a2, b4), mul(a3, b3)), mul(a4, b2))
            let d7 := add(mul(a3, b4), mul(a4, b3))
            let d8 := mul(a4, b4)

            // Reduce mod X^5 + X^2 - 1:
            // X^5 = 1 - X^2, X^6 = X - X^3, X^7 = X^2 - X^4, X^8 = -1 + X^2 + X^3
            // r0 = d0 + d5 - d8
            // r1 = d1 + d6
            // r2 = d2 - d5 + d7 + d8
            // r3 = d3 - d6 + d8
            // r4 = d4 - d7
            let p4 := mul(p, 0x10000000000000000) // plenty of headroom for subtraction
            let r0 := mod(sub(add(add(d0, d5), p4), d8), p)
            let r1 := mod(add(d1, d6), p)
            let r2 := mod(sub(add(add(add(d2, d7), d8), p4), d5), p)
            let r3 := mod(sub(add(add(d3, d8), p4), d6), p)
            let r4 := mod(sub(add(d4, p4), d7), p)

            r := or(or(or(or(r0, shl(32, r1)), shl(64, r2)), shl(96, r3)), shl(128, r4))
        }
    }

    function efPow(uint256 base, uint256 exp) internal pure returns (uint256 res) {
        res = 1; // packed (1, 0, 0, 0, 0)
        uint256 b = base;
        while (exp > 0) {
            if ((exp & 1) != 0) res = efMul(res, b);
            b = efMul(b, b);
            exp >>= 1;
        }
    }

    /// @notice Frobenius automorphism a -> a^p using Plonky3 KoalaBearParameters::FROBENIUS_COEFFS
    function efFrob(uint256 a) internal pure returns (uint256) {
        uint256 a0 = a & MASK32;
        uint256 a1 = (a >> 32) & MASK32;
        uint256 a2 = (a >> 64) & MASK32;
        uint256 a3 = (a >> 96) & MASK32;
        uint256 a4 = (a >> 128) & MASK32;
        // X^p, X^{2p}, X^{3p}, X^{4p} from KoalaBearParameters::FROBENIUS_COEFFS
        uint256 res = fromBase(a0);
        res = efAdd(res, efMulBase(packEF(1576402667, 1173144480, 1567662457, 1206866823, 2428146), a1));
        res = efAdd(res, efMulBase(packEF(1680345488, 1381986, 615237464, 1380104858, 295431824), a2));
        res = efAdd(res, efMulBase(packEF(441230756, 323126830, 704986542, 1445620072, 503505220), a3));
        res = efAdd(res, efMulBase(packEF(1364444097, 1144738982, 2008416047, 143367062, 1027410849), a4));
        return res;
    }

    /// @notice Multiplicative inverse in EF using Frobenius norm: a^{-1} = conj / N(a)
    function efInv(uint256 a) internal pure returns (uint256) {
        require(a != 0, "KB: efDiv0");
        uint256 f1 = efFrob(a);
        uint256 f2 = efFrob(f1);
        uint256 f3 = efFrob(f2);
        uint256 f4 = efFrob(f3);
        uint256 conj = efMul(efMul(f1, f2), efMul(f3, f4));
        uint256 norm = efMul(a, conj); // in base field: c0 only
        return efMulBase(conj, fInv(norm & MASK32));
    }
}
