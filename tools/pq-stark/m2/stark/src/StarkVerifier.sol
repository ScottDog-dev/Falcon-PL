// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

/// @title StarkVerifier (milestone 2 of the Falcon post-quantum STARK header verifier)
/// @notice Full STARK verifier for a toy AIR over Stark252 with Keccak-256 commitments:
///         trace commitment -> composition polynomial (AIR constraints) -> out-of-domain (OOD) check ->
///         DEEP composition -> FRI (fold 8, blowup 16) -> proof-of-work -> queries.
///         AIR (2 columns a,b over T rows): a' = b ; b' = a*b + a + b ; a[0]=a0, b[0]=b0, b[T-1]=bLast.
///         NOT AUDITED. Local test only.
contract StarkVerifier {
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
    uint256 internal constant Z0 = 0x1;
    uint256 internal constant Z1 = 0x63365fe0de874d9c90adb1e2f9c676e98c62155e4412e873ada5e1dee6feebb;
    uint256 internal constant Z2 = 0x625023929a2995b533120664329f8c7c5268e56ac8320da2a616626f41337e3;
    uint256 internal constant Z3 = 0x3b912c31d6a226e4a15988c6b7ec1915474043aac68553537192090b43635cd;
    uint256 internal constant Z4 = 0x800000000000011000000000000000000000000000000000000000000000000;
    uint256 internal constant Z5 = 0x1cc9a01f2178b3736f524e1d06398916739deaa1bbed178c525a1e211901146;
    uint256 internal constant Z6 = 0x1dafdc6d65d66b5accedf99bcd607383ad971a9537cdf25d59e99d90becc81e;
    uint256 internal constant Z7 = 0x446ed3ce295dda2b5ea677394813e6eab8bfbc55397aacac8e6df6f4bc9ca34;

    uint256 public immutable logT;
    uint256 public immutable logN;
    uint256 public immutable nQueries;
    uint256 public immutable powBits;
    uint256 public immutable nFolds;
    uint256 public immutable finalLen;
    uint256 public immutable omegaN;
    uint256 public immutable omegaT;
    uint256 public immutable gLast;

    struct Proof {
        uint256[3] pub; // a0, b0, bLast
        bytes32 rootTrace;
        bytes32 rootComp;
        uint256[5] ood; // a(z), b(z), a(gz), b(gz), H(z)
        bytes32[] friRoots;
        uint256[] finalCoeffs;
        uint64 nonce;
        uint256[] traceVals;
        uint256[] compVals;
        uint256[] friVals;
        bytes32[] path;
    }

    struct Ch { uint256[5] alpha; uint256[5] gamma; uint256 z; uint256 gz; uint256[] betas; uint256 perQ; }

    event Verified(bytes32 transcript);

    constructor(uint256 _logT, uint256 _nQueries, uint256 _powBits) {
        require(_logT >= 6 && _logT <= 28, "logT");
        logT = _logT; logN = _logT + LOG_BLOWUP; nQueries = _nQueries; powBits = _powBits;
        uint256 t = 1 << _logT; uint256 l = 0;
        while ((t >> (LOG_FOLD * (l + 1))) >= MIN_FINAL) l++;
        require(l >= 1, "folds");
        nFolds = l; finalLen = t >> (LOG_FOLD * l);
        omegaN = _expmod(G, (P - 1) >> (_logT + LOG_BLOWUP));
        uint256 wt = _expmod(G, (P - 1) >> _logT);
        omegaT = wt; gLast = _expmod(wt, P - 2);
    }

    function verify(Proof calldata p) public view returns (bytes32 h) {
        uint256 L = nFolds;
        require(p.friRoots.length == L - 1 && p.finalCoeffs.length == finalLen, "shape");
        for (uint256 i = 0; i < 3; i++) require(p.pub[i] < P, "pub");
        for (uint256 i = 0; i < 5; i++) require(p.ood[i] < P, "ood range");
        Ch memory c;
        c.betas = new uint256[](L);
        h = keccak256(abi.encodePacked(logT, p.pub[0], p.pub[1], p.pub[2], p.rootTrace));
        for (uint256 k = 0; k < 5; k++) c.alpha[k] = uint256(keccak256(abi.encodePacked(h, k))) & MASK;
        h = keccak256(abi.encodePacked(h, p.rootComp));
        c.z = uint256(keccak256(abi.encodePacked(h, uint256(100)))) & MASK;
        c.gz = mulmod(omegaT, c.z, P);
        _checkOod(p, c);
        h = keccak256(abi.encodePacked(h, p.ood));
        for (uint256 k = 0; k < 5; k++) c.gamma[k] = uint256(keccak256(abi.encodePacked(h, k))) & MASK;
        c.betas[0] = uint256(keccak256(abi.encodePacked(h, uint256(200)))) & MASK;
        for (uint256 i = 1; i < L; i++) { h = keccak256(abi.encodePacked(h, p.friRoots[i - 1])); c.betas[i] = uint256(h) & MASK; }
        h = keccak256(abi.encodePacked(h, p.finalCoeffs));
        h = keccak256(abi.encodePacked(h, p.nonce));
        require(powBits == 0 || uint256(h) >> (256 - powBits) == 0, "pow");
        uint256 d0 = logN - LOG_FOLD;
        uint256 perQ = 2 * d0;
        for (uint256 i = 1; i < L; i++) perQ += d0 - LOG_FOLD * i;
        c.perQ = perQ;
        uint256 Q = nQueries;
        require(p.traceVals.length == Q * 16 && p.compVals.length == Q * 8 && p.friVals.length == Q * (L - 1) * 8
                && p.path.length == Q * perQ, "len");
        uint256 cmask = (1 << d0) - 1;
        for (uint256 k = 0; k < Q; k++) {
            uint256 j = uint256(keccak256(abi.encodePacked(h, k))) & cmask;
            _query(p, c, k, j);
        }
    }

    function verifyTx(Proof calldata p) external { emit Verified(verify(p)); }

    /// AIR check at the out-of-domain point z: H(z) == sum alpha_i * C_i(z)
    function _checkOod(Proof calldata p, Ch memory c) internal view {
        uint256 z = c.z;
        uint256 a = p.ood[0]; uint256 b = p.ood[1];
        uint256 zT = z;
        for (uint256 i = 0; i < logT; i++) zT = mulmod(zT, zT, P);
        uint256 zl = addmod(z, P - gLast, P);
        // batch-invert (zT - 1), (z - 1), (z - gLast)
        uint256 d1 = addmod(zT, P - 1, P); uint256 d2 = addmod(z, P - 1, P);
        uint256 inv = _expmod(mulmod(mulmod(d1, d2, P), zl, P), P - 2);
        uint256 i1 = mulmod(mulmod(inv, d1, P), zl, P);           // 1/(z-1)
        uint256 iL = mulmod(mulmod(inv, d1, P), d2, P);           // 1/(z-gLast)
        uint256 zinv = mulmod(mulmod(mulmod(inv, d2, P), zl, P), zl, P); // (z-gLast)/(zT-1)
        uint256 e = mulmod(c.alpha[0], mulmod(addmod(p.ood[2], P - b, P), zinv, P), P);
        uint256 t2 = addmod(p.ood[3], P - addmod(addmod(mulmod(a, b, P), a, P), b, P), P);
        e = addmod(e, mulmod(c.alpha[1], mulmod(t2, zinv, P), P), P);
        e = addmod(e, mulmod(c.alpha[2], mulmod(addmod(a, P - p.pub[0], P), i1, P), P), P);
        e = addmod(e, mulmod(c.alpha[3], mulmod(addmod(b, P - p.pub[1], P), i1, P), P), P);
        e = addmod(e, mulmod(c.alpha[4], mulmod(addmod(b, P - p.pub[2], P), iL, P), P), P);
        require(e == p.ood[4], "ood");
    }

    function _query(Proof calldata p, Ch memory c, uint256 k, uint256 j) internal view {
        uint256 d0 = logN - LOG_FOLD;
        uint256 pi = k * c.perQ;
        require(_path(_leafHash(p.traceVals, k * 16, 16), p.path, pi, j, d0) == p.rootTrace, "merkle trace");
        pi += d0;
        require(_path(_leafHash(p.compVals, k * 8, 8), p.path, pi, j, d0) == p.rootComp, "merkle comp");
        pi += d0;
        uint256 n = 1 << logN;
        uint256 y = mulmod(SHIFT, _powSmall(omegaN, j), P);
        uint256 yinv = mulmod(SHIFT_INV, _powSmall(omegaN, (n - j) & (n - 1)), P);
        uint256 g = _foldMem(_deep(p, c, k, y), mulmod(c.betas[0], yinv, P));
        uint256 s = _pow8(SHIFT); uint256 sinv = _pow8(SHIFT_INV); uint256 w = _pow8(omegaN);
        uint256 lg = logN - LOG_FOLD;
        uint256 vi = k * (nFolds - 1) * 8;
        for (uint256 i = 1; i < nFolds; i++) {
            uint256 depth = lg - LOG_FOLD;
            uint256 leaf = j & ((1 << depth) - 1);
            require(p.friVals[vi + (j >> depth)] == g, "fold");
            require(_path(_leafHash(p.friVals, vi, 8), p.path, pi, leaf, depth) == p.friRoots[i - 1], "merkle fri");
            pi += depth;
            uint256 m = 1 << lg;
            uint256 yi = mulmod(sinv, _powSmall(w, (m - leaf) & (m - 1)), P);
            g = _foldCd(p.friVals, vi, mulmod(c.betas[i], yi, P));
            vi += 8;
            s = _pow8(s); sinv = _pow8(sinv); w = _pow8(w); lg -= LOG_FOLD; j = leaf;
        }
        uint256 x = mulmod(s, _powSmall(w, j), P);
        uint256 acc = 0;
        for (uint256 q = p.finalCoeffs.length; q > 0; q--) acc = addmod(mulmod(acc, x, P), p.finalCoeffs[q - 1], P);
        require(acc == g, "final");
    }

    /// DEEP composition values at the 8 coset points x_t = y * zeta^t
    function _deep(Proof calldata p, Ch memory c, uint256 k, uint256 y) internal view returns (uint256[8] memory dv) {
        uint256[8] memory zf = [Z0, Z1, Z2, Z3, Z4, Z5, Z6, Z7];
        uint256[16] memory den; uint256[16] memory pre;
        uint256 acc = 1;
        for (uint256 t = 0; t < 8; t++) {
            uint256 x = mulmod(y, zf[t], P);
            den[2 * t] = addmod(x, P - c.z, P); den[2 * t + 1] = addmod(x, P - c.gz, P);
        }
        for (uint256 i = 0; i < 16; i++) { pre[i] = acc; acc = mulmod(acc, den[i], P); }
        uint256 inv = _expmod(acc, P - 2);
        for (uint256 i = 16; i > 0; i--) { uint256 di = den[i - 1]; den[i - 1] = mulmod(pre[i - 1], inv, P); inv = mulmod(inv, di, P); }
        uint256 tb = k * 16; uint256 cb = k * 8;
        for (uint256 t = 0; t < 8; t++) {
            uint256 a = p.traceVals[tb + 2 * t]; uint256 b = p.traceVals[tb + 2 * t + 1]; uint256 hh = p.compVals[cb + t];
            uint256 u = addmod(addmod(mulmod(c.gamma[0], addmod(a, P - p.ood[0], P), P), mulmod(c.gamma[2], addmod(b, P - p.ood[1], P), P), P),
                               mulmod(c.gamma[4], addmod(hh, P - p.ood[4], P), P), P);
            uint256 v = addmod(mulmod(c.gamma[1], addmod(a, P - p.ood[2], P), P), mulmod(c.gamma[3], addmod(b, P - p.ood[3], P), P), P);
            dv[t] = addmod(mulmod(u, den[2 * t], P), mulmod(v, den[2 * t + 1], P), P);
        }
    }

    function _foldMem(uint256[8] memory v, uint256 r) internal pure returns (uint256) {
        uint256[8] memory z = [ZI0, ZI1, ZI2, ZI3, ZI4, ZI5, ZI6, ZI7];
        uint256 acc = 0;
        for (uint256 m = 8; m > 0; m--) {
            uint256 a = 0;
            for (uint256 t = 0; t < 8; t++) a = addmod(a, mulmod(v[t], z[(t * (m - 1)) & 7], P), P);
            acc = addmod(mulmod(acc, r, P), a, P);
        }
        return mulmod(acc, INV8, P);
    }

    function _foldCd(uint256[] calldata v, uint256 o, uint256 r) internal pure returns (uint256 res) {
        uint256[8] memory z = [ZI0, ZI1, ZI2, ZI3, ZI4, ZI5, ZI6, ZI7];
        assembly ("memory-safe") {
            let base := add(v.offset, mul(o, 32))
            let acc := 0
            for { let m := 8 } gt(m, 0) { m := sub(m, 1) } {
                let mm := sub(m, 1)
                let a := calldataload(base)
                for { let t := 1 } lt(t, 8) { t := add(t, 1) } {
                    a := addmod(a, mulmod(calldataload(add(base, mul(t, 32))), mload(add(z, mul(and(mul(t, mm), 7), 32))), P), P)
                }
                acc := addmod(mulmod(acc, r, P), a, P)
            }
            res := mulmod(acc, INV8, P)
        }
    }

    function _leafHash(uint256[] calldata v, uint256 o, uint256 cnt) internal pure returns (bytes32 hsh) {
        assembly ("memory-safe") {
            let fp := mload(0x40)
            calldatacopy(fp, add(v.offset, mul(o, 32)), mul(cnt, 32))
            hsh := keccak256(fp, mul(cnt, 32))
        }
    }

    function _path(bytes32 node, bytes32[] calldata pth, uint256 pi, uint256 idx, uint256 depth) internal pure returns (bytes32 r) {
        assembly ("memory-safe") {
            let off := add(pth.offset, mul(pi, 32))
            for { let d := 0 } lt(d, depth) { d := add(d, 1) } {
                let sib := calldataload(add(off, mul(d, 32)))
                switch and(idx, 1)
                case 0 { mstore(0, node) mstore(32, sib) }
                default { mstore(0, sib) mstore(32, node) }
                node := keccak256(0, 64)
                idx := shr(1, idx)
            }
            r := node
        }
    }

    function _pow8(uint256 a) internal pure returns (uint256) { a = mulmod(a, a, P); a = mulmod(a, a, P); return mulmod(a, a, P); }

    function _powSmall(uint256 b, uint256 e) internal pure returns (uint256 r) {
        r = 1;
        while (e > 0) { if (e & 1 == 1) r = mulmod(r, b, P); b = mulmod(b, b, P); e >>= 1; }
    }

    function _expmod(uint256 b, uint256 e) internal view returns (uint256 r) {
        (bool ok, bytes memory res) = address(5).staticcall(abi.encodePacked(uint256(32), uint256(32), uint256(32), b, e, P));
        require(ok, "modexp");
        r = abi.decode(res, (uint256));
    }
}
