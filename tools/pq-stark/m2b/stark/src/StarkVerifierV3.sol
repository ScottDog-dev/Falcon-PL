// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

/// @title StarkVerifierV3 (Falcon PQ STARK verifier, milestone 2b: proof size)
/// @notice Same STARK as M2 (toy AIR, Stark252, Keccak-256, composition + OOD + DEEP + FRI fold 8) with:
///         - Merkle multi-proofs: query leaves are de-duplicated and shared upper levels are sent once;
///         - configurable blowup (fixed at deployment);
///         - staged multi-transaction submit: each transaction verifies a range of queries against the same
///           transcript; the header is accepted once every query range is covered.
///         NOT AUDITED. Local test only.
contract StarkVerifierV3 {
    uint256 internal constant P = 0x800000000000011000000000000000000000000000000000000000000000001;
    uint256 internal constant MASK = (1 << 251) - 1;
    uint256 internal constant G = 3;
    uint256 internal constant SHIFT = 3;
    uint256 internal constant SHIFT_INV = 0x2aaaaaaaaaaaab0555555555555555555555555555555555555555555555556;
    uint256 internal constant INV8 = 0x70000000000000ee00000000000000000000000000000000000000000000001;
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
    uint256 public immutable logBlowup;
    uint256 public immutable logN;
    uint256 public immutable nQueries;
    uint256 public immutable powBits;
    uint256 public immutable nFolds;
    uint256 public immutable finalLen;
    uint256 public immutable omegaN;
    uint256 public immutable omegaT;
    uint256 public immutable gLast;

    mapping(bytes32 => uint256) public doneMask;

    struct Proof {
        uint256[3] pub;
        bytes32 rootTrace;
        bytes32 rootComp;
        uint256[5] ood;
        bytes32[] friRoots;
        uint256[] finalCoeffs;
        uint64 nonce;
        uint256 k0;
        uint256 k1;
        uint256[] traceVals;
        bytes32[] traceNodes;
        uint256[] compVals;
        bytes32[] compNodes;
        uint256[] friVals;
        bytes32[] friNodes;
    }
    struct Ch { uint256[5] alpha; uint256[5] gamma; uint256 z; uint256 gz; uint256[] betas; }

    event Accepted(bytes32 session);
    event ChunkVerified(bytes32 session, uint256 k0, uint256 k1);

    constructor(uint256 _logT, uint256 _logBlowup, uint256 _nQueries, uint256 _powBits) {
        require(_logT >= 6 && _logT <= 28 && _logBlowup >= 1 && _logBlowup <= 8 && _nQueries <= 255, "params");
        logT = _logT; logBlowup = _logBlowup; logN = _logT + _logBlowup; nQueries = _nQueries; powBits = _powBits;
        uint256 t = 1 << _logT; uint256 l = 0;
        while ((t >> (LOG_FOLD * (l + 1))) >= MIN_FINAL) l++;
        require(l >= 1, "folds");
        nFolds = l; finalLen = t >> (LOG_FOLD * l);
        omegaN = _expmod(G, (P - 1) >> (_logT + _logBlowup));
        uint256 wt = _expmod(G, (P - 1) >> _logT);
        omegaT = wt; gLast = _expmod(wt, P - 2);
    }

    /// Verifies queries [k0, k1) of a proof. Returns the transcript hash (session id).
    function verify(Proof calldata p) public view returns (bytes32 h) {
        Ch memory c;
        h = _transcript(p, c);
        require(p.k0 < p.k1 && p.k1 <= nQueries, "range");
        uint256[] memory idx = new uint256[](p.k1 - p.k0);
        uint256 cmask = (1 << (logN - LOG_FOLD)) - 1;
        for (uint256 k = p.k0; k < p.k1; k++) idx[k - p.k0] = uint256(keccak256(abi.encodePacked(h, k))) & cmask;
        idx = _sortUnique(idx);
        _queries(p, c, idx);
    }

    /// One-transaction submit: all queries at once.
    function verifyTx(Proof calldata p) external {
        require(p.k0 == 0 && p.k1 == nQueries, "full range");
        emit Accepted(verify(p));
    }

    /// Staged submit: any number of transactions, each covering a range of queries of the same proof.
    function submitChunk(Proof calldata p) external {
        bytes32 h = verify(p);
        uint256 m = doneMask[h] | (((1 << (p.k1 - p.k0)) - 1) << p.k0);
        doneMask[h] = m;
        emit ChunkVerified(h, p.k0, p.k1);
        if (m == (1 << nQueries) - 1) emit Accepted(h);
    }

    function accepted(bytes32 session) external view returns (bool) { return doneMask[session] == (1 << nQueries) - 1; }

    function _transcript(Proof calldata p, Ch memory c) internal view returns (bytes32 h) {
        uint256 L = nFolds;
        require(p.friRoots.length == L - 1 && p.finalCoeffs.length == finalLen, "shape");
        for (uint256 i = 0; i < 3; i++) require(p.pub[i] < P, "pub");
        for (uint256 i = 0; i < 5; i++) require(p.ood[i] < P, "ood range");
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
    }

    function _checkOod(Proof calldata p, Ch memory c) internal view {
        uint256 z = c.z;
        uint256 a = p.ood[0]; uint256 b = p.ood[1];
        uint256 zT = z;
        for (uint256 i = 0; i < logT; i++) zT = mulmod(zT, zT, P);
        uint256 zl = addmod(z, P - gLast, P);
        uint256 d1 = addmod(zT, P - 1, P); uint256 d2 = addmod(z, P - 1, P);
        uint256 inv = _expmod(mulmod(mulmod(d1, d2, P), zl, P), P - 2);
        uint256 i1 = mulmod(mulmod(inv, d1, P), zl, P);
        uint256 iL = mulmod(mulmod(inv, d1, P), d2, P);
        uint256 zinv = mulmod(mulmod(mulmod(inv, d2, P), zl, P), zl, P);
        uint256 e = mulmod(c.alpha[0], mulmod(addmod(p.ood[2], P - b, P), zinv, P), P);
        uint256 t2 = addmod(p.ood[3], P - addmod(addmod(mulmod(a, b, P), a, P), b, P), P);
        e = addmod(e, mulmod(c.alpha[1], mulmod(t2, zinv, P), P), P);
        e = addmod(e, mulmod(c.alpha[2], mulmod(addmod(a, P - p.pub[0], P), i1, P), P), P);
        e = addmod(e, mulmod(c.alpha[3], mulmod(addmod(b, P - p.pub[1], P), i1, P), P), P);
        e = addmod(e, mulmod(c.alpha[4], mulmod(addmod(b, P - p.pub[2], P), iL, P), P), P);
        require(e == p.ood[4], "ood");
    }

    function _queries(Proof calldata p, Ch memory c, uint256[] memory idx) internal view {
        uint256 n = idx.length;
        uint256 d0 = logN - LOG_FOLD;
        require(p.traceVals.length == n * 16 && p.compVals.length == n * 8, "len0");
        bytes32[] memory hs = new bytes32[](n);
        for (uint256 i = 0; i < n; i++) hs[i] = _leafHash(p.traceVals, i * 16, 16);
        (bytes32 r, uint256 used) = _multi(_copy(idx), hs, p.traceNodes, 0, d0);
        require(r == p.rootTrace && used == p.traceNodes.length, "merkle trace");
        for (uint256 i = 0; i < n; i++) hs[i] = _leafHash(p.compVals, i * 8, 8);
        (r, used) = _multi(_copy(idx), hs, p.compNodes, 0, d0);
        require(r == p.rootComp && used == p.compNodes.length, "merkle comp");
        uint256[] memory g = new uint256[](n);
        {
            uint256 nn = 1 << logN;
            for (uint256 i = 0; i < n; i++) {
                uint256 j = idx[i];
                uint256 y = mulmod(SHIFT, _powSmall(omegaN, j), P);
                uint256 yinv = mulmod(SHIFT_INV, _powSmall(omegaN, (nn - j) & (nn - 1)), P);
                g[i] = _foldMem(_deep(p, c, i, y), mulmod(c.betas[0], yinv, P));
            }
        }
        _fri(p, c, idx, g);
    }

    function _fri(Proof calldata p, Ch memory c, uint256[] memory idx, uint256[] memory g) internal view {
        uint256 s = _pow8(SHIFT); uint256 sinv = _pow8(SHIFT_INV); uint256 w = _pow8(omegaN);
        uint256 lg = logN - LOG_FOLD;
        uint256 fv = 0; uint256 fn = 0;
        for (uint256 i = 1; i < nFolds; i++) {
            uint256 depth = lg - LOG_FOLD;
            uint256 cm = (1 << depth) - 1;
            uint256[] memory u = new uint256[](idx.length);
            for (uint256 t = 0; t < idx.length; t++) u[t] = idx[t] & cm;
            u = _sortUnique(u);
            uint256 m = u.length;
            require(p.friVals.length >= fv + m * 8, "len fri");
            for (uint256 t = 0; t < idx.length; t++) {
                uint256 leaf = idx[t] & cm; uint256 slot = 0;
                while (u[slot] != leaf) slot++;
                require(p.friVals[fv + slot * 8 + (idx[t] >> depth)] == g[t], "fold");
            }
            bytes32[] memory hs = new bytes32[](m);
            for (uint256 q = 0; q < m; q++) hs[q] = _leafHash(p.friVals, fv + q * 8, 8);
            (bytes32 r, uint256 used) = _multi(_copy(u), hs, p.friNodes, fn, depth);
            require(r == p.friRoots[i - 1], "merkle fri");
            fn = used;
            uint256 mm = 1 << lg;
            uint256[] memory ng = new uint256[](m);
            for (uint256 q = 0; q < m; q++) {
                uint256 yi = mulmod(sinv, _powSmall(w, (mm - u[q]) & (mm - 1)), P);
                ng[q] = _foldCd(p.friVals, fv + q * 8, mulmod(c.betas[i], yi, P));
            }
            fv += m * 8; idx = u; g = ng;
            s = _pow8(s); sinv = _pow8(sinv); w = _pow8(w); lg -= LOG_FOLD;
        }
        require(fv == p.friVals.length && fn == p.friNodes.length, "trailing");
        for (uint256 t = 0; t < idx.length; t++) {
            uint256 x = mulmod(s, _powSmall(w, idx[t]), P);
            uint256 acc = 0;
            for (uint256 q = p.finalCoeffs.length; q > 0; q--) acc = addmod(mulmod(acc, x, P), p.finalCoeffs[q - 1], P);
            require(acc == g[t], "final");
        }
    }

    /// Merkle multi-proof: sorted unique leaf indices + their hashes; consumes sibling nodes from nodes[cur..].
    function _multi(uint256[] memory id, bytes32[] memory hs, bytes32[] calldata nodes, uint256 cur, uint256 depth)
        internal pure returns (bytes32, uint256)
    {
        uint256 n = id.length;
        for (uint256 d = 0; d < depth; d++) {
            uint256 m = 0; uint256 i = 0;
            while (i < n) {
                uint256 x = id[i]; bytes32 hh = hs[i]; bytes32 par;
                if (x & 1 == 0 && i + 1 < n && id[i + 1] == x + 1) { par = _h2(hh, hs[i + 1]); i += 2; }
                else { bytes32 sib = nodes[cur++]; par = (x & 1 == 0) ? _h2(hh, sib) : _h2(sib, hh); i += 1; }
                id[m] = x >> 1; hs[m] = par; m++;
            }
            n = m;
        }
        require(n == 1, "multi");
        return (hs[0], cur);
    }

    function _h2(bytes32 a, bytes32 b) internal pure returns (bytes32 r) {
        assembly ("memory-safe") { mstore(0, a) mstore(32, b) r := keccak256(0, 64) }
    }

    function _copy(uint256[] memory a) internal pure returns (uint256[] memory b) {
        b = new uint256[](a.length); for (uint256 i = 0; i < a.length; i++) b[i] = a[i];
    }

    function _sortUnique(uint256[] memory a) internal pure returns (uint256[] memory) {
        uint256 n = a.length;
        for (uint256 i = 1; i < n; i++) { uint256 v = a[i]; uint256 j = i; while (j > 0 && a[j - 1] > v) { a[j] = a[j - 1]; j--; } a[j] = v; }
        uint256 m = 0;
        for (uint256 i = 0; i < n; i++) if (m == 0 || a[m - 1] != a[i]) a[m++] = a[i];
        assembly ("memory-safe") { mstore(a, m) }
        return a;
    }

    function _deep(Proof calldata p, Ch memory c, uint256 slot, uint256 y) internal view returns (uint256[8] memory dv) {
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
        uint256 tb = slot * 16; uint256 cb = slot * 8;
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
