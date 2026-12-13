// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

/// @title StarkVerifierW2 (Falcon PQ STARK, M4 slice 5: wired outer circuit + in-circuit inner transcript and query indices)
/// @notice pub = [R0, R1, R2, HF, H0]: inner roots, inner final transcript hash, inner transcript seed. The circuit replays the
///         inner Poseidon transcript H0 -> HF, checks the inner PoW (HF < 2^(256-pow)), derives each query index from
///         hash2(HF, k) and binds it to the Merkle direction bits of the three inner paths. Witness 9 cols, setup 11 cols.
/// (slice 4 notes follow)
/// @notice The outer circuit chains Poseidon blocks (128 rows) into the inner verifier's Merkle work (leaf sponges and
///         authentication paths) and binds each path end to an inner commitment root (pub[0..2]).
///         Witness tree (6 cols): s0 s1 s2 a0 a1 d. Setup tree (6 cols): new abs path e0 e1 e2, fixed by the inner
///         proof's shape; its root is an immutable of this contract (rootPre), not chosen by the prover.
///         Periodic (6): rk0..2 full act last, from two fixed coefficient data contracts. 14 transition constraints
///         (x^T - 1) + 3 row-0 boundary constraints (x - 1). H split in 4.
///         Transcript, DEEP, FRI and multiproofs as V4 below.
/// @notice Same STARK as M2 (toy AIR, Stark252, Keccak-256, composition + OOD + DEEP + FRI fold 8) with:
///         - Merkle multi-proofs: query leaves are de-duplicated and shared upper levels are sent once;
///         - configurable blowup (fixed at deployment);
///         - staged multi-transaction submit: each transaction verifies a range of queries against the same
///           transcript; the header is accepted once every query range is covered.
///         V4: assembly multi-proof and sort, one batched inversion per transaction, FRI values the verifier
///         already knows are not sent (calldata packing), assembly powers.
///         NOT AUDITED. Local test only.
contract StarkVerifierW2 {
    uint256 internal constant P = 0x800000000000011000000000000000000000000000000000000000000000001;
    uint256 internal constant MASK = (1 << 251) - 1;
    uint256 internal constant G = 3;
    uint256 internal constant SHIFT = 3;
    uint256 internal constant SHIFT_INV = __SHIFTINV__;
    uint256 internal constant INV8 = __INV8__;
    uint256 internal constant LOG_FOLD = 3;
    uint256 internal constant MIN_FINAL = 16;
__ZINV__
__ZFWD__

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
    address public immutable perA;
    address public immutable perB;
    bytes32 public immutable rootPre;
    uint256 public immutable k3;

    mapping(bytes32 => uint256) public doneMask;
    /// Fixed-row bindings of the challenge slice: col(omega^row) = pub[kind] (kind < 10) or bindVal (kind 255).
    /// The layout is fixed by the deployer with the proof shape (like rootPre), never chosen by the prover.
    uint256[] public bindX;
    uint256[] public bindCol;
    uint256[] public bindKind;
    uint256[] public bindVal;

    struct Proof {
        uint256[10] pub;
        bytes32 rootTrace;
        bytes32 rootComp;
        uint256[44] ood;
        bytes32[] friRoots;
        uint256[] finalCoeffs;
        uint64 nonce;
        uint256 k0;
        uint256 k1;
        uint256[] traceVals;
        bytes32[] traceNodes;
        uint256[] preVals;
        bytes32[] preNodes;
        uint256[] compVals;
        bytes32[] compNodes;
        uint256[] friVals;
        bytes32[] friNodes;
    }
    struct Ch { uint256[33] alpha; uint256[44] gamma; uint256 z; uint256 gz; uint256[] betas; }

    event Accepted(bytes32 session);
    event ChunkVerified(bytes32 session, uint256 k0, uint256 k1);

    constructor(uint256 _logT, uint256 _logBlowup, uint256 _nQueries, uint256 _powBits, address _perA, address _perB, bytes32 _rootPre, uint256 _logC, uint256[] memory _bind, uint256[] memory _bindC) {
        require(_logT >= 8 && _perA.code.length == 12289 && _perB.code.length == 12289, "per");
        perA = _perA; perB = _perB; rootPre = _rootPre;
        require(_logC >= 4 && _logC <= 40, "logC");
        k3 = 1 + (1 << _logC) + (1 << (2 * _logC));
        require(_logT >= 6 && _logT <= 28 && _logBlowup >= 1 && _logBlowup <= 8 && _nQueries <= 255, "params");
        logT = _logT; logBlowup = _logBlowup; logN = _logT + _logBlowup; nQueries = _nQueries; powBits = _powBits;
        uint256 t = 1 << _logT; uint256 l = 0;
        while ((t >> (LOG_FOLD * (l + 1))) >= MIN_FINAL) l++;
        require(l >= 1, "folds");
        nFolds = l; finalLen = t >> (LOG_FOLD * l);
        omegaN = _expmod(G, (P - 1) >> (_logT + _logBlowup));
        uint256 wt = _expmod(G, (P - 1) >> _logT);
        omegaT = wt; gLast = _expmod(wt, P - 2);
        require(_bind.length == _bindC.length && _bind.length <= 64, "bind");
        for (uint256 i = 0; i < _bind.length; i++) {
            uint256 r = _bind[i] >> 72; uint256 col = (_bind[i] >> 64) & 0xff; uint256 kd = (_bind[i] >> 56) & 0xff;
            require(r > 0 && r < t && col < 20 && (kd < 10 || kd == 255) && _bindC[i] < P, "bind");
            bindX.push(_expmod(wt, r)); bindCol.push(col); bindKind.push(kd); bindVal.push(_bindC[i]);
        }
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
        for (uint256 i = 0; i < 10; i++) require(p.pub[i] < P, "pub");
        for (uint256 i = 0; i < 44; i++) require(p.ood[i] < P, "ood range");
        c.betas = new uint256[](L);
        h = keccak256(abi.encodePacked(logT, p.pub, rootPre, p.rootTrace));
        for (uint256 k = 0; k < 33; k++) c.alpha[k] = uint256(keccak256(abi.encodePacked(h, k))) & MASK;
        bytes32 h0 = h;
        h = keccak256(abi.encodePacked(h, p.rootComp));
        c.z = uint256(keccak256(abi.encodePacked(h, uint256(100)))) & MASK;
        c.gz = mulmod(omegaT, c.z, P);
        _checkOod(p, c, h0);
        h = keccak256(abi.encodePacked(h, p.ood));
        for (uint256 k = 0; k < 44; k++) c.gamma[k] = uint256(keccak256(abi.encodePacked(h, k))) & MASK;
        c.betas[0] = uint256(keccak256(abi.encodePacked(h, uint256(200)))) & MASK;
        for (uint256 i = 1; i < L; i++) { h = keccak256(abi.encodePacked(h, p.friRoots[i - 1])); c.betas[i] = uint256(h) & MASK; }
        h = keccak256(abi.encodePacked(h, p.finalCoeffs));
        h = keccak256(abi.encodePacked(h, p.nonce));
        require(powBits == 0 || uint256(h) >> (256 - powBits) == 0, "pow");
    }

    function _periodic(uint256 y) internal view returns (uint256[6] memory pv) {
        address a = perA; address b = perB;
        assembly ("memory-safe") {
            let d := mload(0x40)
            for { let half := 0 } lt(half, 2) { half := add(half, 1) } {
                switch half case 0 { extcodecopy(a, d, 1, 12288) } default { extcodecopy(b, d, 1, 12288) }
                for { let k := 0 } lt(k, 3) { k := add(k, 1) } {
                    let acc := 0
                    let base := add(d, shl(12, k))
                    for { let q := 128 } gt(q, 0) { q := sub(q, 1) } { acc := addmod(mulmod(acc, y, P), mload(add(base, shl(5, sub(q, 1)))), P) }
                    mstore(add(pv, shl(5, add(mul(half, 3), k))), acc)
                }
            }
        }
    }

    function _sb(uint256 a, uint256 b) internal pure returns (uint256) { return addmod(a, P - b, P); }

    // ood layout: column i at z = o[i], at g*z = o[20+i], H0..H3 = o[40..43]. Columns: 0 s0 1 s1 2 s2 3 a0 4 a1 5 d 6 ix 7 v 8 acc
    // | 9 new 10 abs 11 path 12 tr 13 fork 14 rng 15 e0 16 e1 17 e2 18 e3 19 sv
    /// rounds (3) + idle copy (3)
    function _cA(uint256[44] memory o, uint256[6] memory pv, uint256[33] memory al) internal pure returns (uint256 e) {
        uint256 full = pv[3]; uint256 nf = addmod(1, P - full, P);
        uint256 s0 = addmod(o[0], pv[0], P); uint256 s1 = addmod(o[1], pv[1], P); uint256 s2 = addmod(o[2], pv[2], P);
        s0 = addmod(mulmod(full, mulmod(mulmod(s0, s0, P), s0, P), P), mulmod(nf, s0, P), P);
        s1 = addmod(mulmod(full, mulmod(mulmod(s1, s1, P), s1, P), P), mulmod(nf, s1, P), P);
        s2 = mulmod(mulmod(s2, s2, P), s2, P);
        uint256 sm = addmod(addmod(s0, s1, P), s2, P);
        uint256 act = pv[4];
        e = mulmod(al[0], mulmod(act, _sb(o[20], addmod(sm, addmod(s0, s0, P), P)), P), P);
        e = addmod(e, mulmod(al[1], mulmod(act, _sb(o[21], _sb(sm, addmod(s1, s1, P))), P), P), P);
        e = addmod(e, mulmod(al[2], mulmod(act, _sb(o[22], _sb(sm, addmod(addmod(s2, s2, P), s2, P))), P), P), P);
        uint256 idle = _sb(1, addmod(act, pv[5], P));
        for (uint256 k = 0; k < 3; k++) e = addmod(e, mulmod(al[3 + k], mulmod(idle, _sb(o[20 + k], o[k]), P), P), P);
    }

    /// block-constant inputs, d, ix, v, acc and the bit decomposition (v6..v21)
    function _cB(uint256[44] memory o, uint256 last, uint256 kk, uint256[33] memory al) internal pure returns (uint256 e) {
        uint256 nl = _sb(1, last); uint256 rng = o[14]; uint256 nr = _sb(1, rng); uint256 nlr = mulmod(nl, nr, P);
        e = mulmod(al[6], mulmod(nlr, _sb(o[23], o[3]), P), P);
        e = addmod(e, mulmod(al[7], mulmod(nlr, _sb(o[24], o[4]), P), P), P);
        e = addmod(e, mulmod(al[8], mulmod(nl, _sb(o[25], o[5]), P), P), P);
        e = addmod(e, mulmod(al[9], _sb(mulmod(o[5], o[5], P), o[5]), P), P);
        e = addmod(e, mulmod(al[10], mulmod(_sb(1, o[11]), o[5], P), P), P);
        e = addmod(e, mulmod(al[11], mulmod(nl, _sb(o[26], o[6]), P), P), P);
        e = addmod(e, mulmod(al[12], mulmod(last, _sb(_sb(o[26], mulmod(nr, o[6], P)), mulmod(o[39], o[25], P)), P), P), P);
        uint256 rnl = mulmod(rng, nl, P); uint256 lnr = mulmod(last, o[34], P);
        e = addmod(e, mulmod(al[13], mulmod(rnl, _sb(o[27], o[7]), P), P), P);
        e = addmod(e, mulmod(al[14], mulmod(lnr, _sb(o[27], o[0]), P), P), P);
        uint256 nb = addmod(addmod(o[23], o[23], P), o[24], P);
        e = addmod(e, mulmod(al[15], mulmod(rnl, _sb(_sb(o[28], mulmod(4, o[8], P)), nb), P), P), P);
        e = addmod(e, mulmod(al[16], mulmod(lnr, _sb(o[28], nb), P), P), P);
        e = addmod(e, mulmod(al[17], mulmod(rng, _sb(mulmod(o[3], o[3], P), o[3]), P), P), P);
        e = addmod(e, mulmod(al[18], mulmod(rng, _sb(mulmod(o[4], o[4], P), o[4]), P), P), P);
        uint256 osv = mulmod(rng, _sb(1, o[19]), P);
        e = addmod(e, mulmod(al[19], mulmod(osv, o[3], P), P), P);
        e = addmod(e, mulmod(al[20], mulmod(mulmod(osv, _sb(2, o[19]), P), o[4], P), P), P);
        e = addmod(e, mulmod(al[21], mulmod(mulmod(last, rng, P), _sb(mulmod(_sb(o[7], mulmod(o[19], o[8], P)), kk, P), o[6]), P), P), P);
    }

    /// hand-off by the next block's op (v22..v24)
    function _cC(uint256[44] memory o, uint256 last, uint256 hf, uint256[33] memory al) internal pure returns (uint256 e) {
        uint256 nw = o[29]; uint256 ab = o[30]; uint256 pa = o[31]; uint256 tr = o[32]; uint256 fk = o[33]; uint256 dn = o[25]; uint256 nd = _sb(1, dn);
        uint256 x = addmod(mulmod(nw, _sb(o[20], o[23]), P), mulmod(ab, _sb(_sb(o[20], o[0]), o[23]), P), P);
        x = addmod(x, mulmod(pa, addmod(mulmod(nd, _sb(o[20], o[0]), P), mulmod(dn, _sb(o[20], o[23]), P), P), P), P);
        x = addmod(x, addmod(mulmod(tr, _sb(o[20], o[0]), P), mulmod(fk, _sb(o[20], hf), P), P), P);
        e = mulmod(al[22], mulmod(last, x, P), P);
        x = addmod(mulmod(nw, _sb(o[21], o[24]), P), mulmod(ab, _sb(_sb(o[21], o[1]), o[24]), P), P);
        x = addmod(x, mulmod(pa, addmod(mulmod(nd, _sb(o[21], o[23]), P), mulmod(dn, _sb(o[21], o[0]), P), P), P), P);
        x = addmod(x, mulmod(addmod(tr, fk, P), _sb(o[21], o[23]), P), P);
        e = addmod(e, mulmod(al[23], mulmod(last, x, P), P), P);
        x = addmod(addmod(mulmod(nw, o[22], P), mulmod(ab, _sb(o[22], o[2]), P), P), mulmod(addmod(addmod(pa, tr, P), fk, P), _sb(o[22], 2), P), P);
        e = addmod(e, mulmod(al[24], mulmod(last, x, P), P), P);
    }

    /// fork k binding, transcript-input root binding, path-end / HF binding (v25..v27)
    function _cD(uint256[44] memory o, uint256 last, uint256[10] calldata R, uint256[33] memory al) internal pure returns (uint256 e) {
        e = mulmod(al[25], mulmod(o[13], _sb(o[3], o[19]), P), P);
        uint256 x = addmod(addmod(mulmod(o[15], _sb(o[3], R[0]), P), mulmod(o[16], _sb(o[3], R[1]), P), P), mulmod(o[17], _sb(o[3], R[2]), P), P);
        e = addmod(e, mulmod(al[26], mulmod(o[12], x, P), P), P);
        x = addmod(addmod(mulmod(o[15], _sb(o[0], R[0]), P), mulmod(o[16], _sb(o[0], R[1]), P), P), mulmod(o[17], _sb(o[0], R[2]), P), P);
        x = addmod(mulmod(o[11], x, P), mulmod(mulmod(o[12], o[18], P), _sb(o[0], R[3]), P), P);
        e = addmod(e, mulmod(al[27], mulmod(last, x, P), P), P);
    }

    /// Sum over bindings of alpha_(33+i) * (col_i(z) - target_i) / (z - omega^row_i).
    function _bindTerms(Proof calldata p, Ch memory c, bytes32 h0) internal view returns (uint256 e) {
        uint256 n = bindX.length;
        for (uint256 i = 0; i < n; i++) {
            uint256 kd = bindKind[i];
            uint256 tg = kd < 10 ? p.pub[kd] : bindVal[i];
            uint256 a = uint256(keccak256(abi.encodePacked(h0, 33 + i))) & MASK;
            uint256 num = mulmod(a, _sb(p.ood[bindCol[i]], tg), P);
            e = addmod(e, mulmod(num, _expmod(_sb(c.z, bindX[i]), P - 2), P), P);
        }
    }

    function _checkOod(Proof calldata p, Ch memory c, bytes32 h0) internal view {
        uint256 z = c.z;
        uint256 zT = z;
        for (uint256 i = 0; i < logT; i++) zT = mulmod(zT, zT, P);
        uint256 y = z;
        for (uint256 i = 0; i < logT - 7; i++) y = mulmod(y, y, P);
        uint256[6] memory pv = _periodic(y);
        uint256[44] memory o = p.ood;
        uint256 e = addmod(addmod(_cA(o, pv, c.alpha), _cB(o, pv[5], k3, c.alpha), P), addmod(_cC(o, pv[5], p.pub[3], c.alpha), _cD(o, pv[5], p.pub, c.alpha), P), P);
        e = mulmod(e, _expmod(addmod(zT, P - 1, P), P - 2), P);
        uint256 b = addmod(mulmod(c.alpha[28], _sb(o[0], p.pub[4]), P), mulmod(c.alpha[29], _sb(o[1], o[3]), P), P);
        b = addmod(b, addmod(mulmod(c.alpha[30], _sb(o[2], 2), P), addmod(mulmod(c.alpha[31], o[6], P), mulmod(c.alpha[32], _sb(o[3], p.pub[0]), P), P), P), P);
        e = addmod(e, mulmod(b, _expmod(addmod(z, P - 1, P), P - 2), P), P);
        e = addmod(e, _bindTerms(p, c, h0), P);
        uint256 hz = addmod(o[40], mulmod(zT, addmod(o[41], mulmod(zT, addmod(o[42], mulmod(zT, o[43], P), P), P), P), P), P);
        require(e == hz, "ood");
    }

    function _queries(Proof calldata p, Ch memory c, uint256[] memory idx) internal view {
        uint256 n = idx.length;
        uint256 d0 = logN - LOG_FOLD;
        require(p.traceVals.length == n * 72 && p.preVals.length == n * 88 && p.compVals.length == n * 32, "len0");
        bytes32[] memory hs = new bytes32[](n);
        for (uint256 i = 0; i < n; i++) hs[i] = _leafHash(p.traceVals, i * 72, 72);
        (bytes32 r, uint256 used) = _multi(_copy(idx), hs, p.traceNodes, 0, d0);
        require(r == p.rootTrace && used == p.traceNodes.length, "merkle trace");
        for (uint256 i = 0; i < n; i++) hs[i] = _leafHash(p.preVals, i * 88, 88);
        (r, used) = _multi(_copy(idx), hs, p.preNodes, 0, d0);
        require(r == rootPre && used == p.preNodes.length, "merkle pre");
        for (uint256 i = 0; i < n; i++) hs[i] = _leafHash(p.compVals, i * 32, 32);
        (r, used) = _multi(_copy(idx), hs, p.compNodes, 0, d0);
        require(r == p.rootComp && used == p.compNodes.length, "merkle comp");
        _fri(p, c, idx, _layer0(p, c, idx));
    }

    /// DEEP + first fold for every unique query, with ONE batched inversion for the whole transaction.
    function _layer0(Proof calldata p, Ch memory c, uint256[] memory idx) internal view returns (uint256[] memory g) {
        uint256 n = idx.length;
        g = new uint256[](n);
        uint256[] memory den = new uint256[](16 * n);
        uint256[] memory ys = new uint256[](n);
        uint256 nn = 1 << logN;
        uint256 wN = omegaN;
        uint256[8] memory zf = [Z0, Z1, Z2, Z3, Z4, Z5, Z6, Z7];
        uint256 z = c.z; uint256 gz = c.gz;
        assembly ("memory-safe") {
            let dp := add(den, 32)
            for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                let j := mload(add(idx, shl(5, add(i, 1))))
                // y = SHIFT * wN^j
                let y := SHIFT
                { let b := wN let e := j for {} gt(e, 0) { e := shr(1, e) } { if and(e, 1) { y := mulmod(y, b, P) } b := mulmod(b, b, P) } }
                mstore(add(ys, shl(5, add(i, 1))), y)
                for { let t := 0 } lt(t, 8) { t := add(t, 1) } {
                    let x := mulmod(y, mload(add(zf, shl(5, t))), P)
                    let o := add(dp, shl(5, add(shl(4, i), shl(1, t))))
                    mstore(o, addmod(x, sub(P, z), P))
                    mstore(add(o, 32), addmod(x, sub(P, gz), P))
                }
            }
        }
        // batched inversion (Montgomery trick) over all 16n denominators: one modexp per transaction
        uint256 m = 16 * n;
        uint256[] memory pre = new uint256[](m);
        uint256 acc = 1;
        assembly ("memory-safe") {
            let dp := add(den, 32) let pp := add(pre, 32)
            for { let i := 0 } lt(i, m) { i := add(i, 1) } { mstore(add(pp, shl(5, i)), acc) acc := mulmod(acc, mload(add(dp, shl(5, i))), P) }
        }
        uint256 inv = _expmod(acc, P - 2);
        assembly ("memory-safe") {
            let dp := add(den, 32) let pp := add(pre, 32)
            for { let i := m } gt(i, 0) { i := sub(i, 1) } {
                let k := sub(i, 1)
                let di := mload(add(dp, shl(5, k)))
                mstore(add(dp, shl(5, k)), mulmod(mload(add(pp, shl(5, k))), inv, P))
                inv := mulmod(inv, di, P)
            }
        }
        for (uint256 i = 0; i < n; i++) {
            uint256[8] memory dv = _deepVals(p, c, i, den);
            uint256 j = idx[i];
            uint256 yinv = mulmod(SHIFT_INV, _powSmall(wN, (nn - j) & (nn - 1)), P);
            g[i] = _foldMem(dv, mulmod(c.betas[0], yinv, P));
        }
    }

    /// cnt columns of one leaf row: sum gamma[gb+2k]*(a - ood[oz+k]) and sum gamma[gb+2k+1]*(a - ood[20+oz+k])
    function _dvN(uint256[] calldata vals, uint256 o, uint256 cnt, uint256[44] calldata ood, uint256 oz, uint256[44] memory gm)
        internal pure returns (uint256 u, uint256 v)
    {
        for (uint256 k = 0; k < cnt; k++) {
            uint256 a = vals[o + k];
            u = addmod(u, mulmod(gm[2 * (oz + k)], addmod(a, P - ood[oz + k], P), P), P);
            v = addmod(v, mulmod(gm[2 * (oz + k) + 1], addmod(a, P - ood[20 + oz + k], P), P), P);
        }
    }

    function _deepVals(Proof calldata p, Ch memory c, uint256 i, uint256[] memory den) internal pure returns (uint256[8] memory dv) {
        uint256 tb = i * 72; uint256 pb = i * 88; uint256 cb = i * 32; uint256 db = i * 16;
        for (uint256 t = 0; t < 8; t++) {
            (uint256 u, uint256 v) = _dvN(p.traceVals, tb + 9 * t, 9, p.ood, 0, c.gamma);
            (uint256 u2, uint256 v2) = _dvN(p.preVals, pb + 11 * t, 11, p.ood, 9, c.gamma);
            u = addmod(u, u2, P); v = addmod(v, v2, P);
            for (uint256 k = 0; k < 4; k++) u = addmod(u, mulmod(c.gamma[40 + k], addmod(p.compVals[cb + 4 * t + k], P - p.ood[40 + k], P), P), P);
            dv[t] = addmod(mulmod(u, den[db + 2 * t], P), mulmod(v, den[db + 2 * t + 1], P), P);
        }
    }

    /// FRI layers 1..L-1. Calldata packing: for each opened leaf, values the verifier already knows (the folded
    /// value from the previous layer at each queried position) are NOT sent; they are inserted before hashing.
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
            uint256[] memory vals = new uint256[](m * 8);
            uint256[] memory known = new uint256[](m); // bitmask of known positions per slot
            for (uint256 t = 0; t < idx.length; t++) {
                uint256 leaf = idx[t] & cm; uint256 slot = 0;
                while (u[slot] != leaf) slot++;
                uint256 pos = idx[t] >> depth;
                vals[slot * 8 + pos] = g[t];
                known[slot] |= (1 << pos);
            }
            for (uint256 q = 0; q < m; q++) {
                uint256 kn = known[q];
                for (uint256 t = 0; t < 8; t++) if ((kn >> t) & 1 == 0) { vals[q * 8 + t] = p.friVals[fv++]; }
            }
            bytes32[] memory hs = new bytes32[](m);
            for (uint256 q = 0; q < m; q++) hs[q] = _leafHashMem(vals, q * 8);
            (bytes32 r, uint256 used) = _multi(_copy(u), hs, p.friNodes, fn, depth);
            require(r == p.friRoots[i - 1], "merkle fri");
            fn = used;
            uint256 mm = 1 << lg;
            uint256[] memory ng = new uint256[](m);
            for (uint256 q = 0; q < m; q++) {
                uint256 yi = mulmod(sinv, _powSmall(w, (mm - u[q]) & (mm - 1)), P);
                ng[q] = _foldMemArr(vals, q * 8, mulmod(c.betas[i], yi, P));
            }
            idx = u; g = ng;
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

    function _leafHashMem(uint256[] memory v, uint256 o) internal pure returns (bytes32 h) {
        assembly ("memory-safe") { h := keccak256(add(add(v, 32), shl(5, o)), 256) }
    }

    function _foldMemArr(uint256[] memory v, uint256 o, uint256 r) internal pure returns (uint256 res) {
        uint256[8] memory z = [ZI0, ZI1, ZI2, ZI3, ZI4, ZI5, ZI6, ZI7];
        assembly ("memory-safe") {
            let base := add(add(v, 32), shl(5, o))
            let acc := 0
            for { let m := 8 } gt(m, 0) { m := sub(m, 1) } {
                let mm := sub(m, 1)
                let a := mload(base)
                for { let t := 1 } lt(t, 8) { t := add(t, 1) } {
                    a := addmod(a, mulmod(mload(add(base, shl(5, t))), mload(add(z, shl(5, and(mul(t, mm), 7)))), P), P)
                }
                acc := addmod(mulmod(acc, r, P), a, P)
            }
            res := mulmod(acc, INV8, P)
        }
    }

    /// Merkle multi-proof (assembly): sorted unique leaf indices + hashes; consumes nodes[cur..].
    function _multi(uint256[] memory id, bytes32[] memory hs, bytes32[] calldata nodes, uint256 cur, uint256 depth)
        internal pure returns (bytes32 root, uint256 ncur)
    {
        assembly ("memory-safe") {
            let n := mload(id)
            let ip := add(id, 32) let hp := add(hs, 32)
            let np := nodes.offset let nl := nodes.length
            for { let d := 0 } lt(d, depth) { d := add(d, 1) } {
                let m := 0 let i := 0
                for {} lt(i, n) {} {
                    let x := mload(add(ip, shl(5, i)))
                    let h := mload(add(hp, shl(5, i)))
                    let paired := 0
                    if and(iszero(and(x, 1)), lt(add(i, 1), n)) { if eq(mload(add(ip, shl(5, add(i, 1)))), add(x, 1)) { paired := 1 } }
                    switch paired
                    case 1 { mstore(0, h) mstore(32, mload(add(hp, shl(5, add(i, 1))))) i := add(i, 2) }
                    default {
                        if iszero(lt(cur, nl)) { revert(0, 0) }
                        let sib := calldataload(add(np, shl(5, cur)))
                        cur := add(cur, 1)
                        switch and(x, 1)
                        case 0 { mstore(0, h) mstore(32, sib) }
                        default { mstore(0, sib) mstore(32, h) }
                        i := add(i, 1)
                    }
                    mstore(add(ip, shl(5, m)), shr(1, x))
                    mstore(add(hp, shl(5, m)), keccak256(0, 64))
                    m := add(m, 1)
                }
                n := m
            }
            if iszero(eq(n, 1)) { revert(0, 0) }
            root := mload(hp)
            ncur := cur
        }
    }

    function _h2(bytes32 a, bytes32 b) internal pure returns (bytes32 r) {
        assembly ("memory-safe") { mstore(0, a) mstore(32, b) r := keccak256(0, 64) }
    }

    function _copy(uint256[] memory a) internal pure returns (uint256[] memory b) {
        uint256 n = a.length;
        b = new uint256[](n);
        assembly ("memory-safe") { mcopy(add(b, 32), add(a, 32), shl(5, n)) }
    }

    /// insertion sort + de-duplicate (assembly)
    function _sortUnique(uint256[] memory a) internal pure returns (uint256[] memory) {
        assembly ("memory-safe") {
            let n := mload(a) let p := add(a, 32)
            for { let i := 1 } lt(i, n) { i := add(i, 1) } {
                let v := mload(add(p, shl(5, i)))
                let j := i
                for {} gt(j, 0) {} {
                    let pv := mload(add(p, shl(5, sub(j, 1))))
                    if iszero(gt(pv, v)) { break }
                    mstore(add(p, shl(5, j)), pv)
                    j := sub(j, 1)
                }
                mstore(add(p, shl(5, j)), v)
            }
            let m := 0
            for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                let v := mload(add(p, shl(5, i)))
                switch m
                case 0 { mstore(p, v) m := 1 }
                default { if iszero(eq(mload(add(p, shl(5, sub(m, 1)))), v)) { mstore(add(p, shl(5, m)), v) m := add(m, 1) } }
            }
            mstore(a, m)
        }
        return a;
    }

    function _foldMem(uint256[8] memory v, uint256 r) internal pure returns (uint256 res) {
        uint256[8] memory z = [ZI0, ZI1, ZI2, ZI3, ZI4, ZI5, ZI6, ZI7];
        assembly ("memory-safe") {
            let acc := 0
            for { let m := 8 } gt(m, 0) { m := sub(m, 1) } {
                let mm := sub(m, 1)
                let a := mload(v)
                for { let t := 1 } lt(t, 8) { t := add(t, 1) } {
                    a := addmod(a, mulmod(mload(add(v, shl(5, t))), mload(add(z, shl(5, and(mul(t, mm), 7)))), P), P)
                }
                acc := addmod(mulmod(acc, r, P), a, P)
            }
            res := mulmod(acc, INV8, P)
        }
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
        assembly ("memory-safe") { r := 1 for {} gt(e, 0) { e := shr(1, e) } { if and(e, 1) { r := mulmod(r, b, P) } b := mulmod(b, b, P) } }
    }

    function _expmod(uint256 b, uint256 e) internal view returns (uint256 r) {
        (bool ok, bytes memory res) = address(5).staticcall(abi.encodePacked(uint256(32), uint256(32), uint256(32), b, e, P));
        require(ok, "modexp");
        r = abi.decode(res, (uint256));
    }
}
