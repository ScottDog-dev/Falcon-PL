// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

/// Canonical batch (Scott, 15 Dec 2026): 6 headers per proof; 1..16 headers stay supported, 11 is the most per batch (stageHeaders nears the tx gas cap).
/// @title StarkVerifierW2 (Falcon PQ STARK, M4 slice 5: wired outer circuit + in-circuit inner transcript and query indices)
/// @notice slice 12 (D1): pub[10..14] = HR0, HR1, ch0, ch1, alpha (inner logup / composition challenges, fork-bound in the circuit).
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
    uint256 internal constant SHIFT_INV = 0x2aaaaaaaaaaaab0555555555555555555555555555555555555555555555556;
    uint256 internal constant INV8 = 0x70000000000000ee00000000000000000000000000000000000000000000001;
    uint256 internal constant INV2 = 0x400000000000008800000000000000000000000000000000000000000000001;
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
    /// slice 11: inner aux width (fixed by the circuit shape like rootPre); deployed packed in _logC bits 8.. (low 8 bits = logC)
    uint256 public immutable awInner;
    /// slice 13 (D1b): inner pow, inner query count (logC bits 24.., 32..) and inner log blowup (logC - 6), the h0 preimage parameters
    uint256 public immutable powInner;
    uint256 public immutable nqInner;
    uint256 public immutable lbInner;
    /// slice 14: inner main width (logC bits 48..); inner OOD count = 2 (mw + aw) + 2
    uint256 public immutable mwInner;
    /// slice 13 (D1b): staged signature data, keyed by keccak(seed H0, ch0, Z); terms = [h(ch0), c(ch0), bound] per signature, ch0^512 + 1, Z^512
    mapping(bytes32 => bool) public sigStaged;
    mapping(bytes32 => bytes32) public sigTH; // staged key => keccak(signature terms); the terms ride in stageInner calldata
    /// slice 15 (exp 1): staged inner OOD values. Keyed by the outer transcript hash after rootComp; holds the copy-binding sums
    /// A = sum alpha_i / (z - x_i) and B = sum alpha_i innerOod_i / (z - x_i), so each chunk's binding term is A0(z) A - B.
    mapping(bytes32 => bool) public innerStaged;
    mapping(bytes32 => uint256[2]) internal innerAB;
    event SigsStaged(bytes32 indexed key, uint256 seed, uint256 nSigs);
    /// round 4: the committee is no longer fixed in the verifier. stageHeaders takes 6 key hashes per header (keccak(h as 512 x u16 BE),
    /// members v1..v6 of that header's committee) and records keccak(all of them) in comOf; the bridge decides which committee is valid.
    mapping(bytes32 => bytes32) public comOf;  // staged key => keccak(committee key hashes, 6 per header)
    mapping(bytes32 => bytes32) public keyOf;  // accepted session => staged key (keccak(H0, ch0, Z))
    mapping(bytes32 => bytes32) public headersOf; // staged key => keccak(header statements)
    event HeadersStaged(bytes32 indexed key, bytes32 headersHash, bytes headers);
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
    /// Fixed-row bindings of the challenge slice: col(omega^row) = pub[kind] (kind < 15) or bindVal (kind 255).
    /// The layout is fixed by the deployer with the proof shape (like rootPre), never chosen by the prover.
    /// slice 15 (exp 4): the binding table lives in a code-only data contract (one EXTCODECOPY per verification instead of
    /// 4 cold SLOADs per binding); 96 B per binding: x = omega^row, (col << 8 | kind), constant value.
    address public immutable bindData;
    uint256 public immutable nBind;

    struct Proof {
        uint256[15] pub;
        bytes32 rootTrace;
        bytes32 rootComp;
        uint256[69] ood;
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
        uint256[] innerFin;
    }
    struct Ch { uint256[62] alpha; uint256[69] gamma; uint256 z; uint256 gz; uint256[] betas; uint256 rho; uint256 finR; uint256 z8; uint256 z16; uint256 z24; uint256 z32; uint256 oA; uint256 oB; }

    event Accepted(bytes32 session);
    event ChunkVerified(bytes32 session, uint256 k0, uint256 k1);

    constructor(uint256 _logT, uint256 _logBlowup, uint256 _nQueries, uint256 _powBits, address _perA, address _perB, bytes32 _rootPre, uint256 _logC, uint256[] memory _bind, uint256[] memory _bindC) {
        require(_logT >= 8 && _perA.code.length == 12289 && _perB.code.length == 12289, "per");
        perA = _perA; perB = _perB; rootPre = _rootPre;
        awInner = (_logC >> 8) & 0xffff; powInner = (_logC >> 24) & 0xff; nqInner = (_logC >> 32) & 0xffff; mwInner = (_logC >> 48) & 0xffff; _logC = _logC & 0xff;
        lbInner = _logC >= 6 ? _logC - 6 : 0;
        require(_logC >= 4 && _logC <= 40 && awInner < 4096, "logC");
        k3 = 1 + (1 << _logC) + (1 << (2 * _logC));
        require(_logT >= 6 && _logT <= 28 && _logBlowup >= 1 && _logBlowup <= 8 && _nQueries <= 255, "params");
        logT = _logT; logBlowup = _logBlowup; logN = _logT + _logBlowup; nQueries = _nQueries; powBits = _powBits;
        uint256 t = 1 << _logT; uint256 l = 0;
        // round 3 (fold 2 then 8): layer 0 folds by 2 (leaf = y, -y), then nFolds FRI layers fold by 8 over t/2
        while (((t >> 1) >> (LOG_FOLD * (l + 1))) >= MIN_FINAL) l++;
        require(l >= 1, "folds");
        nFolds = l; finalLen = (t >> 1) >> (LOG_FOLD * l);
        omegaN = _expmod(G, (P - 1) >> (_logT + _logBlowup));
        uint256 wt = _expmod(G, (P - 1) >> _logT);
        omegaT = wt; gLast = _expmod(wt, P - 2);
        require(_bind.length == _bindC.length && _bind.length <= 64, "bind"); nBind = _bind.length;
        bytes memory tb = new bytes(96 * _bind.length);
        for (uint256 i = 0; i < _bind.length; i++) {
            uint256 r = _bind[i] >> 72; uint256 col = (_bind[i] >> 64) & 0xff; uint256 kd = (_bind[i] >> 56) & 0xff;
            require(r > 0 && r < t && col < 23 && (kd < 15 || kd >= 254) && _bindC[i] < P, "bind");
            uint256 x = _expmod(wt, r); uint256 m = (col << 8) | kd; uint256 bc = _bindC[i];
            assembly ("memory-safe") { let q := add(add(tb, 32), mul(i, 96)) mstore(q, x) mstore(add(q, 32), m) mstore(add(q, 64), bc) }
        }
        bytes memory ic = abi.encodePacked(hex"61", uint16(tb.length + 1), hex"80600c6000396000f300", tb);
        address bd; assembly { bd := create(0, add(ic, 32), mload(ic)) } require(bd != address(0), "bind data"); bindData = bd;
    }

    /// Verifies queries [k0, k1) of a proof. Returns the transcript hash (session id).
    function verify(Proof calldata p) public view returns (bytes32 h) {
        Ch memory c;
        h = _transcript(p, c);
        require(p.k0 < p.k1 && p.k1 <= nQueries, "range");
        uint256[] memory idx = new uint256[](p.k1 - p.k0);
        uint256 cmask = (1 << (logN - 1)) - 1;
        for (uint256 k = p.k0; k < p.k1; k++) idx[k - p.k0] = uint256(keccak256(abi.encodePacked(h, k))) & cmask;
        idx = _sortUnique(idx);
        _queries(p, c, idx);
    }

    /// One-transaction submit: all queries at once.
    function verifyTx(Proof calldata p) external {
        require(p.k0 == 0 && p.k1 == nQueries, "full range");
        bytes32 h = verify(p);
        doneMask[h] = (1 << nQueries) - 1; keyOf[h] = _sk(p.pub);
        emit Accepted(h);
    }

    /// Staged submit: any number of transactions, each covering a range of queries of the same proof.
    function submitChunk(Proof calldata p) external {
        bytes32 h = verify(p);
        keyOf[h] = _sk(p.pub);
        uint256 m = doneMask[h] | (((1 << (p.k1 - p.k0)) - 1) << p.k0);
        doneMask[h] = m;
        emit ChunkVerified(h, p.k0, p.k1);
        if (m == (1 << nQueries) - 1) emit Accepted(h);
    }

    function _sk(uint256[15] calldata q) internal pure returns (bytes32) { return keccak256(abi.encodePacked(q[4], q[12], q[7])); }
    function accepted(bytes32 session) external view returns (bool) { return doneMask[session] == (1 << nQueries) - 1; }

    /// round 3 (header binding, replaces stageSigs): one staged transaction per proof with the N header statements (76 B each)
    /// and, per signature, member index | nonce | h. The contract recomputes c = HashToPoint(nonce || "fpl-falcon-qc-v2" || header)
    /// with SHAKE256 on chain (StarkW2Hdr), checks every h against the committee, rebuilds the inner public bytes (h | c | bound),
    /// and derives the inner seed H0 from them. A proof therefore only verifies for signatures over exactly these headers.
    function stageHeaders(bytes calldata hdrs, bytes calldata sb, bytes32[] calldata com, uint256 ch0, uint256 z) external returns (bytes32 key) {
        key = _stage(hdrs, sb, com, ch0, z, keccak256(abi.encodePacked(com)));
    }
    function _stage(bytes calldata hdrs, bytes calldata sb, bytes32[] calldata com, uint256 ch0, uint256 z, bytes32 cid) internal returns (bytes32 key) {
        require(ch0 < P && z < P, "sig ch");
        bytes memory s = StarkW2Hdr.build(hdrs, sb, com);
        (uint256 seed, uint256[] memory d) = StarkW2Sig.terms(s, ch0, z, lbInner, nqInner, powInner);
        key = keccak256(abi.encodePacked(seed, ch0, z));
        sigStaged[key] = true; sigTH[key] = keccak256(abi.encodePacked(d)); bytes32 hh = keccak256(hdrs); headersOf[key] = hh; comOf[key] = cid;
        emit HeadersStaged(key, hh, hdrs);
    }

    /// round 5 EXPERIMENTAL (exp 3, threshold sampling): the signer set is one Merkle root over N key hashes (keccak(h bytes), zero
    /// padded to 2^depth, node = keccak(left | right)). Per header exactly t = 4 signers are sampled from keccak(height | parent)
    /// (StarkW2Sample.sample) and each proves membership with a depth-d path. leaves lists 6 slots per header: the sampled keys in
    /// slots 1, 2, 4, 5 (the member indices the signature blob carries), slots 0 and 3 must be zero (no keccak preimage, so the
    /// blob cannot use them). The recorded committee per header is keccak(root | N | 0 0 0 0): the bridge stores one id per set.
    function stageHeadersSampled(bytes calldata hdrs, bytes calldata sb, bytes32 root, uint256 nset, bytes32[] calldata leaves, bytes32[] calldata paths, uint256 ch0, uint256 z) external returns (bytes32 key) {
        key = _stage(hdrs, sb, leaves, ch0, z, StarkW2Sample.checkSet(hdrs, root, nset, leaves, paths));
    }

    /// slice 15 (exp 1): one staged transaction per proof with the inner OOD values (oz | hz | ogz). Runs the inner AIR check (D2)
    /// once and stores the D3 copy-binding sums for this proof's outer transcript (pub, innerFin, rootTrace, rootComp).
    function stageInner(uint256[15] calldata pub, uint256[] calldata innerFin, bytes32 rootTrace, bytes32 rootComp, uint256[] calldata v, uint256[] calldata d) external returns (bytes32 hk) {
        bytes32 sk = _sk(pub);
        bytes32 dh = keccak256(abi.encodePacked(d));
        // round 10: the result is filed under keccak(hk, keccak(d)) and only counts once stageHeaders has computed exactly these terms on
        // chain (_transcript looks it up via sigTH), so stageInner may come first and the proof can ride with stageHeaders in one transaction.
        if (sigStaged[sk]) require(dh == sigTH[sk], "sig terms");
        require(v.length == 2 * (mwInner + awInner) + 2, "inner ood len");
        for (uint256 i = 0; i < v.length; i++) require(v[i] < P, "inner ood range");
        require(StarkW2Inner.check(v, pub[7], pub[12], pub[13], pub[14], d, mwInner, awInner), "inner ood");
        bytes32 h0 = keccak256(abi.encodePacked(logT, pub, innerFin, rootPre, rootTrace));
        hk = keccak256(abi.encodePacked(h0, rootComp));
        uint256 z = uint256(keccak256(abi.encodePacked(hk, uint256(100)))) & MASK;
        (uint256 a, uint256 b) = StarkW2Inner.oodAB(v, z, omegaT, h0, 62 + nBind);
        bytes32 ik = keccak256(abi.encodePacked(hk, dh));
        innerAB[ik] = [a, b]; innerStaged[ik] = true;
    }

    function _transcript(Proof calldata p, Ch memory c) internal view returns (bytes32 h) {
        uint256 L = nFolds;
        require(p.friRoots.length == L && p.finalCoeffs.length == finalLen, "shape");
        for (uint256 i = 0; i < 15; i++) require(p.pub[i] < P, "pub");
        for (uint256 i = 0; i < 69; i++) require(p.ood[i] < P, "ood range");
        c.betas = new uint256[](L + 1);
        require(p.innerFin.length >= 1 && p.innerFin.length <= 127, "fin len");
        for (uint256 i = 0; i < p.innerFin.length; i++) require(p.innerFin[i] < P, "fin");
        c.rho = uint256(keccak256(abi.encodePacked(p.pub, p.innerFin))) & MASK;
        for (uint256 i = 0; i < p.innerFin.length; i++) c.finR = addmod(mulmod(c.finR, c.rho, P), p.innerFin[i], P);
        h = keccak256(abi.encodePacked(logT, p.pub, p.innerFin, rootPre, p.rootTrace));
        for (uint256 k = 0; k < 62; k++) c.alpha[k] = uint256(keccak256(abi.encodePacked(h, k))) & MASK;
        bytes32 h0 = h;
        h = keccak256(abi.encodePacked(h, p.rootComp));
        // slice 15: the inner OOD values (and so the signatures, D2 and the D3 sums) must have been staged for exactly this transcript
        bytes32 ik = keccak256(abi.encodePacked(h, sigTH[_sk(p.pub)]));
        require(innerStaged[ik], "inner"); { uint256[2] memory ab = innerAB[ik]; c.oA = ab[0]; c.oB = ab[1]; }
        c.z = uint256(keccak256(abi.encodePacked(h, uint256(100)))) & MASK;
        c.gz = mulmod(omegaT, c.z, P);
        { uint256 w8 = _powSmall(omegaT, 8); c.z8 = mulmod(w8, c.z, P); c.z16 = mulmod(w8, c.z8, P); c.z24 = mulmod(w8, c.z16, P); c.z32 = mulmod(w8, c.z24, P); }
        _checkOod(p, c, h0);
        h = keccak256(abi.encodePacked(h, p.ood));
        for (uint256 k = 0; k < 69; k++) c.gamma[k] = uint256(keccak256(abi.encodePacked(h, k))) & MASK;
        c.betas[0] = uint256(keccak256(abi.encodePacked(h, uint256(200)))) & MASK;
        for (uint256 i = 1; i <= L; i++) { h = keccak256(abi.encodePacked(h, p.friRoots[i - 1])); c.betas[i] = uint256(h) & MASK; }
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
    function _cA(uint256[69] memory o, uint256[6] memory pv, uint256[62] memory al) internal pure returns (uint256 e) {
        uint256 full = pv[3]; uint256 nf = addmod(1, P - full, P);
        uint256 s0 = addmod(o[0], pv[0], P); uint256 s1 = addmod(o[1], pv[1], P); uint256 s2 = addmod(o[2], pv[2], P);
        s0 = addmod(mulmod(full, mulmod(mulmod(s0, s0, P), s0, P), P), mulmod(nf, s0, P), P);
        s1 = addmod(mulmod(full, mulmod(mulmod(s1, s1, P), s1, P), P), mulmod(nf, s1, P), P);
        s2 = mulmod(mulmod(s2, s2, P), s2, P);
        uint256 sm = addmod(addmod(s0, s1, P), s2, P);
        uint256 act = pv[4];
        e = mulmod(al[0], mulmod(act, _sb(o[23], addmod(sm, addmod(s0, s0, P), P)), P), P);
        e = addmod(e, mulmod(al[1], mulmod(act, _sb(o[24], _sb(sm, addmod(s1, s1, P))), P), P), P);
        e = addmod(e, mulmod(al[2], mulmod(act, _sb(o[25], _sb(sm, addmod(addmod(s2, s2, P), s2, P))), P), P), P);
        uint256 idle = _sb(1, addmod(act, pv[5], P));
        for (uint256 k = 0; k < 3; k++) e = addmod(e, mulmod(al[3 + k], mulmod(idle, _sb(o[23 + k], o[k]), P), P), P);
    }

    /// block-constant inputs, d, ix, v, acc and the bit decomposition (v6..v21)
    function _cB(uint256[69] memory o, uint256 last, uint256 kk, uint256[62] memory al) internal pure returns (uint256 e) {
        uint256 nl = _sb(1, last); uint256 rng = o[16]; uint256 nr = _sb(1, rng); uint256 nlr = mulmod(nl, nr, P);
        e = mulmod(al[6], mulmod(nlr, _sb(o[26], o[3]), P), P);
        e = addmod(e, mulmod(al[7], mulmod(nlr, _sb(o[27], o[4]), P), P), P);
        e = addmod(e, mulmod(al[8], mulmod(nl, _sb(o[28], o[5]), P), P), P);
        e = addmod(e, mulmod(al[9], _sb(mulmod(o[5], o[5], P), o[5]), P), P);
        e = addmod(e, mulmod(al[10], mulmod(_sb(1, o[13]), o[5], P), P), P);
        e = addmod(e, mulmod(al[11], mulmod(nl, _sb(o[29], o[6]), P), P), P);
        e = addmod(e, mulmod(al[12], mulmod(last, _sb(_sb(o[29], mulmod(nr, o[6], P)), mulmod(o[41], o[28], P)), P), P), P);
        uint256 rnl = mulmod(rng, nl, P); uint256 lnr = mulmod(last, o[39], P);
        e = addmod(e, mulmod(al[13], mulmod(rnl, _sb(o[30], o[7]), P), P), P);
        e = addmod(e, mulmod(al[14], mulmod(lnr, _sb(o[30], o[0]), P), P), P);
        uint256 nb = addmod(addmod(o[26], o[26], P), o[27], P);
        e = addmod(e, mulmod(al[15], mulmod(rnl, _sb(_sb(o[31], mulmod(4, o[8], P)), nb), P), P), P);
        e = addmod(e, mulmod(al[16], mulmod(lnr, _sb(o[31], nb), P), P), P);
        e = addmod(e, mulmod(al[17], mulmod(rng, _sb(mulmod(o[3], o[3], P), o[3]), P), P), P);
        e = addmod(e, mulmod(al[18], mulmod(rng, _sb(mulmod(o[4], o[4], P), o[4]), P), P), P);
        uint256 osv = mulmod(rng, _sb(1, o[18]), P);
        e = addmod(e, mulmod(al[19], mulmod(osv, o[3], P), P), P);
        e = addmod(e, mulmod(al[20], mulmod(mulmod(osv, _sb(2, o[18]), P), o[4], P), P), P);
        e = addmod(e, mulmod(al[21], mulmod(mulmod(last, rng, P), _sb(mulmod(_sb(o[7], mulmod(o[18], o[8], P)), kk, P), o[6]), P), P), P);
    }



    /// slice 7: periodic fin column at y = z^(T/128): rows r < L hold fin[L-1-r]. Barycentric over the 128-subgroup,
    /// one batched inversion.
    function _finPer(uint256[] calldata fin, uint256 y) internal view returns (uint256 v) {
        uint256 L = fin.length; uint256 w = _expmod(G, (P - 1) >> 7);
        uint256[] memory dn = new uint256[](L); uint256[] memory wr = new uint256[](L);
        uint256 x = 1; uint256 acc = 1;
        for (uint256 r = 0; r < L; r++) { wr[r] = x; dn[r] = acc; acc = mulmod(acc, _sb(y, x), P); x = mulmod(x, w, P); }
        uint256 inv = _expmod(acc, P - 2);
        for (uint256 r = L; r > 0; r--) { uint256 k = r - 1; uint256 dk = _sb(y, wr[k]); uint256 ik = mulmod(dn[k], inv, P); inv = mulmod(inv, dk, P);
            v = addmod(v, mulmod(mulmod(fin[L - 1 - k], wr[k], P), ik, P), P); }
        uint256 y128 = y; for (uint256 i = 0; i < 7; i++) y128 = mulmod(y128, y128, P);
        v = mulmod(v, mulmod(_sb(y128, 1), _expmod(128, P - 2), P), P);
    }


    /// slice 9: sparse periodic hint columns at y = z^(T/128): [PS, PQS, S12, PK, SK, SU] on rows 0..24 (one batched inversion).
    function _hintPer(uint256 y) internal view returns (uint256[6] memory h) {
        uint256 w = _expmod(G, (P - 1) >> 7); uint256 wi = _expmod(G, (P - 1) >> 9);
        uint256[25] memory wr; uint256[25] memory dn; uint256 x = 1; uint256 acc = 1;
        for (uint256 r = 0; r < 25; r++) { wr[r] = x; dn[r] = acc; acc = mulmod(acc, _sb(y, x), P); x = mulmod(x, w, P); }
        uint256 inv = _expmod(acc, P - 2);
        uint256 y128 = y; for (uint256 i = 0; i < 7; i++) y128 = mulmod(y128, y128, P);
        uint256 sc = mulmod(_sb(y128, 1), _expmod(128, P - 2), P);
        uint256[25] memory L;
        for (uint256 r = 25; r > 0; r--) { uint256 k = r - 1; uint256 ik = mulmod(dn[k], inv, P); inv = mulmod(inv, _sb(y, wr[k]), P); L[k] = mulmod(mulmod(wr[k], ik, P), sc, P); }
        uint256[8] memory zf = [Z0, Z1, Z2, Z3, Z4, Z5, Z6, Z7];
        uint256[8] memory zi = [ZI0, ZI1, ZI2, ZI3, ZI4, ZI5, ZI6, ZI7];
        for (uint256 t = 0; t < 8; t++) {
            h[0] = addmod(h[0], mulmod(addmod(L[t], L[8 + t], P), zf[t], P), P);
            h[1] = addmod(h[1], addmod(L[t], mulmod(wi, L[8 + t], P), P), P);
            h[2] = addmod(h[2], addmod(L[t], L[8 + t], P), P);
            h[3] = addmod(h[3], mulmod(L[16 + t], zi[t], P), P);
            h[4] = addmod(h[4], L[16 + t], P);
        }
        h[5] = L[24];
    }


    /// Sum over bindings of alpha_(33+i) * (col_i(z) - target_i) / (z - omega^row_i).
    function _bindTerms(Proof calldata p, Ch memory c, bytes32 h0) internal view returns (uint256 e) {
        e = StarkW2Inner.bindSum(bindData, nBind, c.z, c.finR, p.pub, p.ood, h0);
        e = addmod(e, _sb(mulmod(p.ood[3], c.oA, P), c.oB), P);
    }

    function _checkOod(Proof calldata p, Ch memory c, bytes32 h0) internal view {
        uint256 z = c.z;
        uint256 zT = z;
        for (uint256 i = 0; i < logT; i++) zT = mulmod(zT, zT, P);
        uint256 y = z;
        for (uint256 i = 0; i < logT - 7; i++) y = mulmod(y, y, P);
        uint256[6] memory pv = _periodic(y);
        uint256[69] memory o = p.ood;
        uint256 e = addmod(addmod(_cA(o, pv, c.alpha), _cB(o, pv[5], k3, c.alpha), P), addmod(StarkW2Ood.cC(o, pv[5], p.pub[3], c.alpha), StarkW2Ood.cD(o, pv[5], p.pub, c.alpha), P), P);
        e = addmod(e, StarkW2Ood.cE(o, pv[5], _finPer(p.innerFin, y), c.rho, c.alpha), P);
        { uint256[6] memory hp = _hintPer(y); e = addmod(e, StarkW2Ood.cH(o, hp, p.pub[7], p.pub[9], c.alpha), P);
          uint256 wi = _expmod(G, (P - 1) >> 9);
          uint256 mask = mulmod(_sb(mulmod(wi, hp[2], P), hp[1]), _expmod(_sb(wi, 1), P - 2), P);
          e = addmod(e, StarkW2Ood.cK(o, mask, pv[5], p.pub[8], _expmod(p.pub[8], 5 + 2 * awInner), c.alpha), P);
          e = addmod(e, StarkW2Ood.cL(o, mask, pv[5], p.pub[8], c.alpha), P); }
        e = mulmod(e, _expmod(addmod(zT, P - 1, P), P - 2), P);
        uint256 b = addmod(mulmod(c.alpha[28], _sb(o[0], p.pub[4]), P), mulmod(c.alpha[29], _sb(o[1], o[3]), P), P);
        b = addmod(b, addmod(mulmod(c.alpha[30], _sb(o[2], 2), P), addmod(mulmod(c.alpha[31], o[6], P), mulmod(c.alpha[32], _sb(o[3], p.pub[0]), P), P), P), P);
        e = addmod(e, mulmod(b, _expmod(addmod(z, P - 1, P), P - 2), P), P);
        e = addmod(e, _bindTerms(p, c, h0), P);
        uint256 hz = addmod(o[46], mulmod(zT, addmod(o[47], mulmod(zT, addmod(o[48], mulmod(zT, o[49], P), P), P), P), P), P);
        require(e == hz, "ood");
    }

    function _queries(Proof calldata p, Ch memory c, uint256[] memory idx) internal view {
        uint256 n = idx.length;
        uint256 d0 = logN - 1;
        require(p.traceVals.length == n * 32 && p.preVals.length == n * 30 && p.compVals.length == n * 8, "len0");
        bytes32[] memory hs = new bytes32[](n);
        for (uint256 i = 0; i < n; i++) hs[i] = _leafHash(p.traceVals, i * 32, 32);
        (bytes32 r, uint256 used) = _multi(_copy(idx), hs, p.traceNodes, 0, d0);
        require(r == p.rootTrace && used == p.traceNodes.length, "merkle trace");
        for (uint256 i = 0; i < n; i++) hs[i] = _leafHash(p.preVals, i * 30, 30);
        (r, used) = _multi(_copy(idx), hs, p.preNodes, 0, d0);
        require(r == rootPre && used == p.preNodes.length, "merkle pre");
        for (uint256 i = 0; i < n; i++) hs[i] = _leafHash(p.compVals, i * 8, 8);
        (r, used) = _multi(_copy(idx), hs, p.compNodes, 0, d0);
        require(r == p.rootComp && used == p.compNodes.length, "merkle comp");
        _fri(p, c, idx, _layer0(p, c, idx));
    }

    /// round 3: DEEP + layer-0 fold by 2 for every unique query (leaf = y, -y), with ONE batched inversion for the whole
    /// transaction: 12 DEEP denominators per query plus y itself (for beta0 / y).
    function _layer0(Proof calldata p, Ch memory c, uint256[] memory idx) internal view returns (uint256[] memory g) {
        uint256 n = idx.length;
        g = new uint256[](n);
        uint256 m = 13 * n;
        uint256[] memory den = new uint256[](m);
        uint256 wN = omegaN;
        uint256 z = c.z; uint256 gz = c.gz; uint256 z8 = c.z8; uint256 z16 = c.z16; uint256 z24 = c.z24; uint256 z32 = c.z32;
        assembly ("memory-safe") {
            let dp := add(den, 32)
            for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                let j := mload(add(idx, shl(5, add(i, 1))))
                // y = SHIFT * wN^j
                let y := SHIFT
                { let b := wN let e := j for {} gt(e, 0) { e := shr(1, e) } { if and(e, 1) { y := mulmod(y, b, P) } b := mulmod(b, b, P) } }
                let o := add(dp, mul(i, 416))
                let x := y
                for { let t := 0 } lt(t, 2) { t := add(t, 1) } {
                    mstore(o, addmod(x, sub(P, z), P))
                    mstore(add(o, 32), addmod(x, sub(P, gz), P))
                    mstore(add(o, 64), addmod(x, sub(P, z8), P))
                    mstore(add(o, 96), addmod(x, sub(P, z16), P))
                    mstore(add(o, 128), addmod(x, sub(P, z24), P))
                    mstore(add(o, 160), addmod(x, sub(P, z32), P))
                    o := add(o, 192) x := sub(P, y)
                }
                mstore(o, y)
            }
        }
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
        uint256 b0 = c.betas[0];
        for (uint256 i = 0; i < n; i++) {
            uint256[2] memory dv = _deepVals(p, c, i, den);
            // fold by 2: (f(y) + f(-y)) / 2 + beta0 / y * (f(y) - f(-y)) / 2
            g[i] = mulmod(addmod(addmod(dv[0], dv[1], P), mulmod(mulmod(b0, den[13 * i + 12], P), _sb(dv[0], dv[1]), P), P), INV2, P);
        }
    }

    /// slice 15 (exp 4), round 3: one assembly block per query (both points y, -y): sum gamma*(col - ood) over the 23 base columns at z
    /// and g*z, the 4 composition columns, and the slice 10 extension columns, divided by the batched-inverse denominators.
    function _deepVals(Proof calldata p, Ch memory c, uint256 i, uint256[] memory den) internal pure returns (uint256[2] memory dv) {
        uint256 tb = i * 32; uint256 pb = i * 30; uint256 cb = i * 8; uint256 db = i * 13;
        require(tb + 32 <= p.traceVals.length && pb + 30 <= p.preVals.length && cb + 8 <= p.compVals.length && db + 13 <= den.length, "dv");
        uint256[69] memory gm = c.gamma; uint256[69] calldata od = p.ood;
        uint256[] calldata tv = p.traceVals; uint256[] calldata pv = p.preVals; uint256[] calldata cv = p.compVals;
        assembly ("memory-safe") {
            function term(m, o, k, x) -> y { y := mulmod(mload(add(m, shl(5, k))), addmod(x, sub(P, calldataload(add(o, shl(5, k)))), P), P) }
            let tp := add(tv.offset, shl(5, tb)) let pp := add(pv.offset, shl(5, pb)) let cp := add(cv.offset, shl(5, cb))
            let dp := add(add(den, 32), shl(5, db))
            for { let t := 0 } lt(t, 2) { t := add(t, 1) } {
                let u := 0 let v := 0
                for { let k := 0 } lt(k, 11) { k := add(k, 1) } {
                    let x := calldataload(add(tp, shl(5, k)))
                    u := addmod(u, mulmod(mload(add(gm, shl(6, k))), addmod(x, sub(P, calldataload(add(od, shl(5, k)))), P), P), P)
                    v := addmod(v, mulmod(mload(add(gm, add(shl(6, k), 32))), addmod(x, sub(P, calldataload(add(od, add(shl(5, k), 736)))), P), P), P)
                }
                for { let k := 0 } lt(k, 12) { k := add(k, 1) } {
                    let x := calldataload(add(pp, shl(5, k)))
                    let j := add(k, 11)
                    u := addmod(u, mulmod(mload(add(gm, shl(6, j))), addmod(x, sub(P, calldataload(add(od, shl(5, j)))), P), P), P)
                    v := addmod(v, mulmod(mload(add(gm, add(shl(6, j), 32))), addmod(x, sub(P, calldataload(add(od, add(shl(5, j), 736)))), P), P), P)
                }
                for { let k := 0 } lt(k, 4) { k := add(k, 1) } { u := addmod(u, term(gm, od, add(46, k), calldataload(add(cp, shl(5, k)))), P) }
                let rg := calldataload(add(tp, 352)) let vv := calldataload(add(tp, 224))
                let t12 := calldataload(add(tp, 384)) let t13 := calldataload(add(tp, 416)) let t14 := calldataload(add(tp, 448)) let t15 := calldataload(add(tp, 480))
                let p13 := calldataload(add(pp, 416))
                u := addmod(u, addmod(addmod(term(gm, od, 50, rg), term(gm, od, 51, t12), P), addmod(term(gm, od, 52, t13), term(gm, od, 53, calldataload(add(pp, 384))), P), P), P)
                u := addmod(u, addmod(addmod(term(gm, od, 54, p13), term(gm, od, 64, t14), P), addmod(term(gm, od, 65, t15), term(gm, od, 66, calldataload(add(pp, 448))), P), P), P)
                v := addmod(v, addmod(addmod(term(gm, od, 67, t14), term(gm, od, 68, t15), P), addmod(addmod(term(gm, od, 55, t12), term(gm, od, 56, t13), P), term(gm, od, 57, p13), P), P), P)
                let r := addmod(mulmod(u, mload(dp), P), mulmod(v, mload(add(dp, 32)), P), P)
                r := addmod(r, mulmod(addmod(term(gm, od, 58, vv), term(gm, od, 60, rg), P), mload(add(dp, 64)), P), P)
                r := addmod(r, mulmod(addmod(term(gm, od, 59, vv), term(gm, od, 61, rg), P), mload(add(dp, 96)), P), P)
                r := addmod(r, mulmod(term(gm, od, 62, rg), mload(add(dp, 128)), P), P)
                r := addmod(r, mulmod(term(gm, od, 63, rg), mload(add(dp, 160)), P), P)
                mstore(add(dv, shl(5, t)), r)
                tp := add(tp, 512) pp := add(pp, 480) cp := add(cp, 128) dp := add(dp, 192)
            }
        }
    }

    /// FRI layers 1..L-1. Calldata packing: for each opened leaf, values the verifier already knows (the folded
    /// value from the previous layer at each queried position) are NOT sent; they are inserted before hashing.
    function _fri(Proof calldata p, Ch memory c, uint256[] memory idx, uint256[] memory g) internal view {
        // round 3: the FRI layers start on the squared domain left by the layer-0 2-fold
        uint256 s = mulmod(SHIFT, SHIFT, P); uint256 sinv = mulmod(SHIFT_INV, SHIFT_INV, P); uint256 w = mulmod(omegaN, omegaN, P);
        uint256 lg = logN - 1;
        uint256 fv = 0; uint256 fn = 0;
        for (uint256 i = 1; i <= nFolds; i++) {
            uint256 depth = lg - LOG_FOLD;
            (uint256[] memory u, uint256[] memory vals, uint256 fv2) = _friFill(p.friVals, idx, g, depth, fv);
            fv = fv2; uint256 m = u.length;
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

    /// slice 16 (round 2, exp 5): one FRI layer's leaf fill in assembly, split out of _fri (which is at the via-IR stack limit).
    /// Unique sorted leaves u = idx & (2^depth - 1); the known folded values g go to their positions; the rest are read from friVals[fv..].
    function _friFill(uint256[] calldata fvals, uint256[] memory idx, uint256[] memory g, uint256 depth, uint256 fv)
        internal pure returns (uint256[] memory u, uint256[] memory vals, uint256 nfv)
    {
        uint256 n = idx.length; uint256 cm = (1 << depth) - 1;
        u = new uint256[](n);
        assembly ("memory-safe") { for { let t := 0 } lt(t, n) { t := add(t, 1) } { let o := shl(5, add(t, 1)) mstore(add(u, o), and(mload(add(idx, o)), cm)) } }
        u = _sortUnique(u);
        uint256 m = u.length;
        vals = new uint256[](m * 8);
        uint256[] memory known = new uint256[](m);
        assembly ("memory-safe") {
            let up := add(u, 32) let vp := add(vals, 32) let kp := add(known, 32)
            for { let t := 0 } lt(t, n) { t := add(t, 1) } {
                let x := mload(add(idx, shl(5, add(t, 1))))
                let leaf := and(x, cm) let slot := 0
                for {} iszero(eq(mload(add(up, shl(5, slot))), leaf)) {} { slot := add(slot, 1) if iszero(lt(slot, m)) { revert(0, 0) } }
                let pos := shr(depth, x)
                if gt(pos, 7) { revert(0, 0) }
                mstore(add(vp, shl(5, add(shl(3, slot), pos))), mload(add(g, shl(5, add(t, 1)))))
                let ka := add(kp, shl(5, slot)) mstore(ka, or(mload(ka), shl(pos, 1)))
            }
            let fl := fvals.length let fo := fvals.offset
            for { let q := 0 } lt(q, m) { q := add(q, 1) } {
                let kn := mload(add(kp, shl(5, q)))
                for { let t := 0 } lt(t, 8) { t := add(t, 1) } {
                    if iszero(and(shr(t, kn), 1)) {
                        if iszero(lt(fv, fl)) { revert(0, 0) }
                        mstore(add(vp, shl(5, add(shl(3, q), t))), calldataload(add(fo, shl(5, fv))))
                        fv := add(fv, 1)
                    }
                }
            }
        }
        nfv = fv;
    }

    function _leafHashMem(uint256[] memory v, uint256 o) internal pure returns (bytes32 h) {
        assembly ("memory-safe") { h := keccak256(add(add(v, 32), shl(5, o)), 256) }
    }

    /// round 7 (exp e): fold by 8 as three radix-2 butterflies (r, r^2, r^4) instead of an 8-point inverse DFT plus Horner.
    /// Same value: sum_m (beta*yi)^m * y^m F_m = sum_m beta^m F_m; points t and t+4 are negatives (w8^4 = -1). The 1/2 per level is folded into INV8.
    function _foldMemArr(uint256[] memory v, uint256 o, uint256 r) internal pure returns (uint256 res) {
        assembly ("memory-safe") {
            let b := add(add(v, 32), shl(5, o))
            let v0 := mload(b) let v1 := mload(add(b, 32)) let v2 := mload(add(b, 64)) let v3 := mload(add(b, 96))
            let v4 := mload(add(b, 128)) let v5 := mload(add(b, 160)) let v6 := mload(add(b, 192)) let v7 := mload(add(b, 224))
            let r1 := mulmod(r, ZI1, P) let r2 := mulmod(r, ZI2, P) let r3 := mulmod(r, ZI3, P)
            let g0 := addmod(add(v0, v4), mulmod(r, add(v0, sub(P, v4)), P), P)
            let g1 := addmod(add(v1, v5), mulmod(r1, add(v1, sub(P, v5)), P), P)
            let g2 := addmod(add(v2, v6), mulmod(r2, add(v2, sub(P, v6)), P), P)
            let g3 := addmod(add(v3, v7), mulmod(r3, add(v3, sub(P, v7)), P), P)
            let rr := mulmod(r, r, P) let rr2 := mulmod(rr, ZI2, P)
            let h0 := addmod(add(g0, g2), mulmod(rr, add(g0, sub(P, g2)), P), P)
            let h1 := addmod(add(g1, g3), mulmod(rr2, add(g1, sub(P, g3)), P), P)
            let r4 := mulmod(rr, rr, P)
            res := mulmod(addmod(add(h0, h1), mulmod(r4, add(h0, sub(P, h1)), P), P), INV8, P)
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

/// EIP-170 split (slice 12): the slice 10/11 OOD constraint groups live in a linked library (one DELEGATECALL each per
/// verification, not per query), so the verifier's runtime stays under 24,576 B.
library StarkW2Ood {
    function _pow8(uint256 a) internal pure returns (uint256) { a = mulmod(a, a, P); a = mulmod(a, a, P); return mulmod(a, a, P); }
    uint256 internal constant INV8 = 0x70000000000000ee00000000000000000000000000000000000000000000001;
    uint256 internal constant P = 0x800000000000011000000000000000000000000000000000000000000000001;
    uint256 internal constant INV2 = 0x400000000000008800000000000000000000000000000000000000000000001;
    function _sb(uint256 a, uint256 b) internal pure returns (uint256) { return addmod(a, P - b, P); }
    function _expmod(uint256 b, uint256 e) internal view returns (uint256 r) {
        (bool ok, bytes memory res) = address(5).staticcall(abi.encodePacked(uint256(32), uint256(32), uint256(32), b, e, P));
        require(ok, "modexp");
        r = abi.decode(res, (uint256));
    }
    /// slice 10 (C1) constraints (alpha 45..54). ood 50..54 = RG KZ KG KX KN at z, 55..57 = KZ KG KN at gz,
    /// 58 / 59 = VV at g^8 z / g^16 z, 60 / 61 / 62 = RG at g^8 z / g^16 z / g^24 z. g = G (pub[8]). Rows 0..7 selector from the hint periodics.
    /// slice 10/11 constraints (alpha 45..55). Register period 32: RG rows 0..7 = c1*lambda_t, 8..15 = c2*lambda_t,
    /// 16..23 = G*mu_t, 24..31 = nu_t, with c1 = G^(5+2aw), c2 = G^5. ood 50..54 = RG KZ KG KX KN at z, 55..57 = KZ KG KN at gz,
    /// 58 / 59 = VV at g^8 z / g^16 z, 60 / 61 / 62 / 63 = RG at g^8 z / g^16 z / g^24 z / g^32 z. g = G (pub[8]).
    function cK(uint256[69] memory o, uint256 mask, uint256 last, uint256 g, uint256 c1, uint256[62] memory al) public pure returns (uint256 e) {
        uint256 g8 = mulmod(o[21], mask, P);
        uint256 lam = mulmod(o[59], addmod(o[7], mulmod(g, o[58], P), P), P);
        uint256 g2 = mulmod(g, g, P); uint256 g5 = mulmod(mulmod(g2, g2, P), g, P);
        e = mulmod(al[45], mulmod(_sb(1, o[53]), _sb(o[63], o[50]), P), P);
        e = addmod(e, mulmod(al[46], mulmod(g8, _sb(o[50], mulmod(c1, lam, P)), P), P), P);
        e = addmod(e, mulmod(al[47], mulmod(g8, _sb(o[60], mulmod(g5, lam, P)), P), P), P);
        e = addmod(e, mulmod(al[48], mulmod(g8, _sb(o[61], mulmod(mulmod(g, o[59], P), o[7], P)), P), P), P);
        e = addmod(e, mulmod(al[49], mulmod(g8, _sb(o[62], mulmod(o[59], o[58], P)), P), P), P);
        e = addmod(e, mulmod(al[50], mulmod(mulmod(last, o[57], P), _sb(_sb(o[31], mulmod(mulmod(o[8], g2, P), _sb(2, o[57]), P)), o[26]), P), P), P);
        e = addmod(e, mulmod(al[51], mulmod(mulmod(o[54], _sb(1, last), P), _sb(o[31], o[8]), P), P), P);
        uint256 kx = o[53]; uint256 kk = mulmod(kx, _sb(kx, 1), P);
        e = addmod(e, mulmod(al[52], mulmod(mulmod(kk, _sb(kx, 3), P), _sb(o[51], mulmod(g, o[8], P)), P), P), P);
        e = addmod(e, mulmod(al[53], mulmod(mulmod(kk, _sb(kx, 2), P), _sb(o[52], mulmod(g5, o[8], P)), P), P), P);
        e = addmod(e, mulmod(al[54], _sb(o[55], o[51]), P), P);
        e = addmod(e, mulmod(al[55], _sb(o[56], o[52]), P), P);
    }

    /// slice 11 (C2) constraints (alpha 56..61): leaf Horner HH (o 64 / gz 67), accumulator EA (o 65 / gz 68), ES (o 66).
    /// cols: 3 a0 4 a1 8 acc 11 new 12 abs 18 sv 21 hs 50 rg 51 kz 52 kg 53 kx 61 rg(+16) 62 rg(+24); next row = o[23 + col].
    function cL(uint256[69] memory o, uint256 mask, uint256 last, uint256 g, uint256[62] memory al) public view returns (uint256 e) {
        uint256 hh = o[64]; uint256 es = o[66];
        uint256 g2 = mulmod(g, g, P);
        e = mulmod(al[56], mulmod(mulmod(addmod(o[11], o[12], P), _sb(1, last), P), _sb(o[67], hh), P), P);
        uint256 x = _sb(_sb(_sb(o[67], mulmod(mulmod(hh, mulmod(g2, g2, P), P), _sb(1, o[41]), P)), mulmod(g2, o[26], P)), o[27]);
        e = addmod(e, mulmod(al[57], mulmod(mulmod(last, addmod(o[34], o[35], P), P), x, P), P), P);
        uint256 kx = o[53];
        uint256 s1 = mulmod(mulmod(mulmod(kx, _sb(kx, 2), P), _sb(kx, 3), P), INV2, P);
        e = addmod(e, mulmod(al[58], _sb(_sb(o[68], mulmod(o[65], _sb(1, s1), P)), mulmod(mulmod(es, o[50], P), hh, P)), P), P);
        e = addmod(e, mulmod(al[59], mulmod(mulmod(o[21], _sb(o[21], 1), P), hh, P), P), P);
        uint256 t = addmod(mulmod(mulmod(o[51], _expmod(g, P - 2), P), o[61], P), mulmod(mulmod(g, o[52], P), o[62], P), P);
        x = _sb(_sb(o[67], hh), mulmod(mask, t, P));
        e = addmod(e, mulmod(al[60], mulmod(mulmod(o[21], _sb(3, o[21]), P), x, P), P), P);
        e = addmod(e, mulmod(al[61], mulmod(mulmod(es, _sb(es, 1), P), _sb(_sb(o[65], hh), o[31]), P), P), P);
    }

    /// slice 9 constraints (alpha 41..44): iz/igz hints (VV rows 0..15), kappa hints (rows 16..23), A0 = 1/y and A1 = 1/y^8.
    /// cols: 3 a0 4 a1 7 v 9 yy 10 y8 21 hs. zt = Z (pub[7]), b0 = B0 (pub[9]).
    function cH(uint256[69] memory o, uint256[6] memory h, uint256 zt, uint256 b0, uint256[62] memory al) public pure returns (uint256 e) {
        uint256 hs = o[21]; uint256 vv = o[7];
        uint256 x = _sb(mulmod(vv, _sb(mulmod(o[9], h[0], P), mulmod(zt, h[1], P)), P), h[2]);
        e = mulmod(al[41], mulmod(hs, x, P), P);
        uint256 b8 = _pow8(b0);
        x = _sb(mulmod(vv, _sb(mulmod(mulmod(b0, o[3], P), h[3], P), h[4]), P), mulmod(mulmod(INV8, h[4], P), _sb(mulmod(b8, o[4], P), 1), P));
        e = addmod(e, mulmod(al[42], mulmod(hs, x, P), P), P);
        e = addmod(e, mulmod(al[43], mulmod(mulmod(hs, h[5], P), _sb(mulmod(o[3], o[9], P), 1), P), P), P);
        e = addmod(e, mulmod(al[44], mulmod(mulmod(hs, h[5], P), _sb(mulmod(o[4], o[10], P), 1), P), P), P);
    }
    /// slice 7 constraints v28..v35 (alpha 33..40): y and y^8 running products, fin Horner, fin binding accumulator.
    /// Columns: 8 acc 9 yy 10 y8 | 22 ww 23 w8 24 yr 25 hs 26 fn 27 z0; next row = o[28 + col].
    function cE(uint256[69] memory o, uint256 last, uint256 fp, uint256 rho, uint256[62] memory al) public pure returns (uint256 e) {
        // cols: 8 acc 9 yy 10 y8 11 new | 19 ww 20 w8 21 hs 22 fn; next row = o[23 + col]
        uint256 nl = _sb(1, last); uint256 yrn = o[34]; uint256 nyr = _sb(1, yrn); uint256 dn = o[28];
        e = mulmod(al[33], mulmod(nl, _sb(o[32], o[9]), P), P);
        uint256 f = addmod(1, mulmod(dn, _sb(o[42], 1), P), P);
        e = addmod(e, mulmod(al[34], mulmod(last, _sb(_sb(o[32], mulmod(nyr, mulmod(o[9], f, P), P)), mulmod(yrn, 3, P)), P), P), P);
        e = addmod(e, mulmod(al[35], mulmod(nl, _sb(o[33], o[10]), P), P), P);
        f = addmod(1, mulmod(dn, _sb(o[43], 1), P), P);
        e = addmod(e, mulmod(al[36], mulmod(last, _sb(_sb(o[33], mulmod(nyr, mulmod(o[10], f, P), P)), mulmod(yrn, 6561, P)), P), P), P);
        e = addmod(e, mulmod(al[37], mulmod(o[21], _sb(_sb(o[31], mulmod(mulmod(o[8], o[10], P), _sb(2, o[21]), P)), fp), P), P), P);
        e = addmod(e, mulmod(al[39], mulmod(mulmod(o[22], nl, P), _sb(o[31], o[8]), P), P), P);
        e = addmod(e, mulmod(al[40], mulmod(mulmod(last, o[45], P), _sb(_sb(o[31], mulmod(mulmod(o[8], rho, P), _sb(2, o[45]), P)), o[26]), P), P), P);
    }
    /// hand-off by the next block's op (v22..v24)
    function cC(uint256[69] memory o, uint256 last, uint256 hf, uint256[62] memory al) public pure returns (uint256 e) {
        uint256 nw = o[34]; uint256 ab = o[35]; uint256 pa = o[36]; uint256 tr = o[37]; uint256 fk = o[38]; uint256 dn = o[28]; uint256 nd = _sb(1, dn);
        uint256 x = addmod(mulmod(nw, _sb(o[23], o[26]), P), mulmod(ab, _sb(_sb(o[23], o[0]), o[26]), P), P);
        x = addmod(x, mulmod(pa, addmod(mulmod(nd, _sb(o[23], o[0]), P), mulmod(dn, _sb(o[23], o[26]), P), P), P), P);
        x = addmod(x, addmod(mulmod(tr, _sb(o[23], o[0]), P), mulmod(fk, _sb(o[23], hf), P), P), P);
        e = mulmod(al[22], mulmod(last, x, P), P);
        x = addmod(mulmod(nw, _sb(o[24], o[27]), P), mulmod(ab, _sb(_sb(o[24], o[1]), o[27]), P), P);
        x = addmod(x, mulmod(pa, addmod(mulmod(nd, _sb(o[24], o[26]), P), mulmod(dn, _sb(o[24], o[0]), P), P), P), P);
        x = addmod(x, mulmod(addmod(tr, fk, P), _sb(o[24], o[26]), P), P);
        e = addmod(e, mulmod(al[23], mulmod(last, x, P), P), P);
        x = addmod(addmod(mulmod(nw, o[25], P), mulmod(ab, _sb(o[25], o[2]), P), P), mulmod(addmod(addmod(pa, tr, P), fk, P), _sb(o[25], 2), P), P);
        e = addmod(e, mulmod(al[24], mulmod(last, x, P), P), P);
    }
    /// fork k binding, transcript-input root binding, path-end / HF binding (v25..v27)
    function cD(uint256[69] memory o, uint256 last, uint256[15] calldata R, uint256[62] memory al) public pure returns (uint256 e) {
        e = mulmod(al[25], mulmod(o[15], _sb(o[3], o[18]), P), P);
        // slice 8: path-end root by quadratic interpolation over eb in {1,2,3} -> R0, R1, R2 (eb = 0: no binding)
        uint256 eb = o[17]; uint256 m1 = _sb(eb, 1); uint256 m2 = _sb(eb, 2); uint256 m3 = _sb(eb, 3);
        uint256 q = mulmod(mulmod(mulmod(R[0], m2, P), m3, P), INV2, P);
        q = _sb(q, mulmod(mulmod(R[1], m1, P), m3, P));
        q = addmod(q, mulmod(mulmod(mulmod(R[2], m1, P), m2, P), INV2, P), P);
        e = addmod(e, mulmod(al[27], mulmod(mulmod(mulmod(last, o[13], P), eb, P), _sb(o[0], q), P), P), P);
    }
}

/// slice 13 (D1b): signature-data library (linked; called once per staged signature set, never per chunk).
library StarkW2Sig {
    uint256 internal constant P = 0x800000000000011000000000000000000000000000000000000000000000001;
    uint256 internal constant MASK = (1 << 251) - 1;
    uint256 internal constant SIGB = 2056; // 512 x u16 h, 512 x u16 c, i64 bound (big-endian)
    function _horner(bytes memory s, uint256 off, uint256 r) private pure returns (uint256 acc) {
        assembly ("memory-safe") {
            let base := add(add(s, 32), off)
            for { let j := 32 } gt(j, 0) { } { j := sub(j, 1)
                let w := mload(add(base, shl(5, j)))
                acc := add(mulmod(acc, r, P), and(shr(0, w), 0xffff))
                acc := add(mulmod(acc, r, P), and(shr(16, w), 0xffff))
                acc := add(mulmod(acc, r, P), and(shr(32, w), 0xffff))
                acc := add(mulmod(acc, r, P), and(shr(48, w), 0xffff))
                acc := add(mulmod(acc, r, P), and(shr(64, w), 0xffff))
                acc := add(mulmod(acc, r, P), and(shr(80, w), 0xffff))
                acc := add(mulmod(acc, r, P), and(shr(96, w), 0xffff))
                acc := add(mulmod(acc, r, P), and(shr(112, w), 0xffff))
                acc := add(mulmod(acc, r, P), and(shr(128, w), 0xffff))
                acc := add(mulmod(acc, r, P), and(shr(144, w), 0xffff))
                acc := add(mulmod(acc, r, P), and(shr(160, w), 0xffff))
                acc := add(mulmod(acc, r, P), and(shr(176, w), 0xffff))
                acc := add(mulmod(acc, r, P), and(shr(192, w), 0xffff))
                acc := add(mulmod(acc, r, P), and(shr(208, w), 0xffff))
                acc := add(mulmod(acc, r, P), and(shr(224, w), 0xffff))
                acc := add(mulmod(acc, r, P), and(shr(240, w), 0xffff))
            }
            acc := mod(acc, P)
        }
    }

    function _p512(uint256 x) private pure returns (uint256) { for (uint256 i = 0; i < 9; i++) x = mulmod(x, x, P); return x; }
    function terms(bytes memory s, uint256 r, uint256 z, uint256 lbI, uint256 nqI, uint256 powI) public pure returns (uint256 seed, uint256[] memory d) {
        uint256 n = s.length / SIGB;
        require(n > 0 && n <= 4 * 16 && s.length == n * SIGB, "sig len"); // 4 signatures per header, up to 16 headers (round 8); canonical batch 6
        seed = uint256(keccak256(abi.encodePacked("fpl-m3-ring", "logup", lbI, nqI, powI, s))) & MASK;
        d = new uint256[](3 * n + 2);
        for (uint256 i = 0; i < n; i++) {
            uint256 o = i * SIGB;
            d[3 * i] = _horner(s, o, r); d[3 * i + 1] = _horner(s, o + 1024, r);
            uint256 b; assembly ("memory-safe") { b := shr(192, mload(add(add(s, 32), add(o, 2048)))) }
            require(b < (1 << 63), "sig bound"); d[3 * i + 2] = b;
        }
        d[3 * n] = addmod(_p512(r), 1, P); d[3 * n + 1] = _p512(z);
    }
}

/// slice 14 (D2 + D3): inner AIR check at the inner OOD point and the copy bindings of the inner OOD values (linked library).
library StarkW2Inner {
    uint256 internal constant P = 0x800000000000011000000000000000000000000000000000000000000000001;
    uint256 internal constant MASK = (1 << 251) - 1;
    uint256 internal constant QI = 12289;
    uint256 internal constant SOFF = 8192;
    uint256 internal constant KOFF = 8388608;
    function _sb(uint256 a, uint256 b) internal pure returns (uint256) { return addmod(a, P - b, P); }
    function _expmod(uint256 b, uint256 e) internal view returns (uint256 r) {
        (bool ok, bytes memory res) = address(5).staticcall(abi.encodePacked(uint256(32), uint256(32), uint256(32), b, e, P));
        require(ok, "modexp");
        r = abi.decode(res, (uint256));
    }
    /// slice 15 (exp 4): generic fixed-row bindings, table read with one EXTCODECOPY, one batch inversion for all denominators
    function bindSum(address bd, uint256 n, uint256 z, uint256 finR, uint256[15] calldata pub, uint256[69] calldata ood, bytes32 h0)
        external view returns (uint256 e)
    {
        uint256[] memory tb = new uint256[](3 * n);
        assembly ("memory-safe") { extcodecopy(bd, add(tb, 32), 1, mul(n, 96)) }
        uint256[] memory pre = new uint256[](n); uint256 pr = 1;
        for (uint256 i = 0; i < n; i++) { pr = mulmod(pr, _sb(z, tb[3 * i]), P); pre[i] = pr; }
        uint256 inv = _expmod(pr, P - 2);
        for (uint256 j = n; j > 0; j--) { uint256 i = j - 1;
            uint256 di = i == 0 ? inv : mulmod(inv, pre[i - 1], P); inv = mulmod(inv, _sb(z, tb[3 * i]), P);
            uint256 m = tb[3 * i + 1]; uint256 kd = m & 0xff;
            uint256 tg = kd < 15 ? pub[kd] : (kd == 254 ? finR : tb[3 * i + 2]);
            uint256 a = uint256(keccak256(abi.encodePacked(h0, 62 + i))) & MASK;
            e = addmod(e, mulmod(mulmod(a, _sb(ood[m >> 8], tg), P), di, P), P);
        }
    }
    /// D3: sum over i of alpha_(k0+i) (A0(z) - innerOod_i) / (z - omega^(128 (3 + i))): transcript block 3 + i absorbs innerOod_i
    /// D3 sums for the staged inner OOD values: A = sum alpha_(k0+i) / (z - x_i), B = sum alpha_(k0+i) v_i / (z - x_i), where
    /// x_i = omega^(128 (3 + i)) is the row-0 cell of transcript block 3 + i that absorbs v_i (A0). One batch inversion.
    function oodAB(uint256[] calldata v, uint256 z, uint256 wt, bytes32 h0, uint256 k0) public view returns (uint256 sa, uint256 sbv) {
        // round 3: same sums, both loops in assembly (alpha_i = keccak(h0, k0 + i) & MASK through scratch memory, no per-step allocation)
        uint256 n = v.length; uint256[] memory den = new uint256[](n); uint256[] memory pre = new uint256[](n);
        uint256 st = wt; for (uint256 i = 0; i < 7; i++) st = mulmod(st, st, P);
        uint256 x = mulmod(mulmod(st, st, P), st, P); uint256 pr = 1;
        assembly ("memory-safe") {
            let dp := add(den, 32) let pp := add(pre, 32)
            for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                let d := addmod(z, sub(P, x), P)
                mstore(add(dp, shl(5, i)), d) mstore(add(pp, shl(5, i)), pr)
                pr := mulmod(pr, d, P) x := mulmod(x, st, P)
            }
        }
        uint256 inv = _expmod(pr, P - 2);
        assembly ("memory-safe") {
            let dp := add(den, 32) let pp := add(pre, 32) let vo := v.offset
            for { let i := n } gt(i, 0) { } { i := sub(i, 1)
                let di := mulmod(inv, mload(add(pp, shl(5, i))), P)
                inv := mulmod(inv, mload(add(dp, shl(5, i))), P)
                mstore(0x00, h0) mstore(0x20, add(k0, i))
                let ad := mulmod(and(keccak256(0x00, 0x40), MASK), di, P)
                sa := addmod(sa, ad, P) sbv := addmod(sbv, mulmod(ad, calldataload(add(vo, shl(5, i))), P), P)
            }
        }
    }
    /// group accumulator: A[2g] = sum, A[2g+1] = alpha power (each group starts at alpha^0; combined with offsets at the end)
    function _ad(uint256[8] memory A, uint256 g, uint256 v, uint256 al) private pure {
        A[2 * g] = addmod(A[2 * g], mulmod(v, A[2 * g + 1], P), P); A[2 * g + 1] = mulmod(A[2 * g + 1], al, P);
    }
    function _vals(uint256[] calldata o, uint256 b) private pure returns (uint256[4] memory v) {
        v[0] = _sb(addmod(o[b + 2], mulmod(o[b + 3], 512, P), P), SOFF);
        v[1] = _sb(addmod(o[b + 4], mulmod(o[b + 5], 512, P), P), SOFF);
        v[2] = _sb(addmod(addmod(o[b + 6], mulmod(o[b + 7], 512, P), P), mulmod(o[b + 8], 262144, P), P), KOFF);
        v[3] = o[b];
    }
    struct Q { uint256 r; uint256 be; uint256 al; uint256 rn1; uint256 nc; uint256 mw; uint256 aw; uint256 rs; uint256 rsn; uint256 ring; uint256 lin; uint256 linn; uint256 bp; }
    function _sig(uint256[] calldata o, uint256[] memory d, Q memory q, uint256[8] memory A, uint256 s) private pure {
        uint256 b = 12 * s; uint256 bn = q.nc + 2 + b; uint256 a = q.mw + 1 + 9 * s; uint256 an = q.nc + 2 + a;
        uint256[4] memory v = _vals(o, b); uint256[4] memory vn = _vals(o, bn);
        for (uint256 p = 0; p < 5; p++) { uint256 gv = o[a + 4 + p]; uint256 u = _sb(q.be, o[b + 2 + 2 * p]); uint256 w = _sb(q.be, o[b + 3 + 2 * p]);
            _ad(A, 0, _sb(mulmod(mulmod(gv, u, P), w, P), addmod(u, w, P)), q.al); q.rs = addmod(q.rs, gv, P); q.rsn = addmod(q.rsn, o[an + 4 + p], P); }
        _ad(A, 1, _sb(_sb(_sb(o[bn + 1], o[b + 1]), mulmod(vn[0], vn[0], P)), mulmod(vn[1], vn[1], P)), q.al);
        for (uint256 l = 9; l < 12; l++) _ad(A, 1, _sb(o[bn + l], o[b + l]), q.al);
        uint256 an0 = o[q.nc + 2 + q.mw];
        for (uint256 t = 0; t < 4; t++) _ad(A, 1, _sb(_sb(o[an + t], o[a + t]), mulmod(an0, vn[t], P)), q.al);
        _ad(A, 2, _sb(_sb(o[b + 1], mulmod(v[0], v[0], P)), mulmod(v[1], v[1], P)), q.al);
        for (uint256 t = 0; t < 4; t++) _ad(A, 2, _sb(o[a + t], v[t]), q.al);
        uint256 bits = addmod(addmod(o[b + 9], mulmod(o[b + 10], 512, P), P), mulmod(o[b + 11], 262144, P), P);
        _ad(A, 3, _sb(addmod(o[b + 1], bits, P), d[3 * s + 2]), q.al);
        _ad(A, 3, _sb(_sb(_sb(addmod(o[a], mulmod(o[a + 1], d[3 * s], P), P), d[3 * s + 1]), mulmod(QI, o[a + 2], P)), mulmod(q.rn1, o[a + 3], P)), q.al);
    }
    function _lin(uint256[4] memory v, Q memory q) private pure returns (uint256) {
        return mulmod(q.bp, _sb(_sb(v[0], mulmod(QI, v[2], P)), mulmod(q.rn1, v[3], P)), P);
    }
    /// round 5 EXPERIMENTAL (AggAir, FPL_AGG=1): per signature only A_s2 stays; s1, k, m of all signatures share A_lin and the
    /// ring identities are one random linear combination with rho = beta. aux per sig: [A_s2, 5 inverses] at mw + 1 + 6 s.
    function _sigA(uint256[] calldata o, uint256[] memory d, Q memory q, uint256[8] memory A, uint256 s) private pure {
        uint256 b = 12 * s; uint256 bn = q.nc + 2 + b; uint256 a = q.mw + 1 + 6 * s; uint256 an = q.nc + 2 + a;
        uint256[4] memory v = _vals(o, b); uint256[4] memory vn = _vals(o, bn);
        for (uint256 p = 0; p < 5; p++) { uint256 gv = o[a + 1 + p]; uint256 u = _sb(q.be, o[b + 2 + 2 * p]); uint256 w = _sb(q.be, o[b + 3 + 2 * p]);
            _ad(A, 0, _sb(mulmod(mulmod(gv, u, P), w, P), addmod(u, w, P)), q.al); q.rs = addmod(q.rs, gv, P); q.rsn = addmod(q.rsn, o[an + 1 + p], P); }
        _ad(A, 1, _sb(_sb(_sb(o[bn + 1], o[b + 1]), mulmod(vn[0], vn[0], P)), mulmod(vn[1], vn[1], P)), q.al);
        for (uint256 l = 9; l < 12; l++) _ad(A, 1, _sb(o[bn + l], o[b + l]), q.al);
        _ad(A, 1, _sb(_sb(o[an], o[a]), mulmod(o[q.nc + 2 + q.mw], vn[1], P)), q.al);
        _ad(A, 2, _sb(_sb(o[b + 1], mulmod(v[0], v[0], P)), mulmod(v[1], v[1], P)), q.al);
        _ad(A, 2, _sb(o[a], v[1]), q.al);
        uint256 bits = addmod(addmod(o[b + 9], mulmod(o[b + 10], 512, P), P), mulmod(o[b + 11], 262144, P), P);
        _ad(A, 3, _sb(addmod(o[b + 1], bits, P), d[3 * s + 2]), q.al);
        q.ring = addmod(q.ring, mulmod(q.bp, _sb(mulmod(o[a], d[3 * s], P), d[3 * s + 1]), P), P);
        q.lin = addmod(q.lin, _lin(v, q), P); q.linn = addmod(q.linn, _lin(vn, q), P); q.bp = mulmod(q.bp, q.be, P);
    }
    /// D2: the inner logup AIR (LookupAir::eval) at z and g z, composed exactly like the inner prover's comp_at, against hz0 + z^512 hz1.
    /// o = oz (mw + aw) | hz0 hz1 | ogz (mw + aw); d = staged [h(ch0), c(ch0), bound] per signature, ch0^512 + 1, Z^512.
    function check(uint256[] calldata o, uint256 z, uint256 r, uint256 be, uint256 al, uint256[] memory d, uint256 mw, uint256 aw) public view returns (bool) {
        require(mw >= 14 && (mw - 2) % 12 == 0, "inner shape");
        uint256 ns = (mw - 2) / 12; require(d.length == 3 * ns + 2, "inner d");
        bool agg = aw == 1 + 6 * ns + 3; require(agg || aw == 1 + 9 * ns + 2, "inner shape");
        Q memory q = Q(r, be, al, d[3 * ns], mw + aw, mw, aw, 0, 0, 0, 0, 0, 1);
        uint256[8] memory A; A[1] = 1; A[3] = 1; A[5] = 1; A[7] = 1;
        for (uint256 s = 0; s < ns; s++) { if (agg) _sigA(o, d, q, A, s); else _sig(o, d, q, A, s); }
        uint256 nc = q.nc; uint256 tc = 12 * ns; uint256 g0 = nc + 2;
        uint256 it = o[mw + aw - 2]; uint256 sm = o[mw + aw - 1];
        _ad(A, 0, _sb(mulmod(it, _sb(be, o[tc]), P), 1), al);
        _ad(A, 1, _sb(o[g0 + mw], mulmod(o[mw], r, P)), al);
        _ad(A, 1, _sb(_sb(o[g0 + tc], o[tc]), 1), al);
        _ad(A, 1, addmod(_sb(_sb(o[g0 + mw + aw - 1], sm), q.rsn), mulmod(o[g0 + tc + 1], o[g0 + mw + aw - 2], P), P), al);
        _ad(A, 2, _sb(o[mw], 1), al); _ad(A, 2, o[tc], al);
        _ad(A, 2, addmod(_sb(sm, q.rs), mulmod(o[tc + 1], it, P), P), al);
        _ad(A, 3, sm, al);
        if (agg) { uint256 la = mw + aw - 3; uint256 g0a = g0 + mw;
            _ad(A, 1, _sb(_sb(o[g0 + la], o[la]), mulmod(o[g0a], q.linn, P)), al);
            _ad(A, 2, _sb(o[la], q.lin), al);
            _ad(A, 3, addmod(o[la], q.ring, P), al); }
        uint256 z512 = z; for (uint256 i = 0; i < 9; i++) z512 = mulmod(z512, z512, P);
        uint256 gl = _expmod(_expmod(3, (P - 1) >> 9), P - 2);
        uint256 zi = _expmod(_sb(z512, 1), P - 2);
        uint256 cz = mulmod(A[0], zi, P);
        uint256 off = A[1];
        cz = addmod(cz, mulmod(off, mulmod(A[2], mulmod(_sb(z, gl), zi, P), P), P), P); off = mulmod(off, A[3], P);
        cz = addmod(cz, mulmod(off, mulmod(A[4], _expmod(_sb(z, 1), P - 2), P), P), P); off = mulmod(off, A[5], P);
        cz = addmod(cz, mulmod(off, mulmod(A[6], _expmod(_sb(z, gl), P - 2), P), P), P);
        return cz == addmod(o[nc], mulmod(z512, o[nc + 1], P), P);
    }
}















/// round 5 EXPERIMENTAL (exp 3): threshold sampling helpers (shared by the verifier and the local test script)
library StarkW2Sample {
    function depth(uint256 n) internal pure returns (uint256 d) { while ((1 << d) < n) d++; }
    /// t = 4 distinct indices: x_c = keccak256(seed | c) mod n, first 4 distinct, sorted ascending
    function sample(bytes32 seed, uint256 n) internal pure returns (uint256[4] memory ix) {
        uint256 got; uint256 c;
        while (got < 4) { uint256 x = uint256(keccak256(abi.encodePacked(seed, c))) % n; c++; bool dup;
            for (uint256 i = 0; i < got; i++) if (ix[i] == x) dup = true;
            if (!dup) { uint256 j = got; while (j > 0 && ix[j - 1] > x) { ix[j] = ix[j - 1]; j--; } ix[j] = x; got++; } }
    }
    /// membership of the sampled signers of every header; returns the committee id keccak(per header: root | N | 0 0 0 0)
    function checkSet(bytes calldata hdrs, bytes32 rt, uint256 nset, bytes32[] calldata leaves, bytes32[] calldata paths) public pure returns (bytes32) {
        uint256 nh = hdrs.length / 76; uint256 dep = depth(nset);
        require(nset >= 4 && leaves.length == 6 * nh && paths.length == 4 * nh * dep, "sampled len");
        bytes memory cm = new bytes(0);
        for (uint256 j = 0; j < nh; j++) {
            require(leaves[6 * j] == bytes32(0) && leaves[6 * j + 3] == bytes32(0), "unsampled slot");
            uint256[4] memory ix = sample(keccak256(hdrs[76 * j:76 * j + 40]), nset);
            for (uint256 k = 0; k < 4; k++) {
                uint256 slot = k < 2 ? k + 1 : k + 2;
                require(root(leaves[6 * j + slot], ix[k], paths[(4 * j + k) * dep:(4 * j + k + 1) * dep]) == rt, "member");
            }
            cm = abi.encodePacked(cm, rt, bytes32(nset), bytes32(0), bytes32(0), bytes32(0), bytes32(0));
        }
        return keccak256(cm);
    }
    function root(bytes32 leaf, uint256 idx, bytes32[] calldata path) internal pure returns (bytes32 h) {
        h = leaf; for (uint256 i = 0; i < path.length; i++) { h = (idx >> i) & 1 == 0 ? keccak256(abi.encodePacked(h, path[i])) : keccak256(abi.encodePacked(path[i], h)); }
    }
}

/// round 3 (header binding): Falcon-512 HashToPoint on chain. For each header (4 signatures), SHAKE256(nonce || msg) runs as
/// four Keccak-f[1600] instances in parallel (one 64-bit lane of each instance per 256-bit word), and c is sampled exactly
/// as Falcon's hash_to_point (16-bit big-endian samples, accept w < 61445, c_i = w mod 12289) until 512 coefficients.
/// build() returns the inner public bytes per signature: h (512 x u16 BE) | c (512 x u16 BE) | bound (i64 BE), after checking
/// that every h belongs to the committee (keccak(h) = committee[idx], 4 strictly increasing members per header).
library StarkW2Hdr {
    uint256 internal constant SB = 1065; // staged signature: member index (1) | nonce (40) | h (1024)
    uint256 internal constant HB = 76;   // header statement after the 16-byte prefix: height u64 | parent | hash | network u32
    uint256 internal constant L2 = 34034726;
    function build(bytes calldata hdrs, bytes calldata sb, bytes32[] calldata com) public pure returns (bytes memory s) {
        uint256 nh = hdrs.length / HB;
        require(nh > 0 && nh <= 16 && hdrs.length == nh * HB && sb.length == 4 * nh * SB && com.length == 6 * nh, "hdr len");
        s = new bytes(4 * nh * 2056);
        uint256[] memory st = new uint256[](25); uint256[] memory tt = new uint256[](25); uint256[] memory rct = new uint256[](24);
        bytes memory blk = new bytes(192); uint256[] memory dtmp = new uint256[](5);
        assembly ("memory-safe") {
            let rc := add(rct, 32)
            mstore(add(rc, 0), 0x1000000000000000100000000000000010000000000000001)
            mstore(add(rc, 32), 0x8082000000000000808200000000000080820000000000008082)
            mstore(add(rc, 64), 0x800000000000808a800000000000808a800000000000808a800000000000808a)
            mstore(add(rc, 96), 0x8000000080008000800000008000800080000000800080008000000080008000)
            mstore(add(rc, 128), 0x808b000000000000808b000000000000808b000000000000808b)
            mstore(add(rc, 160), 0x80000001000000008000000100000000800000010000000080000001)
            mstore(add(rc, 192), 0x8000000080008081800000008000808180000000800080818000000080008081)
            mstore(add(rc, 224), 0x8000000000008009800000000000800980000000000080098000000000008009)
            mstore(add(rc, 256), 0x8a000000000000008a000000000000008a000000000000008a)
            mstore(add(rc, 288), 0x88000000000000008800000000000000880000000000000088)
            mstore(add(rc, 320), 0x80008009000000008000800900000000800080090000000080008009)
            mstore(add(rc, 352), 0x8000000a000000008000000a000000008000000a000000008000000a)
            mstore(add(rc, 384), 0x8000808b000000008000808b000000008000808b000000008000808b)
            mstore(add(rc, 416), 0x800000000000008b800000000000008b800000000000008b800000000000008b)
            mstore(add(rc, 448), 0x8000000000008089800000000000808980000000000080898000000000008089)
            mstore(add(rc, 480), 0x8000000000008003800000000000800380000000000080038000000000008003)
            mstore(add(rc, 512), 0x8000000000008002800000000000800280000000000080028000000000008002)
            mstore(add(rc, 544), 0x8000000000000080800000000000008080000000000000808000000000000080)
            mstore(add(rc, 576), 0x800a000000000000800a000000000000800a000000000000800a)
            mstore(add(rc, 608), 0x800000008000000a800000008000000a800000008000000a800000008000000a)
            mstore(add(rc, 640), 0x8000000080008081800000008000808180000000800080818000000080008081)
            mstore(add(rc, 672), 0x8000000000008080800000000000808080000000000080808000000000008080)
            mstore(add(rc, 704), 0x80000001000000008000000100000000800000010000000080000001)
            mstore(add(rc, 736), 0x8000000080008008800000008000800880000000800080088000000080008008)
            function kf(a, t, rcp, dp) {
                for { let r := 0 } lt(r, 24) { r := add(r, 1) } {
                    {
                    let c0 := xor(xor(xor(xor(mload(add(a, 0)), mload(add(a, 160))), mload(add(a, 320))), mload(add(a, 480))), mload(add(a, 640)))
                    let c1 := xor(xor(xor(xor(mload(add(a, 32)), mload(add(a, 192))), mload(add(a, 352))), mload(add(a, 512))), mload(add(a, 672)))
                    let c2 := xor(xor(xor(xor(mload(add(a, 64)), mload(add(a, 224))), mload(add(a, 384))), mload(add(a, 544))), mload(add(a, 704)))
                    let c3 := xor(xor(xor(xor(mload(add(a, 96)), mload(add(a, 256))), mload(add(a, 416))), mload(add(a, 576))), mload(add(a, 736)))
                    let c4 := xor(xor(xor(xor(mload(add(a, 128)), mload(add(a, 288))), mload(add(a, 448))), mload(add(a, 608))), mload(add(a, 768)))
                    mstore(add(dp, 0), xor(c4, or(and(shl(1, c1), 0xfffffffffffffffefffffffffffffffefffffffffffffffefffffffffffffffe), and(shr(63, c1), 0x1000000000000000100000000000000010000000000000001))))
                    mstore(add(dp, 32), xor(c0, or(and(shl(1, c2), 0xfffffffffffffffefffffffffffffffefffffffffffffffefffffffffffffffe), and(shr(63, c2), 0x1000000000000000100000000000000010000000000000001))))
                    mstore(add(dp, 64), xor(c1, or(and(shl(1, c3), 0xfffffffffffffffefffffffffffffffefffffffffffffffefffffffffffffffe), and(shr(63, c3), 0x1000000000000000100000000000000010000000000000001))))
                    mstore(add(dp, 96), xor(c2, or(and(shl(1, c4), 0xfffffffffffffffefffffffffffffffefffffffffffffffefffffffffffffffe), and(shr(63, c4), 0x1000000000000000100000000000000010000000000000001))))
                    mstore(add(dp, 128), xor(c3, or(and(shl(1, c0), 0xfffffffffffffffefffffffffffffffefffffffffffffffefffffffffffffffe), and(shr(63, c0), 0x1000000000000000100000000000000010000000000000001))))
                    }
                    {
                        let b0 := xor(mload(add(a, 0)), mload(add(dp, 0)))
                        let b1 := or(and(shl(44, xor(mload(add(a, 192)), mload(add(dp, 32)))), 0xfffff00000000000fffff00000000000fffff00000000000fffff00000000000), and(shr(20, xor(mload(add(a, 192)), mload(add(dp, 32)))), 0xfffffffffff00000fffffffffff00000fffffffffff00000fffffffffff))
                        let b2 := or(and(shl(43, xor(mload(add(a, 384)), mload(add(dp, 64)))), 0xfffff80000000000fffff80000000000fffff80000000000fffff80000000000), and(shr(21, xor(mload(add(a, 384)), mload(add(dp, 64)))), 0x7ffffffffff000007ffffffffff000007ffffffffff000007ffffffffff))
                        let b3 := or(and(shl(21, xor(mload(add(a, 576)), mload(add(dp, 96)))), 0xffffffffffe00000ffffffffffe00000ffffffffffe00000ffffffffffe00000), and(shr(43, xor(mload(add(a, 576)), mload(add(dp, 96)))), 0x1fffff00000000001fffff00000000001fffff00000000001fffff))
                        let b4 := or(and(shl(14, xor(mload(add(a, 768)), mload(add(dp, 128)))), 0xffffffffffffc000ffffffffffffc000ffffffffffffc000ffffffffffffc000), and(shr(50, xor(mload(add(a, 768)), mload(add(dp, 128)))), 0x3fff0000000000003fff0000000000003fff0000000000003fff))
                        mstore(add(t, 0), xor(b0, and(not(b1), b2)))
                        mstore(add(t, 32), xor(b1, and(not(b2), b3)))
                        mstore(add(t, 64), xor(b2, and(not(b3), b4)))
                        mstore(add(t, 96), xor(b3, and(not(b4), b0)))
                        mstore(add(t, 128), xor(b4, and(not(b0), b1)))
                    }
                    {
                        let b0 := or(and(shl(28, xor(mload(add(a, 96)), mload(add(dp, 96)))), 0xfffffffff0000000fffffffff0000000fffffffff0000000fffffffff0000000), and(shr(36, xor(mload(add(a, 96)), mload(add(dp, 96)))), 0xfffffff000000000fffffff000000000fffffff000000000fffffff))
                        let b1 := or(and(shl(20, xor(mload(add(a, 288)), mload(add(dp, 128)))), 0xfffffffffff00000fffffffffff00000fffffffffff00000fffffffffff00000), and(shr(44, xor(mload(add(a, 288)), mload(add(dp, 128)))), 0xfffff00000000000fffff00000000000fffff00000000000fffff))
                        let b2 := or(and(shl(3, xor(mload(add(a, 320)), mload(add(dp, 0)))), 0xfffffffffffffff8fffffffffffffff8fffffffffffffff8fffffffffffffff8), and(shr(61, xor(mload(add(a, 320)), mload(add(dp, 0)))), 0x7000000000000000700000000000000070000000000000007))
                        let b3 := or(and(shl(45, xor(mload(add(a, 512)), mload(add(dp, 32)))), 0xffffe00000000000ffffe00000000000ffffe00000000000ffffe00000000000), and(shr(19, xor(mload(add(a, 512)), mload(add(dp, 32)))), 0x1fffffffffff00001fffffffffff00001fffffffffff00001fffffffffff))
                        let b4 := or(and(shl(61, xor(mload(add(a, 704)), mload(add(dp, 64)))), 0xe000000000000000e000000000000000e000000000000000e000000000000000), and(shr(3, xor(mload(add(a, 704)), mload(add(dp, 64)))), 0x1fffffffffffffff1fffffffffffffff1fffffffffffffff1fffffffffffffff))
                        mstore(add(t, 160), xor(b0, and(not(b1), b2)))
                        mstore(add(t, 192), xor(b1, and(not(b2), b3)))
                        mstore(add(t, 224), xor(b2, and(not(b3), b4)))
                        mstore(add(t, 256), xor(b3, and(not(b4), b0)))
                        mstore(add(t, 288), xor(b4, and(not(b0), b1)))
                    }
                    {
                        let b0 := or(and(shl(1, xor(mload(add(a, 32)), mload(add(dp, 32)))), 0xfffffffffffffffefffffffffffffffefffffffffffffffefffffffffffffffe), and(shr(63, xor(mload(add(a, 32)), mload(add(dp, 32)))), 0x1000000000000000100000000000000010000000000000001))
                        let b1 := or(and(shl(6, xor(mload(add(a, 224)), mload(add(dp, 64)))), 0xffffffffffffffc0ffffffffffffffc0ffffffffffffffc0ffffffffffffffc0), and(shr(58, xor(mload(add(a, 224)), mload(add(dp, 64)))), 0x3f000000000000003f000000000000003f000000000000003f))
                        let b2 := or(and(shl(25, xor(mload(add(a, 416)), mload(add(dp, 96)))), 0xfffffffffe000000fffffffffe000000fffffffffe000000fffffffffe000000), and(shr(39, xor(mload(add(a, 416)), mload(add(dp, 96)))), 0x1ffffff0000000001ffffff0000000001ffffff0000000001ffffff))
                        let b3 := or(and(shl(8, xor(mload(add(a, 608)), mload(add(dp, 128)))), 0xffffffffffffff00ffffffffffffff00ffffffffffffff00ffffffffffffff00), and(shr(56, xor(mload(add(a, 608)), mload(add(dp, 128)))), 0xff00000000000000ff00000000000000ff00000000000000ff))
                        let b4 := or(and(shl(18, xor(mload(add(a, 640)), mload(add(dp, 0)))), 0xfffffffffffc0000fffffffffffc0000fffffffffffc0000fffffffffffc0000), and(shr(46, xor(mload(add(a, 640)), mload(add(dp, 0)))), 0x3ffff000000000003ffff000000000003ffff000000000003ffff))
                        mstore(add(t, 320), xor(b0, and(not(b1), b2)))
                        mstore(add(t, 352), xor(b1, and(not(b2), b3)))
                        mstore(add(t, 384), xor(b2, and(not(b3), b4)))
                        mstore(add(t, 416), xor(b3, and(not(b4), b0)))
                        mstore(add(t, 448), xor(b4, and(not(b0), b1)))
                    }
                    {
                        let b0 := or(and(shl(27, xor(mload(add(a, 128)), mload(add(dp, 128)))), 0xfffffffff8000000fffffffff8000000fffffffff8000000fffffffff8000000), and(shr(37, xor(mload(add(a, 128)), mload(add(dp, 128)))), 0x7ffffff0000000007ffffff0000000007ffffff0000000007ffffff))
                        let b1 := or(and(shl(36, xor(mload(add(a, 160)), mload(add(dp, 0)))), 0xfffffff000000000fffffff000000000fffffff000000000fffffff000000000), and(shr(28, xor(mload(add(a, 160)), mload(add(dp, 0)))), 0xfffffffff0000000fffffffff0000000fffffffff0000000fffffffff))
                        let b2 := or(and(shl(10, xor(mload(add(a, 352)), mload(add(dp, 32)))), 0xfffffffffffffc00fffffffffffffc00fffffffffffffc00fffffffffffffc00), and(shr(54, xor(mload(add(a, 352)), mload(add(dp, 32)))), 0x3ff00000000000003ff00000000000003ff00000000000003ff))
                        let b3 := or(and(shl(15, xor(mload(add(a, 544)), mload(add(dp, 64)))), 0xffffffffffff8000ffffffffffff8000ffffffffffff8000ffffffffffff8000), and(shr(49, xor(mload(add(a, 544)), mload(add(dp, 64)))), 0x7fff0000000000007fff0000000000007fff0000000000007fff))
                        let b4 := or(and(shl(56, xor(mload(add(a, 736)), mload(add(dp, 96)))), 0xff00000000000000ff00000000000000ff00000000000000ff00000000000000), and(shr(8, xor(mload(add(a, 736)), mload(add(dp, 96)))), 0xffffffffffffff00ffffffffffffff00ffffffffffffff00ffffffffffffff))
                        mstore(add(t, 480), xor(b0, and(not(b1), b2)))
                        mstore(add(t, 512), xor(b1, and(not(b2), b3)))
                        mstore(add(t, 544), xor(b2, and(not(b3), b4)))
                        mstore(add(t, 576), xor(b3, and(not(b4), b0)))
                        mstore(add(t, 608), xor(b4, and(not(b0), b1)))
                    }
                    {
                        let b0 := or(and(shl(62, xor(mload(add(a, 64)), mload(add(dp, 64)))), 0xc000000000000000c000000000000000c000000000000000c000000000000000), and(shr(2, xor(mload(add(a, 64)), mload(add(dp, 64)))), 0x3fffffffffffffff3fffffffffffffff3fffffffffffffff3fffffffffffffff))
                        let b1 := or(and(shl(55, xor(mload(add(a, 256)), mload(add(dp, 96)))), 0xff80000000000000ff80000000000000ff80000000000000ff80000000000000), and(shr(9, xor(mload(add(a, 256)), mload(add(dp, 96)))), 0x7fffffffffffff007fffffffffffff007fffffffffffff007fffffffffffff))
                        let b2 := or(and(shl(39, xor(mload(add(a, 448)), mload(add(dp, 128)))), 0xffffff8000000000ffffff8000000000ffffff8000000000ffffff8000000000), and(shr(25, xor(mload(add(a, 448)), mload(add(dp, 128)))), 0x7fffffffff0000007fffffffff0000007fffffffff0000007fffffffff))
                        let b3 := or(and(shl(41, xor(mload(add(a, 480)), mload(add(dp, 0)))), 0xfffffe0000000000fffffe0000000000fffffe0000000000fffffe0000000000), and(shr(23, xor(mload(add(a, 480)), mload(add(dp, 0)))), 0x1ffffffffff000001ffffffffff000001ffffffffff000001ffffffffff))
                        let b4 := or(and(shl(2, xor(mload(add(a, 672)), mload(add(dp, 32)))), 0xfffffffffffffffcfffffffffffffffcfffffffffffffffcfffffffffffffffc), and(shr(62, xor(mload(add(a, 672)), mload(add(dp, 32)))), 0x3000000000000000300000000000000030000000000000003))
                        mstore(add(t, 640), xor(b0, and(not(b1), b2)))
                        mstore(add(t, 672), xor(b1, and(not(b2), b3)))
                        mstore(add(t, 704), xor(b2, and(not(b3), b4)))
                        mstore(add(t, 736), xor(b3, and(not(b4), b0)))
                        mstore(add(t, 768), xor(b4, and(not(b0), b1)))
                    }
                    mstore(t, xor(mload(t), mload(add(rcp, shl(5, r)))))
                    let sw := a a := t t := sw
                }
            }
            function rev64(v) -> u {
                u := or(shl(8, and(v, 0x00FF00FF00FF00FF)), and(shr(8, v), 0x00FF00FF00FF00FF))
                u := or(shl(16, and(u, 0x0000FFFF0000FFFF)), and(shr(16, u), 0x0000FFFF0000FFFF))
                u := or(shl(32, and(u, 0x00000000FFFFFFFF)), and(shr(32, u), 0x00000000FFFFFFFF))
            }
            let a := add(st, 32) let t := add(tt, 32) let dpp := add(dtmp, 32) let bp := add(blk, 32) let sp := add(s, 32)
            for { let j := 0 } lt(j, nh) { j := add(j, 1) } {
                for { let i := 0 } lt(i, 25) { i := add(i, 1) } { mstore(add(a, shl(5, i)), 0) }
                let prev := 0
                for { let k := 0 } lt(k, 4) { k := add(k, 1) } {
                    let so := add(sb.offset, mul(add(shl(2, j), k), 1065))
                    let idx := shr(248, calldataload(so))
                    if or(iszero(lt(idx, 6)), and(gt(k, 0), iszero(gt(idx, prev)))) { revert(0, 0) }
                    prev := idx
                    let o := add(sp, mul(add(shl(2, j), k), 2056))
                    calldatacopy(o, add(so, 41), 1024)
                    if iszero(eq(keccak256(o, 1024), calldataload(add(com.offset, shl(5, add(mul(j, 6), idx)))))) { revert(0, 0) }
                    // absorb block: nonce (40) | "fpl-falcon-qc-v2" | 76 header bytes | 0x1F pad .. 0x80
                    calldatacopy(bp, add(so, 1), 40)
                    mstore(add(bp, 40), 0x66706c2d66616c636f6e2d71632d763200000000000000000000000000000000)
                    calldatacopy(add(bp, 56), add(hdrs.offset, mul(j, 76)), 76)
                    mstore(add(bp, 132), 0)
                    mstore8(add(bp, 132), 0x1f) mstore8(add(bp, 135), 0x80)
                    for { let i := 0 } lt(i, 17) { i := add(i, 1) } {
                        let w := add(a, shl(5, i))
                        mstore(w, or(mload(w), shl(shl(6, k), rev64(shr(192, mload(add(bp, shl(3, i))))))))
                    }
                }
                // squeeze until all 4 have 512 coefficients
                let cnt := 0 let done := 0
                for {} lt(done, 4) {} {
                    kf(a, t, rc, dpp)
                    done := 0
                    for { let k := 0 } lt(k, 4) { k := add(k, 1) } {
                        let ck := and(shr(shl(4, k), cnt), 0xffff)
                        let o := add(add(sp, mul(add(shl(2, j), k), 2056)), 1024)
                        for { let i := 0 } and(lt(i, 17), lt(ck, 512)) { i := add(i, 1) } {
                            let u := rev64(and(shr(shl(6, k), mload(add(a, shl(5, i)))), 0xFFFFFFFFFFFFFFFF))
                            // 4 samples per lane, branch-free: write at ck, advance ck only on accept (w < 61445). Up to 3 samples may
                            // land past coefficient 511, i.e. in the 8 bound bytes, which are written after the squeeze.
                            { let w := shr(48, u) let cv := mod(w, 12289) let q := add(o, shl(1, ck))
                              mstore8(q, shr(8, cv)) mstore8(add(q, 1), and(cv, 0xff)) ck := add(ck, lt(w, 61445)) }
                            { let w := and(shr(32, u), 0xffff) let cv := mod(w, 12289) let q := add(o, shl(1, ck))
                              mstore8(q, shr(8, cv)) mstore8(add(q, 1), and(cv, 0xff)) ck := add(ck, lt(w, 61445)) }
                            { let w := and(shr(16, u), 0xffff) let cv := mod(w, 12289) let q := add(o, shl(1, ck))
                              mstore8(q, shr(8, cv)) mstore8(add(q, 1), and(cv, 0xff)) ck := add(ck, lt(w, 61445)) }
                            { let w := and(shr(0, u), 0xffff) let cv := mod(w, 12289) let q := add(o, shl(1, ck))
                              mstore8(q, shr(8, cv)) mstore8(add(q, 1), and(cv, 0xff)) ck := add(ck, lt(w, 61445)) }
                            if gt(ck, 512) { ck := 512 }
                        }
                        cnt := or(and(cnt, not(shl(shl(4, k), 0xffff))), shl(shl(4, k), ck))
                        if eq(ck, 512) { done := add(done, 1) }
                    }
                }
                for { let k := 0 } lt(k, 4) { k := add(k, 1) } {
                    let o := add(sp, mul(add(shl(2, j), k), 2056))
                    mstore(add(o, 2048), or(shl(192, L2), and(mload(add(o, 2048)), 0xffffffffffffffffffffffffffffffffffffffffffffffff)))
                }
            }
        }
    }
}
