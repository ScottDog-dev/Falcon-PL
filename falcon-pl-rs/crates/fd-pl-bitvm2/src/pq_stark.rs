// Copyright (c) 2025-2026 Scott Thomas Reynolds. All rights reserved. See LICENSE.
//! Post-quantum hash-based FRI STARK prover & verifier for BTC4 withdrawal attestation
//! (`stark-sha256-v1`).
//!
//! Replaces BN254 Groth16 + MiMC with:
//! - Goldilocks prime field `p = 2^64 - 2^32 + 1` (no elliptic curves, no pairings)
//! - SHA-256 Fiat-Shamir transcript & SHA-256 Merkle commitments (no trusted setup)
//! - Degree-3 Rescue-like AIR binding the withdrawal claim leaf, SHA-256 claim root,
//!   FPL consensus checkpoint, peg-out txid, destination, amount, operator, and digest
//! - Out-of-domain (DEEP-ALI) evaluation + multi-round FRI folding & query openings.

use crate::pq_claim_tree::{
    build_sha256_claim_tree, decode_leaves_hex, sha256_claim_leaf, sha256_leaf_index,
    verify_sha256_claim_path,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Proof system identifier stored in `Bitvm2AttestV2::proof_system`.
pub const BITVM2_PROOF_STARK_SHA256_V1: &str = "stark-sha256-v1";
/// Legacy proof system identifier (pre-activation replay only).
pub const BITVM2_PROOF_GROTH16_V1: &str = "groth16-bn254-v1";

// ---------------------------------------------------------------------------
// Goldilocks prime field: p = 2^64 - 2^32 + 1
// ---------------------------------------------------------------------------

pub const GOLDILOCKS_P: u64 = 0xFFFF_FFFF_0000_0001;
const COSET_SHIFT: u64 = 7;
/// Primitive 2^32-th root of unity in Goldilocks: 7^((p-1)/2^32) mod p = 7^(2^32-1) mod p.
const ROOT_2_32: u64 = 1_753_635_133_440_165_772;

pub const TRACE_LEN: usize = 64;
/// Blowup factor 16 -> LDE_LEN = 1024. Since the degree-3 transition over degree-63 trace
/// produces a degree-126 composition polynomial, the actual Reed-Solomon rate of DEEP(x) is
/// 128 / 1024 = 1/8 (3 bits per query conjectured).
pub const BLOWUP: usize = 16;
pub const LDE_LEN: usize = TRACE_LEN * BLOWUP; // 1024
pub const NUM_COLS: usize = 4;
/// After 8 FRI halvings (1024 -> 4), a degree < 128 polynomial reduces to degree 0 (constant).
pub const FRI_FINAL_LEN: usize = 4;
/// 34 queries at rate 1/8 = 102 bits conjectured query soundness + 16 bits PoW = 118 bits.
/// Note: Goldilocks base-field challenges still cap DEEP/FRI-folding Schwartz-Zippel soundness
/// at ~64 bits (quadratic extension field F_{p^2} is required for >=100-bit folding soundness).
/// On Falcon L1, the withdrawal statement and SHA-256 claim tree inclusion are also verified
/// directly by SHA-256 (128-bit post-quantum collision resistance).
pub const NUM_QUERIES: usize = 34;
/// Leading zero bits required on SHA-256 PoW grinding nonce before query sampling.
pub const POW_BITS: u32 = 16;
/// Maximum accepted hex length for a serialized StarkWithdrawProof (DoS guard).
pub const MAX_STARK_PROOF_HEX_LEN: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct F(pub u64);

impl F {
    #[inline]
    pub const fn new(v: u64) -> Self {
        Self(v % GOLDILOCKS_P)
    }

    #[inline]
    pub const fn is_canonical(self) -> bool {
        self.0 < GOLDILOCKS_P
    }

    #[inline]
    pub const fn zero() -> Self {
        Self(0)
    }

    #[inline]
    pub const fn one() -> Self {
        Self(1)
    }

    #[inline]
    pub fn add(self, rhs: Self) -> Self {
        let s = (self.0 as u128) + (rhs.0 as u128);
        Self((s % (GOLDILOCKS_P as u128)) as u64)
    }

    #[inline]
    pub fn sub(self, rhs: Self) -> Self {
        if self.0 >= rhs.0 {
            Self(self.0 - rhs.0)
        } else {
            Self(GOLDILOCKS_P - (rhs.0 - self.0))
        }
    }

    #[inline]
    pub fn neg(self) -> Self {
        if self.0 == 0 {
            Self(0)
        } else {
            Self(GOLDILOCKS_P - self.0)
        }
    }

    #[inline]
    pub fn mul(self, rhs: Self) -> Self {
        let p = (self.0 as u128) * (rhs.0 as u128);
        Self((p % (GOLDILOCKS_P as u128)) as u64)
    }

    #[inline]
    pub fn pow(self, mut exp: u64) -> Self {
        let mut base = self;
        let mut acc = Self::one();
        while exp > 0 {
            if exp & 1 == 1 {
                acc = acc.mul(base);
            }
            base = base.mul(base);
            exp >>= 1;
        }
        acc
    }

    #[inline]
    pub fn inv(self) -> Result<Self, String> {
        if self.0 == 0 {
            return Err("division by zero in Goldilocks field".into());
        }
        Ok(self.pow(GOLDILOCKS_P - 2))
    }

    #[inline]
    pub fn cube(self) -> Self {
        self.mul(self).mul(self)
    }
}

/// Primitive n-th root of unity (n must be a power of 2, <= 2^32).
fn root_of_unity(n: usize) -> F {
    assert!(n.is_power_of_two());
    let log_n = n.trailing_zeros();
    assert!(log_n <= 32);
    let mut w = F(ROOT_2_32);
    for _ in 0..(32 - log_n) {
        w = w.mul(w);
    }
    w
}

/// In-place radix-2 NTT over Goldilocks.
fn ntt_in_place(a: &mut [F], inverse: bool) {
    let n = a.len();
    assert!(n.is_power_of_two());
    // Bit-reversal permutation
    let mut j = 0usize;
    for i in 1..n {
        let mut bit = n >> 1;
        while j & bit != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if i < j {
            a.swap(i, j);
        }
    }
    let mut len = 2usize;
    while len <= n {
        let mut wlen = root_of_unity(len);
        if inverse {
            wlen = wlen.inv().unwrap();
        }
        for i in (0..n).step_by(len) {
            let mut w = F::one();
            for k in 0..(len / 2) {
                let u = a[i + k];
                let v = a[i + k + len / 2].mul(w);
                a[i + k] = u.add(v);
                a[i + k + len / 2] = u.sub(v);
                w = w.mul(wlen);
            }
        }
        len <<= 1;
    }
    if inverse {
        let inv_n = F::new(n as u64).inv().unwrap();
        for x in a.iter_mut() {
            *x = x.mul(inv_n);
        }
    }
}

fn eval_poly(coeffs: &[F], x: F) -> F {
    let mut acc = F::zero();
    for &c in coeffs.iter().rev() {
        acc = acc.mul(x).add(c);
    }
    acc
}

fn lde_column(col: &[F]) -> (Vec<F>, Vec<F>) {
    assert_eq!(col.len(), TRACE_LEN);
    let mut coeffs = col.to_vec();
    ntt_in_place(&mut coeffs, true);
    let mut evals = vec![F::zero(); LDE_LEN];
    let shift = F::new(COSET_SHIFT);
    let mut s = F::one();
    for (i, &c) in coeffs.iter().enumerate() {
        evals[i] = c.mul(s);
        s = s.mul(shift);
    }
    ntt_in_place(&mut evals, false);
    (coeffs, evals)
}

// ---------------------------------------------------------------------------
// SHA-256 Merkle Tree & Fiat-Shamir Transcript
// ---------------------------------------------------------------------------

fn hash_leaf(domain: &[u8], values: &[F]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(domain);
    for v in values {
        h.update(v.0.to_le_bytes());
    }
    h.finalize().into()
}

fn hash_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"fpl-stark-merkle-node-v1|");
    h.update(left);
    h.update(right);
    h.finalize().into()
}

struct MerkleTree {
    levels: Vec<Vec<[u8; 32]>>,
}

impl MerkleTree {
    fn build(leaves: Vec<[u8; 32]>) -> Self {
        assert!(!leaves.is_empty() && leaves.len().is_power_of_two());
        let mut levels = vec![leaves];
        while levels.last().unwrap().len() > 1 {
            let prev = levels.last().unwrap();
            let mut next = Vec::with_capacity(prev.len() / 2);
            for pair in prev.chunks_exact(2) {
                next.push(hash_node(&pair[0], &pair[1]));
            }
            levels.push(next);
        }
        Self { levels }
    }

    fn root(&self) -> [u8; 32] {
        self.levels.last().unwrap()[0]
    }

    fn open(&self, mut idx: usize) -> Vec<[u8; 32]> {
        let mut path = Vec::with_capacity(self.levels.len() - 1);
        for level in &self.levels[..self.levels.len() - 1] {
            path.push(level[idx ^ 1]);
            idx >>= 1;
        }
        path
    }
}

fn verify_merkle(
    leaf: &[u8; 32],
    mut idx: usize,
    path: &[[u8; 32]],
    expected_depth: usize,
    root: &[u8; 32],
) -> bool {
    if path.len() != expected_depth {
        return false;
    }
    let mut cur = *leaf;
    for sib in path {
        cur = if idx & 1 == 0 {
            hash_node(&cur, sib)
        } else {
            hash_node(sib, &cur)
        };
        idx >>= 1;
    }
    idx == 0 && &cur == root
}

struct Transcript {
    state: [u8; 32],
    counter: u64,
}

impl Transcript {
    fn new(domain: &[u8]) -> Self {
        Self {
            state: Sha256::digest(domain).into(),
            counter: 0,
        }
    }

    fn absorb(&mut self, data: &[u8]) {
        let mut h = Sha256::new();
        h.update(b"absorb|");
        h.update(self.state);
        h.update((data.len() as u64).to_le_bytes());
        h.update(data);
        self.state = h.finalize().into();
        self.counter = 0;
    }

    fn absorb_f(&mut self, f: F) {
        self.absorb(&f.0.to_le_bytes());
    }

    fn squeeze_bytes(&mut self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"squeeze|");
        h.update(self.state);
        h.update(self.counter.to_le_bytes());
        self.counter += 1;
        h.finalize().into()
    }

    fn squeeze_f(&mut self) -> F {
        let b = self.squeeze_bytes();
        let v = u64::from_le_bytes(b[0..8].try_into().unwrap());
        F::new(v)
    }

    fn squeeze_usize(&mut self, modulo: usize) -> usize {
        let b = self.squeeze_bytes();
        let v = u64::from_le_bytes(b[0..8].try_into().unwrap());
        (v % (modulo as u64)) as usize
    }

    fn verify_pow(&self, nonce: u64, bits: u32) -> bool {
        let mut h = Sha256::new();
        h.update(b"pow|");
        h.update(self.state);
        h.update(nonce.to_le_bytes());
        let d: [u8; 32] = h.finalize().into();
        let head = u64::from_be_bytes(d[0..8].try_into().unwrap());
        head.leading_zeros() >= bits
    }

    fn grind_pow(&self, bits: u32) -> u64 {
        let mut nonce = 0u64;
        loop {
            if self.verify_pow(nonce, bits) {
                return nonce;
            }
            nonce = nonce.wrapping_add(1);
        }
    }
}

// ---------------------------------------------------------------------------
// Withdrawal Statement & AIR
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StarkWithdrawStatement {
    pub note_id: String,
    pub dest_h160: [u8; 20],
    pub amount: u64,
    pub checkpoint_height: u64,
    pub checkpoint_header_hash: [u8; 32],
    pub pegout_txid: [u8; 32],
    pub claim_root: [u8; 32],
    pub operator: String,
}

/// Canonical PQ statement digest binding all public withdrawal inputs.
pub fn pq_statement_digest(stmt: &StarkWithdrawStatement) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"fpl-btc-pq-stark-stmt-v1|");
    h.update((stmt.note_id.len() as u64).to_le_bytes());
    h.update(stmt.note_id.as_bytes());
    h.update(stmt.dest_h160);
    h.update(stmt.amount.to_le_bytes());
    h.update(stmt.checkpoint_height.to_le_bytes());
    h.update(stmt.checkpoint_header_hash);
    h.update(stmt.pegout_txid);
    h.update(stmt.claim_root);
    h.update((stmt.operator.len() as u64).to_le_bytes());
    h.update(stmt.operator.as_bytes());
    h.finalize().into()
}

pub fn pq_statement_digest_hex(stmt: &StarkWithdrawStatement) -> String {
    hex::encode(pq_statement_digest(stmt))
}

fn bytes32_to_f4(b: &[u8; 32]) -> [F; 4] {
    [
        F::new(u64::from_le_bytes(b[0..8].try_into().unwrap())),
        F::new(u64::from_le_bytes(b[8..16].try_into().unwrap())),
        F::new(u64::from_le_bytes(b[16..24].try_into().unwrap())),
        F::new(u64::from_le_bytes(b[24..32].try_into().unwrap())),
    ]
}

/// Deterministic AIR round constants derived from the public statement digest.
fn round_constants(stmt_digest: &[u8; 32]) -> Vec<[F; NUM_COLS]> {
    let mut out = Vec::with_capacity(TRACE_LEN);
    for r in 0..TRACE_LEN {
        let mut h = Sha256::new();
        h.update(b"fpl-stark-rc-v1|");
        h.update(stmt_digest);
        h.update((r as u64).to_le_bytes());
        let d: [u8; 32] = h.finalize().into();
        out.push(bytes32_to_f4(&d));
    }
    out
}

/// Initial state at row 0: combines `claim_leaf` and `claim_root` limbs.
fn initial_state(claim_leaf: &[u8; 32], claim_root: &[u8; 32]) -> [F; NUM_COLS] {
    let lf = bytes32_to_f4(claim_leaf);
    let rt = bytes32_to_f4(claim_root);
    [
        lf[0].add(rt[0]),
        lf[1].add(rt[1]),
        lf[2].add(rt[2]),
        lf[3].add(rt[3]),
    ]
}

/// Build the 64-row, 4-column algebraic Rescue-like execution trace and return
/// `(cols, final_state)`.
fn build_trace(
    claim_leaf: &[u8; 32],
    claim_root: &[u8; 32],
    stmt_digest: &[u8; 32],
) -> ([Vec<F>; NUM_COLS], [F; NUM_COLS]) {
    let rcs = round_constants(stmt_digest);
    let mut cols: [Vec<F>; NUM_COLS] = std::array::from_fn(|_| vec![F::zero(); TRACE_LEN]);
    let init = initial_state(claim_leaf, claim_root);
    for c in 0..NUM_COLS {
        cols[c][0] = init[c];
    }
    for i in 0..(TRACE_LEN - 1) {
        let cur = [cols[0][i], cols[1][i], cols[2][i], cols[3][i]];
        for c in 0..NUM_COLS {
            // Degree-3 S-box transition with cross-column mixing and statement-bound round constant
            cols[c][i + 1] = cur[c].cube().add(cur[(c + 1) % NUM_COLS]).add(rcs[i][c]);
        }
    }
    let fin = [
        cols[0][TRACE_LEN - 1],
        cols[1][TRACE_LEN - 1],
        cols[2][TRACE_LEN - 1],
        cols[3][TRACE_LEN - 1],
    ];
    (cols, fin)
}

/// Interpolate the 4 round-constant columns so they can be evaluated at any x (LDE or OOD).
fn round_constant_polys(stmt_digest: &[u8; 32]) -> [Vec<F>; NUM_COLS] {
    let rcs = round_constants(stmt_digest);
    std::array::from_fn(|c| {
        let mut col: Vec<F> = rcs.iter().map(|row| row[c]).collect();
        ntt_in_place(&mut col, true);
        col
    })
}

/// Evaluate the AIR composition polynomial at point `x` given trace evals `t(x)`, `t(g*x)`,
/// round-constant evals `rc(x)`, boundary states, and composition alphas.
#[allow(clippy::too_many_arguments)]
fn eval_air_composition(
    x: F,
    t_cur: &[F; NUM_COLS],
    t_next: &[F; NUM_COLS],
    rc_x: &[F; NUM_COLS],
    init: &[F; NUM_COLS],
    fin: &[F; NUM_COLS],
    alphas: &[F; 12],
    g_last: F,
) -> Result<F, String> {
    let x_n_minus_1 = x.pow(TRACE_LEN as u64).sub(F::one());
    let z_trans_denom = x_n_minus_1.mul(x.sub(g_last).inv()?); // (x^N - 1) / (x - g^{N-1})
    let inv_z_trans = z_trans_denom.inv()?;
    let inv_x_minus_1 = x.sub(F::one()).inv()?;
    let inv_x_minus_last = x.sub(g_last).inv()?;

    let mut acc = F::zero();
    // 4 transition constraints
    for c in 0..NUM_COLS {
        let num = t_next[c].sub(t_cur[c].cube().add(t_cur[(c + 1) % NUM_COLS]).add(rc_x[c]));
        acc = acc.add(alphas[c].mul(num.mul(inv_z_trans)));
    }
    // 4 initial boundary constraints at x = 1
    for c in 0..NUM_COLS {
        let num = t_cur[c].sub(init[c]);
        acc = acc.add(alphas[4 + c].mul(num.mul(inv_x_minus_1)));
    }
    // 4 final boundary constraints at x = g^{N-1}
    for c in 0..NUM_COLS {
        let num = t_cur[c].sub(fin[c]);
        acc = acc.add(alphas[8 + c].mul(num.mul(inv_x_minus_last)));
    }
    Ok(acc)
}

// ---------------------------------------------------------------------------
// Proof Data Structures
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FriLayerOpening {
    pub val: F,
    pub sib_val: F,
    pub path: Vec<[u8; 32]>,
    pub sib_path: Vec<[u8; 32]>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StarkQueryOpening {
    pub index: usize,
    pub trace_row: [F; NUM_COLS],
    pub trace_path: Vec<[u8; 32]>,
    pub comp_val: F,
    pub comp_path: Vec<[u8; 32]>,
    pub fri_openings: Vec<FriLayerOpening>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StarkWithdrawProof {
    pub version: u8,
    pub claim_leaf: [u8; 32],
    pub leaf_index: usize,
    pub claim_siblings: Vec<[u8; 32]>,
    pub final_state: [F; NUM_COLS],
    pub trace_root: [u8; 32],
    pub comp_root: [u8; 32],
    pub ood_trace_cur: [F; NUM_COLS],
    pub ood_trace_next: [F; NUM_COLS],
    pub ood_comp: F,
    pub fri_roots: Vec<[u8; 32]>,
    pub fri_final_evals: Vec<F>,
    pub pow_nonce: u64,
    pub queries: Vec<StarkQueryOpening>,
}

/// Generate a post-quantum FRI STARK withdrawal attestation proof.
pub fn prove_withdraw_stark(
    stmt: &StarkWithdrawStatement,
    pq_leaves_hex: &[String],
) -> Result<(StarkWithdrawProof, [u8; 32]), String> {
    if stmt.amount > 0 && stmt.pegout_txid == [0u8; 32] {
        return Err("pq stark prove: positive withdrawal amount requires non-zero pegout_txid".into());
    }
    let leaves = decode_leaves_hex(pq_leaves_hex)?;
    let leaf_idx = sha256_leaf_index(&stmt.note_id, &stmt.dest_h160, stmt.amount, pq_leaves_hex)?;
    let (computed_root, claim_siblings) = build_sha256_claim_tree(&leaves, leaf_idx)?;
    if computed_root != stmt.claim_root {
        return Err("pq stark prove: claim_root does not match pq claim leaves".into());
    }
    let claim_leaf = sha256_claim_leaf(&stmt.note_id, &stmt.dest_h160, stmt.amount);
    let stmt_digest = pq_statement_digest(stmt);

    // 1. Build trace & LDE
    let (trace_cols, final_state) = build_trace(&claim_leaf, &stmt.claim_root, &stmt_digest);
    let mut trace_coeffs: Vec<Vec<F>> = Vec::with_capacity(NUM_COLS);
    let mut trace_lde: Vec<Vec<F>> = Vec::with_capacity(NUM_COLS);
    for col in &trace_cols {
        let (c, e) = lde_column(col);
        trace_coeffs.push(c);
        trace_lde.push(e);
    }

    let trace_leaves: Vec<[u8; 32]> = (0..LDE_LEN)
        .map(|i| {
            let row = [
                trace_lde[0][i],
                trace_lde[1][i],
                trace_lde[2][i],
                trace_lde[3][i],
            ];
            hash_leaf(b"fpl-stark-trace-v1|", &row)
        })
        .collect();
    let trace_tree = MerkleTree::build(trace_leaves);
    let trace_root = trace_tree.root();

    // 2. Fiat-Shamir transcript: bind statement, claim opening, final state, trace root
    let mut tr = Transcript::new(b"fpl-btc-pq-stark-fs-v1");
    tr.absorb(&stmt_digest);
    tr.absorb(&claim_leaf);
    tr.absorb(&(leaf_idx as u64).to_le_bytes());
    for s in &claim_siblings {
        tr.absorb(s);
    }
    for f in &final_state {
        tr.absorb_f(*f);
    }
    tr.absorb(&trace_root);

    let alphas: [F; 12] = std::array::from_fn(|_| tr.squeeze_f());

    // 3. Evaluate composition polynomial on LDE coset
    let g_trace = root_of_unity(TRACE_LEN);
    let g_last = g_trace.pow((TRACE_LEN - 1) as u64);
    let g_lde = root_of_unity(LDE_LEN);
    let rc_polys = round_constant_polys(&stmt_digest);
    let init = initial_state(&claim_leaf, &stmt.claim_root);

    let mut comp_lde = vec![F::zero(); LDE_LEN];
    let mut x = F::new(COSET_SHIFT);
    for i in 0..LDE_LEN {
        let t_cur = [
            trace_lde[0][i],
            trace_lde[1][i],
            trace_lde[2][i],
            trace_lde[3][i],
        ];
        // Next trace step in LDE domain is i + BLOWUP (mod LDE_LEN) since g_lde^BLOWUP = g_trace
        let ni = (i + BLOWUP) % LDE_LEN;
        let t_next = [
            trace_lde[0][ni],
            trace_lde[1][ni],
            trace_lde[2][ni],
            trace_lde[3][ni],
        ];
        let rc_x = [
            eval_poly(&rc_polys[0], x),
            eval_poly(&rc_polys[1], x),
            eval_poly(&rc_polys[2], x),
            eval_poly(&rc_polys[3], x),
        ];
        comp_lde[i] = eval_air_composition(x, &t_cur, &t_next, &rc_x, &init, &final_state, &alphas, g_last)?;
        x = x.mul(g_lde);
    }

    let comp_leaves: Vec<[u8; 32]> = comp_lde
        .iter()
        .map(|&v| hash_leaf(b"fpl-stark-comp-v1|", &[v]))
        .collect();
    let comp_tree = MerkleTree::build(comp_leaves);
    let comp_root = comp_tree.root();
    tr.absorb(&comp_root);

    // 4. Out-of-domain (OOD) point z (guaranteed outside H and coset LDE)
    let mut z = tr.squeeze_f();
    while z.pow(TRACE_LEN as u64) == F::one()
        || z.pow(LDE_LEN as u64) == F::new(COSET_SHIFT).pow(LDE_LEN as u64)
        || z == F::zero()
    {
        z = tr.squeeze_f();
    }
    let gz = z.mul(g_trace);
    let ood_trace_cur: [F; NUM_COLS] = std::array::from_fn(|c| eval_poly(&trace_coeffs[c], z));
    let ood_trace_next: [F; NUM_COLS] = std::array::from_fn(|c| eval_poly(&trace_coeffs[c], gz));
    let rc_z: [F; NUM_COLS] = std::array::from_fn(|c| eval_poly(&rc_polys[c], z));
    let ood_comp = eval_air_composition(
        z,
        &ood_trace_cur,
        &ood_trace_next,
        &rc_z,
        &init,
        &final_state,
        &alphas,
        g_last,
    )?;

    for f in ood_trace_cur.iter().chain(ood_trace_next.iter()) {
        tr.absorb_f(*f);
    }
    tr.absorb_f(ood_comp);

    // 5. DEEP composition polynomial on LDE coset
    let gammas: [F; NUM_COLS] = std::array::from_fn(|_| tr.squeeze_f());
    let deltas: [F; NUM_COLS] = std::array::from_fn(|_| tr.squeeze_f());
    let eta = tr.squeeze_f();

    let mut deep_evals = vec![F::zero(); LDE_LEN];
    let mut x = F::new(COSET_SHIFT);
    for i in 0..LDE_LEN {
        let inv_xz = x.sub(z).inv()?;
        let inv_xgz = x.sub(gz).inv()?;
        let mut acc = eta.mul(comp_lde[i].sub(ood_comp).mul(inv_xz));
        for c in 0..NUM_COLS {
            acc = acc.add(gammas[c].mul(trace_lde[c][i].sub(ood_trace_cur[c]).mul(inv_xz)));
            acc = acc.add(deltas[c].mul(trace_lde[c][i].sub(ood_trace_next[c]).mul(inv_xgz)));
        }
        deep_evals[i] = acc;
        x = x.mul(g_lde);
    }

    // 6. Multi-round FRI folding
    let mut fri_layers: Vec<Vec<F>> = Vec::new();
    let mut fri_trees: Vec<MerkleTree> = Vec::new();
    let mut fri_roots: Vec<[u8; 32]> = Vec::new();
    let mut cur_evals = deep_evals;
    let mut cur_shift = F::new(COSET_SHIFT);
    let mut cur_g = g_lde;
    let two_inv = F::new(2).inv()?;

    while cur_evals.len() > FRI_FINAL_LEN {
        let leaves: Vec<[u8; 32]> = cur_evals
            .iter()
            .map(|&v| hash_leaf(b"fpl-stark-fri-v1|", &[v]))
            .collect();
        let tree = MerkleTree::build(leaves);
        let root = tree.root();
        tr.absorb(&root);
        let beta = tr.squeeze_f();

        let half = cur_evals.len() / 2;
        let mut next_evals = vec![F::zero(); half];
        let mut x = cur_shift;
        for i in 0..half {
            let fx = cur_evals[i];
            let f_neg_x = cur_evals[i + half];
            let even = fx.add(f_neg_x).mul(two_inv);
            let odd = fx.sub(f_neg_x).mul(two_inv).mul(x.inv()?);
            next_evals[i] = even.add(beta.mul(odd));
            x = x.mul(cur_g);
        }

        fri_layers.push(cur_evals);
        fri_trees.push(tree);
        fri_roots.push(root);

        cur_evals = next_evals;
        cur_shift = cur_shift.mul(cur_shift);
        cur_g = cur_g.mul(cur_g);
    }

    let fri_final_evals = cur_evals;
    for &v in &fri_final_evals {
        tr.absorb_f(v);
    }

    // 6b. Proof-of-work grinding before query sampling
    let pow_nonce = tr.grind_pow(POW_BITS);
    tr.absorb(&pow_nonce.to_le_bytes());

    // 7. Query openings
    let mut queries = Vec::with_capacity(NUM_QUERIES);
    for _ in 0..NUM_QUERIES {
        let q = tr.squeeze_usize(LDE_LEN);
        let trace_row = [
            trace_lde[0][q],
            trace_lde[1][q],
            trace_lde[2][q],
            trace_lde[3][q],
        ];
        let trace_path = trace_tree.open(q);
        let comp_val = comp_lde[q];
        let comp_path = comp_tree.open(q);

        let mut fri_openings = Vec::with_capacity(fri_layers.len());
        let mut pos = q;
        for (layer, tree) in fri_layers.iter().zip(fri_trees.iter()) {
            let half = layer.len() / 2;
            let idx = pos % half;
            let sib = idx + half;
            fri_openings.push(FriLayerOpening {
                val: layer[idx],
                sib_val: layer[sib],
                path: tree.open(idx),
                sib_path: tree.open(sib),
            });
            pos = idx;
        }

        queries.push(StarkQueryOpening {
            index: q,
            trace_row,
            trace_path,
            comp_val,
            comp_path,
            fri_openings,
        });
    }

    Ok((
        StarkWithdrawProof {
            version: 1,
            claim_leaf,
            leaf_index: leaf_idx,
            claim_siblings,
            final_state,
            trace_root,
            comp_root,
            ood_trace_cur,
            ood_trace_next,
            ood_comp,
            fri_roots,
            fri_final_evals,
            pow_nonce,
            queries,
        },
        stmt_digest,
    ))
}

/// Verify a post-quantum FRI STARK withdrawal attestation proof against the public statement.
pub fn verify_withdraw_stark(
    stmt: &StarkWithdrawStatement,
    proof: &StarkWithdrawProof,
    expected_digest: &[u8; 32],
) -> Result<(), String> {
    if proof.version != 1 {
        return Err("pq stark: unsupported proof version".into());
    }
    if stmt.amount > 0 && stmt.pegout_txid == [0u8; 32] {
        return Err("pq stark: positive withdrawal amount requires non-zero pegout_txid".into());
    }
    // 0. Validate canonical Goldilocks field elements on all untrusted proof inputs
    let all_canonical = proof.final_state.iter().all(|f| f.is_canonical())
        && proof.ood_trace_cur.iter().all(|f| f.is_canonical())
        && proof.ood_trace_next.iter().all(|f| f.is_canonical())
        && proof.ood_comp.is_canonical()
        && proof.fri_final_evals.iter().all(|f| f.is_canonical())
        && proof.queries.iter().all(|q| {
            q.trace_row.iter().all(|f| f.is_canonical())
                && q.comp_val.is_canonical()
                && q.fri_openings
                    .iter()
                    .all(|o| o.val.is_canonical() && o.sib_val.is_canonical())
        });
    if !all_canonical {
        return Err("pq stark: non-canonical Goldilocks field element in proof".into());
    }
    // 1. Check canonical statement digest
    let stmt_digest = pq_statement_digest(stmt);
    if &stmt_digest != expected_digest {
        return Err("pq stark: statement digest mismatch".into());
    }
    // 2. Check claim leaf & SHA-256 claim tree inclusion
    let expected_leaf = sha256_claim_leaf(&stmt.note_id, &stmt.dest_h160, stmt.amount);
    if proof.claim_leaf != expected_leaf {
        return Err("pq stark: claim leaf mismatch".into());
    }
    if !verify_sha256_claim_path(
        &proof.claim_leaf,
        proof.leaf_index,
        &proof.claim_siblings,
        &stmt.claim_root,
    ) {
        return Err("pq stark: invalid sha256 claim tree inclusion proof".into());
    }
    // 3. Check final state matches deterministic execution of the statement-bound AIR
    let (_, expected_final) = build_trace(&proof.claim_leaf, &stmt.claim_root, &stmt_digest);
    if proof.final_state != expected_final {
        return Err("pq stark: final AIR state mismatch".into());
    }

    // 4. Replay Fiat-Shamir transcript
    let mut tr = Transcript::new(b"fpl-btc-pq-stark-fs-v1");
    tr.absorb(&stmt_digest);
    tr.absorb(&proof.claim_leaf);
    tr.absorb(&(proof.leaf_index as u64).to_le_bytes());
    for s in &proof.claim_siblings {
        tr.absorb(s);
    }
    for f in &proof.final_state {
        tr.absorb_f(*f);
    }
    tr.absorb(&proof.trace_root);
    let alphas: [F; 12] = std::array::from_fn(|_| tr.squeeze_f());

    tr.absorb(&proof.comp_root);
    let mut z = tr.squeeze_f();
    while z.pow(TRACE_LEN as u64) == F::one()
        || z.pow(LDE_LEN as u64) == F::new(COSET_SHIFT).pow(LDE_LEN as u64)
        || z == F::zero()
    {
        z = tr.squeeze_f();
    }

    // 5. Verify OOD AIR identity at z
    let g_trace = root_of_unity(TRACE_LEN);
    let g_last = g_trace.pow((TRACE_LEN - 1) as u64);
    let gz = z.mul(g_trace);
    let rc_polys = round_constant_polys(&stmt_digest);
    let rc_z: [F; NUM_COLS] = std::array::from_fn(|c| eval_poly(&rc_polys[c], z));
    let init = initial_state(&proof.claim_leaf, &stmt.claim_root);
    let expected_ood_comp = eval_air_composition(
        z,
        &proof.ood_trace_cur,
        &proof.ood_trace_next,
        &rc_z,
        &init,
        &proof.final_state,
        &alphas,
        g_last,
    )?;
    if proof.ood_comp != expected_ood_comp {
        return Err("pq stark: OOD AIR composition identity failed".into());
    }

    for f in proof.ood_trace_cur.iter().chain(proof.ood_trace_next.iter()) {
        tr.absorb_f(*f);
    }
    tr.absorb_f(proof.ood_comp);

    let gammas: [F; NUM_COLS] = std::array::from_fn(|_| tr.squeeze_f());
    let deltas: [F; NUM_COLS] = std::array::from_fn(|_| tr.squeeze_f());
    let eta = tr.squeeze_f();

    // 6. Replay FRI rounds
    let expected_fri_rounds = (LDE_LEN / FRI_FINAL_LEN).trailing_zeros() as usize;
    if proof.fri_roots.len() != expected_fri_rounds {
        return Err("pq stark: unexpected FRI round count".into());
    }
    if proof.fri_final_evals.len() != FRI_FINAL_LEN {
        return Err("pq stark: unexpected FRI final layer length".into());
    }
    let mut betas = Vec::with_capacity(expected_fri_rounds);
    for r in &proof.fri_roots {
        tr.absorb(r);
        betas.push(tr.squeeze_f());
    }
    for &v in &proof.fri_final_evals {
        tr.absorb_f(v);
    }

    // Verify final FRI layer is a constant polynomial (degree 0):
    // Initial DEEP(x) has degree < 128; after 8 halvings (1024 -> 4), degree < 128 / 256 = 1 -> constant.
    let c0 = proof.fri_final_evals[0];
    if !proof.fri_final_evals.iter().all(|&v| v == c0) {
        return Err("pq stark: FRI final polynomial must be constant (degree 0)".into());
    }

    // 6b. Verify PoW grinding nonce before sampling queries
    if !tr.verify_pow(proof.pow_nonce, POW_BITS) {
        return Err("pq stark: invalid PoW grinding nonce".into());
    }
    tr.absorb(&proof.pow_nonce.to_le_bytes());

    // 7. Verify all queries
    if proof.queries.len() != NUM_QUERIES {
        return Err("pq stark: wrong query count".into());
    }
    let g_lde = root_of_unity(LDE_LEN);
    let two_inv = F::new(2).inv()?;

    for q_open in &proof.queries {
        let expected_idx = tr.squeeze_usize(LDE_LEN);
        if q_open.index != expected_idx {
            return Err("pq stark: query index does not match Fiat-Shamir challenge".into());
        }
        let lde_depth = LDE_LEN.trailing_zeros() as usize;
        // Verify trace Merkle opening
        let t_leaf = hash_leaf(b"fpl-stark-trace-v1|", &q_open.trace_row);
        if !verify_merkle(&t_leaf, q_open.index, &q_open.trace_path, lde_depth, &proof.trace_root) {
            return Err("pq stark: invalid trace Merkle opening".into());
        }
        // Verify comp Merkle opening
        let c_leaf = hash_leaf(b"fpl-stark-comp-v1|", &[q_open.comp_val]);
        if !verify_merkle(&c_leaf, q_open.index, &q_open.comp_path, lde_depth, &proof.comp_root) {
            return Err("pq stark: invalid composition Merkle opening".into());
        }
        // Recompute DEEP(x_q)
        let x_q = F::new(COSET_SHIFT).mul(g_lde.pow(q_open.index as u64));
        let inv_xz = x_q.sub(z).inv()?;
        let inv_xgz = x_q.sub(gz).inv()?;
        let mut expected_deep = eta.mul(q_open.comp_val.sub(proof.ood_comp).mul(inv_xz));
        for c in 0..NUM_COLS {
            expected_deep = expected_deep.add(
                gammas[c].mul(q_open.trace_row[c].sub(proof.ood_trace_cur[c]).mul(inv_xz)),
            );
            expected_deep = expected_deep.add(
                deltas[c].mul(q_open.trace_row[c].sub(proof.ood_trace_next[c]).mul(inv_xgz)),
            );
        }

        // Verify FRI folding chain
        if q_open.fri_openings.len() != expected_fri_rounds {
            return Err("pq stark: wrong FRI openings count".into());
        }
        let mut cur_len = LDE_LEN;
        let mut cur_shift = F::new(COSET_SHIFT);
        let mut cur_g = g_lde;
        let mut pos = q_open.index;
        let mut expected_val = expected_deep;

        for (r, open) in q_open.fri_openings.iter().enumerate() {
            let half = cur_len / 2;
            let idx = pos % half;
            let sib = idx + half;
            let is_upper = pos >= half;

            // Verify both Merkle paths for this FRI layer with exact depth
            let layer_depth = cur_len.trailing_zeros() as usize;
            let l0 = hash_leaf(b"fpl-stark-fri-v1|", &[open.val]);
            let l1 = hash_leaf(b"fpl-stark-fri-v1|", &[open.sib_val]);
            if !verify_merkle(&l0, idx, &open.path, layer_depth, &proof.fri_roots[r])
                || !verify_merkle(&l1, sib, &open.sib_path, layer_depth, &proof.fri_roots[r])
            {
                return Err(format!("pq stark: invalid FRI Merkle opening at round {r}"));
            }

            let observed = if is_upper { open.sib_val } else { open.val };
            if observed != expected_val {
                return Err(format!("pq stark: FRI consistency mismatch at round {r}"));
            }

            let x = cur_shift.mul(cur_g.pow(idx as u64));
            let even = open.val.add(open.sib_val).mul(two_inv);
            let odd = open.val.sub(open.sib_val).mul(two_inv).mul(x.inv()?);
            expected_val = even.add(betas[r].mul(odd));

            cur_len = half;
            cur_shift = cur_shift.mul(cur_shift);
            cur_g = cur_g.mul(cur_g);
            pos = idx;
        }

        if proof.fri_final_evals[pos] != expected_val {
            return Err("pq stark: FRI final layer evaluation mismatch".into());
        }
    }

    Ok(())
}

/// Encode a `StarkWithdrawProof` as hex JSON bytes for `Bitvm2AttestV2::proof_hex`.
pub fn encode_stark_proof_hex(proof: &StarkWithdrawProof) -> Result<String, String> {
    let bytes = serde_json::to_vec(proof).map_err(|e| format!("stark encode: {e}"))?;
    Ok(hex::encode(bytes))
}

/// Decode a `StarkWithdrawProof` from `Bitvm2AttestV2::proof_hex`.
pub fn decode_stark_proof_hex(proof_hex: &str) -> Result<StarkWithdrawProof, String> {
    let trimmed = proof_hex.trim();
    if trimmed.len() > MAX_STARK_PROOF_HEX_LEN {
        return Err("pq stark: proof hex exceeds maximum allowed size".into());
    }
    let bytes = hex::decode(trimmed).map_err(|e| format!("stark proof hex: {e}"))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("stark proof decode: {e}"))
}

/// High-level helper matching `prove_withdraw_attest` signature for PQ STARK mode.
/// Returns `(proof_hex, public_hex, statement_digest_hex)`.
pub fn prove_withdraw_stark_hex(
    stmt: &StarkWithdrawStatement,
    pq_leaves_hex: &[String],
) -> Result<(String, Vec<String>, String), String> {
    let (proof, digest) = prove_withdraw_stark(stmt, pq_leaves_hex)?;
    let proof_hex = encode_stark_proof_hex(&proof)?;
    let digest_hex = hex::encode(digest);
    let publics = vec![
        hex::encode(stmt.claim_root),
        hex::encode(stmt.checkpoint_header_hash),
        hex::encode(stmt.pegout_txid),
        stmt.amount.to_string(),
        stmt.checkpoint_height.to_string(),
    ];
    Ok((proof_hex, publics, digest_hex))
}

/// High-level verifier taking hex proof + hex digest.
pub fn verify_withdraw_stark_hex(
    stmt: &StarkWithdrawStatement,
    proof_hex: &str,
    statement_digest_hex: &str,
) -> Result<(), String> {
    let proof = decode_stark_proof_hex(proof_hex)?;
    let raw_digest =
        hex::decode(statement_digest_hex.trim()).map_err(|e| format!("stark digest hex: {e}"))?;
    if raw_digest.len() != 32 {
        return Err("pq stark: statement digest must be 32 bytes".into());
    }
    let mut expected_digest = [0u8; 32];
    expected_digest.copy_from_slice(&raw_digest);
    verify_withdraw_stark(stmt, &proof, &expected_digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq_claim_tree::{sha256_claim_leaf_hex, sha256_claim_root_hex};

    fn sample_fixture() -> (StarkWithdrawStatement, Vec<String>) {
        let dest = [0x42u8; 20];
        let leaves = vec![
            sha256_claim_leaf_hex("note-0", &[0x10; 20], 25_000),
            sha256_claim_leaf_hex("note-1", &dest, 100_000),
            sha256_claim_leaf_hex("note-2", &[0x99; 20], 500_000),
        ];
        let root_hex = sha256_claim_root_hex(&leaves).unwrap();
        let mut claim_root = [0u8; 32];
        claim_root.copy_from_slice(&hex::decode(root_hex).unwrap());
        let stmt = StarkWithdrawStatement {
            note_id: "note-1".into(),
            dest_h160: dest,
            amount: 100_000,
            checkpoint_height: 128,
            checkpoint_header_hash: [0xaa; 32],
            pegout_txid: [0xbb; 32],
            claim_root,
            operator: "op1".into(),
        };
        (stmt, leaves)
    }

    #[test]
    fn goldilocks_root_of_unity_is_exact() {
        let w = F(ROOT_2_32);
        assert_eq!(w.pow(1u64 << 32), F::one());
        assert_eq!(w.pow(1u64 << 31), F::one().neg());
        // NTT roundtrip
        let mut v: Vec<F> = (0..TRACE_LEN).map(|i| F::new((i as u64) * 1337 + 7)).collect();
        let orig = v.clone();
        ntt_in_place(&mut v, false);
        ntt_in_place(&mut v, true);
        assert_eq!(v, orig);
    }

    #[test]
    fn valid_stark_proof_verifies() {
        let (stmt, leaves) = sample_fixture();
        let (proof_hex, publics, digest_hex) = prove_withdraw_stark_hex(&stmt, &leaves).unwrap();
        assert_eq!(publics.len(), 5);
        verify_withdraw_stark_hex(&stmt, &proof_hex, &digest_hex).unwrap();
    }

    #[test]
    fn cheat_wrong_amount_rejected() {
        let (mut stmt, leaves) = sample_fixture();
        let (proof_hex, _, digest_hex) = prove_withdraw_stark_hex(&stmt, &leaves).unwrap();
        stmt.amount += 1;
        assert!(verify_withdraw_stark_hex(&stmt, &proof_hex, &digest_hex).is_err());
    }

    #[test]
    fn cheat_wrong_dest_rejected() {
        let (mut stmt, leaves) = sample_fixture();
        let (proof_hex, _, digest_hex) = prove_withdraw_stark_hex(&stmt, &leaves).unwrap();
        stmt.dest_h160[0] ^= 0xff;
        assert!(verify_withdraw_stark_hex(&stmt, &proof_hex, &digest_hex).is_err());
    }

    #[test]
    fn cheat_wrong_claim_root_rejected() {
        let (mut stmt, leaves) = sample_fixture();
        let (proof_hex, _, digest_hex) = prove_withdraw_stark_hex(&stmt, &leaves).unwrap();
        stmt.claim_root[0] ^= 1;
        assert!(verify_withdraw_stark_hex(&stmt, &proof_hex, &digest_hex).is_err());
    }

    #[test]
    fn cheat_wrong_checkpoint_rejected() {
        let (mut stmt, leaves) = sample_fixture();
        let (proof_hex, _, digest_hex) = prove_withdraw_stark_hex(&stmt, &leaves).unwrap();
        stmt.checkpoint_height += 64;
        assert!(verify_withdraw_stark_hex(&stmt, &proof_hex, &digest_hex).is_err());
    }

    #[test]
    fn cheat_wrong_pegout_txid_rejected() {
        let (mut stmt, leaves) = sample_fixture();
        let (proof_hex, _, digest_hex) = prove_withdraw_stark_hex(&stmt, &leaves).unwrap();
        stmt.pegout_txid[31] ^= 1;
        assert!(verify_withdraw_stark_hex(&stmt, &proof_hex, &digest_hex).is_err());
    }

    #[test]
    fn cheat_wrong_operator_rejected() {
        let (mut stmt, leaves) = sample_fixture();
        let (proof_hex, _, digest_hex) = prove_withdraw_stark_hex(&stmt, &leaves).unwrap();
        stmt.operator = "evil-op".into();
        assert!(verify_withdraw_stark_hex(&stmt, &proof_hex, &digest_hex).is_err());
    }

    #[test]
    fn cheat_tampered_ood_eval_rejected() {
        let (stmt, leaves) = sample_fixture();
        let (mut proof, digest) = prove_withdraw_stark(&stmt, &leaves).unwrap();
        proof.ood_comp = proof.ood_comp.add(F::one());
        assert!(verify_withdraw_stark(&stmt, &proof, &digest).is_err());
    }

    #[test]
    fn cheat_tampered_fri_query_rejected() {
        let (stmt, leaves) = sample_fixture();
        let (mut proof, digest) = prove_withdraw_stark(&stmt, &leaves).unwrap();
        proof.queries[0].fri_openings[0].val = proof.queries[0].fri_openings[0].val.add(F::one());
        assert!(verify_withdraw_stark(&stmt, &proof, &digest).is_err());
    }

    #[test]
    fn cheat_tampered_trace_row_rejected() {
        let (stmt, leaves) = sample_fixture();
        let (mut proof, digest) = prove_withdraw_stark(&stmt, &leaves).unwrap();
        proof.queries[0].trace_row[0] = proof.queries[0].trace_row[0].add(F::one());
        assert!(verify_withdraw_stark(&stmt, &proof, &digest).is_err());
    }

    #[test]
    fn cheat_forged_final_state_rejected() {
        let (stmt, leaves) = sample_fixture();
        let (mut proof, digest) = prove_withdraw_stark(&stmt, &leaves).unwrap();
        proof.final_state[0] = proof.final_state[0].add(F::one());
        assert!(verify_withdraw_stark(&stmt, &proof, &digest).is_err());
    }

    #[test]
    fn cheat_swapped_claim_leaf_rejected() {
        let (stmt, leaves) = sample_fixture();
        let (mut proof, digest) = prove_withdraw_stark(&stmt, &leaves).unwrap();
        proof.claim_leaf[0] ^= 1;
        assert!(verify_withdraw_stark(&stmt, &proof, &digest).is_err());
    }

    #[test]
    fn cheat_forged_digest_rejected() {
        let (stmt, leaves) = sample_fixture();
        let (proof, mut digest) = prove_withdraw_stark(&stmt, &leaves).unwrap();
        digest[0] ^= 1;
        assert!(verify_withdraw_stark(&stmt, &proof, &digest).is_err());
    }

    #[test]
    fn rejects_non_canonical_field_elements_without_panicking() {
        let (stmt, leaves) = sample_fixture();
        let (mut proof, digest) = prove_withdraw_stark(&stmt, &leaves).unwrap();
        proof.ood_comp = F(GOLDILOCKS_P);
        assert!(verify_withdraw_stark(&stmt, &proof, &digest).is_err());

        let (mut proof2, _) = prove_withdraw_stark(&stmt, &leaves).unwrap();
        proof2.queries[0].comp_val = F(u64::MAX);
        assert!(verify_withdraw_stark(&stmt, &proof2, &digest).is_err());
    }

    #[test]
    fn rejects_bad_pow_truncated_merkle_non_constant_final_and_zero_pegout() {
        let (mut stmt, leaves) = sample_fixture();
        let (proof, digest) = prove_withdraw_stark(&stmt, &leaves).unwrap();

        // Bad PoW nonce
        let mut bad_pow = proof.clone();
        bad_pow.pow_nonce = bad_pow.pow_nonce.wrapping_add(1);
        // Only assert if the incremented nonce doesn't accidentally satisfy POW_BITS
        let res = verify_withdraw_stark(&stmt, &bad_pow, &digest);
        assert!(res.is_err());

        // Truncated trace Merkle path
        let mut bad_path = proof.clone();
        bad_path.queries[0].trace_path.pop();
        assert!(verify_withdraw_stark(&stmt, &bad_path, &digest).is_err());

        // Non-constant FRI final layer
        let mut bad_final = proof.clone();
        bad_final.fri_final_evals[1] = bad_final.fri_final_evals[0].add(F::one());
        assert!(verify_withdraw_stark(&stmt, &bad_final, &digest).is_err());

        // Oversized proof hex rejected before JSON decode
        let huge = "00".repeat(MAX_STARK_PROOF_HEX_LEN / 2 + 16);
        assert!(decode_stark_proof_hex(&huge).is_err());

        // Positive amount with zero pegout_txid rejected
        stmt.pegout_txid = [0u8; 32];
        assert!(prove_withdraw_stark(&stmt, &leaves).is_err());
    }
}
