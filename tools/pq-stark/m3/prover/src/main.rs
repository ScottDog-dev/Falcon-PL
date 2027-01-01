//! Falcon PQ STARK, M3 slice 2: Falcon-512 ring equation + range + norm, end to end.
//! Two AIRs over the same statement (per signature: s1 + s2*h - c = q*k + (x^512+1)*m at a random r,
//! s1/s2/k ranged, ||(s1,s2)||^2 <= L2BOUND):
//!   BitAir    - slice 1: range checks by bit columns (83 main + 5 aux per signature)
//!   LookupAir - range checks by a logUp lookup into a shared 9-bit table (0..511), inverse columns paired
//! Generic 2-phase (RAP) STARK prover + Rust verifier: main commit -> challenges (r, beta) -> aux commit ->
//! composition (split H0 + x^T H1) -> OOD at z, gz -> DEEP -> FRI (fold 8) -> PoW -> queries (single Merkle paths).
//! Also: poseidon.rs (Starknet Poseidon + AIR; FPL_HASH=poseidon switches Merkle/transcript to it), keccak.rs (Keccak-f piece for SHAKE256 hash-to-point). Local test only.
include!("field_inc.rs");
mod falcon;
mod keccak;
mod poseidon;
mod wire;
mod edge_tests;
const QI: i64 = 12289; const NN: usize = 512; const L2: i64 = 34_034_726;
fn fi(x: i64) -> F { if x >= 0 { fe(x as u64) } else { F::default().sub(fe(x.unsigned_abs())) } }
/// challenge k from transcript state h. Poseidon mode: the canonical hash2(h, k) output itself (no top-bit mask), so the
/// outer circuit can bind it with a plain fork block; Keccak mode unchanged.
fn fh(h: &H32, k: u64) -> F { if unsafe { POSEIDON } { poseidon::h2f(&kc(&[h, &u256(k)])) } else { from_hash(&kc(&[h, &u256(k)])) } }
/// DEEP weights. Poseidon mode: powers of one challenge, gam[k] = g^(k+1), g = fh(h, 1000); Keccak mode: independent.
fn gams(h: &H32, n: usize) -> Vec<F> { if unsafe { POSEIDON } { let g = fh(h, 1000); let nc = (n - 2) / 2; let mut v = vec![F::default(); n];
    // M4 slice 10 (C1): reversed gamma powers, so each leaf segment is a Horner pass in G^2: gam[2c] = g^(2(nc+1-c)+1),
    // gam[2c+1] = g*gam[2c], comp gam[2nc] = g^3, gam[2nc+1] = g (all exponents distinct)
    let g2 = g.mul(g); let mut x = g; v[2 * nc + 1] = x; x = x.mul(g2); v[2 * nc] = x; for c in (0..nc).rev() { x = x.mul(g2); v[2 * c] = x; v[2 * c + 1] = x.mul(g); } v }
    else { (0..n).map(|k| fh(h, 1000 + k as u64)).collect() } }
#[derive(Clone)] struct Sig { h: Vec<i64>, c: Vec<i64>, s1: Vec<i64>, s2: Vec<i64>, bound: i64 }
fn ring_kmn(sg: &Sig) -> (Vec<i64>, Vec<i64>, Vec<i64>) { // k, m, running norm
    let mut prod = vec![0i64; 2 * NN]; for i in 0..NN { for j in 0..NN { prod[i + j] += sg.s2[i] * sg.h[j]; } }
    let mut k = vec![0; NN]; let mut m = vec![0; NN]; let mut n = vec![0; NN]; let mut acc = 0i64;
    for i in 0..NN { k[i] = (sg.s1[i] + prod[i] - prod[i + NN] - sg.c[i]).div_euclid(QI); m[i] = prod[i + NN]; acc += sg.s1[i] * sg.s1[i] + sg.s2[i] * sg.s2[i]; n[i] = acc; }
    (k, m, n)
}
fn pubs(sigs: &[Sig], r: F) -> Vec<F> { let rn1 = r.pow_u(NN as u64).add(one()); let mut d = vec![];
    for sg in sigs { let hf: Vec<F> = sg.h.iter().map(|&x| fi(x)).collect(); let cf: Vec<F> = sg.c.iter().map(|&x| fi(x)).collect(); d.push(horner(&hf, r)); d.push(horner(&cf, r)); d.push(fi(sg.bound)); } d.push(rn1); d }
fn pub_bytes(sigs: &[Sig]) -> Vec<u8> { let mut b = vec![]; for sg in sigs { for v in sg.h.iter().chain(&sg.c) { b.extend_from_slice(&(*v as u16).to_be_bytes()); } b.extend_from_slice(&sg.bound.to_be_bytes()); } b }
type G = [Vec<F>; 4]; // all rows, transitions (0..T-2), first row, last row
trait Air: Sync {
    fn name(&self) -> &'static str; fn mw(&self) -> usize; fn aw(&self) -> usize; fn sigs(&self) -> &[Sig];
    fn main(&self) -> Vec<Vec<F>>; fn aux(&self, m: &[Vec<F>], ch: &[F; 2]) -> Vec<Vec<F>>;
    fn eval(&self, m: &[F], mn: &[F], a: &[F], an: &[F], ch: &[F; 2], d: &[F], g: &mut G);
}
fn bits(v: &[F], off: usize, n: usize, base: u64) -> F { let mut s = F::default(); let mut p = one(); let b = fe(base); for i in 0..n { s = s.add(v[off + i].mul(p)); p = p.mul(b); } s }
// ---------------- BitAir (slice 1 layout) ----------------
const SB: usize = 14; const SOFF: i64 = 1 << 13; const KB: usize = 24; const KOFF: i64 = 1 << 23; const LB: usize = 26;
const B_B1: usize = 5; const B_B2: usize = B_B1 + SB; const B_BK: usize = B_B2 + SB; const B_BL: usize = B_BK + KB; const BMW: usize = B_BL + LB;
struct BitAir { s: Vec<Sig> }
impl Air for BitAir {
    fn name(&self) -> &'static str { "bits" } fn mw(&self) -> usize { BMW * self.s.len() } fn aw(&self) -> usize { 5 * self.s.len() } fn sigs(&self) -> &[Sig] { &self.s }
    fn main(&self) -> Vec<Vec<F>> { let mut out = vec![]; for sg in &self.s { let (k, m, n) = ring_kmn(sg); let mut c = vec![vec![F::default(); NN]; BMW];
        let sl = (sg.bound - n[NN - 1]) as u64;
        for i in 0..NN { c[0][i] = fi(sg.s1[i]); c[1][i] = fi(sg.s2[i]); c[2][i] = fi(k[i]); c[3][i] = fi(m[i]); c[4][i] = fi(n[i]);
            let (u1, u2, uk) = ((sg.s1[i] + SOFF) as u64, (sg.s2[i] + SOFF) as u64, (k[i] + KOFF) as u64);
            for b in 0..SB { c[B_B1 + b][i] = fe((u1 >> b) & 1); c[B_B2 + b][i] = fe((u2 >> b) & 1); } for b in 0..KB { c[B_BK + b][i] = fe((uk >> b) & 1); }
            for b in 0..LB { c[B_BL + b][i] = fe((sl >> b) & 1); } }
        out.extend(c); } out }
    fn aux(&self, m: &[Vec<F>], ch: &[F; 2]) -> Vec<Vec<F>> { let mut out = vec![]; for s in 0..self.s.len() { let o = s * BMW;
        let mut a = vec![vec![F::default(); NN]; 5]; let mut pw = one(); let mut acc = [F::default(); 4];
        for i in 0..NN { if i > 0 { pw = pw.mul(ch[0]); } a[0][i] = pw; for t in 0..4 { acc[t] = acc[t].add(pw.mul(m[o + t][i])); a[1 + t][i] = acc[t]; } } out.extend(a); } out }
    fn eval(&self, mm: &[F], mmn: &[F], aa: &[F], aan: &[F], ch: &[F; 2], d: &[F], g: &mut G) {
        for x in g.iter_mut() { x.clear(); } let r = ch[0]; let rn1 = d[d.len() - 1];
        for s in 0..self.s.len() { let (m, mn, a, an) = (&mm[s * BMW..], &mmn[s * BMW..], &aa[s * 5..], &aan[s * 5..]); let (hr, cr, bd) = (d[3 * s], d[3 * s + 1], d[3 * s + 2]);
            for b in 0..(SB * 2 + KB + LB) { let v = m[B_B1 + b]; g[0].push(v.mul(v).sub(v)); }
            g[0].push(m[0].add(fi(SOFF)).sub(bits(m, B_B1, SB, 2))); g[0].push(m[1].add(fi(SOFF)).sub(bits(m, B_B2, SB, 2))); g[0].push(m[2].add(fi(KOFF)).sub(bits(m, B_BK, KB, 2)));
            g[1].push(mn[4].sub(m[4]).sub(mn[0].mul(mn[0])).sub(mn[1].mul(mn[1]))); for b in 0..LB { g[1].push(mn[B_BL + b].sub(m[B_BL + b])); }
            g[1].push(an[0].sub(a[0].mul(r))); for t in 0..4 { g[1].push(an[1 + t].sub(a[1 + t]).sub(an[0].mul(mn[t]))); }
            g[2].push(m[4].sub(m[0].mul(m[0])).sub(m[1].mul(m[1]))); g[2].push(a[0].sub(one())); for t in 0..4 { g[2].push(a[1 + t].sub(m[t])); }
            g[3].push(m[4].add(bits(m, B_BL, LB, 2)).sub(bd)); g[3].push(a[1].add(a[2].mul(hr)).sub(cr).sub(fe(QI as u64).mul(a[3])).sub(rn1.mul(a[4]))); }
    }
}
// ---------------- LookupAir (logUp, 9-bit limbs) ----------------
// main per sig: 0 m, 1 N, 2-3 s1+SOFF limbs, 4-5 s2+SOFF limbs, 6-8 k+KOFF limbs, 9-11 slack limbs (constant); shared: table T, mult
// aux: 0 pw (shared), per sig 4 Horner accumulators (A_s1, A_s2, A_k, A_m) + 5 paired-inverse columns; shared: invT, running sum S
const LMW: usize = 12; const LAW: usize = 9; const LBASE: u64 = 512;
const PAIRS: [(usize, usize); 5] = [(2, 3), (4, 5), (6, 7), (8, 9), (10, 11)];
struct LookupAir { s: Vec<Sig> }
fn limbs(v: u64, n: usize) -> Vec<u64> { (0..n).map(|i| (v >> (9 * i)) & 511).collect() }
impl LookupAir { fn ns(&self) -> usize { self.s.len() }
    fn vals(m: &[F]) -> [F; 4] { [bits(m, 2, 2, LBASE).sub(fi(SOFF)), bits(m, 4, 2, LBASE).sub(fi(SOFF)), bits(m, 6, 3, LBASE).sub(fi(KOFF)), m[0]] } }
impl Air for LookupAir {
    fn name(&self) -> &'static str { "logup" } fn mw(&self) -> usize { LMW * self.ns() + 2 } fn aw(&self) -> usize { 1 + LAW * self.ns() + 2 } fn sigs(&self) -> &[Sig] { &self.s }
    fn main(&self) -> Vec<Vec<F>> { let mut out = vec![]; let mut mult = vec![0u64; 512];
        for sg in &self.s { let (k, m, n) = ring_kmn(sg); let mut c = vec![vec![F::default(); NN]; LMW]; let sl = limbs(((sg.bound - n[NN - 1]) as u64) & ((1 << 27) - 1), 3);
            for i in 0..NN { c[0][i] = fi(m[i]); c[1][i] = fi(n[i]);
                let mut l = limbs((sg.s1[i] + SOFF) as u64 & ((1 << 18) - 1), 2); l.extend(limbs((sg.s2[i] + SOFF) as u64 & ((1 << 18) - 1), 2)); l.extend(limbs((k[i] + KOFF) as u64 & ((1 << 27) - 1), 3)); l.extend(sl.iter());
                for (t, v) in l.iter().enumerate() { c[2 + t][i] = fe(*v); mult[*v as usize] += 1; } }
            out.extend(c); }
        out.push((0..NN).map(|i| fe(i as u64)).collect()); out.push(mult.iter().map(|&x| fe(x)).collect()); out }
    fn aux(&self, m: &[Vec<F>], ch: &[F; 2]) -> Vec<Vec<F>> { let ns = self.ns(); let (r, be) = (ch[0], ch[1]); let aw = self.aw();
        let mut a = vec![vec![F::default(); NN]; aw]; let mut pw = one(); let mut acc = vec![F::default(); 4 * ns]; let mut sum = F::default();
        let mut den = Vec::with_capacity(NN * (10 * ns + 1)); for i in 0..NN { for s in 0..ns { for l in 2..12 { den.push(be.sub(m[s * LMW + l][i])); } } den.push(be.sub(m[LMW * ns][i])); }
        batch_inv_inplace(&mut den); let per = 10 * ns + 1;
        for i in 0..NN { if i > 0 { pw = pw.mul(r); } a[0][i] = pw; let row: Vec<F> = (0..LMW * ns).map(|c| m[c][i]).collect();
            let mut rs = F::default();
            for s in 0..ns { let v = Self::vals(&row[s * LMW..]); for t in 0..4 { acc[4 * s + t] = acc[4 * s + t].add(pw.mul(v[t])); a[1 + LAW * s + t][i] = acc[4 * s + t]; }
                for (p, (x, y)) in PAIRS.iter().enumerate() { let gv = den[i * per + s * 10 + x - 2].add(den[i * per + s * 10 + y - 2]); a[1 + LAW * s + 4 + p][i] = gv; rs = rs.add(gv); } }
            let it = den[i * per + per - 1]; a[aw - 2][i] = it; sum = sum.add(rs).sub(m[LMW * ns + 1][i].mul(it)); a[aw - 1][i] = sum; }
        a }
    fn eval(&self, m: &[F], mn: &[F], a: &[F], an: &[F], ch: &[F; 2], d: &[F], g: &mut G) {
        for x in g.iter_mut() { x.clear(); } let (r, be) = (ch[0], ch[1]); let rn1 = d[d.len() - 1]; let ns = self.ns(); let aw = self.aw(); let two = fe(2);
        let mut rs = F::default(); let mut rsn = F::default();
        for s in 0..ns { let (ms, msn) = (&m[s * LMW..(s + 1) * LMW], &mn[s * LMW..(s + 1) * LMW]); let (as_, asn) = (&a[1 + LAW * s..], &an[1 + LAW * s..]);
            let (v, vn) = (Self::vals(ms), Self::vals(msn)); let (hr, cr, bd) = (d[3 * s], d[3 * s + 1], d[3 * s + 2]);
            for (p, (x, y)) in PAIRS.iter().enumerate() { let gv = as_[4 + p]; let (u, w) = (be.sub(ms[*x]), be.sub(ms[*y]));
                g[0].push(gv.mul(u).mul(w).sub(u.add(w))); rs = rs.add(gv); rsn = rsn.add(asn[4 + p]); }
            g[1].push(msn[1].sub(ms[1]).sub(vn[0].mul(vn[0])).sub(vn[1].mul(vn[1]))); for l in 9..12 { g[1].push(msn[l].sub(ms[l])); }
            for t in 0..4 { g[1].push(asn[t].sub(as_[t]).sub(an[0].mul(vn[t]))); }
            g[2].push(ms[1].sub(v[0].mul(v[0])).sub(v[1].mul(v[1]))); for t in 0..4 { g[2].push(as_[t].sub(v[t])); }
            g[3].push(ms[1].add(bits(ms, 9, 3, LBASE)).sub(bd)); g[3].push(as_[0].add(as_[1].mul(hr)).sub(cr).sub(fe(QI as u64).mul(as_[2])).sub(rn1.mul(as_[3]))); }
        let (tc, mc) = (LMW * ns, LMW * ns + 1); let (it, itn, sm, smn) = (a[aw - 2], an[aw - 2], a[aw - 1], an[aw - 1]);
        g[0].push(it.mul(be.sub(m[tc])).sub(one()));
        g[1].push(an[0].sub(a[0].mul(r))); g[1].push(mn[tc].sub(m[tc]).sub(one())); g[1].push(smn.sub(sm).sub(rsn).add(mn[mc].mul(itn)));
        g[2].push(a[0].sub(one())); g[2].push(m[tc]); g[2].push(sm.sub(rs).add(m[mc].mul(it)));
        g[3].push(sm); let _ = two;
    }
}
// ---------------- round 5 EXPERIMENTAL: AggAir (FPL_AGG=1) ----------------
// Same main trace as LookupAir. The per-signature ring identities s1 + s2*h - c - q*k - (r^512+1)*m = 0 (at the challenge r) are
// checked as ONE random linear combination with rho = beta: per signature only the A_s2 accumulator stays (it is multiplied by
// h_s(r)); s1, k and m of all signatures share one accumulator A_lin = sum_rows pw * sum_s beta^s (s1 - q k - rn1 m).
// aux: 0 pw, per sig [A_s2, 5 paired inverses], then A_lin, invT, running sum S  =>  aw = 1 + 6 ns + 3.
// Soundness: the E_s(r) are fixed by the main commitment before (r, beta) are drawn, so sum beta^s E_s = 0 with some E_s != 0
// has probability <= (ns - 1)/p (< 2^-247), on top of the unchanged FRI/query error.
const AAW: usize = 6;
struct AggAir { s: Vec<Sig> }
impl AggAir { fn ns(&self) -> usize { self.s.len() }
    fn lin(v: &[F], ns: usize, be: F, rn1: F) -> F { let mut acc = F::default(); let mut p = one(); let q = fe(QI as u64);
        for s in 0..ns { let x = LookupAir::vals(&v[s * LMW..]); acc = acc.add(p.mul(x[0].sub(q.mul(x[2])).sub(rn1.mul(x[3])))); p = p.mul(be); } acc } }
impl Air for AggAir {
    fn name(&self) -> &'static str { "logup" } fn mw(&self) -> usize { LMW * self.ns() + 2 } fn aw(&self) -> usize { 1 + AAW * self.ns() + 3 } fn sigs(&self) -> &[Sig] { &self.s }
    fn main(&self) -> Vec<Vec<F>> { LookupAir { s: self.s.clone() }.main() }
    fn aux(&self, m: &[Vec<F>], ch: &[F; 2]) -> Vec<Vec<F>> { let ns = self.ns(); let (r, be) = (ch[0], ch[1]); let aw = self.aw(); let rn1 = r.pow_u(NN as u64).add(one());
        let mut a = vec![vec![F::default(); NN]; aw]; let mut pw = one(); let mut acc = vec![F::default(); ns]; let mut al = F::default(); let mut sum = F::default();
        let mut den = Vec::with_capacity(NN * (10 * ns + 1)); for i in 0..NN { for s in 0..ns { for l in 2..12 { den.push(be.sub(m[s * LMW + l][i])); } } den.push(be.sub(m[LMW * ns][i])); }
        batch_inv_inplace(&mut den); let per = 10 * ns + 1;
        for i in 0..NN { if i > 0 { pw = pw.mul(r); } a[0][i] = pw; let row: Vec<F> = (0..LMW * ns).map(|c| m[c][i]).collect();
            let mut rs = F::default();
            for s in 0..ns { let v = LookupAir::vals(&row[s * LMW..]); acc[s] = acc[s].add(pw.mul(v[1])); a[1 + AAW * s][i] = acc[s];
                for (p, (x, y)) in PAIRS.iter().enumerate() { let gv = den[i * per + s * 10 + x - 2].add(den[i * per + s * 10 + y - 2]); a[1 + AAW * s + 1 + p][i] = gv; rs = rs.add(gv); } }
            al = al.add(pw.mul(Self::lin(&row, ns, be, rn1))); a[aw - 3][i] = al;
            let it = den[i * per + per - 1]; a[aw - 2][i] = it; sum = sum.add(rs).sub(m[LMW * ns + 1][i].mul(it)); a[aw - 1][i] = sum; }
        a }
    fn eval(&self, m: &[F], mn: &[F], a: &[F], an: &[F], ch: &[F; 2], d: &[F], g: &mut G) {
        for x in g.iter_mut() { x.clear(); } let (r, be) = (ch[0], ch[1]); let rn1 = d[d.len() - 1]; let ns = self.ns(); let aw = self.aw();
        let mut rs = F::default(); let mut rsn = F::default(); let mut ring = F::default(); let mut bp = one();
        for s in 0..ns { let (ms, msn) = (&m[s * LMW..(s + 1) * LMW], &mn[s * LMW..(s + 1) * LMW]); let (as_, asn) = (&a[1 + AAW * s..], &an[1 + AAW * s..]);
            let (v, vn) = (LookupAir::vals(ms), LookupAir::vals(msn)); let (hr, cr, bd) = (d[3 * s], d[3 * s + 1], d[3 * s + 2]);
            for (p, (x, y)) in PAIRS.iter().enumerate() { let gv = as_[1 + p]; let (u, w) = (be.sub(ms[*x]), be.sub(ms[*y]));
                g[0].push(gv.mul(u).mul(w).sub(u.add(w))); rs = rs.add(gv); rsn = rsn.add(asn[1 + p]); }
            g[1].push(msn[1].sub(ms[1]).sub(vn[0].mul(vn[0])).sub(vn[1].mul(vn[1]))); for l in 9..12 { g[1].push(msn[l].sub(ms[l])); }
            g[1].push(asn[0].sub(as_[0]).sub(an[0].mul(vn[1])));
            g[2].push(ms[1].sub(v[0].mul(v[0])).sub(v[1].mul(v[1]))); g[2].push(as_[0].sub(v[1]));
            g[3].push(ms[1].add(bits(ms, 9, 3, LBASE)).sub(bd));
            ring = ring.add(bp.mul(as_[0].mul(hr).sub(cr))); bp = bp.mul(be); }
        let (tc, mc) = (LMW * ns, LMW * ns + 1); let (it, itn, sm, smn) = (a[aw - 2], an[aw - 2], a[aw - 1], an[aw - 1]); let (al, aln) = (a[aw - 3], an[aw - 3]);
        g[0].push(it.mul(be.sub(m[tc])).sub(one()));
        g[1].push(an[0].sub(a[0].mul(r))); g[1].push(mn[tc].sub(m[tc]).sub(one())); g[1].push(smn.sub(sm).sub(rsn).add(mn[mc].mul(itn)));
        g[1].push(aln.sub(al).sub(an[0].mul(Self::lin(mn, ns, be, rn1))));
        g[2].push(a[0].sub(one())); g[2].push(m[tc]); g[2].push(sm.sub(rs).add(m[mc].mul(it))); g[2].push(al.sub(Self::lin(m, ns, be, rn1)));
        g[3].push(sm); g[3].push(al.add(ring));
    }
}
// ---------------- round 5 EXPERIMENTAL: PadAir (FPL_PAD_COLS=n) ----------------
// Sizing stand-in for HashToPoint inside the inner proof: n extra constant main columns (constraint next = cur). It does NOT implement
// Keccak; it only reproduces the trace width a one-round-per-row Keccak-f[1600] AIR needs (~2,633 columns), to find the memory wall.
struct PadAir { inner: LookupAir, pad: usize }
impl Air for PadAir {
    fn name(&self) -> &'static str { "logup" } fn mw(&self) -> usize { self.inner.mw() + self.pad } fn aw(&self) -> usize { self.inner.aw() } fn sigs(&self) -> &[Sig] { &self.inner.s }
    fn main(&self) -> Vec<Vec<F>> { let mut m = self.inner.main(); for c in 0..self.pad { m.push(vec![fe(c as u64 + 1); NN]); } m }
    fn aux(&self, m: &[Vec<F>], ch: &[F; 2]) -> Vec<Vec<F>> { self.inner.aux(m, ch) }
    fn eval(&self, m: &[F], mn: &[F], a: &[F], an: &[F], ch: &[F; 2], d: &[F], g: &mut G) {
        self.inner.eval(m, mn, a, an, ch, d, g); let o = self.inner.mw(); for c in 0..self.pad { g[1].push(mn[o + c].sub(m[o + c])); } }
}
// ---------------- generic STARK ----------------
struct QOpen { j: usize, mv: Vec<F>, mp: Vec<H32>, av: Vec<F>, ap: Vec<H32>, cv: Vec<F>, cp: Vec<H32>, fri: Vec<(Vec<F>, Vec<H32>)> }
struct Proof { lb: u32, nq: usize, pow: u32, roots: [H32; 3], oz: Vec<F>, ogz: Vec<F>, hz: [F; 2], fri_roots: Vec<H32>, fin: Vec<F>, nonce: u64, q: Vec<QOpen> }
impl Proof { fn bytes(&self) -> usize { let mut n = 32 * (3 + self.oz.len() + self.ogz.len() + 2 + self.fri_roots.len() + self.fin.len()) + 8;
    for q in &self.q { n += 32 * (q.mv.len() + q.mp.len() + q.av.len() + q.ap.len() + q.cv.len() + q.cp.len()); for (v, p) in &q.fri { n += 32 * (v.len() + p.len()); } } n } }
fn path(t: &Tree, mut j: usize) -> Vec<H32> { let mut o = vec![]; for d in 0..t.levels.len() - 1 { o.push(t.levels[d][j ^ 1]); j >>= 1; } o }
fn vpath(root: &H32, vals: &[F], mut j: usize, p: &[H32]) -> bool { let mut b = vec![]; for v in vals { b.extend_from_slice(&v.be()); } let mut h = kc(&[&b]);
    for s in p { h = if j & 1 == 0 { kc(&[&h, s]) } else { kc(&[s, &h]) }; j >>= 1; } &h == root }
fn comp_at(air: &dyn Air, x: F, gl: F, m: &[F], mn: &[F], a: &[F], an: &[F], ch: &[F; 2], d: &[F], alpha: F) -> F {
    let mut g: G = Default::default(); air.eval(m, mn, a, an, ch, d, &mut g); let zt = x.pow_u(NN as u64).sub(one()); let zi = zt.inv();
    let den = [zi, x.sub(gl).mul(zi), x.sub(one()).inv(), x.sub(gl).inv()]; let mut acc = F::default(); let mut ap = one();
    for q in 0..4 { let mut s = F::default(); for v in &g[q] { s = s.add(v.mul(ap)); ap = ap.mul(alpha); } acc = acc.add(s.mul(den[q])); } acc }
struct Dom { wt: F, wn: F, s: F, n: usize, c0: usize, gl: F }
fn dom(lb: u32) -> Dom { let n = NN << lb; Dom { wt: root_of_unity(9), wn: root_of_unity(9 + lb), s: fe(3), n, c0: n / FOLD, gl: root_of_unity(9).inv() } }
/// M4 slice 13 (D1b): Poseidon mode seeds the transcript with KECCAK256(preimage) masked to 251 bits (canonical, < P), so the
/// on-chain verifier can recompute it from the staged signature bytes; Keccak mode unchanged.
fn h0(air: &dyn Air, lb: u32, nq: usize, pow: u32) -> H32 { let parts: [&[u8]; 6] = [b"fpl-m3-ring", air.name().as_bytes(), &u256(lb as u64), &u256(nq as u64), &u256(pow as u64), &pub_bytes(air.sigs())];
    if unsafe { POSEIDON } { let mut k = kc_k(&parts); k[0] &= 0x07; k } else { kc(&parts) } }
fn nfolds() -> usize { let mut nf = 0usize; while (NN >> (LOG_FOLD as usize * (nf + 1))) >= MIN_FINAL { nf += 1; } nf }
fn z8() -> ([F; 8], [F; 8], F) { let zeta = root_of_unity(3); let zi = zeta.inv(); let mut a = [one(); 8]; let mut b = [one(); 8]; for k in 1..8 { a[k] = a[k - 1].mul(zi); b[k] = b[k - 1].mul(zeta); } (a, b, fe(8).inv()) }
fn qidx(h: &H32, k: usize, c0: usize) -> usize { (u64::from_be_bytes(kc(&[h, &u256(k as u64)])[24..].try_into().unwrap()) as usize) & (c0 - 1) }
/// transcript absorb of field elements. Poseidon mode: a hash2 chain h <- hash2(h, v) (one permutation per element, so the
/// outer circuit can replay it with the same block type as a Merkle step); Keccak mode unchanged.
fn tabs(h: &H32, v: &[F]) -> H32 { if unsafe { POSEIDON } { let mut x = poseidon::h2f(h); for e in v { x = poseidon::hash2(x, *e); } x.be() }
    else { let mut b = h.to_vec(); for e in v { b.extend_from_slice(&e.be()); } kc(&[&b]) } }
/// nonce encoding: Poseidon mode hashes the nonce as a field element (u256), Keccak mode as 8 raw bytes
fn nb(n: u64) -> Vec<u8> { if unsafe { POSEIDON } { u256(n).to_vec() } else { n.to_be_bytes().to_vec() } }
/// Block list for the outer circuit WITH the inner transcript (M4 slice 5). Header: "H D pow nq", "P R0 R1 R2 HF H0".
/// Block line: "op e sv a0 a1"; op 0 new 1 absorb 2 path-left 3 path-right 4 transcript 5 fork 6 pow-range 7 index-range;
/// e = root/HF binding index (9 = none); sv = per-block setup value (path weight 2^(tD+depth), fork k), "-" for range blocks.
fn dump2(air: &dyn Air, p: &Proof) -> String {
    let dm = dom(p.lb); let dd = dm.c0.trailing_zeros() as usize; let r: Vec<F> = p.roots.iter().map(poseidon::h2f).collect();
    let hh0 = h0(air, p.lb, p.nq, p.pow); let mut h = kc(&[&hh0, &p.roots[0]]); let hr0 = h; h = kc(&[&h, &p.roots[1]]); let hr1 = h; h = kc(&[&h, &p.roots[2]]);
    // M4 slice 12 (D1): inner logup challenges ch0 = fh(HR0,1), ch1 = fh(HR0,2) and composition alpha = fh(HR1,3), bound in the circuit by fork blocks
    let (c0v, c1v, alv) = (fh(&hr0, 1), fh(&hr0, 2), fh(&hr1, 3));
    let hr2 = h; let zc = fh(&h, 4);
    let ov: Vec<F> = p.oz.iter().chain(&p.hz).chain(&p.ogz).cloned().collect(); h = tabs(&h, &ov);
    let hood = h; let gc = fh(&h, 1000); let b0c = fh(&h, 5);
    for rt in &p.fri_roots { h = kc(&[&h, rt]); } h = tabs(&h, &p.fin); h = kc(&[&h, &nb(p.nonce)]); let hf = poseidon::h2f(&h);
    let z = F::default(); let mut o = format!("H {} {} {} {} {} {} {}\nP {} {} {} {} {} {} {} {} {} {} {} {} {} {} {}\n", dd, p.pow, p.nq, air.mw() + (air.mw() & 1), air.aw() + (air.aw() & 1), air.aw(), air.mw(), r[0].hex(), r[1].hex(), r[2].hex(), hf.hex(), poseidon::h2f(&hh0).hex(),
        poseidon::h2f(&hr2).hex(), poseidon::h2f(&hood).hex(), zc.hex(), gc.hex(), b0c.hex(), poseidon::h2f(&hr0).hex(), poseidon::h2f(&hr1).hex(), c0v.hex(), c1v.hex(), alv.hex());
    // bindings "B block row col pubidx" / constants "C block row col value"; challenge forks are appended after the queries
    let nblk = 3 + ov.len() + p.fri_roots.len() + p.fin.len() + 2 + p.q.iter().map(|q| { let f = |v: usize| (v + 2) / 2; f(q.mv.len()) + f(q.av.len()) + f(q.cv.len()) + q.mp.len() + q.ap.len() + q.cp.len() + 3 }).sum::<usize>();
    // slice 7: inner final-polynomial coefficients (Horner order of horner(): fin[k] * x^k), one Horner block per query
    // slice 13 (D1b): staged signature bytes (the h0 preimage tail) and the expected public-signature terms pubs(sigs, ch0) + z^NN
    { let sb = pub_bytes(air.sigs()); o.push_str(&format!("S 0x{}\n", sb.iter().map(|b| format!("{:02x}", b)).collect::<String>()));
      let mut d = pubs(air.sigs(), c0v); d.push(zc.pow_u(NN as u64)); o.push_str(&format!("D {}\n", d.iter().map(|v| v.hex()).collect::<Vec<_>>().join(" "))); }
    o.push_str(&format!("I {}\n", p.fin.iter().map(|v| v.hex()).collect::<Vec<_>>().join(" ")));
    o.push_str(&format!("B 0 127 0 10\nB 1 127 0 11\nB 2 127 0 5\nB {} 127 0 6\n", 2 + ov.len()));
    for (i, (src, k, dst)) in [(5usize, 4u64, 7usize), (6, 1000, 8), (6, 5, 9), (10, 1, 12), (10, 2, 13), (11, 3, 14)].iter().enumerate() { let b = nblk + i;
        o.push_str(&format!("B {b} 0 0 {src}\nC {b} 0 1 {}\nC {b} 0 2 {}\nB {b} 127 0 {dst}\n", fe(*k).hex(), fe(2).hex())); }
    let mut bl = |op: usize, e: usize, sv: String, a0: F, a1: F| { o.push_str(&format!("{} {} {} {} {}\n", op, e, sv, a0.hex(), a1.hex())); };
    bl(4, 9, "0".into(), r[0], z); bl(4, 1, "0".into(), r[1], z); bl(4, 2, "0".into(), r[2], z);
    for v in &ov { bl(4, 9, "0".into(), *v, z); } for rt in &p.fri_roots { bl(4, 9, "0".into(), poseidon::h2f(rt), z); } for v in &p.fin { bl(4, 9, "0".into(), *v, z); }
    bl(4, 3, "0".into(), fe(p.nonce), z); bl(6, 9, "-".into(), z, z);
    for (k, q) in p.q.iter().enumerate() { for (t, vals, path) in [(0usize, &q.mv, &q.mp), (1, &q.av, &q.ap), (2, &q.cv, &q.cp)] {
            let mut v = vals.clone(); v.push(one()); if v.len() % 2 == 1 { v.push(F::default()); }
            for (bi, ch) in v.chunks(2).enumerate() { bl(if bi == 0 { 0 } else { 1 }, 9, "0".into(), ch[0], ch[1]); }
            for (d, sib) in path.iter().enumerate() { let w = fe(2).pow_u((t * dd + d) as u64); bl(if (q.j >> d) & 1 == 0 { 2 } else { 3 }, if d + 1 == path.len() { t } else { 9 }, w.hex(), poseidon::h2f(sib), z); } }
        bl(5, 9, fe(k as u64).hex(), fe(k as u64), z); bl(7, 9, "-".into(), z, z); bl(9, 9, "0".into(), z, z); }
    for k in [4u64, 1000, 5, 1, 2, 3] { bl(8, 9, "0".into(), fe(k), z); }
    o }
fn pfind<P: Fn(&u64) -> bool + Sync>(f: P) -> Option<u64> { let mut b = 0u64; loop { if let Some(x) = (b..b + 65536).into_par_iter().find_first(|x| f(x)) { return Some(x); } b += 65536; } }
/// slice 10/11: pad a tree to an even width with a LEADING zero column (each point's values start at an even position,
/// and the leading zero leaves the point's Horner sum in G^2 unchanged)
fn padc<'a>(mut v: Vec<&'a [F]>, z: &'a [F]) -> Vec<&'a [F]> { if v.len() % 2 == 1 { v.insert(0, z); } v }
fn prove(air: &dyn Air, lb: u32, nq: usize, pow: u32) -> (Proof, bool) {
    let dm = dom(lb); let (n, c0, s, wn, wt) = (dm.n, dm.c0, dm.s, dm.wn, dm.wt); let bl = 1usize << lb;
    let interp_lde = |cols: &Vec<Vec<F>>| -> (Vec<Vec<F>>, Vec<Vec<F>>) { let co: Vec<Vec<F>> = cols.par_iter().map(|c| coset_interp(c, one(), wt)).collect(); let l = co.par_iter().map(|c| coset_eval(c, s, wn, n)).collect(); (co, l) };
    let zcol = vec![F::default(); n]; // slice 10: leaf padding column (zero) when a tree width is odd
    let mut mc = air.main();
    // slice 14 test cheat: a main-trace cell that breaks the inner AIR (the commitments, DEEP and FRI stay consistent; only comp_at(z) fails)
    if std::env::var("FPL_CHEAT_AIR").is_ok() { mc[0][5] = mc[0][5].add(one()); }
    let (mco, mut ml) = interp_lde(&mc);
    // slice 11 test cheat: wrong committed leaf values (every even LDE position of main column 0 + 1), Merkle paths stay valid
    if std::env::var("FPL_CHEAT_LEAF").is_ok() { for i in (0..n).step_by(2) { ml[0][i] = ml[0][i].add(one()); } } let mt = commit(&padc(ml.iter().map(|c| &c[..]).collect::<Vec<_>>(), &zcol), c0);
    let mut h = kc(&[&h0(air, lb, nq, pow), &mt.root()]); let ch = [fh(&h, 1), fh(&h, 2)];
    let ac = air.aux(&mc, &ch); drop(mc); let (aco, al) = interp_lde(&ac); drop(ac); let at = commit(&padc(al.iter().map(|c| &c[..]).collect::<Vec<_>>(), &zcol), c0);
    h = kc(&[&h, &at.root()]); let alpha = fh(&h, 3); let d = pubs(air.sigs(), ch[0]); let (mw, aw) = (air.mw(), air.aw());
    let hv: Vec<F> = (0..n).into_par_iter().map(|i| { let j = (i + bl) % n; let x = s.mul(wn.pow_u(i as u64));
        let m: Vec<F> = (0..mw).map(|c| ml[c][i]).collect(); let mn: Vec<F> = (0..mw).map(|c| ml[c][j]).collect(); let a: Vec<F> = (0..aw).map(|c| al[c][i]).collect(); let an: Vec<F> = (0..aw).map(|c| al[c][j]).collect();
        comp_at(air, x, dm.gl, &m, &mn, &a, &an, &ch, &d, alpha) }).collect();
    let hc = coset_interp(&hv, s, wn); drop(hv); let deg_ok = hc[2 * NN..].iter().all(|v| *v == F::default());
    let h0c = hc[..NN].to_vec(); let h1c = hc[NN..2 * NN].to_vec(); drop(hc);
    let cl = vec![coset_eval(&h0c, s, wn, n), coset_eval(&h1c, s, wn, n)]; let ct = commit(&[&cl[0], &cl[1]], c0);
    h = kc(&[&h, &ct.root()]); let z = fh(&h, 4); let gz = wt.mul(z);
    let oz: Vec<F> = mco.iter().chain(&aco).map(|c| horner(c, z)).collect(); let ogz: Vec<F> = mco.iter().chain(&aco).map(|c| horner(c, gz)).collect();
    let hz = [horner(&h0c, z), horner(&h1c, z)];
    let ov: Vec<F> = oz.iter().chain(&hz).chain(&ogz).cloned().collect(); h = tabs(&h, &ov);
    let ncol = mw + aw; let gam: Vec<F> = gams(&h, 2 * ncol + 2);
    let dv: Vec<F> = (0..n).into_par_iter().map(|i| { let x = s.mul(wn.pow_u(i as u64)); let (iz, igz) = (x.sub(z).inv(), x.sub(gz).inv());
        let (mut az, mut agz) = (F::default(), F::default());
        for c in 0..ncol { let f = if c < mw { ml[c][i] } else { al[c - mw][i] }; az = az.add(gam[2 * c].mul(f.sub(oz[c]))); agz = agz.add(gam[2 * c + 1].mul(f.sub(ogz[c]))); }
        az = az.add(gam[2 * ncol].mul(cl[0][i].sub(hz[0]))).add(gam[2 * ncol + 1].mul(cl[1][i].sub(hz[1]))); az.mul(iz).add(agz.mul(igz)) }).collect();
    let (zinv8, _zf, inv8) = z8(); let beta0 = fh(&h, 5); let mut cur = fold_layer(&dv, s, wn, beta0, &zinv8, inv8); drop(dv);
    let nf = nfolds(); let (mut sc, mut wc) = (s.pow_u(8), wn.pow_u(8)); let mut trees = vec![]; let mut layers = vec![]; let mut fri_roots = vec![];
    for _ in 1..nf { let c = cur.len() / FOLD; let tr = commit(&[&cur], c); h = kc(&[&h, &tr.root()]); let beta = from_hash(&h); fri_roots.push(tr.root());
        let nx = fold_layer(&cur, sc, wc, beta, &zinv8, inv8); sc = sc.pow_u(8); wc = wc.pow_u(8); trees.push(tr); layers.push(std::mem::replace(&mut cur, nx)); }
    let dl = NN >> (LOG_FOLD as usize * nf); let fc = coset_interp(&cur, sc, wc); let fin = fc[..dl].to_vec();
    h = tabs(&h, &fin);
    let nonce: u64 = pfind(|nn: &u64| { let hp = kc(&[&h, &nb(*nn)]); pow == 0 || (u64::from_be_bytes(hp[..8].try_into().unwrap()) >> (64 - pow)) == 0 }).unwrap();
    h = kc(&[&h, &nb(nonce)]);
    let mr: Vec<&[F]> = padc(ml.iter().map(|c| &c[..]).collect(), &zcol); let ar: Vec<&[F]> = padc(al.iter().map(|c| &c[..]).collect(), &zcol);
    let q = (0..nq).map(|k| { let j = qidx(&h, k, c0); let mut fri = vec![]; let mut jj = j;
        for (i, l) in layers.iter().enumerate() { let c = l.len() / FOLD; let u = jj & (c - 1); fri.push((leaf_vals(&[l], c, u), path(&trees[i], u))); jj = u; }
        QOpen { j, mv: leaf_vals(&mr, c0, j), mp: path(&mt, j), av: leaf_vals(&ar, c0, j), ap: path(&at, j), cv: leaf_vals(&[&cl[0], &cl[1]], c0, j), cp: path(&ct, j), fri } }).collect();
    (Proof { lb, nq, pow, roots: [mt.root(), at.root(), ct.root()], oz, ogz, hz, fri_roots, fin, nonce, q }, deg_ok)
}
fn verify(air: &dyn Air, p: &Proof) -> Result<(), &'static str> {
    let dm = dom(p.lb); let (c0, s, wn, wt) = (dm.c0, dm.s, dm.wn, dm.wt); let (mw, aw) = (air.mw(), air.aw()); let ncol = mw + aw; let (mwp, awp) = (mw + (mw & 1), aw + (aw & 1));
    if p.oz.len() != ncol || p.ogz.len() != ncol || p.q.len() != p.nq { return Err("shape"); }
    let mut h = kc(&[&h0(air, p.lb, p.nq, p.pow), &p.roots[0]]); let ch = [fh(&h, 1), fh(&h, 2)]; h = kc(&[&h, &p.roots[1]]); let alpha = fh(&h, 3);
    h = kc(&[&h, &p.roots[2]]); let z = fh(&h, 4); let gz = wt.mul(z); let d = pubs(air.sigs(), ch[0]);
    let cz = comp_at(air, z, dm.gl, &p.oz[..mw], &p.ogz[..mw], &p.oz[mw..], &p.ogz[mw..], &ch, &d, alpha);
    if cz != p.hz[0].add(z.pow_u(NN as u64).mul(p.hz[1])) { return Err("ood"); }
    let ov: Vec<F> = p.oz.iter().chain(&p.hz).chain(&p.ogz).cloned().collect(); h = tabs(&h, &ov);
    let gam: Vec<F> = gams(&h, 2 * ncol + 2); let beta0 = fh(&h, 5);
    let nf = nfolds(); if p.fri_roots.len() != nf - 1 || p.fin.len() != NN >> (LOG_FOLD as usize * nf) { return Err("fri shape"); }
    let mut betas = vec![]; for r in &p.fri_roots { h = kc(&[&h, r]); betas.push(from_hash(&h)); }
    h = tabs(&h, &p.fin);
    h = kc(&[&h, &nb(p.nonce)]); let hp = h;
    if p.pow > 0 && (u64::from_be_bytes(hp[..8].try_into().unwrap()) >> (64 - p.pow)) != 0 { return Err("pow"); }
    let (zinv8, zf, inv8) = z8();
    for (k, q) in p.q.iter().enumerate() { let j = qidx(&h, k, c0);
        if q.mv.len() != 8 * mwp || q.av.len() != 8 * awp || q.cv.len() != 16 || q.fri.len() != nf - 1 { return Err("query shape"); }
        if (mw < mwp && (0..8).any(|t| q.mv[t * mwp] != F::default())) || (aw < awp && (0..8).any(|t| q.av[t * awp] != F::default())) { return Err("pad"); }
        if !vpath(&p.roots[0], &q.mv, j, &q.mp) { return Err("merkle main"); } if !vpath(&p.roots[1], &q.av, j, &q.ap) { return Err("merkle aux"); } if !vpath(&p.roots[2], &q.cv, j, &q.cp) { return Err("merkle comp"); }
        let y = s.mul(wn.pow_u(j as u64)); let mut v = [F::default(); 8];
        for t in 0..8 { let x = y.mul(zf[t]); let (iz, igz) = (x.sub(z).inv(), x.sub(gz).inv()); let (mut az, mut agz) = (F::default(), F::default());
            for c in 0..ncol { let f = if c < mw { q.mv[t * mwp + (mwp - mw) + c] } else { q.av[t * awp + (awp - aw) + c - mw] }; az = az.add(gam[2 * c].mul(f.sub(p.oz[c]))); agz = agz.add(gam[2 * c + 1].mul(f.sub(p.ogz[c]))); }
            az = az.add(gam[2 * ncol].mul(q.cv[2 * t].sub(p.hz[0]))).add(gam[2 * ncol + 1].mul(q.cv[2 * t + 1].sub(p.hz[1]))); v[t] = az.mul(iz).add(agz.mul(igz)); }
        let mut e = fold8(&v, beta0.mul(y.inv()), &zinv8, inv8); let (mut sc, mut wc) = (s.pow_u(8), wn.pow_u(8)); let mut jj = j; let mut size = c0;
        for (i, (vals, pth)) in q.fri.iter().enumerate() { let c = size / FOLD; let u = jj & (c - 1); let t = jj / c;
            if vals.len() != 8 || vals[t] != e || !vpath(&p.fri_roots[i], vals, u, pth) { return Err("fri layer"); }
            let yy = sc.mul(wc.pow_u(u as u64)); let mut v8 = [F::default(); 8]; v8.copy_from_slice(vals); e = fold8(&v8, betas[i].mul(yy.inv()), &zinv8, inv8);
            sc = sc.pow_u(8); wc = wc.pow_u(8); jj = u; size = c; }
        if horner(&p.fin, sc.mul(wc.pow_u(jj as u64))) != e { return Err("fri final"); } }
    Ok(())
}
fn check(air: &dyn Air) -> usize { let m = air.main(); let ch = [fh(&kc(&[b"t"]), 1), fh(&kc(&[b"t"]), 2)]; let a = air.aux(&m, &ch); let d = pubs(air.sigs(), ch[0]);
    let row = |c: &Vec<Vec<F>>, i: usize| -> Vec<F> { c.iter().map(|x| x[i]).collect() }; let mut g: G = Default::default(); let mut bad = 0; let z = F::default();
    for i in 0..NN { let j = (i + 1) % NN; air.eval(&row(&m, i), &row(&m, j), &row(&a, i), &row(&a, j), &ch, &d, &mut g);
        bad += g[0].iter().filter(|v| **v != z).count(); if i < NN - 1 { bad += g[1].iter().filter(|v| **v != z).count(); }
        if i == 0 { bad += g[2].iter().filter(|v| **v != z).count(); } if i == NN - 1 { bad += g[3].iter().filter(|v| **v != z).count(); } } bad }
fn jstr(s: &str, k: &str) -> String { let i = s.find(&format!("\"{k}\"")).unwrap() + k.len() + 2; let r = &s[i..]; let r = r.trim_start_matches(|c: char| c == ':' || c == ' ' || c == '"'); r.chars().take_while(|c| c.is_ascii_alphanumeric()).collect() }
fn hexd(s: &str) -> Vec<u8> { let s = s.trim_start_matches("0x"); (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect() }
fn load() -> (Vec<u8>, Vec<(Vec<u8>, Vec<u8>)>) { load_dir("/root/bridge-test/eth/real") }
fn load_dir(r: &str) -> (Vec<u8>, Vec<(Vec<u8>, Vec<u8>)>) { let rd = |p: String| std::fs::read_to_string(p).unwrap(); let h = rd(format!("{r}/header.json"));
    let mut msg = b"fpl-falcon-qc-v2".to_vec(); msg.extend_from_slice(&jstr(&h, "height").parse::<u64>().unwrap().to_be_bytes()); msg.extend(hexd(&jstr(&h, "parent"))); msg.extend(hexd(&jstr(&h, "hash")));
    msg.extend_from_slice(&(jstr(&h, "network").parse::<u32>().unwrap()).to_be_bytes()); assert_eq!(msg.len(), 92);
    let v = [(1, "v2"), (2, "v3"), (4, "v5"), (5, "v6")].iter().map(|(k, s)| (hexd(&jstr(&rd(format!("{r}/committee/{s}.pub.json")), "pk_hex")), hexd(&jstr(&rd(format!("{r}/sigs-{k}/{s}.json")), "sig_hex")))).collect(); (msg, v) }
/// round 3 (header binding): the 6 committee public keys of a header directory (public halves only)
fn load_committee(r: &str) -> Vec<Vec<u8>> { (1..=6).map(|i| hexd(&jstr(&std::fs::read_to_string(format!("{r}/committee/v{i}.pub.json")).unwrap(), "pk_hex"))).collect() }
fn h_bytes(pk: &[u8]) -> Vec<u8> { falcon::decode_pk(pk).unwrap().iter().flat_map(|&x| (x as u16).to_be_bytes()).collect() }
fn to_sig(pk: &[u8], sig: &[u8], msg: &[u8]) -> Sig { let h = falcon::decode_pk(pk).unwrap(); let (nonce, s2) = falcon::decode_sig(sig).unwrap(); let (c, _) = falcon::hash_to_point_ct(&nonce, msg); let s1 = falcon::recover_s1(&c, &s2, &h);
    Sig { h: h.iter().map(|&x| x as i64).collect(), c: c.iter().map(|&x| x as i64).collect(), s1: s1.iter().map(|&x| x as i64).collect(), s2: s2.iter().map(|&x| x as i64).collect(), bound: L2 } }
fn mk(kind: &str, s: Vec<Sig>) -> Box<dyn Air> { if kind == "bits" { return Box::new(BitAir { s }); }
    // round 5 experiments (opt-in by env; default unchanged)
    if std::env::var("FPL_AGG").map(|v| v == "1").unwrap_or(false) { return Box::new(AggAir { s }); }
    let pad: usize = std::env::var("FPL_PAD_COLS").ok().and_then(|v| v.parse().ok()).unwrap_or(0);
    if pad > 0 { return Box::new(PadAir { inner: LookupAir { s }, pad }); }
    Box::new(LookupAir { s }) }
fn main() {
    init_r2(); unsafe { POSEIDON = std::env::var("FPL_HASH").map(|v| v == "poseidon").unwrap_or(false); } let args: Vec<String> = std::env::args().collect(); let (msg, v) = match std::env::var("FPL_HEADERS") { Ok(x) => load_dir(x.split(',').next().unwrap()), _ => load() }; let sigs0: Vec<Sig> = v.iter().map(|(pk, s)| to_sig(pk, s, &msg)).collect();
    // batching experiment (round 2): FPL_DUP=k proves k copies of the 4-of-6 signature set (a stand-in for k headers; only one real header exists)
    // round 3: FPL_HEADERS=dir1,dir2,... proves the 4-of-6 signatures of several DISTINCT headers (each over its own message).
    // Dump lines for the contract: M = per header the 76 statement bytes after the 16-byte prefix (height|parent|hash|network),
    // N = per signature member index (1 B) | nonce (40 B) | h as 512 x u16 BE, K = keccak(h bytes) of committee members v1..v6.
    let hdirs: Vec<String> = std::env::var("FPL_HEADERS").map(|x| x.split(',').map(|y| y.to_string()).collect()).unwrap_or(vec!["/root/bridge-test/eth/real".to_string()]);
    let mut sigs: Vec<Sig> = vec![]; let (mut mline, mut nline) = (String::from("M 0x"), String::from("N 0x"));
    let _ = (&sigs0, &msg);
    for d in &hdirs { let (m2, v2) = load_dir(d); for b in &m2[16..] { mline.push_str(&format!("{:02x}", b)); }
        for (i, (pk, sg)) in v2.iter().enumerate() { let k = [1u8, 2, 4, 5][i]; nline.push_str(&format!("{:02x}", k)); for b in &sg[1..41] { nline.push_str(&format!("{:02x}", b)); } for b in h_bytes(pk) { nline.push_str(&format!("{:02x}", b)); } sigs.push(to_sig(pk, sg, &m2)); } }
    // round 4: one committee per header (the chain seals a new committee every height): K lists 6 key hashes per header
    let kline = format!("K {}", hdirs.iter().flat_map(|d| load_committee(d)).collect::<Vec<_>>().iter().map(|pk| format!("0x{}", kc_k(&[&h_bytes(pk)]).iter().map(|b| format!("{:02x}", b)).collect::<String>())).collect::<Vec<_>>().join(" "));
    let hdr_lines = format!("{mline}\n{nline}\n{kline}\n");
    if args[1] == "wire" { // FPL_HASH=poseidon fpl-stark-m3 wire <logBlowup> <Q> <pow>
        assert!(unsafe { POSEIDON }, "set FPL_HASH=poseidon");
        let lb: u32 = args[2].parse().unwrap(); let nq: usize = args[3].parse().unwrap(); let pw: u32 = args[4].parse().unwrap();
        let air = mk("logup", sigs.clone()); let t0 = Instant::now(); let (p, dok) = prove(air.as_ref(), lb, nq, pw); let tp = t0.elapsed().as_secs_f64();
        let ok = verify(air.as_ref(), &p).is_ok(); let roots = [poseidon::h2f(&p.roots[0]), poseidon::h2f(&p.roots[1]), poseidon::h2f(&p.roots[2])];
        let lay = wire::layout(&p); let t1 = Instant::now(); let bl = wire::blocks(&p); let (tr, nb) = wire::trace(&bl, &roots); let tt = t1.elapsed().as_secs_f64();
        if let Some(i) = args.iter().position(|a| a == "--dump") { let mut o = format!("R {} {} {}\n", roots[0].hex(), roots[1].hex(), roots[2].hex());
            for b in &bl { o.push_str(&format!("{} {} {} {}\n", b.op, b.end.unwrap_or(9), b.a[0].hex(), b.a[1].hex())); } std::fs::write(&args[i + 1], o).unwrap(); }
        if let Some(i) = args.iter().position(|a| a == "--dump2") { std::fs::write(&args[i + 1], dump2(air.as_ref(), &p) + &hdr_lines).unwrap(); }
        // round 5 EXPERIMENTAL (threshold sampling): FPL_SET=<dir with k0..k(N-1).pub.json> writes <dump2>.set.json = keccak(h bytes) leaves
        if let (Ok(sd), Some(i)) = (std::env::var("FPL_SET"), args.iter().position(|a| a == "--dump2")) { let mut lv = vec![]; let mut k = 0;
            while let Ok(t) = std::fs::read_to_string(format!("{sd}/k{k}.pub.json")) { let pk = hexd(&jstr(&t, "pk_hex")); lv.push(format!("\"0x{}\"", kc_k(&[&h_bytes(&pk)]).iter().map(|b| format!("{:02x}", b)).collect::<String>())); k += 1; }
            std::fs::write(format!("{}.set.json", args[i + 1]), format!("{{\"leaves\":[{}]}}\n", lv.join(","))).unwrap(); }
        let t2 = Instant::now(); let bad = wire::check(&tr, &roots, &lay); let tc = t2.elapsed().as_secs_f64();
        let mut fails = 0; let mut t = |name: &str, okk: bool| { if !okk { fails += 1; } println!("{} {name}", if okk { "PASS" } else { "FAIL" }); };
        t(&format!("inner proof (Poseidon, logUp, 4 real sigs) verifies: {ok} deg_ok={dok}"), ok && dok);
        t(&format!("honest wiring trace: violations={bad}"), bad == 0);
        let tam = |f: &dyn Fn(&mut Vec<wire::Blk>, &mut [F; 3]) -> ()| -> usize { let mut b = bl.clone(); let mut r = roots; f(&mut b, &mut r); let (tr2, _) = wire::trace(&b, &r); wire::check(&tr2, &roots, &lay) };
        let x = tam(&|b, _| b[5].a[1] = b[5].a[1].add(one())); t(&format!("tampered opened main-leaf value: violations={x}"), x > 0);
        let k = bl.iter().position(|b| b.op >= wire::OP_ML).unwrap() + 3; let x = tam(&|b, _| b[k].a[0] = b[k].a[0].add(one())); t(&format!("tampered Merkle sibling: violations={x}"), x > 0);
        let x = tam(&|b, _| b[k].op = 5 - b[k].op); t(&format!("flipped path direction bit: violations={x}"), x > 0);
        let e = bl.iter().position(|b| b.end.is_some()).unwrap(); let x = tam(&|b, _| b[e].end = None); t(&format!("dropped root check (end flag) - layout catches it: violations={x}"), x > 0);
        let x = { let (tr2, _) = wire::trace(&bl, &roots); let mut r2 = roots; r2[1] = r2[1].add(one()); wire::check(&tr2, &r2, &lay) }; t(&format!("wrong public root: violations={x}"), x > 0);
        let x = { let mut tr2 = tr.clone(); tr2[1][128 * 7 + 40] = tr2[1][128 * 7 + 40].add(one()); wire::check(&tr2, &roots, &lay) }; t(&format!("tampered permutation state: violations={x}"), x > 0);
        let x = { let mut tr2 = tr.clone(); for r in 128 * 9..128 * 10 { tr2[3][r] = tr2[3][r].add(one()); } wire::check(&tr2, &roots, &lay) }; t(&format!("tampered absorb column (whole block): violations={x}"), x > 0);
        println!("{{\"lb\":{lb},\"Q\":{nq},\"inner_prove_s\":{tp:.3},\"blocks\":{},\"padded_blocks\":{nb},\"rows\":{},\"cols\":{},\"periodic\":7,\"trace_gen_s\":{tt:.3},\"check_s\":{tc:.3},\"peak_rss_mb\":{}}}", bl.len(), nb * 128, wire::W, rss_kb() / 1024);
        println!("tests_failed={fails}"); if fails > 0 { std::process::exit(1); } return; }
    if args[1] == "poseidon" { if args[2] == "test" { let f = poseidon::run_tests(); println!("tests_failed={f}"); if f > 0 { std::process::exit(1); } } else { println!("{}", poseidon::bench(args[3].parse().unwrap(), args[4].parse().unwrap())); } return; }
    if args[1] == "keccak" { // keccak test | keccak bench <lb>
        let mut input = Vec::new(); let sig0 = &v[0].1; let (nonce, _) = falcon::decode_sig(sig0).unwrap(); input.extend_from_slice(&nonce); input.extend_from_slice(&msg);
        let want = falcon::shake256(&input, falcon::H2P_BYTES); let inp = keccak::inp_bits(&input);
        if args[2] == "test" { let mut fails = 0; let mut t = |name: &str, ok: bool| { if !ok { fails += 1; } println!("{} {name}", if ok { "PASS" } else { "FAIL" }); };
            let (cols, out) = keccak::trace(&input, NN, falcon::H2P_BYTES); t("trace squeeze == Falcon shake256(nonce||msg, 1434)", out == want);
            let (c, _) = falcon::hash_to_point_ct(&nonce, &msg); let raw: Vec<u16> = out.chunks(2).map(|b| u16::from_be_bytes([b[0], b[1]])).collect();
            let mut got = vec![]; for &w in &raw { if w < 61445 && got.len() < 512 { got.push(w % 12289); } } t("samples from trace bytes -> c matches Falcon hash_to_point", got.len() == 512 && got.iter().zip(c.iter()).all(|(a, b)| *a == *b));
            let b0 = keccak::check(&cols, &inp, NN); t(&format!("honest trace: violations={b0}"), b0 == 0);
            let mut cc = cols.clone(); cc[777][100] = cc[777][100].add(one()); let b1 = keccak::check(&cc, &inp, NN); t(&format!("flipped state bit row 100: violations={b1}"), b1 > 0);
            let mut cc = cols.clone(); cc[keccak::NA + 5][37] = one().sub(cc[keccak::NA + 5][37]); let b2 = keccak::check(&cc, &inp, NN); t(&format!("flipped parity bit: violations={b2}"), b2 > 0);
            let mut m2 = input.clone(); m2[50] ^= 1; let b3 = keccak::check(&cols, &keccak::inp_bits(&m2), NN); t(&format!("wrong absorbed message: violations={b3}"), b3 > 0);
            let bi = keccak::NA + keccak::NC + 64 * 7 + 3; let mut cc = cols.clone(); cc[bi][300] = one().sub(cc[bi][300]); let b4 = keccak::check(&cc, &inp, NN); t(&format!("flipped B bit: violations={b4}"), b4 > 0);
            println!("tests_failed={fails}"); if fails > 0 { std::process::exit(1); } return; }
        let lb: u32 = args[3].parse().unwrap(); let (cols, _) = keccak::trace(&input, NN, 0); println!("{}", keccak::bench(cols, &inp, NN, lb)); return; }
    if args[1] == "edge" { let f = edge_tests::run_edge_tests(&sigs0, &v); println!("edge_tests_failed={f}"); if f > 0 { std::process::exit(1); } return; }
    if args[1] == "test" { let mut fails = 0; let mut t = |name: String, ok: bool| { if !ok { fails += 1; } println!("{} {name}", if ok { "PASS" } else { "FAIL" }); };
        let mut m2 = msg.clone(); m2[30] ^= 1; let wrong = to_sig(&v[0].0, &v[0].1, &m2);
        for (i, (pk, s)) in v.iter().enumerate() { t(format!("native verify sig {i}"), falcon::verify_detached(pk, s, &msg)); } t("native rejects wrong message".into(), !falcon::verify_detached(&v[0].0, &v[0].1, &m2));
        for kind in ["bits", "logup"] {
            let tr = |s: Vec<Sig>| check(mk(kind, s).as_ref());
            for i in 0..4 { t(format!("[{kind}] trace honest sig {i}"), tr(vec![sigs[i].clone()]) == 0); }
            t(format!("[{kind}] trace wrong message"), tr(vec![wrong.clone()]) > 0);
            let mut a = sigs[0].clone(); a.s2[7] += 1; t(format!("[{kind}] trace tampered s2"), tr(vec![a]) > 0);
            let mut a = sigs[0].clone(); a.s1[3] += QI; t(format!("[{kind}] trace s1 shifted by q"), tr(vec![a]) > 0);
            let mut a = sigs[0].clone(); a.bound = a.s1.iter().chain(&a.s2).map(|x| x * x).sum::<i64>() - 1; t(format!("[{kind}] trace norm bound - 1"), tr(vec![a]) > 0);
            let mut a = sigs[1].clone(); a.bound = a.s1.iter().chain(&a.s2).map(|x| x * x).sum::<i64>(); t(format!("[{kind}] trace norm bound exact"), tr(vec![a]) == 0);
            let mut a = sigs[2].clone(); a.h[0] = (a.h[0] + 1) % QI; t(format!("[{kind}] trace wrong pk"), tr(vec![a]) > 0);
            // end-to-end STARK
            let air = mk(kind, sigs.clone()); let (p, dok) = prove(air.as_ref(), 5, 16, 8); t(format!("[{kind}] stark honest 4 sigs verifies (deg_ok={dok})"), dok && verify(air.as_ref(), &p).is_ok());
            let mut ws = sigs.clone(); ws[0] = wrong.clone(); let wair = mk(kind, ws.clone()); t(format!("[{kind}] stark proof vs wrong message public: {:?}", verify(wair.as_ref(), &p).err()), verify(wair.as_ref(), &p).is_err());
            let (pc, dc) = prove(wair.as_ref(), 5, 16, 8); t(format!("[{kind}] stark cheat prover (wrong msg witness) rejected: {:?} deg_ok={dc}", verify(wair.as_ref(), &pc).err()), verify(wair.as_ref(), &pc).is_err());
            let mut cs = sigs.clone(); cs[2].s2[100] += 1; let cair = mk(kind, cs); let (pc, _) = prove(cair.as_ref(), 5, 16, 8); t(format!("[{kind}] stark cheat prover (tampered s2) rejected: {:?}", verify(cair.as_ref(), &pc).err()), verify(cair.as_ref(), &pc).is_err());
            let tam: Vec<(&str, Box<dyn Fn(&mut Proof)>)> = vec![("ood value", Box::new(|p: &mut Proof| p.oz[0] = p.oz[0].add(one()))), ("hz", Box::new(|p: &mut Proof| p.hz[1] = p.hz[1].add(one()))),
                ("main leaf value", Box::new(|p: &mut Proof| p.q[0].mv[3] = p.q[0].mv[3].add(one()))), ("aux leaf value", Box::new(|p: &mut Proof| p.q[1].av[0] = p.q[1].av[0].add(one()))),
                ("comp leaf value", Box::new(|p: &mut Proof| p.q[2].cv[1] = p.q[2].cv[1].add(one()))), ("main path node", Box::new(|p: &mut Proof| p.q[0].mp[2][0] ^= 1)),
                ("fri final coeff", Box::new(|p: &mut Proof| p.fin[0] = p.fin[0].add(one()))), ("nonce", Box::new(|p: &mut Proof| p.nonce ^= 1)), ("main root", Box::new(|p: &mut Proof| p.roots[0][5] ^= 1))];
            for (name, f) in tam { let (mut pp, _) = prove(air.as_ref(), 5, 16, 8); f(&mut pp); let r = verify(air.as_ref(), &pp); t(format!("[{kind}] tampered {name} rejected: {:?}", r.err()), r.is_err()); }
        }
        println!("tests_failed={fails}"); if fails > 0 { std::process::exit(1); } return; }
    // bench <bits|logup> <logBlowup> <Q> <pow> <nsigs>
    let kind = args[2].as_str(); let lb: u32 = args[3].parse().unwrap(); let nq: usize = args[4].parse().unwrap(); let pow: u32 = args[5].parse().unwrap(); let ns: usize = args[6].parse().unwrap();
    let air = mk(kind, (0..ns).map(|i| sigs[i % 4].clone()).collect()); let t0 = Instant::now(); let (p, dok) = prove(air.as_ref(), lb, nq, pow); let tp = t0.elapsed().as_secs_f64();
    poseidon::PERMS.store(0, std::sync::atomic::Ordering::Relaxed); KBLK.store(0, std::sync::atomic::Ordering::Relaxed); let t1 = Instant::now(); let ok = verify(air.as_ref(), &p).is_ok(); let tv = t1.elapsed().as_secs_f64(); println!("{{\"hash\":\"{}\",\"verify_poseidon_perms\":{},\"verify_keccak_blocks\":{}}}", if unsafe { POSEIDON } { "poseidon" } else { "keccak" }, poseidon::PERMS.load(std::sync::atomic::Ordering::Relaxed), KBLK.load(std::sync::atomic::Ordering::Relaxed)); let per_q = (p.bytes() - 32 * (3 + p.oz.len() * 2 + 2 + p.fri_roots.len() + p.fin.len()) - 8) / nq;
    println!("{{\"air\":\"{kind}\",\"sigs\":{ns},\"rows\":{NN},\"main_cols\":{},\"aux_cols\":{},\"lb\":{lb},\"Q\":{nq},\"pow\":{pow},\"deg_ok\":{dok},\"verified\":{ok},\"proof_bytes\":{},\"bytes_per_query\":{per_q},\"layer0_leaf_bytes\":{},\"prove_s\":{tp:.3},\"verify_s\":{tv:.3},\"peak_rss_mb\":{}}}",
        air.mw(), air.aw(), p.bytes(), 32 * 8 * (air.mw() + air.aw() + 2), rss_kb() / 1024);
}
