//! Falcon PQ STARK, M4 slice 5: the outer circuit WITH the inner transcript. On top of slice 4 (leaf sponges + Merkle
//! paths bound to the inner roots) the circuit replays the inner Poseidon transcript as a hash2 chain from H0 (public)
//! through R0 R1 R2, the OOD values, FRI roots, final coefficients and the nonce to HF (public), checks the inner PoW
//! (HF < 2^(256-pow)) by bit decomposition, and for every query k derives H_k = hash2(HF, k), decomposes
//! H_k = lo + 2^D hi with hi < 2^(251-D), and binds lo (the query index) to the Merkle direction bits of all three paths:
//! ix = sum d * 2^(tD+depth) must equal lo * (1 + 2^D + 2^2D).
//! Witness (9): s0 s1 s2 a0 a1 d ix v acc.  Setup (11): new abs path tr fork rng e0 e1 e2 e3 sv.  Periodic (6) as slice 4.
//! 28 transition constraints (x^T - 1) + 5 row-0 boundary constraints (x - 1). Local test only.
include!("field_inc.rs");
include!("poseidon_rk.rs");
fn cf(l: &[u64; 4]) -> F { F(*l).mul(r2()) }
fn is_full(r: usize) -> bool { r < 4 || r >= 87 }
fn cube(x: F) -> F { x.mul(x).mul(x) }
fn mds(t: [F; 3]) -> [F; 3] { let s = t[0].add(t[1]).add(t[2]); [s.add(t[0].add(t[0])), s.sub(t[1].add(t[1])), s.sub(t[2].add(t[2]).add(t[2]))] }
fn round(s: [F; 3], r: usize, rk: &[[F; 3]]) -> [F; 3] { let k = &rk[r]; let mut t = [s[0].add(k[0]), s[1].add(k[1]), s[2].add(k[2])];
    if is_full(r) { t = [cube(t[0]), cube(t[1]), cube(t[2])]; } else { t[2] = cube(t[2]); } mds(t) }
fn pf(h: &str) -> F { let h = h.trim_start_matches("0x"); let h = format!("{:0>64}", h); let mut l = [0u64; 4];
    for i in 0..4 { l[3 - i] = u64::from_str_radix(&h[16 * i..16 * i + 16], 16).unwrap(); } F(l).mul(r2()) }
const NW: usize = 16; const NP: usize = 15; const NC: usize = NW + NP; const NA: usize = 62;
// column indices
const S0: usize = 0; const A0: usize = 3; const A1: usize = 4; const DD: usize = 5; const IX: usize = 6; const VV: usize = 7; const AC: usize = 8;
const YY: usize = 9; const Y8: usize = 10;
// slice 10 (C1): RG carried weight register (24-row cycle), KZ / KG per-proof constants Kzc / Kg (constant columns)
const RG: usize = 11; const KZ: usize = 12; const KG: usize = 13;
// slice 11 (C2): HH per-point leaf Horner (and T in the Horner block), EA per-query weighted accumulator
const HH: usize = 14; const EA: usize = 15;
// slice 8 packing: the four one-hot root flags e0..e3 become ONE column EB (tree index + 1 on path-end blocks, root picked
// by quadratic interpolation); R1, R2, HF transcript bindings move to fixed-row bindings; YR is replaced by NEW (y is now
// accumulated on the comp-tree path, the last of the three); Z0 is folded into HS = 2 / FN = 2 on the first row / block.
const NEW: usize = 16; const ABS: usize = 17; const PATH: usize = 18; const TR: usize = 19; const FORK: usize = 20; const RNG: usize = 21; const EB: usize = 22; const SV: usize = 23;
const WW: usize = 24; const W8: usize = 25; const HS: usize = 26; const FN: usize = 27;
// slice 10: KX = register gate / Kzc-Kg end flags (1 on Horner rows 104..127, 2 / 3 on the last row of the two OOD segments), KN = OOD Horner flag
const KX: usize = 28; const KN: usize = 29;
// slice 11: ES = 1 on the accumulate row of each point-end leaf block, 2 on the final-check row of the Horner block
const ES: usize = 30;
/// pb = [R0 R1 R2 HF H0], k3 = 1 + 2^D + 2^2D
fn cons(c: &[F], n: &[F], p: &[F; 13], pb: &[F; 5], k3: F, al: &[F], rho: F, ch: &[F; 4], x5: &[F; 6], gk: &[F; 8]) -> F {
    let (full, act, last) = (p[3], p[4], p[5]); let idle = one().sub(act).sub(last); let nl = one().sub(last); let nf = one().sub(full);
    let t = [c[0].add(p[0]), c[1].add(p[1]), c[2].add(p[2])];
    let m = mds([full.mul(cube(t[0])).add(nf.mul(t[0])), full.mul(cube(t[1])).add(nf.mul(t[1])), cube(t[2])]);
    let rng = c[RNG]; let nr = one().sub(rng); let two = fe(2);
    let mut v = [F::default(); 28];
    for k in 0..3 { v[k] = act.mul(n[k].sub(m[k])); v[3 + k] = idle.mul(n[k].sub(c[k])); }
    v[6] = nl.mul(nr).mul(n[A0].sub(c[A0])); v[7] = nl.mul(nr).mul(n[A1].sub(c[A1])); v[8] = nl.mul(n[DD].sub(c[DD]));
    v[9] = c[DD].mul(c[DD]).sub(c[DD]); v[10] = one().sub(c[PATH]).mul(c[DD]);
    v[11] = nl.mul(n[IX].sub(c[IX])); v[12] = last.mul(n[IX].sub(nr.mul(c[IX])).sub(n[SV].mul(n[DD])));
    v[13] = rng.mul(nl).mul(n[VV].sub(c[VV])); v[14] = last.mul(n[RNG]).mul(n[VV].sub(c[S0]));
    v[15] = rng.mul(nl).mul(n[AC].sub(fe(4).mul(c[AC])).sub(two.mul(n[A0])).sub(n[A1]));
    v[16] = last.mul(n[RNG]).mul(n[AC].sub(two.mul(n[A0])).sub(n[A1]));
    v[17] = rng.mul(c[A0].mul(c[A0]).sub(c[A0])); v[18] = rng.mul(c[A1].mul(c[A1]).sub(c[A1]));
    let osv = one().sub(c[SV]); v[19] = rng.mul(osv).mul(c[A0]); v[20] = rng.mul(osv).mul(two.sub(c[SV])).mul(c[A1]);
    v[21] = last.mul(rng).mul(c[VV].sub(c[SV].mul(c[AC])).mul(k3).sub(c[IX]));
    let (nw, ab, pa, tr, fk, dn) = (n[NEW], n[ABS], n[PATH], n[TR], n[FORK], n[DD]); let nd = one().sub(dn);
    v[22] = last.mul(nw.mul(n[0].sub(n[A0])).add(ab.mul(n[0].sub(c[0]).sub(n[A0]))).add(pa.mul(nd.mul(n[0].sub(c[0])).add(dn.mul(n[0].sub(n[A0])))))
        .add(tr.mul(n[0].sub(c[0]))).add(fk.mul(n[0].sub(pb[3]))));
    v[23] = last.mul(nw.mul(n[1].sub(n[A1])).add(ab.mul(n[1].sub(c[1]).sub(n[A1]))).add(pa.mul(nd.mul(n[1].sub(n[A0])).add(dn.mul(n[1].sub(c[0])))))
        .add(tr.mul(n[1].sub(n[A0]))).add(fk.mul(n[1].sub(n[A0]))));
    v[24] = last.mul(nw.mul(n[2]).add(ab.mul(n[2].sub(c[2]))).add(pa.add(tr).add(fk).mul(n[2].sub(two))));
    v[25] = c[FORK].mul(c[A0].sub(c[SV]));
    // Q(eb): R0 at eb=1, R1 at 2, R2 at 3
    let eb = c[EB]; let i2 = fe(2).inv(); let (m1, m2, m3) = (eb.sub(one()), eb.sub(two), eb.sub(fe(3)));
    let q = pb[0].mul(m2).mul(m3).mul(i2).sub(pb[1].mul(m1).mul(m3)).add(pb[2].mul(m1).mul(m2).mul(i2));
    v[26] = F::default();
    v[27] = last.mul(c[PATH]).mul(eb).mul(c[0].sub(q));
    let mut acc = F::default(); for k in 0..28 { acc = acc.add(al[k].mul(v[k])); }
    // slice 7: query point y (YY) and y^8 (Y8) as running products over the main-tree path bits, fin Horner (HS rows,
    // periodic fin column p[6]), fin binding accumulator in the fin transcript blocks (FN), zero-start flag Z0
    let (s1, s8) = (fe(3), fe(6561)); let yrn = n[NEW]; let nyr = one().sub(yrn);
    let w = [nl.mul(n[YY].sub(c[YY])),
        last.mul(n[YY].sub(nyr.mul(c[YY]).mul(one().add(dn.mul(n[WW].sub(one()))))).sub(yrn.mul(s1))),
        nl.mul(n[Y8].sub(c[Y8])),
        last.mul(n[Y8].sub(nyr.mul(c[Y8]).mul(one().add(dn.mul(n[W8].sub(one()))))).sub(yrn.mul(s8))),
        c[HS].mul(n[AC].sub(c[AC].mul(c[Y8]).mul(two.sub(c[HS]))).sub(p[6])),
        F::default(),
        c[FN].mul(nl).mul(n[AC].sub(c[AC])),
        last.mul(n[FN]).mul(n[AC].sub(c[AC].mul(rho).mul(two.sub(n[FN]))).sub(n[A0]))];
    for k in 0..8 { acc = acc.add(al[33 + k].mul(w[k])); }
    // slice 9 (step 2B): DEEP/fold hints in the Horner block. VV rows 0..7 = iz_t, 8..15 = igz_t, 16..23 = kappa_t;
    // A0 = 1/y, A1 = 1/y^8 (block constants). Periodic p[7..12] = PS PQS S12 PK SK SU. ch = [Z, wi*Z, B0, B0^8].
    let (hs, vv, a0, a1) = (c[HS], c[VV], c[A0], c[A1]); let inv8 = fe(8).inv();
    let u = [hs.mul(vv.mul(c[YY].mul(p[7]).sub(ch[0].mul(p[8]))).sub(p[9])),
        hs.mul(vv.mul(ch[2].mul(a0).mul(p[10]).sub(p[11])).sub(inv8.mul(p[11]).mul(ch[3].mul(a1).sub(one())))),
        hs.mul(p[12]).mul(a0.mul(c[YY]).sub(one())),
        hs.mul(p[12]).mul(a1.mul(c[Y8]).sub(one()))];
    for k in 0..4 { acc = acc.add(al[41 + k].mul(u[k])); }
    // slice 10 (C1): carried weight register RG, period 24 (x5 = [VV(+8), VV(+16), RG(+8), RG(+16), RG(+24)]), gated off by KX = 1;
    // anchored on Horner rows 0..7: RG = kappa(iz + G igz) (lambda_t), RG(+8) = kappa iz (mu_t), RG(+16) = kappa igz (nu_t).
    // KN: Horner in G^2 over the inner OOD transcript blocks (oz,hz | ogz); KX = 2 / 3 binds KZ = G*acc / KG = G^5*acc. gk = [G, G^2, G^5, wi, 1/(wi-1)]
    let (kx, kn, knn) = (c[KX], c[KN], n[KN]);
    let mask = gk[3].mul(p[9]).sub(p[8]).mul(gk[4]); let g8 = c[HS].mul(mask);
    let (vv8, vv16, rg8, rg16, rg24, rg32) = (x5[0], x5[1], x5[2], x5[3], x5[4], x5[5]); let kk = kx.mul(kx.sub(one()));
    // slice 11: register period 32: rows 0..7 c1*lambda_t, 8..15 c2*lambda_t, 16..23 G*mu_t, 24..31 nu_t (c1 = G^(5+2aw), c2 = G^5)
    let lam = vv16.mul(c[VV].add(gk[0].mul(vv8)));
    let kq = [one().sub(kx).mul(rg32.sub(c[RG])),
        g8.mul(c[RG].sub(gk[5].mul(lam))),
        g8.mul(rg8.sub(gk[2].mul(lam))),
        g8.mul(rg16.sub(gk[0].mul(vv16).mul(c[VV]))),
        g8.mul(rg24.sub(vv16.mul(vv8))),
        last.mul(knn).mul(n[AC].sub(c[AC].mul(gk[1]).mul(two.sub(knn))).sub(n[A0])),
        kn.mul(nl).mul(n[AC].sub(c[AC])),
        kk.mul(kx.sub(fe(3))).mul(c[KZ].sub(gk[0].mul(c[AC]))),
        kk.mul(kx.sub(two)).mul(c[KG].sub(gk[2].mul(c[AC]))),
        n[KZ].sub(c[KZ]), n[KG].sub(c[KG])];
    for k in 0..11 { acc = acc.add(al[45 + k].mul(kq[k])); }
    // slice 11 (C2): leaf accumulation. HH = per-point Horner in G^2 over the leaf pairs (SV = 1 on point-start leaf blocks),
    // EA += ES*RG*HH on the point-end row whose register phase holds that point's weight; EA resets on KX = 1 rows.
    // Horner rows 0..7: HH accumulates T = sum(Kzc*mu_t + G*Kg*nu_t); ES = 2 on Horner row lf-1 checks EA - T == fin(y^8).
    let (hh, ea, es) = (c[HH], c[EA], c[ES]); let s1 = kx.mul(kx.sub(two)).mul(kx.sub(fe(3))).mul(i2);
    let cq = [c[NEW].add(c[ABS]).mul(nl).mul(n[HH].sub(hh)),
        last.mul(n[NEW].add(n[ABS])).mul(n[HH].sub(hh.mul(gk[7]).mul(one().sub(n[SV]))).sub(gk[1].mul(n[A0])).sub(n[A1])),
        n[EA].sub(ea.mul(one().sub(s1))).sub(es.mul(c[RG]).mul(hh)),
        c[HS].mul(c[HS].sub(one())).mul(hh),
        c[HS].mul(fe(3).sub(c[HS])).mul(n[HH].sub(hh).sub(mask.mul(c[KZ].mul(gk[6]).mul(rg16).add(gk[0].mul(c[KG]).mul(rg24))))),
        es.mul(es.sub(one())).mul(ea.sub(hh).sub(n[AC]))];
    for k in 0..6 { acc = acc.add(al[56 + k].mul(cq[k])); } acc }
fn bnd(c: &[F], pb: &[F; 5], al: &[F]) -> F { al[28].mul(c[0].sub(pb[4])).add(al[29].mul(c[1].sub(c[A0]))).add(al[30].mul(c[2].sub(fe(2)))).add(al[31].mul(c[IX])).add(al[32].mul(c[A0].sub(pb[0]))) }
fn canon_bits(x: F) -> Vec<u8> { let c = x.canon(); let mut b = vec![0u8; 256]; for i in 0..256 { b[i] = ((c[i / 64] >> (i % 64)) & 1) as u8; } b } // LSB first
fn main() {
    init_r2(); gpu_selftest();
    let args: Vec<String> = std::env::args().collect();
    let dump = &args[1]; let nq: usize = args[2].parse().unwrap(); let pow_bits: u32 = args[3].parse().unwrap();
    let lb: u32 = args[4].parse().unwrap(); let out = &args[5];
    let cheat: usize = args.iter().position(|a| a == "--cheat").map(|i| args[i + 1].parse().unwrap()).unwrap_or(0);
    let chunks: usize = args.iter().position(|a| a == "--chunks").map(|i| args[i + 1].parse().unwrap()).unwrap_or(1);
    let t0 = Instant::now();
    let txt = std::fs::read_to_string(dump).unwrap(); let mut lines = txt.lines();
    let hd: Vec<usize> = lines.next().unwrap().split_whitespace().skip(1).map(|x| x.parse().unwrap()).collect(); let (dd, ipow) = (hd[0], hd[1]); let (mwp, awp, awi) = (hd[3], hd[4], hd[5]); let mwi = hd.get(6).cloned().unwrap_or(0);
    let pall: Vec<F> = lines.next().unwrap().split_whitespace().skip(1).map(pf).collect(); let pb = [pall[0], pall[1], pall[2], pall[3], pall[4]];
    // fixed-row bindings: (block, row, col, Some(pub index) | None, value)
    let rest: Vec<&str> = lines.collect();
    let mut fin: Vec<F> = rest.iter().find(|l| l.starts_with("I ")).unwrap().split_whitespace().skip(1).map(pf).collect();
    let mut binds: Vec<(usize, usize, usize, Option<usize>, F)> = rest.iter().filter(|l| l.starts_with("B ") || l.starts_with("C ")).map(|l| { let p: Vec<&str> = l.split_whitespace().collect();
        let (b, r, c) = (p[1].parse().unwrap(), p[2].parse().unwrap(), p[3].parse().unwrap());
        if p[0] == "B" { let i: usize = p[4].parse().unwrap(); (b, r, c, Some(i), pall[i]) } else { (b, r, c, None, pf(p[4])) } }).collect();
    let mut bk: Vec<(usize, usize, Option<F>, F, F)> = rest.iter().filter(|l| !l.trim().is_empty() && !l.starts_with("B ") && !l.starts_with("C ") && !l.starts_with("I ") && !l.starts_with("S ") && !l.starts_with("D ") && !l.starts_with("M ") && !l.starts_with("N ") && !l.starts_with("K ")).map(|l| { let p: Vec<&str> = l.split_whitespace().collect();
        (p[0].parse().unwrap(), p[1].parse().unwrap(), if p[2] == "-" { None } else { Some(pf(p[2])) }, pf(p[3]), pf(p[4])) }).collect();
    let nblk = bk.len();
    // cheats: 1 = opened leaf value, 2 = flip a Merkle direction (index no longer matches the transcript), 3 = transcript OOD value
    if cheat == 1 { let i = bk.iter().position(|b| b.0 == 6).unwrap() + 2; bk[i].4 = bk[i].4.add(one()); }
    if cheat == 2 { let i = bk.iter().position(|b| b.0 == 2).unwrap(); bk[i].0 = 3; }
    if cheat == 3 { bk[5].3 = bk[5].3.add(one()); }
    // slice 7 cheats: 5 = wrong direction bit in the y product, 6 = wrong public fin coefficient
    let fin_tr: Vec<F> = fin.clone(); if cheat == 6 { fin[0] = fin[0].add(one()); }
    let mut rb: Vec<u8> = vec![]; for x in pall.iter().chain(fin.iter()) { rb.extend_from_slice(&x.be()); } let rho = from_hash(&kc(&[&rb])); let ifin = fin.clone();
    let ni = bk.iter().position(|b| b.0 == 4 && b.1 == 3).unwrap(); let fl0 = ni - fin.len();
    let mut facc = F::default(); for v in &fin_tr { facc = facc.mul(rho).add(*v); }
    let mut ftg = F::default(); for v in &fin { ftg = ftg.mul(rho).add(*v); }
    binds.push((ni - 1, 127, AC, Some(254), ftg));
    for (bi, b) in bk.iter().enumerate() { if b.0 == 4 && (b.1 == 1 || b.1 == 2) { binds.push((bi, 0, A0, Some(b.1), pall[b.1])); } if b.0 == 4 && b.1 == 3 { binds.push((bi, 127, 0, Some(3), pall[3])); } } // slice 14 (D3 copy argument): every inner OOD value absorbed by the transcript (blocks 3.., A0 on row 0) is bound to the
    // public list innerOod, which the verifier's inner AIR check (D2) reads. Cheat 13: one public value differs from its absorbed cell.
    let ovl0 = binds.iter().find(|b| b.1 == 127 && b.3 == Some(6)).unwrap().0 - 2; let mut iood: Vec<F> = (0..ovl0).map(|i| bk[3 + i].3).collect();
    if cheat == 13 { iood[0] = iood[0].add(one()); } for i in 0..ovl0 { binds.push((3 + i, 0, A0, Some(9999), iood[i])); }
    let nbind = binds.len(); let _ = facc;
    let nb = bk.len().next_power_of_two().max(2); while bk.len() < nb { bk.push((0, 9, Some(F::default()), F::default(), F::default())); }
    let t = nb * 128; let log_t = t.trailing_zeros();
    let k3 = one().add(fe(2).pow_u(dd as u64)).add(fe(2).pow_u(2 * dd as u64));
    let bl = 1usize << lb; let log_n = log_t + lb; let n = 1usize << log_n; let c0 = n / 2; // round 3: layer 0 folds by 2 (leaf = y, -y), then FRI folds by 8
    let rk: Vec<[F; 3]> = RK.iter().map(|r| [cf(&r[0]), cf(&r[1]), cf(&r[2])]).collect();
    let mut pvals = vec![vec![F::default(); 128]; 6];
    for r in 0..91 { for k in 0..3 { pvals[k][r] = rk[r][k]; } pvals[3][r] = if is_full(r) { one() } else { F::default() }; pvals[4][r] = one(); }
    pvals[5][127] = one();
    let mut fpv = vec![F::default(); 128]; let lf = fin.len(); for r in 0..lf { fpv[r] = fin[lf - 1 - r]; } pvals.push(fpv);
    let zeta = root_of_unity(3); let wi = root_of_unity(9); let zch = pall[7]; let b0ch = pall[9];
    let gch = pall[8]; let gk = [gch, gch.mul(gch), gch.pow_u(5), wi, wi.sub(one()).inv(), gch.pow_u(5 + 2 * awi as u64), gch.inv(), gch.pow_u(4)];
    let lfn = fin.len(); let (mut jl, mut hhv) = (0usize, F::default());
    // slice 10: inner OOD transcript segments: blocks 3 .. 3+ncol+1 = (oz, hz), then ncol blocks of ogz
    let ovl = binds.iter().find(|b| b.1 == 127 && b.3 == Some(6)).unwrap().0 - 2; let ncol = (ovl - 2) / 2;
    let (s1e, s2s, s2e) = (3 + ncol + 1, 3 + ncol + 2, 3 + ovl - 1); let mut ka = F::default(); let (mut kzv, mut kgv) = (F::default(), F::default());
    let mut hanc: Vec<(usize, [F; 32])> = vec![];
    let chv = [zch, wi.mul(zch), b0ch, b0ch.pow_u(8)];
    { let mut ps = vec![F::default(); 128]; let mut pq = vec![F::default(); 128]; let mut s12 = vec![F::default(); 128]; let mut pk = vec![F::default(); 128]; let mut sk = vec![F::default(); 128]; let mut su = vec![F::default(); 128];
      for t in 0..8 { let zt = zeta.pow_u(t as u64); ps[t] = zt; ps[8 + t] = zt; pq[t] = one(); pq[8 + t] = wi; s12[t] = one(); s12[8 + t] = one(); pk[16 + t] = zt.inv(); sk[16 + t] = one(); }
      su[24] = one(); for v in [ps, pq, s12, pk, sk, su] { pvals.push(v); } }
    let pco: Vec<Vec<F>> = pvals.iter().map(|v| coset_interp(v, one(), root_of_unity(7))).collect();
    let wni = root_of_unity(dd as u32 + 3); let (mut tree_id, mut depth, mut yy, mut y8) = (2usize, 0usize, fe(3), fe(6561)); let mut first_main = true; let mut first_h = true;
    // pre-pass: the prefix blocks carry the LAST query's y (so the wrap-around row is consistent)
    { let (mut ti, mut dp) = (2usize, 0usize); for b in bk.iter() { let op = b.0; if op == 0 { ti = (ti + 1) % 3; dp = 0; yy = fe(3); y8 = fe(6561); }
        if (op == 2 || op == 3) && ti == 2 { let w = wni.pow_u(1u64 << dp); if op == 3 { yy = yy.mul(w); y8 = y8.mul(w.pow_u(8)); } } if op == 2 || op == 3 { dp += 1; } } } let mut fa = F::default();
    let mut cols = vec![vec![F::default(); t]; NW]; let mut pre = vec![vec![F::default(); t]; NP];
    let mut outs = [F::default(); 3]; let mut ix = F::default(); let mut prev_rng = false; let mut rng_fail = 0usize;
    for (bi, &(op, e, sv, a0, a1)) in bk.iter().enumerate() {
        let d = if op == 3 { one() } else { F::default() };
        let mut st = match op { 0 => [a0, a1, F::default()], 1 => [outs[0].add(a0), outs[1].add(a1), outs[2]], 2 => [outs[0], a0, fe(2)], 3 => [a0, outs[0], fe(2)],
            4 => [if bi == 0 { pb[4] } else { outs[0] }, a0, fe(2)], 5 => [pb[3], a0, fe(2)],
            8 => [binds.iter().find(|x| x.0 == bi && x.1 == 0 && x.2 == 0).unwrap().4, a0, fe(2)], _ => outs };
        if prev_rng { ix = F::default(); } let svb = sv.unwrap_or(F::default()); if op == 2 || op == 3 { ix = ix.add(svb.mul(d)); }
        let isr = op == 6 || op == 7; let v = if isr { outs[0] } else { F::default() };
        // range block bits
        let mut svr = vec![F::default(); 128]; let mut b0 = vec![F::default(); 128]; let mut b1 = vec![F::default(); 128];
        if isr { let (x, nbits, s127) = if op == 6 { (v, 256 - ipow, fe(4).inv()) } else {
                let c = canon_bits(v); let mut hi = F::default(); for i in (dd..256).rev() { hi = hi.add(hi).add(fe(c[i] as u64)); } if c[251..].iter().any(|&b| b == 1) { rng_fail += 1; }
                (hi, 251 - dd, fe(2).pow_u(dd as u64 - 2)) };
            let xb = canon_bits(x); if xb[nbits.min(256)..].iter().any(|&b| b == 1) { rng_fail += 1; }
            let nr = (nbits + 1) / 2; let r0 = 127 - nr; let mut bitpos = nbits as isize - 1;
            for r in r0..127 { if r == r0 && nbits % 2 == 1 { svr[r] = fe(2); b1[r] = fe(xb[bitpos as usize] as u64); bitpos -= 1; }
                else { svr[r] = one(); b0[r] = fe(xb[bitpos as usize] as u64); b1[r] = fe(xb[(bitpos - 1) as usize] as u64); bitpos -= 2; } }
            svr[127] = s127; }
        let mut acc = F::default();
        let mut wwv = one();
        if op == 0 { tree_id = (tree_id + 1) % 3; depth = 0; yy = fe(3); y8 = fe(6561); }
        if (op == 2 || op == 3) && tree_id == 2 { wwv = wni.pow_u(1u64 << depth); let mut bit = op == 3; if cheat == 5 && first_main { bit = !bit; } first_main = false;
            if bit { yy = yy.mul(wwv); y8 = y8.mul(wwv.pow_u(8)); } }
        if op == 2 || op == 3 { depth += 1; }
        let isfin = bi >= fl0 && bi < ni; if isfin { fa = fa.mul(rho).add(a0); }
        let mut hint = vec![F::default(); 128];
        if op == 9 { let r = b0ch.mul(yy.inv()); let inv8 = fe(8).inv();
            for t in 0..8 { let zt = zeta.pow_u(t as u64); let x = yy.mul(zt); hint[t] = x.sub(chv[0]).inv(); hint[8 + t] = x.sub(chv[1]).inv();
                let q = r.mul(zt.inv()); let mut sm = F::default(); let mut pw = one(); for _ in 0..8 { sm = sm.add(pw); pw = pw.mul(q); } hint[16 + t] = inv8.mul(sm); }
            if first_h { if cheat == 7 { hint[0] = hint[0].add(one()); } if cheat == 8 { hint[16] = hint[16].add(one()); } first_h = false; } }
        if op == 9 { let mut w = [F::default(); 32]; for tt in 0..8 { let (iz, igz, kp) = (hint[tt], hint[8 + tt], hint[16 + tt]); let lam = kp.mul(iz.add(gch.mul(igz)));
                w[tt] = gk[5].mul(lam); w[8 + tt] = gk[2].mul(lam); w[16 + tt] = gch.mul(kp.mul(iz)); w[24 + tt] = kp.mul(igz); }
            if cheat == 9 && hanc.is_empty() { w[0] = w[0].add(one()); } hanc.push((bi * 128, w)); }
        let inov = bi >= 3 && bi <= s2e; if inov { ka = if bi == 3 || bi == s2s { a0 } else { ka.mul(gk[1]).add(a0) }; if bi == s1e { kzv = gch.mul(ka); } if bi == s2e { kgv = gk[2].mul(ka); } }
        // slice 11: leaf pair blocks -> per-point Horner HH; SV = 1 on point starts; ES row = register phase of the point's weight
        let (mut lstart, mut lrow, isleaf) = (false, 999usize, op == 0 || op == 1); if op == 0 { jl = 0; }
        if isleaf { let w2 = [mwp / 2, awp / 2, 1][tree_id]; let j = jl; jl += 1;
            if j < 8 * w2 { lstart = j % w2 == 0; if j % w2 == w2 - 1 { let tau = [0usize, 8, 16][tree_id] + j / w2; lrow = if tau == 0 { 32 } else { tau }; } }
            hhv = if lstart { gk[1].mul(a0).add(a1) } else { hhv.mul(gk[7]).add(gk[1].mul(a0)).add(a1) }; }
        let (yi, y8i) = if op == 9 { (yy.inv(), y8.inv()) } else { (F::default(), F::default()) };
        let mut hacc = vec![F::default(); 129]; if op == 9 { for r in 0..128 { hacc[r + 1] = if r < lf { hacc[r].mul(y8).add(fin[lf - 1 - r]) } else { hacc[r] }; } }
        for r in 0..128 { let row = bi * 128 + r; for i in 0..3 { cols[i][row] = st[i]; }
            cols[YY][row] = yy; cols[Y8][row] = y8; pre[WW - NW][row] = wwv; pre[W8 - NW][row] = wwv.pow_u(8);
            if isfin { cols[AC][row] = fa; pre[FN - NW][row] = if bi == fl0 { fe(2) } else { one() }; }
            if op == 9 { cols[AC][row] = hacc[r]; if r < lf { pre[HS - NW][row] = if r == 0 { fe(2) } else { one() }; } }
            if isr { cols[A0][row] = b0[r]; cols[A1][row] = b1[r]; acc = acc.add(acc).add(acc).add(acc).add(b0[r].add(b0[r])).add(b1[r]); cols[AC][row] = acc; pre[SV - NW][row] = svr[r]; }
            else if op == 9 { cols[A0][row] = yi; cols[A1][row] = y8i; pre[SV - NW][row] = svb; } else { cols[A0][row] = a0; cols[A1][row] = a1; pre[SV - NW][row] = svb; }
            if inov { cols[AC][row] = ka; pre[KN - NW][row] = if bi == 3 || bi == s2s { fe(2) } else { one() }; }
            if r == 127 && bi == s1e { pre[KX - NW][row] = fe(2); } if r == 127 && bi == s2e { pre[KX - NW][row] = fe(3); } if op == 9 && r >= 96 { pre[KX - NW][row] = one(); }
            if isleaf { cols[HH][row] = hhv; if lstart { pre[SV - NW][row] = one(); } if r == lrow { pre[ES - NW][row] = one(); } }
            if op == 9 && r == lfn - 1 { pre[ES - NW][row] = fe(2); }
            cols[DD][row] = d; cols[IX][row] = ix; cols[VV][row] = if op == 9 { hint[r] } else { v };
            let fl = match op { 0 => NEW, 1 => ABS, 2 | 3 => PATH, 4 => TR, 5 => FORK, 8 | 9 => 0, _ => RNG }; if fl > 0 && !(op == 4 && bi == 0) { pre[fl - NW][row] = one(); }
            if (op == 2 || op == 3) && e < 3 { pre[EB - NW][row] = fe(e as u64 + 1); }
            if r < 91 { st = round(st, r, &rk); } }
        outs = st; prev_rng = isr; }
    eprintln!("range_decomp_fail={rng_fail}");
    // slice 10: fill RG (anchors on Horner rows 0..23, forward through the block, back-filled to the previous Horner block, cyclic)
    { let nh = hanc.len(); for (h, w) in &hanc { for r in 0..128 { cols[RG][h + r] = w[r % 32]; } }
      for k in 0..nh { let h = hanc[k].0; let prev = (hanc[(k + nh - 1) % nh].0 + 128) % t; let cnt = (h + t - prev) % t; for i in 1..=cnt { let r = (h + t - i) % t; cols[RG][r] = cols[RG][(r + 32) % t]; } }
      if cheat == 10 { kzv = kzv.add(one()); } for r in 0..t { cols[KZ][r] = kzv; cols[KG][r] = kgv; }
      // slice 11: T in the Horner block (HH rows 0..lf), then EA over the whole trace (cyclic; zero after each Horner reset)
      for (h, _) in &hanc { let h = *h; cols[HH][h] = F::default(); for r in 0..127 { let cur = cols[HH][h + r];
          cols[HH][h + r + 1] = if r < lfn && r < 8 { cur.add(kzv.mul(gk[6]).mul(cols[RG][h + r + 16]).add(gch.mul(kgv).mul(cols[RG][h + r + 24]))) } else { cur }; } }
      let i2 = fe(2).inv(); let mut e = F::default();
      for r in 0..t { cols[EA][r] = e; let kx = pre[KX - NW][r]; let s1 = kx.mul(kx.sub(fe(2))).mul(kx.sub(fe(3))).mul(i2);
          e = e.mul(one().sub(s1)).add(pre[ES - NW][r].mul(cols[RG][r]).mul(cols[HH][r])); }
      eprintln!("ea_wrap_zero={}", e == F::default()); }
    let wt = root_of_unity(log_t); let wn = root_of_unity(log_n); let s = fe(3);
    let tco: Vec<Vec<F>> = cols.par_iter().map(|c| coset_interp(c, one(), wt)).collect(); drop(cols);
    let prco: Vec<Vec<F>> = pre.par_iter().map(|c| coset_interp(c, one(), wt)).collect(); drop(pre);
    if std::env::var("FPL_PROF").is_ok() { eprintln!("PH interp {:.3}", t0.elapsed().as_secs_f64()); }
    let tq = t / 2; // layer-0 leaf offset: the two points of a leaf are mp and mp + t/2 of one coset
    let coset_vals = |co: &[&Vec<F>], r: usize| -> Vec<Vec<F>> { let sh = s.mul(wn.pow_u(r as u64)); co.iter().map(|c| coset_eval(c, sh, wt, t)).collect() };
    let leaf_h = |v: &Vec<Vec<F>>, mp: usize| -> H32 { let mut b = Vec::with_capacity(2 * v.len() * 32); for tt in 0..2 { for c in v { b.extend_from_slice(&c[mp + tt * tq].be()); } } kc(&[&b]) };
    let mk_tree = |co: &Vec<Vec<F>>| -> Tree { let rf: Vec<&Vec<F>> = co.iter().collect(); let mut lf = vec![[0u8; 32]; c0];
        for r in 0..bl { let v = coset_vals(&rf, r); let hs: Vec<H32> = (0..tq).into_par_iter().map(|mp| leaf_h(&v, mp)).collect(); for (mp, x) in hs.into_iter().enumerate() { lf[r + bl * mp] = x; } }
        merkle(lf) };
    let ptree = mk_tree(&prco); let ttree = mk_tree(&tco);
    let mut hb: Vec<u8> = u256(log_t as u64).to_vec(); for x in pall.iter().chain(fin.iter()) { hb.extend_from_slice(&x.be()); } hb.extend_from_slice(&ptree.root()); hb.extend_from_slice(&ttree.root()); let mut h = kc(&[&hb]);
    let alpha: Vec<F> = (0..(NA + nbind) as u64).map(|k| from_hash(&kc(&[&h, &u256(k)]))).collect();
    let n8 = 8 * t; let w8 = wn.pow_u((bl / 8) as u64);
    let te: Vec<Vec<F>> = tco.iter().chain(prco.iter()).collect::<Vec<_>>().par_iter().map(|c| coset_eval(c, s, w8, n8)).collect();
    if std::env::var("FPL_PROF").is_ok() { eprintln!("PH lde {:.3}", t0.elapsed().as_secs_f64()); }
    let ep = (t / 128) as u64; let (sp, wp) = (s.pow_u(ep), w8.pow_u(ep));
    let ptab: Vec<[F; 13]> = (0..1024u64).into_par_iter().map(|q| { let y = sp.mul(wp.pow_u(q)); let mut o = [F::default(); 13]; for k in 0..13 { o[k] = horner(&pco[k], y); } o }).collect();
    let (stt, w8t) = (s.pow_u(t as u64), w8.pow_u(t as u64));
    let zi8: Vec<F> = (0..8u64).map(|q| stt.mul(w8t.pow_u(q)).sub(one()).inv()).collect();
    let bxs: Vec<F> = binds.iter().map(|b| wt.pow_u((b.0 * 128 + b.1) as u64)).collect();
    let mut hv = vec![F::default(); n8];
    hv.par_chunks_mut(CH).enumerate().for_each(|(ci, o)| { let q0 = ci * CH; let mut x = s.mul(w8.pow_u(q0 as u64)); let mut den = Vec::with_capacity(o.len());
        let nd = 1 + nbind; for _ in 0..o.len() { den.push(x.sub(one())); for bw in &bxs { den.push(x.sub(*bw)); } x = x.mul(w8); } batch_inv_inplace(&mut den);
        for k in 0..o.len() { let q = q0 + k; let j = (q + 8) % n8;
            let c: Vec<F> = (0..NC).map(|i| te[i][q]).collect(); let nx: Vec<F> = (0..NC).map(|i| te[i][j]).collect();
            let x5 = [te[VV][(q + 64) % n8], te[VV][(q + 128) % n8], te[RG][(q + 64) % n8], te[RG][(q + 128) % n8], te[RG][(q + 192) % n8], te[RG][(q + 256) % n8]];
            let mut bv = cons(&c, &nx, &ptab[q % 1024], &pb, k3, &alpha, rho, &chv, &x5, &gk).mul(zi8[q % 8]).add(bnd(&c, &pb, &alpha).mul(den[nd * k]));
            for (i, b) in binds.iter().enumerate() { bv = bv.add(alpha[NA + i].mul(c[b.2].sub(b.4)).mul(den[nd * k + 1 + i])); }
            o[k] = bv; } });
    drop(te);
    let hc = coset_interp(&hv, s, w8); drop(hv);
    let h_low = hc[4 * t..].iter().all(|x| *x == F::default());
    let hpc: Vec<Vec<F>> = (0..4).map(|k| hc[k * t..(k + 1) * t].to_vec()).collect(); drop(hc);
    let ctree = mk_tree(&hpc);
    h = kc(&[&h, &ctree.root()]);
    let z = from_hash(&kc(&[&h, &u256(100)])); let gz = wt.mul(z);
    let allc: Vec<&Vec<F>> = tco.iter().chain(prco.iter()).collect();
    // ood layout (slice 10): the 23 slice-9 columns at z and gz in their old order, H0..3, then RG KZ KG KX KN at z (50..54),
    // KZ KG KN at gz (55..57), VV at g^8 z, g^16 z (58, 59), RG at g^8 z, g^16 z, g^24 z (60..62)
    let oc = |c: usize| if c < 11 { c } else { c + 5 }; let (z8p, z16p, z24p, z32p) = (wt.pow_u(8).mul(z), wt.pow_u(16).mul(z), wt.pow_u(24).mul(z), wt.pow_u(32).mul(z));
    let mut ood = vec![]; for c in 0..23 { ood.push(horner(allc[oc(c)], z)); } for c in 0..23 { ood.push(horner(allc[oc(c)], gz)); } for k in 0..4 { ood.push(horner(&hpc[k], z)); }
    for c in [RG, KZ, KG, KX, KN] { ood.push(horner(allc[c], z)); } for c in [KZ, KG, KN] { ood.push(horner(allc[c], gz)); }
    for (c, pt) in [(VV, z8p), (VV, z16p), (RG, z8p), (RG, z16p), (RG, z24p)] { ood.push(horner(allc[c], pt)); }
    // slice 11: 63 = RG at g^32 z, 64..66 = HH EA ES at z, 67 / 68 = HH EA at gz
    ood.push(horner(allc[RG], z32p)); for c in [HH, EA, ES] { ood.push(horner(allc[c], z)); } for c in [HH, EA] { ood.push(horner(allc[c], gz)); }
    let mut ob = vec![]; ob.extend_from_slice(&h); for v in &ood { ob.extend_from_slice(&v.be()); } h = kc(&[&ob]);
    let gamma: Vec<F> = (0..69u64).map(|k| from_hash(&kc(&[&h, &u256(k)]))).collect();
    let t2 = t / 2; let mut nf = 0usize; while (t2 >> (LOG_FOLD as usize * (nf + 1))) >= MIN_FINAL { nf += 1; } // nf FRI layers after the 2-fold
    let zeta = root_of_unity(3); let zi = zeta.inv(); let mut zinv8 = [one(); 8]; let mut zf = [one(); 8];
    for k in 1..8 { zinv8[k] = zinv8[k - 1].mul(zi); zf[k] = zf[k - 1].mul(zeta); } let inv8 = fe(8).inv();
    let beta0 = from_hash(&kc(&[&h, &u256(200)])); let inv2 = fe(2).inv();
    let mut cur = vec![F::default(); c0];
    let aref: Vec<&Vec<F>> = tco.iter().chain(prco.iter()).chain(hpc.iter()).collect();
    for r in 0..bl { let v = coset_vals(&aref, r); let y0 = s.mul(wn.pow_u(r as u64));
        let mut res = vec![F::default(); tq];
        res.par_chunks_mut(CH).enumerate().for_each(|(ci, o)| { let m0 = ci * CH; let mut y = y0.mul(wt.pow_u(m0 as u64));
            let mut den = Vec::with_capacity(13 * o.len()); let zf2 = [one(), F::default().sub(one())];
            for _ in 0..o.len() { for tt in 0..2 { let x = y.mul(zf2[tt]); den.push(x.sub(z)); den.push(x.sub(gz)); den.push(x.sub(z8p)); den.push(x.sub(z16p)); den.push(x.sub(z24p)); den.push(x.sub(z32p)); } den.push(y); y = y.mul(wt); }
            batch_inv_inplace(&mut den);
            for k in 0..o.len() { let mp = m0 + k; let d = &den[13 * k..13 * k + 13]; let mut vv = [F::default(); 2];
                for tt in 0..2 { let m = mp + tt * tq; let mut u = F::default(); let mut w = F::default();
                    for c in 0..23 { let cc = oc(c); u = u.add(gamma[2 * c].mul(v[cc][m].sub(ood[c]))); w = w.add(gamma[2 * c + 1].mul(v[cc][m].sub(ood[23 + c]))); }
                    for c in 0..4 { u = u.add(gamma[46 + c].mul(v[NC + c][m].sub(ood[46 + c]))); }
                    for (i, c) in [RG, KZ, KG, KX, KN].iter().enumerate() { u = u.add(gamma[50 + i].mul(v[*c][m].sub(ood[50 + i]))); }
                    for (i, c) in [KZ, KG, KN].iter().enumerate() { w = w.add(gamma[55 + i].mul(v[*c][m].sub(ood[55 + i]))); }
                    let e8 = gamma[58].mul(v[VV][m].sub(ood[58])).add(gamma[60].mul(v[RG][m].sub(ood[60])));
                    let e16 = gamma[59].mul(v[VV][m].sub(ood[59])).add(gamma[61].mul(v[RG][m].sub(ood[61])));
                    let e24 = gamma[62].mul(v[RG][m].sub(ood[62]));
                    for (i, c) in [HH, EA, ES].iter().enumerate() { u = u.add(gamma[64 + i].mul(v[*c][m].sub(ood[64 + i]))); }
                    for (i, c) in [HH, EA].iter().enumerate() { w = w.add(gamma[67 + i].mul(v[*c][m].sub(ood[67 + i]))); }
                    let e32 = gamma[63].mul(v[RG][m].sub(ood[63]));
                    vv[tt] = u.mul(d[6 * tt]).add(w.mul(d[6 * tt + 1])).add(e8.mul(d[6 * tt + 2])).add(e16.mul(d[6 * tt + 3])).add(e24.mul(d[6 * tt + 4])).add(e32.mul(d[6 * tt + 5])); }
                // fold by 2: (f(y) + f(-y)) / 2 + beta0 / y * (f(y) - f(-y)) / 2
                o[k] = vv[0].add(vv[1]).add(beta0.mul(d[12]).mul(vv[0].sub(vv[1]))).mul(inv2); } });
        for (mp, x) in res.into_iter().enumerate() { cur[r + bl * mp] = x; } }
    if std::env::var("FPL_PROF").is_ok() { eprintln!("PH comp_layer0 {:.3}", t0.elapsed().as_secs_f64()); }
    let (mut sc, mut wc) = (s.pow_u(2), wn.pow_u(2));
    let mut fri_trees: Vec<Tree> = vec![]; let mut fri_layers: Vec<Vec<F>> = vec![]; let mut fri_roots = vec![];
    for _i in 0..nf { let c = cur.len() / FOLD; let tr = commit(&[&cur], c);
        h = kc(&[&h, &tr.root()]); let beta = from_hash(&h); fri_roots.push(tr.root());
        let nx = fold_layer(&cur, sc, wc, beta, &zinv8, inv8); sc = sc.pow_u(8); wc = wc.pow_u(8);
        fri_trees.push(tr); fri_layers.push(std::mem::replace(&mut cur, nx)); }
    if std::env::var("FPL_PROF").is_ok() { eprintln!("PH fri {:.3}", t0.elapsed().as_secs_f64()); }
    let dl = t2 >> (LOG_FOLD as usize * nf);
    let fc = coset_interp(&cur, sc, wc); let final_low = fc[dl..].iter().all(|x| *x == F::default()); let fin = &fc[..dl];
    let mut fb = vec![]; fb.extend_from_slice(&h); for v in fin { fb.extend_from_slice(&v.be()); } h = kc(&[&fb]);
    if std::env::var("FPL_PROF").is_ok() { eprintln!("PH final {:.3}", t0.elapsed().as_secs_f64()); }
    let mut nonce = 0u64; let mut base = 0u64;
    #[cfg(gpu)] let gdone = if gpu_on() && pow_bits > 0 { let mut nn = 0u64; let rc = unsafe { fpl_gpu_grind(h.as_ptr(), pow_bits as i32, &mut nn) }; assert_eq!(rc, 0, "gpu grind"); nonce = nn; true } else { false };
    #[cfg(not(gpu))] let gdone = false;
    if !gdone { loop { if let Some(x) = (base..base + 65536).into_par_iter().find_first(|nn| { let hp = kc(&[&h, &nn.to_be_bytes()]); pow_bits == 0 || (u64::from_be_bytes(hp[..8].try_into().unwrap()) >> (64 - pow_bits)) == 0 }) { nonce = x; break; } base += 65536; } }
    if std::env::var("FPL_PROF").is_ok() { eprintln!("PH grind {:.3}", t0.elapsed().as_secs_f64()); }
    h = kc(&[&h, &nonce.to_be_bytes()]);
    let qs: Vec<usize> = (0..nq).map(|k| (u64::from_be_bytes(kc(&[&h, &u256(k as u64)])[24..].try_into().unwrap()) as usize) & (c0 - 1)).collect();
    let prove_s = t0.elapsed().as_secs_f64();
    let pa: Vec<F> = pco[..3].iter().flatten().cloned().collect(); let pbv: Vec<F> = pco[3..6].iter().flatten().cloned().collect();
    let header = format!("\"logC\":{},\"logT\":{},\"logBlowup\":{},\"nQueries\":{},\"powBits\":{},\"pub\":[{}],\"rootPre\":{},\"rootTrace\":{},\"rootComp\":{},\"ood\":[{}],\"friRoots\":[{}],\"finalCoeffs\":[{}],\"nonce\":{},\"periodicA\":[{}],\"periodicB\":[{}],\"bind\":[{}]",
        dd | (awi << 8) | (ipow << 24) | (hd[2] << 32) | (mwi << 48), log_t, lb, nq, pow_bits, hx(&pall), hh(&[ptree.root()]), hh(&[ttree.root()]), hh(&[ctree.root()]), hx(&ood), hh(&fri_roots), hx(fin), nonce, hx(&pa), hx(&pbv), binds.iter().filter(|b| b.3 != Some(9999)).map(|b| { let kind = match b.3 { Some(i) => i as u128, None => 255 };
            format!("\"0x{:x}\"", (((b.0 * 128 + b.1) as u128) << 72) | ((b.2 as u128) << 64) | (kind << 56)) }).collect::<Vec<_>>().join(","));
    let bconst: Vec<F> = binds.iter().filter(|b| b.3 != Some(9999)).map(|b| if b.3.is_none() { b.4 } else { F::default() }).collect();
    let header = format!("{},\"bindConst\":[{}],\"innerFin\":[{}],\"innerOod\":[{}]", header, hx(&bconst), hx(&ifin), hx(&iood));
    // slice 13 (D1b): staged signature bytes and the expected signature terms (not part of the chunk calldata)
    let sgd = rest.iter().find(|l| l.starts_with("S ")).map(|l| l[2..].trim().to_string()).unwrap_or("0x".into());
    let sgt: Vec<F> = rest.iter().find(|l| l.starts_with("D ")).map(|l| l.split_whitespace().skip(1).map(pf).collect()).unwrap_or(vec![]);
    let header = format!("{},\"sigData\":\"{}\",\"sigTerms\":[{}]", header, sgd, hx(&sgt));
    // round 3 (header binding): pass the header statements, the staged signature blob and the committee key hashes through
    let gl = |k: &str| rest.iter().find(|l| l.starts_with(k)).map(|l| l[2..].trim().to_string());
    let hdd = gl("M ").unwrap_or("0x".into()); let sbl = gl("N ").unwrap_or("0x".into());
    let com: Vec<String> = gl("K ").map(|x| x.split_whitespace().map(|y| format!("\"{}\"", y)).collect()).unwrap_or(vec![]);
    let header = format!("{},\"hdrData\":\"{}\",\"sigBlob\":\"{}\",\"committee\":[{}]", header, hdd, sbl, com.join(","));
    let header_bytes = 32 * (iood.len() + 1) + 32 * (ifin.len() + 1) + 32 * (pall.len() + 2 + 69 + fri_roots.len() + fin.len()) + 8 + 64;
    let mut sizes = vec![];
    for ci in 0..chunks { let (k0, k1) = (ci * nq / chunks, (ci + 1) * nq / chunks);
        let idx = sorted_unique(qs[k0..k1].to_vec());
        let mut tv = vec![]; let mut pv = vec![]; let mut cv = vec![];
        for &u in &idx { let y = s.mul(wn.pow_u(u as u64)); let pts: Vec<F> = vec![y, F::default().sub(y)];
            const NO: usize = NC + 4; let ev: Vec<F> = (0..2 * NO).into_par_iter().map(|k| horner(aref[k % NO], pts[k / NO])).collect();
            for tt in 0..2 { for c in 0..NW { tv.push(ev[tt * NO + c]); } for c in 0..NP { pv.push(ev[tt * NO + NW + c]); } for c in 0..4 { cv.push(ev[tt * NO + NC + c]); } } }
        let tn = ttree.multiproof(&idx); let pn = ptree.multiproof(&idx); let cn = ctree.multiproof(&idx);
        let mut fv = vec![]; let mut fnodes = vec![]; let mut cur_idx = idx.clone();
        for i in 0..fri_trees.len() { let c = fri_layers[i].len() / FOLD; let lv = sorted_unique(cur_idx.iter().map(|j| j & (c - 1)).collect()); let lgc = c.trailing_zeros();
            for &u in &lv { let mut known = 0u32; for &j in &cur_idx { if j & (c - 1) == u { known |= 1 << (j >> lgc); } }
                let vals = leaf_vals(&[&fri_layers[i]], c, u); for tt in 0..FOLD { if (known >> tt) & 1 == 0 { fv.push(vals[tt]); } } }
            fnodes.extend(fri_trees[i].multiproof(&lv)); cur_idx = lv; }
        let body = format!("\"k0\":{},\"k1\":{},\"traceVals\":[{}],\"traceNodes\":[{}],\"preVals\":[{}],\"preNodes\":[{}],\"compVals\":[{}],\"compNodes\":[{}],\"friVals\":[{}],\"friNodes\":[{}]",
            k0, k1, hx(&tv), hh(&tn), hx(&pv), hh(&pn), hx(&cv), hh(&cn), hx(&fv), hh(&fnodes));
        let fname = if chunks == 1 { out.clone() } else { format!("{}.c{}.json", out.trim_end_matches(".json"), ci) };
        std::fs::write(&fname, format!("{{{},{}}}", header, body)).unwrap();
        sizes.push(header_bytes + 64 + 32 * (tv.len() + tn.len() + pv.len() + pn.len() + cv.len() + cn.len() + fv.len() + fnodes.len())); }
    println!("{{\"logT\":{},\"blocks\":{},\"padded\":{},\"logBlowup\":{},\"Q\":{},\"pow\":{},\"cheat\":{},\"logC\":{},\"chunks\":{},\"h_low\":{},\"final_low\":{},\"proof_bytes\":{:?},\"prove_s\":{:.3},\"peak_rss_mb\":{}}}",
        log_t, nblk, nb, lb, nq, pow_bits, cheat, dd, chunks, h_low, final_low, sizes, prove_s, rss_kb() / 1024);
}
