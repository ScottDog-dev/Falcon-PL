//! Falcon PQ STARK, M3 slice 1: Falcon-512 ring equation + range + norm AIR (2-phase / RAP).
//! Per signature, 512 rows (row i = coefficient i). Proves s1 + s2*h - c = q*k + (x^512+1)*m over Z,
//! checked at a random r drawn after the main-trace commitment; s1,s2 14-bit, k 24-bit range by bits;
//! ||(s1,s2)||^2 accumulated and L2BOUND - N proven non-negative (26 bits). h, c public. Local test only.
include!("field_inc.rs");
mod falcon;
const QI: i64 = 12289; const NN: usize = 512;
const SB: usize = 14; const SOFF: i64 = 1 << 13; const KB: usize = 24; const KOFF: i64 = 1 << 23; const LB: usize = 26;
const L2: i64 = 34_034_726;
const C_S1: usize = 0; const C_S2: usize = 1; const C_K: usize = 2; const C_M: usize = 3; const C_N: usize = 4;
const C_B1: usize = 5; const C_B2: usize = C_B1 + SB; const C_BK: usize = C_B2 + SB; const C_BL: usize = C_BK + KB; const MW: usize = C_BL + LB;
const AW: usize = 5;
fn fi(x: i64) -> F { if x >= 0 { fe(x as u64) } else { F::default().sub(fe(x.unsigned_abs())) } }
#[derive(Clone)] struct Sig { h: Vec<i64>, c: Vec<i64>, s1: Vec<i64>, s2: Vec<i64>, bound: i64 }
fn witness(sg: &Sig) -> Vec<Vec<F>> {
    let mut prod = vec![0i64; 2 * NN];
    for i in 0..NN { for j in 0..NN { prod[i + j] += sg.s2[i] * sg.h[j]; } }
    let mut cols = vec![vec![F::default(); NN]; MW]; let mut nacc = 0i64;
    for i in 0..NN {
        let (s1, s2) = (sg.s1[i], sg.s2[i]); let num = s1 + prod[i] - prod[i + NN] - sg.c[i]; let k = num.div_euclid(QI);
        cols[C_S1][i] = fi(s1); cols[C_S2][i] = fi(s2); cols[C_K][i] = fi(k); cols[C_M][i] = fi(prod[i + NN]);
        nacc += s1 * s1 + s2 * s2; cols[C_N][i] = fi(nacc);
        let (u1, u2, uk) = ((s1 + SOFF) as u64, (s2 + SOFF) as u64, (k + KOFF) as u64);
        for b in 0..SB { cols[C_B1 + b][i] = fe((u1 >> b) & 1); cols[C_B2 + b][i] = fe((u2 >> b) & 1); }
        for b in 0..KB { cols[C_BK + b][i] = fe((uk >> b) & 1); }
    }
    let sl = (sg.bound - nacc) as u64; for i in 0..NN { for b in 0..LB { cols[C_BL + b][i] = fe((sl >> b) & 1); } }
    cols
}
fn aux(m: &[Vec<F>], r: F) -> Vec<Vec<F>> {
    let mut a = vec![vec![F::default(); NN]; AW]; let mut pw = one(); let mut acc = [F::default(); 4];
    for i in 0..NN { if i > 0 { pw = pw.mul(r); } a[0][i] = pw; for t in 0..4 { acc[t] = acc[t].add(pw.mul(m[t][i])); a[1 + t][i] = acc[t]; } }
    a
}
fn bits(v: &[F], off: usize, n: usize) -> F { let mut s = F::default(); let mut p = one(); let two = fe(2); for b in 0..n { s = s.add(v[off + b].mul(p)); p = p.mul(two); } s }
struct Pub { hr: F, cr: F, rn1: F, r: F, bound: F }
// constraint groups: all rows, transitions (rows 0..T-2), first row, last row
fn eval(m: &[F], mn: &[F], a: &[F], an: &[F], p: &Pub, g: &mut [Vec<F>; 4]) {
    for x in g.iter_mut() { x.clear(); }
    for b in 0..(SB * 2 + KB + LB) { let v = m[C_B1 + b]; g[0].push(v.mul(v).sub(v)); }
    g[0].push(m[C_S1].add(fi(SOFF)).sub(bits(m, C_B1, SB))); g[0].push(m[C_S2].add(fi(SOFF)).sub(bits(m, C_B2, SB)));
    g[0].push(m[C_K].add(fi(KOFF)).sub(bits(m, C_BK, KB)));
    g[1].push(mn[C_N].sub(m[C_N]).sub(mn[C_S1].mul(mn[C_S1])).sub(mn[C_S2].mul(mn[C_S2])));
    for b in 0..LB { g[1].push(mn[C_BL + b].sub(m[C_BL + b])); }
    g[1].push(an[0].sub(a[0].mul(p.r))); for t in 0..4 { g[1].push(an[1 + t].sub(a[1 + t]).sub(an[0].mul(mn[t]))); }
    g[2].push(m[C_N].sub(m[C_S1].mul(m[C_S1])).sub(m[C_S2].mul(m[C_S2]))); g[2].push(a[0].sub(one()));
    for t in 0..4 { g[2].push(a[1 + t].sub(m[t])); }
    g[3].push(m[C_N].add(bits(m, C_BL, LB)).sub(p.bound));
    g[3].push(a[1].add(a[2].mul(p.hr)).sub(p.cr).sub(fe(QI as u64).mul(a[3])).sub(p.rn1.mul(a[4])));
}
fn mk_pub(sg: &Sig, r: F) -> Pub { let hf: Vec<F> = sg.h.iter().map(|&x| fi(x)).collect(); let cf: Vec<F> = sg.c.iter().map(|&x| fi(x)).collect();
    Pub { hr: horner(&hf, r), cr: horner(&cf, r), rn1: r.pow_u(NN as u64).add(one()), r, bound: fi(sg.bound) } }
fn row(cols: &[Vec<F>], i: usize) -> Vec<F> { cols.iter().map(|c| c[i]).collect() }
/// trace-domain check: number of violated constraints (0 = accept)
fn check(sg: &Sig, seed: &H32) -> usize {
    let m = witness(sg); let r = from_hash(&kc(&[seed, b"r"])); let a = aux(&m, r); let p = mk_pub(sg, r);
    let mut g: [Vec<F>; 4] = Default::default(); let mut bad = 0;
    for i in 0..NN { let j = (i + 1) % NN; eval(&row(&m, i), &row(&m, j), &row(&a, i), &row(&a, j), &p, &mut g);
        let z = F::default(); bad += g[0].iter().filter(|v| **v != z).count();
        if i < NN - 1 { bad += g[1].iter().filter(|v| **v != z).count(); }
        if i == 0 { bad += g[2].iter().filter(|v| **v != z).count(); }
        if i == NN - 1 { bad += g[3].iter().filter(|v| **v != z).count(); } }
    bad
}
fn jstr(s: &str, k: &str) -> String { let i = s.find(&format!("\"{k}\"")).unwrap() + k.len() + 2; let r = &s[i..]; let r = r.trim_start_matches(|c: char| c == ':' || c == ' ' || c == '"');
    r.chars().take_while(|c| c.is_ascii_alphanumeric()).collect() }
fn hexd(s: &str) -> Vec<u8> { let s = s.trim_start_matches("0x"); (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect() }
fn load() -> (Vec<u8>, Vec<(Vec<u8>, Vec<u8>)>) {
    let r = "/root/bridge-test/eth/real"; let rd = |p: String| std::fs::read_to_string(p).unwrap(); let h = rd(format!("{r}/header.json"));
    let mut msg = b"fpl-falcon-qc-v2".to_vec(); msg.extend_from_slice(&jstr(&h, "height").parse::<u64>().unwrap().to_be_bytes());
    msg.extend(hexd(&jstr(&h, "parent"))); msg.extend(hexd(&jstr(&h, "hash"))); msg.extend_from_slice(&(jstr(&h, "network").parse::<u32>().unwrap()).to_be_bytes());
    assert_eq!(msg.len(), 92);
    let v = [(1, "v2"), (2, "v3"), (4, "v5"), (5, "v6")].iter().map(|(k, s)| (hexd(&jstr(&rd(format!("{r}/committee/{s}.pub.json")), "pk_hex")), hexd(&jstr(&rd(format!("{r}/sigs-{k}/{s}.json")), "sig_hex")))).collect();
    (msg, v)
}
fn to_sig(pk: &[u8], sig: &[u8], msg: &[u8]) -> Sig {
    let h = falcon::decode_pk(pk).unwrap(); let (nonce, s2) = falcon::decode_sig(sig).unwrap(); let (c, _) = falcon::hash_to_point_ct(&nonce, msg);
    let s1 = falcon::recover_s1(&c, &s2, &h);
    Sig { h: h.iter().map(|&x| x as i64).collect(), c: c.iter().map(|&x| x as i64).collect(), s1: s1.iter().map(|&x| x as i64).collect(), s2: s2.iter().map(|&x| x as i64).collect(), bound: L2 }
}
fn main() {
    init_r2(); let args: Vec<String> = std::env::args().collect(); let seed = kc(&[b"m3-test"]);
    let (msg, v) = load(); let sigs: Vec<Sig> = v.iter().map(|(pk, s)| to_sig(pk, s, &msg)).collect();
    if args.iter().any(|a| a == "--test") {
        let mut fails = 0; let mut t = |name: &str, native: bool, got: usize, want_ok: bool| { let ok = (got == 0) == want_ok && native == want_ok; if !ok { fails += 1; } println!("{} {name}: native_verify={native} air_violations={got}", if ok { "PASS" } else { "FAIL" }); };
        for (i, ((pk, s), sg)) in v.iter().zip(&sigs).enumerate() { t(&format!("honest sig {i}"), falcon::verify_detached(pk, s, &msg), check(sg, &seed), true); }
        let mut m2 = msg.clone(); m2[30] ^= 1; let sg = to_sig(&v[0].0, &v[0].1, &m2); t("wrong message (c changed)", falcon::verify_detached(&v[0].0, &v[0].1, &m2), check(&sg, &seed), false);
        let mut sg = sigs[0].clone(); sg.s2[7] += 1; t("tampered s2 coeff", false, check(&sg, &seed), false);
        let mut sg = sigs[0].clone(); sg.s1[3] += QI; t("s1 shifted by q (ring-valid, out of range)", false, check(&sg, &seed), false);
        let mut sg = sigs[0].clone(); let n: i64 = sg.s1.iter().chain(&sg.s2).map(|x| x * x).sum(); sg.bound = n - 1; t("norm bound = ||s||^2 - 1", false, check(&sg, &seed), false);
        let mut sg = sigs[1].clone(); sg.bound = sg.s1.iter().chain(&sg.s2).map(|x| x * x).sum(); t("norm bound = ||s||^2 exactly", true, check(&sg, &seed), true);
        let mut sg = sigs[2].clone(); sg.h[0] = (sg.h[0] + 1) % QI; t("wrong public key h", false, check(&sg, &seed), false);
        println!("tests_failed={fails}"); if fails > 0 { std::process::exit(1); } return;
    }
    // measured prover phases for S signatures column-parallel at blowup 2^lb
    let lb: u32 = args[1].parse().unwrap(); let ns: usize = args[2].parse().unwrap(); let cheat = args.iter().any(|a| a == "--cheat");
    let t0 = Instant::now(); let log_t = 9u32; let t = NN; let n = t << lb; let c0 = n / FOLD;
    let wt = root_of_unity(log_t); let wn = root_of_unity(log_t + lb); let s = fe(3); let g_last = wt.inv();
    let mut ss: Vec<Sig> = (0..ns).map(|i| sigs[i % 4].clone()).collect(); if cheat { ss[0].s2[7] += 1; }
    let mut main_cols: Vec<Vec<F>> = Vec::new(); for sg in &ss { main_cols.extend(witness(sg)); }
    let lde = |cols: &Vec<Vec<F>>| -> Vec<Vec<F>> { cols.par_iter().map(|c| coset_eval(&coset_interp(c, one(), wt), s, wn, n)).collect() };
    let ml = lde(&main_cols); let mt = commit(&ml.iter().map(|c| &c[..]).collect::<Vec<_>>(), c0); let t_main = t0.elapsed().as_secs_f64();
    let r = from_hash(&kc(&[&mt.root(), b"r"]));
    let mut aux_cols: Vec<Vec<F>> = Vec::new(); for k in 0..ns { aux_cols.extend(aux(&main_cols[k * MW..(k + 1) * MW], r)); }
    let al = lde(&aux_cols); let at = commit(&al.iter().map(|c| &c[..]).collect::<Vec<_>>(), c0); let t_aux = t0.elapsed().as_secs_f64();
    let pubs: Vec<Pub> = ss.iter().map(|sg| mk_pub(sg, r)).collect(); let alpha = from_hash(&kc(&[&at.root(), b"alpha"]));
    let bl = 1usize << lb; let ncons;
    { let mut g: [Vec<F>; 4] = Default::default(); let z = vec![F::default(); MW]; let za = vec![F::default(); AW]; eval(&z, &z, &za, &za, &pubs[0], &mut g); ncons = g.iter().map(|x| x.len()).sum::<usize>() * ns; }
    let hv: Vec<F> = (0..n).into_par_iter().map(|i| {
        let x = s.mul(wn.pow_u(i as u64)); let j = (i + bl) % n; let zt = x.pow_u(t as u64).sub(one());
        let d = [zt.inv(), x.sub(g_last).mul(zt.inv()), x.sub(one()).inv(), x.sub(g_last).inv()];
        let mut g: [Vec<F>; 4] = Default::default(); let mut acc = F::default(); let mut ap = one();
        for k in 0..ns { let o = k * MW; let oa = k * AW;
            let m: Vec<F> = (0..MW).map(|c| ml[o + c][i]).collect(); let mn: Vec<F> = (0..MW).map(|c| ml[o + c][j]).collect();
            let a: Vec<F> = (0..AW).map(|c| al[oa + c][i]).collect(); let an: Vec<F> = (0..AW).map(|c| al[oa + c][j]).collect();
            eval(&m, &mn, &a, &an, &pubs[k], &mut g);
            for q in 0..4 { let mut sgrp = F::default(); for v in &g[q] { sgrp = sgrp.add(v.mul(ap)); ap = ap.mul(alpha); } acc = acc.add(sgrp.mul(d[q])); } }
        acc }).collect();
    let hcoef = coset_interp(&hv, s, wn); let high_nonzero = hcoef[2 * t..].iter().filter(|v| **v != F::default()).count();
    let ht = commit(&[&hv], c0); let _ = ht.root(); let t_comp = t0.elapsed().as_secs_f64();
    println!("{{\"sigs\":{ns},\"rows\":{t},\"main_cols\":{},\"aux_cols\":{},\"constraints\":{ncons},\"lde\":{n},\"t_main_commit_s\":{t_main:.3},\"t_aux_commit_s\":{t_aux:.3},\"t_composition_s\":{t_comp:.3},\"deg_ok\":{},\"high_coeffs_nonzero\":{high_nonzero},\"peak_rss_mb\":{}}}", MW * ns, AW * ns, high_nonzero == 0, rss_kb() / 1024);
}
