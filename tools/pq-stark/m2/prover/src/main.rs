//! Falcon PQ STARK verifier, milestone 2: fast Rust prover for a toy AIR (degree-2 recurrence) over Stark252
//! with Keccak-256 Merkle, composition polynomial, DEEP/OOD and FRI (fold 8, blowup 16). Transcript and encodings
//! match StarkVerifier.sol. Local test only.
//! AIR (2 columns a,b, T rows): a[i+1] = b[i]; b[i+1] = a[i]*b[i] + a[i] + b[i]; a[0]=a0, b[0]=b0, b[T-1]=bLast.
use rayon::prelude::*;
use sha3::{Digest, Keccak256};
use std::time::Instant;

type H32 = [u8; 32];
const P: [u64; 4] = [1, 0, 0, 0x0800000000000011];
const PM2: [u64; 4] = [u64::MAX, u64::MAX, u64::MAX, 0x0800000000000010];
const LOG_BLOWUP: u32 = 4;
const LOG_FOLD: u32 = 3;
const FOLD: usize = 8;
const MIN_FINAL: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
struct F([u64; 4]); // Montgomery form, R = 2^256

fn geq(a: &[u64; 4]) -> bool { for i in (0..4).rev() { if a[i] != P[i] { return a[i] > P[i]; } } true }
fn subp(a: &mut [u64; 4]) { let mut br = 0u64; for i in 0..4 { let (d1, b1) = a[i].overflowing_sub(P[i]); let (d2, b2) = d1.overflowing_sub(br); a[i] = d2; br = (b1 | b2) as u64; } }
impl F {
    #[inline] fn add(self, o: F) -> F { let mut r = [0u64; 4]; let mut c = 0u128; for i in 0..4 { c += self.0[i] as u128 + o.0[i] as u128; r[i] = c as u64; c >>= 64; } if geq(&r) { subp(&mut r); } F(r) }
    #[inline] fn sub(self, o: F) -> F { let mut r = [0u64; 4]; let mut br = 0u64; for i in 0..4 { let (d1, b1) = self.0[i].overflowing_sub(o.0[i]); let (d2, b2) = d1.overflowing_sub(br); r[i] = d2; br = (b1 | b2) as u64; }
        if br == 1 { let mut c = 0u128; for i in 0..4 { c += r[i] as u128 + P[i] as u128; r[i] = c as u64; c >>= 64; } } F(r) }
    #[inline] fn mul(self, o: F) -> F {
        let a = &self.0; let b = &o.0; let mut t = [0u64; 6];
        for i in 0..4 {
            let mut c: u128 = 0;
            for j in 0..4 { c = t[j] as u128 + (a[j] as u128) * (b[i] as u128) + (c >> 64); t[j] = c as u64; }
            c = t[4] as u128 + (c >> 64); t[4] = c as u64; t[5] = (c >> 64) as u64;
            let m = t[0].wrapping_mul(u64::MAX);
            c = t[0] as u128 + (m as u128) * (P[0] as u128);
            for j in 1..4 { c = t[j] as u128 + (m as u128) * (P[j] as u128) + (c >> 64); t[j - 1] = c as u64; }
            c = t[4] as u128 + (c >> 64); t[3] = c as u64; t[4] = t[5] + (c >> 64) as u64;
        }
        let mut r = [t[0], t[1], t[2], t[3]]; if t[4] != 0 || geq(&r) { subp(&mut r); } F(r)
    }
    fn pow(self, e: &[u64; 4]) -> F { let mut r = one(); for i in (0..4).rev() { for k in (0..64).rev() { r = r.mul(r); if (e[i] >> k) & 1 == 1 { r = r.mul(self); } } } r }
    fn pow_u(self, mut e: u64) -> F { let mut r = one(); let mut b = self; while e > 0 { if e & 1 == 1 { r = r.mul(b); } b = b.mul(b); e >>= 1; } r }
    fn inv(self) -> F { self.pow(&PM2) }
    fn canon(self) -> [u64; 4] { self.mul(F([1, 0, 0, 0])).0 }
    fn be(self) -> H32 { let c = self.canon(); let mut o = [0u8; 32]; for i in 0..4 { o[(3 - i) * 8..(4 - i) * 8].copy_from_slice(&c[i].to_be_bytes()); } o }
    fn hex(self) -> String { let c = self.canon(); format!("0x{:016x}{:016x}{:016x}{:016x}", c[3], c[2], c[1], c[0]) }
}
static mut R2: F = F([0; 4]);
fn r2() -> F { unsafe { R2 } }
fn init_r2() { let mut x = [1u64, 0, 0, 0]; for _ in 0..512 { let mut y = [0u64; 4]; let mut c = 0u64; for k in 0..4 { y[k] = (x[k] << 1) | c; c = x[k] >> 63; } if c == 1 || geq(&y) { subp(&mut y); } x = y; } unsafe { R2 = F(x); } }
fn fe(x: u64) -> F { F([x, 0, 0, 0]).mul(r2()) }
fn one() -> F { F([1, 0, 0, 0]).mul(r2()) }
fn from_hash(h: &H32) -> F { // & MASK (251 bits) -> field
    let mut l = [0u64; 4]; for i in 0..4 { l[i] = u64::from_be_bytes(h[(3 - i) * 8..(4 - i) * 8].try_into().unwrap()); }
    l[3] &= (1u64 << 59) - 1; F(l).mul(r2()) }
fn root_of_unity(lg: u32) -> F { // 3^((p-1) >> lg)
    let pm1 = [0u64, 0, 0, 0x0800000000000011]; let mut e = [0u64; 4];
    for i in 0..4 { let lo = pm1[i] >> lg; let hi = if i < 3 && lg > 0 { pm1[i + 1] << (64 - lg) } else { 0 }; e[i] = lo | hi; }
    fe(3).pow(&e) }
fn u256(x: u64) -> H32 { let mut o = [0u8; 32]; o[24..].copy_from_slice(&x.to_be_bytes()); o }
fn kc(parts: &[&[u8]]) -> H32 { let mut k = Keccak256::new(); for p in parts { k.update(p); } k.finalize().into() }

fn ntt(a: &mut [F], w: F) {
    let n = a.len(); let lg = n.trailing_zeros();
    for i in 0..n { let j = i.reverse_bits() >> (usize::BITS - lg); if i < j { a.swap(i, j); } }
    let mut tw = vec![one(); n / 2]; for k in 1..n / 2 { tw[k] = tw[k - 1].mul(w); }
    let mut m = 2;
    while m <= n { let h = m / 2; let step = n / m;
        a.par_chunks_mut(m).for_each(|ch| { for k in 0..h { let u = ch[k]; let v = ch[k + h].mul(tw[k * step]); ch[k] = u.add(v); ch[k + h] = u.sub(v); } });
        m <<= 1; }
}
fn batch_inv(v: &[F]) -> Vec<F> { // chunked Montgomery trick
    v.par_chunks(1024).flat_map_iter(|ch| { let mut pre = Vec::with_capacity(ch.len()); let mut acc = one(); for x in ch { pre.push(acc); acc = acc.mul(*x); }
        let mut inv = acc.inv(); let mut out = vec![F::default(); ch.len()]; for i in (0..ch.len()).rev() { out[i] = pre[i].mul(inv); inv = inv.mul(ch[i]); } out }).collect()
}
fn horner(c: &[F], x: F) -> F { let mut r = F::default(); for k in (0..c.len()).rev() { r = r.mul(x).add(c[k]); } r }
fn coset_eval(coeffs: &[F], s: F, wn: F, n: usize) -> Vec<F> { let mut a = vec![F::default(); n]; let mut sp = one(); for k in 0..coeffs.len() { a[k] = coeffs[k].mul(sp); sp = sp.mul(s); } ntt(&mut a, wn); a }
fn coset_interp(evals: &[F], s: F, wn: F) -> Vec<F> { let n = evals.len(); let mut a = evals.to_vec(); ntt(&mut a, wn.inv()); let ninv = fe(n as u64).inv(); let sinv = s.inv(); let mut sp = ninv; for k in 0..n { a[k] = a[k].mul(sp); sp = sp.mul(sinv); } a }

struct Tree { levels: Vec<Vec<H32>> }
fn merkle(leaves: Vec<H32>) -> Tree { let mut levels = vec![leaves]; while levels.last().unwrap().len() > 1 { let l = levels.last().unwrap(); let nx: Vec<H32> = l.par_chunks(2).map(|c| kc(&[&c[0], &c[1]])).collect(); levels.push(nx); } Tree { levels } }
impl Tree { fn root(&self) -> H32 { self.levels.last().unwrap()[0] } fn path(&self, mut idx: usize) -> Vec<H32> { let mut o = vec![]; for l in &self.levels[..self.levels.len() - 1] { o.push(l[idx ^ 1]); idx >>= 1; } o } }
fn leaf_hash(vals: &[F]) -> H32 { let mut b = Vec::with_capacity(vals.len() * 32); for v in vals { b.extend_from_slice(&v.be()); } kc(&[&b]) }
fn coset_leaves(cols: &[&Vec<F>], c: usize) -> Vec<Vec<F>> { (0..c).into_par_iter().map(|j| { let mut v = Vec::with_capacity(FOLD * cols.len()); for t in 0..FOLD { for col in cols { v.push(col[j + t * c]); } } v }).collect() }

fn fold_layer(cur: &[F], s: F, w: F, beta: F, zinv: &[F; 8], inv8: F) -> Vec<F> {
    let c = cur.len() / FOLD; let sinv = s.inv(); let winv = w.inv();
    (0..c).into_par_iter().chunks(4096).flat_map_iter(|js| { let j0 = js[0] as u64; let mut yinv = sinv.mul(winv.pow_u(j0)); let mut out = Vec::with_capacity(js.len());
        for &j in &js { let r = beta.mul(yinv); let mut acc = F::default();
            for m in (0..FOLD).rev() { let mut a = F::default(); for t in 0..FOLD { a = a.add(cur[j + t * c].mul(zinv[(t * m) & 7])); } acc = acc.mul(r).add(a); }
            out.push(acc.mul(inv8)); yinv = yinv.mul(winv); } out }).collect()
}

fn main() {
    init_r2();
    let args: Vec<String> = std::env::args().collect();
    let log_t: u32 = args[1].parse().unwrap(); let nq: usize = args[2].parse().unwrap(); let pow_bits: u32 = args[3].parse().unwrap(); let out = &args[4];
    let cheat = args.iter().any(|a| a == "--cheat");
    let t0 = Instant::now();
    let t = 1usize << log_t; let log_n = log_t + LOG_BLOWUP; let n = 1usize << log_n; let c0 = n / FOLD;
    let (a0, b0) = (fe(1), fe(2));
    let mut a = vec![F::default(); t]; let mut b = vec![F::default(); t]; a[0] = a0; b[0] = b0;
    for i in 0..t - 1 { a[i + 1] = b[i]; b[i + 1] = a[i].mul(b[i]).add(a[i]).add(b[i]); }
    if cheat { b[t / 2] = b[t / 2].add(one()); }
    let b_last = b[t - 1];
    let wt = root_of_unity(log_t); let wn = root_of_unity(log_n); let s = fe(3);
    let g_last = wt.inv(); // g^(T-1)
    let ac = coset_interp(&a, one(), wt); let bc = coset_interp(&b, one(), wt);
    let ae = coset_eval(&ac, s, wn, n); let be = coset_eval(&bc, s, wn, n);
    let t_lde = t0.elapsed().as_secs_f64();
    // trace commitment: leaf j = (a,b) at j + t*C0, t=0..7
    let tl = coset_leaves(&[&ae, &be], c0); let ttree = merkle(tl.par_iter().map(|v| leaf_hash(v)).collect());
    let mut h = kc(&[&u256(log_t as u64), &a0.be(), &b0.be(), &b_last.be(), &ttree.root()]);
    let alpha: Vec<F> = (0..5).map(|k| from_hash(&kc(&[&h, &u256(k)]))).collect();
    // composition H on the LDE domain
    let xs: Vec<F> = { let mut v = vec![F::default(); n]; v.par_chunks_mut(4096).enumerate().for_each(|(ci, ch)| { let mut x = s.mul(wn.pow_u((ci * 4096) as u64)); for e in ch.iter_mut() { *e = x; x = x.mul(wn); } }); v };
    let st = s.pow_u(t as u64); let wnt = wn.pow_u(t as u64);
    let zt_inv16: Vec<F> = (0..16u64).map(|i| st.mul(wnt.pow_u(i)).sub(one()).inv()).collect();
    let den: Vec<F> = xs.par_iter().flat_map_iter(|x| [x.sub(one()), x.sub(g_last)]).collect();
    let dinv = batch_inv(&den);
    let hv: Vec<F> = (0..n).into_par_iter().map(|i| { let (x, av, bv) = (xs[i], ae[i], be[i]); let an = ae[(i + 16) % n]; let bn = be[(i + 16) % n];
        let zinv = x.sub(g_last).mul(zt_inv16[i % 16]); let i1 = dinv[2 * i]; let il = dinv[2 * i + 1];
        alpha[0].mul(an.sub(bv)).mul(zinv)
            .add(alpha[1].mul(bn.sub(av.mul(bv)).sub(av).sub(bv)).mul(zinv))
            .add(alpha[2].mul(av.sub(a0)).mul(i1)).add(alpha[3].mul(bv.sub(b0)).mul(i1)).add(alpha[4].mul(bv.sub(b_last)).mul(il)) }).collect();
    let cl = coset_leaves(&[&hv], c0); let ctree = merkle(cl.par_iter().map(|v| leaf_hash(v)).collect());
    h = kc(&[&h, &ctree.root()]);
    let z = from_hash(&kc(&[&h, &u256(100)]));
    let hc = coset_interp(&hv, s, wn);
    let h_low = hc[t..].iter().all(|x| *x == F::default());
    if !cheat { assert!(h_low, "composition polynomial not of degree < T"); }
    let gz = wt.mul(z);
    let (az, bz, agz, bgz) = (horner(&ac, z), horner(&bc, z), horner(&ac, gz), horner(&bc, gz));
    let hz = if cheat { // what the verifier expects at z (lets the OOD check pass; FRI must catch it)
        let zt = z.pow_u(t as u64); let zinv = z.sub(g_last).mul(zt.sub(one()).inv()); let i1 = z.sub(one()).inv(); let il = z.sub(g_last).inv();
        alpha[0].mul(agz.sub(bz)).mul(zinv).add(alpha[1].mul(bgz.sub(az.mul(bz)).sub(az).sub(bz)).mul(zinv)).add(alpha[2].mul(az.sub(a0)).mul(i1)).add(alpha[3].mul(bz.sub(b0)).mul(i1)).add(alpha[4].mul(bz.sub(b_last)).mul(il))
    } else { horner(&hc[..t], z) };
    let ood = [az, bz, agz, bgz, hz];
    let mut ob = vec![]; ob.extend_from_slice(&h); for v in &ood { ob.extend_from_slice(&v.be()); } h = kc(&[&ob]);
    let gamma: Vec<F> = (0..5).map(|k| from_hash(&kc(&[&h, &u256(k)]))).collect();
    // DEEP composition on the LDE domain
    let dd: Vec<F> = xs.par_iter().flat_map_iter(|x| [x.sub(z), x.sub(gz)]).collect();
    let ddi = batch_inv(&dd);
    let dv: Vec<F> = (0..n).into_par_iter().map(|i| { let (av, bv, hh) = (ae[i], be[i], hv[i]);
        gamma[0].mul(av.sub(az)).add(gamma[2].mul(bv.sub(bz))).add(gamma[4].mul(hh.sub(hz))).mul(ddi[2 * i])
            .add(gamma[1].mul(av.sub(agz)).add(gamma[3].mul(bv.sub(bgz))).mul(ddi[2 * i + 1])) }).collect();
    let t_core = t0.elapsed().as_secs_f64();
    // FRI over the DEEP polynomial (degree < T)
    let mut nf = 0usize; while (t >> (LOG_FOLD as usize * (nf + 1))) >= MIN_FINAL { nf += 1; }
    let zeta = root_of_unity(3); let zi = zeta.inv(); let mut zinv = [one(); 8]; for k in 1..8 { zinv[k] = zinv[k - 1].mul(zi); } let inv8 = fe(8).inv();
    let beta0 = from_hash(&kc(&[&h, &u256(200)]));
    let mut cur = fold_layer(&dv, s, wn, beta0, &zinv, inv8);
    let (mut sc, mut wc) = (s.pow_u(8), wn.pow_u(8));
    let mut fri_trees: Vec<Tree> = vec![]; let mut fri_leaves: Vec<Vec<Vec<F>>> = vec![]; let mut fri_roots = vec![];
    for _i in 1..nf {
        let c = cur.len() / FOLD; let lv = coset_leaves(&[&cur], c); let tr = merkle(lv.par_iter().map(|v| leaf_hash(v)).collect());
        h = kc(&[&h, &tr.root()]); let beta = from_hash(&h); fri_roots.push(tr.root());
        cur = fold_layer(&cur, sc, wc, beta, &zinv, inv8); sc = sc.pow_u(8); wc = wc.pow_u(8);
        fri_trees.push(tr); fri_leaves.push(lv);
    }
    let dl = t >> (LOG_FOLD as usize * nf);
    let fc = coset_interp(&cur, sc, wc);
    let final_low = fc[dl..].iter().all(|x| *x == F::default());
    if !cheat { assert!(final_low, "final poly too long"); }
    let fin = &fc[..dl];
    let mut fb = vec![]; fb.extend_from_slice(&h); for v in fin { fb.extend_from_slice(&v.be()); } h = kc(&[&fb]);
    let t_pow0 = Instant::now();
    let nonce: u64 = (0u64..).find(|nn| { let hp = kc(&[&h, &nn.to_be_bytes()]); (pow_bits == 0) || (u64::from_be_bytes(hp[..8].try_into().unwrap()) >> (64 - pow_bits)) == 0 }).unwrap();
    let t_pow = t_pow0.elapsed().as_secs_f64();
    h = kc(&[&h, &nonce.to_be_bytes()]);
    let mut tv = vec![]; let mut cv = vec![]; let mut fv = vec![]; let mut path: Vec<H32> = vec![];
    for k in 0..nq {
        let j0 = (u64::from_be_bytes(kc(&[&h, &u256(k as u64)])[24..].try_into().unwrap()) as usize) & (c0 - 1);
        tv.extend_from_slice(&tl[j0]); path.extend(ttree.path(j0)); cv.extend_from_slice(&cl[j0]); path.extend(ctree.path(j0));
        let mut j = j0;
        for i in 0..fri_trees.len() { let c = fri_leaves[i].len(); let leaf = j % c; fv.extend_from_slice(&fri_leaves[i][leaf]); path.extend(fri_trees[i].path(leaf)); j = leaf; }
    }
    let prove_s = t0.elapsed().as_secs_f64();
    let hx = |v: &[F]| v.iter().map(|x| format!("\"{}\"", x.hex())).collect::<Vec<_>>().join(",");
    let hh = |v: &[H32]| v.iter().map(|x| format!("\"0x{}\"", x.iter().map(|b| format!("{:02x}", b)).collect::<String>())).collect::<Vec<_>>().join(",");
    let json = format!("{{\"logT\":{},\"nQueries\":{},\"powBits\":{},\"pub\":[{}],\"rootTrace\":{},\"rootComp\":{},\"ood\":[{}],\"friRoots\":[{}],\"finalCoeffs\":[{}],\"nonce\":{},\"traceVals\":[{}],\"compVals\":[{}],\"friVals\":[{}],\"path\":[{}]}}",
        log_t, nq, pow_bits, hx(&[a0, b0, b_last]), hh(&[ttree.root()]), hh(&[ctree.root()]), hx(&ood), hh(&fri_roots), hx(fin), nonce, hx(&tv), hx(&cv), hx(&fv), hh(&path));
    std::fs::write(out, json).unwrap();
    let raw = 32 * (3 + 2 + 5 + fri_roots.len() + fin.len() + tv.len() + cv.len() + fv.len() + path.len()) + 8;
    println!("{{\"logT\":{},\"logN\":{},\"Q\":{},\"pow\":{},\"cheat\":{},\"friFolds\":{},\"friRoots\":{},\"finalLen\":{},\"h_low\":{},\"final_low\":{},\"proof_bytes_raw\":{},\"threads\":{},\"lde_s\":{:.3},\"core_s\":{:.3},\"pow_s\":{:.3},\"prove_s\":{:.3}}}",
        log_t, log_n, nq, pow_bits, cheat, nf, fri_roots.len(), dl, h_low, final_low, raw, rayon::current_num_threads(), t_lde, t_core, t_pow, prove_s);
}
