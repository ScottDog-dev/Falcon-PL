//! Falcon PQ STARK verifier, M2c (adds calldata packing: FRI values the verifier knows are omitted). M2b: proof-size and prover-RAM work on the toy AIR.
//! - Merkle multi-proofs (shared upper levels, de-duplicated query leaves) for every tree
//! - configurable blowup (16/32/64)
//! - query-range chunks for a staged multi-transaction submit
//! - lower RAM: no materialised leaf copies, no domain/denominator arrays, no composition interpolation,
//!   DEEP values computed inside the first FRI fold (never stored)
//! AIR: a' = b ; b' = a*b + a + b ; a[0]=a0, b[0]=b0, b[T-1]=bLast. Matches StarkVerifierV3.sol. Local test only.
use rayon::prelude::*;
use sha3::{Digest, Keccak256};
use std::time::Instant;

type H32 = [u8; 32];
const P: [u64; 4] = [1, 0, 0, 0x0800000000000011];
const PM2: [u64; 4] = [u64::MAX, u64::MAX, u64::MAX, 0x0800000000000010];
const LOG_FOLD: u32 = 3;
const FOLD: usize = 8;
const MIN_FINAL: usize = 16;
const CH: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
struct F([u64; 4]);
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
fn from_hash(h: &H32) -> F { let mut l = [0u64; 4]; for i in 0..4 { l[i] = u64::from_be_bytes(h[(3 - i) * 8..(4 - i) * 8].try_into().unwrap()); } l[3] &= (1u64 << 59) - 1; F(l).mul(r2()) }
fn root_of_unity(lg: u32) -> F { let pm1 = [0u64, 0, 0, 0x0800000000000011]; let mut e = [0u64; 4];
    for i in 0..4 { let lo = pm1[i] >> lg; let hi = if i < 3 && lg > 0 { pm1[i + 1] << (64 - lg) } else { 0 }; e[i] = lo | hi; } fe(3).pow(&e) }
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
fn batch_inv_inplace(v: &mut [F]) { let mut pre = Vec::with_capacity(v.len()); let mut acc = one(); for x in v.iter() { pre.push(acc); acc = acc.mul(*x); }
    let mut inv = acc.inv(); for i in (0..v.len()).rev() { let x = v[i]; v[i] = pre[i].mul(inv); inv = inv.mul(x); } }
fn horner(c: &[F], x: F) -> F { let mut r = F::default(); for k in (0..c.len()).rev() { r = r.mul(x).add(c[k]); } r }
fn coset_eval(coeffs: &[F], s: F, wn: F, n: usize) -> Vec<F> { let mut a = vec![F::default(); n]; let mut sp = one(); for k in 0..coeffs.len() { a[k] = coeffs[k].mul(sp); sp = sp.mul(s); } ntt(&mut a, wn); a }
fn coset_interp(evals: &[F], s: F, wn: F) -> Vec<F> { let n = evals.len(); let mut a = evals.to_vec(); ntt(&mut a, wn.inv()); let ninv = fe(n as u64).inv(); let sinv = s.inv(); let mut sp = ninv; for k in 0..n { a[k] = a[k].mul(sp); sp = sp.mul(sinv); } a }

struct Tree { levels: Vec<Vec<H32>> }
fn merkle(leaves: Vec<H32>) -> Tree { let mut levels = vec![leaves]; while levels.last().unwrap().len() > 1 { let l = levels.last().unwrap(); let nx: Vec<H32> = l.par_chunks(2).map(|c| kc(&[&c[0], &c[1]])).collect(); levels.push(nx); } Tree { levels } }
impl Tree {
    fn root(&self) -> H32 { self.levels.last().unwrap()[0] }
    /// Merkle multi-proof for sorted unique leaf indices (same algorithm as the verifier).
    fn multiproof(&self, idx: &[usize]) -> Vec<H32> { let mut cur = idx.to_vec(); let mut out = vec![];
        for d in 0..self.levels.len() - 1 { let mut nxt = vec![]; let mut i = 0;
            while i < cur.len() { let id = cur[i]; if id & 1 == 0 && i + 1 < cur.len() && cur[i + 1] == id + 1 { i += 2; } else { out.push(self.levels[d][id ^ 1]); i += 1; } nxt.push(id >> 1); }
            cur = nxt; } out }
}
/// leaf j of a column set over a domain with C leaves: values at j + t*C, t = 0..7, columns interleaved
fn leaf_vals(cols: &[&[F]], c: usize, j: usize) -> Vec<F> { let mut v = Vec::with_capacity(FOLD * cols.len()); for t in 0..FOLD { for col in cols { v.push(col[j + t * c]); } } v }
fn leaf_hash_cols(cols: &[&[F]], c: usize, j: usize) -> H32 { let mut b = Vec::with_capacity(FOLD * cols.len() * 32); for t in 0..FOLD { for col in cols { b.extend_from_slice(&col[j + t * c].be()); } } kc(&[&b]) }
fn commit(cols: &[&[F]], c: usize) -> Tree { merkle((0..c).into_par_iter().map(|j| leaf_hash_cols(cols, c, j)).collect()) }
fn fold8(v: &[F; 8], r: F, zinv: &[F; 8], inv8: F) -> F { let mut acc = F::default();
    for m in (0..FOLD).rev() { let mut a = F::default(); for t in 0..FOLD { a = a.add(v[t].mul(zinv[(t * m) & 7])); } acc = acc.mul(r).add(a); } acc.mul(inv8) }
fn fold_layer(cur: &[F], s: F, w: F, beta: F, zinv: &[F; 8], inv8: F) -> Vec<F> {
    let c = cur.len() / FOLD; let sinv = s.inv(); let winv = w.inv();
    let mut out = vec![F::default(); c];
    out.par_chunks_mut(CH).enumerate().for_each(|(ci, o)| { let j0 = ci * CH; let mut yinv = sinv.mul(winv.pow_u(j0 as u64));
        for (k, e) in o.iter_mut().enumerate() { let j = j0 + k; let mut v = [F::default(); 8]; for t in 0..FOLD { v[t] = cur[j + t * c]; } *e = fold8(&v, beta.mul(yinv), zinv, inv8); yinv = yinv.mul(winv); } });
    out
}
fn sorted_unique(mut v: Vec<usize>) -> Vec<usize> { v.sort(); v.dedup(); v }
fn hx(v: &[F]) -> String { v.iter().map(|x| format!("\"{}\"", x.hex())).collect::<Vec<_>>().join(",") }
fn hh(v: &[H32]) -> String { v.iter().map(|x| format!("\"0x{}\"", x.iter().map(|b| format!("{:02x}", b)).collect::<String>())).collect::<Vec<_>>().join(",") }
fn rss_kb() -> u64 { std::fs::read_to_string("/proc/self/status").ok().and_then(|s| s.lines().find(|l| l.starts_with("VmHWM")).map(|l| l.split_whitespace().nth(1).unwrap().parse().unwrap())).unwrap_or(0) }

fn main() {
    init_r2();
    let args: Vec<String> = std::env::args().collect();
    let log_t: u32 = args[1].parse().unwrap(); let nq: usize = args[2].parse().unwrap(); let pow_bits: u32 = args[3].parse().unwrap();
    let lb: u32 = args[4].parse().unwrap(); let out = &args[5];
    let cheat = args.iter().any(|a| a == "--cheat"); let selfcheck = args.iter().any(|a| a == "--selfcheck");
    let chunks: usize = args.iter().position(|a| a == "--chunks").map(|i| args[i + 1].parse().unwrap()).unwrap_or(1);
    let t0 = Instant::now();
    let t = 1usize << log_t; let bl = 1usize << lb; let log_n = log_t + lb; let n = 1usize << log_n; let c0 = n / FOLD;
    let (a0, b0) = (fe(1), fe(2));
    let mut a = vec![F::default(); t]; let mut b = vec![F::default(); t]; a[0] = a0; b[0] = b0;
    for i in 0..t - 1 { a[i + 1] = b[i]; b[i + 1] = a[i].mul(b[i]).add(a[i]).add(b[i]); }
    if cheat { b[t / 2] = b[t / 2].add(one()); }
    let b_last = b[t - 1];
    let wt = root_of_unity(log_t); let wn = root_of_unity(log_n); let s = fe(3); let g_last = wt.inv();
    let ac = coset_interp(&a, one(), wt); let bc = coset_interp(&b, one(), wt); drop(a); drop(b);
    let ae = coset_eval(&ac, s, wn, n); let be = coset_eval(&bc, s, wn, n);
    let ttree = commit(&[&ae, &be], c0);
    let mut h = kc(&[&u256(log_t as u64), &a0.be(), &b0.be(), &b_last.be(), &ttree.root()]);
    let alpha: Vec<F> = (0..5).map(|k| from_hash(&kc(&[&h, &u256(k)]))).collect();
    // composition H on the LDE domain, chunk by chunk (domain points and inverses are never stored globally)
    let st = s.pow_u(t as u64); let wnt = wn.pow_u(t as u64);
    let zt_inv: Vec<F> = (0..bl as u64).map(|i| st.mul(wnt.pow_u(i)).sub(one()).inv()).collect();
    let mut hv = vec![F::default(); n];
    hv.par_chunks_mut(CH).enumerate().for_each(|(ci, o)| { let base = ci * CH; let mut x = s.mul(wn.pow_u(base as u64));
        let mut xs = Vec::with_capacity(o.len()); let mut den = Vec::with_capacity(2 * o.len());
        for _ in 0..o.len() { xs.push(x); den.push(x.sub(one())); den.push(x.sub(g_last)); x = x.mul(wn); }
        batch_inv_inplace(&mut den);
        for k in 0..o.len() { let i = base + k; let (xv, av, bv) = (xs[k], ae[i], be[i]); let an = ae[(i + bl) % n]; let bn = be[(i + bl) % n];
            let zinv = xv.sub(g_last).mul(zt_inv[i % bl]); let i1 = den[2 * k]; let il = den[2 * k + 1];
            o[k] = alpha[0].mul(an.sub(bv)).mul(zinv).add(alpha[1].mul(bn.sub(av.mul(bv)).sub(av).sub(bv)).mul(zinv))
                .add(alpha[2].mul(av.sub(a0)).mul(i1)).add(alpha[3].mul(bv.sub(b0)).mul(i1)).add(alpha[4].mul(bv.sub(b_last)).mul(il)); } });
    let ctree = commit(&[&hv], c0);
    h = kc(&[&h, &ctree.root()]);
    let z = from_hash(&kc(&[&h, &u256(100)])); let gz = wt.mul(z);
    let (az, bz, agz, bgz) = (horner(&ac, z), horner(&bc, z), horner(&ac, gz), horner(&bc, gz));
    // H(z) from the AIR formula (equals the committed polynomial at z for an honest trace)
    let hz = { let zt = z.pow_u(t as u64); let zinv = z.sub(g_last).mul(zt.sub(one()).inv()); let i1 = z.sub(one()).inv(); let il = z.sub(g_last).inv();
        alpha[0].mul(agz.sub(bz)).mul(zinv).add(alpha[1].mul(bgz.sub(az.mul(bz)).sub(az).sub(bz)).mul(zinv)).add(alpha[2].mul(az.sub(a0)).mul(i1)).add(alpha[3].mul(bz.sub(b0)).mul(i1)).add(alpha[4].mul(bz.sub(b_last)).mul(il)) };
    let mut h_low = None;
    if selfcheck { let hc = coset_interp(&hv, s, wn); let low = hc[t..].iter().all(|x| *x == F::default()); assert!(cheat || (low && horner(&hc[..t], z) == hz)); h_low = Some(low); }
    let ood = [az, bz, agz, bgz, hz];
    let mut ob = vec![]; ob.extend_from_slice(&h); for v in &ood { ob.extend_from_slice(&v.be()); } h = kc(&[&ob]);
    let gamma: Vec<F> = (0..5).map(|k| from_hash(&kc(&[&h, &u256(k)]))).collect();
    let mut nf = 0usize; while (t >> (LOG_FOLD as usize * (nf + 1))) >= MIN_FINAL { nf += 1; }
    let zeta = root_of_unity(3); let zi = zeta.inv(); let mut zinv8 = [one(); 8]; let mut zf = [one(); 8];
    for k in 1..8 { zinv8[k] = zinv8[k - 1].mul(zi); zf[k] = zf[k - 1].mul(zeta); } let inv8 = fe(8).inv();
    let beta0 = from_hash(&kc(&[&h, &u256(200)]));
    // first FRI fold straight from the DEEP composition (DEEP values are not stored)
    let mut cur = vec![F::default(); c0];
    cur.par_chunks_mut(CH).enumerate().for_each(|(ci, o)| { let j0 = ci * CH; let mut y = s.mul(wn.pow_u(j0 as u64));
        let mut den = Vec::with_capacity(17 * o.len());
        for _ in 0..o.len() { for tt in 0..8 { let x = y.mul(zf[tt]); den.push(x.sub(z)); den.push(x.sub(gz)); } den.push(y); y = y.mul(wn); }
        batch_inv_inplace(&mut den);
        for k in 0..o.len() { let j = j0 + k; let d = &den[17 * k..17 * k + 17]; let mut v = [F::default(); 8];
            for tt in 0..8 { let i = j + tt * c0; let (av, bv, hh_) = (ae[i], be[i], hv[i]);
                v[tt] = gamma[0].mul(av.sub(az)).add(gamma[2].mul(bv.sub(bz))).add(gamma[4].mul(hh_.sub(hz))).mul(d[2 * tt])
                    .add(gamma[1].mul(av.sub(agz)).add(gamma[3].mul(bv.sub(bgz))).mul(d[2 * tt + 1])); }
            o[k] = fold8(&v, beta0.mul(d[16]), &zinv8, inv8); } });
    let (mut sc, mut wc) = (s.pow_u(8), wn.pow_u(8));
    let mut fri_trees: Vec<Tree> = vec![]; let mut fri_layers: Vec<Vec<F>> = vec![]; let mut fri_roots = vec![];
    for _i in 1..nf {
        let c = cur.len() / FOLD; let tr = commit(&[&cur], c);
        h = kc(&[&h, &tr.root()]); let beta = from_hash(&h); fri_roots.push(tr.root());
        let nx = fold_layer(&cur, sc, wc, beta, &zinv8, inv8); sc = sc.pow_u(8); wc = wc.pow_u(8);
        fri_trees.push(tr); fri_layers.push(std::mem::replace(&mut cur, nx));
    }
    let dl = t >> (LOG_FOLD as usize * nf);
    let fc = coset_interp(&cur, sc, wc);
    let final_low = fc[dl..].iter().all(|x| *x == F::default());
    if !cheat { assert!(final_low, "final poly too long"); }
    let fin = &fc[..dl];
    let mut fb = vec![]; fb.extend_from_slice(&h); for v in fin { fb.extend_from_slice(&v.be()); } h = kc(&[&fb]);
    let nonce: u64 = (0u64..).find(|nn| { let hp = kc(&[&h, &nn.to_be_bytes()]); pow_bits == 0 || (u64::from_be_bytes(hp[..8].try_into().unwrap()) >> (64 - pow_bits)) == 0 }).unwrap();
    h = kc(&[&h, &nonce.to_be_bytes()]);
    let qs: Vec<usize> = (0..nq).map(|k| (u64::from_be_bytes(kc(&[&h, &u256(k as u64)])[24..].try_into().unwrap()) as usize) & (c0 - 1)).collect();
    let prove_s = t0.elapsed().as_secs_f64();
    let header = format!("\"logT\":{},\"logBlowup\":{},\"nQueries\":{},\"powBits\":{},\"pub\":[{}],\"rootTrace\":{},\"rootComp\":{},\"ood\":[{}],\"friRoots\":[{}],\"finalCoeffs\":[{}],\"nonce\":{}",
        log_t, lb, nq, pow_bits, hx(&[a0, b0, b_last]), hh(&[ttree.root()]), hh(&[ctree.root()]), hx(&ood), hh(&fri_roots), hx(fin), nonce);
    let header_bytes = 32 * (3 + 2 + 5 + fri_roots.len() + fin.len()) + 8 + 64;
    let mut ranges = vec![]; for ci in 0..chunks { ranges.push((ci * nq / chunks, (ci + 1) * nq / chunks)); }
    let mut sizes = vec![];
    for (ci, (k0, k1)) in ranges.iter().enumerate() {
        let idx = sorted_unique(qs[*k0..*k1].to_vec());
        let mut tv = vec![]; let mut cv = vec![];
        for &u in &idx { tv.extend(leaf_vals(&[&ae, &be], c0, u)); cv.extend(leaf_vals(&[&hv], c0, u)); }
        let tn = ttree.multiproof(&idx); let cn = ctree.multiproof(&idx);
        let mut fv = vec![]; let mut fnodes = vec![]; let mut cur_idx = idx.clone();
        for i in 0..fri_trees.len() { let c = fri_layers[i].len() / FOLD; let lv = sorted_unique(cur_idx.iter().map(|j| j & (c - 1)).collect());
            let lgc = c.trailing_zeros();
            for &u in &lv { let mut known = 0u32; for &j in &cur_idx { if j & (c - 1) == u { known |= 1 << (j >> lgc); } }
                let vals = leaf_vals(&[&fri_layers[i]], c, u); for t in 0..FOLD { if (known >> t) & 1 == 0 { fv.push(vals[t]); } } }
            fnodes.extend(fri_trees[i].multiproof(&lv)); cur_idx = lv; }
        let body = format!("\"k0\":{},\"k1\":{},\"traceVals\":[{}],\"traceNodes\":[{}],\"compVals\":[{}],\"compNodes\":[{}],\"friVals\":[{}],\"friNodes\":[{}]",
            k0, k1, hx(&tv), hh(&tn), hx(&cv), hh(&cn), hx(&fv), hh(&fnodes));
        let fname = if chunks == 1 { out.clone() } else { format!("{}.c{}.json", out.trim_end_matches(".json"), ci) };
        std::fs::write(&fname, format!("{{{},{}}}", header, body)).unwrap();
        sizes.push(header_bytes + 64 + 32 * (tv.len() + tn.len() + cv.len() + cn.len() + fv.len() + fnodes.len()));
    }
    println!("{{\"logT\":{},\"logBlowup\":{},\"logN\":{},\"Q\":{},\"pow\":{},\"cheat\":{},\"chunks\":{},\"friFolds\":{},\"finalLen\":{},\"h_low\":{:?},\"final_low\":{},\"proof_bytes\":{:?},\"proof_bytes_total\":{},\"threads\":{},\"prove_s\":{:.3},\"peak_rss_mb\":{}}}",
        log_t, lb, log_n, nq, pow_bits, cheat, chunks, nf, dl, h_low, final_low, sizes, sizes.iter().sum::<usize>(), rayon::current_num_threads(), prove_s, rss_kb() / 1024);
}
