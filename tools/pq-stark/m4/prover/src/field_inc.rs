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
#[repr(C)]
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
#[cfg(gpu)] extern "C" { fn fpl_gpu_ntt(a: *mut F, w: *const F, one: *const F, n: usize, lg: i32) -> i32; fn fpl_gpu_grind(h32: *const u8, pow_bits: i32, out: *mut u64) -> i32; }
#[cfg(gpu)] static GPU_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
#[allow(dead_code)] fn gpu_on() -> bool { static G: std::sync::OnceLock<bool> = std::sync::OnceLock::new(); *G.get_or_init(|| std::env::var("FPL_GPU").map(|v| v == "1").unwrap_or(false)) }
#[allow(dead_code)] fn gpu_ntt_min() -> usize { std::env::var("FPL_GPU_NTT_MIN").ok().and_then(|v| v.parse().ok()).unwrap_or(1usize << 16) }
fn ntt(a: &mut [F], w: F) {
    #[cfg(gpu)] { if a.len() >= gpu_ntt_min() && gpu_on() { let _g = GPU_LOCK.lock().unwrap(); let o = one(); let chk: Option<Vec<F>> = if std::env::var("FPL_GPU_VERIFY").is_ok() { Some(a.to_vec()) } else { None };
            let rc = unsafe { fpl_gpu_ntt(a.as_mut_ptr(), &w, &o, a.len(), a.len().trailing_zeros() as i32) }; assert_eq!(rc, 0, "gpu ntt");
            if let Some(mut c) = chk { drop(_g); ntt_cpu(&mut c, w); let bad = c.iter().zip(a.iter()).filter(|(p, q)| p != q).count(); eprintln!("GPUVERIFY n=2^{} mismatches={}", a.len().trailing_zeros(), bad); if bad > 0 { a.copy_from_slice(&c); } }
            return; } }
    ntt_cpu(a, w)
}
fn ntt_cpu(a: &mut [F], w: F) {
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

/// FM-29 self-test: FPL_GPU_SELFTEST=lo..hi compares the GPU NTT with the CPU NTT on pseudo-random input for each size 2^lg.
#[allow(dead_code)] fn gpu_selftest() { let Ok(v) = std::env::var("FPL_GPU_SELFTEST") else { return };
    let (lo, hi): (u32, u32) = { let p: Vec<u32> = v.split("..").map(|x| x.parse().unwrap()).collect(); (p[0], p[1]) };
    for lg in lo..=hi { let n = 1usize << lg; let w = root_of_unity(lg);
        let mut x = 0x9e3779b97f4a7c15u64; let a: Vec<F> = (0..n).map(|_| { x ^= x << 13; x ^= x >> 7; x ^= x << 17; fe(x) }).collect();
        let mut c = a.clone(); let t = Instant::now(); ntt_cpu(&mut c, w); let tc = t.elapsed().as_secs_f64();
        let mut g = a.clone(); let t = Instant::now(); ntt(&mut g, w); let tg = t.elapsed().as_secs_f64();
        let bad = c.iter().zip(g.iter()).filter(|(p, q)| p != q).count();
        eprintln!("SELFTEST lg={} cpu_s={:.3} gpu_s={:.3} mismatches={}", lg, tc, tg, bad); }
    #[cfg(gpu)] for (i, pb) in [8u32, 12, 16, 20, 24].iter().enumerate() { let h = kc(&[&[i as u8; 7]]);
        let t = Instant::now(); let mut cpu = 0u64; let mut base = 0u64; loop { if let Some(x) = (base..base + 65536).into_par_iter().find_first(|nn| { let hp = kc(&[&h, &nn.to_be_bytes()]); (u64::from_be_bytes(hp[..8].try_into().unwrap()) >> (64 - pb)) == 0 }) { cpu = x; break; } base += 65536; } let tc = t.elapsed().as_secs_f64();
        let t = Instant::now(); let mut g = 0u64; let rc = unsafe { fpl_gpu_grind(h.as_ptr(), *pb as i32, &mut g) }; let tg = t.elapsed().as_secs_f64();
        let hp = kc(&[&h, &g.to_be_bytes()]); let gz = u64::from_be_bytes(hp[..8].try_into().unwrap()).leading_zeros();
        eprintln!("GRINDTEST pow={} rc={} cpu_nonce={} gpu_nonce={} gpu_lz={} cpu_s={:.3} gpu_s={:.3}", pb, rc, cpu, g, gz, tc, tg); }
    std::process::exit(0); }
