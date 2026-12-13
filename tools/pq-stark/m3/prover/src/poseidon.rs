//! Starknet Poseidon (Hades permutation, width 3, rate 2, 8 full + 83 partial rounds, x^3) over our field
//! (Stark252 is the Starknet field, so the production Starknet parameters apply unchanged).
//! - perm / hash2 / hash_many match poseidon-py (Starknet reference) on known vectors
//! - kc_p: byte-level hash used when FPL_HASH=poseidon (Merkle nodes = hash2, leaves = hash_many, transcript = tagged)
//! - AIR piece: one row per round, 92 rows per permutation, 3 state columns + 5 preprocessed (round keys, full, active)
use super::*;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::OnceLock;
include!("poseidon_rk.rs");
pub static PERMS: AtomicU64 = AtomicU64::new(0);
pub fn cf(l: &[u64; 4]) -> F { F(*l).mul(r2()) }
fn rk() -> &'static Vec<[F; 3]> { static R: OnceLock<Vec<[F; 3]>> = OnceLock::new(); R.get_or_init(|| RK.iter().map(|r| [cf(&r[0]), cf(&r[1]), cf(&r[2])]).collect()) }
pub fn is_full(r: usize) -> bool { r < 4 || r >= 87 }
pub fn mds(t: [F; 3]) -> [F; 3] { let s = t[0].add(t[1]).add(t[2]); [s.add(t[0].add(t[0])), s.sub(t[1].add(t[1])), s.sub(t[2].add(t[2]).add(t[2]))] }
fn cube(x: F) -> F { x.mul(x).mul(x) }
pub fn round(s: [F; 3], r: usize) -> [F; 3] { let k = &rk()[r]; let mut t = [s[0].add(k[0]), s[1].add(k[1]), s[2].add(k[2])];
    if is_full(r) { t = [cube(t[0]), cube(t[1]), cube(t[2])]; } else { t[2] = cube(t[2]); } mds(t) }
pub fn perm(mut s: [F; 3]) -> [F; 3] { PERMS.fetch_add(1, Relaxed); for r in 0..91 { s = round(s, r); } s }
pub fn hash2(x: F, y: F) -> F { perm([x, y, fe(2)])[0] }
pub fn hash_many(v: &[F]) -> F { let mut vals = v.to_vec(); vals.push(one()); if vals.len() % 2 == 1 { vals.push(F::default()); }
    let mut st = [F::default(); 3]; for b in vals.chunks(2) { st = perm([st[0].add(b[0]), st[1].add(b[1]), st[2]]); } st[0] }
pub fn h2f(h: &H32) -> F { canon_from(h).expect("canonical") }
fn canon_from(ch: &[u8]) -> Option<F> { let mut l = [0u64; 4]; for i in 0..4 { l[i] = u64::from_be_bytes(ch[(3 - i) * 8..(4 - i) * 8].try_into().unwrap()); } if geq(&l) { None } else { Some(F(l).mul(r2())) } }
/// Mode A (every part is 32-byte canonical field elements): hash2 for two elements (Merkle nodes), hash_many otherwise.
/// Mode B (labels, nonces, raw bytes): [len, 31-byte chunks...] per part, then hash2(MARKER, hash_many(..)).
pub fn kc_p(parts: &[&[u8]]) -> H32 {
    let mut el = vec![]; let mut field = true;
    'o: for p in parts { if p.len() % 32 != 0 { field = false; break; } for ch in p.chunks(32) { match canon_from(ch) { Some(f) => el.push(f), None => { field = false; break 'o; } } } }
    let out = if field { if el.len() == 2 { hash2(el[0], el[1]) } else { hash_many(&el) } } else {
        let mut e = vec![]; for p in parts { e.push(fe(p.len() as u64)); for ch in p.chunks(31) { let mut b = [0u8; 32]; b[32 - ch.len()..].copy_from_slice(ch); e.push(canon_from(&b).unwrap()); } }
        hash2(fe(0x66706c2d6d33), hash_many(&e)) };
    out.be()
}
// ---------------- AIR ----------------
pub const PR: usize = 92; // rows per permutation (91 rounds + output row)
pub fn trace(inputs: &[[F; 3]], t: usize) -> (Vec<Vec<F>>, Vec<Vec<F>>, Vec<[F; 3]>) {
    let mut s = vec![vec![F::default(); t]; 3]; let mut pre = vec![vec![F::default(); t]; 5]; let mut outs = vec![];
    for (p, inp) in inputs.iter().enumerate() { let mut st = *inp; for r in 0..PR { let row = p * PR + r; for i in 0..3 { s[i][row] = st[i]; }
        if r < 91 { for i in 0..3 { pre[i][row] = rk()[r][i]; } pre[3][row] = if is_full(r) { one() } else { F::default() }; pre[4][row] = one(); st = round(st, r); } } outs.push(st); }
    (s, pre, outs)
}
pub fn eval(s: &[F], sn: &[F], pre: &[F], g: &mut Vec<F>) { g.clear(); let (full, act) = (pre[3], pre[4]); let nf = one().sub(full);
    let t = [s[0].add(pre[0]), s[1].add(pre[1]), s[2].add(pre[2])];
    let sb = [full.mul(cube(t[0])).add(nf.mul(t[0])), full.mul(cube(t[1])).add(nf.mul(t[1])), cube(t[2])]; let m = mds(sb);
    for i in 0..3 { g.push(act.mul(sn[i].sub(m[i]))); } }
pub fn check(s: &[Vec<F>], pre: &[Vec<F>], t: usize) -> usize { let mut g = vec![]; let mut bad = 0;
    for i in 0..t - 1 { let r = |c: &[Vec<F>], k: usize| -> Vec<F> { c.iter().map(|x| x[k]).collect() }; eval(&r(s, i), &r(s, i + 1), &r(pre, i), &mut g); bad += g.iter().filter(|v| **v != F::default()).count(); } bad }
pub fn bench(nperm: usize, lb: u32) -> String {
    let inputs: Vec<[F; 3]> = (0..nperm).map(|i| [fe(i as u64), fe(7), fe(11)]).collect(); let t = (nperm * PR).next_power_of_two(); let (s, pre, _) = trace(&inputs, t);
    let t0 = Instant::now(); let lt = t.trailing_zeros(); let n = t << lb; let c0 = n / FOLD; let wt = root_of_unity(lt); let wn = root_of_unity(lt + lb); let sh = fe(3); let gl = wt.inv(); let bl = 1usize << lb;
    let lde = |cols: &Vec<Vec<F>>| -> Vec<Vec<F>> { cols.par_iter().map(|c| coset_eval(&coset_interp(c, one(), wt), sh, wn, n)).collect() };
    let sl = lde(&s); let tr = commit(&sl.iter().map(|c| &c[..]).collect::<Vec<_>>(), c0); let t_commit = t0.elapsed().as_secs_f64();
    let pl = lde(&pre); let alpha = from_hash(&kc(&[&tr.root()]));
    let hv: Vec<F> = (0..n).into_par_iter().map(|i| { let j = (i + bl) % n; let x = sh.mul(wn.pow_u(i as u64)); let zt = x.pow_u(t as u64).sub(one());
        let d = x.sub(gl).mul(zt.inv()); let mut g = vec![]; eval(&[sl[0][i], sl[1][i], sl[2][i]], &[sl[0][j], sl[1][j], sl[2][j]], &[pl[0][i], pl[1][i], pl[2][i], pl[3][i], pl[4][i]], &mut g);
        g[0].add(alpha.mul(g[1])).add(alpha.mul(alpha).mul(g[2])).mul(d) }).collect();
    let hc = coset_interp(&hv, sh, wn); let hi = hc[4 * t..].iter().filter(|v| **v != F::default()).count();
    format!("{{\"piece\":\"poseidon\",\"perms\":{nperm},\"rows\":{t},\"state_cols\":3,\"preprocessed_cols\":5,\"constraints\":3,\"max_deg\":5,\"lde\":{n},\"t_lde_commit_s\":{t_commit:.3},\"t_total_s\":{:.3},\"deg_ok\":{},\"peak_rss_mb\":{}}}", t0.elapsed().as_secs_f64(), hi == 0, rss_kb() / 1024)
}
pub fn run_tests() -> usize { let mut fails = 0; let mut t = |name: String, ok: bool| { if !ok { fails += 1; } println!("{} {name}", if ok { "PASS" } else { "FAIL" }); };
    for (i, (a, b)) in VPERM.iter().enumerate() { let o = perm([cf(&a[0]), cf(&a[1]), cf(&a[2])]); t(format!("permutation vector {i} == poseidon-py hades_permutation"), (0..3).all(|k| o[k] == cf(&b[k]))); }
    for (i, (x, y, h)) in VH2.iter().enumerate() { t(format!("poseidon_hash vector {i}"), hash2(cf(x), cf(y)) == cf(h)); }
    for (i, (v, h)) in VHM.iter().enumerate() { let vv: Vec<F> = v.iter().map(cf).collect(); t(format!("poseidon_hash_many len {i}"), hash_many(&vv) == cf(h)); }
    let inputs: Vec<[F; 3]> = (0..5).map(|i| [fe(i), fe(2 * i + 1), fe(99)]).collect(); let tt = (5 * PR).next_power_of_two(); let (s, pre, outs) = trace(&inputs, tt);
    t(format!("AIR honest 5 perms: violations={}", check(&s, &pre, tt)), check(&s, &pre, tt) == 0);
    t("AIR outputs (row 91 of each block) == perm()".into(), (0..5).all(|p| (0..3).all(|k| s[k][p * PR + 91] == outs[p][k] && outs[p][k] == perm(inputs[p])[k])));
    let mut s2 = s.clone(); s2[1][PR + 40] = s2[1][PR + 40].add(one()); t(format!("AIR tampered partial-round state rejected: violations={}", check(&s2, &pre, tt)), check(&s2, &pre, tt) > 0);
    let mut s3 = s.clone(); s3[0][2 * PR + 91] = s3[0][2 * PR + 91].add(one()); t(format!("AIR tampered output rejected: violations={}", check(&s3, &pre, tt)), check(&s3, &pre, tt) > 0);
    let mut p2 = pre.clone(); p2[3][PR + 50] = one(); t(format!("AIR wrong round type rejected: violations={}", check(&s, &p2, tt)), check(&s, &p2, tt) > 0);
    fails }
