//! M3 Keccak-f[1600] piece (SHAKE256 hash-to-point). One row = one round; rows chain continuously
//! (a SHAKE256 squeeze applies f to the previous state, and a 132-byte nonce||msg fits one 136-byte block,
//! so a signature's 11 permutations are 264 consecutive rounds). Columns per row: A (1600 state bits), C (320 column
//! parities), B (1600 bits after theta+rho+pi). Round-constant bits are 7 periodic (preprocessed) columns.
//! Constraints: C parity (deg 3) + booleanity, B = rho/pi(theta(A,C)) (deg 3), A' = chi(B) ^ RC (deg 4), row 0 = absorbed block.
use super::*;
const RHO: [[u32; 5]; 5] = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]; // RHO[x][y]
fn rc_bit(t: usize) -> u64 { let mut r: u8 = 1; for _ in 0..(t % 255) { let hi = r & 0x80; r <<= 1; if hi != 0 { r ^= 0x71; } } (r & 1) as u64 }
pub fn rc(i: usize) -> u64 { let mut v = 0u64; for j in 0..7 { v |= rc_bit(j + 7 * i) << ((1u32 << j) - 1); } v }
pub const NA: usize = 1600; pub const NC: usize = 320; pub const KW: usize = NA + NC + NA; // 3520
fn ia(x: usize, y: usize, z: usize) -> usize { (x + 5 * y) * 64 + z }
fn ic(x: usize, z: usize) -> usize { NA + x * 64 + z }
fn ib(x: usize, y: usize, z: usize) -> usize { NA + NC + (x + 5 * y) * 64 + z }
pub fn round(a: &[u64; 25], r: usize) -> ([u64; 5], [u64; 25], [u64; 25]) {
    let mut c = [0u64; 5]; for x in 0..5 { c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20]; }
    let mut b = [0u64; 25];
    for x in 0..5 { let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1); for y in 0..5 { b[y + 5 * ((2 * x + 3 * y) % 5)] = (a[x + 5 * y] ^ d).rotate_left(RHO[x][y]); } }
    let mut o = [0u64; 25]; for y in 0..5 { for x in 0..5 { o[x + 5 * y] = b[x + 5 * y] ^ (!b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]); } } o[0] ^= rc(r); (c, b, o)
}
pub fn absorb_block(input: &[u8]) -> [u64; 25] { assert!(input.len() < 136); let mut blk = [0u8; 200]; blk[..input.len()].copy_from_slice(input); blk[input.len()] ^= 0x1F; blk[135] ^= 0x80;
    let mut s = [0u64; 25]; for i in 0..25 { s[i] = u64::from_le_bytes(blk[8 * i..8 * i + 8].try_into().unwrap()); } s }
pub fn trace(input: &[u8], t: usize, out_len: usize) -> (Vec<Vec<F>>, Vec<u8>) {
    let mut cols = vec![vec![F::default(); t]; KW]; let mut st = absorb_block(input); let mut out = vec![]; let o1 = one();
    for row in 0..t { if row > 0 && row % 24 == 0 && out.len() < out_len { for i in 0..17 { out.extend_from_slice(&st[i].to_le_bytes()); } }
        let (c, b, nx) = round(&st, row % 24);
        for l in 0..25 { for z in 0..64 { if (st[l] >> z) & 1 == 1 { cols[l * 64 + z][row] = o1; } if (b[l] >> z) & 1 == 1 { cols[NA + NC + l * 64 + z][row] = o1; } } }
        for x in 0..5 { for z in 0..64 { if (c[x] >> z) & 1 == 1 { cols[ic(x, z)][row] = o1; } } } st = nx; }
    out.truncate(out_len); (cols, out)
}
pub fn rc_cols(t: usize) -> Vec<Vec<F>> { (0..7).map(|j| (0..t).map(|row| fe((rc(row % 24) >> ((1u32 << j) - 1)) & 1)).collect()).collect() }
// constraint groups: all rows, transitions, first row; inp = absorbed block bits (first-row boundary)
pub fn eval(m: &[F], mn: &[F], rcv: &[F], inp: &[F], g: &mut [Vec<F>; 3]) {
    for x in g.iter_mut() { x.clear(); } let (two, four) = (fe(2), fe(4));
    for x in 0..5 { for z in 0..64 { let mut s = F::default(); for y in 0..5 { s = s.add(m[ia(x, y, z)]); } let c = m[ic(x, z)]; let d = s.sub(c);
        g[0].push(d.mul(d.sub(two)).mul(d.sub(four))); g[0].push(c.mul(c).sub(c)); } }
    for x in 0..5 { for z in 0..64 { let (c1, c2) = (m[ic((x + 4) % 5, z)], m[ic((x + 1) % 5, (z + 63) % 64)]); let d = c1.add(c2).sub(two.mul(c1).mul(c2));
        for y in 0..5 { let a = m[ia(x, y, z)]; let th = a.add(d).sub(two.mul(a).mul(d)); let (bx, by) = (y, (2 * x + 3 * y) % 5);
            g[0].push(m[ib(bx, by, (z + RHO[x][y] as usize) % 64)].sub(th)); } } }
    for y in 0..5 { for x in 0..5 { for z in 0..64 { let (b0, b1, b2) = (m[ib(x, y, z)], m[ib((x + 1) % 5, y, z)], m[ib((x + 2) % 5, y, z)]);
        let t = one().sub(b1).mul(b2); let mut chi = b0.add(t).sub(two.mul(b0).mul(t));
        if x == 0 && y == 0 { if let Some(j) = [0usize, 1, 3, 7, 15, 31, 63].iter().position(|p| *p == z) { let r = rcv[j]; chi = chi.add(r).sub(two.mul(chi).mul(r)); } }
        g[1].push(mn[ia(x, y, z)].sub(chi)); } } }
    for i in 0..NA { g[2].push(m[i].sub(inp[i])); }
}
pub fn check(cols: &[Vec<F>], inp: &[F], t: usize) -> usize { let rcc = rc_cols(t); let mut g: [Vec<F>; 3] = Default::default(); let mut bad = 0; let z = F::default();
    for i in 0..t { let j = (i + 1) % t; let m: Vec<F> = cols.iter().map(|c| c[i]).collect(); let mn: Vec<F> = cols.iter().map(|c| c[j]).collect(); let r: Vec<F> = rcc.iter().map(|c| c[i]).collect();
        eval(&m, &mn, &r, inp, &mut g); bad += g[0].iter().filter(|v| **v != z).count(); if i < t - 1 { bad += g[1].iter().filter(|v| **v != z).count(); } if i == 0 { bad += g[2].iter().filter(|v| **v != z).count(); } } bad }
pub fn inp_bits(input: &[u8]) -> Vec<F> { let s = absorb_block(input); (0..NA).map(|i| fe((s[i / 64] >> (i % 64)) & 1)).collect() }
pub fn bench(cols: Vec<Vec<F>>, inp: &[F], t: usize, lb: u32) -> String {
    let t0 = Instant::now(); let lt = t.trailing_zeros(); let n = t << lb; let c0 = n / FOLD; let wt = root_of_unity(lt); let wn = root_of_unity(lt + lb); let s = fe(3); let gl = wt.inv(); let bl = 1usize << lb;
    let lde = |cols: &Vec<Vec<F>>| -> Vec<Vec<F>> { cols.par_iter().map(|c| coset_eval(&coset_interp(c, one(), wt), s, wn, n)).collect() };
    let ml = lde(&cols); drop(cols); let tr = commit(&ml.iter().map(|c| &c[..]).collect::<Vec<_>>(), c0); let _ = tr.root(); let t_commit = t0.elapsed().as_secs_f64();
    let rl = lde(&rc_cols(t)); let alpha = from_hash(&kc(&[&tr.root()]));
    let hv: Vec<F> = (0..n).into_par_iter().map(|i| { let j = (i + bl) % n; let x = s.mul(wn.pow_u(i as u64)); let zt = x.pow_u(t as u64).sub(one()); let zi = zt.inv();
        let den = [zi, x.sub(gl).mul(zi), x.sub(one()).inv()]; let m: Vec<F> = ml.iter().map(|c| c[i]).collect(); let mn: Vec<F> = ml.iter().map(|c| c[j]).collect(); let r: Vec<F> = rl.iter().map(|c| c[i]).collect();
        let mut g: [Vec<F>; 3] = Default::default(); eval(&m, &mn, &r, inp, &mut g); let mut acc = F::default(); let mut ap = one();
        for q in 0..3 { let mut sg = F::default(); for v in &g[q] { sg = sg.add(v.mul(ap)); ap = ap.mul(alpha); } acc = acc.add(sg.mul(den[q])); } acc }).collect();
    let hc = coset_interp(&hv, s, wn); let hi = hc[3 * t..].iter().filter(|v| **v != F::default()).count(); let ncons = { let mut g: [Vec<F>; 3] = Default::default(); let zz = vec![F::default(); KW]; eval(&zz, &zz, &[F::default(); 7], inp, &mut g); g.iter().map(|x| x.len()).sum::<usize>() };
    format!("{{\"piece\":\"keccak-f\",\"rows\":{t},\"main_cols\":{KW},\"periodic_cols\":7,\"constraints\":{ncons},\"lde\":{n},\"t_lde_commit_s\":{t_commit:.3},\"t_total_s\":{:.3},\"deg_ok\":{},\"high_coeffs_nonzero\":{hi},\"layer0_leaf_bytes\":{},\"peak_rss_mb\":{}}}", t0.elapsed().as_secs_f64(), hi == 0, 8 * 32 * (KW + 3), rss_kb() / 1024)
}
