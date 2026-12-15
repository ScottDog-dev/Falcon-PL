//! M4 outer circuit, I/O wiring (trace level): chains Poseidon permutation blocks into the inner verifier's
//! Merkle work - leaf sponges (hash_many) and authentication paths (hash2) for every opened leaf of every query -
//! and binds each path's final output to the inner commitment roots (public inputs).
//! Block = 128 rows (91 rounds, idle rows 91..126 hold the output, row 127 is the hand-off row).
//! Columns: s0..s2 state, a0 a1 block inputs, op flags new/abs/ml/mr, end flags e0..e2, roots R0..R2 (15) +
//! periodic: rk0..2, full, act, idle, last (7).
//! Hand-off constraints at row 127 -> next row 0, by the next block's op:
//!   new: s' = (a0', a1', 0)   abs: s' = s + (a0', a1', 0)   ml: s' = (s0, a0', 2)   mr: s' = (a0', s0, 2)
//!   end_k: s0 = R_k at row 127 ; R_k constant and = public root k at row 0.
//! Layout flags (new/abs/path/end) are fixed by the inner proof's shape and are checked here against the layout
//! (i.e. they are meant as preprocessed columns); the ml/mr direction is a witness bit (to be tied to the
//! in-circuit query index once the transcript is in-circuit). Local test only.
use super::*;
pub const OP_NEW: usize = 0; pub const OP_ABS: usize = 1; pub const OP_ML: usize = 2; pub const OP_MR: usize = 3;
#[derive(Clone)] pub struct Blk { pub op: usize, pub a: [F; 2], pub end: Option<usize> }
pub fn blocks(p: &Proof) -> Vec<Blk> { let mut b = vec![];
    for q in &p.q { for (k, vals, path) in [(0usize, &q.mv, &q.mp), (1, &q.av, &q.ap), (2, &q.cv, &q.cp)] {
        let mut v = vals.clone(); v.push(one()); if v.len() % 2 == 1 { v.push(F::default()); }
        for (bi, ch) in v.chunks(2).enumerate() { b.push(Blk { op: if bi == 0 { OP_NEW } else { OP_ABS }, a: [ch[0], ch[1]], end: None }); }
        for (d, sib) in path.iter().enumerate() { b.push(Blk { op: if (q.j >> d) & 1 == 0 { OP_ML } else { OP_MR }, a: [poseidon::h2f(sib), F::default()], end: if d + 1 == path.len() { Some(k) } else { None } }); } } }
    b }
/// the fixed layout the verifier expects: per block (is_new, is_abs, is_path, end)
pub fn layout(p: &Proof) -> Vec<(usize, Option<usize>)> { blocks(p).iter().map(|b| (if b.op >= OP_ML { 2 } else { b.op }, b.end)).collect() }
pub const W: usize = 15;
pub fn trace(bl: &[Blk], roots: &[F; 3]) -> (Vec<Vec<F>>, usize) {
    let nb = bl.len().next_power_of_two().max(2); let t = nb * 128; let mut c = vec![vec![F::default(); t]; W];
    let mut out = [F::default(); 3];
    for bi in 0..nb { let pad = Blk { op: OP_NEW, a: [F::default(); 2], end: None }; let b = if bi < bl.len() { &bl[bi] } else { &pad };
        let mut st = match b.op { OP_NEW => [b.a[0], b.a[1], F::default()], OP_ABS => [out[0].add(b.a[0]), out[1].add(b.a[1]), out[2]], OP_ML => [out[0], b.a[0], fe(2)], _ => [b.a[0], out[0], fe(2)] };
        for r in 0..128 { let row = bi * 128 + r; for i in 0..3 { c[i][row] = st[i]; } c[3][row] = b.a[0]; c[4][row] = b.a[1]; c[5 + b.op][row] = one();
            if let Some(k) = b.end { c[9 + k][row] = one(); } for k in 0..3 { c[12 + k][row] = roots[k]; } if r < 91 { st = poseidon::round(st, r); } }
        out = st; }
    (c, nb)
}
/// trace-domain constraint check; returns the number of violated constraints (0 = accept)
pub fn check(c: &[Vec<F>], roots: &[F; 3], lay: &[(usize, Option<usize>)]) -> usize {
    let t = c[0].len(); let mut bad = 0; let z = F::default(); let two = fe(2);
    let mut v = |x: F| { if x != z { bad += 1; } };
    for i in 0..t { let r = i % 128; let (s, a) = ([c[0][i], c[1][i], c[2][i]], [c[3][i], c[4][i]]); let f: Vec<F> = (5..12).map(|k| c[k][i]).collect();
        for x in &f { v(x.mul(*x).sub(*x)); } v(f[0].add(f[1]).add(f[2]).add(f[3]).sub(one()));
        if i == 0 { for k in 0..3 { v(c[12 + k][0].sub(roots[k])); } v(f[0].sub(one())); v(s[0].sub(a[0])); v(s[1].sub(a[1])); v(s[2]); }
        // layout (preprocessed) flags
        let bi = i / 128; let (lk, le) = if bi < lay.len() { lay[bi] } else { (0, None) };
        let want = [lk == 0, lk == 1, lk == 2]; v(f[0].sub(fe(want[0] as u64))); v(f[1].sub(fe(want[1] as u64))); v(f[2].add(f[3]).sub(fe(want[2] as u64)));
        for k in 0..3 { v(f[4 + k].sub(fe((le == Some(k)) as u64))); }
        if i + 1 == t { continue; } let j = i + 1; let sn = [c[0][j], c[1][j], c[2][j]]; let an = [c[3][j], c[4][j]]; let fnx: Vec<F> = (5..12).map(|k| c[k][j]).collect();
        for k in 0..3 { v(c[12 + k][j].sub(c[12 + k][i])); }
        if r < 91 { let o = poseidon::round(s, r); for k in 0..3 { v(sn[k].sub(o[k])); } }
        else if r < 127 { for k in 0..3 { v(sn[k].sub(s[k])); } }
        if r < 127 { for k in 0..7 { v(fnx[k].sub(f[k])); } v(an[0].sub(a[0])); v(an[1].sub(a[1])); }
        else { for k in 0..3 { v(f[4 + k].mul(s[0].sub(c[12 + k][i]))); }
            let (nw, ab, ml, mr) = (fnx[0], fnx[1], fnx[2], fnx[3]);
            v(nw.mul(sn[0].sub(an[0])).add(ab.mul(sn[0].sub(s[0]).sub(an[0]))).add(ml.mul(sn[0].sub(s[0]))).add(mr.mul(sn[0].sub(an[0]))));
            v(nw.mul(sn[1].sub(an[1])).add(ab.mul(sn[1].sub(s[1]).sub(an[1]))).add(ml.mul(sn[1].sub(an[0]))).add(mr.mul(sn[1].sub(s[0]))));
            v(nw.mul(sn[2]).add(ab.mul(sn[2].sub(s[2]))).add(ml.add(mr).mul(sn[2].sub(two)))); } }
    bad
}
