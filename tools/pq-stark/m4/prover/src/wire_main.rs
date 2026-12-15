//! Falcon PQ STARK, M4 slice 4: the wired outer circuit (Poseidon blocks chained into the inner verifier's Merkle
//! work) proven for an on-chain verifier (StarkVerifierW.sol). Block = 128 rows: 91 rounds, idle 91..126, hand-off 127.
//! Committed witness (6): s0 s1 s2 a0 a1 d   (d = Merkle direction bit, witness)
//! Preprocessed setup (6): new abs path e0 e1 e2 - fixed by the inner proof's shape; committed once in a setup tree
//!   whose root is a constant of the verifier contract (not prover-chosen).
//! Periodic (6, period 128, not committed): rk0..2 full act last; idle = 1 - act - last.
//! Constraints over x^T - 1 (14): act*(s' - MDS(sbox(s+rk))) [3]; idle*(s' - s) [3]; (1-last)*(a0'-a0, a1'-a1, d'-d) [3];
//!   d(d-1); last * hand-off by the next block's op (new: s'=(a0',a1',0); abs: s'=s+(a0',a1',0);
//!   path: d'=0 -> (s0,a0',2), d'=1 -> (a0',s0,2)) [3]; last*(e0(s0-R0)+e1(s0-R1)+e2(s0-R2)) [1], R = public roots.
//! Boundary at row 0 (divisor x-1): s0=a0, s1=a1, s2=0. Composition deg < 4T, split H0..H3.
//! Streamed prover as v0.5 (coset by coset, GPU NTT if linked). Local test only.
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
// c, n: 12 values (s0 s1 s2 a0 a1 d new abs path e0 e1 e2) at x and at g*x
fn cons(c: &[F], n: &[F], p: &[F; 6], rt: &[F; 3], al: &[F]) -> F {
    let (full, act, last) = (p[3], p[4], p[5]); let idle = one().sub(act).sub(last); let nl = one().sub(last); let nf = one().sub(full);
    let t = [c[0].add(p[0]), c[1].add(p[1]), c[2].add(p[2])];
    let m = mds([full.mul(cube(t[0])).add(nf.mul(t[0])), full.mul(cube(t[1])).add(nf.mul(t[1])), cube(t[2])]);
    let mut v = [F::default(); 14];
    for k in 0..3 { v[k] = act.mul(n[k].sub(m[k])); v[3 + k] = idle.mul(n[k].sub(c[k])); }
    v[6] = nl.mul(n[3].sub(c[3])); v[7] = nl.mul(n[4].sub(c[4])); v[8] = nl.mul(n[5].sub(c[5]));
    v[9] = c[5].mul(c[5]).sub(c[5]);
    let (nw, ab, pa, dn) = (n[6], n[7], n[8], n[5]); let nd = one().sub(dn);
    v[10] = last.mul(nw.mul(n[0].sub(n[3])).add(ab.mul(n[0].sub(c[0]).sub(n[3]))).add(pa.mul(nd.mul(n[0].sub(c[0])).add(dn.mul(n[0].sub(n[3]))))));
    v[11] = last.mul(nw.mul(n[1].sub(n[4])).add(ab.mul(n[1].sub(c[1]).sub(n[4]))).add(pa.mul(nd.mul(n[1].sub(n[3])).add(dn.mul(n[1].sub(c[0]))))));
    v[12] = last.mul(nw.mul(n[2]).add(ab.mul(n[2].sub(c[2]))).add(pa.mul(n[2].sub(fe(2)))));
    v[13] = last.mul(c[9].mul(c[0].sub(rt[0])).add(c[10].mul(c[0].sub(rt[1]))).add(c[11].mul(c[0].sub(rt[2]))));
    let mut acc = F::default(); for k in 0..14 { acc = acc.add(al[k].mul(v[k])); } acc }
fn bnd(c: &[F], al: &[F]) -> F { al[14].mul(c[0].sub(c[3])).add(al[15].mul(c[1].sub(c[4]))).add(al[16].mul(c[2])) }
fn main() {
    init_r2();
    let args: Vec<String> = std::env::args().collect();
    let dump = &args[1]; let nq: usize = args[2].parse().unwrap(); let pow_bits: u32 = args[3].parse().unwrap();
    let lb: u32 = args[4].parse().unwrap(); let out = &args[5];
    let cheat = args.iter().any(|a| a == "--cheat");
    let chunks: usize = args.iter().position(|a| a == "--chunks").map(|i| args[i + 1].parse().unwrap()).unwrap_or(1);
    let t0 = Instant::now();
    let txt = std::fs::read_to_string(dump).unwrap(); let mut lines = txt.lines();
    let rl: Vec<F> = lines.next().unwrap().split_whitespace().skip(1).map(pf).collect(); let roots = [rl[0], rl[1], rl[2]];
    let mut bk: Vec<(usize, usize, F, F)> = lines.filter(|l| !l.trim().is_empty()).map(|l| { let p: Vec<&str> = l.split_whitespace().collect();
        (p[0].parse().unwrap(), p[1].parse().unwrap(), pf(p[2]), pf(p[3])) }).collect();
    let nblk = bk.len();
    if cheat { bk[5].3 = bk[5].3.add(one()); }
    let nb = bk.len().next_power_of_two().max(2); while bk.len() < nb { bk.push((0, 9, F::default(), F::default())); }
    let t = nb * 128; let log_t = t.trailing_zeros();
    let bl = 1usize << lb; let log_n = log_t + lb; let n = 1usize << log_n; let c0 = n / FOLD;
    let rk: Vec<[F; 3]> = RK.iter().map(|r| [cf(&r[0]), cf(&r[1]), cf(&r[2])]).collect();
    let mut pvals = vec![vec![F::default(); 128]; 6];
    for r in 0..91 { for k in 0..3 { pvals[k][r] = rk[r][k]; } pvals[3][r] = if is_full(r) { one() } else { F::default() }; pvals[4][r] = one(); }
    pvals[5][127] = one();
    let pco: Vec<Vec<F>> = pvals.iter().map(|v| coset_interp(v, one(), root_of_unity(7))).collect();
    let mut cols = vec![vec![F::default(); t]; 6]; let mut pre = vec![vec![F::default(); t]; 6];
    let mut outs = [F::default(); 3];
    for (bi, &(op, end, a0, a1)) in bk.iter().enumerate() {
        let d = if op == 3 { one() } else { F::default() };
        let mut st = match op { 0 => [a0, a1, F::default()], 1 => [outs[0].add(a0), outs[1].add(a1), outs[2]], 2 => [outs[0], a0, fe(2)], _ => [a0, outs[0], fe(2)] };
        for r in 0..128 { let row = bi * 128 + r; for i in 0..3 { cols[i][row] = st[i]; } cols[3][row] = a0; cols[4][row] = a1; cols[5][row] = d;
            pre[if op >= 2 { 2 } else { op }][row] = one(); if end < 3 { pre[3 + end][row] = one(); }
            if r < 91 { st = round(st, r, &rk); } }
        outs = st; }
    let wt = root_of_unity(log_t); let wn = root_of_unity(log_n); let s = fe(3);
    let tco: Vec<Vec<F>> = cols.par_iter().map(|c| coset_interp(c, one(), wt)).collect(); drop(cols);
    let prco: Vec<Vec<F>> = pre.par_iter().map(|c| coset_interp(c, one(), wt)).collect(); drop(pre);
    let tq = t / 8;
    let coset_vals = |co: &[&Vec<F>], r: usize| -> Vec<Vec<F>> { let sh = s.mul(wn.pow_u(r as u64)); co.iter().map(|c| coset_eval(c, sh, wt, t)).collect() };
    let leaf_h = |v: &Vec<Vec<F>>, mp: usize| -> H32 { let mut b = Vec::with_capacity(8 * v.len() * 32); for tt in 0..8 { for c in v { b.extend_from_slice(&c[mp + tt * tq].be()); } } kc(&[&b]) };
    let mk_tree = |co: &Vec<Vec<F>>| -> Tree { let rf: Vec<&Vec<F>> = co.iter().collect(); let mut lf = vec![[0u8; 32]; c0];
        for r in 0..bl { let v = coset_vals(&rf, r); let hs: Vec<H32> = (0..tq).into_par_iter().map(|mp| leaf_h(&v, mp)).collect(); for (mp, x) in hs.into_iter().enumerate() { lf[r + bl * mp] = x; } }
        merkle(lf) };
    let ptree = mk_tree(&prco); let ttree = mk_tree(&tco);
    let mut h = kc(&[&u256(log_t as u64), &roots[0].be(), &roots[1].be(), &roots[2].be(), &ptree.root(), &ttree.root()]);
    let alpha: Vec<F> = (0..17).map(|k| from_hash(&kc(&[&h, &u256(k)]))).collect();
    let n8 = 8 * t; let w8 = wn.pow_u((bl / 8) as u64);
    let te: Vec<Vec<F>> = tco.iter().chain(prco.iter()).collect::<Vec<_>>().par_iter().map(|c| coset_eval(c, s, w8, n8)).collect();
    let ep = (t / 128) as u64; let (sp, wp) = (s.pow_u(ep), w8.pow_u(ep));
    let ptab: Vec<[F; 6]> = (0..1024u64).into_par_iter().map(|q| { let y = sp.mul(wp.pow_u(q)); let mut o = [F::default(); 6]; for k in 0..6 { o[k] = horner(&pco[k], y); } o }).collect();
    let (stt, w8t) = (s.pow_u(t as u64), w8.pow_u(t as u64));
    let zi8: Vec<F> = (0..8u64).map(|q| stt.mul(w8t.pow_u(q)).sub(one()).inv()).collect();
    let mut hv = vec![F::default(); n8];
    hv.par_chunks_mut(CH).enumerate().for_each(|(ci, o)| { let q0 = ci * CH; let mut x = s.mul(w8.pow_u(q0 as u64)); let mut den = Vec::with_capacity(o.len());
        for _ in 0..o.len() { den.push(x.sub(one())); x = x.mul(w8); } batch_inv_inplace(&mut den);
        for k in 0..o.len() { let q = q0 + k; let j = (q + 8) % n8;
            let c: Vec<F> = (0..12).map(|i| te[i][q]).collect(); let nx: Vec<F> = (0..12).map(|i| te[i][j]).collect();
            o[k] = cons(&c, &nx, &ptab[q % 1024], &roots, &alpha).mul(zi8[q % 8]).add(bnd(&c, &alpha).mul(den[k])); } });
    drop(te);
    let hc = coset_interp(&hv, s, w8); drop(hv);
    let h_low = hc[4 * t..].iter().all(|x| *x == F::default());
    let hpc: Vec<Vec<F>> = (0..4).map(|k| hc[k * t..(k + 1) * t].to_vec()).collect(); drop(hc);
    let ctree = mk_tree(&hpc);
    h = kc(&[&h, &ctree.root()]);
    let z = from_hash(&kc(&[&h, &u256(100)])); let gz = wt.mul(z);
    let allc: Vec<&Vec<F>> = tco.iter().chain(prco.iter()).collect();
    let mut ood = vec![]; for c in &allc { ood.push(horner(c, z)); } for c in &allc { ood.push(horner(c, gz)); } for k in 0..4 { ood.push(horner(&hpc[k], z)); }
    let mut ob = vec![]; ob.extend_from_slice(&h); for v in &ood { ob.extend_from_slice(&v.be()); } h = kc(&[&ob]);
    let gamma: Vec<F> = (0..28).map(|k| from_hash(&kc(&[&h, &u256(k)]))).collect();
    let mut nf = 0usize; while (t >> (LOG_FOLD as usize * (nf + 1))) >= MIN_FINAL { nf += 1; }
    let zeta = root_of_unity(3); let zi = zeta.inv(); let mut zinv8 = [one(); 8]; let mut zf = [one(); 8];
    for k in 1..8 { zinv8[k] = zinv8[k - 1].mul(zi); zf[k] = zf[k - 1].mul(zeta); } let inv8 = fe(8).inv();
    let beta0 = from_hash(&kc(&[&h, &u256(200)]));
    let mut cur = vec![F::default(); c0];
    let aref: Vec<&Vec<F>> = tco.iter().chain(prco.iter()).chain(hpc.iter()).collect();
    for r in 0..bl { let v = coset_vals(&aref, r); let y0 = s.mul(wn.pow_u(r as u64));
        let mut res = vec![F::default(); tq];
        res.par_chunks_mut(CH).enumerate().for_each(|(ci, o)| { let m0 = ci * CH; let mut y = y0.mul(wt.pow_u(m0 as u64));
            let mut den = Vec::with_capacity(17 * o.len());
            for _ in 0..o.len() { for tt in 0..8 { let x = y.mul(zf[tt]); den.push(x.sub(z)); den.push(x.sub(gz)); } den.push(y); y = y.mul(wt); }
            batch_inv_inplace(&mut den);
            for k in 0..o.len() { let mp = m0 + k; let d = &den[17 * k..17 * k + 17]; let mut vv = [F::default(); 8];
                for tt in 0..8 { let m = mp + tt * tq; let mut u = F::default(); let mut w = F::default();
                    for c in 0..12 { u = u.add(gamma[2 * c].mul(v[c][m].sub(ood[c]))); w = w.add(gamma[2 * c + 1].mul(v[c][m].sub(ood[12 + c]))); }
                    for c in 0..4 { u = u.add(gamma[24 + c].mul(v[12 + c][m].sub(ood[24 + c]))); }
                    vv[tt] = u.mul(d[2 * tt]).add(w.mul(d[2 * tt + 1])); }
                o[k] = fold8(&vv, beta0.mul(d[16]), &zinv8, inv8); } });
        for (mp, x) in res.into_iter().enumerate() { cur[r + bl * mp] = x; } }
    let (mut sc, mut wc) = (s.pow_u(8), wn.pow_u(8));
    let mut fri_trees: Vec<Tree> = vec![]; let mut fri_layers: Vec<Vec<F>> = vec![]; let mut fri_roots = vec![];
    for _i in 1..nf { let c = cur.len() / FOLD; let tr = commit(&[&cur], c);
        h = kc(&[&h, &tr.root()]); let beta = from_hash(&h); fri_roots.push(tr.root());
        let nx = fold_layer(&cur, sc, wc, beta, &zinv8, inv8); sc = sc.pow_u(8); wc = wc.pow_u(8);
        fri_trees.push(tr); fri_layers.push(std::mem::replace(&mut cur, nx)); }
    let dl = t >> (LOG_FOLD as usize * nf);
    let fc = coset_interp(&cur, sc, wc); let final_low = fc[dl..].iter().all(|x| *x == F::default()); let fin = &fc[..dl];
    let mut fb = vec![]; fb.extend_from_slice(&h); for v in fin { fb.extend_from_slice(&v.be()); } h = kc(&[&fb]);
    let mut nonce = 0u64; let mut base = 0u64;
    loop { if let Some(x) = (base..base + 65536).into_par_iter().find_first(|nn| { let hp = kc(&[&h, &nn.to_be_bytes()]); pow_bits == 0 || (u64::from_be_bytes(hp[..8].try_into().unwrap()) >> (64 - pow_bits)) == 0 }) { nonce = x; break; } base += 65536; }
    h = kc(&[&h, &nonce.to_be_bytes()]);
    let qs: Vec<usize> = (0..nq).map(|k| (u64::from_be_bytes(kc(&[&h, &u256(k as u64)])[24..].try_into().unwrap()) as usize) & (c0 - 1)).collect();
    let prove_s = t0.elapsed().as_secs_f64();
    let pa: Vec<F> = pco[..3].iter().flatten().cloned().collect(); let pb: Vec<F> = pco[3..].iter().flatten().cloned().collect();
    let header = format!("\"logT\":{},\"logBlowup\":{},\"nQueries\":{},\"powBits\":{},\"pub\":[{}],\"rootPre\":{},\"rootTrace\":{},\"rootComp\":{},\"ood\":[{}],\"friRoots\":[{}],\"finalCoeffs\":[{}],\"nonce\":{},\"periodicA\":[{}],\"periodicB\":[{}]",
        log_t, lb, nq, pow_bits, hx(&roots), hh(&[ptree.root()]), hh(&[ttree.root()]), hh(&[ctree.root()]), hx(&ood), hh(&fri_roots), hx(fin), nonce, hx(&pa), hx(&pb));
    let header_bytes = 32 * (3 + 2 + 28 + fri_roots.len() + fin.len()) + 8 + 64;
    let mut sizes = vec![];
    for ci in 0..chunks { let (k0, k1) = (ci * nq / chunks, (ci + 1) * nq / chunks);
        let idx = sorted_unique(qs[k0..k1].to_vec());
        let mut tv = vec![]; let mut pv = vec![]; let mut cv = vec![];
        for &u in &idx { let y = s.mul(wn.pow_u(u as u64)); let pts: Vec<F> = (0..8).map(|tt| y.mul(zf[tt])).collect();
            let ev: Vec<F> = (0..128).into_par_iter().map(|k| horner(aref[k % 16], pts[k / 16])).collect();
            for tt in 0..8 { for c in 0..6 { tv.push(ev[tt * 16 + c]); } for c in 0..6 { pv.push(ev[tt * 16 + 6 + c]); } for c in 0..4 { cv.push(ev[tt * 16 + 12 + c]); } } }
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
    println!("{{\"logT\":{},\"blocks\":{},\"padded\":{},\"logBlowup\":{},\"Q\":{},\"pow\":{},\"cheat\":{},\"chunks\":{},\"h_low\":{},\"final_low\":{},\"proof_bytes\":{:?},\"prove_s\":{:.3},\"peak_rss_mb\":{}}}",
        log_t, nblk, nb, lb, nq, pow_bits, cheat, chunks, h_low, final_low, sizes, prove_s, rss_kb() / 1024);
}
