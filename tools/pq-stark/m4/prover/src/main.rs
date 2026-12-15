//! Falcon PQ STARK, M4: outer-circuit hash layer = Poseidon permutation AIR, proven for an on-chain verifier
//! (StarkVerifierP.sol). 128 rows per permutation (91 rounds + 37 idle), 3 state columns. Round keys, the
//! full-round flag and the active flag are 5 periodic columns (period 128) that both sides evaluate from fixed
//! coefficients; they are not committed. Constraint: act * (s' - MDS(sbox(s + rk))) = 0, divisor x^T - 1.
//! Composition deg < 4T, split H0..H3. Transcript/FRI identical to M2c (Keccak, fold 8, packed FRI values).
//! v0.5: streamed prover - the LDE is processed coset by coset (bl cosets of size T); composition is computed on an
//! 8T sub-coset only; query openings are evaluated from coefficients. No n-sized column is ever held.
//! NOT the full outer verifier yet: no I/O wiring and no in-circuit DEEP/FRI arithmetic. Local test only.
include!("field_inc.rs");
include!("poseidon_rk.rs");
fn cf(l: &[u64; 4]) -> F { F(*l).mul(r2()) }
fn is_full(r: usize) -> bool { r < 4 || r >= 87 }
fn cube(x: F) -> F { x.mul(x).mul(x) }
fn mds(t: [F; 3]) -> [F; 3] { let s = t[0].add(t[1]).add(t[2]); [s.add(t[0].add(t[0])), s.sub(t[1].add(t[1])), s.sub(t[2].add(t[2]).add(t[2]))] }
fn round(s: [F; 3], r: usize, rk: &[[F; 3]]) -> [F; 3] { let k = &rk[r]; let mut t = [s[0].add(k[0]), s[1].add(k[1]), s[2].add(k[2])];
    if is_full(r) { t = [cube(t[0]), cube(t[1]), cube(t[2])]; } else { t[2] = cube(t[2]); } mds(t) }
fn cons(s: [F; 3], sn: [F; 3], pv: [F; 5], al: &[F]) -> F { let (full, act) = (pv[3], pv[4]); let nf = one().sub(full);
    let t = [s[0].add(pv[0]), s[1].add(pv[1]), s[2].add(pv[2])];
    let m = mds([full.mul(cube(t[0])).add(nf.mul(t[0])), full.mul(cube(t[1])).add(nf.mul(t[1])), cube(t[2])]);
    al[0].mul(sn[0].sub(m[0])).add(al[1].mul(sn[1].sub(m[1]))).add(al[2].mul(sn[2].sub(m[2]))).mul(act) }
fn main() {
    init_r2();
    let args: Vec<String> = std::env::args().collect();
    let log_t: u32 = args[1].parse().unwrap(); let nq: usize = args[2].parse().unwrap(); let pow_bits: u32 = args[3].parse().unwrap();
    let lb: u32 = args[4].parse().unwrap(); let out = &args[5];
    let cheat = args.iter().any(|a| a == "--cheat");
    let chunks: usize = args.iter().position(|a| a == "--chunks").map(|i| args[i + 1].parse().unwrap()).unwrap_or(1);
    let t0 = Instant::now();
    let t = 1usize << log_t; let bl = 1usize << lb; let log_n = log_t + lb; let n = 1usize << log_n; let c0 = n / FOLD; let nperm = t / 128;
    let rk: Vec<[F; 3]> = RK.iter().map(|r| [cf(&r[0]), cf(&r[1]), cf(&r[2])]).collect();
    let mut pvals = vec![vec![F::default(); 128]; 5];
    for r in 0..91 { for k in 0..3 { pvals[k][r] = rk[r][k]; } pvals[3][r] = if is_full(r) { one() } else { F::default() }; pvals[4][r] = one(); }
    let pco: Vec<Vec<F>> = pvals.iter().map(|v| coset_interp(v, one(), root_of_unity(7))).collect();
    let mut cols = vec![vec![F::default(); t]; 3];
    for p in 0..nperm { let mut st = [fe(p as u64 + 1), fe(7), fe(11)]; for r in 0..128 { for i in 0..3 { cols[i][p * 128 + r] = st[i]; } if r < 91 { st = round(st, r, &rk); } } }
    if cheat { cols[1][3 * 128 + 40] = cols[1][3 * 128 + 40].add(one()); }
    let wt = root_of_unity(log_t); let wn = root_of_unity(log_n); let s = fe(3);
    let tco: Vec<Vec<F>> = cols.par_iter().map(|c| coset_interp(c, one(), wt)).collect(); drop(cols);
    // ---- streamed LDE: the n-point LDE is processed as bl cosets of size T; a leaf's 8 points share one coset ----
    let tq = t / 8;
    let coset_vals = |co: &[&Vec<F>], r: usize| -> Vec<Vec<F>> { let sh = s.mul(wn.pow_u(r as u64)); co.iter().map(|c| coset_eval(c, sh, wt, t)).collect() };
    let leaf_h = |v: &Vec<Vec<F>>, mp: usize| -> H32 { let mut b = Vec::with_capacity(8 * v.len() * 32); for tt in 0..8 { for c in v { b.extend_from_slice(&c[mp + tt * tq].be()); } } kc(&[&b]) };
    let tref: Vec<&Vec<F>> = tco.iter().collect();
    let mut tleaf = vec![[0u8; 32]; c0];
    for r in 0..bl { let v = coset_vals(&tref, r); let hs: Vec<H32> = (0..tq).into_par_iter().map(|mp| leaf_h(&v, mp)).collect(); for (mp, x) in hs.into_iter().enumerate() { tleaf[r + bl * mp] = x; } }
    let ttree = merkle(tleaf);
    let pubv = [fe(nperm as u64), F::default(), F::default()];
    let mut h = kc(&[&u256(log_t as u64), &pubv[0].be(), &pubv[1].be(), &pubv[2].be(), &ttree.root()]);
    let alpha: Vec<F> = (0..3).map(|k| from_hash(&kc(&[&h, &u256(k)]))).collect();
    // ---- composition on an 8T sub-coset only (deg H < 4T; the top half doubles as the degree check) ----
    let n8 = 8 * t; let w8 = wn.pow_u((bl / 8) as u64);
    let te: Vec<Vec<F>> = tco.par_iter().map(|c| coset_eval(c, s, w8, n8)).collect();
    let ep = (t / 128) as u64; let (sp, wp) = (s.pow_u(ep), w8.pow_u(ep));
    let ptab: Vec<[F; 5]> = (0..1024u64).into_par_iter().map(|q| { let y = sp.mul(wp.pow_u(q)); let mut o = [F::default(); 5]; for k in 0..5 { o[k] = horner(&pco[k], y); } o }).collect();
    let (stt, w8t) = (s.pow_u(t as u64), w8.pow_u(t as u64));
    let zi8: Vec<F> = (0..8u64).map(|q| stt.mul(w8t.pow_u(q)).sub(one()).inv()).collect();
    let hv: Vec<F> = (0..n8).into_par_iter().map(|q| { let j = (q + 8) % n8;
        cons([te[0][q], te[1][q], te[2][q]], [te[0][j], te[1][j], te[2][j]], ptab[q % 1024], &alpha).mul(zi8[q % 8]) }).collect();
    drop(te);
    let hc = coset_interp(&hv, s, w8); drop(hv);
    let h_low = hc[4 * t..].iter().all(|x| *x == F::default());
    let hpc: Vec<Vec<F>> = (0..4).map(|k| hc[k * t..(k + 1) * t].to_vec()).collect(); drop(hc);
    let cref: Vec<&Vec<F>> = hpc.iter().collect();
    let mut cleaf = vec![[0u8; 32]; c0];
    for r in 0..bl { let v = coset_vals(&cref, r); let hs: Vec<H32> = (0..tq).into_par_iter().map(|mp| leaf_h(&v, mp)).collect(); for (mp, x) in hs.into_iter().enumerate() { cleaf[r + bl * mp] = x; } }
    let ctree = merkle(cleaf);
    h = kc(&[&h, &ctree.root()]);
    let z = from_hash(&kc(&[&h, &u256(100)])); let gz = wt.mul(z);
    let mut ood = vec![]; for k in 0..3 { ood.push(horner(&tco[k], z)); } for k in 0..3 { ood.push(horner(&tco[k], gz)); } for k in 0..4 { ood.push(horner(&hpc[k], z)); }
    let mut ob = vec![]; ob.extend_from_slice(&h); for v in &ood { ob.extend_from_slice(&v.be()); } h = kc(&[&ob]);
    let gamma: Vec<F> = (0..10).map(|k| from_hash(&kc(&[&h, &u256(k)]))).collect();
    let mut nf = 0usize; while (t >> (LOG_FOLD as usize * (nf + 1))) >= MIN_FINAL { nf += 1; }
    let zeta = root_of_unity(3); let zi = zeta.inv(); let mut zinv8 = [one(); 8]; let mut zf = [one(); 8];
    for k in 1..8 { zinv8[k] = zinv8[k - 1].mul(zi); zf[k] = zf[k - 1].mul(zeta); } let inv8 = fe(8).inv();
    let beta0 = from_hash(&kc(&[&h, &u256(200)]));
    let mut cur = vec![F::default(); c0];
    let aref: Vec<&Vec<F>> = tco.iter().chain(hpc.iter()).collect();
    for r in 0..bl { let v = coset_vals(&aref, r); let y0 = s.mul(wn.pow_u(r as u64));
        let mut res = vec![F::default(); tq];
        res.par_chunks_mut(CH).enumerate().for_each(|(ci, o)| { let m0 = ci * CH; let mut y = y0.mul(wt.pow_u(m0 as u64));
            let mut den = Vec::with_capacity(17 * o.len());
            for _ in 0..o.len() { for tt in 0..8 { let x = y.mul(zf[tt]); den.push(x.sub(z)); den.push(x.sub(gz)); } den.push(y); y = y.mul(wt); }
            batch_inv_inplace(&mut den);
            for k in 0..o.len() { let mp = m0 + k; let d = &den[17 * k..17 * k + 17]; let mut vv = [F::default(); 8];
                for tt in 0..8 { let m = mp + tt * tq; let mut u = F::default(); let mut w = F::default();
                    for c in 0..3 { u = u.add(gamma[2 * c].mul(v[c][m].sub(ood[c]))); w = w.add(gamma[2 * c + 1].mul(v[c][m].sub(ood[3 + c]))); }
                    for c in 0..4 { u = u.add(gamma[6 + c].mul(v[3 + c][m].sub(ood[6 + c]))); }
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
    let per: Vec<F> = pco.iter().flatten().cloned().collect();
    let header = format!("\"logT\":{},\"logBlowup\":{},\"nQueries\":{},\"powBits\":{},\"pub\":[{}],\"rootTrace\":{},\"rootComp\":{},\"ood\":[{}],\"friRoots\":[{}],\"finalCoeffs\":[{}],\"nonce\":{},\"periodic\":[{}]",
        log_t, lb, nq, pow_bits, hx(&pubv), hh(&[ttree.root()]), hh(&[ctree.root()]), hx(&ood), hh(&fri_roots), hx(fin), nonce, hx(&per));
    let header_bytes = 32 * (3 + 2 + 10 + fri_roots.len() + fin.len()) + 8 + 64;
    let mut sizes = vec![];
    for ci in 0..chunks { let (k0, k1) = (ci * nq / chunks, (ci + 1) * nq / chunks);
        let idx = sorted_unique(qs[k0..k1].to_vec());
        let mut tv = vec![]; let mut cv = vec![];
        for &u in &idx { let y = s.mul(wn.pow_u(u as u64)); let pts: Vec<F> = (0..8).map(|tt| y.mul(zf[tt])).collect();
            let ev: Vec<F> = (0..56).into_par_iter().map(|k| horner(aref[k % 7], pts[k / 7])).collect();
            for tt in 0..8 { for c in 0..3 { tv.push(ev[tt * 7 + c]); } for c in 0..4 { cv.push(ev[tt * 7 + 3 + c]); } } }
        let tn = ttree.multiproof(&idx); let cn = ctree.multiproof(&idx);
        let mut fv = vec![]; let mut fnodes = vec![]; let mut cur_idx = idx.clone();
        for i in 0..fri_trees.len() { let c = fri_layers[i].len() / FOLD; let lv = sorted_unique(cur_idx.iter().map(|j| j & (c - 1)).collect()); let lgc = c.trailing_zeros();
            for &u in &lv { let mut known = 0u32; for &j in &cur_idx { if j & (c - 1) == u { known |= 1 << (j >> lgc); } }
                let vals = leaf_vals(&[&fri_layers[i]], c, u); for tt in 0..FOLD { if (known >> tt) & 1 == 0 { fv.push(vals[tt]); } } }
            fnodes.extend(fri_trees[i].multiproof(&lv)); cur_idx = lv; }
        let body = format!("\"k0\":{},\"k1\":{},\"traceVals\":[{}],\"traceNodes\":[{}],\"compVals\":[{}],\"compNodes\":[{}],\"friVals\":[{}],\"friNodes\":[{}]", k0, k1, hx(&tv), hh(&tn), hx(&cv), hh(&cn), hx(&fv), hh(&fnodes));
        let fname = if chunks == 1 { out.clone() } else { format!("{}.c{}.json", out.trim_end_matches(".json"), ci) };
        std::fs::write(&fname, format!("{{{},{}}}", header, body)).unwrap();
        sizes.push(header_bytes + 64 + 32 * (tv.len() + tn.len() + cv.len() + cn.len() + fv.len() + fnodes.len())); }
    println!("{{\"logT\":{},\"perms\":{},\"logBlowup\":{},\"Q\":{},\"pow\":{},\"cheat\":{},\"chunks\":{},\"h_low\":{},\"final_low\":{},\"proof_bytes\":{:?},\"prove_s\":{:.3},\"peak_rss_mb\":{}}}",
        log_t, nperm, lb, nq, pow_bits, cheat, chunks, h_low, final_low, sizes, prove_s, rss_kb() / 1024);
}
