// Copyright (c) 2025-2026 Scott Thomas Reynolds. All rights reserved. See LICENSE.
// SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
//! Experiment 3 (Q3) Falcon-512 AIR & witness-extraction edge-case negative tests.

use super::*;

fn make_exact_norm_sig(h: &[i64], target_norm: i64) -> Sig {
    // Construct (s1, s2) with exact squared norm == target_norm and c = (s1 + s2*h) mod q in Z_q[x]/(x^512+1).
    let mut s1 = vec![0i64; NN];
    let s2 = vec![0i64; NN];
    // Greedy sum of squares (Lagrange four-square / small greedy fits in <= 10 coeffs)
    let mut rem = target_norm;
    let mut idx = 0;
    while rem > 0 {
        let mut r = (rem as f64).sqrt() as i64;
        while (r + 1) * (r + 1) <= rem { r += 1; }
        while r * r > rem { r -= 1; }
        assert!(idx < NN);
        s1[idx] = r;
        rem -= r * r;
        idx += 1;
    }
    let norm_check: i64 = s1.iter().map(|x| x * x).sum();
    assert_eq!(norm_check, target_norm);
    // Compute c = (s1 + s2*h) mod q in Z_q[x]/(x^512+1) (here s2=0, so c[i] = s1[i] mod q)
    let c: Vec<i64> = s1.iter().map(|&x| x.rem_euclid(QI)).collect();
    Sig { h: h.to_vec(), c, s1, s2, bound: L2 }
}

fn make_unencodable_s2_sig(h: &[i64]) -> Sig {
    // s2[0] = 2048 (outside Round-3 comp_decode [-2047, 2047]), s1 = 0, c = (s2 * h) mod q.
    // Squared norm = 2048^2 = 4,194,304 <= 34,034,726.
    let s1 = vec![0i64; NN];
    let mut s2 = vec![0i64; NN];
    s2[0] = 2048;
    let mut prod = vec![0i64; 2 * NN];
    for i in 0..NN { for j in 0..NN { prod[i + j] += s2[i] * h[j]; } }
    let c: Vec<i64> = (0..NN).map(|i| (prod[i] - prod[i + NN]).rem_euclid(QI)).collect();
    Sig { h: h.to_vec(), c, s1, s2, bound: L2 }
}

fn h2p_from_raw(raw: &[u16]) -> (Vec<u16>, usize) {
    let mut out = Vec::with_capacity(NN);
    let mut draws = 0usize;
    for &w in raw {
        draws += 1;
        if w < falcon::FIVE_Q as u16 {
            out.push(w % falcon::Q as u16);
            if out.len() == NN { break; }
        }
    }
    (out, draws)
}

pub fn run_edge_tests(base_sigs: &[Sig], raw_v: &[(Vec<u8>, Vec<u8>)]) -> usize {
    let mut fails = 0usize;
    let mut report = |name: &str, ok: bool, detail: &str| {
        if !ok { fails += 1; }
        println!("{} {} :: {}", if ok { "PASS" } else { "FAIL" }, name, detail);
    };

    // ------------------------------------------------------------------
    // 1. Hash-to-point 61,445 (5*12289) rejection boundary & draw cap
    // ------------------------------------------------------------------
    {
        // Boundary: 61,444 accepted as 12,288; 61,445 rejected; 65,535 rejected.
        let mut raw = vec![61445u16, 65535u16, 61444u16];
        raw.extend(std::iter::repeat(1u16).take(800));
        let (c_got, draws) = h2p_from_raw(&raw);
        let mut it = raw.iter();
        let (c_native, _) = falcon::hash_to_point_from(|| *it.next().expect("sample stream exhausted"));
        let ok_b = c_got.len() == NN && c_got[0] == 12288 && c_got[1] == 1 && draws == 514
            && c_native.as_slice() == c_got.as_slice();
        report("h2p_boundary_61445_reject_61444_accept", ok_b,
            &format!("c[0]={} c[1]={} draws={}", c_got[0], c_got[1], draws));

        // More rejections than the former 717-draw limit allowed: native must keep squeezing.
        let mut raw_cap = vec![61445u16; 206];
        raw_cap.extend((0..600).map(|i| (12289 * (i % 5) + (3 * i + 7) % 12289) as u16));
        // Interleave further rejections beyond the old limit as well.
        let mut raw_long = raw_cap[..206].to_vec();
        for i in 0..1200 {
            raw_long.push(if i % 3 == 0 { 65535 } else { raw_cap[206 + i % 600] });
        }
        let mut draws = 0usize;
        let mut it = raw_cap.iter();
        let (c_native, samples) = falcon::hash_to_point_from(|| { draws += 1; *it.next().expect("sample stream exhausted") });
        let (c_ref, _) = h2p_from_raw(&raw_cap);
        let mut it_long = raw_long.iter();
        let (c_long, _) = falcon::hash_to_point_from(|| *it_long.next().expect("sample stream exhausted"));
        let (c_long_ref, _) = h2p_from_raw(&raw_long);

        // Real SHAKE256 stream: compare with an independent reference that doubles the squeezed length.
        let nonce = [7u8; 40];
        let msg = b"fpl-falcon-qc-v2 h2p reference";
        let (c_real, _) = falcon::hash_to_point_ct(&nonce, msg);
        let input = [nonce.as_slice(), msg.as_slice()].concat();
        let bytes = falcon::shake256(&input, 2 * 1434);
        let real_raw: Vec<u16> = bytes.chunks(2).map(|b| u16::from_be_bytes([b[0], b[1]])).collect();
        let (c_real_ref, _) = h2p_from_raw(&real_raw);

        let ok = c_ref.len() == 512 && c_native.as_slice() == c_ref.as_slice() && draws == 718
            && samples[..206].iter().all(|&x| x == falcon::REJECT)
            && c_long_ref.len() == 512 && c_long.as_slice() == c_long_ref.as_slice()
            && c_real_ref.len() == 512 && c_real.as_slice() == c_real_ref.as_slice();
        report("h2p_206_rejections_native_squeezes_to_512", ok,
            &format!("native={} draws={} matches_reference={} interleaved_matches={} shake256_matches={}",
                c_native.len(), draws, c_native.as_slice() == c_ref.as_slice(),
                c_long.as_slice() == c_long_ref.as_slice(), c_real.as_slice() == c_real_ref.as_slice()));
    }

    // ------------------------------------------------------------------
    // 2. AIR negative tests across BitAir, LookupAir, and AggAir
    // ------------------------------------------------------------------
    let sg0 = &base_sigs[0];
    let nz_s1_idx = sg0.s1.iter().position(|&x| x != 0).expect("nonzero s1");
    let nz_s2_idx = sg0.s2.iter().position(|&x| x != 0).expect("nonzero s2");

    for kind in ["bits", "logup", "agg"] {
        let mk_air = |s: Vec<Sig>| -> Box<dyn Air> {
            match kind {
                "bits" => Box::new(BitAir { s }),
                "logup" => Box::new(LookupAir { s }),
                "agg" => Box::new(AggAir { s }),
                _ => unreachable!(),
            }
        };

        // 2a. Dishonest prover accepts w=61445 (forging c[0] -> 0) vs honest public c
        {
            let mut forged = sg0.clone();
            forged.c[0] = (forged.c[0] + 1) % QI; // simulates accepting 61445 or dropping a draw
            // Honest public verifier has sg0; prover uses forged witness
            let honest_air = mk_air(vec![sg0.clone()]);
            let cheat_air = mk_air(vec![forged]);
            let (p, _) = prove(cheat_air.as_ref(), 5, 16, 8);
            let vr = verify(honest_air.as_ref(), &p);
            report(&format!("[{kind}] forged_c_h2p_rejected_by_public_binding"), vr.is_err(), &format!("{:?}", vr.err()));
        }

        // 2b. s1 outside [-6144, 6144]: s1[0] = +6145 (ring eq holds by adjusting c? No, adjust k via ring_kmn, shift s1 by q or set s1[0]=6145 with matching c)
        for &(label, val) in &[("s1_pos_6145", 6145i64), ("s1_neg_6145", -6145i64), ("s1_shift_q", sg0.s1[0] + QI)] {
            let mut bad = sg0.clone();
            bad.s1[0] = val;
            // Recompute c so ring eq holds with valid k, isolating range + norm!
            let mut prod = vec![0i64; 2 * NN];
            for i in 0..NN { for j in 0..NN { prod[i + j] += bad.s2[i] * bad.h[j]; } }
            bad.c[0] = (bad.s1[0] + prod[0] - prod[NN]).rem_euclid(QI);
            let air = mk_air(vec![bad]);
            let tr_bad = check(air.as_ref());
            let (p, dok) = prove(air.as_ref(), 5, 16, 8);
            let vr = verify(air.as_ref(), &p);
            report(&format!("[{kind}] {label}_rejected"), tr_bad > 0 && vr.is_err(),
                &format!("trace_violations={tr_bad} deg_ok={dok} verify={:?}", vr.err()));
        }

        // 2c. Exact norm boundary: L2BOUND (34,034,726) MUST PASS; L2BOUND + 1 (34,034,727) MUST REJECT
        {
            let exact = make_exact_norm_sig(&sg0.h, L2);
            let air_ok = mk_air(vec![exact]);
            let tr_ok = check(air_ok.as_ref());
            let (p_ok, dok_ok) = prove(air_ok.as_ref(), 5, 16, 8);
            let vr_ok = verify(air_ok.as_ref(), &p_ok);
            report(&format!("[{kind}] norm_exact_34034726_accepted"), tr_ok == 0 && dok_ok && vr_ok.is_ok(),
                &format!("trace_violations={tr_ok} deg_ok={dok_ok} verify={:?}", vr_ok));

            let over = make_exact_norm_sig(&sg0.h, L2 + 1);
            let air_over = mk_air(vec![over]);
            let tr_over = check(air_over.as_ref());
            let (p_over, dok_over) = prove(air_over.as_ref(), 5, 16, 8);
            let vr_over = verify(air_over.as_ref(), &p_over);
            report(&format!("[{kind}] norm_bound_plus_1_34034727_rejected"), tr_over > 0 && vr_over.is_err(),
                &format!("trace_violations={tr_over} deg_ok={dok_over} verify={:?}", vr_over.err()));
        }

        // 2d. Single-coefficient sign flips preserving squared norm (s1 and s2)
        {
            let mut flip1 = sg0.clone();
            flip1.s1[nz_s1_idx] = -flip1.s1[nz_s1_idx];
            let air1 = mk_air(vec![flip1]);
            let tr1 = check(air1.as_ref());
            let (p1, dok1) = prove(air1.as_ref(), 5, 16, 8);
            let vr1 = verify(air1.as_ref(), &p1);
            report(&format!("[{kind}] sign_flip_s1_preserves_norm_rejected"), tr1 > 0 && vr1.is_err(),
                &format!("idx={nz_s1_idx} trace_violations={tr1} deg_ok={dok1} verify={:?}", vr1.err()));

            let mut flip2 = sg0.clone();
            flip2.s2[nz_s2_idx] = -flip2.s2[nz_s2_idx];
            let air2 = mk_air(vec![flip2]);
            let tr2 = check(air2.as_ref());
            let (p2, dok2) = prove(air2.as_ref(), 5, 16, 8);
            let vr2 = verify(air2.as_ref(), &p2);
            report(&format!("[{kind}] sign_flip_s2_preserves_norm_rejected"), tr2 > 0 && vr2.is_err(),
                &format!("idx={nz_s2_idx} trace_violations={tr2} deg_ok={dok2} verify={:?}", vr2.err()));
        }

        // 2e. Encoding scope check: s2[0] = 2048 (unencodable in Round-3 666B, |s2|>2047, but valid short vector)
        {
            let unenc = make_unencodable_s2_sig(&sg0.h);
            let air_u = mk_air(vec![unenc]);
            let tr_u = check(air_u.as_ref());
            let (p_u, dok_u) = prove(air_u.as_ref(), 5, 16, 8);
            let vr_u = verify(air_u.as_ref(), &p_u);
            println!("INFO [{kind}] algebraic_existence_s2_2048_unencodable_in_round3 :: trace_violations={tr_u} deg_ok={dok_u} verify={:?}", vr_u);
        }
    }

    // ------------------------------------------------------------------
    // 3. Native Round-3 signature encoding edge cases (falcon.rs)
    // ------------------------------------------------------------------
    {
        let valid_sig = &raw_v[0].1;
        // 3a. Negative zero (-0): sign=1, low7=0, unary '1' -> byte 0x80, then bit 1 -> next byte 0x80...
        let mut neg_zero = vec![0x39u8];
        neg_zero.extend_from_slice(&valid_sig[1..41]); // 40-byte nonce
        // First coeff: 1000_0000 (s=1, m=0), followed by unary '1' bit = 1 -> 0x80, 0x80
        neg_zero.extend_from_slice(&[0x80u8, 0x80u8]);
        neg_zero.extend(std::iter::repeat(0x00u8).take(600));
        let r_nz = falcon::decode_sig(&neg_zero);
        report("encoding_negative_zero_rejected", r_nz.is_err(), &format!("{:?}", r_nz.err()));

        // 3b. Unary coeff overflow (m > 2047: 16 zero bits in unary)
        let mut unary_ovf = vec![0x39u8];
        unary_ovf.extend_from_slice(&valid_sig[1..41]);
        unary_ovf.extend_from_slice(&[0x00u8, 0x00u8, 0x00u8, 0x80u8]); // s=0, low7=0, 16 zero bits before '1'
        unary_ovf.extend(std::iter::repeat(0x00u8).take(600));
        let r_uo = falcon::decode_sig(&unary_ovf);
        report("encoding_unary_coeff_gt_2047_rejected", r_uo.is_err(), &format!("{:?}", r_uo.err()));

        // 3c. Non-zero trailing bits in last byte
        let mut bad_bits = valid_sig.clone();
        let last = bad_bits.len() - 1;
        bad_bits[last] ^= 0x01; // flip LSB
        let r_bb = falcon::decode_sig(&bad_bits);
        report("encoding_trailing_nonzero_bit_rejected", r_bb.is_err(), &format!("{:?}", r_bb.err()));

        // 3d. Trailing zero padding bytes (e.g., padded to 666 bytes)
        let mut padded = valid_sig.clone();
        padded.push(0x00);
        let r_pad = falcon::decode_sig(&padded);
        report("encoding_trailing_zero_pad_rejected", r_pad.is_err(), &format!("{:?}", r_pad.err()));

        // 3e. Total length > 666 bytes (unary length > 5,000 bits, each coeff valid <= 2047)
        // Each coeff: 8 bits (0x00) + 15 zero bits + 1 one bit = 24 bits = 3 bytes -> m = 15*128 = 1920 <= 2047!
        // 512 coeffs * 3 bytes = 1,536 bytes + 41 header/nonce = 1,577 bytes > 666 bytes!
        let mut over_666 = vec![0x39u8];
        over_666.extend_from_slice(&valid_sig[1..41]);
        for _ in 0..NN {
            over_666.extend_from_slice(&[0x00u8, 0x00u8, 0x01u8]);
        }
        let r_666 = falcon::decode_sig(&over_666);
        report("encoding_over_666_bytes_rejected", r_666.is_err(), &format!("len={} err={:?}", over_666.len(), r_666.err()));
    }

    fails
}
