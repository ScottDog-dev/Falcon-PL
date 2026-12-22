"""Reference FRI folding, 6 commit-round Merkle roots, and final_poly verifier."""
import struct
from keccak_ref import keccak256
from koalabear import (
    P, R, G_SHIFT, TWO_ADIC_GEN, MAIN_W, QUOT_N, PRE_W, PERM_W,
    f_inv, ef_zero, ef_from_f, ef_add, ef_sub, ef_scale, ef_mul, ef_pow, ef_inv,
    to_mont, bitrev, Challenger, load_seeds, get_vectors,
)


def fold_row(index: int, log_h: int, log_arity: int, beta, evals):
    s = pow(TWO_ADIC_GEN[log_h + log_arity], bitrev(index, log_h), P)
    if log_arity == 1:
        lo, hi = evals
        return ef_add(
            ef_scale(ef_add(lo, hi), f_inv(2)),
            ef_scale(ef_mul(ef_sub(lo, hi), beta), f_inv((2 * s) % P)),
        )
    else:
        arity = 1 << log_arity
        g_a = TWO_ADIC_GEN[log_arity]
        xs = [(s * pow(g_a, bitrev(k, log_arity), P)) % P for k in range(arity)]
        s8 = pow(s, arity, P)
        b8 = ef_pow(beta, arity)
        num = ef_sub(b8, ef_from_f(s8))
        inv_8s8 = f_inv((arity * s8) % P)
        acc = ef_zero()
        for k in range(arity):
            acc = ef_add(
                acc,
                ef_mul(ef_scale(evals[k], xs[k]), ef_inv(ef_sub(beta, ef_from_f(xs[k])))),
            )
        return ef_mul(ef_scale(num, inv_8s8), acc)


def verify_commit_merkle(root, indices, rows_ef, sib_hashes, log_height):
    leaf_map = {}
    for idx, row in zip(indices, rows_ef):
        flat = [c for ef in row for c in ef]
        raw = struct.pack(f"<{len(flat)}I", *((v * R) % P for v in flat))
        h = keccak256(raw)
        if idx in leaf_map:
            assert leaf_map[idx] == h, "duplicate query leaf mismatch"
        else:
            leaf_map[idx] = h
    frontier = sorted(leaf_map.items())
    sib_pos = 0
    for _ in range(log_height):
        nxt = []
        i = 0
        while i < len(frontier):
            idx, h = frontier[i]
            if (idx & 1) == 0 and i + 1 < len(frontier) and frontier[i + 1][0] == idx + 1:
                nh = keccak256(h + frontier[i + 1][1])
                i += 2
            else:
                sib = sib_hashes[sib_pos]
                sib_pos += 1
                nh = keccak256(h + sib) if (idx & 1) == 0 else keccak256(sib + h)
                i += 1
            nxt.append((idx >> 1, nh))
        frontier = nxt
    assert sib_pos == len(sib_hashes), f"unused sibs: {sib_pos} != {len(sib_hashes)}"
    assert len(frontier) == 1 and frontier[0][1] == root, "commit merkle root mismatch!"


def verify_fri(dirp, label, pre_root_hex, lb, nQ, fri_seed):
    seeds = load_seeds()
    PRE_ROOT = bytes.fromhex(pre_root_hex[2:])
    b = open(f"{dirp}/honest_proof.bin", "rb").read()
    pub_raw = open(f"{dirp}/public_anchors.bin", "rb").read()
    main_root, perm_root, quot_root = b[0:32], b[32:64], b[64:96]
    degree_bits = list(b[118:124])
    commit_roots = [b[55664 + r * 32 : 55696 + r * 32] for r in range(6)]
    final_poly = struct.unpack_from("<5I", b, 55880)

    out0 = keccak256(seeds["BATCH_PREFIX"] + main_root + to_mont(pub_raw) + PRE_ROOT)
    out1 = keccak256(out0)
    out2 = keccak256(out1 + perm_root + to_mont(b[124:244]))
    out3 = keccak256(out2 + quot_root)
    zeta = Challenger(out3).sample_ef()
    out4 = keccak256(out3 + seeds["PCS_SEED"] + to_mont(b[244:55664]))
    alpha_fri = Challenger(out4).sample_ef()
    out5 = keccak256(out4 + fri_seed + commit_roots[0])
    betas = [Challenger(out5).sample_ef()]
    st = out5
    for r in range(1, 6):
        st = keccak256(st + commit_roots[r])
        betas.append(Challenger(st).sample_ef())
    out11 = keccak256(st + to_mont(b[55880:55900]))
    out12 = keccak256(out11 + to_mont(b[108:112]))

    log_max_h = 16 + lb
    mask = (1 << log_max_h) - 1
    ch_q = Challenger(out12)
    _pow = ch_q.sample_u32()
    qs = [ch_q.sample_u32() & mask for _ in range(nQ)]

    off = 244

    def read_efs(n):
        nonlocal off
        res = [struct.unpack_from("<5I", b, off + i * 20) for i in range(n)]
        off += n * 20
        return res

    batches = [
        [
            (
                degree_bits[t] + lb,
                wl,
                [(zeta, read_efs(wl))]
                + ([(ef_scale(zeta, TWO_ADIC_GEN[degree_bits[t]]), read_efs(wn))] if wn else []),
            )
            for t, (wl, wn) in enumerate(MAIN_W)
        ],
        [
            (degree_bits[t] + lb, 5, [(zeta, read_efs(5))])
            for t, qn in enumerate(QUOT_N)
            for _ in range(qn)
        ],
        [
            (
                degree_bits[t] + lb,
                wl,
                [(zeta, read_efs(wl))]
                + ([(ef_scale(zeta, TWO_ADIC_GEN[degree_bits[t]]), read_efs(wn))] if wn else []),
            )
            for t, (wl, wn) in enumerate(PRE_W)
        ],
        [
            (
                degree_bits[t] + lb,
                pw,
                [
                    (zeta, read_efs(pw)),
                    (ef_scale(zeta, TWO_ADIC_GEN[degree_bits[t]]), read_efs(pw)),
                ],
            )
            for t, pw in enumerate(PERM_W)
        ],
    ]
    assert off == 55664

    poff = 55900
    input_opened = []
    for bi, mats in enumerate(batches):
        n_q_file, n_m_file = struct.unpack_from("<HH", b, poff)
        poff += 4
        assert n_q_file == nQ and n_m_file == len(mats)
        b_open = []
        for qi in range(nQ):
            q_mats = []
            for lh, w, _ in mats:
                (w_file,) = struct.unpack_from("<H", b, poff)
                poff += 2
                assert w_file == w
                q_mats.append(list(struct.unpack_from(f"<{w}I", b, poff)))
                poff += w * 4
            b_open.append(q_mats)
        (n_sibs,) = struct.unpack_from("<I", b, poff)
        poff += 4 + n_sibs * 32
        input_opened.append(b_open)

    alpha_pows = [ef_from_f(1)]
    for _ in range(1800):
        alpha_pows.append(ef_mul(alpha_pows[-1], alpha_fri))

    num_reduced = {}
    sum_at_z = []
    for bi, mats in enumerate(batches):
        b_sz = []
        for mi, (lh, w, pts) in enumerate(mats):
            m_sz = []
            for z, ood_vals in pts:
                off_k = num_reduced.get(lh, 0)
                num_reduced[lh] = off_k + w
                s_z = ef_zero()
                for i, v in enumerate(ood_vals):
                    s_z = ef_add(s_z, ef_mul(alpha_pows[i], v))
                m_sz.append((alpha_pows[off_k], ef_mul(s_z, alpha_pows[off_k])))
            b_sz.append(m_sz)
        sum_at_z.append(b_sz)

    log_arities = [1, 3, 3, 3, 3, 3]
    commit_sib_vals = []
    commit_sib_hashes = []
    for r in range(6):
        rq, rs = struct.unpack_from("<HH", b, poff)
        poff += 4
        r_vals = []
        for qi in range(nQ):
            r_vals.append([struct.unpack_from("<5I", b, poff + s * 20) for s in range(rs)])
            poff += rs * 20
        (n_sh,) = struct.unpack_from("<I", b, poff)
        poff += 4
        commit_sib_hashes.append([b[poff + k * 32 : poff + (k + 1) * 32] for k in range(n_sh)])
        poff += n_sh * 32
        commit_sib_vals.append(r_vals)
    assert poff == len(b)

    group_indices_by_round = [[] for _ in range(6)]
    rows_by_round = [[] for _ in range(6)]
    for qi, q in enumerate(qs):
        ro = {}
        for bi, mats in enumerate(batches):
            for mi, (lh, w, pts) in enumerate(mats):
                bits_red = log_max_h - lh
                x = (G_SHIFT * pow(TWO_ADIC_GEN[lh], bitrev(q >> bits_red, lh), P)) % P
                s_x = ef_zero()
                for i, fv in enumerate(input_opened[bi][qi][mi]):
                    s_x = ef_add(s_x, ef_scale(alpha_pows[i], fv))
                for pi, (z, _) in enumerate(pts):
                    a_off, s_z = sum_at_z[bi][mi][pi]
                    ro[lh] = ef_add(
                        ro.get(lh, ef_zero()),
                        ef_mul(ef_sub(s_z, ef_mul(a_off, s_x)), ef_inv(ef_sub(z, ef_from_f(x)))),
                    )

        ro_sorted = sorted(ro.items(), reverse=True)
        log_cur_h, folded = ro_sorted[0]
        ro_idx = 1
        idx = q
        for r in range(6):
            la = log_arities[r]
            arity = 1 << la
            pos = idx & (arity - 1)
            sv = commit_sib_vals[r][qi]
            evals = sv[:pos] + [folded] + sv[pos:]
            log_folded_h = log_cur_h - la
            idx >>= la
            folded = fold_row(idx, log_folded_h, la, betas[r], evals)
            group_indices_by_round[r].append(idx)
            rows_by_round[r].append(evals)
            log_cur_h = log_folded_h
            if ro_idx < len(ro_sorted) and ro_sorted[ro_idx][0] == log_folded_h:
                folded = ef_add(folded, ef_mul(ef_pow(betas[r], arity), ro_sorted[ro_idx][1]))
                ro_idx += 1
        assert ro_idx == len(ro_sorted)
        assert folded == final_poly, f"{label} query {qi} final_poly mismatch! got={folded} exp={final_poly}"

    log_heights = [15 + lb, 12 + lb, 9 + lb, 6 + lb, 3 + lb, lb]
    for r in range(6):
        verify_commit_merkle(
            commit_roots[r],
            group_indices_by_round[r],
            rows_by_round[r],
            commit_sib_hashes[r],
            log_heights[r],
        )
    print(f"FRI {label}: ALL {nQ}/{nQ} queries + 6/6 commit Merkle roots + final_poly PASSED!")


if __name__ == "__main__":
    for dirp, label, pre_root_hex, lb, nQ, fri_seed in get_vectors():
        verify_fri(dirp, label, pre_root_hex, lb, nQ, fri_seed)
