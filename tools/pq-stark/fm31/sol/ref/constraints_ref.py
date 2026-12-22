"""Reference 6-table AIR OOD constraint evaluator + lookup terminal sum check."""
import struct
from keccak_ref import keccak256
from koalabear import (
    P, G_SHIFT, TWO_ADIC_GEN, MAIN_W, QUOT_N, PRE_W, PERM_W, LOOKUPS_PER_TABLE,
    f_sub, f_inv, ef_zero, ef_from_f, ef_add, ef_sub, ef_neg, ef_scale, ef_mul, ef_pow, ef_inv,
    recompose, to_mont, Challenger, load_seeds, get_vectors,
)


def eval_dag(dag_bytes, pre_l, pre_n, main_l, main_n, perm_l, perm_n, pub, chals, pvals, sels, alpha):
    regs = []
    acc = ef_zero()
    pc = 0
    n = len(dag_bytes)
    while pc < n:
        op = dag_bytes[pc]
        pc += 1
        if op == 1:
            (v,) = struct.unpack_from("<I", dag_bytes, pc)
            pc += 4
            regs.append(ef_from_f(v))
        elif op == 2:
            kind = dag_bytes[pc]
            (idx,) = struct.unpack_from("<H", dag_bytes, pc + 1)
            pc += 3
            if kind == 0:
                regs.append(pre_l[idx])
            elif kind == 1:
                regs.append(pre_n[idx])
            elif kind == 2:
                regs.append(main_l[idx])
            elif kind == 3:
                regs.append(main_n[idx])
            elif kind == 4:
                regs.append(perm_l[idx])
            elif kind == 5:
                regs.append(perm_n[idx])
            elif kind == 6:
                regs.append(ef_from_f(pub[idx]))
            elif kind == 7:
                regs.append(chals[idx])
            elif kind == 8:
                regs.append(pvals[idx])
            elif kind == 9:
                regs.append(sels[idx])
            else:
                raise ValueError(f"unknown var kind {kind}")
        elif op == 3:
            a, b = struct.unpack_from("<HH", dag_bytes, pc)
            pc += 4
            regs.append(ef_add(regs[a], regs[b]))
        elif op == 4:
            a, b = struct.unpack_from("<HH", dag_bytes, pc)
            pc += 4
            regs.append(ef_sub(regs[a], regs[b]))
        elif op == 5:
            (a,) = struct.unpack_from("<H", dag_bytes, pc)
            pc += 2
            regs.append(ef_neg(regs[a]))
        elif op == 6:
            a, b = struct.unpack_from("<HH", dag_bytes, pc)
            pc += 4
            regs.append(ef_mul(regs[a], regs[b]))
        elif op == 7:
            (a,) = struct.unpack_from("<H", dag_bytes, pc)
            pc += 2
            acc = ef_add(ef_mul(acc, alpha), regs[a])
        elif op == 8:
            cs = struct.unpack_from("<5I", dag_bytes, pc)
            pc += 20
            regs.append(cs)
        else:
            raise ValueError(f"unknown op {op}")
    return acc


def verify_constraints(dirp, label, pre_root_hex):
    seeds = load_seeds()
    PRE_ROOT = bytes.fromhex(pre_root_hex[2:])
    b = open(f"{dirp}/honest_proof.bin", "rb").read()
    pub_raw = open(f"{dirp}/public_anchors.bin", "rb").read()
    pub = list(struct.unpack("<131I", pub_raw))
    main_root, perm_root, quot_root = b[0:32], b[32:64], b[64:96]
    degree_bits = list(b[118:124])
    lookup_terminals = [struct.unpack_from("<5I", b, 124 + i * 20) for i in range(6)]

    # Check global lookup terminals sum to 0
    term_sum = ef_zero()
    for lt in lookup_terminals:
        term_sum = ef_add(term_sum, lt)
    assert term_sum == ef_zero(), f"{label}: lookup terminal sum != 0"

    out0 = keccak256(seeds["BATCH_PREFIX"] + main_root + to_mont(pub_raw) + PRE_ROOT)
    ch0 = Challenger(out0)
    bus_alpha = ch0.sample_ef()
    bus_beta = ch0.sample_ef()
    out1 = ch0.state
    out2 = keccak256(out1 + perm_root + to_mont(b[124:244]))
    alpha_air = Challenger(out2).sample_ef()
    out3 = keccak256(out2 + quot_root)
    zeta = Challenger(out3).sample_ef()

    gamma = ef_pow(bus_beta, 6)
    bus_prefix0 = ef_add(bus_alpha, gamma)
    bus_pair = [bus_prefix0, bus_beta]

    off = 244

    def read_efs(n):
        nonlocal off
        res = [struct.unpack_from("<5I", b, off + i * 20) for i in range(n)]
        off += n * 20
        return res

    main_l, main_n = [], []
    for wl, wn in MAIN_W:
        main_l.append(read_efs(wl))
        main_n.append(read_efs(wn) if wn else [])
    quot_ood = [[read_efs(5) for _ in range(qn)] for qn in QUOT_N]
    pre_l, pre_n = [], []
    for wl, wn in PRE_W:
        pre_l.append(read_efs(wl))
        pre_n.append(read_efs(wn) if wn else [])
    perm_l_raw, perm_n_raw = [], []
    for pw in PERM_W:
        perm_l_raw.append(read_efs(pw))
        perm_n_raw.append(read_efs(pw))
    assert off == 55664

    for ti in range(6):
        db = degree_bits[ti]
        n = 1 << db
        g = TWO_ADIC_GEN[db]
        g_inv = f_inv(g)
        zeta_n = ef_pow(zeta, n)
        z_h = ef_sub(zeta_n, ef_from_f(1))
        is_first = ef_mul(z_h, ef_inv(ef_sub(zeta, ef_from_f(1))))
        is_last = ef_mul(z_h, ef_inv(ef_sub(zeta, ef_from_f(g_inv))))
        is_trans = ef_sub(zeta, ef_from_f(g_inv))

        pl = [recompose(perm_l_raw[ti][j * 5 : (j + 1) * 5]) for j in range(PERM_W[ti] // 5)]
        pn = [recompose(perm_n_raw[ti][j * 5 : (j + 1) * 5]) for j in range(PERM_W[ti] // 5)]
        chals = bus_pair * LOOKUPS_PER_TABLE[ti]
        pvals = [lookup_terminals[ti]]
        pub_t = pub if ti == 5 else []

        dag = open(f"/workspace/fm31/sol/dag/table_{ti}.dag", "rb").read()
        folded = eval_dag(
            dag,
            pre_l[ti],
            pre_n[ti],
            main_l[ti],
            main_n[ti],
            pl,
            pn,
            pub_t,
            chals,
            pvals,
            [is_first, is_last, is_trans],
            alpha_air,
        )

        qn = QUOT_N[ti]
        if qn == 1:
            q_val = recompose(quot_ood[ti][0])
        else:
            g2n = TWO_ADIC_GEN[db + 1]
            s0 = pow(G_SHIFT, n, P)
            s1 = pow((G_SHIFT * g2n) % P, n, P)
            q0 = recompose(quot_ood[ti][0])
            q1 = recompose(quot_ood[ti][1])
            w0 = ef_scale(ef_sub(zeta_n, ef_from_f(s1)), f_inv(f_sub(s0, s1)))
            w1 = ef_scale(ef_sub(zeta_n, ef_from_f(s0)), f_inv(f_sub(s1, s0)))
            q_val = ef_add(ef_mul(q0, w0), ef_mul(q1, w1))

        rhs = ef_mul(q_val, z_h)
        assert folded == rhs, f"{label} table {ti} mismatch!"
    print(f"CONSTRAINTS {label}: 6/6 tables + terminal sum PASSED")


if __name__ == "__main__":
    for dirp, label, pre_root_hex, _lb, _nQ, _fs in get_vectors():
        verify_constraints(dirp, label, pre_root_hex)
    print("ALL 18/18 AIR TABLES PASSED!")
