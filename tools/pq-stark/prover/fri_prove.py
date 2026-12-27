#!/usr/bin/env python3
"""FRI prover (milestone 1 of the Falcon PQ STARK verifier). Stark252 field, Keccak-256 Merkle, fold factor 8,
blowup 16. Proves a committed function on a coset of size N0 is close to a polynomial of degree < N0/16.
Transcript and encodings match FriVerifier.sol exactly. Reference prover (pure Python), not optimised."""
import sys, json, time, random
from Crypto.Hash import keccak
P = 2**251 + 17 * 2**192 + 1
G = 3
MASK = (1 << 251) - 1
LOG_BLOWUP, LOG_FOLD = 4, 3
FOLD = 1 << LOG_FOLD
MIN_FINAL = 16
def kc(b):
    k = keccak.new(digest_bits=256); k.update(b); return k.digest()
def u256(x): return x.to_bytes(32, 'big')
def inv(x): return pow(x, P - 2, P)
def root_of_unity(n_log): return pow(G, (P - 1) >> n_log, P)
def ntt(a, w):
    n = len(a); a = list(a); j = 0
    for i in range(1, n):
        bit = n >> 1
        while j & bit: j ^= bit; bit >>= 1
        j |= bit
        if i < j: a[i], a[j] = a[j], a[i]
    m = 2
    while m <= n:
        wm = pow(w, n // m, P); h = m // 2
        tw = [1] * h
        for k in range(1, h): tw[k] = tw[k - 1] * wm % P
        for s in range(0, n, m):
            for k in range(h):
                u = a[s + k]; v = a[s + k + h] * tw[k] % P
                a[s + k] = (u + v) % P; a[s + k + h] = (u - v) % P
        m <<= 1
    return a
def merkle(leaves):
    lvl = [kc(b''.join(u256(v) for v in lf)) for lf in leaves]
    tree = [lvl]
    while len(lvl) > 1:
        lvl = [kc(lvl[i] + lvl[i + 1]) for i in range(0, len(lvl), 2)]; tree.append(lvl)
    return tree
def path(tree, idx):
    out = []
    for lvl in tree[:-1]:
        out.append(lvl[idx ^ 1]); idx >>= 1
    return out
ZETA = root_of_unity(LOG_FOLD)
ZINV = [pow(inv(ZETA), k, P) for k in range(FOLD)]
INV8 = inv(FOLD)
def fold_one(vals8, y, beta):
    yinv = inv(y); a = []
    for m in range(FOLD):
        a.append(sum(vals8[t] * ZINV[(t * m) % FOLD] for t in range(FOLD)) % P)
    r = beta * yinv % P; acc = 0
    for m in reversed(range(FOLD)): acc = (acc * r + a[m]) % P
    return acc * INV8 % P
def n_layers(logN0):
    D = 1 << (logN0 - LOG_BLOWUP); L = 0
    while (D >> (LOG_FOLD * (L + 1))) >= MIN_FINAL: L += 1
    return L
def main():
    logN0 = int(sys.argv[1]); Q = int(sys.argv[2]); POW = int(sys.argv[3]); out = sys.argv[4]
    cheat = '--cheat' in sys.argv
    t0 = time.time()
    N0 = 1 << logN0; D = N0 >> LOG_BLOWUP; L = n_layers(logN0)
    rnd = random.Random(7 + logN0)
    deg = 4 * D if cheat else D
    coeffs = [rnd.randrange(P) for _ in range(deg)] + [0] * (N0 - deg)
    shift = G; w0 = root_of_unity(logN0)
    evals = ntt([c * pow(shift, k, P) % P for k, c in enumerate(coeffs)], w0)
    t_lde = time.time() - t0
    layers, trees, roots = [], [], []
    cur, s, w, M = evals, shift, w0, N0
    h = None
    for i in range(L):
        C = M // FOLD
        leaves = [[cur[j + t * C] for t in range(FOLD)] for j in range(C)]
        tree = merkle(leaves); root = tree[-1][0]
        h = kc(u256(logN0) + root) if i == 0 else kc(h + root)
        beta = int.from_bytes(h, 'big') & MASK
        layers.append(leaves); trees.append(tree); roots.append(root)
        nxt = []; y = s
        for j in range(C):
            nxt.append(fold_one(leaves[j], y, beta)); y = y * w % P
        cur, s, w, M = nxt, pow(s, FOLD, P), pow(w, FOLD, P), C
    DL = D >> (LOG_FOLD * L)
    c = ntt(cur, inv(w)); ninv = inv(M); sinv = inv(s)
    fc = [c[k] * ninv % P * pow(sinv, k, P) % P for k in range(M)]
    if not cheat: assert all(x == 0 for x in fc[DL:]), 'honest final poly too long'
    final = fc[:DL]
    h = kc(h + b''.join(u256(x) for x in final))
    nonce = 0
    while True:
        hp = kc(h + nonce.to_bytes(8, 'big'))
        if int.from_bytes(hp, 'big') >> (256 - POW) == 0: break
        nonce += 1
    h = hp
    C0 = N0 // FOLD
    qs = [int.from_bytes(kc(h + u256(k)), 'big') & (C0 - 1) for k in range(Q)]
    vals, paths = [], []
    for q in qs:
        j = q
        for i in range(L):
            C = (N0 >> (LOG_FOLD * i)) // FOLD
            leaf = j % C
            vals += layers[i][leaf]; paths += path(trees[i], leaf); j = leaf
    prove_s = time.time() - t0
    proof = {"logN0": logN0, "nQueries": Q, "powBits": POW, "nLayers": L, "finalLen": DL,
             "roots": ['0x' + r.hex() for r in roots], "finalCoeffs": [hex(x) for x in final], "nonce": nonce,
             "vals": [hex(x) for x in vals], "path": ['0x' + x.hex() for x in paths]}
    json.dump(proof, open(out, 'w'))
    raw = 32 * (len(roots) + len(final) + len(vals) + len(paths)) + 8
    print(json.dumps({"logN0": logN0, "D": D, "layers": L, "finalLen": DL, "Q": Q, "pow": POW, "cheat": cheat,
        "nvals": len(vals), "npath": len(paths), "proof_bytes_raw": raw, "lde_s": round(t_lde, 2), "prove_s": round(prove_s, 2)}))
main()
