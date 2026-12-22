"""KoalaBear base field (P = 2^31 - 2^24 + 1), quintic extension EF5 (X^5 + X^2 - 1), and Keccak Challenger."""
import re
import struct
from keccak_ref import keccak256

P = 0x7F000001
R = (1 << 32) % P
G_SHIFT = 3
G24 = 1791270792
TWO_ADIC_GEN = [pow(G24, 1 << (24 - k), P) for k in range(25)]

MAIN_W = [(5, 0), (5, 0), (95, 95), (165, 165), (5, 0), (131, 0)]
QUOT_N = [1, 1, 2, 2, 1, 1]
PRE_W = [(7, 0), (2, 0), (59, 59), (62, 62), (12, 0), (132, 0)]
PERM_W = [10, 10, 50, 70, 35, 660]
LOOKUPS_PER_TABLE = [1, 1, 9, 13, 6, 131]


def f_sub(a: int, b: int) -> int:
    return (a - b) % P


def f_inv(a: int) -> int:
    return pow(a, P - 2, P)


def ef_zero():
    return (0, 0, 0, 0, 0)


def ef_from_f(a: int):
    return (a % P, 0, 0, 0, 0)


def ef_add(a, b):
    return tuple((a[i] + b[i]) % P for i in range(5))


def ef_sub(a, b):
    return tuple((a[i] - b[i]) % P for i in range(5))


def ef_neg(a):
    return tuple((-a[i]) % P for i in range(5))


def ef_scale(a, s: int):
    return tuple((a[i] * s) % P for i in range(5))


def ef_mul(a, b):
    c = [0] * 9
    for i in range(5):
        for j in range(5):
            c[i + j] = (c[i + j] + a[i] * b[j]) % P
    for k in range(8, 4, -1):
        v = c[k]
        if v:
            c[k - 5] = (c[k - 5] + v) % P
            c[k - 3] = (c[k - 3] - v) % P
    return tuple(c[:5])


def ef_pow(a, e: int):
    res = ef_from_f(1)
    base = a
    while e > 0:
        if e & 1:
            res = ef_mul(res, base)
        base = ef_mul(base, base)
        e >>= 1
    return res


def ef_inv(a):
    f1 = ef_pow(a, P)
    f2 = ef_pow(f1, P)
    f3 = ef_pow(f2, P)
    f4 = ef_pow(f3, P)
    conj = ef_mul(ef_mul(f1, f2), ef_mul(f3, f4))
    norm = ef_mul(a, conj)
    return ef_scale(conj, f_inv(norm[0]))


def recompose(chunks):
    res = ef_zero()
    xp = ef_from_f(1)
    X = (0, 1, 0, 0, 0)
    for c in chunks:
        res = ef_add(res, ef_mul(c, xp))
        xp = ef_mul(xp, X)
    return res


def to_mont(raw: bytes) -> bytes:
    n = len(raw) // 4
    return struct.pack(f"<{n}I", *((v * R) % P for v in struct.unpack(f"<{n}I", raw)))


def bitrev(x: int, bits: int) -> int:
    r = 0
    for _ in range(bits):
        r = (r << 1) | (x & 1)
        x >>= 1
    return r


class Challenger:
    def __init__(self, h: bytes):
        self.state = h
        self._load(h)

    def _load(self, h: bytes):
        w = int.from_bytes(h, "big")
        self.buf = [(w >> (32 * i)) & 0xFFFFFFFF for i in range(8)]

    def sample_u32(self) -> int:
        if not self.buf:
            self.state = keccak256(self.state)
            self._load(self.state)
        return self.buf.pop(0)

    def sample_f(self) -> int:
        while True:
            v = self.sample_u32() & 0x7FFFFFFF
            if v < P:
                return v

    def sample_ef(self):
        return tuple(self.sample_f() for _ in range(5))


def load_seeds():
    seeds_sol = open("/workspace/fm31/sol/src/FM31Seeds.sol").read()

    def extract_hex(name):
        m = re.search(rf'{name}\s*=\s*hex"([0-9a-fA-F]+)"', seeds_sol)
        return bytes.fromhex(m.group(1))

    meta8 = dict(
        line.split("=", 1)
        for line in open("/workspace/fm31/sol/vectors_lb8/meta.txt")
        if "=" in line
    )
    return {
        "BATCH_PREFIX": extract_hex("BATCH_PREFIX"),
        "PCS_SEED": extract_hex("PCS_SEED"),
        "FRI_SEED_5": extract_hex("FRI_SEED"),
        "FRI_SEED_8": bytes.fromhex(meta8["FRI_SEED"].strip()[2:]),
        "PRE_ROOT_LB8": meta8["PREPROCESSED_ROOT"].strip(),
    }


VECTORS = None


def get_vectors():
    s = load_seeds()
    return [
        (
            "/workspace/fm31/sol/vectors_nh2",
            "NH=2",
            "0x66b3d5bcada59d75d480a904ccba84d3fb9ed450c2d89ec0767a615a922570d2",
            5,
            22,
            s["FRI_SEED_5"],
        ),
        (
            "/workspace/fm31/sol/vectors",
            "12h lb=5",
            "0x19355fccd2d97d561c30c8a011a63285377a576807d74b6cff277cb020b41428",
            5,
            22,
            s["FRI_SEED_5"],
        ),
        (
            "/workspace/fm31/sol/vectors_lb8",
            "12h lb=8",
            s["PRE_ROOT_LB8"],
            8,
            15,
            s["FRI_SEED_8"],
        ),
    ]
