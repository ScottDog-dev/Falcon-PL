"""Verified pure-Python Keccak-256 (Ethereum / Plonky3 compatible)."""
import struct

# Standard Keccak-f[1600] round constants (generated from LFSR)
def _gen_rc():
    rc = []
    r = 1
    for _ in range(24):
        c = 0
        for j in range(7):
            r = ((r << 1) ^ ((r >> 7) * 0x71)) & 0xFF
            if r & 2:
                c ^= 1 << ((1 << j) - 1)
        rc.append(c)
    return tuple(rc)

# Wait: standard Keccak RC[0] = 0x01; let's verify against exact NIST table:
RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
ROT = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)
_M64 = (1 << 64) - 1


def _rol(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & _M64


def keccak256(data: bytes) -> bytes:
    msg = bytearray(data)
    msg.append(0x01)
    while len(msg) % 136:
        msg.append(0)
    msg[-1] ^= 0x80
    S = [0] * 25
    for off in range(0, len(msg), 136):
        for i in range(17):
            S[i] ^= struct.unpack_from("<Q", msg, off + i * 8)[0]
        for rc in RC:
            C = [S[x] ^ S[x + 5] ^ S[x + 10] ^ S[x + 15] ^ S[x + 20] for x in range(5)]
            D = [C[(x - 1) % 5] ^ _rol(C[(x + 1) % 5], 1) for x in range(5)]
            S = [S[x + 5 * y] ^ D[x] for y in range(5) for x in range(5)]
            B = [0] * 25
            for x in range(5):
                for y in range(5):
                    B[y + 5 * ((2 * x + 3 * y) % 5)] = _rol(S[x + 5 * y], ROT[x][y])
            for x in range(5):
                for y in range(5):
                    S[x + 5 * y] = B[x + 5 * y] ^ ((~B[((x + 1) % 5) + 5 * y] & _M64) & B[((x + 2) % 5) + 5 * y])
            S[0] ^= rc
    return b"".join(struct.pack("<Q", S[i]) for i in range(4))


assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470", (
    "keccak256 empty test vector failed!"
)
