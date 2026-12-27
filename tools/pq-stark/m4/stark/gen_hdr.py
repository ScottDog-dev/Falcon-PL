
# generates the StarkW2Hdr library (round 3): SHAKE256 hash-to-point for 4 signatures at once (4 x 64-bit lanes per word)
R=[[0,36,3,41,18],[1,44,10,45,2],[62,6,43,15,61],[28,55,25,21,56],[27,20,39,8,14]]
RC=[0x0000000000000001,0x0000000000008082,0x800000000000808A,0x8000000080008000,0x000000000000808B,0x0000000080000001,0x8000000080008081,0x8000000000008009,0x000000000000008A,0x0000000000000088,0x0000000080008009,0x000000008000000A,0x000000008000808B,0x800000000000008B,0x8000000000008089,0x8000000000008003,0x8000000000008002,0x8000000000000080,0x000000000000800A,0x800000008000000A,0x8000000080008081,0x8000000000008080,0x0000000080000001,0x8000000080008008]
M64=(1<<64)-1
def rep(v): return sum(v<<(64*k) for k in range(4))
def h(v): return "0x%x"%v
def rot(e,n):
    if n==0: return e
    return "or(and(shl(%d, %s), %s), and(shr(%d, %s), %s))"%(n,e,h(rep((M64<<n)&M64)),64-n,e,h(rep((1<<n)-1)))
L=[]
L.append("            function kf(a, t, rcp, dp) {")
L.append("                for { let r := 0 } lt(r, 24) { r := add(r, 1) } {")
L.append("                    {")
for x in range(5):
    L.append("                    let c%d := xor(xor(xor(xor(mload(add(a, %d)), mload(add(a, %d))), mload(add(a, %d))), mload(add(a, %d))), mload(add(a, %d)))"%(x,*[32*(x+5*y) for y in range(5)]))
for x in range(5):
    L.append("                    mstore(add(dp, %d), xor(c%d, %s))"%(32*x,(x-1)%5,rot("c%d"%((x+1)%5),1)))
L.append("                    }")
for Y in range(5):
    L.append("                    {")
    for X in range(5):
        y=X; x=(3*(Y-3*X))%5
        L.append("                        let b%d := %s"%(X, rot("xor(mload(add(a, %d)), mload(add(dp, %d)))"%(32*(x+5*y),32*x), R[x][y])))
    for X in range(5):
        L.append("                        mstore(add(t, %d), xor(b%d, and(not(b%d), b%d)))"%(32*(X+5*Y),X,(X+1)%5,(X+2)%5))
    L.append("                    }")
L.append("                    mstore(t, xor(mload(t), mload(add(rcp, shl(5, r)))))")
L.append("                    let sw := a a := t t := sw")
L.append("                }")
L.append("            }")
KF="\n".join(L)
RCI="\n".join("            mstore(add(rc, %d), %s)"%(32*i,h(rep(v))) for i,v in enumerate(RC))
lib = '''
/// round 3 (header binding): Falcon-512 HashToPoint on chain. For each header (4 signatures), SHAKE256(nonce || msg) runs as
/// four Keccak-f[1600] instances in parallel (one 64-bit lane of each instance per 256-bit word), and c is sampled exactly
/// as Falcon's hash_to_point (16-bit big-endian samples, accept w < 61445, c_i = w mod 12289) until 512 coefficients.
/// build() returns the inner public bytes per signature: h (512 x u16 BE) | c (512 x u16 BE) | bound (i64 BE), after checking
/// that every h belongs to the committee (keccak(h) = committee[idx], 4 strictly increasing members per header).
library StarkW2Hdr {
    uint256 internal constant SB = 1065; // staged signature: member index (1) | nonce (40) | h (1024)
    uint256 internal constant HB = 76;   // header statement after the 16-byte prefix: height u64 | parent | hash | network u32
    uint256 internal constant L2 = 34034726;
    function build(bytes calldata hdrs, bytes calldata sb, bytes32[] calldata com) public pure returns (bytes memory s) {
        uint256 nh = hdrs.length / HB;
        require(nh > 0 && nh <= 2 && hdrs.length == nh * HB && sb.length == 4 * nh * SB && com.length == 6 * nh, "hdr len");
        s = new bytes(4 * nh * 2056);
        uint256[] memory st = new uint256[](25); uint256[] memory tt = new uint256[](25); uint256[] memory rct = new uint256[](24);
        bytes memory blk = new bytes(192); uint256[] memory dtmp = new uint256[](5);
        assembly ("memory-safe") {
            let rc := add(rct, 32)
''' + RCI + '''
''' + KF + '''
            function rev64(v) -> u {
                u := or(shl(8, and(v, 0x00FF00FF00FF00FF)), and(shr(8, v), 0x00FF00FF00FF00FF))
                u := or(shl(16, and(u, 0x0000FFFF0000FFFF)), and(shr(16, u), 0x0000FFFF0000FFFF))
                u := or(shl(32, and(u, 0x00000000FFFFFFFF)), and(shr(32, u), 0x00000000FFFFFFFF))
            }
            let a := add(st, 32) let t := add(tt, 32) let dpp := add(dtmp, 32) let bp := add(blk, 32) let sp := add(s, 32)
            for { let j := 0 } lt(j, nh) { j := add(j, 1) } {
                for { let i := 0 } lt(i, 25) { i := add(i, 1) } { mstore(add(a, shl(5, i)), 0) }
                let prev := 0
                for { let k := 0 } lt(k, 4) { k := add(k, 1) } {
                    let so := add(sb.offset, mul(add(shl(2, j), k), 1065))
                    let idx := shr(248, calldataload(so))
                    if or(iszero(lt(idx, 6)), and(gt(k, 0), iszero(gt(idx, prev)))) { revert(0, 0) }
                    prev := idx
                    let o := add(sp, mul(add(shl(2, j), k), 2056))
                    calldatacopy(o, add(so, 41), 1024)
                    if iszero(eq(keccak256(o, 1024), calldataload(add(com.offset, shl(5, add(mul(j, 6), idx)))))) { revert(0, 0) }
                    // absorb block: nonce (40) | "fpl-falcon-qc-v2" | 76 header bytes | 0x1F pad .. 0x80
                    calldatacopy(bp, add(so, 1), 40)
                    mstore(add(bp, 40), 0x66706c2d66616c636f6e2d71632d763200000000000000000000000000000000)
                    calldatacopy(add(bp, 56), add(hdrs.offset, mul(j, 76)), 76)
                    mstore(add(bp, 132), 0)
                    mstore8(add(bp, 132), 0x1f) mstore8(add(bp, 135), 0x80)
                    for { let i := 0 } lt(i, 17) { i := add(i, 1) } {
                        let w := add(a, shl(5, i))
                        mstore(w, or(mload(w), shl(shl(6, k), rev64(shr(192, mload(add(bp, shl(3, i))))))))
                    }
                }
                // squeeze until all 4 have 512 coefficients
                let cnt := 0 let done := 0
                for {} lt(done, 4) {} {
                    kf(a, t, rc, dpp)
                    done := 0
                    for { let k := 0 } lt(k, 4) { k := add(k, 1) } {
                        let ck := and(shr(shl(4, k), cnt), 0xffff)
                        let o := add(add(sp, mul(add(shl(2, j), k), 2056)), 1024)
                        for { let i := 0 } and(lt(i, 17), lt(ck, 512)) { i := add(i, 1) } {
                            let u := rev64(and(shr(shl(6, k), mload(add(a, shl(5, i)))), 0xFFFFFFFFFFFFFFFF))
                            // 4 samples per lane, branch-free: write at ck, advance ck only on accept (w < 61445). Up to 3 samples may
                            // land past coefficient 511, i.e. in the 8 bound bytes, which are written after the squeeze.
                            { let w := shr(48, u) let cv := mod(w, 12289) let q := add(o, shl(1, ck))
                              mstore8(q, shr(8, cv)) mstore8(add(q, 1), and(cv, 0xff)) ck := add(ck, lt(w, 61445)) }
                            { let w := and(shr(32, u), 0xffff) let cv := mod(w, 12289) let q := add(o, shl(1, ck))
                              mstore8(q, shr(8, cv)) mstore8(add(q, 1), and(cv, 0xff)) ck := add(ck, lt(w, 61445)) }
                            { let w := and(shr(16, u), 0xffff) let cv := mod(w, 12289) let q := add(o, shl(1, ck))
                              mstore8(q, shr(8, cv)) mstore8(add(q, 1), and(cv, 0xff)) ck := add(ck, lt(w, 61445)) }
                            { let w := and(shr(0, u), 0xffff) let cv := mod(w, 12289) let q := add(o, shl(1, ck))
                              mstore8(q, shr(8, cv)) mstore8(add(q, 1), and(cv, 0xff)) ck := add(ck, lt(w, 61445)) }
                            if gt(ck, 512) { ck := 512 }
                        }
                        cnt := or(and(cnt, not(shl(shl(4, k), 0xffff))), shl(shl(4, k), ck))
                        if eq(ck, 512) { done := add(done, 1) }
                    }
                }
                for { let k := 0 } lt(k, 4) { k := add(k, 1) } {
                    let o := add(sp, mul(add(shl(2, j), k), 2056))
                    mstore(add(o, 2048), or(shl(192, L2), and(mload(add(o, 2048)), 0xffffffffffffffffffffffffffffffffffffffffffffffff)))
                }
            }
        }
    }
}
'''
open('hdrlib.sol','w').write(lib)
print(len(lib))
