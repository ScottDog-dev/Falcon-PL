// FM-31: Falcon chain proof, one header per leaf, KoalaBear + degree-5 extension, on Plonky3 / Plonky3-recursion.
// Leaf proves: header SHA-256 opening, parent-hash link, height+1, HashToPoint (SHAKE256), 4-of-6 Falcon-512 checks
// (ring identity at an in-circuit Fiat-Shamir point + norm), committee keys -> keccak key ids folded into acc.
#[path = "fm31_falcon.rs"]
#[allow(dead_code)]
mod falcon;

use std::collections::HashMap;
use std::time::Instant;
use p3_circuit::{CircuitBuilder, ExprId, StateTransitionLayout, StatementExport};
use p3_circuit_prover::batch_stark_prover::{KeccakF1600AirBuilder, KeccakF1600Preprocessor, KeccakF1600Prover};
use p3_circuit_prover::common::{NpoAirBuilder, NpoPreprocessor};
use p3_circuit_prover::{BatchStarkProver, ConstraintProfile, StatementAirBuilder, StatementPreprocessor, StatementProver, TablePacking};
use p3_field::PrimeCharacteristicRing;
use p3_field::extension::QuinticTrinomialExtensionField;
use p3_koala_bear::KoalaBear;
use p3_recursion::artifact::ArtifactLimits;
use p3_recursion::builtin_config::{FriConfigV1, KoalaBearD5Poseidon2BinaryConfig, SuiteIdV1, koala_bear_d5_poseidon2_binary};
use p3_recursion::{BatchOnly, FriRecursionBackend, Poseidon2Config, ProveNextLayerParams, TrustedPreparedAggregation, TrustedPreparedInput, TrustedPreparedLayer, TrustedPreparedSource};
use p3_symmetric::Permutation;

type F = KoalaBear;
type EF = QuinticTrinomialExtensionField<F>;
type Config = KoalaBearD5Poseidon2BinaryConfig;
const NS: usize = 65; // state: hash16 height1 next16 claim16 acc16
const NPUB: usize = 2 * NS + 1;

fn env(k: &str, d: u32) -> u32 { std::env::var(k).ok().and_then(|v| v.parse().ok()).unwrap_or(d) }
fn hwm_reset() { let _ = std::fs::write("/proc/self/clear_refs", "5"); }
fn hwm_mb() -> u64 { std::fs::read_to_string("/proc/self/status").ok().and_then(|s| s.lines().find(|l| l.starts_with("VmHWM")).and_then(|l| l.split_whitespace().nth(1)?.parse::<u64>().ok())).unwrap_or(0) / 1024 }
fn fe(v: i64) -> EF { if v >= 0 { EF::from(F::from_u64(v as u64)) } else { -EF::from(F::from_u64((-v) as u64)) } }

// ---------------- host helpers ----------------
fn hex32(s: &str) -> [u8; 32] { let s = s.trim_start_matches("0x"); let s = format!("{:0>64}", s); let mut o = [0u8; 32]; for i in 0..32 { o[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap(); } o }
fn hexv(s: &str) -> Vec<u8> { (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect() }
fn limbs(b: &[u8]) -> Vec<u32> { (0..b.len() / 2).map(|k| b[2 * k] as u32 | (b[2 * k + 1] as u32) << 8).collect() }
fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut m = data.to_vec(); m.push(0x01); while m.len() % 136 != 0 { m.push(0); } let l = m.len(); m[l - 1] ^= 0x80;
    let mut st = [0u64; 25];
    for blk in m.chunks(136) { for i in 0..17 { st[i] ^= u64::from_le_bytes(blk[8 * i..8 * i + 8].try_into().unwrap()); } p3_keccak::KeccakF.permute_mut(&mut st); }
    let mut o = [0u8; 32]; for i in 0..4 { o[8 * i..8 * i + 8].copy_from_slice(&st[i].to_le_bytes()); } o
}
fn k2(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] { let mut m = a.to_vec(); m.extend_from_slice(b); keccak256(&m) }
fn sha256(data: &[u8]) -> [u8; 32] {
    let mut m = data.to_vec(); let bl = (m.len() as u64) * 8; m.push(0x80); while m.len() % 64 != 56 { m.push(0); } m.extend_from_slice(&bl.to_be_bytes());
    let mut h = SHA_IV;
    for blk in m.chunks(64) {
        let mut w = [0u32; 64]; for i in 0..16 { w[i] = u32::from_be_bytes(blk[4 * i..4 * i + 4].try_into().unwrap()); }
        for i in 16..64 { let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3); let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10); w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1); }
        let mut v = h;
        for i in 0..64 { let s1 = v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25); let ch = (v[4] & v[5]) ^ (!v[4] & v[6]); let t1 = v[7].wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA_K[i]).wrapping_add(w[i]);
            let s0 = v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22); let mj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]); let t2 = s0.wrapping_add(mj);
            v = [t1.wrapping_add(t2), v[0], v[1], v[2], v[3].wrapping_add(t1), v[4], v[5], v[6]]; }
        for i in 0..8 { h[i] = h[i].wrapping_add(v[i]); }
    }
    let mut o = [0u8; 32]; for i in 0..8 { o[4 * i..4 * i + 4].copy_from_slice(&h[i].to_be_bytes()); } o
}
const SHA_IV: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
const SHA_K: [u32; 64] = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
const SEAL: &[u8] = b"pl-ledger:v4-seal";
const DOMAIN: &[u8] = b"fpl-falcon-qc-v2";

#[derive(Clone)]
struct Hdr { height: u64, network: u32, parent: [u8; 32], hash: [u8; 32], inner: [u8; 32], next: [u8; 32], claim: [u8; 32], cur: [u8; 32], pks: Vec<Vec<u8>>, sigs: Vec<(usize, Vec<u8>)> }
fn load(path: &str) -> Hdr {
    let txt = std::fs::read_to_string(path).unwrap();
    let mut h = Hdr { height: 0, network: 0, parent: [0; 32], hash: [0; 32], inner: [0; 32], next: [0; 32], claim: [0; 32], cur: [0; 32], pks: vec![], sigs: vec![] };
    for l in txt.lines() { let p: Vec<&str> = l.split_whitespace().collect(); match p[0] {
        "height" => h.height = p[1].parse().unwrap(), "network" => h.network = p[1].parse().unwrap(),
        "parent" => h.parent = hex32(p[1]), "hash" => h.hash = hex32(p[1]), "inner" => h.inner = hex32(p[1]), "next" => h.next = hex32(p[1]),
        "claim" => h.claim = hex32(p[1]), "cur" => h.cur = hex32(p[1]), "pk" => h.pks.push(hexv(p[1])), "sig" => h.sigs.push((p[1].parse().unwrap(), hexv(p[2]))), _ => {} } }
    h.sigs.sort_by_key(|s| s.0); h
}
fn msg_bytes(h: &Hdr) -> Vec<u8> { let mut m = DOMAIN.to_vec(); m.extend_from_slice(&[0, 0, 0, 0]); m.extend_from_slice(&(h.height as u32).to_be_bytes()); m.extend_from_slice(&h.parent); m.extend_from_slice(&h.hash); m.extend_from_slice(&[0, 0]); m.extend_from_slice(&(h.network as u16).to_be_bytes()); m }

#[derive(Clone, Copy, PartialEq, Debug)]
struct St { hash: [u8; 32], height: u64, next: [u8; 32], claim: [u8; 32], acc: [u8; 32] }
impl St { fn vals(&self) -> Vec<u32> { let mut v = limbs(&self.hash); v.push(self.height as u32); v.extend(limbs(&self.next)); v.extend(limbs(&self.claim)); v.extend(limbs(&self.acc)); v } }
fn acc_next(acc: &[u8; 32], cur: &[u8; 32], pks: &[[u16; 512]]) -> [u8; 32] {
    let kh: Vec<[u8; 32]> = pks.iter().map(|h| { let mut b = Vec::with_capacity(1024); for c in h.iter() { b.extend_from_slice(&c.to_be_bytes()); } keccak256(&b) }).collect();
    let t = k2(&k2(&k2(&kh[0], &kh[1]), &k2(&kh[2], &kh[3])), &k2(&kh[4], &kh[5]));
    k2(&k2(acc, cur), &t)
}
fn step(s: &St, h: &Hdr) -> St { let pk: Vec<[u16; 512]> = h.pks.iter().map(|p| falcon::decode_pk(p).unwrap()).collect(); St { hash: h.hash, height: h.height, next: h.next, claim: h.claim, acc: acc_next(&s.acc, &h.cur, &pk) } }

// ---------------- circuit context ----------------
#[derive(Clone, Copy)]
enum Bit { C(bool), V(ExprId) }
type Word = Vec<Bit>; // 32 bits, LSB first

struct Ctx { b: CircuitBuilder<EF>, privs: Vec<EF>, consts: HashMap<i64, ExprId>, buf: Vec<ExprId>, cap: Vec<ExprId>, last: Vec<ExprId>, fs_perms: usize, ok: bool }
impl Ctx {
    fn new() -> Self { let mut b = CircuitBuilder::<EF>::new(); b.enable_keccak_f1600::<F>(); let mut c = Ctx { b, privs: vec![], consts: HashMap::new(), buf: vec![], cap: vec![], last: vec![], fs_perms: 0, ok: true }; let z = c.c(0); c.cap = vec![z; 32]; c }
    fn c(&mut self, v: i64) -> ExprId { if let Some(&e) = self.consts.get(&v) { return e; } let e = self.b.define_const(fe(v)); self.consts.insert(v, e); e }
    fn p(&mut self, v: i64) -> ExprId { let e = self.b.alloc_private_input("w"); self.privs.push(fe(v)); e }
    fn addc(&mut self, x: ExprId, k: i64) -> ExprId { if k == 0 { x } else { let kc = self.c(k); self.b.add(x, kc) } }
    fn lin(&mut self, t: &[(ExprId, i64)], k: i64) -> ExprId { let mut acc: Option<ExprId> = if k != 0 { Some(self.c(k)) } else { None };
        for &(x, m) in t { acc = Some(match acc { None => if m == 1 { x } else { let mc = self.c(m); self.b.mul(x, mc) }, Some(a) => if m == 1 { self.b.add(a, x) } else { let mc = self.c(m); self.b.mul_add(x, mc, a) } }); }
        acc.unwrap_or_else(|| self.c(0)) }
    fn zero(&mut self, x: ExprId) { self.b.assert_zero(x); }
    fn eq(&mut self, a: ExprId, b: ExprId) { let d = self.b.sub(a, b); self.b.assert_zero(d); }
    fn absorb(&mut self, e: ExprId) { self.buf.push(e); if self.buf.len() == 68 { self.perm(); } }
    fn perm(&mut self) { let z = self.c(0); let mut st: Vec<ExprId> = self.buf.drain(..).collect(); st.resize(68, z); st.extend(self.cap.iter().copied());
        let out = self.b.add_keccak_f1600(&st).unwrap(); self.cap = out[68..].to_vec(); self.last = out; self.fs_perms += 1; }
    fn challenge(&mut self) -> ExprId { let one = self.c(1); self.absorb(one); if !self.buf.is_empty() { self.perm(); }
        let o = self.last.clone(); let co: Vec<ExprId> = (0..5).map(|i| self.lin(&[(o[2 * i], 1), (o[2 * i + 1], 65536)], 0)).collect();
        self.b.recompose_base_coeffs_to_ext_via_alu::<F>(&co).unwrap() }
    // range check an existing expression: val + off in [0, 2^n)
    fn range(&mut self, v: ExprId, val: i64, n: u32, off: i64) {
        let u = val + off; if !(u >= 0 && u < (1i64 << n)) { self.ok = false; }
        let ue = self.addc(v, off);
        if n <= 16 { self.absorb(ue); if n < 16 { let u2 = self.addc(ue, 65536 - (1 << n)); self.absorb(u2); } }
        else { let uu = u.rem_euclid(1i64 << n); let a = self.p(uu & 0xffff); let bb = self.p(uu >> 16); let r = self.lin(&[(a, 1), (bb, 65536)], 0); self.eq(ue, r); self.absorb(a); self.absorb(bb); let m = n - 16; if m < 16 { let b2 = self.addc(bb, 65536 - (1 << m)); self.absorb(b2); } }
    }
    // new witness with val + off in [0, 2^n)
    fn rnew(&mut self, val: i64, n: u32, off: i64) -> ExprId {
        let u = val + off; if !(u >= 0 && u < (1i64 << n)) { self.ok = false; } let uu = u.rem_euclid(1i64 << n);
        if n <= 16 { let ue = self.p(uu); self.absorb(ue); if n < 16 { let u2 = self.addc(ue, 65536 - (1 << n)); self.absorb(u2); } if n == 16 && off == 0 { let _touch = self.addc(ue, 1); return ue; } self.addc(ue, -off) }
        else { let a = self.p(uu & 0xffff); let bb = self.p(uu >> 16); self.absorb(a); self.absorb(bb); let m = n - 16; if m < 16 { let b2 = self.addc(bb, 65536 - (1 << m)); self.absorb(b2); } self.lin(&[(a, 1), (bb, 65536)], -off) }
    }
    fn bitp(&mut self, v: bool) -> ExprId { let e = self.p(v as i64); self.b.assert_bool(e); e }
    // ---- bits / SHA-256 ----
    fn ex(&mut self, x: Bit) -> ExprId { match x { Bit::C(v) => self.c(v as i64), Bit::V(e) => e } }
    fn xor(&mut self, a: Bit, b: Bit) -> Bit { match (a, b) {
        (Bit::C(x), Bit::C(y)) => Bit::C(x ^ y), (Bit::C(false), v) | (v, Bit::C(false)) => v,
        (Bit::C(true), Bit::V(x)) | (Bit::V(x), Bit::C(true)) => { let o = self.c(1); Bit::V(self.b.sub(o, x)) }
        (Bit::V(x), Bit::V(y)) => { let t = self.b.mul(x, y); let s = self.b.add(x, y); let m2 = self.c(-2); Bit::V(self.b.mul_add(t, m2, s)) } } }
    fn and(&mut self, a: Bit, b: Bit) -> Bit { match (a, b) { (Bit::C(x), Bit::C(y)) => Bit::C(x & y), (Bit::C(false), _) | (_, Bit::C(false)) => Bit::C(false), (Bit::C(true), v) | (v, Bit::C(true)) => v, (Bit::V(x), Bit::V(y)) => Bit::V(self.b.mul(x, y)) } }
    fn ch(&mut self, e: Bit, f: Bit, g: Bit) -> Bit { match e { Bit::C(true) => f, Bit::C(false) => g, Bit::V(ev) => match (f, g) {
        (Bit::C(x), Bit::C(y)) if x == y => Bit::C(x), (Bit::C(true), Bit::C(false)) => Bit::V(ev), (Bit::C(false), Bit::C(true)) => self.xor(e, Bit::C(true)),
        _ => { let fe_ = self.ex(f); let ge = self.ex(g); let d = self.b.sub(fe_, ge); Bit::V(self.b.mul_add(ev, d, ge)) } } } }
    fn maj(&mut self, a: Bit, b: Bit, c: Bit) -> Bit { if let (Bit::C(x), Bit::C(y), Bit::C(z)) = (a, b, c) { return Bit::C((x as u8 + y as u8 + z as u8) >= 2); }
        let t = self.and(a, b); let x = self.xor(a, b); match (c, x) { (Bit::C(false), _) => t, (_, Bit::C(false)) => t, _ => { let ce = self.ex(c); let xe = self.ex(x); let te = self.ex(t); Bit::V(self.b.mul_add(ce, xe, te)) } } }
    fn half(&mut self, w: &Word, h: usize, terms: &mut Vec<(ExprId, i64)>, k: &mut i64) { for i in 0..16 { match w[16 * h + i] { Bit::C(true) => *k += 1 << i, Bit::C(false) => {}, Bit::V(e) => terms.push((e, 1 << i)) } } }
    fn bits_of(&mut self, x: ExprId, n: usize) -> Vec<Bit> { self.b.decompose_to_bits::<F>(x, n).unwrap().into_iter().map(Bit::V).collect() }
    fn addw(&mut self, ws: &[&Word], k: u32) -> Word {
        let nb = 16 + (usize::BITS - (ws.len() + 1).leading_zeros()) as usize;
        let mut t = vec![]; let mut kc = (k & 0xffff) as i64; for w in ws { self.half(w, 0, &mut t, &mut kc); }
        let lo = self.lin(&t, kc); let lb = self.bits_of(lo, nb);
        let mut t = vec![]; let mut kc = (k >> 16) as i64; for w in ws { self.half(w, 1, &mut t, &mut kc); }
        for i in 16..nb { if let Bit::V(e) = lb[i] { t.push((e, 1 << (i - 16))); } }
        let hi = self.lin(&t, kc); let hb = self.bits_of(hi, nb);
        let mut o = lb[..16].to_vec(); o.extend_from_slice(&hb[..16]); o }
    fn cword(v: u32) -> Word { (0..32).map(|i| Bit::C((v >> i) & 1 == 1)).collect() }
    fn rotr(w: &Word, n: usize) -> Word { (0..32).map(|i| w[(i + n) % 32]).collect() }
    fn shr(w: &Word, n: usize) -> Word { (0..32).map(|i| if i + n < 32 { w[i + n] } else { Bit::C(false) }).collect() }
    fn x3(&mut self, a: &Word, b: &Word, c: &Word) -> Word { (0..32).map(|i| { let t = self.xor(a[i], b[i]); self.xor(t, c[i]) }).collect() }
    fn compress(&mut self, h: &[Word], blk: &[Word]) -> Vec<Word> {
        let mut w: Vec<Word> = blk.to_vec();
        for i in 16..64 { let a = Self::rotr(&w[i - 15], 7); let b = Self::rotr(&w[i - 15], 18); let c = Self::shr(&w[i - 15], 3); let s0 = self.x3(&a, &b, &c);
            let a = Self::rotr(&w[i - 2], 17); let b = Self::rotr(&w[i - 2], 19); let c = Self::shr(&w[i - 2], 10); let s1 = self.x3(&a, &b, &c);
            let (w16, w7) = (w[i - 16].clone(), w[i - 7].clone()); let n = self.addw(&[&w16, &s0, &w7, &s1], 0); w.push(n); }
        let mut v: Vec<Word> = h.to_vec();
        for i in 0..64 {
            let (a, b, c, d, e, f, g, hh) = (v[0].clone(), v[1].clone(), v[2].clone(), v[3].clone(), v[4].clone(), v[5].clone(), v[6].clone(), v[7].clone());
            let s1 = { let x = Self::rotr(&e, 6); let y = Self::rotr(&e, 11); let z = Self::rotr(&e, 25); self.x3(&x, &y, &z) };
            let chv: Word = (0..32).map(|j| self.ch(e[j], f[j], g[j])).collect();
            let s0 = { let x = Self::rotr(&a, 2); let y = Self::rotr(&a, 13); let z = Self::rotr(&a, 22); self.x3(&x, &y, &z) };
            let mj: Word = (0..32).map(|j| self.maj(a[j], b[j], c[j])).collect();
            let wi = w[i].clone();
            let na = self.addw(&[&hh, &s1, &chv, &wi, &s0, &mj], SHA_K[i]);
            let ne = self.addw(&[&d, &hh, &s1, &chv, &wi], SHA_K[i]);
            v = vec![na, a, b, c, ne, e, f, g];
        }
        (0..8).map(|i| { let (x, y) = (h[i].clone(), v[i].clone()); self.addw(&[&x, &y], 0) }).collect()
    }
    fn hornr(&mut self, cs: &[ExprId], r: ExprId) -> ExprId { let mut acc = cs[cs.len() - 1]; for i in (0..cs.len() - 1).rev() { acc = self.b.mul_add(acc, r, cs[i]); } acc }
}

// bytes (LSB-first bits) from a 16-bit limb expression
fn limb_bytes(cx: &mut Ctx, l: ExprId) -> ([Bit; 8], [Bit; 8]) { let b = cx.bits_of(l, 16); (b[..8].try_into().unwrap(), b[8..].try_into().unwrap()) }
fn cbyte(v: u8) -> [Bit; 8] { core::array::from_fn(|i| Bit::C((v >> i) & 1 == 1)) }

struct Leaf { privs: Vec<EF>, pubs: Vec<u32>, ok: bool }

// Builds the leaf circuit (structure independent of data) and fills its witness for header h after state sin.
fn build_leaf(h: &Hdr, sin: &St, sout: &St) -> (Ctx, Leaf, Vec<ExprId>, usize) {
    let mut cx = Ctx::new();
    let pubs_e: Vec<ExprId> = (0..NPUB).map(|_| cx.b.public_input()).collect();
    let mut pubs = sin.vals(); pubs.extend(sout.vals()); pubs.push(1);
    let (si, so) = (0usize, NS);
    let one = cx.c(1);
    // count == 1, height link
    { let d = cx.b.sub(pubs_e[2 * NS], one); cx.zero(d); }
    { let t = cx.b.add(pubs_e[si + 16], one); cx.eq(pubs_e[so + 16], t); }
    // absorb public state (binds challenge to the statement)
    for i in 0..2 * NS { if i % NS != 16 { cx.absorb(pubs_e[i]); } } // heights are bound via hl/hl2 limbs below
    // ---- SHA-256 opening: sha256(SEAL || inner || next || claim) == hash ----
    let inner_l: Vec<ExprId> = limbs(&h.inner).iter().map(|&v| cx.rnew(v as i64, 16, 0)).collect();
    let mut mb: Vec<[Bit; 8]> = SEAL.iter().map(|&c| cbyte(c)).collect();
    let mut src: Vec<ExprId> = inner_l.clone(); src.extend_from_slice(&pubs_e[so + 17..so + 33]); src.extend_from_slice(&pubs_e[so + 33..so + 49]);
    for &l in &src { let (lo, hi) = limb_bytes(&mut cx, l); mb.push(lo); mb.push(hi); }
    mb.push(cbyte(0x80)); while mb.len() % 64 != 56 { mb.push(cbyte(0)); } for b in (113u64 * 8).to_be_bytes() { mb.push(cbyte(b)); }
    assert_eq!(mb.len(), 128);
    let mut hs: Vec<Word> = SHA_IV.iter().map(|&v| Ctx::cword(v)).collect();
    for blk in mb.chunks(64) { let ws: Vec<Word> = (0..16).map(|i| { let mut w = vec![]; for k in (0..4).rev() { w.extend_from_slice(&blk[4 * i + k]); } w }).collect(); hs = cx.compress(&hs, &ws); }
    // digest bytes BE -> limbs == hash limbs (sout.hash)
    let mut db: Vec<Vec<Bit>> = vec![]; for w in &hs { for k in (0..4).rev() { db.push(w[8 * k..8 * k + 8].to_vec()); } }
    for k in 0..16 { let mut t = vec![]; let mut kc = 0i64; for (j, bt) in db[2 * k].iter().chain(db[2 * k + 1].iter()).enumerate() { match bt { Bit::C(true) => kc += 1 << j, Bit::C(false) => {}, Bit::V(e) => t.push((*e, 1i64 << j)) } }
        let v = cx.lin(&t, kc); cx.eq(v, pubs_e[so + k]); }
    // ---- committee keys ----
    let pk: Vec<[u16; 512]> = h.pks.iter().map(|p| falcon::decode_pk(p).unwrap()).collect();
    let mut hh0 = vec![]; let mut hh1 = vec![]; let mut kids = vec![];
    for j in 0..6 { let mut a0 = vec![]; let mut a1 = vec![]; let mut be = vec![];
        for i in 0..512 { let v = pk[j][i] as i64; let x0 = cx.rnew(v & 127, 7, 0); let e = cx.bitp((v >> 7) & 1 == 1); cx.absorb(e); let hb = cx.rnew(v >> 8, 8, 0);
            let h1 = cx.lin(&[(hb, 2), (e, 1)], 0); a0.push(x0); a1.push(h1);
            // BE u16 bytes -> keccak limb = hi_byte + 256*lo_byte = (v>>8) + 256*(v&255)
            be.push(cx.lin(&[(hb, 1), (x0, 256), (e, 32768)], 0)); }
        let kid = cx.b.keccak256_limbs::<F>(&be).unwrap(); kids.push(kid); hh0.push(a0); hh1.push(a1); }
    // acc' = K(K(acc_in, cur), K(K(K(k1,k2),K(k3,k4)),K(k5,k6))) with cur = sin.next
    let kc = |cx: &mut Ctx, a: &[ExprId], b: &[ExprId]| -> Vec<ExprId> { cx.b.keccak256_compress(a, b).unwrap() };
    let t12 = kc(&mut cx, &kids[0], &kids[1]); let t34 = kc(&mut cx, &kids[2], &kids[3]); let t56 = kc(&mut cx, &kids[4], &kids[5]);
    let t14 = kc(&mut cx, &t12, &t34); let tk = kc(&mut cx, &t14, &t56);
    let ac = kc(&mut cx, &pubs_e[si + 49..si + 65].to_vec(), &pubs_e[si + 17..si + 33].to_vec()); let accn = kc(&mut cx, &ac, &tk);
    for k in 0..16 { cx.eq(accn[k], pubs_e[so + 49 + k]); }
    // ---- signatures ----
    assert_eq!(h.sigs.len(), 4);
    let msg = msg_bytes(h); let ml = limbs(&msg); assert_eq!(ml.len(), 46);
    // message limbs as expressions (constants + public parent/hash + height bytes)
    let hl = cx.rnew(((h.height >> 24) & 255) as i64 + 256 * ((h.height >> 16) & 255) as i64, 16, 0);
    let hl2 = cx.rnew(((h.height >> 8) & 255) as i64 + 256 * (h.height & 255) as i64, 16, 0);
    { // height = byte-swapped limbs: height = 2^24*b3 + 2^16*b2 + 2^8*b1 + b0, hl = b3 + 256 b2, hl2 = b1 + 256 b0
        let hb = cx.bits_of(hl, 16); let hb2 = cx.bits_of(hl2, 16); let mut t = vec![];
        for j in 0..8 { if let Bit::V(e) = hb[j] { t.push((e, 1i64 << (24 + j))); } if let Bit::V(e) = hb[8 + j] { t.push((e, 1i64 << (16 + j))); } if let Bit::V(e) = hb2[j] { t.push((e, 1i64 << (8 + j))); } if let Bit::V(e) = hb2[8 + j] { t.push((e, 1i64 << j)); } }
        let v = cx.lin(&t, 0); cx.eq(v, pubs_e[so + 16]); }
    let mut mlim: Vec<ExprId> = vec![];
    for k in 0..8 { let c = ml[k] as i64; mlim.push(cx.c(c)); }
    let z = cx.c(0); mlim.push(z); mlim.push(z); mlim.push(hl); mlim.push(hl2);
    for k in 0..16 { mlim.push(pubs_e[si + k]); } for k in 0..16 { mlim.push(pubs_e[so + k]); }
    mlim.push(z); { let c = ml[45] as i64; mlim.push(cx.c(c)); }
    assert_eq!(mlim.len(), 46);
    let ln = falcon::FIVE_Q as i64; // 61445
    struct SigW { s1: Vec<ExprId>, s2: Vec<ExprId>, p0: Vec<ExprId>, m0: Vec<ExprId>, k1: Vec<ExprId>, r1: Vec<ExprId>, m1: Vec<ExprId>, kk: Vec<ExprId>, ws: Vec<ExprId>, acc: Vec<ExprId>, mk: Vec<ExprId>, sel: Vec<ExprId> }
    let mut sw: Vec<SigW> = vec![];
    let mut colsum = vec![vec![]; 6];
    for (pos, sig) in &h.sigs {
        let (nonce, s2v) = falcon::decode_sig(sig).unwrap();
        let (c, samples) = falcon::hash_to_point_ct(&nonce, &msg);
        let hk = &pk[*pos];
        // selection one-hot
        let sel: Vec<ExprId> = (0..6).map(|k| cx.bitp(k == *pos)).collect();
        { let s = cx.lin(&sel.iter().map(|&e| (e, 1)).collect::<Vec<_>>(), -1); cx.zero(s); }
        for k in 0..6 { colsum[k].push(sel[k]); cx.absorb(sel[k]); }
        // HashToPoint: SHAKE256(nonce || msg), 11 permutations, 717 samples
        let nl: Vec<ExprId> = limbs(&nonce).iter().map(|&v| cx.rnew(v as i64, 16, 0)).collect();
        let mut inp: Vec<ExprId> = nl.clone(); inp.extend_from_slice(&mlim); inp.push(cx.c(0x1F)); while inp.len() < 67 { inp.push(z); } inp.push(cx.c(32768)); inp.resize(100, z);
        let mut stream: Vec<ExprId> = vec![]; let mut st = cx.b.add_keccak_f1600(&inp).unwrap();
        loop { stream.extend_from_slice(&st[..68]); if stream.len() >= falcon::H2P_SAMPLES { break; } st = cx.b.add_keccak_f1600(&st).unwrap(); }
        let raw = falcon::shake256(&[&nonce[..], &msg[..]].concat(), 2 * falcon::H2P_SAMPLES);
        let mut ws = vec![]; let mut acc = vec![]; let mut mk = vec![]; let mut cnt = 0i64; let mut cnte = cx.c(0); let mut tsum = cx.c(0);
        for u in 0..falcon::H2P_SAMPLES { let (b0v, b1v) = (raw[2 * u] as i64, raw[2 * u + 1] as i64); let l = stream[u];
            let b1 = cx.rnew(b1v, 8, 0); let b0 = cx.lin(&[(l, 1), (b1, -256)], 0); cx.range(b0, b0v, 8, 0);
            let wv = 256 * b0v + b1v; if wv < ln { assert_eq!((wv % falcon::Q as i64) as u16, samples[u]); } let w = cx.lin(&[(b0, 256), (b1, 1)], 0);
            let av = wv < ln; let a = cx.bitp(av); cnt += av as i64; cnte = cx.b.add(cnte, a);
            // d = (w - 61445) + a*(122889 - 2w) in [0, 2^16): a=1 -> 61444 - w >= 0 ; a=0 -> w - 61445 >= 0
            let dv = if av { ln - 1 - wv } else { wv - ln };
            let m2w = cx.lin(&[(w, -2)], 2 * ln - 1); let base = cx.addc(w, -ln); let d = cx.b.mul_add(a, m2w, base); cx.range(d, dv, 16, 0);
            let mv = av && cnt == 512; let e = cx.bitp(mv); mk.push(e); tsum = cx.b.mul_add(e, cnte, tsum);
            ws.push(w); acc.push(a); }
        assert!(cnt >= 512);
        { let s = cx.lin(&mk.iter().map(|&e| (e, 1)).collect::<Vec<_>>(), -1); cx.zero(s); }
        { let s = cx.addc(tsum, -512); cx.zero(s); }
        { let mut t = cx.c(0); for u in 0..mk.len() { t = cx.b.mul_add(mk[u], acc[u], t); } let d = cx.b.sub(t, one); cx.zero(d); }
        // ring witness: s1 = c - s2*h mod q (centered), split h = h0 + 128 h1
        let s1v = falcon::recover_s1(&c, &s2v, hk);
        let h0: Vec<i64> = hk.iter().map(|&v| (v & 127) as i64).collect(); let h1: Vec<i64> = hk.iter().map(|&v| (v >> 7) as i64).collect();
        let s2i: Vec<i64> = s2v.iter().map(|&v| v as i64).collect();
        let nmul = |a: &[i64], b: &[i64]| -> Vec<i64> { let mut o = vec![0i64; 1023]; for i in 0..512 { for j in 0..512 { o[i + j] += a[i] * b[j]; } } o };
        let red = |o: &Vec<i64>| -> (Vec<i64>, Vec<i64>) { let mut r = vec![0i64; 512]; let mut m = vec![0i64; 511]; for i in 0..512 { r[i] = o[i]; } for i in 512..1023 { m[i - 512] = o[i]; r[i - 512] -= o[i]; } (r, m) };
        let (p0, m0) = red(&nmul(&s2i, &h0));
        let (p1, m1) = red(&nmul(&s2i, &h1));
        let r1v: Vec<i64> = p1.iter().map(|&x| x.rem_euclid(falcon::Q as i64)).collect(); let k1v: Vec<i64> = (0..512).map(|i| (p1[i] - r1v[i]) / falcon::Q as i64).collect();
        let wv: Vec<i64> = c.iter().map(|&x| x as i64).collect(); // sample value w ≡ c mod q; we use the selected w directly (w = c + q*t). use c lifted below
        // selected raw sample values (first 512 accepted)
        let mut sel_w = vec![]; for u in 0..falcon::H2P_SAMPLES { let w = 256 * raw[2 * u] as i64 + raw[2 * u + 1] as i64; if w < ln && sel_w.len() < 512 { sel_w.push(w); } }
        for i in 0..512 { assert_eq!(sel_w[i] % falcon::Q as i64, wv[i]); }
        let kv: Vec<i64> = (0..512).map(|i| { let d = s1v[i] as i64 + p0[i] + 128 * r1v[i] - sel_w[i]; assert_eq!(d % falcon::Q as i64, 0); d / falcon::Q as i64 }).collect();
        let s1e: Vec<ExprId> = s1v.iter().map(|&v| cx.rnew(v as i64, 15, 1 << 14)).collect();
        let s2e: Vec<ExprId> = s2i.iter().map(|&v| cx.rnew(v, 15, 1 << 14)).collect();
        let p0e: Vec<ExprId> = p0.iter().map(|&v| cx.rnew(v, 28, 1 << 27)).collect();
        let m0e: Vec<ExprId> = m0.iter().map(|&v| cx.rnew(v, 28, 1 << 27)).collect();
        let k1e: Vec<ExprId> = k1v.iter().map(|&v| cx.rnew(v, 16, 1 << 15)).collect();
        let r1e: Vec<ExprId> = r1v.iter().map(|&v| cx.rnew(v, 16, 0)).collect();
        let m1e: Vec<ExprId> = m1.iter().map(|&v| cx.rnew(v, 28, 1 << 27)).collect();
        let kke: Vec<ExprId> = kv.iter().map(|&v| cx.rnew(v, 16, 1 << 15)).collect();
        // norm: ||s1||^2 + ||s2||^2 <= L2 (chunks of 4 coefficient pairs -> groups of 32 chunks -> total)
        let mut groups = vec![]; let mut gv = vec![];
        for g in 0..8 { let mut chs = vec![]; let mut csum = 0i64;
            for ch in 0..32 { let mut t = cx.c(0); let mut v = 0i64; for q in 0..2 { let i = 64 * g + 2 * ch + q; t = cx.b.mul_add(s1e[i], s1e[i], t); t = cx.b.mul_add(s2e[i], s2e[i], t); v += (s1v[i] as i64).pow(2) + s2i[i].pow(2); }
                let l2 = falcon::L2BOUND as i64; let dd = cx.lin(&[(t, -1)], l2); cx.range(dd, l2 - v, 26, 0); chs.push((t, 1)); csum += v; }
            let gs = cx.lin(&chs, 0); let l2 = falcon::L2BOUND as i64; let dd = cx.lin(&[(gs, -1)], l2); cx.range(dd, l2 - csum, 26, 0); groups.push((gs, 1)); gv.push(csum); }
        { let tot = cx.lin(&groups, 0); let l2 = falcon::L2BOUND as i64; let v: i64 = gv.iter().sum(); let dd = cx.lin(&[(tot, -1)], l2); cx.range(dd, l2 - v, 26, 0); }
        sw.push(SigW { s1: s1e, s2: s2e, p0: p0e, m0: m0e, k1: k1e, r1: r1e, m1: m1e, kk: kke, ws, acc, mk, sel });
    }
    for k in 0..6 { let s = cx.lin(&colsum[k].iter().map(|&e| (e, 1)).collect::<Vec<_>>(), 0); cx.b.assert_bool(s); }
    for k in 0..6 { for i in 0..16 { cx.absorb(kids[k][i]); } }
    // ---- Fiat-Shamir point r over everything committed above ----
    let fs = cx.fs_perms;
    let r = cx.challenge();
    let r512 = cx.b.exp_power_of_2(r, 9); let r512p1 = cx.b.add(r512, one);
    let h0r: Vec<ExprId> = (0..6).map(|j| { let v = hh0[j].clone(); cx.hornr(&v, r) }).collect();
    let h1r: Vec<ExprId> = (0..6).map(|j| { let v = hh1[j].clone(); cx.hornr(&v, r) }).collect();
    let qc = cx.c(falcon::Q as i64); let c128 = cx.c(128);
    for s in &sw {
        let h0s = cx.b.inner_product(&s.sel, &h0r); let h1s = cx.b.inner_product(&s.sel, &h1r);
        let s1r = cx.hornr(&s.s1, r); let s2r = cx.hornr(&s.s2, r); let p0r = cx.hornr(&s.p0, r); let m0r = cx.hornr(&s.m0, r);
        let k1r = cx.hornr(&s.k1, r); let r1r = cx.hornr(&s.r1, r); let m1r = cx.hornr(&s.m1, r); let kr = cx.hornr(&s.kk, r);
        // (a) s2*h0 = P0 + (x^512+1) M0
        { let t = cx.b.mul(s2r, h0s); let u = cx.b.mul_add(r512p1, m0r, p0r); cx.eq(t, u); }
        // (b) s2*h1 = q k1 + r1 + (x^512+1) M1
        { let t = cx.b.mul(s2r, h1s); let u = cx.b.mul_add(qc, k1r, r1r); let u = cx.b.mul_add(r512p1, m1r, u); cx.eq(t, u); }
        // (c) s1 + P0 + 128 r1 - W = q k ; W(r) = sum over the first 512 accepted samples w_u r^pos
        let mut pw = one; let mut wr = cx.c(0); let mut emark = cx.c(0);
        for u in 0..s.ws.len() { let live = cx.b.sub(one, emark); let take = cx.b.mul(s.acc[u], live);
            let tw = cx.b.mul(take, s.ws[u]); wr = cx.b.mul_add(tw, pw, wr);
            // pw *= (1 + take*(r-1))
            let rm1 = cx.addc(r, -1); let f = cx.b.mul_add(take, rm1, one); pw = cx.b.mul(pw, f);
            emark = cx.b.add(emark, s.mk[u]); }
        { let t = cx.b.add(s1r, p0r); let t = cx.b.mul_add(c128, r1r, t); let t = cx.b.sub(t, wr); let u = cx.b.mul(qc, kr); cx.eq(t, u); }
    }
    let schema_slots = pubs_e.clone();
    let ok = cx.ok; let privs = std::mem::take(&mut cx.privs);
    (cx, Leaf { privs, pubs, ok }, schema_slots, fs)
}

fn main() {
    let limits = ArtifactLimits::default();
    let lb = env("LB", 2); let q = env("Q", 64); let pow = env("POW", 20);
    let desc = FriConfigV1::new(SuiteIdV1::KoalaBearD5Poseidon2BinaryFri, lb, 0, 2, q, 0, pow, 0, 0, 0, 0);
    let cfg = || koala_bear_d5_poseidon2_binary(&desc, &limits.verifier).expect("config");
    let dir = std::env::var("DATA").unwrap_or("/workspace/fm31/data/real".into());
    let mut names: Vec<String> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().path().to_string_lossy().to_string()).filter(|p| p.ends_with(".txt")).collect(); names.sort();
    let nh = env("NH", 12) as usize; let bsz = env("BATCH", 6) as usize;
    let hdrs: Vec<Hdr> = names.iter().take(nh).map(|p| load(p)).collect();
    // host-side chain replay: independent expected states (the anchors)
    let anchor = St { hash: hdrs[0].parent, height: hdrs[0].height - 1, next: hdrs[0].cur, claim: [0; 32], acc: [0; 32] };
    let mut states = vec![anchor];
    for h in &hdrs { let s = step(states.last().unwrap(), h);
        let mut m = SEAL.to_vec(); m.extend_from_slice(&h.inner); m.extend_from_slice(&h.next); m.extend_from_slice(&h.claim);
        assert_eq!(sha256(&m), h.hash, "host sha opening {}", h.height); assert_eq!(h.parent, states.last().unwrap().hash); assert_eq!(h.cur, states.last().unwrap().next);
        let msg = msg_bytes(h); for (p, sg) in &h.sigs { assert!(falcon::verify_detached(&h.pks[*p], sg, &msg), "host falcon verify {} {}", h.height, p); }
        states.push(s); }
    println!("host replay OK: {} headers {}..{}, 4-of-6 sigs verify, SHA openings match", hdrs.len(), hdrs[0].height, hdrs.last().unwrap().height);
    // ---- leaf circuit ----
    let t = Instant::now();
    let (cx, leaf0, slots, fsp) = build_leaf(&hdrs[0], &states[0], &states[1]);
    let mut b = cx.b;
    let schema = b.set_statement_exports::<F>(&slots.iter().map(|&s| StatementExport::Base(s)).collect::<Vec<_>>()).unwrap();
    let circuit = b.build().unwrap();
    if let Some(i) = circuit.private_input_rows.iter().position(|w| w.0 == env("DBGW", 0)) { println!("DBG private index {i}"); }
    println!("leaf circuit built {:.1}s: privs {} fs_perms {} ok {}", t.elapsed().as_secs_f64(), leaf0.privs.len(), fsp, leaf0.ok);
    let pre: Vec<Box<dyn NpoPreprocessor<F>>> = vec![Box::new(KeccakF1600Preprocessor), Box::new(StatementPreprocessor::new(schema.clone()))];
    let airb: Vec<Box<dyn NpoAirBuilder<Config, 5>>> = vec![Box::new(KeccakF1600AirBuilder::<5>), Box::new(StatementAirBuilder::<5>::new(schema.clone()))];
    let mut prover = BatchStarkProver::new(cfg()).with_table_packing(TablePacking::new(4, 4).with_min_trace_height(32));
    prover.register_table_prover(Box::new(KeccakF1600Prover::<5>));
    prover.register_table_prover(Box::new(StatementProver::<5>::new(schema)));
    let t = Instant::now();
    let prepared = prover.prepare_circuit::<EF, 5>(&circuit, &pre, &airb, ConstraintProfile::Standard).expect("prepare");
    println!("leaf prepare {:.1}s", t.elapsed().as_secs_f64());
    let v = prepared.verifier();
    let to_f = |p: &[u32]| -> Vec<F> { p.iter().map(|&x| F::from_u32(x)).collect() };
    let run = |l: &Leaf| -> Result<p3_circuit_prover::BatchStarkProof<Config>, String> {
        let mut r = circuit.runner(); r.set_public_inputs(&l.pubs.iter().map(|&x| EF::from(F::from_u32(x))).collect::<Vec<_>>()).map_err(|e| format!("{e:?}"))?;
        r.set_private_inputs(&l.privs).map_err(|e| format!("{e:?}"))?; let tr = r.run().map_err(|e| format!("{e:?}"))?;
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| prepared.prove(&tr))).map_err(|_| "prover panic".to_string())?.map_err(|e| format!("{e:?}")) };
    let only_leaf = std::env::var("ONLYLEAF").is_ok();
    // ---- prove all leaves ----
    let mut leaves = vec![]; let mut stmts = vec![];
    hwm_reset();
    for i in 0..hdrs.len() {
        let (_c, l, _, _) = if i == 0 { (Ctx::new(), Leaf { privs: leaf0.privs.clone(), pubs: leaf0.pubs.clone(), ok: leaf0.ok }, vec![], 0) } else { build_leaf(&hdrs[i], &states[i], &states[i + 1]) };
        assert!(l.ok, "witness out of range at header {}", hdrs[i].height);
        let t = Instant::now(); let p = run(&l).expect("leaf prove"); let dt = t.elapsed().as_secs_f64();
        let st = to_f(&l.pubs); v.verify(&p, &st).expect("leaf verify");
        let sz = postcard::to_allocvec(&p).map(|x| x.len()).unwrap_or(0);
        println!("LEAF h{} prove {:.2}s size {} B verify OK", hdrs[i].height, dt, sz);
        leaves.push(p); stmts.push(st);
        if only_leaf { break; }
    }
    println!("LEAF peak RSS {} MB", hwm_mb());
    // ---- tamper tests at leaf level ----
    if std::env::var("NOTAMPER").is_err() && hdrs.len() >= 3 {
        let try_leaf = |name: &str, h: &Hdr, sin: &St, sout: &St| { let (_c, l, _, _) = build_leaf(h, sin, sout); let r = run(&l); let rej = match &r { Err(_) => true, Ok(p) => v.verify(p, &to_f(&l.pubs)).is_err() };
            println!("TAMPER {name}: {}", if rej { format!("REJECTED ({})", r.err().map(|e| e.chars().take(90).collect::<String>()).unwrap_or("verify failed".into())) } else { "ACCEPTED (BAD)".into() }); };
        // T1 skipped header: header i+2 claimed directly after state i
        { let s = step(&states[1], &hdrs[2]); try_leaf("T1 skipped header (h3 after h1 state)", &hdrs[2], &states[1], &s); }
        // T2 broken parent link: header signed with a different parent than the previous hash
        { let mut sin = states[1]; sin.hash[0] ^= 1; let s = step(&sin, &hdrs[1]); try_leaf("T2 broken parent link", &hdrs[1], &sin, &s); }
        // T3 fake committee change: claim a different next committee root
        { let mut s = states[2]; s.next[5] ^= 0x10; let mut h = hdrs[1].clone(); h.next = s.next; try_leaf("T3 fake committee change", &h, &states[1], &s); }
    }
    if only_leaf { return; }
    // ---- aggregation: batches as state-transition subtrees, then the joining root ----
    let backend = || FriRecursionBackend::<16, 8, _>::new_d5(Poseidon2Config::KOALA_BEAR_D1_W16);
    let layout = || StateTransitionLayout::base(NS, 8).unwrap();
    type Node = (p3_circuit_prover::BatchStarkProof<Config>, Vec<F>, p3_circuit_prover::CircuitVerifier<Config>);
    let join = |a: &Node, bb: &Node, tag: &str| -> Result<Node, String> {
        let t = Instant::now(); hwm_reset();
        let owner = TrustedPreparedAggregation::<Config, Config, BatchOnly, BatchOnly, _, 5>::new_state_transition(
            TrustedPreparedSource::BatchStark { verifier: a.2.clone(), proof: &a.0, statement: &a.1 },
            TrustedPreparedSource::BatchStark { verifier: bb.2.clone(), proof: &bb.0, statement: &bb.1 },
            cfg(), backend(), ProveNextLayerParams::default(), layout()).map_err(|e| format!("{e:?}"))?;
        let t1 = t.elapsed().as_secs_f64();
        let out = owner.prove(TrustedPreparedInput::BatchStark { proof: &a.0, statement: &a.1 }, TrustedPreparedInput::BatchStark { proof: &bb.0, statement: &bb.1 }).map_err(|e| format!("{e:?}"))?;
        let mut st = a.1[..NS].to_vec(); st.extend_from_slice(&bb.1[NS..2 * NS]); st.push(a.1[2 * NS] + bb.1[2 * NS]);
        let ver = owner.verifier(); ver.verify(&out.0, &st).map_err(|e| format!("verify {e:?}"))?;
        let sz = postcard::to_allocvec(&out.0).map(|x| x.len()).unwrap_or(0);
        println!("AGG {tag}: setup {:.2}s prove {:.2}s size {} B peakRSS {} MB", t1, t.elapsed().as_secs_f64() - t1, sz, hwm_mb());
        Ok((out.0, st, ver)) };
    let mut nodes: Vec<Node> = leaves.into_iter().zip(stmts.into_iter()).map(|(p, s)| (p, s, v.clone())).collect();
    // T4 mismatched join: leaf 0 with leaf 2 (state discontinuity)
    if std::env::var("NOTAMPER").is_err() && nodes.len() >= 3 { match join(&nodes[0], &nodes[2], "T4") { Err(e) => println!("TAMPER T4 mismatched join: REJECTED ({})", e.chars().take(90).collect::<String>()), Ok(_) => println!("TAMPER T4 mismatched join: ACCEPTED (BAD)") } }
    let mut batches = vec![];
    let mut it = nodes.drain(..).collect::<Vec<_>>();
    let tb = Instant::now();
    while !it.is_empty() { let rest = it.split_off(bsz.min(it.len())); let mut lvl = it; it = rest; let mut d = 0;
        while lvl.len() > 1 { d += 1; let mut nx = vec![]; let mut j = 0; while j + 1 < lvl.len() { nx.push(join(&lvl[j], &lvl[j + 1], &format!("batch{} depth{}", batches.len() + 1, d)).expect("agg")); j += 2; } if j < lvl.len() { nx.push(lvl.pop().unwrap()); } lvl = nx; }
        batches.push(lvl.pop().unwrap()); }
    println!("batches done {:.1}s", tb.elapsed().as_secs_f64());
    let mut root = batches.remove(0); let mut k = 1; while !batches.is_empty() { let nb = batches.remove(0); root = join(&root, &nb, &format!("root join {k}")).expect("root"); k += 1; }
    // end-to-end anchors from the independent host replay
    let mut exp = to_f(&states[0].vals()); exp.extend(to_f(&states[hdrs.len()].vals())); exp.push(F::from_u32(hdrs.len() as u32));
    root.2.verify(&root.0, &exp).expect("root anchors");
    println!("ROOT verifies against host anchors: start h{} -> end h{} count {}", states[0].height, states[hdrs.len()].height, hdrs.len());
    { let mut bad = exp.clone(); bad[0] += F::ONE; println!("wrong start anchor: {}", if root.2.verify(&root.0, &bad).is_err() { "REJECTED" } else { "ACCEPTED (BAD)" }); }
    { let mut bad = exp.clone(); bad[NS + 3] += F::ONE; println!("wrong end anchor: {}", if root.2.verify(&root.0, &bad).is_err() { "REJECTED" } else { "ACCEPTED (BAD)" }); }
    { let mut bad = exp.clone(); bad[2 * NS] += F::ONE; println!("wrong count: {}", if root.2.verify(&root.0, &bad).is_err() { "REJECTED" } else { "ACCEPTED (BAD)" }); }
    // ---- final wrap layer at higher blow-up ----
    let wlist = std::env::var("WLIST").unwrap_or_else(|_| format!("{}:{}", env("WLB", 0), env("WQ", 31)));
    let outfile = std::env::var("OUTFILE").ok();
    for item in wlist.split(',') {
        let parts: Vec<&str> = item.split(':').collect();
        let wl: u32 = parts[0].parse().unwrap();
        let wq: u32 = parts[1].parse().unwrap();
        if wl == 0 { continue; }
        let wpow: u32 = parts.get(2).and_then(|x| x.parse().ok()).unwrap_or_else(|| env("WPOW", 20));
        let wmla: u32 = parts.get(3).and_then(|x| x.parse().ok()).unwrap_or(2);
        let wlfp: u32 = parts.get(4).and_then(|x| x.parse().ok()).unwrap_or(0);
        let bits = (wq as f64) * (wl as f64) / 2.0 + (wpow as f64);
        let wdesc = FriConfigV1::new(SuiteIdV1::KoalaBearD5Poseidon2BinaryFri, wl, wlfp, wmla, wq, 0, wpow, 0, 0, 0, 0);
        let wcfg = koala_bear_d5_poseidon2_binary(&wdesc, &limits.verifier).expect("wcfg");
        hwm_reset(); let t = Instant::now();
        let layer = TrustedPreparedLayer::<Config, Config, BatchOnly, _, 5>::new(TrustedPreparedSource::BatchStark { verifier: root.2.clone(), proof: &root.0, statement: &root.1 }, wcfg, backend(), ProveNextLayerParams::default()).expect("wrap setup");
        let t1 = t.elapsed().as_secs_f64();
        let out = layer.prove(TrustedPreparedInput::BatchStark { proof: &root.0, statement: &root.1 }).expect("wrap prove");
        let t2 = t.elapsed().as_secs_f64() - t1;
        layer.verifier().verify(&out.0, &exp).expect("wrap verify");
        let sz = postcard::to_allocvec(&out.0).map(|x| x.len()).unwrap_or(0);
        let rss = hwm_mb();
        println!("WRAP lb{wl} Q{wq} pow{wpow} mla{wmla} lfp{wlfp} bits{bits:.1}: setup {t1:.2}s prove {t2:.2}s size {sz} B peakRSS {rss} MB verify OK (anchors)");
        let _ = std::io::Write::flush(&mut std::io::stdout());
        if let Some(ref p) = outfile {
            use std::io::Write;
            if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(p) {
                let _ = writeln!(f, "{wl}\t{wq}\t{wpow}\t{wmla}\t{wlfp}\t{bits:.1}\t{t1:.2}\t{t2:.2}\t{sz}\t{rss}\tOK");
            }
        }
    }
    // ---- Keccak-committed final wrap layer for EVM verification ----
    if std::env::var("KECCAK").is_ok() {
        use p3_challenger::{HashChallenger, SerializingChallenger32};
        use p3_commit::ExtensionMmcs;
        use p3_dft::Radix2DitParallel;
        use p3_fri::{FriParameters, TwoAdicFriPcs};
        use p3_keccak::Keccak256Hash;
        use p3_merkle_tree::MerkleTreeMmcs;
        use p3_symmetric::{CompressionFunctionFromHasher, SerializingHasher};
        use p3_uni_stark::StarkConfig;
        use p3_circuit_prover::{
            RecomposeAirBuilder, RecomposeProver, poseidon2_air_builders_for_configs,
            poseidon2_preprocessor, poseidon2_table_provers_d5, recompose_preprocessor,
            Poseidon2SharedPreprocessor,
        };

        static LOG_CHAL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        static LOG_BUF: std::sync::Mutex<Vec<(Vec<u8>, [u8; 32])>> = std::sync::Mutex::new(Vec::new());
        #[derive(Clone, Copy, Default)]
        struct LogKeccak;
        impl p3_symmetric::CryptographicHasher<u8, [u8; 32]> for LogKeccak {
            fn hash_iter<I: IntoIterator<Item = u8>>(&self, input: I) -> [u8; 32] {
                let v: Vec<u8> = input.into_iter().collect();
                let out = Keccak256Hash.hash_slice(&v);
                if LOG_CHAL.load(std::sync::atomic::Ordering::Relaxed) {
                    LOG_BUF.lock().unwrap().push((v, out));
                }
                out
            }
            fn hash_iter_slices<'a, I: IntoIterator<Item = &'a [u8]>>(&self, input: I) -> [u8; 32] {
                let mut v = Vec::new();
                for s in input { v.extend_from_slice(s); }
                let out = Keccak256Hash.hash_slice(&v);
                if LOG_CHAL.load(std::sync::atomic::Ordering::Relaxed) {
                    LOG_BUF.lock().unwrap().push((v, out));
                }
                out
            }
        }
        type ByteHash = LogKeccak;
        type FieldHash = SerializingHasher<ByteHash>;
        type MyCompress = CompressionFunctionFromHasher<ByteHash, 2, 32>;
        type ValMmcs = MerkleTreeMmcs<F, u8, FieldHash, MyCompress, 2, 32>;
        type ChallengeMmcs = ExtensionMmcs<F, EF, ValMmcs>;
        type Dft = Radix2DitParallel<F>;
        type KChallenger = SerializingChallenger32<F, HashChallenger<u8, ByteHash, 32>>;
        type KPcs = TwoAdicFriPcs<F, Dft, ValMmcs, ChallengeMmcs>;
        type KConfig = StarkConfig<KPcs, EF, KChallenger>;

        let kwlb = env("KWLB", 4) as usize;
        let kwq = env("KWQ", 31) as usize;
        let kwpow = env("KWPOW", 20) as usize;
        let kwmla = env("KWMLA", 2) as usize;
        let kwlfp = env("KWLFP", 0) as usize;
        let kbits = (kwq as f64) * (kwlb as f64) / 2.0 + (kwpow as f64);

        let byte_hash = ByteHash {};
        let field_hash = FieldHash::new(byte_hash);
        let compress = MyCompress::new(byte_hash);
        let val_mmcs = ValMmcs::new(field_hash, compress, 0);
        let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
        let fri_params = FriParameters {
            log_blowup: kwlb,
            log_final_poly_len: kwlfp,
            max_log_arity: kwmla,
            num_queries: kwq,
            commit_proof_of_work_bits: 0,
            batch_proof_of_work_bits: 0,
            query_proof_of_work_bits: kwpow,
            mmcs: challenge_mmcs,
        };
        let pcs = KPcs::new(Dft::default(), val_mmcs, fri_params);
        let kchal = KChallenger::from_hasher(vec![], byte_hash);
        let kcfg = KConfig::new(pcs, kchal);

        let p2cfg = Poseidon2Config::KOALA_BEAR_D1_W16;
        let pre: Vec<Box<dyn NpoPreprocessor<F>>> = vec![
            if p2cfg.is_shared() {
                Box::new(Poseidon2SharedPreprocessor::new(vec![p2cfg]))
            } else {
                poseidon2_preprocessor::<F>()
            },
            recompose_preprocessor::<F>(true),
        ];
        let mut airb: Vec<Box<dyn NpoAirBuilder<KConfig, 5>>> =
            poseidon2_air_builders_for_configs::<KConfig, 5>(vec![p2cfg]);
        airb.push(Box::new(RecomposeAirBuilder::<5>::new(1, true)));
        let mut provs = poseidon2_table_provers_d5::<KConfig>(p2cfg);
        provs.push(Box::new(RecomposeProver::<5>::new(1, true)));

        hwm_reset();
        let t = Instant::now();
        let klayer = TrustedPreparedLayer::<Config, KConfig, BatchOnly, _, 5>::new_outer(
            TrustedPreparedSource::BatchStark { verifier: root.2.clone(), proof: &root.0, statement: &root.1 },
            kcfg,
            backend(),
            ProveNextLayerParams::default(),
            pre,
            airb,
            provs,
        ).expect("keccak wrap setup");
        let t1 = t.elapsed().as_secs_f64();
        let kout = klayer.prove_outer(TrustedPreparedInput::BatchStark { proof: &root.0, statement: &root.1 }).expect("keccak wrap prove");
        let t2 = t.elapsed().as_secs_f64() - t1;
        let kver = klayer.verifier_outer();
        LOG_BUF.lock().unwrap().clear();
        LOG_CHAL.store(true, std::sync::atomic::Ordering::Relaxed);
        kver.verify(&kout.0, &exp).expect("keccak wrap verify");
        LOG_CHAL.store(false, std::sync::atomic::Ordering::Relaxed);
        let sz = postcard::to_allocvec(&kout.0).map(|x| x.len()).unwrap_or(0);
        let bp_sz = postcard::to_allocvec(&kout.0.proof).map(|x| x.len()).unwrap_or(0);
        let rss = hwm_mb();
        println!("KECCAK_WRAP lb{kwlb} Q{kwq} pow{kwpow} mla{kwmla} lfp{kwlfp} bits{kbits:.1}: setup {t1:.2}s prove {t2:.2}s total_size {sz} B batch_proof_size {bp_sz} B peakRSS {rss} MB verify OK");
        // Print exact table structure for Solidity verifier design
        let bp = &kout.0.proof;
        println!("KECCAK_TABLES n={} degree_bits={:?}", bp.degree_bits.len(), bp.degree_bits);
        for (idx, inst) in bp.opened_values.instances.iter().enumerate() {
            let b = &inst.base_opened_values;
            let pre_w = b.preprocessed.as_ref().map(|p| (p.local.len(), p.next.as_ref().map(|n| n.len()).unwrap_or(0)));
            let next_w = b.trace_next.as_ref().map(|n| n.len()).unwrap_or(0);
            println!("  table[{idx}] log_deg={} pre={pre_w:?} main_local={} main_next={next_w} perm_local={} perm_next={} quot_chunks={} has_lookup={}",
                bp.degree_bits[idx], b.trace_local.len(), inst.permutation_local.len(), inst.permutation_next.len(), b.quotient_chunks.len(), bp.lookup_terminals[idx].is_some());
        }
        println!("KECCAK_FRI commit_rounds={} final_poly_len={} input_openings={} commit_phase_openings={}",
            bp.opening_proof.commit_phase_commits.len(),
            bp.opening_proof.final_poly.len(),
            bp.opening_proof.input_openings.len(),
            bp.opening_proof.commit_phase_openings.len());
        // Export compact binary proof + public anchors + verifier metadata for Solidity verifier
        if let Ok(dump_dir) = std::env::var("KDUMP") {
            use p3_field::{BasedVectorSpace, PrimeField32};
            std::fs::create_dir_all(&dump_dir).unwrap();
            let bp = &kout.0.proof;
            let pre_root: [u8; 32] = kver.common_data().preprocessed.as_ref().unwrap().commitment.roots()[0];
            let main_root: [u8; 32] = bp.commitments.main.roots()[0];
            let perm_root: [u8; 32] = bp.commitments.permutation.as_ref().unwrap().roots()[0];
            let quot_root: [u8; 32] = bp.commitments.quotient_chunks.roots()[0];

            let push_ef = |buf: &mut Vec<u8>, x: EF| {
                for c in <EF as BasedVectorSpace<F>>::as_basis_coefficients_slice(&x) {
                    buf.extend_from_slice(&c.as_canonical_u32().to_le_bytes());
                }
            };
            let push_u32 = |buf: &mut Vec<u8>, v: u32| buf.extend_from_slice(&v.to_le_bytes());
            let push_u16 = |buf: &mut Vec<u8>, v: u16| buf.extend_from_slice(&v.to_le_bytes());

            // 1. public_anchors.bin: 131 u32 LE
            let mut anc = Vec::with_capacity(exp.len() * 4);
            for &x in &exp { push_u32(&mut anc, x.as_canonical_u32()); }
            std::fs::write(format!("{dump_dir}/public_anchors.bin"), &anc).unwrap();

            // 2. honest_proof.bin: flat zero-copy layout for Solidity verifier
            let mut bin: Vec<u8> = Vec::with_capacity(400_000);
            // Fixed header
            bin.extend_from_slice(&main_root);
            bin.extend_from_slice(&perm_root);
            bin.extend_from_slice(&quot_root);
            push_u32(&mut bin, bp.lookup_pow_witness.map(|w| w.as_canonical_u32()).unwrap_or(0));
            push_u32(&mut bin, bp.ood_pow_witness.as_canonical_u32());
            push_u32(&mut bin, bp.opening_proof.batch_pow_witness.as_canonical_u32());
            push_u32(&mut bin, bp.opening_proof.query_pow_witness.as_canonical_u32());
            push_u16(&mut bin, bp.opening_proof.commit_phase_commits.len() as u16);
            push_u16(&mut bin, kwq as u16);
            push_u16(&mut bin, bp.opening_proof.final_poly.len() as u16);
            for &db in &bp.degree_bits { bin.push(db as u8); }
            // 6 lookup terminals (each 20 B)
            for t in &bp.lookup_terminals {
                push_ef(&mut bin, t.as_ref().unwrap().0);
            }
            // OOD opened values in exact coms_to_verify order: main, quotient, preprocessed, permutation
            for inst in &bp.opened_values.instances {
                let b = &inst.base_opened_values;
                for &x in &b.trace_local { push_ef(&mut bin, x); }
                if let Some(nxt) = &b.trace_next { for &x in nxt { push_ef(&mut bin, x); } }
            }
            for inst in &bp.opened_values.instances {
                for ch in &inst.base_opened_values.quotient_chunks { for &x in ch { push_ef(&mut bin, x); } }
            }
            for &inst_idx in &kver.common_data().preprocessed.as_ref().unwrap().matrix_to_instance {
                let pre = bp.opened_values.instances[inst_idx].base_opened_values.preprocessed.as_ref().unwrap();
                for &x in &pre.local { push_ef(&mut bin, x); }
                if let Some(nxt) = &pre.next { for &x in nxt { push_ef(&mut bin, x); } }
            }
            for inst in &bp.opened_values.instances {
                for &x in &inst.permutation_local { push_ef(&mut bin, x); }
                for &x in &inst.permutation_next { push_ef(&mut bin, x); }
            }
            // FRI commit phase commits + pow witnesses + final_poly
            for c in &bp.opening_proof.commit_phase_commits {
                bin.extend_from_slice(&c.roots()[0]);
            }
            for &w in &bp.opening_proof.commit_pow_witnesses {
                push_u32(&mut bin, w.as_canonical_u32());
            }
            for &x in &bp.opening_proof.final_poly {
                push_ef(&mut bin, x);
            }
            // Input openings (4 batches: main, quotient, preprocessed, permutation)
            for batch in &bp.opening_proof.input_openings {
                push_u16(&mut bin, batch.opened_values.len() as u16);
                push_u16(&mut bin, batch.opened_values[0].len() as u16);
                for q_rows in &batch.opened_values {
                    for row in q_rows {
                        push_u16(&mut bin, row.len() as u16);
                        for &v in row { push_u32(&mut bin, v.as_canonical_u32()); }
                    }
                }
                push_u32(&mut bin, batch.opening_proof.sibling_hashes.len() as u32);
                for sib in &batch.opening_proof.sibling_hashes {
                    bin.extend_from_slice(sib);
                }
            }
            // Commit phase openings
            for step in &bp.opening_proof.commit_phase_openings {
                push_u16(&mut bin, step.sibling_values.len() as u16);
                push_u16(&mut bin, step.sibling_values[0].len() as u16);
                for sibs in &step.sibling_values {
                    for &x in sibs { push_ef(&mut bin, x); }
                }
                push_u32(&mut bin, step.opening_proof.sibling_hashes.len() as u32);
                for sib in &step.opening_proof.sibling_hashes {
                    bin.extend_from_slice(sib);
                }
            }
            std::fs::write(format!("{dump_dir}/honest_proof.bin"), &bin).unwrap();

            // Write meta.txt with hex constants for Solidity
            let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
            let mut meta = String::new();
            meta.push_str(&format!("PREPROCESSED_ROOT=0x{}\n", hex(&pre_root)));
            meta.push_str(&format!("MAIN_ROOT=0x{}\n", hex(&main_root)));
            meta.push_str(&format!("PERM_ROOT=0x{}\n", hex(&perm_root)));
            meta.push_str(&format!("QUOT_ROOT=0x{}\n", hex(&quot_root)));
            meta.push_str(&format!("KWLB={kwlb}\nKWQ={kwq}\nKWPOW={kwpow}\nKWMLA={kwmla}\nKWLFP={kwlfp}\nBITS={kbits:.1}\n"));
            meta.push_str(&format!("PROOF_BIN_BYTES={}\nPOSTCARD_BYTES={}\n", bin.len(), bp_sz));
            meta.push_str(&format!("DEGREE_BITS={:?}\n", bp.degree_bits));
            meta.push_str(&format!("NUM_COMMIT_ROUNDS={}\n", bp.opening_proof.commit_phase_commits.len()));
            for (r, step) in bp.opening_proof.commit_phase_openings.iter().enumerate() {
                meta.push_str(&format!("COMMIT_ROUND_{r}_ARITY={} SIBLINGS={}\n", step.sibling_values[0].len() + 1, step.opening_proof.sibling_hashes.len()));
            }
            for (b_idx, batch) in bp.opening_proof.input_openings.iter().enumerate() {
                let ws: Vec<usize> = batch.opened_values[0].iter().map(|r| r.len()).collect();
                meta.push_str(&format!("INPUT_BATCH_{b_idx}_WIDTHS={ws:?} SIBLINGS={}\n", batch.opening_proof.sibling_hashes.len()));
            }
            // Dump transcript hash calls (first 15 calls are the Fiat-Shamir transcript, rest are Merkle)
            {
                let buf = LOG_BUF.lock().unwrap();
                let mut tlog = String::new();
                for (idx, (inp, out)) in buf.iter().enumerate() {
                    if idx < 20 || inp.len() > 2000 {
                        let head = hex(&inp[..inp.len().min(128)]);
                        tlog.push_str(&format!("CALL[{idx}] len={} head=0x{head} out=0x{}\n", inp.len(), hex(out)));
                    }
                }
                std::fs::write(format!("{dump_dir}/transcript_calls.txt"), &tlog).unwrap();
                // Save full transcript call inputs for calls 0..16 so we can extract exact domain separator seeds
                let mut seeds = String::new();
                for (idx, (inp, out)) in buf.iter().take(16).enumerate() {
                    seeds.push_str(&format!("CALL {idx} len={} out=0x{}\n", inp.len(), hex(out)));
                    if inp.len() <= 2000 {
                        seeds.push_str(&format!("HEX 0x{}\n", hex(inp)));
                    } else {
                        seeds.push_str(&format!("HEAD128 0x{}\nTAIL64 0x{}\n", hex(&inp[..128]), hex(&inp[inp.len()-64..])));
                    }
                }
                let c0 = &buf[0].0;
                let batch_seed = &c0[..c0.len() - (120 + 32 + 524 + 32)];
                let pcs_seed = &buf[4].0[32..32 + 636];
                let fri_seed = &buf[5].0[32..buf[5].0.len() - 32];
                // Verify our OOD byte slice in honest_proof.bin matches buf[4].0[32+636..] byte-for-byte!
                let ood_start = 32*3 + 4*4 + 2*3 + 6 + 6*20;
                let ood_len = 55420usize;
                meta.push_str(&format!("PRE_MATRIX_TO_INST={:?}\n", kver.common_data().preprocessed.as_ref().unwrap().matrix_to_instance));
                std::fs::write(format!("{dump_dir}/call4.bin"), &buf[4].0).unwrap();
                if let Some(pos) = buf[4].0.windows(16).position(|w| w == &bin[ood_start..ood_start + 16]) {
                    meta.push_str(&format!("OOD_FOUND_AT_CALL4_OFFSET={pos} (pcs_seed_len={})\n", pos - 32));
                }
                meta.push_str(&format!("BATCH_SEED=0x{}\nPCS_SEED=0x{}\nFRI_SEED=0x{}\n", hex(batch_seed), hex(pcs_seed), hex(fri_seed)));
                meta.push_str(&format!("CALL12_POW_OUT=0x{}\nCALL13_OUT=0x{}\nCALL14_OUT=0x{}\n", hex(&buf[12].1), hex(&buf[13].1), hex(&buf[14].1)));
                std::fs::write(format!("{dump_dir}/transcript_seeds.txt"), &seeds).unwrap();
            }
            std::fs::write(format!("{dump_dir}/meta.txt"), &meta).unwrap();
            println!("KDUMP wrote {}/honest_proof.bin ({} B) + public_anchors.bin ({} B) + meta.txt", dump_dir, bin.len(), anc.len());
        }
        // Wrong anchor checks
        { let mut bad = exp.clone(); bad[0] += F::ONE; println!("KECCAK wrong start anchor: {}", if kver.verify(&kout.0, &bad).is_err() { "REJECTED" } else { "ACCEPTED (BAD)" }); }
        { let mut bad = exp.clone(); bad[NS + 3] += F::ONE; println!("KECCAK wrong end anchor: {}", if kver.verify(&kout.0, &bad).is_err() { "REJECTED" } else { "ACCEPTED (BAD)" }); }
        { let mut bad = exp.clone(); bad[2 * NS] += F::ONE; println!("KECCAK wrong count: {}", if kver.verify(&kout.0, &bad).is_err() { "REJECTED" } else { "ACCEPTED (BAD)" }); }
    }
    println!("FM31 CHAIN OK");
}
