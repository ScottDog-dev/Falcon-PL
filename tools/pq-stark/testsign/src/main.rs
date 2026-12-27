//! Test-only committee and headers for the 2-header batching fixture. Generates FRESH Falcon-512 test keypairs
//! (secret keys stay in memory and are dropped; nothing secret is written), and two chained test headers, each signed
//! 4-of-6 (members 1,2,4,5 = v2,v3,v5,v6) over the v2 header statement. Output layout matches /root/bridge-test/eth/real.
//!
//! round 5 EXPERIMENTAL (threshold sampling): fpl-testsign <out> --set N generates N test keys (public halves written to
//! <out>/set/k<i>.pub.json). Per header the t = 4 signers are SAMPLED: seed = keccak256(height (8 B BE) | parent (32 B)),
//! x_c = keccak256(seed | c as 32 B BE) mod N for c = 0, 1, ..., first 4 distinct, sorted ascending; they sign in slots
//! v2, v3, v5, v6 (v1, v4 are unused filler copies; the contract requires those slots to be zero).
use pqcrypto_falcon::falcon512;
use pqcrypto_traits::sign::{DetachedSignature, PublicKey};
use sha3::{Digest, Keccak256};
use std::fs;

fn msg(height: u64, parent: &[u8; 32], hash: &[u8; 32], network: u32) -> Vec<u8> {
    let mut m = b"fpl-falcon-qc-v2".to_vec(); m.extend_from_slice(&height.to_be_bytes()); m.extend_from_slice(parent); m.extend_from_slice(hash); m.extend_from_slice(&network.to_be_bytes()); assert_eq!(m.len(), 92); m
}
fn sample(height: u64, parent: &[u8; 32], n: usize) -> Vec<usize> {
    let seed = Keccak256::digest([height.to_be_bytes().as_slice(), parent.as_slice()].concat());
    let mut ix: Vec<usize> = vec![]; let mut c: u64 = 0;
    while ix.len() < 4 { let mut cb = [0u8; 32]; cb[24..].copy_from_slice(&c.to_be_bytes()); c += 1;
        let x = Keccak256::digest([seed.as_slice(), cb.as_slice()].concat());
        let mut r: u128 = 0; for b in x.iter() { r = ((r << 8) | *b as u128) % n as u128; } // big-endian uint256 mod n
        let x = r as usize; if !ix.contains(&x) { ix.push(x); } }
    ix.sort(); ix
}
fn main() {
    let args: Vec<String> = std::env::args().collect(); let out = args.get(1).expect("out dir").clone();
    let nset: usize = args.iter().position(|a| a == "--set").map(|i| args[i + 1].parse().unwrap()).unwrap_or(0);
    let keys: Vec<_> = (0..if nset > 0 { nset } else { 6 }).map(|_| falcon512::keypair()).collect();
    if nset > 0 { fs::create_dir_all(format!("{out}/set")).unwrap();
        for (i, (pk, _)) in keys.iter().enumerate() { fs::write(format!("{out}/set/k{i}.pub.json"), format!("{{\"pk_hex\":\"{}\"}}\n", hex::encode(pk.as_bytes()))).unwrap(); } }
    let network: u32 = 2300; let h0: u64 = 900_001;
    let mut parent = [0u8; 32]; parent.copy_from_slice(&Keccak256::digest(b"fpl test genesis parent"));
    for hi in 0..2u64 {
        let height = h0 + hi;
        let mut hash = [0u8; 32]; hash.copy_from_slice(&Keccak256::digest([b"fpl test header ".as_slice(), &height.to_be_bytes()].concat()));
        let m = msg(height, &parent, &hash, network);
        let d = format!("{out}/h{}", hi + 1); fs::create_dir_all(format!("{d}/committee")).unwrap();
        fs::write(format!("{d}/header.json"), format!("{{\"height\":{height},\"parent\":\"0x{}\",\"hash\":\"0x{}\",\"network\":{network}}}\n", hex::encode(parent), hex::encode(hash))).unwrap();
        // slot -> key index: fixed 0..5 (default) or sampled (filler slots 0 and 3 reuse the first sampled key)
        let map: Vec<usize> = if nset > 0 { let s = sample(height, &parent, nset); fs::write(format!("{d}/members.json"), format!("{:?}\n", s)).unwrap(); vec![s[0], s[0], s[1], s[0], s[2], s[3]] } else { (0..6).collect() };
        for slot in 0..6 { fs::write(format!("{d}/committee/v{}.pub.json", slot + 1), format!("{{\"pk_hex\":\"{}\"}}\n", hex::encode(keys[map[slot]].0.as_bytes()))).unwrap(); }
        for (k, s) in [(1usize, "v2"), (2, "v3"), (4, "v5"), (5, "v6")] {
            let sig = falcon512::detached_sign(&m, &keys[map[k]].1);
            assert!(falcon512::verify_detached_signature(&sig, &m, &keys[map[k]].0).is_ok());
            fs::create_dir_all(format!("{d}/sigs-{k}")).unwrap();
            fs::write(format!("{d}/sigs-{k}/{s}.json"), format!("{{\"sig_hex\":\"{}\"}}\n", hex::encode(sig.as_bytes()))).unwrap();
        }
        parent = hash;
    }
    println!("ok: {} test keys (public halves only written), 2 headers, 4 signatures each", keys.len());
}
