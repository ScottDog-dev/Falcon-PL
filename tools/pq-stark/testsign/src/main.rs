//! Test-only committee and headers for the 2-header batching fixture. Generates 6 FRESH Falcon-512 test keypairs
//! (secret keys stay in memory and are dropped; nothing secret is written), and two chained test headers, each signed
//! 4-of-6 (members 1,2,4,5 = v2,v3,v5,v6) over the v2 header statement. Output layout matches /root/bridge-test/eth/real.
use pqcrypto_falcon::falcon512;
use pqcrypto_traits::sign::{DetachedSignature, PublicKey};
use sha3::{Digest, Keccak256};
use std::fs;

fn msg(height: u64, parent: &[u8; 32], hash: &[u8; 32], network: u32) -> Vec<u8> {
    let mut m = b"fpl-falcon-qc-v2".to_vec(); m.extend_from_slice(&height.to_be_bytes()); m.extend_from_slice(parent); m.extend_from_slice(hash); m.extend_from_slice(&network.to_be_bytes()); assert_eq!(m.len(), 92); m
}
fn main() {
    let out = std::env::args().nth(1).expect("out dir");
    let keys: Vec<_> = (0..6).map(|_| falcon512::keypair()).collect();
    let network: u32 = 2300; let h0: u64 = 900_001;
    let mut parent = [0u8; 32]; parent.copy_from_slice(&Keccak256::digest(b"fpl test genesis parent"));
    for hi in 0..2u64 {
        let height = h0 + hi;
        let mut hash = [0u8; 32]; hash.copy_from_slice(&Keccak256::digest([b"fpl test header ".as_slice(), &height.to_be_bytes()].concat()));
        let m = msg(height, &parent, &hash, network);
        let d = format!("{out}/h{}", hi + 1); fs::create_dir_all(format!("{d}/committee")).unwrap();
        fs::write(format!("{d}/header.json"), format!("{{\"height\":{height},\"parent\":\"0x{}\",\"hash\":\"0x{}\",\"network\":{network}}}\n", hex::encode(parent), hex::encode(hash))).unwrap();
        for (i, (pk, _)) in keys.iter().enumerate() { fs::write(format!("{d}/committee/v{}.pub.json", i + 1), format!("{{\"pk_hex\":\"{}\"}}\n", hex::encode(pk.as_bytes()))).unwrap(); }
        for (k, s) in [(1usize, "v2"), (2, "v3"), (4, "v5"), (5, "v6")] {
            let sig = falcon512::detached_sign(&m, &keys[k].1);
            assert!(falcon512::verify_detached_signature(&sig, &m, &keys[k].0).is_ok());
            fs::create_dir_all(format!("{d}/sigs-{k}")).unwrap();
            fs::write(format!("{d}/sigs-{k}/{s}.json"), format!("{{\"sig_hex\":\"{}\"}}\n", hex::encode(sig.as_bytes()))).unwrap();
        }
        parent = hash;
    }
    println!("ok: 6 test keys (public halves only written), 2 headers, 4 signatures each");
}
