mod falcon;
use risc0_zkvm::guest::env;
use risc0_zkvm::sha::{Impl, Sha256};

/// One STARK per header: proves >=4 distinct members of the 6-key Falcon-512 committee signed
/// the v2 header statement. Public journal: (statement bytes, sha256(committee pks), signer bitmap).
fn main() {
    let msg: Vec<u8> = env::read();
    let pks: Vec<Vec<u8>> = env::read();
    let sigs: Vec<(u32, Vec<u8>)> = env::read();
    assert_eq!(pks.len(), 6, "committee size");
    let mut bitmap: u32 = 0;
    for (idx, sig) in sigs.iter() {
        let i = *idx as usize;
        assert!(i < pks.len(), "idx");
        assert!(bitmap & (1 << i) == 0, "dup signer");
        assert!(falcon::verify_detached(&pks[i], sig, &msg), "bad falcon sig");
        bitmap |= 1 << i;
    }
    assert!(bitmap.count_ones() >= 4, "quorum");
    let mut all = Vec::new();
    for pk in pks.iter() { all.extend_from_slice(pk); }
    let committee: [u8; 32] = Impl::hash_bytes(&all).as_bytes().try_into().unwrap();
    env::commit(&(msg, committee, bitmap));
}
