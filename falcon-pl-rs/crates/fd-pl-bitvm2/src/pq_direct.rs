// Copyright (c) 2025-2026 Scott Thomas Reynolds. All rights reserved. See LICENSE.
//! Direct post-quantum SHA-256 claim-tree check for BTC4 withdrawal attestation
//! (`sha256-direct-v1`).
//!
//! Falcon validators already hold the SHA-256 claim tree in consensus state, so
//! the withdrawal statement is checked directly instead of through a proof
//! system: the attestation carries the claim leaf data (note id, destination
//! hash, amount) plus the leaf index and SHA-256 Merkle inclusion path, and the
//! validator recomputes the leaf, checks it against the ledger claim, folds the
//! path to the stored `bitvm2_pq_claim_root`, and checks the statement digest
//! that binds the checkpoint, peg-out txid and operator.
//!
//! Hash-based only (SHA-256), no elliptic curves, no trusted setup. Replaces the
//! BN254 Groth16 `FplWithdrawValid` check from the PQ activation height and the
//! earlier hand-written STARK wrapper (which only proved a trace over the public
//! inputs and did not prove the withdrawal itself).

use crate::pq_claim_tree::{sha256_claim_leaf, verify_sha256_claim_path};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Proof system identifier stored in `Bitvm2AttestV2::proof_system`.
pub const BITVM2_PROOF_SHA256_DIRECT_V1: &str = "sha256-direct-v1";
/// Legacy proof system identifier (pre-activation replay only).
pub const BITVM2_PROOF_GROTH16_V1: &str = "groth16-bn254-v1";

/// Upper bound on the hex-encoded direct proof (32 siblings = 2 KiB of hashes).
pub const MAX_DIRECT_PROOF_HEX_LEN: usize = 16 * 1024;
/// Maximum Merkle path depth (tree of at most 2^32 leaves).
pub const MAX_DIRECT_PATH_DEPTH: usize = 32;
/// Maximum note id / operator string length accepted in a direct proof.
pub const MAX_DIRECT_ID_LEN: usize = 256;
/// Falcon network id the legacy circuit pinned (`network_id == 2300`).
pub const PQ_DIRECT_NETWORK_ID: u32 = 2300;

const STMT_DOMAIN: &[u8] = b"fpl-btc-pq-direct-stmt-v1|";

/// Withdrawal statement the validators check (all values taken from ledger state
/// and the attestation, never trusted from the proof).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqWithdrawStatement {
    pub note_id: String,
    pub dest_h160: [u8; 20],
    pub amount: u64,
    pub checkpoint_height: u64,
    pub checkpoint_header_hash: [u8; 32],
    /// Peg-out txid in internal byte order (as the legacy circuit bound it).
    pub pegout_txid: [u8; 32],
    /// SHA-256 claim root the inclusion path must fold to.
    pub claim_root: [u8; 32],
    pub operator: String,
}

/// Claim leaf data + SHA-256 Merkle inclusion path carried in `proof_hex`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqDirectWithdrawProof {
    pub note_id: String,
    /// 20-byte destination hash160, hex.
    pub dest_h160_hex: String,
    pub amount: u64,
    pub leaf_index: u32,
    /// Sibling hashes bottom-up, hex.
    pub siblings_hex: Vec<String>,
}

/// Canonical statement digest binding every withdrawal input.
pub fn pq_direct_statement_digest(stmt: &PqWithdrawStatement) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(STMT_DOMAIN);
    h.update(PQ_DIRECT_NETWORK_ID.to_le_bytes());
    h.update((stmt.note_id.len() as u64).to_le_bytes());
    h.update(stmt.note_id.as_bytes());
    h.update(stmt.dest_h160);
    h.update(stmt.amount.to_le_bytes());
    h.update(stmt.checkpoint_height.to_le_bytes());
    h.update(stmt.checkpoint_header_hash);
    h.update(stmt.pegout_txid);
    h.update(stmt.claim_root);
    h.update((stmt.operator.len() as u64).to_le_bytes());
    h.update(stmt.operator.as_bytes());
    h.finalize().into()
}

pub fn pq_direct_statement_digest_hex(stmt: &PqWithdrawStatement) -> String {
    hex::encode(pq_direct_statement_digest(stmt))
}

fn hex32(s: &str, what: &str) -> Result<[u8; 32], String> {
    let t = s.trim();
    if t.len() != 64 {
        return Err(format!("pq direct: {what} must be 32-byte hex"));
    }
    let raw = hex::decode(t).map_err(|e| format!("pq direct: {what} hex: {e}"))?;
    let mut out = [0u8; 32];
    if raw.len() != 32 {
        return Err(format!("pq direct: {what} must be 32-byte hex"));
    }
    out.copy_from_slice(&raw);
    Ok(out)
}

/// Encode a direct proof as hex JSON for `Bitvm2AttestV2::proof_hex`.
pub fn encode_direct_proof_hex(proof: &PqDirectWithdrawProof) -> Result<String, String> {
    let bytes = serde_json::to_vec(proof).map_err(|e| format!("pq direct encode: {e}"))?;
    Ok(hex::encode(bytes))
}

/// Decode a direct proof from `Bitvm2AttestV2::proof_hex` (bounded, no panics).
pub fn decode_direct_proof_hex(proof_hex: &str) -> Result<PqDirectWithdrawProof, String> {
    let t = proof_hex.trim();
    if t.len() > MAX_DIRECT_PROOF_HEX_LEN {
        return Err("pq direct: proof hex exceeds maximum allowed size".into());
    }
    if t.is_empty() || t.len() % 2 != 0 {
        return Err("pq direct: proof hex empty or odd length".into());
    }
    let bytes = hex::decode(t).map_err(|e| format!("pq direct proof hex: {e}"))?;
    let p: PqDirectWithdrawProof =
        serde_json::from_slice(&bytes).map_err(|e| format!("pq direct proof decode: {e}"))?;
    if p.note_id.len() > MAX_DIRECT_ID_LEN {
        return Err("pq direct: note_id too long".into());
    }
    if p.siblings_hex.is_empty() || p.siblings_hex.len() > MAX_DIRECT_PATH_DEPTH {
        return Err("pq direct: merkle path depth out of range".into());
    }
    Ok(p)
}

/// Build the direct proof for `note_id` from the rail's SHA-256 claim leaves.
pub fn build_direct_proof(
    note_id: &str,
    dest_h160: &[u8; 20],
    amount: u64,
    pq_leaves_hex: &[String],
) -> Result<PqDirectWithdrawProof, String> {
    let leaves = crate::pq_claim_tree::decode_leaves_hex(pq_leaves_hex)?;
    let idx = crate::pq_claim_tree::sha256_leaf_index(note_id, dest_h160, amount, pq_leaves_hex)?;
    let (_root, sibs) = crate::pq_claim_tree::build_sha256_claim_tree(&leaves, idx)?;
    Ok(PqDirectWithdrawProof {
        note_id: note_id.to_string(),
        dest_h160_hex: hex::encode(dest_h160),
        amount,
        leaf_index: u32::try_from(idx).map_err(|_| "pq direct: leaf index too large".to_string())?,
        siblings_hex: sibs.iter().map(hex::encode).collect(),
    })
}

/// Verify a decoded direct proof against `stmt`.
pub fn verify_direct_withdraw(
    stmt: &PqWithdrawStatement,
    proof: &PqDirectWithdrawProof,
    expected_digest: &[u8; 32],
) -> Result<(), String> {
    if stmt.note_id.len() > MAX_DIRECT_ID_LEN || stmt.operator.len() > MAX_DIRECT_ID_LEN {
        return Err("pq direct: note_id or operator too long".into());
    }
    if stmt.operator.is_empty() {
        return Err("pq direct: attestation names no operator".into());
    }
    // Legacy circuit rule: amount > 0 => pegout txid != 0.
    if stmt.amount > 0 && stmt.pegout_txid == [0u8; 32] {
        return Err("pq direct: non-zero amount requires a non-zero peg-out txid".into());
    }
    // Leaf data carried by the proof must be exactly the ledger claim.
    if proof.note_id != stmt.note_id {
        return Err("pq direct: proof note_id does not match claim".into());
    }
    let d = proof.dest_h160_hex.trim();
    if d.len() != 40 {
        return Err("pq direct: dest_h160 must be 20-byte hex".into());
    }
    let dest_raw = hex::decode(d).map_err(|e| format!("pq direct: dest_h160 hex: {e}"))?;
    if dest_raw.len() != 20 || dest_raw.as_slice() != stmt.dest_h160.as_slice() {
        return Err("pq direct: proof destination does not match claim".into());
    }
    if proof.amount != stmt.amount {
        return Err("pq direct: proof amount does not match claim".into());
    }
    if proof.siblings_hex.is_empty() || proof.siblings_hex.len() > MAX_DIRECT_PATH_DEPTH {
        return Err("pq direct: merkle path depth out of range".into());
    }
    let mut sibs = Vec::with_capacity(proof.siblings_hex.len());
    for s in &proof.siblings_hex {
        sibs.push(hex32(s, "merkle sibling")?);
    }
    let leaf = sha256_claim_leaf(&stmt.note_id, &stmt.dest_h160, stmt.amount);
    if !verify_sha256_claim_path(&leaf, proof.leaf_index as usize, &sibs, &stmt.claim_root) {
        return Err("pq direct: claim leaf not included in the SHA-256 claim root".into());
    }
    if &pq_direct_statement_digest(stmt) != expected_digest {
        return Err("pq direct: statement digest mismatch".into());
    }
    Ok(())
}

/// Build `(proof_hex, public_hex, statement_digest_hex)` for an attestation.
/// `public_hex[0]` is the claim root the proof was built against.
pub fn prove_withdraw_direct_hex(
    stmt: &PqWithdrawStatement,
    pq_leaves_hex: &[String],
) -> Result<(String, Vec<String>, String), String> {
    let proof = build_direct_proof(&stmt.note_id, &stmt.dest_h160, stmt.amount, pq_leaves_hex)?;
    let leaves = crate::pq_claim_tree::decode_leaves_hex(pq_leaves_hex)?;
    let (root, _) = crate::pq_claim_tree::build_sha256_claim_tree(&leaves, 0)?;
    if root != stmt.claim_root {
        return Err("pq direct: leaves do not reproduce the statement claim root".into());
    }
    verify_direct_withdraw(stmt, &proof, &pq_direct_statement_digest(stmt))?;
    let public_hex = vec![
        hex::encode(stmt.claim_root),
        hex::encode(stmt.checkpoint_header_hash),
        hex::encode(stmt.pegout_txid),
        stmt.amount.to_string(),
        stmt.checkpoint_height.to_string(),
    ];
    Ok((
        encode_direct_proof_hex(&proof)?,
        public_hex,
        pq_direct_statement_digest_hex(stmt),
    ))
}

/// Verify `proof_hex` + `statement_digest_hex` from a `Bitvm2AttestV2`.
pub fn verify_withdraw_direct_hex(
    stmt: &PqWithdrawStatement,
    proof_hex: &str,
    statement_digest_hex: &str,
) -> Result<(), String> {
    let proof = decode_direct_proof_hex(proof_hex)?;
    let digest = hex32(statement_digest_hex, "statement digest")?;
    verify_direct_withdraw(stmt, &proof, &digest)
}

/// Parse a stored claim root hex (32 bytes) without panicking.
pub fn parse_claim_root_hex(root_hex: &str) -> Result<[u8; 32], String> {
    hex32(root_hex, "claim root")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq_claim_tree::{sha256_claim_leaf_hex, sha256_claim_root_hex};

    fn fixture() -> (PqWithdrawStatement, Vec<String>) {
        let dest = [0x42u8; 20];
        let leaves = vec![
            sha256_claim_leaf_hex("note-0", &[0x10; 20], 25_000),
            sha256_claim_leaf_hex("note-1", &dest, 100_000),
            sha256_claim_leaf_hex("note-2", &[0x30; 20], 75_000),
        ];
        let mut root = [0u8; 32];
        root.copy_from_slice(&hex::decode(sha256_claim_root_hex(&leaves).unwrap()).unwrap());
        let stmt = PqWithdrawStatement {
            note_id: "note-1".into(),
            dest_h160: dest,
            amount: 100_000,
            checkpoint_height: 128,
            checkpoint_header_hash: [0x55; 32],
            pegout_txid: [0x66; 32],
            claim_root: root,
            operator: "op1".into(),
        };
        (stmt, leaves)
    }

    #[test]
    fn honest_direct_proof_verifies() {
        let (stmt, leaves) = fixture();
        let (p, publics, d) = prove_withdraw_direct_hex(&stmt, &leaves).unwrap();
        assert_eq!(publics[0], hex::encode(stmt.claim_root));
        verify_withdraw_direct_hex(&stmt, &p, &d).unwrap();
        // deterministic
        let (p2, _, d2) = prove_withdraw_direct_hex(&stmt, &leaves).unwrap();
        assert_eq!(p, p2);
        assert_eq!(d, d2);
    }

    #[test]
    fn wrong_leaf_data_rejected() {
        let (stmt, leaves) = fixture();
        let (p, _, d) = prove_withdraw_direct_hex(&stmt, &leaves).unwrap();
        let mut proof = decode_direct_proof_hex(&p).unwrap();
        proof.note_id = "note-0".into();
        let bad = encode_direct_proof_hex(&proof).unwrap();
        assert!(verify_withdraw_direct_hex(&stmt, &bad, &d).is_err());
    }

    #[test]
    fn wrong_path_or_index_rejected() {
        let (stmt, leaves) = fixture();
        let (p, _, d) = prove_withdraw_direct_hex(&stmt, &leaves).unwrap();
        let proof = decode_direct_proof_hex(&p).unwrap();
        let mut bad_sib = proof.clone();
        let mut s = hex::decode(&bad_sib.siblings_hex[0]).unwrap();
        s[0] ^= 1;
        bad_sib.siblings_hex[0] = hex::encode(s);
        assert!(verify_withdraw_direct_hex(&stmt, &encode_direct_proof_hex(&bad_sib).unwrap(), &d).is_err());
        let mut bad_idx = proof.clone();
        bad_idx.leaf_index ^= 1;
        assert!(verify_withdraw_direct_hex(&stmt, &encode_direct_proof_hex(&bad_idx).unwrap(), &d).is_err());
        let mut short = proof.clone();
        short.siblings_hex.pop();
        assert!(verify_withdraw_direct_hex(&stmt, &encode_direct_proof_hex(&short).unwrap(), &d).is_err());
        // path from a different leaf
        let other = build_direct_proof("note-0", &[0x10; 20], 25_000, &leaves).unwrap();
        let mut swapped = proof.clone();
        swapped.siblings_hex = other.siblings_hex;
        swapped.leaf_index = other.leaf_index;
        assert!(verify_withdraw_direct_hex(&stmt, &encode_direct_proof_hex(&swapped).unwrap(), &d).is_err());
    }

    #[test]
    fn wrong_root_rejected() {
        let (mut stmt, leaves) = fixture();
        let (p, _, d) = prove_withdraw_direct_hex(&stmt, &leaves).unwrap();
        stmt.claim_root[0] ^= 1;
        assert!(verify_withdraw_direct_hex(&stmt, &p, &d).is_err());
    }

    #[test]
    fn tampered_amount_destination_txid_rejected() {
        let (stmt, leaves) = fixture();
        let (p, _, d) = prove_withdraw_direct_hex(&stmt, &leaves).unwrap();
        let mut s = stmt.clone();
        s.amount += 1;
        assert!(verify_withdraw_direct_hex(&s, &p, &d).is_err());
        let mut s = stmt.clone();
        s.dest_h160[0] ^= 1;
        assert!(verify_withdraw_direct_hex(&s, &p, &d).is_err());
        let mut s = stmt.clone();
        s.pegout_txid[0] ^= 1;
        assert!(verify_withdraw_direct_hex(&s, &p, &d).is_err());
        let mut s = stmt.clone();
        s.pegout_txid = [0u8; 32];
        assert!(verify_withdraw_direct_hex(&s, &p, &d).unwrap_err().contains("peg-out txid"));
        // proof-side amount tamper
        let mut proof = decode_direct_proof_hex(&p).unwrap();
        proof.amount += 1;
        assert!(verify_withdraw_direct_hex(&stmt, &encode_direct_proof_hex(&proof).unwrap(), &d).is_err());
        let mut proof = decode_direct_proof_hex(&p).unwrap();
        proof.dest_h160_hex = hex::encode([0x43u8; 20]);
        assert!(verify_withdraw_direct_hex(&stmt, &encode_direct_proof_hex(&proof).unwrap(), &d).is_err());
    }

    #[test]
    fn checkpoint_operator_and_digest_binding() {
        let (stmt, leaves) = fixture();
        let (p, _, d) = prove_withdraw_direct_hex(&stmt, &leaves).unwrap();
        let mut s = stmt.clone();
        s.checkpoint_height += 1;
        assert!(verify_withdraw_direct_hex(&s, &p, &d).is_err());
        let mut s = stmt.clone();
        s.checkpoint_header_hash[3] ^= 1;
        assert!(verify_withdraw_direct_hex(&s, &p, &d).is_err());
        let mut s = stmt.clone();
        s.operator = "evil-op".into();
        assert!(verify_withdraw_direct_hex(&s, &p, &d).is_err());
        let mut s = stmt.clone();
        s.operator = String::new();
        assert!(verify_withdraw_direct_hex(&s, &p, &d).is_err());
        let mut s = stmt.clone();
        s.note_id = "note-2".into();
        assert!(verify_withdraw_direct_hex(&s, &p, &d).is_err());
        assert!(verify_withdraw_direct_hex(&stmt, &p, &"00".repeat(32)).is_err());
    }

    #[test]
    fn malformed_input_rejected_without_panic() {
        let (stmt, leaves) = fixture();
        let (p, _, d) = prove_withdraw_direct_hex(&stmt, &leaves).unwrap();
        for bad in ["", "zz", "abc", "00", &"ff".repeat(MAX_DIRECT_PROOF_HEX_LEN), "7b7d"] {
            assert!(verify_withdraw_direct_hex(&stmt, bad, &d).is_err(), "{bad}");
        }
        assert!(verify_withdraw_direct_hex(&stmt, &p, "").is_err());
        assert!(verify_withdraw_direct_hex(&stmt, &p, "00").is_err());
        assert!(verify_withdraw_direct_hex(&stmt, &p, &"zz".repeat(32)).is_err());
        let proof = decode_direct_proof_hex(&p).unwrap();
        let mut m = proof.clone();
        m.siblings_hex[0] = "1234".into();
        assert!(verify_withdraw_direct_hex(&stmt, &encode_direct_proof_hex(&m).unwrap(), &d).is_err());
        let mut m = proof.clone();
        m.siblings_hex = vec![proof.siblings_hex[0].clone(); MAX_DIRECT_PATH_DEPTH + 1];
        assert!(verify_withdraw_direct_hex(&stmt, &encode_direct_proof_hex(&m).unwrap(), &d).is_err());
        let mut m = proof.clone();
        m.siblings_hex.clear();
        assert!(verify_withdraw_direct_hex(&stmt, &encode_direct_proof_hex(&m).unwrap(), &d).is_err());
        let mut m = proof.clone();
        m.leaf_index = u32::MAX;
        assert!(verify_withdraw_direct_hex(&stmt, &encode_direct_proof_hex(&m).unwrap(), &d).is_err());
        let mut m = proof.clone();
        m.dest_h160_hex = "00".into();
        assert!(verify_withdraw_direct_hex(&stmt, &encode_direct_proof_hex(&m).unwrap(), &d).is_err());
        // unknown field rejected
        let extra = hex::encode(br#"{"note_id":"note-1","dest_h160_hex":"42","amount":1,"leaf_index":0,"siblings_hex":[],"x":1}"#);
        assert!(decode_direct_proof_hex(&extra).is_err());
        assert!(parse_claim_root_hex("").is_err());
        assert!(parse_claim_root_hex(&"00".repeat(31)).is_err());
    }
}
