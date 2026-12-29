// Copyright (c) 2025-2026 Scott Thomas Reynolds. All rights reserved. See LICENSE.
//! Post-quantum SHA-256 claim tree for BTC4 withdrawals (replaces BN254 MiMC tree).
//!
//! Zero elliptic-curve or prime-field dependency. Every leaf and internal node is
//! domain-separated SHA-256.

use sha2::{Digest, Sha256};

pub const PQ_CLAIM_LEAF_DOMAIN: &[u8] = b"fpl-btc-claim-leaf-v1|";
pub const PQ_CLAIM_NODE_DOMAIN: &[u8] = b"fpl-btc-claim-node-v1|";
pub const PQ_CLAIM_EMPTY_DOMAIN: &[u8] = b"fpl-btc-claim-empty-v1";

/// Domain-separated SHA-256 leaf for a BTC4 withdrawal claim.
pub fn sha256_claim_leaf(note_id: &str, dest_h160: &[u8; 20], amount: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(PQ_CLAIM_LEAF_DOMAIN);
    h.update(note_id.as_bytes());
    h.update(b"|");
    h.update(dest_h160);
    h.update(amount.to_le_bytes());
    h.finalize().into()
}

pub fn sha256_claim_leaf_hex(note_id: &str, dest_h160: &[u8; 20], amount: u64) -> String {
    hex::encode(sha256_claim_leaf(note_id, dest_h160, amount))
}

pub fn sha256_claim_empty_leaf() -> [u8; 32] {
    Sha256::digest(PQ_CLAIM_EMPTY_DOMAIN).into()
}

pub fn sha256_claim_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(PQ_CLAIM_NODE_DOMAIN);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// Build a power-of-two SHA-256 Merkle tree from `leaves` and return `(root, siblings)`
/// for `leaf_idx`.
pub fn build_sha256_claim_tree(
    leaves: &[[u8; 32]],
    leaf_idx: usize,
) -> Result<([u8; 32], Vec<[u8; 32]>), String> {
    if leaves.is_empty() {
        return Err("pq claim tree: empty leaves".into());
    }
    if leaf_idx >= leaves.len() {
        return Err(format!(
            "pq claim tree: leaf_idx {} out of range (len={})",
            leaf_idx,
            leaves.len()
        ));
    }
    let width = leaves.len().next_power_of_two().max(2);
    let empty = sha256_claim_empty_leaf();
    let mut level: Vec<[u8; 32]> = Vec::with_capacity(width);
    level.extend_from_slice(leaves);
    while level.len() < width {
        level.push(empty);
    }

    let mut idx = leaf_idx;
    let mut siblings = Vec::new();
    while level.len() > 1 {
        let sib = level[idx ^ 1];
        siblings.push(sib);
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks_exact(2) {
            next.push(sha256_claim_node(&pair[0], &pair[1]));
        }
        level = next;
        idx >>= 1;
    }
    Ok((level[0], siblings))
}

/// Verify a SHA-256 Merkle inclusion path.
pub fn verify_sha256_claim_path(
    leaf: &[u8; 32],
    leaf_idx: usize,
    siblings: &[[u8; 32]],
    expected_root: &[u8; 32],
) -> bool {
    if siblings.is_empty() {
        return false;
    }
    if siblings.len() > 32 {
        return false;
    }
    let mut cur = *leaf;
    let mut idx = leaf_idx;
    for sib in siblings {
        cur = if idx & 1 == 0 {
            sha256_claim_node(&cur, sib)
        } else {
            sha256_claim_node(sib, &cur)
        };
        idx >>= 1;
    }
    idx == 0 && &cur == expected_root
}

pub fn decode_leaves_hex(leaves_hex: &[String]) -> Result<Vec<[u8; 32]>, String> {
    let mut out = Vec::with_capacity(leaves_hex.len());
    for h in leaves_hex {
        let raw = hex::decode(h.trim()).map_err(|e| format!("bad pq leaf hex: {e}"))?;
        if raw.len() != 32 {
            return Err("pq leaf must be 32 bytes".into());
        }
        let mut b = [0u8; 32];
        b.copy_from_slice(&raw);
        out.push(b);
    }
    Ok(out)
}

pub fn sha256_claim_root_hex(leaves_hex: &[String]) -> Result<String, String> {
    if leaves_hex.is_empty() {
        return Ok(String::new());
    }
    let leaves = decode_leaves_hex(leaves_hex)?;
    let (root, _) = build_sha256_claim_tree(&leaves, 0)?;
    Ok(hex::encode(root))
}

pub fn sha256_leaf_index(
    note_id: &str,
    dest_h160: &[u8; 20],
    amount: u64,
    leaves_hex: &[String],
) -> Result<usize, String> {
    let want = sha256_claim_leaf_hex(note_id, dest_h160, amount);
    leaves_hex
        .iter()
        .position(|l| l.eq_ignore_ascii_case(&want))
        .ok_or_else(|| "note leaf not in sha256 pq claim tree".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_tamper_checks() {
        let dest = [0x11u8; 20];
        let l0 = sha256_claim_leaf("n0", &dest, 50_000);
        let l1 = sha256_claim_leaf("n1", &dest, 75_000);
        let l2 = sha256_claim_leaf("n2", &dest, 100_000);
        let leaves = vec![l0, l1, l2];

        for i in 0..leaves.len() {
            let (root, path) = build_sha256_claim_tree(&leaves, i).unwrap();
            assert!(verify_sha256_claim_path(&leaves[i], i, &path, &root));
            // Wrong index fails
            assert!(!verify_sha256_claim_path(&leaves[i], i ^ 1, &path, &root));
            // Wrong leaf fails
            let mut bad_leaf = leaves[i];
            bad_leaf[0] ^= 1;
            assert!(!verify_sha256_claim_path(&bad_leaf, i, &path, &root));
            // Wrong root fails
            let mut bad_root = root;
            bad_root[31] ^= 1;
            assert!(!verify_sha256_claim_path(&leaves[i], i, &path, &bad_root));
        }
    }

    #[test]
    fn domain_separation_prevents_leaf_node_confusion() {
        let a = [0xaa; 32];
        let b = [0xbb; 32];
        assert_ne!(sha256_claim_node(&a, &b), sha256_claim_node(&b, &a));
        assert_ne!(sha256_claim_empty_leaf(), [0u8; 32]);
    }
}
