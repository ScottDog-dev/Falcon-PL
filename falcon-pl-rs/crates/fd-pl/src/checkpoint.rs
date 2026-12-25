// Copyright (c) 2025-2026 Scott Thomas Reynolds. All rights reserved. See LICENSE.
//! Stage 1 Base bridge: separate daily/epoch checkpoint committee & Falcon-512 4-of-6 signing.
//!
//! Block production keeps its per-block lottery (`draw_committee_v8`) completely untouched.
//! Alongside it, a separate 6-seat checkpoint committee is drawn deterministically from the
//! active validator set once per epoch and signs one checkpoint committing:
//! `(epoch, height, mmr_size, ledger_hash, header_mmr_root, next_checkpoint_committee_root)`.

use crate::crypto::{sha256_hex, sha256_raw, KeyRing};
use crate::header_mmr::{MemStore, Mmr, Proof, H};
use crate::qc_header::{committee_root_for_ids, parse32};
use crate::{Ledger, ValidatorInfo};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Number of seats on the daily checkpoint committee (matches the 2-tx STARK verifier circuit).
pub const CHECKPOINT_COMMITTEE_SIZE: usize = 6;
/// Signing threshold (4-of-6).
pub const CHECKPOINT_THRESHOLD: usize = 4;
/// Exact ASCII prefix matching Solidity `CheckpointBridge.digestOf`.
pub const CHECKPOINT_DIGEST_PREFIX: &[u8] = b"falcon-checkpoint:v1";

/// Deterministic 6-seat checkpoint committee lottery at an epoch boundary.
/// Does NOT touch per-block `draw_committee_v8`.
pub fn draw_checkpoint_committee(
    network_id: u32,
    epoch: u64,
    epoch_seed_hex: &str,
    validators: &BTreeMap<String, ValidatorInfo>,
) -> Vec<String> {
    let mut all: Vec<(String, u64)> = validators
        .values()
        .filter_map(|v| {
            if v.lottery_weight() > 0.0 {
                Some((v.id.clone(), v.bond))
            } else {
                None
            }
        })
        .collect();
    all.sort_by(|a, b| a.0.cmp(&b.0));
    if all.is_empty() {
        return Vec::new();
    }
    let set_key: String = all
        .iter()
        .map(|(id, bond)| format!("{id}:{bond}"))
        .collect::<Vec<_>>()
        .join(",");
    let seed = sha256_hex(
        format!(
            "checkpoint-committee|v1|{network_id}|{epoch}|{epoch_seed_hex}|set:{set_key}"
        )
        .as_bytes(),
    );

    let target = CHECKPOINT_COMMITTEE_SIZE.min(all.len());
    let mut picked = BTreeSet::new();
    let mut out = Vec::with_capacity(target);
    let mut round: u64 = 0;
    while out.len() < target {
        let eligible: Vec<&(String, u64)> = all
            .iter()
            .filter(|(id, _)| !picked.contains(id))
            .collect();
        if eligible.is_empty() {
            break;
        }
        let total_w: u128 = eligible.iter().map(|(_, b)| u128::from((*b).max(1))).sum();
        let h = sha256_raw(format!("{seed}|slot:{round}").as_bytes());
        let r = u128::from_be_bytes(h[0..16].try_into().unwrap()) % total_w;
        let mut acc: u128 = 0;
        for (id, b) in &eligible {
            acc += u128::from((*b).max(1));
            if r < acc {
                picked.insert(id.clone());
                out.push(id.clone());
                break;
            }
        }
        round += 1;
    }
    out
}

/// Daily/epoch checkpoint payload committed on Base.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DailyCheckpoint {
    pub epoch: u64,
    pub height: u64,
    /// Number of leaves committed in `header_mmr_root` (typically `height` for leaves `0..height-1`,
    /// or `height + 1` if leaf `height` is included).
    pub mmr_size: u64,
    pub ledger_hash: String,
    pub header_mmr_root: String,
    pub next_checkpoint_committee_root: String,
}

impl DailyCheckpoint {
    /// Exact SHA-256 digest matching Solidity `CheckpointBridge.digestOf`:
    /// `sha256("falcon-checkpoint:v1" || epoch_be64 || height_be64 || mmr_size_be64 || ledgerHash || headerMmrRoot || nextCommitteeRoot)`.
    pub fn digest(&self) -> Result<[u8; 32], String> {
        let lh = parse32(&self.ledger_hash)?;
        let mr = parse32(&self.header_mmr_root)?;
        let nr = parse32(&self.next_checkpoint_committee_root)?;
        let mut buf = Vec::with_capacity(CHECKPOINT_DIGEST_PREFIX.len() + 24 + 96);
        buf.extend_from_slice(CHECKPOINT_DIGEST_PREFIX);
        buf.extend_from_slice(&self.epoch.to_be_bytes());
        buf.extend_from_slice(&self.height.to_be_bytes());
        buf.extend_from_slice(&self.mmr_size.to_be_bytes());
        buf.extend_from_slice(&lh);
        buf.extend_from_slice(&mr);
        buf.extend_from_slice(&nr);
        Ok(sha256_raw(&buf))
    }

    pub fn digest_hex(&self) -> Result<String, String> {
        Ok(hex::encode(self.digest()?))
    }

    pub fn signing_message(&self) -> Result<String, String> {
        Ok(format!("falcon-checkpoint-sig:v1|{}", self.digest_hex()?))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CheckpointSig {
    pub validator_id: String,
    pub signature: String,
}

/// Checkpoint signed by at least 4-of-6 members of the epoch's checkpoint committee.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedCheckpoint {
    pub checkpoint: DailyCheckpoint,
    pub committee: Vec<String>,
    pub committee_root: String,
    pub signatures: Vec<CheckpointSig>,
}

/// Sign a daily checkpoint with all available signers in `signer_ids` (subset of `committee`).
pub fn sign_checkpoint(
    checkpoint: DailyCheckpoint,
    committee: &[String],
    signer_ids: &[String],
    keys: &KeyRing,
) -> Result<SignedCheckpoint, String> {
    if committee.len() != CHECKPOINT_COMMITTEE_SIZE {
        return Err(format!(
            "checkpoint committee must have {} seats, got {}",
            CHECKPOINT_COMMITTEE_SIZE,
            committee.len()
        ));
    }
    let committee_root = committee_root_for_ids(committee, keys)?;
    let msg = checkpoint.signing_message()?;
    let members: BTreeSet<&str> = committee.iter().map(|s| s.as_str()).collect();
    let mut seen = BTreeSet::new();
    let mut signatures = Vec::new();
    for id in signer_ids {
        if !members.contains(id.as_str()) {
            return Err(format!("signer {id} is not in checkpoint committee"));
        }
        if !seen.insert(id.clone()) {
            continue;
        }
        let sig = keys.sign(id, &msg).map_err(|e| e.to_string())?;
        signatures.push(CheckpointSig {
            validator_id: id.clone(),
            signature: sig,
        });
    }
    Ok(SignedCheckpoint {
        checkpoint,
        committee: committee.to_vec(),
        committee_root,
        signatures,
    })
}

/// Verify a 4-of-6 signed daily checkpoint against the expected committee root and KeyRing.
pub fn verify_checkpoint(
    signed: &SignedCheckpoint,
    expected_committee_root: &str,
    keys: &KeyRing,
) -> Result<(), String> {
    if signed.committee.len() != CHECKPOINT_COMMITTEE_SIZE {
        return Err("invalid checkpoint committee length".into());
    }
    let derived_root = committee_root_for_ids(&signed.committee, keys)?;
    if derived_root != signed.committee_root || derived_root != expected_committee_root {
        return Err("checkpoint committee root mismatch".into());
    }
    let msg = signed.checkpoint.signing_message()?;
    let members: BTreeSet<&str> = signed.committee.iter().map(|s| s.as_str()).collect();
    let mut valid_signers = BTreeSet::new();
    for s in &signed.signatures {
        if !members.contains(s.validator_id.as_str()) {
            return Err(format!("signature from non-member {}", s.validator_id));
        }
        if !valid_signers.insert(s.validator_id.clone()) {
            return Err(format!("duplicate signature from {}", s.validator_id));
        }
        if !keys.verify(&s.validator_id, &msg, &s.signature) {
            return Err(format!("invalid signature from {}", s.validator_id));
        }
    }
    if valid_signers.len() < CHECKPOINT_THRESHOLD {
        return Err(format!(
            "insufficient checkpoint signatures: {} < {}",
            valid_signers.len(),
            CHECKPOINT_THRESHOLD
        ));
    }
    Ok(())
}

/// Historical backfill helper: rebuild an in-memory MMR from ordered `(height, ledger_hash_hex)` pairs.
pub fn backfill_mmr_from_hashes(entries: &[(u64, String)]) -> Result<Mmr<MemStore>, String> {
    let mut mmr = Mmr::new(MemStore::default());
    for (idx, (h, hash_hex)) in entries.iter().enumerate() {
        if *h != idx as u64 {
            return Err(format!(
                "non-contiguous height during MMR backfill: expected {}, got {}",
                idx, h
            ));
        }
        let h32 = parse32(hash_hex)?;
        mmr.append(*h, &h32);
    }
    Ok(mmr)
}

/// Historical backfill helper from a slice of `Ledger`s starting at genesis (height 0).
pub fn backfill_mmr_from_chain(chain: &[Ledger]) -> Result<Mmr<MemStore>, String> {
    let entries: Vec<(u64, String)> = chain
        .iter()
        .map(|l| (l.height, l.ledger_hash.clone()))
        .collect();
    backfill_mmr_from_hashes(&entries)
}

/// Convenience helper: generate an inclusion proof from a backfilled MMR.
pub fn prove_from_mmr(mmr: &Mmr<MemStore>, index: u64) -> Result<(H, Proof), String> {
    if index >= mmr.leaves {
        return Err(format!("index {} out of range (size {})", index, mmr.leaves));
    }
    Ok((mmr.root(), mmr.prove(index)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::CryptoScheme;

    fn make_validators(n: usize, scheme: CryptoScheme) -> (BTreeMap<String, ValidatorInfo>, KeyRing) {
        let mut keys = KeyRing::new(scheme);
        let mut vals = BTreeMap::new();
        for i in 1..=n {
            let id = format!("v{i}");
            keys.generate_id(&id);
            let pk = keys.public_hex(&id).unwrap();
            let v = ValidatorInfo::new(id.clone(), 1_000 + (i as u64) * 100, pk);
            vals.insert(id, v);
        }
        (vals, keys)
    }

    #[test]
    fn draw_checkpoint_committee_is_deterministic_and_distinct() {
        let (vals, _) = make_validators(10, CryptoScheme::HmacDev);
        let c1 = draw_checkpoint_committee(2300, 1, "aa".repeat(32).as_str(), &vals);
        let c2 = draw_checkpoint_committee(2300, 1, "aa".repeat(32).as_str(), &vals);
        let c3 = draw_checkpoint_committee(2300, 2, "aa".repeat(32).as_str(), &vals);
        assert_eq!(c1.len(), 6);
        assert_eq!(c1, c2);
        let uniq: BTreeSet<_> = c1.iter().collect();
        assert_eq!(uniq.len(), 6);
        assert_ne!(c1, c3);
    }

    #[test]
    fn falcon512_checkpoint_sign_verify_and_rejects() {
        let (vals, keys) = make_validators(6, CryptoScheme::Falcon512);
        let com = draw_checkpoint_committee(2300, 1, "bb".repeat(32).as_str(), &vals);
        let root = committee_root_for_ids(&com, &keys).unwrap();
        let next_com = draw_checkpoint_committee(2300, 2, "cc".repeat(32).as_str(), &vals);
        let next_root = committee_root_for_ids(&next_com, &keys).unwrap();

        let cp = DailyCheckpoint {
            epoch: 1,
            height: 15_000,
            mmr_size: 15_000,
            ledger_hash: "11".repeat(32),
            header_mmr_root: "22".repeat(32),
            next_checkpoint_committee_root: next_root,
        };

        // 4-of-6 succeeds
        let signed = sign_checkpoint(cp.clone(), &com, &com[0..4], &keys).unwrap();
        verify_checkpoint(&signed, &root, &keys).expect("4-of-6 Falcon-512 must verify");

        // 3-of-6 fails threshold
        let short = sign_checkpoint(cp.clone(), &com, &com[0..3], &keys).unwrap();
        assert!(verify_checkpoint(&short, &root, &keys).is_err());

        // Duplicate signer fails
        let mut dup = signed.clone();
        dup.signatures[3] = dup.signatures[0].clone();
        assert!(verify_checkpoint(&dup, &root, &keys).is_err());

        // Tampered header_mmr_root fails
        let mut tampered = signed.clone();
        tampered.checkpoint.header_mmr_root = "33".repeat(32);
        assert!(verify_checkpoint(&tampered, &root, &keys).is_err());

        // Wrong expected committee root fails
        assert!(verify_checkpoint(&signed, &"99".repeat(32), &keys).is_err());
    }

    #[test]
    fn backfill_matches_incremental_mmr() {
        let mut inc = Mmr::new(MemStore::default());
        let mut entries = Vec::new();
        for h in 0..37u64 {
            let hash = sha256_raw(format!("hdr-{h}").as_bytes());
            inc.append(h, &hash);
            entries.push((h, hex::encode(hash)));
        }
        let bf = backfill_mmr_from_hashes(&entries).unwrap();
        assert_eq!(bf.leaves, 37);
        assert_eq!(bf.root(), inc.root());
        let (root, proof) = prove_from_mmr(&bf, 19).unwrap();
        let leaf19 = parse32(&entries[19].1).unwrap();
        assert!(proof.verify(19, &leaf19, &root));
    }
}
