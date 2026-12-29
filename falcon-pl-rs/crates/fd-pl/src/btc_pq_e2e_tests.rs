// Copyright (c) 2025-2026 Scott Thomas Reynolds. All rights reserved. See LICENSE.
//! End-to-end local Falcon devnet + regtest-format Bitcoin tests for the
//! post-quantum BTC4 bridge rebuild:
//! - Operator registration & key rotation (`OperatorRotateKeys`) with grace window & cooldown
//! - Frozen Testnet3 Shamir/FROST retirement guard
//! - Single-use BTC4 deposit address reuse blocking
//! - Full peg-out flow through the SHA-256 claim tree + `stark-sha256-v1` FRI STARK
//!   attestation (zero Groth16 / zero VK), plus cheat rejection & disprove verification.

use crate::bitvm;
use crate::bitvm2_exit::{
    checkpoint_header_hash, pegout_txid_bytes, prove_withdraw_stark_hex, Bitvm2Status,
    StarkWithdrawStatement, BITVM2_PROOF_STARK_SHA256_V1,
};
use crate::bridge::{Bitvm2AttestV2, RailHeader, RailState, RAIL_BTC4};
use crate::btc_spv;
use crate::frost_vault;
use crate::operator_registry::{KEY_ROTATION_GRACE_EPOCHS, OperatorParams};

/// Build a minimal valid non-segwit Bitcoin tx paying `sats` to `spk` (for local regtest SPV).
fn minimal_btc_tx_paying(sats: u64, spk: &[u8]) -> (String, String) {
    let mut raw = Vec::new();
    raw.extend_from_slice(&2u32.to_le_bytes()); // version 2
    raw.push(1); // 1 input
    raw.extend_from_slice(&[0x12u8; 32]); // prevout txid
    raw.extend_from_slice(&0u32.to_le_bytes()); // prevout vout
    raw.push(0); // empty scriptSig
    raw.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // sequence
    raw.push(1); // 1 output
    raw.extend_from_slice(&sats.to_le_bytes());
    raw.push(spk.len() as u8);
    raw.extend_from_slice(spk);
    raw.extend_from_slice(&0u32.to_le_bytes()); // locktime
    use sha2::{Digest, Sha256};
    let h1 = Sha256::digest(&raw);
    let mut h2: [u8; 32] = Sha256::digest(h1).into();
    h2.reverse();
    let txid_display = hex::encode(h2);
    (hex::encode(&raw), txid_display)
}

#[test]
fn e2e_pq_stark_btc4_pegout_and_cheat_rejection_without_groth16_vk() {
    let mut rail = RailState::new(RAIL_BTC4);
    let dest_addr = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
    let dest_h160 = bitvm::dest_h160_from_address(dest_addr).unwrap();
    let amount: u64 = 100_000;

    // 1. Single-use deposit address check blocks reuse
    rail.record_and_check_deposit_address("tb1qdeposit000000000000000000000000000001")
        .unwrap();
    let dup_err = rail
        .record_and_check_deposit_address("TB1QDEPOSIT000000000000000000000000000001")
        .unwrap_err();
    assert!(dup_err.contains("reuse blocked"), "{dup_err}");

    // 2. Open BTC4 withdrawal burn -> populates SHA-256 PQ claim tree
    let claim = rail
        .open_bitvm2_withdraw("note-pq-1", "alice", dest_addr, amount, 100)
        .unwrap();
    assert!(!claim.pq_leaf_hex.is_empty());
    assert_eq!(rail.bitvm2_pq_claim_leaves.len(), 1);
    assert_eq!(rail.bitvm2_pq_claim_root.len(), 64);

    // 3. Record consensus FPL checkpoint after burn
    let ckpt_height = 128u64;
    let ckpt_ledger_hash = "ab".repeat(32);
    rail.fpl_checkpoints
        .insert(ckpt_height, ckpt_ledger_hash.clone());

    // 4. Mine regtest-format Bitcoin block containing the peg-out tx + 6 confirmations
    let mut p2wpkh_spk = vec![0x00, 0x14];
    p2wpkh_spk.extend_from_slice(&dest_h160);
    let (raw_tx_hex, pegout_txid_display) = minimal_btc_tx_paying(amount, &p2wpkh_spk);

    let bits = 0x207f_ffff; // regtest easy target
    let t0 = 1_760_000_000u32;
    // Merkle root of a 1-tx block is the txid itself (in display order for mine_header)
    let b0 = btc_spv::mine_header(&"00".repeat(32), &pegout_txid_display, bits, t0).unwrap();
    rail.submit_header(RailHeader {
        height: 500,
        hash: String::new(),
        parent_hash: String::new(),
        merkle_root: String::new(),
        raw: b0.raw_hex.clone(),
    })
    .unwrap();
    let mut prev = b0.hash_display.clone();
    for i in 1..=6u64 {
        let bh = btc_spv::mine_header(&prev, &"cc".repeat(32), bits, t0 + i as u32).unwrap();
        rail.submit_header(RailHeader {
            height: 500 + i,
            hash: String::new(),
            parent_hash: String::new(),
            merkle_root: String::new(),
            raw: bh.raw_hex.clone(),
        })
        .unwrap();
        prev = bh.hash_display;
    }

    // 5. Generate real stark-sha256-v1 FRI STARK proof (ZERO Groth16 VK!)
    let mut claim_root = [0u8; 32];
    claim_root.copy_from_slice(&hex::decode(&rail.bitvm2_pq_claim_root).unwrap());
    let pegout_bytes = pegout_txid_bytes(&pegout_txid_display).unwrap();
    let header_hash = checkpoint_header_hash(ckpt_height, &ckpt_ledger_hash);
    let stmt = StarkWithdrawStatement {
        note_id: "note-pq-1".into(),
        dest_h160,
        amount,
        checkpoint_height: ckpt_height,
        checkpoint_header_hash: header_hash,
        pegout_txid: pegout_bytes,
        claim_root,
        operator: "op1".into(),
    };
    let (proof_hex, public_hex, digest_hex) =
        prove_withdraw_stark_hex(&stmt, &rail.bitvm2_pq_claim_leaves).unwrap();

    let attest = Bitvm2AttestV2 {
        proof_system: BITVM2_PROOF_STARK_SHA256_V1.into(),
        note_id: "note-pq-1".into(),
        claim_txid_hex: "dd".repeat(32),
        checkpoint_height: ckpt_height,
        btc_height: 500,
        pegout_raw_tx_hex: raw_tx_hex,
        merkle_path: vec![],
        merkle_index: 0,
        dest_lock_abort_commit_hex: String::new(),
        proof_hex: proof_hex.clone(),
        public_hex,
        statement_digest_hex: digest_hex.clone(),
    };

    // 5a. Refused before PQ activation height
    let pre_err = rail
        .attest_bitvm2_claim_v2_ex(&attest, "op1", &[], 200, false)
        .unwrap_err();
    assert!(pre_err.contains("before PQ activation"), "{pre_err}");

    // 5b. Cheat attempt (wrong operator) refused even with PQ active
    let wrong_op_err = rail
        .attest_bitvm2_claim_v2_ex(&attest, "evil-op", &[], 200, true)
        .unwrap_err();
    assert!(wrong_op_err.contains("pq stark"), "{wrong_op_err}");

    // 5c. Cheat attempt (tampered digest) refused
    let mut bad_attest = attest.clone();
    bad_attest.statement_digest_hex = "00".repeat(32);
    assert!(rail
        .attest_bitvm2_claim_v2_ex(&bad_attest, "op1", &[], 200, true)
        .is_err());

    // 6. Honest PQ STARK attestation succeeds with EMPTY Groth16 VK (&[])!
    rail.attest_bitvm2_claim_v2_ex(&attest, "op1", &[], 200, true)
        .unwrap();
    let stored = rail.bitvm2_claims.get("note-pq-1").unwrap();
    assert_eq!(stored.status, Bitvm2Status::ClaimPosted);
    assert_eq!(stored.proof_system, BITVM2_PROOF_STARK_SHA256_V1);

    // 7. Disprove check re-verifies the stored PQ STARK proof (no Groth16 VK) -> honest claim survives
    let disproved = rail.disprove_bitvm2_v2_ex("note-pq-1", &[], true).unwrap();
    assert!(!disproved, "honest stark-sha256-v1 claim must not be disproved");
}

#[test]
fn e2e_operator_key_rotation_grace_window_and_testnet3_retirement() {
    // Frozen Testnet3 Shamir/FROST custody must always refuse reactivation
    assert!(frost_vault::TESTNET3_SHAMIR_FROST_RETIRED);
    assert!(frost_vault::assert_testnet3_custody_retired().is_err());

    // Operator key rotation with cooldown + grace window + Falcon-512 PQ identity key
    let p = OperatorParams::default();
    let mut reg = crate::operator_registry::OperatorRegistry::default();
    let k1 = "11".repeat(32);
    let k2 = "22".repeat(32);
    let k3 = "33".repeat(32);
    let falcon_pk = "fa".repeat(64);
    reg.register_ex(&p, "op1", &k1, "00140000000000000000000000000000000000000001", "", 100_000, 5_000, 10)
        .unwrap();

    // Rotate at epoch 5
    reg.rotate_keys("op1", &k2, &falcon_pk, "", 5).unwrap();
    let rec = reg.by_account("op1").unwrap();
    assert_eq!(rec.btc_xonly_hex, k2);
    assert_eq!(rec.previous_btc_xonly_hex, k1);
    assert_eq!(rec.falcon_pk_hex, falcon_pk);
    assert_eq!(rec.rotation_count, 1);

    // Both new and previous key accepted during grace window
    assert!(reg.accepts_btc_key("op1", &k2, 5));
    assert!(reg.accepts_btc_key("op1", &k1, 5 + KEY_ROTATION_GRACE_EPOCHS));
    // Previous key expires after grace window
    assert!(!reg.accepts_btc_key("op1", &k1, 5 + KEY_ROTATION_GRACE_EPOCHS + 1));

    // Cooldown blocks immediate second rotation in same epoch
    assert!(reg.rotate_keys("op1", &k3, "", "", 5).is_err());
    // Rotation succeeds in next epoch
    reg.rotate_keys("op1", &k3, "", "", 6).unwrap();
    assert_eq!(reg.by_account("op1").unwrap().rotation_count, 2);
}
