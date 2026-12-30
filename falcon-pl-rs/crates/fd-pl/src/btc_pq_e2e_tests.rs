// Copyright (c) 2025-2026 Scott Thomas Reynolds. All rights reserved. See LICENSE.
//! End-to-end local Falcon devnet + regtest-format Bitcoin tests for the
//! post-quantum BTC4 bridge rebuild:
//! - Operator registration & key rotation (`OperatorRotateKeys`) with grace window & cooldown
//! - Frozen Testnet3 Shamir/FROST retirement guard
//! - Single-use BTC4 deposit address reuse blocking
//! - Full peg-out flow through the SHA-256 claim tree + `sha256-direct-v1` direct SHA-256 check
//!   attestation (zero Groth16 / zero VK), plus cheat rejection & disprove verification.

use crate::bitvm;
use crate::bitvm2_exit::{
    checkpoint_header_hash, pegout_txid_bytes, prove_withdraw_direct_hex, Bitvm2Status,
    PqWithdrawStatement, BITVM2_PROOF_SHA256_DIRECT_V1,
};
use crate::bridge::{Bitvm2AttestV2, RailHeader, RailState, RAIL_BTC4};
use crate::btc_spv;
use crate::frost_vault;
use crate::operator_registry::{KEY_ROTATION_COOLDOWN_EPOCHS, KEY_ROTATION_GRACE_EPOCHS, OperatorParams};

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
fn e2e_pq_direct_btc4_pegout_and_cheat_rejection_without_groth16_vk() {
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

    // 2. Open BTC4 withdrawal burn (PQ active) -> populates SHA-256 PQ claim tree
    let claim = rail
        .open_bitvm2_withdraw_ex("note-pq-1", "alice", dest_addr, amount, 100, true)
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

    // 5. Generate real sha256-direct-v1 direct inclusion proof (ZERO Groth16 VK!)
    let mut claim_root = [0u8; 32];
    claim_root.copy_from_slice(&hex::decode(&rail.bitvm2_pq_claim_root).unwrap());
    let pegout_bytes = pegout_txid_bytes(&pegout_txid_display).unwrap();
    let header_hash = checkpoint_header_hash(ckpt_height, &ckpt_ledger_hash);
    let stmt = PqWithdrawStatement {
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
        prove_withdraw_direct_hex(&stmt, &rail.bitvm2_pq_claim_leaves).unwrap();

    let attest = Bitvm2AttestV2 {
        proof_system: BITVM2_PROOF_SHA256_DIRECT_V1.into(),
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
    assert!(wrong_op_err.contains("pq direct"), "{wrong_op_err}");

    // 5c. Cheat attempt (tampered digest) refused
    let mut bad_attest = attest.clone();
    bad_attest.statement_digest_hex = "00".repeat(32);
    assert!(rail
        .attest_bitvm2_claim_v2_ex(&bad_attest, "op1", &[], 200, true)
        .is_err());

    // 5b. Mismatched public_hex[0] (trying to poison stored claim root) is rejected
    let mut poisoned_root_attest = attest.clone();
    poisoned_root_attest.public_hex[0] = "00".repeat(32);
    assert!(rail
        .attest_bitvm2_claim_v2_ex(&poisoned_root_attest, "op1", &[], 200, true)
        .is_err());

    // 6. Honest PQ direct attestation succeeds with EMPTY Groth16 VK (&[])!
    rail.attest_bitvm2_claim_v2_ex(&attest, "op1", &[], 200, true)
        .unwrap();
    let stored = rail.bitvm2_claims.get("note-pq-1").unwrap();
    assert_eq!(stored.status, Bitvm2Status::ClaimPosted);
    assert_eq!(stored.proof_system, BITVM2_PROOF_SHA256_DIRECT_V1);

    // 7. Disprove check re-verifies the stored PQ direct proof (no Groth16 VK) -> honest claim survives
    let disproved = rail.disprove_bitvm2_v2_ex("note-pq-1", &[], true).unwrap();
    assert!(!disproved, "honest sha256-direct-v1 claim must not be disproved");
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

    // Cooldown (2 epochs == grace window) blocks rotation at epoch 5 and 6 so previous key isn't clobbered early
    assert!(reg.rotate_keys("op1", &k3, "", "", 5).is_err());
    assert!(reg.rotate_keys("op1", &k3, "", "", 6).is_err());
    // Another operator cannot register using op1's grace-window previous key
    assert!(reg
        .register_ex(&p, "op2", &k1, "", "", 100_000, 5_000, 11)
        .is_err());
    // Rotating back to previous key k1 (A -> B -> A) is blocked even after cooldown
    assert!(reg
        .rotate_keys("op1", &k1, "", "", 5 + KEY_ROTATION_COOLDOWN_EPOCHS)
        .is_err());
    // Rotation to fresh key k3 succeeds once cooldown elapses
    reg.rotate_keys("op1", &k3, "", "", 5 + KEY_ROTATION_COOLDOWN_EPOCHS)
        .unwrap();
    assert_eq!(reg.by_account("op1").unwrap().rotation_count, 2);
}

#[test]
fn pre_activation_state_is_byte_identical_and_gated_off_on_testnet() {
    // Public testnet (2300) PQ activation must default to u64::MAX until Scott approves rollout
    assert_eq!(
        crate::params_v2::btc_pq_attest_from_height(2300),
        u64::MAX
    );

    // Pre-activation withdraw must not populate any PQ fields or serialize them into RailState
    let mut rail = RailState::new(RAIL_BTC4);
    let dest = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
    let claim = rail
        .open_bitvm2_withdraw("note-pre-1", "alice", dest, 50_000, 100)
        .unwrap();
    assert!(claim.pq_leaf_hex.is_empty());
    assert!(claim.proof_system.is_empty());
    assert!(rail.bitvm2_pq_claim_leaves.is_empty());
    assert!(rail.bitvm2_pq_claim_root.is_empty());

    let serialized = serde_json::to_string(&rail).unwrap();
    assert!(!serialized.contains("bitvm2_pq_claim_leaves"));
    assert!(!serialized.contains("bitvm2_pq_claim_root"));
    assert!(!serialized.contains("pq_leaf_hex"));
    assert!(!serialized.contains("proof_system"));
    assert!(!serialized.contains("seen_deposit_addresses"));
}

#[test]
fn shared_pool_returning_users_deposit_trade_and_withdraw_repeatedly() {
    use fd_pl_bitvm2::custody_hygiene::{AddressRole, SingleUseAddressRegistry};

    // Shared pool: Bob deposits 2 BTC, Alice deposits 1 BTC, they trade fBTC so Alice has 2 & Bob has 1,
    // Alice withdraws 2 BTC, Bob withdraws 1 BTC, then Alice withdraws again to her SAME personal address.
    let mut rail = RailState::new(RAIL_BTC4);
    let mut hygiene = SingleUseAddressRegistry::new();

    // Bridge-generated vault deposit addresses are single-use (fresh per deposit)
    rail.record_and_check_deposit_address("tb1qvaultdep000000000000000000000000000001")
        .unwrap(); // Bob deposit 1 (2 BTC)
    rail.record_and_check_deposit_address("tb1qvaultdep000000000000000000000000000002")
        .unwrap(); // Alice deposit 1 (1 BTC)
    rail.record_and_check_deposit_address("tb1qvaultdep000000000000000000000000000003")
        .unwrap(); // Alice repeat deposit 2

    // After trading fBTC in the shared pool: Alice withdraws 2 BTC, Bob withdraws 1 BTC,
    // then Alice withdraws a second time to her SAME personal BTC destination address.
    let alice_dest = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
    let bob_dest = "tb1q6rz28mcfaxtmd6v789l9rrlrusdprr9pqcpvkl";

    rail.open_bitvm2_withdraw_ex("w-alice-1", "alice", alice_dest, 200_000_000, 100, true)
        .unwrap();
    rail.open_bitvm2_withdraw_ex("w-bob-1", "bob", bob_dest, 100_000_000, 101, true)
        .unwrap();
    rail.open_bitvm2_withdraw_ex("w-alice-2", "alice", alice_dest, 50_000_000, 102, true)
        .unwrap();
    assert_eq!(rail.bitvm2_pq_claim_leaves.len(), 3);

    // User-chosen peg-out destination reuse is allowed (advisory only), never blocked
    hygiene.record_single_use(AddressRole::PegOut, alice_dest, "w-alice-1", 100).unwrap();
    assert!(hygiene.check_pegout_destination_advisory(alice_dest).is_some());
    hygiene.record_single_use(AddressRole::PegOut, alice_dest, "w-alice-2", 102).unwrap();

    // Operator fronting/payout/change addresses remain strictly single-use
    hygiene.record_single_use(AddressRole::OperatorFronting, "tb1qopfront1", "w-alice-1", 100).unwrap();
    assert!(hygiene.record_single_use(AddressRole::OperatorFronting, "tb1qopfront1", "w-bob-1", 101).is_err());
}


/// Build a PQ-active rail with one open withdrawal, a checkpoint and a confirmed peg-out,
/// and return it with an honest sha256-direct-v1 attestation.
fn pq_direct_fixture(note: &str, dest_addr: &str, amount: u64) -> (RailState, Bitvm2AttestV2) {
    let mut rail = RailState::new(RAIL_BTC4);
    let dest_h160 = bitvm::dest_h160_from_address(dest_addr).unwrap();
    rail.open_bitvm2_withdraw_ex(note, "alice", dest_addr, amount, 100, true)
        .unwrap();
    let ckpt_height = 128u64;
    let ckpt_ledger_hash = "ab".repeat(32);
    rail.fpl_checkpoints.insert(ckpt_height, ckpt_ledger_hash.clone());
    let mut spk = vec![0x00, 0x14];
    spk.extend_from_slice(&dest_h160);
    let (raw_tx_hex, txid) = minimal_btc_tx_paying(amount, &spk);
    let bits = 0x207f_ffff;
    let t0 = 1_760_000_000u32;
    let b0 = btc_spv::mine_header(&"00".repeat(32), &txid, bits, t0).unwrap();
    rail.submit_header(RailHeader { height: 500, hash: String::new(), parent_hash: String::new(), merkle_root: String::new(), raw: b0.raw_hex.clone() }).unwrap();
    let mut prev = b0.hash_display.clone();
    for i in 1..=6u64 {
        let bh = btc_spv::mine_header(&prev, &"cc".repeat(32), bits, t0 + i as u32).unwrap();
        rail.submit_header(RailHeader { height: 500 + i, hash: String::new(), parent_hash: String::new(), merkle_root: String::new(), raw: bh.raw_hex.clone() }).unwrap();
        prev = bh.hash_display;
    }
    let mut claim_root = [0u8; 32];
    claim_root.copy_from_slice(&hex::decode(&rail.bitvm2_pq_claim_root).unwrap());
    let stmt = PqWithdrawStatement {
        note_id: note.into(),
        dest_h160,
        amount,
        checkpoint_height: ckpt_height,
        checkpoint_header_hash: checkpoint_header_hash(ckpt_height, &ckpt_ledger_hash),
        pegout_txid: pegout_txid_bytes(&txid).unwrap(),
        claim_root,
        operator: "op1".into(),
    };
    let (proof_hex, public_hex, digest_hex) =
        prove_withdraw_direct_hex(&stmt, &rail.bitvm2_pq_claim_leaves).unwrap();
    let attest = Bitvm2AttestV2 {
        proof_system: BITVM2_PROOF_SHA256_DIRECT_V1.into(),
        note_id: note.into(),
        claim_txid_hex: "dd".repeat(32),
        checkpoint_height: ckpt_height,
        btc_height: 500,
        pegout_raw_tx_hex: raw_tx_hex,
        merkle_path: vec![],
        merkle_index: 0,
        dest_lock_abort_commit_hex: String::new(),
        proof_hex,
        public_hex,
        statement_digest_hex: digest_hex,
    };
    (rail, attest)
}

fn tamper_proof(proof_hex: &str, f: impl FnOnce(&mut serde_json::Value)) -> String {
    let mut v: serde_json::Value = serde_json::from_slice(&hex::decode(proof_hex).unwrap()).unwrap();
    f(&mut v);
    hex::encode(serde_json::to_vec(&v).unwrap())
}

#[test]
fn pq_direct_attest_rejects_cheats_replay_and_malformed_input() {
    let dest = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
    let (rail, attest) = pq_direct_fixture("note-pq-c", dest, 100_000);

    let reject = |a: &Bitvm2AttestV2, op: &str, label: &str| {
        let mut r = rail.clone();
        assert!(r.attest_bitvm2_claim_v2_ex(a, op, &[], 200, true).is_err(), "{label}");
        assert_eq!(r.bitvm2_claims["note-pq-c"].status, Bitvm2Status::AwaitingPegout, "{label}");
    };

    // wrong leaf (note id in the carried leaf data)
    let mut a = attest.clone();
    a.proof_hex = tamper_proof(&a.proof_hex, |v| v["note_id"] = "note-other".into());
    reject(&a, "op1", "wrong leaf note");
    // tampered amount / destination in the carried leaf data
    let mut a = attest.clone();
    a.proof_hex = tamper_proof(&a.proof_hex, |v| v["amount"] = 100_001u64.into());
    reject(&a, "op1", "tampered amount");
    let mut a = attest.clone();
    a.proof_hex = tamper_proof(&a.proof_hex, |v| v["dest_h160_hex"] = "44".repeat(20).into());
    reject(&a, "op1", "tampered destination");
    // wrong path / wrong index
    let mut a = attest.clone();
    a.proof_hex = tamper_proof(&a.proof_hex, |v| {
        let s = v["siblings_hex"][0].as_str().unwrap().to_string();
        let mut b = hex::decode(&s).unwrap();
        b[0] ^= 1;
        v["siblings_hex"][0] = hex::encode(b).into();
    });
    reject(&a, "op1", "wrong path");
    let mut a = attest.clone();
    a.proof_hex = tamper_proof(&a.proof_hex, |v| v["leaf_index"] = 7u32.into());
    reject(&a, "op1", "wrong index");
    // wrong root: stored PQ root differs from the one the path folds to
    let mut r = rail.clone();
    let mut root = hex::decode(&r.bitvm2_pq_claim_root).unwrap();
    root[0] ^= 1;
    r.bitvm2_pq_claim_root = hex::encode(root);
    let mut a = attest.clone();
    a.public_hex[0] = r.bitvm2_pq_claim_root.clone();
    assert!(r.attest_bitvm2_claim_v2_ex(&a, "op1", &[], 200, true).is_err(), "wrong root");
    // tampered peg-out tx: pays a different amount
    let mut a = attest.clone();
    let dest_h160 = bitvm::dest_h160_from_address(dest).unwrap();
    let mut spk = vec![0x00, 0x14];
    spk.extend_from_slice(&dest_h160);
    a.pegout_raw_tx_hex = minimal_btc_tx_paying(99_999, &spk).0;
    reject(&a, "op1", "tampered pegout tx");
    // wrong checkpoint
    let mut a = attest.clone();
    a.checkpoint_height = 64;
    reject(&a, "op1", "wrong checkpoint");
    // retired STARK id and unknown ids are refused
    let mut a = attest.clone();
    a.proof_system = "stark-sha256-v1".into();
    reject(&a, "op1", "retired stark id");
    // malformed proofs
    for bad in ["", "zz", "7b7d", "00"] {
        let mut a = attest.clone();
        a.proof_hex = bad.into();
        reject(&a, "op1", "malformed proof");
    }
    let mut a = attest.clone();
    a.proof_hex = "ab".repeat(20_000);
    reject(&a, "op1", "oversized proof");
    let mut a = attest.clone();
    a.public_hex.clear();
    reject(&a, "op1", "missing public root");

    // honest attestation, then replay / double-claim refused
    let mut r = rail.clone();
    r.attest_bitvm2_claim_v2_ex(&attest, "op1", &[], 200, true).unwrap();
    let replay = r.attest_bitvm2_claim_v2_ex(&attest, "op1", &[], 201, true).unwrap_err();
    assert!(replay.contains("not awaiting attest"), "{replay}");
    assert!(!r.disprove_bitvm2_v2_ex("note-pq-c", &[], true).unwrap());
    assert!(!r.disprove_bitvm2_v2_ex("note-pq-c", &[], false).unwrap());

    // a stored direct proof that no longer matches the claim is disproved
    let mut bad = r.clone();
    bad.bitvm2_claims.get_mut("note-pq-c").unwrap().proof_hex = "7b7d".into();
    assert!(bad.disprove_bitvm2_v2_ex("note-pq-c", &[], true).unwrap());
    let mut bad = r.clone();
    bad.bitvm2_claims.get_mut("note-pq-c").unwrap().operator = "evil-op".into();
    assert!(bad.disprove_bitvm2_v2_ex("note-pq-c", &[], true).unwrap());
}

#[test]
fn rotation_grace_window_key_lookups_follow_accepts_btc_key() {
    let p = OperatorParams::default();
    let mut reg = crate::operator_registry::OperatorRegistry::default();
    let k1 = "11".repeat(32);
    let k2 = "22".repeat(32);
    reg.register_ex(&p, "op1", &k1, "", "", 100_000, 5_000, 10).unwrap();
    reg.rotate_keys("op1", &k2, "", "", 5).unwrap();
    let in_grace = 5 + KEY_ROTATION_GRACE_EPOCHS;
    let after = in_grace + 1;
    assert_eq!(reg.account_for_btc_key_at(&k1, in_grace).as_deref(), Some("op1"));
    assert_eq!(reg.account_for_btc_key_at(&k2, after).as_deref(), Some("op1"));
    assert_eq!(reg.account_for_btc_key_at(&k1, after), None);
    assert_eq!(reg.account_for_btc_key_at(&"99".repeat(32), 5), None);
    assert_eq!(reg.btc_keys_accepted_at("op1", in_grace), vec![k2.clone(), k1.clone()]);
    assert_eq!(reg.btc_keys_accepted_at("op1", after), vec![k2.clone()]);
    assert!(reg.btc_keys_accepted_at("nobody", 5).is_empty());
    // top-up naming rule uses the same predicate
    assert!(reg.accepts_btc_key("op1", &k1.to_uppercase(), in_grace));
}

#[cfg(unix)]
mod operator_flow {
    use super::super::*;
    use crate::bridge::{Bitvm2AttestV2, RailHeader, RailState, RAIL_BTC4};
    use crate::bitvm2_exit::Bitvm2Status;
    use crate::btc_pq::{build_direct_attest_body, DirectTxInput, GROTH16_REFUSED};
    use serde_json::{json, Value};
    use std::path::{Path, PathBuf};
    use std::process::Command;

    struct Gate(Option<u64>);
    impl Gate {
        fn set(h: u64) -> Self {
            Self(crate::params_v2::TEST_BTC_PQ_HEIGHT.with(|c| c.replace(Some(h))))
        }
    }
    impl Drop for Gate {
        fn drop(&mut self) {
            crate::params_v2::TEST_BTC_PQ_HEIGHT.with(|c| c.set(self.0));
        }
    }

    struct Tmp(PathBuf);
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct Env {
        k: KeyRing,
        n: Node,
        btc: u64,
        seq: u64,
    }

    fn tx_raw(prev: u64, sats: u64, spk: &[u8]) -> Vec<u8> {
        let mut b = vec![2, 0, 0, 0, 1];
        let mut p = [0x61u8; 32];
        p[..8].copy_from_slice(&prev.to_le_bytes());
        b.extend_from_slice(&p);
        b.extend_from_slice(&0u32.to_le_bytes());
        b.push(0);
        b.extend_from_slice(&[0xff; 4]);
        b.push(1);
        b.extend_from_slice(&sats.to_le_bytes());
        b.push(spk.len() as u8);
        b.extend_from_slice(spk);
        b.extend_from_slice(&[0; 4]);
        b
    }

    fn custody(version: u8, id: u8) -> Vec<u8> {
        let mut s = vec![version, 0x20];
        s.extend([id; 32]);
        s
    }

    impl Env {
        fn new() -> Self {
            let mut k = KeyRing::new(CryptoScheme::HmacDev);
            k.generate_many(["alice", "bob", "op1", "v1"]);
            let cfg = ChainConfig { min_fee: 0, first_claim_epoch: 1, ..Default::default() };
            let mut n = Node::new(
                "v1",
                cfg,
                k.clone(),
                &[("alice".into(), 1_000_000), ("bob".into(), 1_000_000), ("op1".into(), 1_000_000)],
            );
            n.register_validator("v1", 1000);
            n.bitvm2_m1_from_height = 0;
            n.tip_height = 300;
            n.bridge.rails.insert(RAIL_BTC4.into(), RailState::new_btc4());
            let mut e = Env { k, n, btc: 157_000, seq: 0 };
            e.send("op1", 5_000, TxBody::OperatorRegister {
                btc_xonly: "11".repeat(32),
                reward_spk_hex: String::new(),
                gossip_url: String::new(),
                capacity_sats: 1_000_000,
            }).unwrap();
            e
        }
        fn tx(&self, who: &str, to: &str, amount: u64, body: TxBody) -> Tx {
            Tx::sign_body(&self.k, who, self.n.state.get(who).sequence, to, amount, 2, self.n.cfg.network_id, body).unwrap()
        }
        fn send(&mut self, who: &str, amount: u64, body: TxBody) -> Result<(), String> {
            let tx = self.tx(who, "", amount, body);
            self.n.apply_protocol_tx(&tx)
        }
        fn mine(&mut self, raw: &[u8]) -> (String, u64) {
            let id = crate::btc_spv::parse_tx(raw).unwrap().txid_display;
            let h = self.btc;
            let r = self.n.bridge.rail_mut(RAIL_BTC4).unwrap();
            for x in h..=h + 5 {
                let root = if x == h { id.clone() } else { "00".repeat(32) };
                let mut hdr = RailHeader::fixture(x, format!("{x:064x}"), format!("{:064x}", x - 1), root);
                hdr.raw = "00".repeat(80);
                r.headers.make_mut().insert(x, hdr);
            }
            r.tip_height = h + 5;
            self.btc += 6;
            (id, h)
        }
        fn deposit(&mut self, who: &str, amount: u64, spk: &[u8]) -> Result<(), String> {
            self.seq += 1;
            let raw = tx_raw(self.seq, amount, spk);
            let (id, h) = self.mine(&raw);
            self.send("op1", 0, TxBody::OperatorGraphBind {
                deposit_txid: id,
                kick_off_2_txid: format!("{:064x}", 1000 + self.seq * 2),
                assert_final_txid: format!("{:064x}", 1001 + self.seq * 2),
                depositor_account: who.into(),
                cosign: false,
            })?;
            self.send("op1", 0, TxBody::Btc4PegIn {
                raw_tx_hex: hex::encode(raw),
                btc_height: h,
                merkle_path: vec![],
                merkle_index: 0,
            })
        }
        fn user_dest() -> (String, Vec<u8>) {
            let pk = crate::btc_tx::compressed_pubkey_from_secret(&[3u8; 32]).unwrap();
            let d = crate::vault::p2wpkh_testnet_address(&pk).unwrap();
            let s = crate::btc_tx::decode_address(&d).unwrap().1;
            (d, s)
        }
        fn burn(&mut self, who: &str, amount: u64) -> String {
            self.send(who, 0, TxBody::RailWithdraw {
                asset: RAIL_BTC4.into(),
                amount,
                external_to: Self::user_dest().0,
                vault_sig: String::new(),
                signed_btc_tx: String::new(),
            }).unwrap();
            let r = self.n.bridge.rail_mut(RAIL_BTC4).unwrap();
            let notes: Vec<String> = r.bitvm2_claims.values()
                .filter(|c| c.from == who && c.amount == amount && c.open_height == self.n.tip_height)
                .map(|c| c.note_id.clone()).collect();
            assert_eq!(notes.len(), 1);
            r.record_fpl_checkpoint(320, &"ab".repeat(32));
            notes[0].clone()
        }
        /// Operator fronts the payout on Bitcoin.
        fn front(&mut self, amount: u64) -> (Vec<u8>, String, u64) {
            self.seq += 1;
            let raw = tx_raw(self.seq, amount, &Self::user_dest().1);
            let (id, h) = self.mine(&raw);
            (raw, id, h)
        }
        fn direct(&self, note: &str, paid: &(Vec<u8>, String, u64)) -> Bitvm2AttestV2 {
            let q = self.n.btc_pq_claim_query(note);
            let raw = hex::encode(&paid.0);
            let ids = vec![paid.1.clone()];
            let body = build_direct_attest_body(&q, &DirectTxInput {
                operator: "op1",
                raw_tx_hex: &raw,
                btc_height: paid.2,
                block_txids: &ids,
                claim_txid_hex: &"cc".repeat(32),
                checkpoint_height: None,
            }).unwrap();
            match serde_json::from_value::<TxBody>(body).unwrap() {
                TxBody::Bitvm2AttestV2 { attest } => attest,
                other => panic!("unexpected body {other:?}"),
            }
        }
        fn claim(&self, note: &str) -> crate::bitvm2_exit::Bitvm2Claim {
            self.n.bridge.rail(RAIL_BTC4).unwrap().bitvm2_claims[note].clone()
        }
        fn rail_json(&self) -> String {
            serde_json::to_string(self.n.bridge.rail(RAIL_BTC4).unwrap()).unwrap()
        }
    }

    fn executable(p: &Path, body: &str) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(p, body).unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn attest_binary() -> Option<PathBuf> {
        if let Ok(p) = std::env::var("FPL_TEST_ATTEST_BIN") {
            return Some(PathBuf::from(p));
        }
        let exe = std::env::current_exe().ok()?;
        let p = exe.parent()?.parent()?.join("falcon-pl-bitvm2-attest");
        p.is_file().then_some(p)
    }

    /// Run the real operator hook. Only the node and Bitcoin RPC transports are stubbed.
    fn run_hook(e: &Env, note: &str, paid: &(Vec<u8>, String, u64), tool: &Path, fail_query: bool) -> (bool, Option<Value>, String) {
        run_hook_saved(e, note, paid, tool, fail_query, None)
    }
    fn run_hook_saved(e: &Env, note: &str, paid: &(Vec<u8>, String, u64), tool: &Path, fail_query: bool, saved: Option<&Path>) -> (bool, Option<Value>, String) {
        let dir = Tmp(std::env::temp_dir().join(format!(
            "fpl-pq-hook-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ).replace(['(', ')'], "")));
        let _ = std::fs::remove_dir_all(&dir.0);
        std::fs::create_dir_all(&dir.0).unwrap();
        let d = &dir.0;
        std::fs::write(d.join("status.json"), json!({"type":"status","body":e.n.status_json_slim()}).to_string()).unwrap();
        std::fs::write(d.join("claim.json"), json!({"type":"btc_pq_claim","body":e.n.btc_pq_claim_query(note)}).to_string()).unwrap();
        std::fs::write(d.join("btc.json"), json!({
            "blockhash":"bb", "height":paid.2, "tx":[paid.1], "hex":hex::encode(&paid.0)
        }).to_string()).unwrap();
        executable(&d.join("ctl"), &format!(r#"#!/usr/bin/env python3
import json, os, sys
d = os.path.dirname(os.path.abspath(__file__))
a = sys.argv[3:]
if a[0] == "status":
    print(open(d + "/status.json").read())
elif a[0] == "btc-pq-claim":
    if os.environ.get("FAIL_QUERY") == "1":
        sys.exit("claim query failed")
    assert a[1:] == ["--note-id", json.load(open(d + "/claim.json"))["body"]["note_id"]]
    print(open(d + "/claim.json").read())
elif a[0] == "operator":
    assert a[a.index("--account") + 1] == "op1"
    open(d + "/submitted.json", "w").write(a[a.index("--body") + 1])
else:
    sys.exit("unexpected ctl command")
"#));
        executable(&d.join("bitcoin"), r#"#!/usr/bin/env python3
import json, os, sys
d = os.path.dirname(os.path.abspath(__file__))
print(open(d + "/btc.json").read())
"#);
        executable(&d.join("no-groth16"), "#!/usr/bin/env bash\necho 'Groth16 prover must not run' >&2\nexit 97\n");
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/fpl-operator/scripts/fpl-operator-attest.sh");
        let mut command = Command::new("bash");
        command.arg(script)
            .env("FPL_ATTEST", tool)
            .env("FPL_SETUP", d.join("no-groth16"))
            .env("SNARKJS", d.join("no-groth16"))
            .env("FPL_OP_FALCON_CTL", d.join("ctl"))
            .env("FPL_OP_FALCON_RPC", "local")
            .env("FPL_OP_FALCON_ACCOUNT", "op1")
            .env("FPL_OP_FALCON_KEYS_DIR", "")
            .env("FPL_OP_BIN_DIR", d)
            .env("FPL_OP_BITCOIN_CLI", d.join("bitcoin"))
            .env("FPL_OP_BITCOIN_ARGS", "")
            .env("FPL_ATTEST_NOTE", note)
            .env("FPL_ATTEST_PEGOUT_TXID", &paid.1)
            .env("FPL_ATTEST_CLAIM_TXID", "cc".repeat(32))
            .env("FAIL_QUERY", if fail_query { "1" } else { "0" })
            .env_remove("FPL_BITCOIN_INPUT_DIR");
        if let Some(saved) = saved {
            command.env("FPL_BITCOIN_INPUT_DIR", saved);
        }
        let out = command.output().unwrap();
        let submitted = std::fs::read(d.join("submitted.json")).ok().map(|b| serde_json::from_slice(&b).unwrap());
        (out.status.success(), submitted, String::from_utf8_lossy(&out.stderr).to_string())
    }

    macro_rules! legacy {
        ($e:expr, $pk:expr, $vk:expr, $note:expr, $paid:expr) => {{
            let e: &Env = $e;
            let pk = $pk;
            let vk = $vk;
            let note: &str = $note;
            let paid: &(Vec<u8>, String, u64) = $paid;
        let c = e.claim(note);
        let dest = crate::bitvm::dest_h160_from_address(&c.dest).unwrap();
        let leaves = e.n.bridge.rail(RAIL_BTC4).unwrap().bitvm2_claim_leaves.clone();
        let (proof_hex, public_hex, statement_digest_hex, _) = crate::bitvm2_exit::prove_withdraw_attest_with_keys(
            pk, vk, note, &dest, c.amount, 319,
            &crate::bitvm2_exit::checkpoint_header_hash(319, &"ab".repeat(32)),
            &crate::bitvm2_exit::pegout_txid_bytes(&paid.1).unwrap(),
            &leaves, "op1",
        ).unwrap();
        Bitvm2AttestV2 {
            proof_system: String::new(),
            note_id: note.into(),
            claim_txid_hex: "cc".repeat(32),
            checkpoint_height: 319,
            btc_height: paid.2,
            pegout_raw_tx_hex: hex::encode(&paid.0),
            merkle_path: vec![],
            merkle_index: 0,
            dest_lock_abort_commit_hex: String::new(),
            proof_hex,
            public_hex,
            statement_digest_hex,
        }
        }};
    }

    #[test]
    fn full_deposit_transfer_burn_operator_direct_attest_finalize() {
        let _g = Gate::set(301);
        let mut e = Env::new();

        // Bob and Alice deposit into one pool; fBTC is fungible.
        e.deposit("bob", 200_000, &custody(0x51, 1)).unwrap();
        e.deposit("alice", 100_000, &custody(0x51, 2)).unwrap();
        assert_eq!(e.n.defi.asset_bal("bob", RAIL_BTC4), 200_000);
        assert_eq!(e.n.defi.asset_bal("alice", RAIL_BTC4), 100_000);

        // Transfer fBTC from Bob to Alice.
        let pay = e.tx("bob", "alice", 100_000, TxBody::AssetPay { asset: RAIL_BTC4.into() });
        e.n.apply_protocol_tx(&pay).unwrap();
        assert_eq!(e.n.defi.asset_bal("alice", RAIL_BTC4), 200_000);
        assert_eq!(e.n.defi.asset_bal("bob", RAIL_BTC4), 100_000);

        let note = e.burn("alice", 150_000);
        assert_eq!(e.n.defi.asset_bal("alice", RAIL_BTC4), 50_000);
        assert_eq!(e.claim(&note).status, Bitvm2Status::AwaitingPegout);
        e.n.tip_height = 325;

        let paid = e.front(150_000);

        // Read-only query returns the leaf and path without changing the ledger.
        let before = e.rail_json();
        let q = e.n.btc_pq_claim_query(&note);
        assert_eq!(q["ok"], true, "{q}");
        assert_eq!(q["claim"]["note_id"], note);
        assert!(!q["claim"]["siblings_hex"].as_array().unwrap().is_empty());
        assert_eq!(e.rail_json(), before);

        let direct = if let Some(tool) = attest_binary() {
            // If the node query fails, the hook stops instead of falling back to Groth16.
            let (ok, sub, err) = run_hook(&e, &note, &paid, &tool, true);
            assert!(!ok && sub.is_none(), "{err}");
            assert!(!err.contains("Groth16 prover must not run"), "{err}");

            let (ok, sub, err) = run_hook(&e, &note, &paid, &tool, false);
            assert!(ok, "operator hook failed: {err}");
            match serde_json::from_value::<TxBody>(sub.unwrap()).unwrap() {
                TxBody::Bitvm2AttestV2 { attest } => {
                    assert_eq!(attest, e.direct(&note, &paid));
                    attest
                }
                other => panic!("unexpected body {other:?}"),
            }
        } else if std::env::var("FPL_REQUIRE_ATTEST_BIN").is_ok() {
            panic!("falcon-pl-bitvm2-attest binary is required for this test");
        } else {
            // cargo test --lib does not build the operator binary; still use its library builder.
            e.direct(&note, &paid)
        };
        assert_eq!(direct.proof_system, "sha256-direct-v1");

        // Real Groth16 rejected by both mempool and block apply after activation.
        let (pk, vk) = fd_pl_bitvm2::groth16::setup_from_seed([7u8; 32]).unwrap();
        e.n.bitvm2_vk = fd_pl_bitvm2::groth16::vk_to_bytes(&vk).unwrap();
        let groth: Bitvm2AttestV2 = legacy!(&e, &pk, &vk, &note, &paid);
        let gtx = e.tx("op1", "", 0, TxBody::Bitvm2AttestV2 { attest: groth.clone() });
        assert_eq!(e.n.submit_tx(gtx.clone()).unwrap_err(), GROTH16_REFUSED);
        assert_eq!(e.n.apply_protocol_tx(&gtx).unwrap_err(), GROTH16_REFUSED);
        let mut named = groth;
        named.proof_system = "groth16-bn254-v1".into();
        assert_eq!(e.send("op1", 0, TxBody::Bitvm2AttestV2 { attest: named }).unwrap_err(), GROTH16_REFUSED);
        assert_eq!(e.rail_json(), before);

        let tx = e.tx("op1", "", 0, TxBody::Bitvm2AttestV2 { attest: direct.clone() });
        e.n.submit_tx(tx.clone()).unwrap();
        e.n.apply_protocol_tx(&tx).unwrap();
        assert_eq!(e.claim(&note).status, Bitvm2Status::ClaimPosted);
        assert_eq!(e.claim(&note).proof_system, "sha256-direct-v1");
        assert_eq!(e.n.btc_pq_claim_query(&note)["ok"], false, "attested claim is no longer offered");
        assert!(e.send("op1", 0, TxBody::Bitvm2AttestV2 { attest: direct }).is_err(), "replay");

        e.n.tip_height = 326 + crate::bridge_operators::BITVM2_PAYOUT_FINALITY_LEDGERS;
        e.n.bridge_finalize_claims();
        assert_eq!(e.claim(&note).status, Bitvm2Status::PaidOptimistic);
    }

    #[test]
    fn activation_boundary_and_inflight_groth16_claims() {
        // Activation at ledger 401. Tip 399 => next ledger 400 (last Groth16 ledger).
        let _g = Gate::set(401);
        let (pk, vk) = fd_pl_bitvm2::groth16::setup_from_seed([7u8; 32]).unwrap();
        let mut e = Env::new();
        e.n.bitvm2_vk = fd_pl_bitvm2::groth16::vk_to_bytes(&vk).unwrap();
        e.deposit("alice", 300_000, &custody(0x51, 1)).unwrap();
        let settle = e.burn("alice", 10_000);
        let dispute = e.burn("alice", 11_000);
        let pending = e.burn("alice", 12_000);
        e.n.tip_height = 399;

        let p1 = e.front(10_000);
        let p2 = e.front(11_000);
        let p3 = e.front(12_000);

        // Before activation the endpoint and tooling expose no direct claim.
        assert_eq!(e.n.btc_pq_claim_query(&pending)["ok"], false);
        assert!(!crate::btc_pq::status_uses_direct(&e.n.status_json_slim()).unwrap());
        assert!(!e.rail_json().contains("seen_deposit_addresses"));
        assert!(!e.rail_json().contains("bitvm2_pq_claim"));

        let g1: Bitvm2AttestV2 = legacy!(&e, &pk, &vk, &settle, &p1);
        let g2: Bitvm2AttestV2 = legacy!(&e, &pk, &vk, &dispute, &p2);
        let g3: Bitvm2AttestV2 = legacy!(&e, &pk, &vk, &pending, &p3);

        // Build a direct attestation on a hypothetical activated node to show it
        // is refused before the boundary.
        crate::params_v2::TEST_BTC_PQ_HEIGHT.with(|c| c.set(Some(400)));
        let early = e.direct(&pending, &p3);
        crate::params_v2::TEST_BTC_PQ_HEIGHT.with(|c| c.set(Some(401)));
        let err = e.send("op1", 0, TxBody::Bitvm2AttestV2 { attest: early }).unwrap_err();
        assert!(err.contains("before PQ activation"), "{err}");

        let t1 = e.tx("op1", "", 0, TxBody::Bitvm2AttestV2 { attest: g1 });
        e.n.submit_tx(t1.clone()).unwrap();
        e.n.apply_protocol_tx(&t1).unwrap();
        e.send("op1", 0, TxBody::Bitvm2AttestV2 { attest: g2 }).unwrap();
        assert_eq!(e.claim(&settle).attest_height, 400);
        assert_eq!(e.claim(&settle).proof_system, "");

        // Activate.
        e.n.tip_height = 400;
        assert!(crate::btc_pq::status_uses_direct(&e.n.status_json_slim()).unwrap());
        let t3 = e.tx("op1", "", 0, TxBody::Bitvm2AttestV2 { attest: g3 });
        assert_eq!(e.n.submit_tx(t3.clone()).unwrap_err(), GROTH16_REFUSED);
        assert_eq!(e.n.apply_protocol_tx(&t3).unwrap_err(), GROTH16_REFUSED);
        assert_eq!(
            e.n.rail_bitvm2_attest(&pending, &p3.1, "", "", &[], "", "op1").unwrap_err(),
            GROTH16_REFUSED
        );

        // A burn from before activation can still be attested directly, even
        // though no new burn has created the SHA-256 tree yet.
        let before = e.rail_json();
        assert_eq!(e.n.btc_pq_claim_query(&pending)["ok"], true);
        assert_eq!(e.rail_json(), before);
        let d3 = e.direct(&pending, &p3);
        e.send("op1", 0, TxBody::Bitvm2AttestV2 { attest: d3 }).unwrap();
        assert_eq!(e.claim(&pending).attest_height, 401);

        // Claims attested with Groth16 before activation still disprove/settle as before.
        assert!(!e.n.rail_bitvm2_disprove(&settle, "", &[], "").unwrap());
        e.n.bridge.rail_mut(RAIL_BTC4).unwrap().bitvm2_claims.get_mut(&dispute).unwrap().proof_hex = "00".into();
        assert!(e.n.rail_bitvm2_disprove(&dispute, "", &[], "").unwrap());
        assert_eq!(e.claim(&dispute).status, Bitvm2Status::Disproved);

        e.n.tip_height = 401 + crate::bridge_operators::BITVM2_PAYOUT_FINALITY_LEDGERS;
        e.n.bridge_finalize_claims();
        assert_eq!(e.claim(&settle).status, Bitvm2Status::PaidOptimistic);
        assert_eq!(e.claim(&pending).status, Bitvm2Status::PaidOptimistic);
        assert_eq!(e.claim(&dispute).status, Bitvm2Status::Disproved);
    }

    #[test]
    fn withdrawal_in_first_activation_ledger_enters_sha256_tree() {
        let _g = Gate::set(301);
        let mut e = Env::new();
        e.deposit("alice", 50_000, &custody(0x51, 1)).unwrap();
        let note = e.burn("alice", 10_000);
        assert_eq!(e.n.bridge.rail(RAIL_BTC4).unwrap().bitvm2_pq_claim_leaves.len(), 1);
        assert_eq!(e.n.btc_pq_claim_query(&note)["ok"], true);
    }

    #[test]
    fn bridge_deposit_outputs_are_single_use_but_users_can_return() {
        let _g = Gate::set(0);
        let mut e = Env::new();
        for i in 1..=5u8 {
            e.deposit("alice", 10_000, &custody(0x51, i)).unwrap();
        }
        // BIP-360 P2MR custody outputs use the same rule.
        e.deposit("alice", 10_000, &custody(0x52, 6)).unwrap();
        assert_eq!(e.n.defi.asset_bal("alice", RAIL_BTC4), 60_000);

        for (who, spk) in [("alice", custody(0x51, 1)), ("bob", custody(0x51, 1)), ("bob", custody(0x52, 6))] {
            let before = e.rail_json();
            let err = e.deposit(who, 10_000, &spk).unwrap_err();
            assert!(err.contains("deposit address reuse blocked"), "{err}");
            let after = serde_json::from_str::<Value>(&e.rail_json()).unwrap();
            let before = serde_json::from_str::<Value>(&before).unwrap();
            assert_eq!(after["spent_deposits"], before["spent_deposits"]);
            assert_eq!(after["seen_deposit_addresses"], before["seen_deposit_addresses"]);
        }
        assert_eq!(e.n.defi.asset_bal("alice", RAIL_BTC4), 60_000);
        assert_eq!(e.n.defi.asset_bal("bob", RAIL_BTC4), 0);

        e.deposit("bob", 10_000, &custody(0x51, 7)).unwrap();
        assert_eq!(e.n.bridge.rail(RAIL_BTC4).unwrap().seen_deposit_addresses.len(), 7);

        // Repeated withdrawals to the same user-chosen address remain allowed.
        let a = e.burn("alice", 5_000);
        let b = e.burn("alice", 6_000);
        assert_eq!(e.claim(&a).dest, e.claim(&b).dest);

        // The registry survives serialization.
        let restored: RailState = serde_json::from_str(&e.rail_json()).unwrap();
        assert_eq!(restored.seen_deposit_addresses.len(), 7);
    }

    #[test]
    fn deposit_registry_is_unchanged_before_activation_and_starts_at_boundary() {
        let _g = Gate::set(302);
        let mut e = Env::new();
        e.deposit("alice", 10_000, &custody(0x51, 1)).unwrap();
        e.deposit("alice", 10_000, &custody(0x51, 1)).unwrap();
        assert!(!e.rail_json().contains("seen_deposit_addresses"));
        e.n.tip_height = 301;
        e.deposit("bob", 10_000, &custody(0x51, 2)).unwrap();
        assert_eq!(e.n.bridge.rail(RAIL_BTC4).unwrap().seen_deposit_addresses.len(), 1);
    }
    // Bitcoin dispute checks are independent of Falcon's post-activation attestation.
    // The dispute transactions below are recorded from real Bitcoin regtest runs;
    // the v3 Groth16 proof is generated here from this test's post-activation ledger.
    #[test]
    fn e2e_post_activation_bitcoin_groth16_assert_disprove_and_slash() {
        use ark_groth16::Groth16;
        use ark_snark::SNARK;
        use rand::SeedableRng;
        use sha2::{Digest, Sha256};

        let Some(tool) = attest_binary() else {
            if std::env::var("FPL_REQUIRE_ATTEST_BIN").is_ok() {
                panic!("falcon-pl-bitvm2-attest binary is required for this test");
            }
            return;
        };
        let _g = Gate::set(301);
        let mut e = Env::new();
        e.deposit("bob", 200_000, &custody(0x51, 1)).unwrap();
        e.n.tip_height = 301;
        // Two withdrawals opened after activation: both claim trees must contain them.
        let note = e.burn("bob", 100_000);
        let other = e.burn("bob", 50_000);
        e.n.tip_height = 325;
        let paid = e.front(100_000);

        let dir = Tmp(std::env::temp_dir().join(format!(
            "fpl-pq-dispute-{}-{:?}", std::process::id(), std::thread::current().id()
        ).replace(['(', ')'], "")));
        let _ = std::fs::remove_dir_all(&dir.0);
        std::fs::create_dir_all(&dir.0).unwrap();
        let d = &dir.0;

        let cli = |cmd: &str, args: &[(&str, String)]| -> (bool, Value, String) {
            let outp = d.join(format!("{cmd}.json"));
            let _ = std::fs::remove_file(&outp);
            let mut c = Command::new(&tool);
            c.arg(cmd);
            for (k, v) in args { c.arg(k).arg(v); }
            let o = c.arg("--out").arg(&outp).output().unwrap();
            let v = std::fs::read(&outp).ok().map(|b| serde_json::from_slice(&b).unwrap()).unwrap_or(Value::Null);
            (o.status.success(), v, String::from_utf8_lossy(&o.stderr).to_string())
        };
        let write_status = |e: &Env| {
            std::fs::write(d.join("status.json"), json!({"body": e.n.status_json_slim()}).to_string()).unwrap();
        };
        let args = |peg: &str| vec![
            ("--status", d.join("status.json").to_string_lossy().to_string()),
            ("--note-id", note.clone()),
            ("--pegout-txid", peg.to_string()),
        ];

        write_status(&e);
        // Falcon's legacy tool path remains closed after activation.
        let (ok, _, err) = cli("input", &args(&paid.1));
        assert!(!ok && err.contains(GROTH16_REFUSED), "{err}");
        let before = e.rail_json();
        let (ok, input, err) = cli("bitcoin-input", &args(&paid.1));
        assert!(ok, "{err}");
        assert_eq!(e.rail_json(), before, "Bitcoin input is read-only");
        {
            let r = e.n.bridge.rail(RAIL_BTC4).unwrap();
            assert_eq!(r.bitvm2_claim_leaves, vec![e.claim(&note).mimc_leaf_hex, e.claim(&other).mimc_leaf_hex]);
            assert_eq!(input["mimc_root"], r.bitvm2_claim_root);
            assert_eq!(r.bitvm2_claim_root, fd_pl_bitvm2::withdraw_ops::mimc_root_hex_from_leaves(&r.bitvm2_claim_leaves).unwrap());
            assert_ne!(r.bitvm2_claim_root, r.bitvm2_pq_claim_root);
            assert_eq!(r.bitvm2_pq_claim_leaves.len(), 2);
        }

        // Falcon settles through the real operator hook with SHA-256 only.
        let saved_dir = d.join("saved");
        let (ok, sub, err) = run_hook_saved(&e, &note, &paid, &tool, false, Some(&saved_dir));
        assert!(ok, "{err}");
        let saved_path = saved_dir.join(format!("{}.json", hex::encode(Sha256::digest(note.as_bytes()))));
        let saved: Value = serde_json::from_slice(&std::fs::read(saved_path).unwrap()).unwrap();
        assert_eq!(saved, input);
        let TxBody::Bitvm2AttestV2 { attest } = serde_json::from_value::<TxBody>(sub.unwrap()).unwrap() else {
            panic!("expected Bitvm2AttestV2");
        };
        assert_eq!(attest.proof_system, "sha256-direct-v1");
        e.send("op1", 0, TxBody::Bitvm2AttestV2 { attest: attest.clone() }).unwrap();
        assert_eq!(e.claim(&note).status, Bitvm2Status::ClaimPosted);

        // After Falcon attestation, the operator can still prepare a Bitcoin assertion.
        write_status(&e);
        let (ok, after, err) = cli("bitcoin-input", &args(&paid.1));
        assert!(ok, "{err}");
        assert_eq!(after, input);
        let (ok, _, err) = cli("bitcoin-input", &args(&"ee".repeat(32)));
        assert!(!ok && err.contains("differs"), "{err}");

        let wrong_root = {
            let mut st = json!({"body": e.n.status_json_slim()});
            for r in st["body"]["rails"].as_array_mut().unwrap() {
                if r.get("bitvm2_claim_root").is_some() {
                    r["bitvm2_claim_root"] = json!("11".repeat(32));
                }
            }
            st
        };
        std::fs::write(d.join("status.json"), wrong_root.to_string()).unwrap();
        let (ok, _, err) = cli("bitcoin-input", &args(&paid.1));
        assert!(!ok && err.contains("do not match"), "{err}");
        write_status(&e);

        let circuit = |v: &Value| -> Result<fd_pl_bitvm2::FplWithdrawValidV3, String> {
            let b = |k: &str| hex::decode(v[k].as_str().unwrap()).unwrap();
            let dest: [u8; 20] = b("dest_h160_hex").try_into().unwrap();
            let header: [u8; 32] = b("header_hex").try_into().unwrap();
            let peg: [u8; 32] = b("pegout_txid_internal_hex").try_into().unwrap();
            let leaves: Vec<String> = serde_json::from_value(v["mimc_leaves"].clone()).unwrap();
            let inner = fd_pl_bitvm2::withdraw_ops::attest_circuit(
                v["note_id"].as_str().unwrap(), &dest, v["amount"].as_u64().unwrap(),
                v["height"].as_u64().unwrap(), &header, &peg, &leaves,
            )?;
            fd_pl_bitvm2::FplWithdrawValidV3::new(inner, peg, header)
        };
        let c = circuit(&input).unwrap();
        assert_eq!(input["binding_commit_hex"], hex::encode(c.binding_commit()));

        // A dishonest amount has no valid withdrawal; the SHA-256 tree cannot replace MiMC.
        let mut inflated = input.clone();
        inflated["amount"] = json!(100_001);
        assert!(circuit(&inflated).is_err());
        let mut wrong_tree = input.clone();
        wrong_tree["mimc_leaves"] = json!(e.n.bridge.rail(RAIL_BTC4).unwrap().bitvm2_pq_claim_leaves);
        assert!(circuit(&wrong_tree).is_err());

        let mut rng = rand::rngs::StdRng::seed_from_u64(39);
        let (pk, vk) = Groth16::<ark_bn254::Bn254>::circuit_specific_setup(c.clone(), &mut rng).unwrap();
        let proof = Groth16::<ark_bn254::Bn254>::prove(&pk, c.clone(), &mut rng).unwrap();
        drop(pk);

        // Independently recompute the public input as the Bitcoin binding leaf does.
        let binding = hex::decode(input["binding_commit_hex"].as_str().unwrap()).unwrap();
        let bitcoin_x = |txid_display: &str, bind: &[u8]| {
            let mut h = Sha256::new();
            h.update(b"FPL3");
            h.update(hex::decode(txid_display).unwrap());
            h.update(bind);
            let mut out: [u8; 32] = h.finalize().into();
            out[0] &= 0x1f;
            fd_pl_bitvm2::groth16::public_from_be_hex(&[hex::encode(out)]).unwrap()
        };
        let verifies = |p: &ark_groth16::Proof<ark_bn254::Bn254>, x: &[ark_bn254::Fr]| {
            fd_pl_bitvm2::groth16::verify(&vk, x, p).unwrap_or(false)
        };
        assert!(verifies(&proof, &bitcoin_x(&paid.1, &binding)), "honest assertion: Take2 remains available");

        // Disprove: replayed proof for another payout, changed binding, corrupted proof.
        assert!(!verifies(&proof, &bitcoin_x(&"ee".repeat(32), &binding)));
        assert!(!verifies(&proof, &bitcoin_x(&paid.1, &[9u8; 32])));
        let mut corrupt = proof.clone();
        corrupt.a = -corrupt.a;
        assert!(!verifies(&corrupt, &bitcoin_x(&paid.1, &binding)));

        // The Bitcoin proof cannot be submitted as a new Falcon attestation.
        let mut as_falcon = attest.clone();
        as_falcon.proof_system = String::new();
        as_falcon.proof_hex = hex::encode(fd_pl_bitvm2::groth16::proof_to_bytes(&proof).unwrap());
        as_falcon.public_hex = vec![hex::encode(fd_pl_bitvm2::fr_to_be32(c.public_values()[0]))];
        let tx = e.tx("op1", "", 0, TxBody::Bitvm2AttestV2 { attest: as_falcon });
        assert_eq!(e.n.submit_tx(tx.clone()).unwrap_err(), GROTH16_REFUSED);
        assert_eq!(e.n.apply_protocol_tx(&tx).unwrap_err(), GROTH16_REFUSED);
        let mut body_args = vec![
            ("--input", d.join("bitcoin-input.json").to_string_lossy().to_string()),
        ];
        std::fs::write(d.join("import.json"), "{}").unwrap();
        std::fs::write(d.join("bitcoin-input.json"), input.to_string()).unwrap();
        body_args.push(("--import", d.join("import.json").to_string_lossy().to_string()));
        let (ok, _, err) = cli("body", &body_args);
        assert!(!ok && err.contains("cannot be used for a Falcon attestation"), "{err}");

        // Close the honest withdrawal and prune both trees together.
        e.n.tip_height = 326 + crate::bridge_operators::BITVM2_PAYOUT_FINALITY_LEDGERS;
        e.n.bridge_finalize_claims();
        assert_eq!(e.claim(&note).status, Bitvm2Status::PaidOptimistic);
        {
            let r = e.n.bridge.rail_mut(RAIL_BTC4).unwrap();
            r.prune_settled_bitvm2_leaves().unwrap();
        }
        {
            let r = e.n.bridge.rail(RAIL_BTC4).unwrap();
            assert_eq!(r.bitvm2_claim_leaves, vec![e.claim(&other).mimc_leaf_hex]);
            assert_eq!(r.bitvm2_claim_root, fd_pl_bitvm2::withdraw_ops::mimc_root_hex_from_leaves(&r.bitvm2_claim_leaves).unwrap());
            assert_eq!(r.bitvm2_pq_claim_leaves, vec![e.claim(&other).pq_leaf_hex]);
        }
        write_status(&e);
        let (ok, _, err) = cli("bitcoin-input", &args(&paid.1));
        assert!(!ok && err.contains("not open"), "{err}");
        // A saved assertion remains valid after the ledger trees change.
        let retained: Value = serde_json::from_slice(&std::fs::read(
            saved_dir.join(format!("{}.json", hex::encode(Sha256::digest(note.as_bytes()))))
        ).unwrap()).unwrap();
        let retained_circuit = circuit(&retained).unwrap();
        assert_eq!(hex::encode(retained_circuit.binding_commit()), input["binding_commit_hex"].as_str().unwrap());
        assert!(verifies(&proof, &bitcoin_x(&paid.1, &binding)));

        // Feed the recorded regtest Bitcoin transactions into Falcon after activation.
        let ev: Value = serde_json::from_str(include_str!("../testdata/regtest_disprove_ca2fe05b.json")).unwrap();
        let t1: Value = serde_json::from_str(include_str!("../testdata/regtest_take1_890ebb97.json")).unwrap();
        let dishonest = ev["body"]["operator_btc_xonly"].as_str().unwrap().to_string();
        let honest = "44".repeat(32);
        for (who, key) in [("bob", dishonest.clone()), ("alice", honest.clone())] {
            e.send(who, 5_000, TxBody::OperatorRegister {
                btc_xonly: key, reward_spk_hex: String::new(),
                gossip_url: String::new(), capacity_sats: 0,
            }).unwrap();
        }
        let install = |e: &mut Env, hdr: &Value, extra: u64| {
            let h = hdr["height"].as_u64().unwrap();
            let r = e.n.bridge.rail_mut(RAIL_BTC4).unwrap();
            let mut rh = RailHeader::fixture(h, hdr["hash"].as_str().unwrap(),
                hdr["prev"].as_str().unwrap(), hdr["merkle_root"].as_str().unwrap());
            rh.raw = hdr["raw"].as_str().unwrap().into();
            r.headers.make_mut().insert(h, rh);
            for x in h + 1..=h + extra {
                let mut f = RailHeader::fixture(x, format!("{x:064x}"), format!("{:064x}", x - 1), "00".repeat(32));
                f.raw = "00".repeat(80);
                r.headers.make_mut().insert(x, f);
            }
            r.tip_height = r.tip_height.max(h + extra);
        };
        install(&mut e, &ev["header"], 5);
        install(&mut e, &t1["header"], 5);

        let t1_raw = hex::decode(t1["body"]["raw_tx_hex"].as_str().unwrap()).unwrap();
        let t1_inputs = crate::btc_spv::parse_tx(&t1_raw).unwrap().inputs;
        let t1_dep = t1["body"]["deposit_txid"].as_str().unwrap().to_string();
        e.send("alice", 0, TxBody::OperatorGraphBind {
            deposit_txid: t1_dep, kick_off_2_txid: t1_inputs[2].0.clone(),
            assert_final_txid: "af".repeat(32), depositor_account: String::new(), cosign: false,
        }).unwrap();
        let mut t1_body: TxBody = serde_json::from_value(t1["body"].clone()).unwrap();
        if let TxBody::OperatorSlash { operator_btc_xonly, .. } = &mut t1_body {
            *operator_btc_xonly = honest;
        }
        let err = e.send("op1", 0, t1_body).unwrap_err();
        assert!(err.contains("burn") || err.contains("inputs do not spend"), "honest Take1: {err}");
        assert_eq!(e.n.bridge.operators.operators["alice"].bond, 5_000);

        e.send("bob", 0, TxBody::OperatorGraphBind {
            deposit_txid: ev["body"]["deposit_txid"].as_str().unwrap().into(),
            kick_off_2_txid: ev["graph"]["kick_off_2_txid"].as_str().unwrap().into(),
            assert_final_txid: ev["graph"]["assert_final_txid"].as_str().unwrap().into(),
            depositor_account: String::new(), cosign: false,
        }).unwrap();
        let slash: TxBody = serde_json::from_value(ev["body"].clone()).unwrap();
        e.send("op1", 0, slash.clone()).unwrap();
        assert_eq!(e.n.bridge.operators.operators["bob"].bond, 0, "Bitcoin Disprove slashes after activation");
        assert_eq!(e.n.bridge.operators.operators["alice"].bond, 5_000);
        assert!(e.send("op1", 0, slash).is_err(), "slash replay");
    }

}
