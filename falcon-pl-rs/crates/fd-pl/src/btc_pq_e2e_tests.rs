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
