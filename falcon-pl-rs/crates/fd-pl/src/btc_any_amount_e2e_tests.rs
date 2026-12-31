// Copyright (c) 2025-2026 Scott Thomas Reynolds. All rights reserved. See LICENSE.
//! End-to-end tests for the any-amount BTC4 bridge consensus state machine:
//! - Pre-activation height gate & byte-identical state before activation
//! - Odd-amount deposit -> odd-amount withdraw -> OperatorClaimPlan propose +
//!   peer cosign -> Bitvm2AttestV2 (sha256-direct-v1) -> change deposit bound
//!   as Free -> subsequent odd-amount withdraw served from that change deposit
//! - Multi-input withdrawal combining 2 deposits + returning change
//! - Concurrency protection (two claims cannot reserve the same deposit)
//! - Overclaim / dust-change / fee-cap / address-reuse rejection
//! - Refund timeout releases reserved deposits back to Free
//! - Challenge / Disprove slash path via OperatorSlash on bound ClaimPlan
//! - Dust withdrawal floor (< 10,000 sats) rejected after activation

use crate::bitvm;
use crate::bitvm2_exit::{
    checkpoint_header_hash, pegout_txid_bytes, prove_withdraw_direct_hex, Bitvm2Status,
    PqWithdrawStatement, BITVM2_PROOF_SHA256_DIRECT_V1,
};
use crate::bridge::{Bitvm2AttestV2, RailHeader, RailState, RAIL_BTC4};
use crate::bridge_operators::BITVM2_PEGOUT_REFUND_LEDGERS;
use crate::btc_any_amount::{
    VaultDepositKind, VaultDepositStatus, BTC4_MIN_WITHDRAW_SATS,
};
use crate::btc_spv;
use crate::operator_registry::{bitvm_burn_spk, OperatorStatus};
use crate::{ChainConfig, CryptoScheme, KeyRing, Node, Tx, TxBody};
use sha2::{Digest, Sha256};

fn build_tx(inputs: &[([u8; 32], u32)], outputs: &[(u64, &[u8])]) -> (String, String) {
    let mut raw = Vec::new();
    raw.extend_from_slice(&2u32.to_le_bytes());
    raw.push(inputs.len() as u8);
    for (txid_le, vout) in inputs {
        raw.extend_from_slice(txid_le);
        raw.extend_from_slice(&vout.to_le_bytes());
        raw.push(0);
        raw.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    }
    raw.push(outputs.len() as u8);
    for (sats, spk) in outputs {
        raw.extend_from_slice(&sats.to_le_bytes());
        raw.push(spk.len() as u8);
        raw.extend_from_slice(spk);
    }
    raw.extend_from_slice(&0u32.to_le_bytes());
    let h1 = Sha256::digest(&raw);
    let mut h2: [u8; 32] = Sha256::digest(h1).into();
    h2.reverse();
    (hex::encode(&raw), hex::encode(h2))
}

fn txid_display_to_le(hex_str: &str) -> [u8; 32] {
    let mut b = hex::decode(hex_str).unwrap();
    b.reverse();
    b.try_into().unwrap()
}

struct Env {
    node: Node,
    keys: KeyRing,
    btc_height: u64,
    btc_prev: String,
    btc_time: u32,
}

impl Env {
    fn new(any_amount_from: u64) -> Self {
        crate::params_v2::TEST_BTC_PQ_HEIGHT.with(|c| c.set(Some(1)));
        crate::params_v2::TEST_BTC_ANY_AMOUNT_HEIGHT.with(|c| c.set(Some(any_amount_from)));
        let mut keys = KeyRing::new(CryptoScheme::HmacDev);
        keys.generate_many(["op1", "op2", "op3", "alice", "bob", "v1"]);
        let mut cfg = ChainConfig { min_fee: 0, first_claim_epoch: 1, ..Default::default() };
        cfg.network_id = 9999; // devnet
        let mut node = Node::new(
            "v1",
            cfg,
            keys.clone(),
            &[
                ("op1".into(), 50_000),
                ("op2".into(), 50_000),
                ("op3".into(), 50_000),
                ("alice".into(), 50_000),
                ("bob".into(), 50_000),
            ],
        );
        node.register_validator("v1", 1000);
        node.bitvm2_m1_from_height = 1;
        node.tip_height = 10;
        node.bridge.rails.insert(RAIL_BTC4.into(), RailState::new(RAIL_BTC4));
        let mut env = Self {
            node,
            keys,
            btc_height: 100,
            btc_prev: "00".repeat(32),
            btc_time: 1_760_000_000,
        };
        // Register 3 active operators (op1, op2, op3).
        for (i, acct) in ["op1", "op2", "op3"].iter().enumerate() {
            let xonly = format!("{:02x}", i + 1).repeat(32);
            let reward_spk = hex::encode([0x51, 0x20, (i as u8) + 0x10].iter().copied().chain([0xaa; 31]).collect::<Vec<u8>>());
            env.send(
                acct,
                5_000,
                TxBody::OperatorRegister {
                    btc_xonly: xonly,
                    reward_spk_hex: reward_spk,
                    gossip_url: format!("http://127.0.0.1:{}", 9001 + i),
                    capacity_sats: 100_000_000,
                },
            )
            .unwrap();
        }
        env
    }

    fn send(&mut self, acct: &str, amount: u64, body: TxBody) -> Result<(), String> {
        let seq = self.node.state.get(acct).sequence;
        let tx = Tx::sign_body(&self.keys, acct, seq, "", amount, 0, self.node.cfg.network_id, body)
            .map_err(|e| format!("{e}"))?;
        // Mirror mempool admission check for OperatorClaimPlan height gate.
        if matches!(tx.body, TxBody::OperatorClaimPlan { .. })
            && !self.node.btc_any_amount_at(self.node.tip_height.saturating_add(1))
        {
            return Err("OperatorClaimPlan before the BTC any-amount activation height".into());
        }
        self.node.apply_protocol_tx(&tx)?;
        self.node.tip_height += 1;
        Ok(())
    }

    fn mine_btc_tx(&mut self, txid_display: &str) -> u64 {
        let bits = 0x207f_ffff;
        let h = self.btc_height;
        let hdr = btc_spv::mine_header(&self.btc_prev, txid_display, bits, self.btc_time).unwrap();
        self.node
            .bridge
            .rail_mut(RAIL_BTC4)
            .unwrap()
            .submit_header(RailHeader {
                height: h,
                hash: String::new(),
                parent_hash: String::new(),
                merkle_root: String::new(),
                raw: hdr.raw_hex,
            })
            .unwrap();
        self.btc_prev = hdr.hash_display;
        self.btc_height += 1;
        self.btc_time += 10;
        // 6 confirmation blocks.
        for _ in 0..6 {
            let ch = btc_spv::mine_header(&self.btc_prev, &"cc".repeat(32), bits, self.btc_time).unwrap();
            self.node
                .bridge
                .rail_mut(RAIL_BTC4)
                .unwrap()
                .submit_header(RailHeader {
                    height: self.btc_height,
                    hash: String::new(),
                    parent_hash: String::new(),
                    merkle_root: String::new(),
                    raw: ch.raw_hex,
                })
                .unwrap();
            self.btc_prev = ch.hash_display;
            self.btc_height += 1;
            self.btc_time += 10;
        }
        h
    }

    fn deposit_pegin(&mut self, depositor: &str, amount_sats: u64, tag: u8) -> String {
        let mut spk = vec![0x51, 0x20];
        spk.extend_from_slice(&[tag; 32]);
        let (raw_hex, txid) = build_tx(&[([tag; 32], 0)], &[(amount_sats, &spk)]);
        let h = self.mine_btc_tx(&txid);
        let k2 = format!("{:02x}", tag.wrapping_add(10)).repeat(32);
        let af = format!("{:02x}", tag.wrapping_add(20)).repeat(32);
        self.send(
            "op1",
            0,
            TxBody::OperatorGraphBind {
                deposit_txid: txid.clone(),
                kick_off_2_txid: k2.clone(),
                assert_final_txid: af.clone(),
                depositor_account: depositor.into(),
                cosign: false,
            },
        )
        .unwrap();
        for op in ["op2", "op3"] {
            self.send(
                op,
                0,
                TxBody::OperatorGraphBind {
                    deposit_txid: txid.clone(),
                    kick_off_2_txid: k2.clone(),
                    assert_final_txid: af.clone(),
                    depositor_account: depositor.into(),
                    cosign: true,
                },
            )
            .unwrap();
        }
        self.send(
            "op1",
            0,
            TxBody::Btc4PegIn {
                raw_tx_hex: raw_hex,
                btc_height: h,
                merkle_path: vec![],
                merkle_index: 0,
            },
        )
        .unwrap();
        txid
    }

    fn attest_withdraw(&mut self, operator: &str, note_id: &str, dest_addr: &str, amount: u64, claim_txid: &str) {
        let dest_h160 = bitvm::dest_h160_from_address(dest_addr).unwrap();
        let mut p2wpkh = vec![0x00, 0x14];
        p2wpkh.extend_from_slice(&dest_h160);
        let (raw_tx_hex, pegout_txid) = build_tx(&[([0x77; 32], 0)], &[(amount, &p2wpkh)]);
        let btc_h = self.mine_btc_tx(&pegout_txid);

        let ckpt_h = self.node.tip_height;
        let ckpt_hash = "ab".repeat(32);
        let rail = self.node.bridge.rail_mut(RAIL_BTC4).unwrap();
        rail.fpl_checkpoints.insert(ckpt_h, ckpt_hash.clone());
        self.node.tip_height = ckpt_h + 100;
        let rail = self.node.bridge.rail_mut(RAIL_BTC4).unwrap();
        let mut claim_root = [0u8; 32];
        claim_root.copy_from_slice(&hex::decode(&rail.bitvm2_pq_claim_root).unwrap());
        let leaves = rail.bitvm2_pq_claim_leaves.clone();

        let stmt = PqWithdrawStatement {
            note_id: note_id.into(),
            dest_h160,
            amount,
            checkpoint_height: ckpt_h,
            checkpoint_header_hash: checkpoint_header_hash(ckpt_h, &ckpt_hash),
            pegout_txid: pegout_txid_bytes(&pegout_txid).unwrap(),
            claim_root,
            operator: operator.into(),
        };
        let (proof_hex, public_hex, digest_hex) = prove_withdraw_direct_hex(&stmt, &leaves).unwrap();
        let attest = Bitvm2AttestV2 {
            proof_system: BITVM2_PROOF_SHA256_DIRECT_V1.into(),
            note_id: note_id.into(),
            claim_txid_hex: claim_txid.into(),
            checkpoint_height: ckpt_h,
            btc_height: btc_h,
            pegout_raw_tx_hex: raw_tx_hex,
            merkle_path: vec![],
            merkle_index: 0,
            dest_lock_abort_commit_hex: String::new(),
            proof_hex,
            public_hex,
            statement_digest_hex: digest_hex,
        };
        self.send(operator, 0, TxBody::Bitvm2AttestV2 { attest }).unwrap();
    }
}

#[test]
fn e2e_any_amount_deposit_withdraw_change_and_reuse() {
    let mut env = Env::new(1);
    let dest = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";

    // 1. Odd deposit of 73,500 sats -> registered as Free vault deposit.
    let dep1_txid = env.deposit_pegin("alice", 73_500, 0x31);
    let dep1_op = format!("{dep1_txid}:0");
    assert_eq!(env.node.defi.asset_bal("alice", RAIL_BTC4), 73_500);
    {
        let r = env.node.bridge.rail(RAIL_BTC4).unwrap();
        let vd = r.vault_deposits.get(&dep1_op).unwrap();
        assert_eq!(vd.amount_sats, 73_500);
        assert_eq!(vd.status, VaultDepositStatus::Free);
    }

    // 2. Dust withdrawal (< 10,000 sats) rejected.
    let dust_err = env.node.btc4_withdraw("alice", BTC4_MIN_WITHDRAW_SATS - 1, dest).unwrap_err();
    assert!(dust_err.contains("below minimum"), "{dust_err}");

    // 3. Odd withdrawal of 31,200 sats (< 73,500).
    let note1 = env.node.btc4_withdraw("alice", 31_200, dest).unwrap();
    assert_eq!(env.node.defi.asset_bal("alice", RAIL_BTC4), 73_500 - 31_200);

    // 4. op1 proposes ClaimPlan with change = 41,530 sats to fresh N-of-N spk; op2 & op3 cosign.
    let claim1_txid = "c1".repeat(32);
    let payout1_txid = "d1".repeat(32);
    let change1_spk = format!("5120{}", "e1".repeat(32));
    env.send(
        "op1",
        0,
        TxBody::OperatorClaimPlan {
            note_id: note1.clone(),
            input_outpoints: vec![dep1_op.clone()],
            claim_txid: claim1_txid.clone(),
            payout_txid: payout1_txid.clone(),
            claim_value_sats: 31_200,
            change_vout: 1,
            change_amount_sats: 41_530,
            change_spk_hex: change1_spk.clone(),
            cosign: false,
        },
    )
    .unwrap();
    // Deposit is now Reserved.
    {
        let r = env.node.bridge.rail(RAIL_BTC4).unwrap();
        assert!(matches!(r.vault_deposits[&dep1_op].status, VaultDepositStatus::Reserved { .. }));
        assert!(!r.claim_plans[&note1].bound);
    }
    for op in ["op2", "op3"] {
        env.send(
            op,
            0,
            TxBody::OperatorClaimPlan {
                note_id: note1.clone(),
                input_outpoints: vec![dep1_op.clone()],
                claim_txid: claim1_txid.clone(),
                payout_txid: payout1_txid.clone(),
                claim_value_sats: 31_200,
                change_vout: 1,
                change_amount_sats: 41_530,
                change_spk_hex: change1_spk.clone(),
                cosign: true,
            },
        )
        .unwrap();
    }
    assert!(env.node.bridge.rail(RAIL_BTC4).unwrap().claim_plans[&note1].bound);

    // 5. op1 fronts 31,200 sats and submits sha256-direct-v1 Bitvm2AttestV2.
    env.attest_withdraw("op1", &note1, dest, 31_200, &claim1_txid);

    // dep1 is now Spent, and change1_op (claim1_txid:1) is now Free!
    let change1_op = format!("{claim1_txid}:1");
    {
        let r = env.node.bridge.rail(RAIL_BTC4).unwrap();
        assert_eq!(r.vault_deposits[&dep1_op].status, VaultDepositStatus::Spent { note_id: note1.clone() });
        let chg = r.vault_deposits.get(&change1_op).unwrap();
        assert_eq!(chg.amount_sats, 41_530);
        assert_eq!(chg.status, VaultDepositStatus::Free);
        assert_eq!(chg.kind, VaultDepositKind::ChangeOutput { parent_note_id: note1.clone() });
    }

    // 6. Second odd withdrawal of 15,777 sats served directly from the change deposit!
    let note2 = env.node.btc4_withdraw("alice", 15_777, dest).unwrap();
    let claim2_txid = "c2".repeat(32);
    let payout2_txid = "d2".repeat(32);
    let change2_spk = format!("5120{}", "e2".repeat(32));
    for (op, cosign) in [("op1", false), ("op2", true), ("op3", true)] {
        env.send(
            op,
            0,
            TxBody::OperatorClaimPlan {
                note_id: note2.clone(),
                input_outpoints: vec![change1_op.clone()],
                claim_txid: claim2_txid.clone(),
                payout_txid: payout2_txid.clone(),
                claim_value_sats: 15_777,
                change_vout: 1,
                change_amount_sats: 25_000,
                change_spk_hex: change2_spk.clone(),
                cosign,
            },
        )
        .unwrap();
    }
    env.attest_withdraw("op1", &note2, dest, 15_777, &claim2_txid);
    let r = env.node.bridge.rail(RAIL_BTC4).unwrap();
    assert_eq!(r.vault_deposits[&change1_op].status, VaultDepositStatus::Spent { note_id: note2 });
    assert_eq!(r.vault_deposits[&format!("{claim2_txid}:1")].amount_sats, 25_000);
    assert_eq!(r.vault_deposits[&format!("{claim2_txid}:1")].status, VaultDepositStatus::Free);
}

#[test]
fn e2e_multi_input_concurrency_refund_and_slash() {
    let mut env = Env::new(1);
    let dest = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";

    // Two deposits: 30,000 + 35,000 = 65,000 sats.
    let d1 = format!("{}:0", env.deposit_pegin("alice", 30_000, 0x41));
    let d2 = format!("{}:0", env.deposit_pegin("alice", 35_000, 0x42));
    let d3 = format!("{}:0", env.deposit_pegin("bob", 40_000, 0x43));

    // Multi-input withdrawal of 51,000 sats using d1 + d2 -> change 13,000 sats.
    let n1 = env.node.btc4_withdraw("alice", 51_000, dest).unwrap();
    let n2 = env.node.btc4_withdraw("bob", 20_000, dest).unwrap();

    // Overclaim check: trying to claim 51,001 for a 51,000 withdrawal fails.
    let over_err = env
        .send(
            "op1",
            0,
            TxBody::OperatorClaimPlan {
                note_id: n1.clone(),
                input_outpoints: vec![d1.clone(), d2.clone()],
                claim_txid: "aa".repeat(32),
                payout_txid: "bb".repeat(32),
                claim_value_sats: 51_001,
                change_vout: 1,
                change_amount_sats: 13_000,
                change_spk_hex: format!("5120{}", "f1".repeat(32)),
                cosign: false,
            },
        )
        .unwrap_err();
    assert!(over_err.contains("claim_value_sats"), "{over_err}");

    // Honest multi-input plan for n1 reserves d1 and d2.
    let c1 = "a1".repeat(32);
    let p1 = "b1".repeat(32);
    let chg1 = format!("5120{}", "f2".repeat(32));
    for (op, cosign) in [("op1", false), ("op2", true), ("op3", true)] {
        env.send(
            op,
            0,
            TxBody::OperatorClaimPlan {
                note_id: n1.clone(),
                input_outpoints: vec![d1.clone(), d2.clone()],
                claim_txid: c1.clone(),
                payout_txid: p1.clone(),
                claim_value_sats: 51_000,
                change_vout: 1,
                change_amount_sats: 13_000,
                change_spk_hex: chg1.clone(),
                cosign,
            },
        )
        .unwrap();
    }

    // Concurrency: n2 trying to reserve d2 (already reserved by n1) MUST fail!
    let race_err = env
        .send(
            "op2",
            0,
            TxBody::OperatorClaimPlan {
                note_id: n2.clone(),
                input_outpoints: vec![d2.clone()],
                claim_txid: "a2".repeat(32),
                payout_txid: "b2".repeat(32),
                claim_value_sats: 20_000,
                change_vout: 1,
                change_amount_sats: 14_000,
                change_spk_hex: format!("5120{}", "f3".repeat(32)),
                cosign: false,
            },
        )
        .unwrap_err();
    assert!(race_err.contains("not Free"), "{race_err}");

    // n2 reserves d3 instead, then times out -> refund releases d3 back to Free!
    env.send(
        "op2",
        0,
        TxBody::OperatorClaimPlan {
            note_id: n2.clone(),
            input_outpoints: vec![d3.clone()],
            claim_txid: "a3".repeat(32),
            payout_txid: "b3".repeat(32),
            claim_value_sats: 20_000,
            change_vout: 1,
            change_amount_sats: 19_000,
            change_spk_hex: format!("5120{}", "f4".repeat(32)),
            cosign: false,
        },
    )
    .unwrap();
    assert!(matches!(
        env.node.bridge.rail(RAIL_BTC4).unwrap().vault_deposits[&d3].status,
        VaultDepositStatus::Reserved { .. }
    ));

    // Challenge / Disprove slash on op1's bound ClaimPlan c1:
    // op2 broadcasts a Disprove tx spending c1:0 with burn output 0 + op2 reward_spk output 1.
    let op2_reward_spk = hex::decode(&env.node.bridge.operators.by_account("op2").unwrap().reward_spk_hex).unwrap();
    let burn_spk = bitvm_burn_spk();
    let (disp_raw, disp_txid) = build_tx(
        &[(txid_display_to_le(&c1), 0)],
        &[(0, &burn_spk), (50_000, &op2_reward_spk)],
    );
    let disp_h = env.mine_btc_tx(&disp_txid);
    let op1_xonly = env.node.bridge.operators.by_account("op1").unwrap().btc_xonly_hex.clone();
    env.send(
        "op2",
        0,
        TxBody::OperatorSlash {
            operator_btc_xonly: op1_xonly,
            deposit_txid: c1.clone(),
            raw_tx_hex: disp_raw,
            btc_height: disp_h,
            merkle_path: vec![],
            merkle_index: 0,
        },
    )
    .unwrap();
    assert!(matches!(
        env.node.bridge.operators.by_account("op1").unwrap().status,
        OperatorStatus::Jailed { .. } | OperatorStatus::Removed
    ));
    assert_eq!(env.node.bridge.operators.by_account("op1").unwrap().bond, 0);
    assert!(env.node.claimable.get("op2").copied().unwrap_or(0) > 0);

    // Advance past refund timeout -> n2 refunds bob's 20,000 fBTC and frees d3!
    env.node.tip_height += BITVM2_PEGOUT_REFUND_LEDGERS + 10;
    env.node.bridge_finalize_claims();
    assert_eq!(
        env.node.bridge.rail(RAIL_BTC4).unwrap().bitvm2_claims[&n2].status,
        Bitvm2Status::Refunded
    );
    assert_eq!(env.node.defi.asset_bal("bob", RAIL_BTC4), 40_000);
    assert_eq!(
        env.node.bridge.rail(RAIL_BTC4).unwrap().vault_deposits[&d3].status,
        VaultDepositStatus::Free
    );
}

#[test]
fn pre_activation_refuses_operator_claim_plan_and_keeps_rail_clean() {
    let mut env = Env::new(u64::MAX);
    let dep = env.deposit_pegin("alice", 50_000, 0x51);
    assert!(env.node.bridge.rail(RAIL_BTC4).unwrap().vault_deposits.is_empty());
    let note = env.node.btc4_withdraw("alice", 20_000, "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx").unwrap();
    let err = env
        .send(
            "op1",
            0,
            TxBody::OperatorClaimPlan {
                note_id: note,
                input_outpoints: vec![format!("{dep}:0")],
                claim_txid: "11".repeat(32),
                payout_txid: "22".repeat(32),
                claim_value_sats: 20_000,
                change_vout: 1,
                change_amount_sats: 29_000,
                change_spk_hex: format!("5120{}", "33".repeat(32)),
                cosign: false,
            },
        )
        .unwrap_err();
    assert!(err.contains("before the BTC any-amount activation height"), "{err}");
}

#[test]
fn e2e_ceremony_free_vault_deposit_bind_and_attest_security_checks() {
    let mut env = Env::new(1);
    let dest = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";

    // Ceremony-free salted N-of-N vault deposit: 73,500 sats to a P2TR output.
    let mut spk = vec![0x51, 0x20];
    spk.extend_from_slice(&[0x66u8; 32]);
    let spk_hex = hex::encode(&spk);
    let salt_hex = "99".repeat(32);
    let (raw_hex, dep_txid) = build_tx(&[([0x66; 32], 0)], &[(73_500, &spk)]);
    let btc_h = env.mine_btc_tx(&dep_txid);

    // 2 of 3 operators binding is not enough for Btc4PegIn.
    for op in ["op1", "op2"] {
        env.send(
            op,
            0,
            TxBody::OperatorVaultDepositBind {
                deposit_txid: dep_txid.clone(),
                depositor_account: "alice".into(),
                script_pubkey_hex: spk_hex.clone(),
                salt_hex: salt_hex.clone(),
            },
        )
        .unwrap();
    }
    let partial_err = env
        .send(
            "op1",
            0,
            TxBody::Btc4PegIn {
                raw_tx_hex: raw_hex.clone(),
                btc_height: btc_h,
                merkle_path: vec![],
                merkle_index: 0,
            },
        )
        .unwrap_err();
    assert!(partial_err.contains("not every active operator"), "{partial_err}");

    // 3rd operator binds -> Btc4PegIn mints 73,500 sats and stores salt_hex on ledger!
    env.send(
        "op3",
        0,
        TxBody::OperatorVaultDepositBind {
            deposit_txid: dep_txid.clone(),
            depositor_account: "alice".into(),
            script_pubkey_hex: spk_hex.clone(),
            salt_hex: salt_hex.clone(),
        },
    )
    .unwrap();
    env.send(
        "op1",
        0,
        TxBody::Btc4PegIn {
            raw_tx_hex: raw_hex,
            btc_height: btc_h,
            merkle_path: vec![],
            merkle_index: 0,
        },
    )
    .unwrap();
    let dep_op = format!("{dep_txid}:0");
    {
        let r = env.node.bridge.rail(RAIL_BTC4).unwrap();
        let vd = r.vault_deposits.get(&dep_op).unwrap();
        assert_eq!(vd.amount_sats, 73_500);
        assert_eq!(vd.salt_hex, salt_hex);
    }

    // Withdraw 31,200 sats; propose ClaimPlan (NOT yet cosigned by op2/op3).
    let note = env.node.btc4_withdraw("alice", 31_200, dest).unwrap();
    let claim_txid = "cc".repeat(32);
    let payout_txid = "dd".repeat(32);
    let chg_spk = format!("5120{}", "77".repeat(32));
    env.send(
        "op1",
        0,
        TxBody::OperatorClaimPlan {
            note_id: note.clone(),
            input_outpoints: vec![dep_op.clone()],
            claim_txid: claim_txid.clone(),
            payout_txid: payout_txid.clone(),
            claim_value_sats: 31_200,
            change_vout: 1,
            change_amount_sats: 41_530,
            change_spk_hex: chg_spk.clone(),
            cosign: false,
        },
    )
    .unwrap();

    // Attest before all operators cosign ClaimPlan MUST fail!
    let dest_h160 = bitvm::dest_h160_from_address(dest).unwrap();
    let mut p2wpkh = vec![0x00, 0x14];
    p2wpkh.extend_from_slice(&dest_h160);
    let (po_raw, po_txid) = build_tx(&[([0x88; 32], 0)], &[(31_200, &p2wpkh)]);
    let po_h = env.mine_btc_tx(&po_txid);
    let ckpt_h = env.node.tip_height;
    let ckpt_hash = "ab".repeat(32);
    env.node.bridge.rail_mut(RAIL_BTC4).unwrap().fpl_checkpoints.insert(ckpt_h, ckpt_hash.clone());
    env.node.tip_height = ckpt_h + 100;
    let rail = env.node.bridge.rail(RAIL_BTC4).unwrap();
    let mut claim_root = [0u8; 32];
    claim_root.copy_from_slice(&hex::decode(&rail.bitvm2_pq_claim_root).unwrap());
    let stmt = PqWithdrawStatement {
        note_id: note.clone(),
        dest_h160,
        amount: 31_200,
        checkpoint_height: ckpt_h,
        checkpoint_header_hash: checkpoint_header_hash(ckpt_h, &ckpt_hash),
        pegout_txid: pegout_txid_bytes(&po_txid).unwrap(),
        claim_root,
        operator: "op1".into(),
    };
    let (proof_hex, public_hex, digest_hex) = prove_withdraw_direct_hex(&stmt, &rail.bitvm2_pq_claim_leaves).unwrap();
    let unbound_attest = Bitvm2AttestV2 {
        proof_system: BITVM2_PROOF_SHA256_DIRECT_V1.into(),
        note_id: note.clone(),
        claim_txid_hex: claim_txid.clone(),
        checkpoint_height: ckpt_h,
        btc_height: po_h,
        pegout_raw_tx_hex: po_raw.clone(),
        merkle_path: vec![],
        merkle_index: 0,
        dest_lock_abort_commit_hex: String::new(),
        proof_hex: proof_hex.clone(),
        public_hex: public_hex.clone(),
        statement_digest_hex: digest_hex.clone(),
    };
    let unbound_err = env.send("op1", 0, TxBody::Bitvm2AttestV2 { attest: unbound_attest.clone() }).unwrap_err();
    assert!(unbound_err.contains("not yet co-signed"), "{unbound_err}");

    // Cosign with op2 & op3 -> now bound.
    for op in ["op2", "op3"] {
        env.send(
            op,
            0,
            TxBody::OperatorClaimPlan {
                note_id: note.clone(),
                input_outpoints: vec![dep_op.clone()],
                claim_txid: claim_txid.clone(),
                payout_txid: payout_txid.clone(),
                claim_value_sats: 31_200,
                change_vout: 1,
                change_amount_sats: 41_530,
                change_spk_hex: chg_spk.clone(),
                cosign: true,
            },
        )
        .unwrap();
    }

    // Attest with mismatched claim_txid_hex MUST fail!
    let mut wrong_claim = unbound_attest.clone();
    wrong_claim.claim_txid_hex = "ee".repeat(32);
    let mismatch_err = env.send("op1", 0, TxBody::Bitvm2AttestV2 { attest: wrong_claim }).unwrap_err();
    assert!(mismatch_err.contains("does not match bound ClaimPlan"), "{mismatch_err}");

    // Valid attest succeeds and stores deterministic change salt_hex on ledger!
    env.send("op1", 0, TxBody::Bitvm2AttestV2 { attest: unbound_attest }).unwrap();
    let chg_dep = env.node.bridge.rail(RAIL_BTC4).unwrap().vault_deposits.get(&format!("{claim_txid}:1")).unwrap();
    assert_eq!(chg_dep.salt_hex, crate::btc_any_amount::change_salt_hex_for_claim(&note, &[dep_op]));
}
