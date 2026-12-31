// Copyright (c) 2025-2026 Scott Thomas Reynolds. All rights reserved. See LICENSE.
//! Any-amount BTC4 BitVM2 graph templates, coin selection, and on-demand N-of-N
//! signing.
//!
//! Enables any user to deposit any amount (>= `BTC4_MIN_WITHDRAW_SATS`) into a
//! single-use N-of-N Taproot output and any user to withdraw any different
//! amount:
//!
//! ```text
//!   [deposit_1, ..., deposit_k]  (1..k salted N-of-N Taproot inputs)
//!        │
//!        └─ Claim tx (signed on-demand by all N operators after verifying the
//!                     Falcon ledger claim)
//!             ├─ out[0]: Claim output (<= withdraw_amount)
//!             │    ├─ "payout":   <payout_csv> CSV DROP <n-of-n> -> Payout tx
//!             │    └─ "disprove": equivocation leaf              -> Disprove tx
//!             ├─ out[1]: Change deposit (optional, >= 10,000 sats)
//!             │          fresh single-use salted N-of-N Taproot output
//!             └─ out[last]: P2A anchor (240 sats)
//! ```

use crate::graph::{claim_output, nofn_witness, GraphParams};
use crate::{
    anchor_spk, control_block, nofn_script, script_path_sighash, secp, TapOutput, ANCHOR_SATS,
};
use bitcoin::hashes::{sha256, Hash};
use bitcoin::key::Keypair;
use bitcoin::secp256k1::{schnorr::Signature, SecretKey, XOnlyPublicKey};
use bitcoin::{
    absolute, opcodes::all as op, transaction, Amount, OutPoint, ScriptBuf, Sequence, Transaction,
    TxIn, TxOut, Witness,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Dust floor for any-amount withdrawals (0.0001 BTC).
pub const BTC4_MIN_WITHDRAW_SATS: u64 = 10_000;

/// Minimum change deposit output size (0.0001 BTC). Leftovers below this are
/// not turned into a dust change UTXO.
pub const BTC4_MIN_CHANGE_SATS: u64 = 10_000;

/// Maximum sub-dust remainder that may be absorbed into the Claim tx miner fee
/// when no exact or >= min_change selection is possible.
pub const MAX_DUST_ABSORB_SATS: u64 = 9_999;

/// Default Claim tx fee model: base + per-input sats (CPFP anchor carries any
/// fee-rate spike without re-signing).
pub fn default_claim_fee_sats(num_inputs: usize) -> u64 {
    350u64.saturating_add((num_inputs as u64).saturating_mul(180))
}

/// Unspendable salt commitment leaf: `<salt32> OP_DROP OP_RETURN`.
/// Paired with the N-of-N leaf inside a NUMS-internal-key Taproot output, this
/// guarantees every deposit and change output has a unique single-use address.
pub fn salt_leaf(salt: &[u8; 32]) -> ScriptBuf {
    bitcoin::script::Builder::new()
        .push_slice(salt)
        .push_opcode(op::OP_DROP)
        .push_opcode(op::OP_RETURN)
        .into_script()
}

/// Single-use salted N-of-N deposit output (NUMS internal key, no single-key
/// spend path).
pub fn salted_deposit_output(keys: &[XOnlyPublicKey], salt: &[u8; 32]) -> Result<TapOutput, String> {
    if keys.is_empty() {
        return Err("salted_deposit_output: empty operator key set".into());
    }
    TapOutput::build(vec![
        ("nofn".into(), nofn_script(keys)),
        ("salt".into(), salt_leaf(salt)),
    ])
}

/// Deterministic salt for a withdrawal's change deposit output so all N
/// operators independently derive the exact same change scriptPubKey.
pub fn change_salt_for_claim(note_id: &str, input_outpoints: &[String]) -> [u8; 32] {
    let mut pre = Vec::with_capacity(64 + note_id.len() + input_outpoints.len() * 68);
    pre.extend_from_slice(b"fpl-btc4-change-v1\0");
    pre.extend_from_slice(note_id.as_bytes());
    pre.push(0);
    for op in input_outpoints {
        pre.extend_from_slice(op.to_ascii_lowercase().as_bytes());
        pre.push(b',');
    }
    sha256::Hash::hash(&pre).to_byte_array()
}

/// A free N-of-N vault deposit available for coin selection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultUtxo {
    pub outpoint: OutPoint,
    pub amount_sats: u64,
    pub salt: [u8; 32],
}

/// Result of selecting one or more vault deposits for a withdrawal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoinSelection {
    pub inputs: Vec<VaultUtxo>,
    pub total_in_sats: u64,
    pub claim_value_sats: u64,
    pub change_sats: u64,
    pub fee_sats: u64,
}

/// Select 1..k vault deposits to fund a withdrawal of `withdraw_sats`.
///
/// Strategy (prefer fewest inputs, then least change, never creating dust):
/// 1. Single input whose exact value covers `withdraw_sats + fee(1) + ANCHOR_SATS`
///    with `change == 0`.
/// 2. Smallest single input with `change >= min_change_sats`.
/// 3. Multi-input greedy (largest-first to minimize input count, then prune/swap
///    for valid change >= min_change_sats or 0).
/// 4. Fallback: allow absorbing a sub-dust remainder (< min_change_sats) into
///    the Claim tx fee if no clean change split exists.
pub fn select_deposits<F>(
    utxos: &[VaultUtxo],
    withdraw_sats: u64,
    fee_for_inputs: F,
    min_change_sats: u64,
) -> Result<CoinSelection, String>
where
    F: Fn(usize) -> u64,
{
    if withdraw_sats < BTC4_MIN_WITHDRAW_SATS {
        return Err(format!(
            "withdrawal {} sats below minimum {} sats",
            withdraw_sats, BTC4_MIN_WITHDRAW_SATS
        ));
    }
    if utxos.is_empty() {
        return Err("no free vault deposits available".into());
    }

    // Conservation rule: Claim tx L1 fee + CPFP anchor are paid out of the
    // burned `withdraw_sats` slice (operator reimbursement = withdraw_sats -
    // fee - ANCHOR_SATS), NOT out of the vault change output, so that
    // `sum(vault_deposits) == total_fbtc_supply` holds to the exact satoshi
    // across every deposit, withdrawal, and change-output promotion.
    let fee1 = fee_for_inputs(1);
    let claim1 = withdraw_sats
        .checked_sub(fee1.saturating_add(ANCHOR_SATS))
        .filter(|&v| v > 1_000)
        .ok_or_else(|| {
            format!(
                "withdrawal {} sats too small to cover Claim fee {} + anchor {}",
                withdraw_sats, fee1, ANCHOR_SATS
            )
        })?;

    // 1. Exact single-input match (0 change).
    if let Some(u) = utxos.iter().find(|u| u.amount_sats == withdraw_sats) {
        return Ok(CoinSelection {
            inputs: vec![u.clone()],
            total_in_sats: u.amount_sats,
            claim_value_sats: claim1,
            change_sats: 0,
            fee_sats: fee1,
        });
    }

    // 2. Smallest single input leaving valid change >= min_change_sats.
    let mut best_single: Option<&VaultUtxo> = None;
    for u in utxos {
        if u.amount_sats >= withdraw_sats.saturating_add(min_change_sats) {
            if best_single.map_or(true, |b| u.amount_sats < b.amount_sats) {
                best_single = Some(u);
            }
        }
    }
    if let Some(u) = best_single {
        let change = u.amount_sats - withdraw_sats;
        return Ok(CoinSelection {
            inputs: vec![u.clone()],
            total_in_sats: u.amount_sats,
            claim_value_sats: claim1,
            change_sats: change,
            fee_sats: fee1,
        });
    }

    // 3. Multi-input: sort descending by value to minimize input count.
    let mut sorted: Vec<VaultUtxo> = utxos.to_vec();
    sorted.sort_by(|a, b| b.amount_sats.cmp(&a.amount_sats).then_with(|| a.outpoint.cmp(&b.outpoint)));

    let mut chosen: Vec<VaultUtxo> = Vec::new();
    let mut total = 0u64;
    let mut dust_fallback: Option<CoinSelection> = None;

    for u in &sorted {
        chosen.push(u.clone());
        total = total.saturating_add(u.amount_sats);
        let k = chosen.len();
        let fee_k = fee_for_inputs(k);
        let Some(claim_k) = withdraw_sats
            .checked_sub(fee_k.saturating_add(ANCHOR_SATS))
            .filter(|&v| v > 1_000)
        else {
            break;
        };
        if total < withdraw_sats {
            continue;
        }
        let leftover = total - withdraw_sats;
        if leftover == 0 || leftover >= min_change_sats {
            return Ok(CoinSelection {
                inputs: chosen,
                total_in_sats: total,
                claim_value_sats: claim_k,
                change_sats: leftover,
                fee_sats: fee_k,
            });
        }
        // Sub-dust leftover: record as fallback in case adding one more input
        // isn't possible, and keep trying to see if one more input yields valid change.
        if leftover <= MAX_DUST_ABSORB_SATS && dust_fallback.is_none() {
            dust_fallback = Some(CoinSelection {
                inputs: chosen.clone(),
                total_in_sats: total,
                claim_value_sats: claim_k,
                change_sats: 0,
                fee_sats: fee_k + leftover,
            });
        }
    }

    // Also check single-input dust absorb if multi-input didn't find a clean split.
    if let Some(u) = utxos.iter().find(|u| {
        u.amount_sats >= withdraw_sats && (u.amount_sats - withdraw_sats) <= MAX_DUST_ABSORB_SATS
    }) {
        let extra = u.amount_sats - withdraw_sats;
        return Ok(CoinSelection {
            inputs: vec![u.clone()],
            total_in_sats: u.amount_sats,
            claim_value_sats: claim1,
            change_sats: 0,
            fee_sats: fee1 + extra,
        });
    }

    if let Some(fb) = dust_fallback {
        return Ok(fb);
    }

    Err(format!(
        "insufficient vault deposit liquidity: need >= {} sats, total free {} sats",
        withdraw_sats, total
    ))
}

/// Complete unsigned any-amount graph for one Falcon withdrawal claim.
#[derive(Clone)]
pub struct AnyAmountGraph {
    pub note_id: String,
    pub withdraw_sats: u64,
    pub keys: Vec<XOnlyPublicKey>,
    pub payout_csv: u16,
    pub inputs: Vec<VaultUtxo>,
    pub input_outputs: Vec<TapOutput>,
    pub input_prevouts: Vec<TxOut>,
    pub claim_tap: TapOutput,
    pub change_tap: Option<TapOutput>,
    pub change_salt: Option<[u8; 32]>,
    pub change_vout: Option<u32>,
    pub change_sats: u64,
    pub claim_value_sats: u64,
    pub fee_sats: u64,
    pub claim_tx: Transaction,
    pub payout_tx: Transaction,
}

/// Build the unsigned multi-input Claim + Change + CSV Payout graph for a
/// withdrawal claim. Enforces `claim_value_sats <= withdraw_sats`.
pub fn build_any_amount_graph(
    p: &GraphParams,
    note_id: &str,
    withdraw_sats: u64,
    selection: &CoinSelection,
    operator_spk: ScriptBuf,
) -> Result<AnyAmountGraph, String> {
    if p.keys.is_empty() {
        return Err("empty operator key set".into());
    }
    if selection.inputs.is_empty() {
        return Err("empty input selection".into());
    }
    if selection.claim_value_sats == 0 || selection.claim_value_sats > withdraw_sats {
        return Err(format!(
            "claim_value_sats {} must be in 1..={}",
            selection.claim_value_sats, withdraw_sats
        ));
    }
    if selection.change_sats > 0 && selection.change_sats < BTC4_MIN_CHANGE_SATS {
        return Err(format!(
            "change_sats {} below minimum change {}",
            selection.change_sats, BTC4_MIN_CHANGE_SATS
        ));
    }
    let total_in: u64 = selection
        .inputs
        .iter()
        .try_fold(0u64, |acc, u| acc.checked_add(u.amount_sats))
        .ok_or("input sum overflow")?;
    if total_in != selection.total_in_sats {
        return Err("selection total_in_sats mismatch".into());
    }
    let total_out = selection
        .claim_value_sats
        .checked_add(selection.change_sats)
        .and_then(|v| v.checked_add(ANCHOR_SATS))
        .and_then(|v| v.checked_add(selection.fee_sats))
        .ok_or("output sum overflow")?;
    if total_out != total_in {
        return Err(format!(
            "value conservation mismatch: in={} != claim({}) + change({}) + anchor({}) + fee({})",
            total_in, selection.claim_value_sats, selection.change_sats, ANCHOR_SATS, selection.fee_sats
        ));
    }

    let claim_tap = claim_output(p)?;

    let mut input_outputs = Vec::with_capacity(selection.inputs.len());
    let mut input_prevouts = Vec::with_capacity(selection.inputs.len());
    let mut tx_ins = Vec::with_capacity(selection.inputs.len());
    let mut op_strings = Vec::with_capacity(selection.inputs.len());

    for u in &selection.inputs {
        let tap = salted_deposit_output(&p.keys, &u.salt)?;
        input_prevouts.push(TxOut {
            value: Amount::from_sat(u.amount_sats),
            script_pubkey: tap.spk(),
        });
        input_outputs.push(tap);
        tx_ins.push(TxIn {
            previous_output: u.outpoint,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        });
        op_strings.push(format!("{}:{}", u.outpoint.txid, u.outpoint.vout));
    }

    let mut tx_outs = vec![TxOut {
        value: Amount::from_sat(selection.claim_value_sats),
        script_pubkey: claim_tap.spk(),
    }];

    let (change_tap, change_salt, change_vout) = if selection.change_sats > 0 {
        let salt = change_salt_for_claim(note_id, &op_strings);
        let ctap = salted_deposit_output(&p.keys, &salt)?;
        tx_outs.push(TxOut {
            value: Amount::from_sat(selection.change_sats),
            script_pubkey: ctap.spk(),
        });
        (Some(ctap), Some(salt), Some(1u32))
    } else {
        (None, None, None)
    };

    tx_outs.push(TxOut {
        value: Amount::from_sat(ANCHOR_SATS),
        script_pubkey: anchor_spk(),
    });

    let claim_tx = Transaction {
        version: if p.truc {
            transaction::Version(3)
        } else {
            transaction::Version::TWO
        },
        lock_time: absolute::LockTime::ZERO,
        input: tx_ins,
        output: tx_outs,
    };

    let payout_val = selection
        .claim_value_sats
        .checked_sub(p.fee_sats.saturating_add(ANCHOR_SATS))
        .ok_or("claim_value_sats too small for payout fee + anchor")?;
    let payout_tx = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: claim_tx.compute_txid(),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::from_height(p.payout_csv),
            witness: Witness::new(),
        }],
        output: vec![
            TxOut {
                value: Amount::from_sat(payout_val),
                script_pubkey: operator_spk,
            },
            TxOut {
                value: Amount::from_sat(ANCHOR_SATS),
                script_pubkey: anchor_spk(),
            },
        ],
    };

    Ok(AnyAmountGraph {
        note_id: note_id.to_string(),
        withdraw_sats,
        keys: p.keys.clone(),
        payout_csv: p.payout_csv,
        inputs: selection.inputs.clone(),
        input_outputs,
        input_prevouts,
        claim_tap,
        change_tap,
        change_salt,
        change_vout,
        change_sats: selection.change_sats,
        claim_value_sats: selection.claim_value_sats,
        fee_sats: selection.fee_sats,
        claim_tx,
        payout_tx,
    })
}

/// One operator's BIP-340 Schnorr signature contribution for an any-amount graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorSignResponse {
    pub signer_xonly_hex: String,
    pub claim_input_sigs_hex: Vec<String>,
    pub payout_sig_hex: String,
}

/// Produce one operator's Schnorr signatures over every Claim input and the
/// CSV Payout input.
pub fn sign_any_amount_graph(
    graph: &AnyAmountGraph,
    sk: &SecretKey,
) -> Result<OperatorSignResponse, String> {
    let s = secp();
    let kp = Keypair::from_secret_key(&s, sk);
    let (xonly, _) = kp.x_only_public_key();
    if !graph.keys.contains(&xonly) {
        return Err("signer key is not in graph operator key set".into());
    }

    let mut claim_sigs = Vec::with_capacity(graph.inputs.len());
    for (idx, tap) in graph.input_outputs.iter().enumerate() {
        let leaf = tap.leaf("nofn").ok_or("missing nofn leaf")?;
        let msg = script_path_sighash(&graph.claim_tx, idx, &graph.input_prevouts, leaf)?;
        let sig = s.sign_schnorr_no_aux_rand(&msg, &kp);
        claim_sigs.push(hex::encode(sig.serialize()));
    }

    let payout_leaf = graph.claim_tap.leaf("payout").ok_or("missing payout leaf")?;
    let claim_out0 = vec![graph.claim_tx.output[0].clone()];
    let pmsg = script_path_sighash(&graph.payout_tx, 0, &claim_out0, payout_leaf)?;
    let psig = s.sign_schnorr_no_aux_rand(&pmsg, &kp);

    Ok(OperatorSignResponse {
        signer_xonly_hex: hex::encode(xonly.serialize()),
        claim_input_sigs_hex: claim_sigs,
        payout_sig_hex: hex::encode(psig.serialize()),
    })
}

/// Independently verify one peer operator's signatures against the exact
/// Claim and Payout sighashes.
pub fn verify_peer_signature(
    graph: &AnyAmountGraph,
    resp: &OperatorSignResponse,
) -> Result<XOnlyPublicKey, String> {
    let s = secp();
    let xbytes = hex::decode(&resp.signer_xonly_hex).map_err(|_| "bad signer_xonly_hex")?;
    let xonly = XOnlyPublicKey::from_slice(&xbytes).map_err(|_| "invalid xonly pubkey")?;
    if !graph.keys.contains(&xonly) {
        return Err("signer not in operator key set".into());
    }
    if resp.claim_input_sigs_hex.len() != graph.inputs.len() {
        return Err("claim signature count mismatch".into());
    }

    for (idx, (tap, sig_hex)) in graph
        .input_outputs
        .iter()
        .zip(resp.claim_input_sigs_hex.iter())
        .enumerate()
    {
        let sb = hex::decode(sig_hex).map_err(|_| "bad claim sig hex")?;
        let sig = Signature::from_slice(&sb).map_err(|_| "bad claim schnorr sig")?;
        let leaf = tap.leaf("nofn").ok_or("missing nofn leaf")?;
        let msg = script_path_sighash(&graph.claim_tx, idx, &graph.input_prevouts, leaf)?;
        s.verify_schnorr(&sig, &msg, &xonly)
            .map_err(|_| format!("invalid claim signature for input {idx}"))?;
    }

    let psb = hex::decode(&resp.payout_sig_hex).map_err(|_| "bad payout sig hex")?;
    let psig = Signature::from_slice(&psb).map_err(|_| "bad payout schnorr sig")?;
    let payout_leaf = graph.claim_tap.leaf("payout").ok_or("missing payout leaf")?;
    let claim_out0 = vec![graph.claim_tx.output[0].clone()];
    let pmsg = script_path_sighash(&graph.payout_tx, 0, &claim_out0, payout_leaf)?;
    s.verify_schnorr(&psig, &pmsg, &xonly)
        .map_err(|_| "invalid payout signature".to_string())?;

    Ok(xonly)
}

/// Verify all N operator signatures and attach complete Taproot script-path
/// witnesses to `claim_tx` and `payout_tx`.
pub fn assemble_signed_graph(
    graph: &AnyAmountGraph,
    responses: &[OperatorSignResponse],
) -> Result<(Transaction, Transaction), String> {
    let mut by_key: BTreeMap<[u8; 32], &OperatorSignResponse> = BTreeMap::new();
    for r in responses {
        let xonly = verify_peer_signature(graph, r)?;
        if by_key.insert(xonly.serialize(), r).is_some() {
            return Err("duplicate signer in responses".into());
        }
    }
    if by_key.len() != graph.keys.len() {
        return Err(format!(
            "incomplete N-of-N signatures: got {}, need {}",
            by_key.len(),
            graph.keys.len()
        ));
    }

    let mut claim_tx = graph.claim_tx.clone();
    for (idx, tap) in graph.input_outputs.iter().enumerate() {
        let leaf = tap.leaf("nofn").ok_or("missing nofn leaf")?;
        let cb = control_block(&tap.info, leaf)?;
        let mut sigs: Vec<[u8; 64]> = Vec::with_capacity(graph.keys.len());
        for k in &graph.keys {
            let r = by_key.get(&k.serialize()).ok_or("missing operator sig")?;
            let raw = hex::decode(&r.claim_input_sigs_hex[idx]).map_err(|_| "bad sig hex")?;
            let arr: [u8; 64] = raw.try_into().map_err(|_| "sig len != 64")?;
            sigs.push(arr);
        }
        claim_tx.input[idx].witness = nofn_witness(&sigs, leaf, cb);
    }

    let mut payout_tx = graph.payout_tx.clone();
    let payout_leaf = graph.claim_tap.leaf("payout").ok_or("missing payout leaf")?;
    let payout_cb = control_block(&graph.claim_tap.info, payout_leaf)?;
    let mut psigs: Vec<[u8; 64]> = Vec::with_capacity(graph.keys.len());
    for k in &graph.keys {
        let r = by_key.get(&k.serialize()).ok_or("missing operator sig")?;
        let raw = hex::decode(&r.payout_sig_hex).map_err(|_| "bad payout sig hex")?;
        let arr: [u8; 64] = raw.try_into().map_err(|_| "payout sig len != 64")?;
        psigs.push(arr);
    }
    payout_tx.input[0].witness = nofn_witness(&psigs, payout_leaf, payout_cb);

    Ok((claim_tx, payout_tx))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::disprove_tx;
    use bitcoin::hashes::Hash;
    use bitcoin::Txid;

    fn test_keys() -> (Vec<SecretKey>, Vec<XOnlyPublicKey>) {
        let s = secp();
        let sks: Vec<SecretKey> = [1u8, 2, 3]
            .iter()
            .map(|b| SecretKey::from_slice(&[*b; 32]).unwrap())
            .collect();
        let pks = sks
            .iter()
            .map(|sk| Keypair::from_secret_key(&s, sk).x_only_public_key().0)
            .collect();
        (sks, pks)
    }

    fn utxo(id: u8, sats: u64) -> VaultUtxo {
        VaultUtxo {
            outpoint: OutPoint {
                txid: Txid::from_byte_array([id; 32]),
                vout: 0,
            },
            amount_sats: sats,
            salt: [id; 32],
        }
    }

    fn graph_params(pks: Vec<XOnlyPublicKey>) -> GraphParams {
        let s0 = [0x11u8; 32];
        let s1 = [0x22u8; 32];
        GraphParams {
            keys: pks,
            payout_csv: 144,
            equiv_pk0: sha256::Hash::hash(&s0).to_byte_array(),
            equiv_pk1: sha256::Hash::hash(&s1).to_byte_array(),
            fee_sats: 300,
            truc: false,
        }
    }

    #[test]
    fn salted_deposit_addresses_are_unique_per_salt() {
        let (_, pks) = test_keys();
        let d1 = salted_deposit_output(&pks, &[1u8; 32]).unwrap();
        let d2 = salted_deposit_output(&pks, &[2u8; 32]).unwrap();
        assert_ne!(d1.spk(), d2.spk());
    }

    #[test]
    fn coin_selection_single_input_with_change() {
        // Deposit 42,000 sats, withdraw 25,000 sats -> 1 input + change >= 10,000.
        let utxos = vec![utxo(1, 42_000), utxo(2, 100_000)];
        let sel = select_deposits(&utxos, 25_000, default_claim_fee_sats, BTC4_MIN_CHANGE_SATS).unwrap();
        assert_eq!(sel.inputs.len(), 1);
        assert_eq!(sel.inputs[0].amount_sats, 42_000);
        assert_eq!(sel.claim_value_sats, 25_000 - default_claim_fee_sats(1) - ANCHOR_SATS);
        assert_eq!(sel.change_sats, 42_000 - 25_000);
        assert!(sel.change_sats >= BTC4_MIN_CHANGE_SATS);
    }

    #[test]
    fn coin_selection_multi_input_with_change() {
        // Deposits 30,000 + 35,000 = 65,000; withdraw 51,000 -> combines both + change.
        let utxos = vec![utxo(1, 30_000), utxo(2, 35_000)];
        let sel = select_deposits(&utxos, 51_000, default_claim_fee_sats, BTC4_MIN_CHANGE_SATS).unwrap();
        assert_eq!(sel.inputs.len(), 2);
        assert_eq!(sel.total_in_sats, 65_000);
        assert_eq!(sel.claim_value_sats, 51_000 - default_claim_fee_sats(2) - ANCHOR_SATS);
        assert_eq!(sel.change_sats, 65_000 - 51_000);
        assert!(sel.change_sats >= BTC4_MIN_CHANGE_SATS);
    }

    #[test]
    fn coin_selection_rejects_below_minimum() {
        let utxos = vec![utxo(1, 50_000)];
        assert!(select_deposits(&utxos, 9_999, default_claim_fee_sats, BTC4_MIN_CHANGE_SATS).is_err());
    }

    #[test]
    fn full_3_of_3_sign_verify_and_reuse_change_deposit() {
        let (sks, pks) = test_keys();
        let params = graph_params(pks.clone());
        let op_spk = salted_deposit_output(&pks, &[99u8; 32]).unwrap().spk();

        // Step 1: odd deposit 73,500 sats, odd withdraw 31,200 sats.
        let dep1 = utxo(1, 73_500);
        let sel1 = select_deposits(&[dep1], 31_200, default_claim_fee_sats, BTC4_MIN_CHANGE_SATS).unwrap();
        let g1 = build_any_amount_graph(&params, "note-1", 31_200, &sel1, op_spk.clone()).unwrap();
        assert!(g1.change_sats >= BTC4_MIN_CHANGE_SATS);
        assert_eq!(g1.change_vout, Some(1));

        // All 3 operators sign.
        let resps1: Vec<_> = sks.iter().map(|sk| sign_any_amount_graph(&g1, sk).unwrap()).collect();
        let (signed_claim1, signed_payout1) = assemble_signed_graph(&g1, &resps1).unwrap();
        assert_eq!(signed_claim1.input[0].witness.len(), 3 + 2); // 3 sigs + script + control block
        assert_eq!(signed_payout1.input[0].witness.len(), 3 + 2);

        // Missing 3rd operator must fail assembly.
        assert!(assemble_signed_graph(&g1, &resps1[..2]).is_err());

        // Tampered signature must fail verification.
        let mut bad = resps1[0].clone();
        bad.payout_sig_hex = "00".repeat(64);
        assert!(verify_peer_signature(&g1, &bad).is_err());

        // Disprove tx can be built against claim1:0.
        let disp = disprove_tx(&params, &signed_claim1, op_spk.clone(), &[0x11u8; 32], &[0x22u8; 32]).unwrap();
        assert_eq!(disp.input[0].previous_output.txid, signed_claim1.compute_txid());
        assert_eq!(disp.input[0].previous_output.vout, 0);

        // Step 2: Subsequent withdrawal served directly from the change deposit!
        let change_utxo = VaultUtxo {
            outpoint: OutPoint {
                txid: signed_claim1.compute_txid(),
                vout: g1.change_vout.unwrap(),
            },
            amount_sats: g1.change_sats,
            salt: g1.change_salt.unwrap(),
        };
        let sel2 = select_deposits(&[change_utxo], 15_777, default_claim_fee_sats, BTC4_MIN_CHANGE_SATS).unwrap();
        let g2 = build_any_amount_graph(&params, "note-2", 15_777, &sel2, op_spk).unwrap();
        let resps2: Vec<_> = sks.iter().map(|sk| sign_any_amount_graph(&g2, sk).unwrap()).collect();
        let (signed_claim2, signed_payout2) = assemble_signed_graph(&g2, &resps2).unwrap();
        assert_eq!(signed_claim2.input[0].previous_output.txid, signed_claim1.compute_txid());
        assert_eq!(signed_claim2.input[0].previous_output.vout, 1);
        assert_eq!(signed_payout2.input[0].previous_output.txid, signed_claim2.compute_txid());
    }

    #[test]
    fn rejects_overclaim_above_withdraw_amount() {
        let (_, pks) = test_keys();
        let params = graph_params(pks.clone());
        let op_spk = salted_deposit_output(&pks, &[99u8; 32]).unwrap().spk();
        let dep1 = utxo(1, 50_000);
        let mut sel = select_deposits(&[dep1], 20_000, default_claim_fee_sats, BTC4_MIN_CHANGE_SATS).unwrap();
        sel.claim_value_sats = 20_001; // operator tries to take 1 sat more than user withdrew!
        assert!(build_any_amount_graph(&params, "note-cheat", 20_000, &sel, op_spk).is_err());
    }
}
