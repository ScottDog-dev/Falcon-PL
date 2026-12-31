// Copyright (c) 2025-2026 Scott Thomas Reynolds. All rights reserved. See LICENSE.
//! Any-amount BTC4 bridge consensus state & rules (height-gated by
//! `params_v2::btc_any_amount_from_height`).
//!
//! Pre-activation: `RailState::vault_deposits`, `RailState::vault_deposit_binds`,
//! and `RailState::claim_plans` remain empty (and omitted from serialization),
//! so the state root is byte-identical to v2.11.32 until activation.

use crate::bitvm2_exit::Bitvm2Status;
use crate::bridge::RailState;
use crate::operator_registry::{bitvm_burn_spk, OperatorRegistry, OperatorStatus};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

/// Minimum withdrawal amount on BTC4 once any-amount is active (0.0001 BTC).
pub const BTC4_MIN_WITHDRAW_SATS: u64 = 10_000;

/// Minimum non-zero change deposit output size (0.0001 BTC).
pub const BTC4_MIN_CHANGE_SATS: u64 = 10_000;

/// Consensus upper bound on fee + anchor + sub-dust absorbed per Claim tx
/// (`base + per_input * inputs.len()`), preventing an operator from burning
/// vault BTC to miner fees.
pub const MAX_CLAIM_PLAN_FEE_BASE_SATS: u64 = 50_000;
pub const MAX_CLAIM_PLAN_FEE_PER_INPUT_SATS: u64 = 10_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VaultDepositKind {
    UserPegIn,
    ChangeOutput { parent_note_id: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VaultDepositStatus {
    Free,
    Reserved {
        note_id: String,
        operator: String,
        reserved_height: u64,
    },
    Spent {
        note_id: String,
    },
}

/// One N-of-N vault UTXO tracked on the BTC4 rail for any-amount coin selection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultDeposit {
    pub outpoint: String,
    pub amount_sats: u64,
    pub script_pubkey_hex: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub salt_hex: String,
    pub kind: VaultDepositKind,
    pub created_height: u64,
    pub status: VaultDepositStatus,
}

/// Operator attestation binding a salted N-of-N vault deposit txid to a
/// depositor account and salt before `Btc4PegIn` mints it (no legacy BitVM2
/// ceremony required).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultDepositBind {
    pub deposit_txid: String,
    pub depositor_account: String,
    pub script_pubkey_hex: String,
    pub salt_hex: String,
    pub bound_height: u64,
    pub signers: BTreeSet<String>,
}

/// Co-signed claim plan binding 1..k vault deposits to an open withdrawal claim
/// and (optionally) a fresh N-of-N change deposit output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimPlan {
    pub note_id: String,
    pub operator: String,
    pub operator_btc_xonly_hex: String,
    pub input_outpoints: Vec<String>,
    pub total_in_sats: u64,
    pub claim_txid: String,
    pub payout_txid: String,
    pub claim_value_sats: u64,
    pub change_vout: u32,
    pub change_amount_sats: u64,
    pub change_spk_hex: String,
    pub created_height: u64,
    pub cosigners: BTreeSet<String>,
    pub bound: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub completed: bool,
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn normalize_outpoint(s: &str) -> Result<String, String> {
    let t = s.trim().to_ascii_lowercase();
    let (txid, vout) = t
        .split_once(':')
        .ok_or_else(|| "claim plan: input outpoint must be txid:vout".to_string())?;
    if !is_hex64(txid) {
        return Err("claim plan: input outpoint txid must be 32-byte hex".into());
    }
    let _: u32 = vout
        .parse()
        .map_err(|_| "claim plan: input outpoint vout must be u32".to_string())?;
    Ok(t)
}

/// Deterministic salt matching `fd_pl_graph::any_amount::change_salt_for_claim`.
pub fn change_salt_hex_for_claim(note_id: &str, input_outpoints: &[String]) -> String {
    let mut pre = Vec::with_capacity(64 + note_id.len() + input_outpoints.len() * 68);
    pre.extend_from_slice(b"fpl-btc4-change-v1\0");
    pre.extend_from_slice(note_id.as_bytes());
    pre.push(0);
    for op in input_outpoints {
        pre.extend_from_slice(op.to_ascii_lowercase().as_bytes());
        pre.push(b',');
    }
    hex::encode(Sha256::digest(&pre))
}

/// Active operator submits `OperatorVaultDepositBind` vouching for a salted
/// N-of-N vault deposit txid. Once every active operator signs matching fields,
/// `Btc4PegIn` can mint it without a legacy BitVM2 ceremony.
pub fn apply_vault_deposit_bind(
    rail: &mut RailState,
    operators: &OperatorRegistry,
    sender: &str,
    deposit_txid: &str,
    depositor_account: &str,
    script_pubkey_hex: &str,
    salt_hex: &str,
    height: u64,
) -> Result<(), String> {
    let sender_rec = operators
        .by_account(sender)
        .ok_or_else(|| "vault deposit bind: sender is not a registered operator".to_string())?;
    if !matches!(sender_rec.status, OperatorStatus::Active) {
        return Err("vault deposit bind: sender operator is not active".into());
    }
    let txid = deposit_txid.trim().to_ascii_lowercase();
    let salt = salt_hex.trim().to_ascii_lowercase();
    let spk = script_pubkey_hex.trim().to_ascii_lowercase();
    let dep_acct = depositor_account.trim().to_string();
    if !is_hex64(&txid) {
        return Err("vault deposit bind: deposit_txid must be 32-byte hex".into());
    }
    if !is_hex64(&salt) {
        return Err("vault deposit bind: salt_hex must be 32-byte hex".into());
    }
    if spk.len() != 68 || !spk.starts_with("5120") || hex::decode(&spk).is_err() {
        return Err("vault deposit bind: script_pubkey_hex must be a 34-byte P2TR script (5120...)".into());
    }
    if dep_acct.is_empty() {
        return Err("vault deposit bind: depositor_account is required".into());
    }

    if let Some(existing) = rail.vault_deposit_binds.get_mut(&txid) {
        if existing.signers.contains(sender) {
            return Err("vault deposit bind: operator already bound this deposit".into());
        }
        if existing.depositor_account != dep_acct
            || existing.script_pubkey_hex != spk
            || existing.salt_hex != salt
        {
            return Err("vault deposit bind: fields disagree with existing operator binding".into());
        }
        existing.signers.insert(sender.to_string());
    } else {
        let mut signers = BTreeSet::new();
        signers.insert(sender.to_string());
        rail.vault_deposit_binds.insert(
            txid.clone(),
            VaultDepositBind {
                deposit_txid: txid,
                depositor_account: dep_acct,
                script_pubkey_hex: spk,
                salt_hex: salt,
                bound_height: height,
                signers,
            },
        );
    }
    Ok(())
}

/// Register a confirmed user peg-in output as a Free vault deposit.
pub fn register_pegin_vault_deposit(
    rail: &mut RailState,
    txid: &str,
    amount_sats: u64,
    spk_bytes: &[u8],
    salt_hex: &str,
    height: u64,
) {
    let outpoint = format!("{}:0", txid.trim().to_ascii_lowercase());
    rail.vault_deposits.entry(outpoint.clone()).or_insert(VaultDeposit {
        outpoint,
        amount_sats,
        script_pubkey_hex: hex::encode(spk_bytes),
        salt_hex: salt_hex.trim().to_ascii_lowercase(),
        kind: VaultDepositKind::UserPegIn,
        created_height: height,
        status: VaultDepositStatus::Free,
    });
}

#[allow(clippy::too_many_arguments)]
pub fn apply_claim_plan(
    rail: &mut RailState,
    operators: &OperatorRegistry,
    sender: &str,
    note_id: &str,
    input_outpoints: &[String],
    claim_txid: &str,
    payout_txid: &str,
    claim_value_sats: u64,
    change_vout: u32,
    change_amount_sats: u64,
    change_spk_hex: &str,
    cosign: bool,
    height: u64,
) -> Result<(), String> {
    let sender_rec = operators
        .by_account(sender)
        .ok_or_else(|| "claim plan: sender is not a registered operator".to_string())?;
    if !matches!(sender_rec.status, OperatorStatus::Active) {
        return Err("claim plan: sender operator is not active".into());
    }
    let active_accounts: BTreeSet<String> = operators
        .operators
        .values()
        .filter(|r| matches!(r.status, OperatorStatus::Active))
        .map(|r| r.account.clone())
        .collect();
    if active_accounts.is_empty() {
        return Err("claim plan: no active operators".into());
    }

    let note = note_id.trim().to_string();
    let claim = rail
        .bitvm2_claims
        .get(&note)
        .ok_or_else(|| "claim plan: unknown withdrawal note_id".to_string())?;
    if claim.status != Bitvm2Status::AwaitingPegout {
        return Err("claim plan: withdrawal claim is not AwaitingPegout".into());
    }
    let claim_amount = claim.amount;

    let c_txid = claim_txid.trim().to_ascii_lowercase();
    let p_txid = payout_txid.trim().to_ascii_lowercase();
    if !is_hex64(&c_txid) || !is_hex64(&p_txid) {
        return Err("claim plan: claim_txid and payout_txid must be 32-byte hex".into());
    }
    if c_txid == p_txid {
        return Err("claim plan: claim_txid and payout_txid must differ".into());
    }
    if claim_value_sats == 0 || claim_value_sats > claim_amount {
        return Err(format!(
            "claim plan: claim_value_sats {claim_value_sats} must be in 1..={claim_amount}"
        ));
    }
    if input_outpoints.is_empty() {
        return Err("claim plan: input_outpoints cannot be empty".into());
    }

    let mut norm_inputs = Vec::with_capacity(input_outpoints.len());
    let mut seen_in = BTreeSet::new();
    for raw in input_outpoints {
        let op = normalize_outpoint(raw)?;
        if !seen_in.insert(op.clone()) {
            return Err(format!("claim plan: duplicate input outpoint {op}"));
        }
        norm_inputs.push(op);
    }

    let chg_spk = change_spk_hex.trim().to_ascii_lowercase();
    if change_amount_sats > 0 {
        if change_amount_sats < BTC4_MIN_CHANGE_SATS {
            return Err(format!(
                "claim plan: change_amount_sats {change_amount_sats} below minimum {BTC4_MIN_CHANGE_SATS}"
            ));
        }
        if chg_spk.len() != 68 || !chg_spk.starts_with("5120") || hex::decode(&chg_spk).is_err() {
            return Err("claim plan: change_spk_hex must be a 34-byte P2TR script (5120...)".into());
        }
        if change_vout == 0 {
            return Err("claim plan: change_vout must be >= 1 (vout 0 is the claim output)".into());
        }
    } else if !chg_spk.is_empty() {
        return Err("claim plan: change_spk_hex must be empty when change_amount_sats is 0".into());
    }

    if !cosign {
        if rail.claim_plans.contains_key(&note) {
            return Err("claim plan: a plan already exists for this note_id".into());
        }
        if rail.claim_plans.values().any(|p| p.claim_txid == c_txid || p.payout_txid == p_txid) {
            return Err("claim plan: claim_txid or payout_txid already used by another plan".into());
        }
        if change_amount_sats > 0 {
            let spk_bytes = hex::decode(&chg_spk).map_err(|_| "claim plan: bad change_spk_hex")?;
            let key = crate::btc_pq::deposit_script_key(&spk_bytes)?;
            if rail.seen_deposit_addresses.contains(&key)
                || rail.claim_plans.values().any(|p| p.change_spk_hex == chg_spk)
            {
                return Err("claim plan: change_spk_hex violates single-use deposit address rule".into());
            }
        }

        let mut total_in = 0u64;
        for op in &norm_inputs {
            let dep = rail
                .vault_deposits
                .get(op)
                .ok_or_else(|| format!("claim plan: unknown vault deposit {op}"))?;
            if dep.status != VaultDepositStatus::Free {
                return Err(format!("claim plan: vault deposit {op} is not Free"));
            }
            total_in = total_in
                .checked_add(dep.amount_sats)
                .ok_or("claim plan: input sum overflow")?;
        }

        let used = claim_value_sats
            .checked_add(change_amount_sats)
            .ok_or("claim plan: output sum overflow")?;
        if used > total_in {
            return Err(format!(
                "claim plan: claim({claim_value_sats}) + change({change_amount_sats}) exceeds total inputs({total_in})"
            ));
        }
        let fee_sats = total_in - used;
        let max_fee = MAX_CLAIM_PLAN_FEE_BASE_SATS
            .saturating_add(MAX_CLAIM_PLAN_FEE_PER_INPUT_SATS.saturating_mul(norm_inputs.len() as u64));
        if fee_sats > max_fee {
            return Err(format!(
                "claim plan: fee+anchor {fee_sats} exceeds consensus cap {max_fee}"
            ));
        }

        for op in &norm_inputs {
            if let Some(dep) = rail.vault_deposits.get_mut(op) {
                dep.status = VaultDepositStatus::Reserved {
                    note_id: note.clone(),
                    operator: sender.to_string(),
                    reserved_height: height,
                };
            }
        }

        let mut cosigners = BTreeSet::new();
        cosigners.insert(sender.to_string());
        let bound = active_accounts.iter().all(|a| cosigners.contains(a));

        rail.claim_plans.insert(
            note.clone(),
            ClaimPlan {
                note_id: note,
                operator: sender.to_string(),
                operator_btc_xonly_hex: sender_rec.btc_xonly_hex.clone(),
                input_outpoints: norm_inputs,
                total_in_sats: total_in,
                claim_txid: c_txid,
                payout_txid: p_txid,
                claim_value_sats,
                change_vout,
                change_amount_sats,
                change_spk_hex: chg_spk,
                created_height: height,
                cosigners,
                bound,
                completed: false,
            },
        );
        Ok(())
    } else {
        let plan = rail
            .claim_plans
            .get_mut(&note)
            .ok_or_else(|| "claim plan cosign: no pending plan for this note_id".to_string())?;
        if plan.completed {
            return Err("claim plan cosign: plan is already completed".into());
        }
        if plan.cosigners.contains(sender) {
            return Err("claim plan cosign: operator already signed this plan".into());
        }
        if plan.input_outpoints != norm_inputs
            || plan.claim_txid != c_txid
            || plan.payout_txid != p_txid
            || plan.claim_value_sats != claim_value_sats
            || plan.change_vout != change_vout
            || plan.change_amount_sats != change_amount_sats
            || plan.change_spk_hex != chg_spk
        {
            return Err("claim plan cosign: fields do not match proposed plan".into());
        }
        plan.cosigners.insert(sender.to_string());
        plan.bound = active_accounts.iter().all(|a| plan.cosigners.contains(a));
        Ok(())
    }
}

/// Called when `Bitvm2AttestV2` succeeds for `note_id`: verifies the plan is
/// fully bound and matches `claim_txid_hex`, marks reserved inputs Spent, and
/// promotes any change output to a Free `VaultDeposit` with its deterministic
/// `salt_hex`.
/// Pre-mutation check before `apply_bitvm2_attest` so a failed check never
/// leaves `Bitvm2Claim` partially mutated.
pub fn check_claim_plan_before_attest(
    rail: &RailState,
    note_id: &str,
    claim_txid_hex: &str,
) -> Result<(), String> {
    let Some(plan) = rail.claim_plans.get(note_id) else {
        return Ok(());
    };
    if !plan.bound {
        return Err("claim plan attest: plan is not yet co-signed by all active operators".into());
    }
    if plan.completed {
        return Err("claim plan attest: plan already completed".into());
    }
    if !claim_txid_hex.trim().eq_ignore_ascii_case(&plan.claim_txid) {
        return Err("claim plan attest: attestation claim_txid_hex does not match bound ClaimPlan".into());
    }
    Ok(())
}

pub fn complete_claim_plan_on_attest(
    rail: &mut RailState,
    note_id: &str,
    claim_txid_hex: &str,
    height: u64,
) -> Result<(), String> {
    let Some(plan) = rail.claim_plans.get(note_id).cloned() else {
        return Ok(());
    };
    if !plan.bound {
        return Err("claim plan attest: plan is not yet co-signed by all active operators".into());
    }
    if plan.completed {
        return Err("claim plan attest: plan already completed".into());
    }
    if !claim_txid_hex.trim().eq_ignore_ascii_case(&plan.claim_txid) {
        return Err("claim plan attest: attestation claim_txid_hex does not match bound ClaimPlan".into());
    }
    for op in &plan.input_outpoints {
        if let Some(dep) = rail.vault_deposits.get_mut(op) {
            dep.status = VaultDepositStatus::Spent {
                note_id: note_id.to_string(),
            };
        }
    }
    if plan.change_amount_sats > 0 && !plan.change_spk_hex.is_empty() {
        let spk_bytes = hex::decode(&plan.change_spk_hex)
            .map_err(|_| "claim plan complete: bad change_spk_hex")?;
        let key = crate::btc_pq::deposit_script_key(&spk_bytes)?;
        rail.record_and_check_deposit_address(&key)?;
        let outpoint = format!("{}:{}", plan.claim_txid, plan.change_vout);
        let salt_hex = change_salt_hex_for_claim(note_id, &plan.input_outpoints);
        rail.vault_deposits.insert(
            outpoint.clone(),
            VaultDeposit {
                outpoint,
                amount_sats: plan.change_amount_sats,
                script_pubkey_hex: plan.change_spk_hex.clone(),
                salt_hex,
                kind: VaultDepositKind::ChangeOutput {
                    parent_note_id: note_id.to_string(),
                },
                created_height: height,
                status: VaultDepositStatus::Free,
            },
        );
    }
    if let Some(p) = rail.claim_plans.get_mut(note_id) {
        p.completed = true;
    }
    Ok(())
}

/// Called when a claim refunds after `BITVM2_PEGOUT_REFUND_LEDGERS`: releases
/// any reserved vault deposits back to Free and removes the cancelled plan.
pub fn release_claim_plan_on_refund(rail: &mut RailState, note_id: &str) {
    let Some(plan) = rail.claim_plans.remove(note_id) else {
        return;
    };
    for op in &plan.input_outpoints {
        if let Some(dep) = rail.vault_deposits.get_mut(op) {
            if matches!(&dep.status, VaultDepositStatus::Reserved { note_id: n, .. } if n == note_id) {
                dep.status = VaultDepositStatus::Free;
            }
        }
    }
}

/// Verify an SPV-included Disprove tx spending a bound `ClaimPlan`'s
/// `claim_txid:0` output (burn + challenger reward outputs).
pub fn classify_claim_plan_disprove(
    tx: &crate::btc_spv::ParsedTx,
    plan: &ClaimPlan,
) -> Result<(), String> {
    if !plan.bound {
        return Err("disprove evidence: claim plan is not fully bound".into());
    }
    if tx.outputs.len() < 2 {
        return Err("disprove evidence: needs burn + reward outputs".into());
    }
    if tx.outputs[0].1 != bitvm_burn_spk() {
        return Err("disprove evidence: output 0 is not the BitVM burn script".into());
    }
    let want = (plan.claim_txid.to_ascii_lowercase(), 0u32);
    if tx.inputs.len() == 1 && (tx.inputs[0].0.to_ascii_lowercase(), tx.inputs[0].1) == want {
        return Ok(());
    }
    Err("disprove evidence: input does not spend bound claim_txid:0".into())
}