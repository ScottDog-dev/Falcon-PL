// Copyright (c) 2025-2026 Scott Thomas Reynolds. All rights reserved. See LICENSE.
//! Any-amount BTC4 bridge consensus state & rules (height-gated by
//! `params_v2::btc_any_amount_from_height`).
//!
//! Pre-activation: `RailState::vault_deposits` and `RailState::claim_plans`
//! remain empty (and omitted from serialization), so the state root is
//! byte-identical to v2.11.32 until the activation height is reached.

use crate::bitvm2_exit::Bitvm2Status;
use crate::bridge::RailState;
use crate::operator_registry::{bitvm_burn_spk, OperatorRegistry, OperatorStatus};
use serde::{Deserialize, Serialize};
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
    pub kind: VaultDepositKind,
    pub created_height: u64,
    pub status: VaultDepositStatus,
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

/// Register a confirmed user peg-in output as a Free vault deposit.
pub fn register_pegin_vault_deposit(
    rail: &mut RailState,
    txid: &str,
    amount_sats: u64,
    spk_bytes: &[u8],
    height: u64,
) {
    let outpoint = format!("{}:0", txid.trim().to_ascii_lowercase());
    rail.vault_deposits.entry(outpoint.clone()).or_insert(VaultDeposit {
        outpoint,
        amount_sats,
        script_pubkey_hex: hex::encode(spk_bytes),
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
        if chg_spk.is_empty() || chg_spk.len() % 2 != 0 || hex::decode(&chg_spk).is_err() {
            return Err("claim plan: invalid change_spk_hex".into());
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
        // Single-use custody hygiene check for change output scriptPubKey.
        if change_amount_sats > 0 {
            let spk_bytes = hex::decode(&chg_spk).map_err(|_| "claim plan: bad change_spk_hex")?;
            let key = crate::btc_pq::deposit_script_key(&spk_bytes)?;
            if rail.seen_deposit_addresses.contains(&key)
                || rail.claim_plans.values().any(|p| p.change_spk_hex == chg_spk)
            {
                return Err("claim plan: change_spk_hex violates single-use deposit address rule".into());
            }
        }

        // Verify all inputs exist and are Free, and sum their values.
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

        // Atomically reserve all input deposits for this note_id.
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
            },
        );
        Ok(())
    } else {
        let plan = rail
            .claim_plans
            .get_mut(&note)
            .ok_or_else(|| "claim plan cosign: no pending plan for this note_id".to_string())?;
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

/// Called when `Bitvm2AttestV2` succeeds for `note_id`: marks reserved inputs
/// Spent and promotes any bound change output to a Free `VaultDeposit`.
pub fn complete_claim_plan_on_attest(
    rail: &mut RailState,
    note_id: &str,
    height: u64,
) -> Result<(), String> {
    let Some(plan) = rail.claim_plans.get(note_id).cloned() else {
        return Ok(());
    };
    for op in &plan.input_outpoints {
        if let Some(dep) = rail.vault_deposits.get_mut(op) {
            dep.status = VaultDepositStatus::Spent {
                note_id: note_id.to_string(),
            };
        }
    }
    if plan.bound && plan.change_amount_sats > 0 && !plan.change_spk_hex.is_empty() {
        let spk_bytes = hex::decode(&plan.change_spk_hex)
            .map_err(|_| "claim plan complete: bad change_spk_hex")?;
        let key = crate::btc_pq::deposit_script_key(&spk_bytes)?;
        rail.record_and_check_deposit_address(&key)?;
        let outpoint = format!("{}:{}", plan.claim_txid, plan.change_vout);
        rail.vault_deposits.insert(
            outpoint.clone(),
            VaultDeposit {
                outpoint,
                amount_sats: plan.change_amount_sats,
                script_pubkey_hex: plan.change_spk_hex.clone(),
                kind: VaultDepositKind::ChangeOutput {
                    parent_note_id: note_id.to_string(),
                },
                created_height: height,
                status: VaultDepositStatus::Free,
            },
        );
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
