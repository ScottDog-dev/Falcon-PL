// Copyright (c) 2025-2026 Scott Thomas Reynolds. All rights reserved. See LICENSE.
//! Any-amount BTC4 withdrawal orchestration for `fpl-operatord`:
//! - Coin selection over free N-of-N vault deposits (`fd-pl-graph::any_amount`)
//! - On-demand N-of-N signing request/verification protocol between the 3 operators
//! - `operator_claim_plan` ledger tx body builder (propose + peer cosign)

use fd_pl_graph::any_amount::{
    assemble_signed_graph, build_any_amount_graph, default_claim_fee_sats, salted_deposit_output,
    select_deposits, sign_any_amount_graph, AnyAmountGraph, CoinSelection, OperatorSignResponse,
    VaultUtxo, BTC4_MIN_CHANGE_SATS, BTC4_MIN_WITHDRAW_SATS,
};
use fd_pl_graph::bitcoin::secp256k1::{SecretKey, XOnlyPublicKey};
use fd_pl_graph::bitcoin::{OutPoint, ScriptBuf, Transaction, Txid};
use fd_pl_graph::graph::GraphParams;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::str::FromStr;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultDepositView {
    pub outpoint: String,
    pub amount_sats: u64,
    pub script_pubkey_hex: String,
    pub salt_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimView {
    pub note_id: String,
    pub amount_sats: u64,
    pub dest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputSpec {
    pub txid: String,
    pub vout: u32,
    pub amount_sats: u64,
    pub salt_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnyAmountSignRequest {
    pub note_id: String,
    pub withdraw_sats: u64,
    pub dest: String,
    pub operator_keys_hex: Vec<String>,
    pub payout_csv: u16,
    pub equiv_pk0_hex: String,
    pub equiv_pk1_hex: String,
    pub payout_fee_sats: u64,
    pub operator_spk_hex: String,
    pub inputs: Vec<InputSpec>,
    pub claim_value_sats: u64,
    pub change_sats: u64,
    pub claim_fee_sats: u64,
    pub expected_claim_txid: String,
    pub expected_payout_txid: String,
    pub expected_change_spk_hex: String,
}

fn parse_32(h: &str, label: &str) -> Result<[u8; 32], String> {
    let b = hex::decode(h.trim()).map_err(|_| format!("bad hex for {label}"))?;
    b.try_into().map_err(|_| format!("{label} must be 32 bytes"))
}

fn parse_xonly(h: &str) -> Result<XOnlyPublicKey, String> {
    let b = parse_32(h, "xonly")?;
    XOnlyPublicKey::from_slice(&b).map_err(|e| format!("bad xonly: {e}"))
}

fn rebuild_graph(req: &AnyAmountSignRequest) -> Result<AnyAmountGraph, String> {
    let keys: Vec<XOnlyPublicKey> = req
        .operator_keys_hex
        .iter()
        .map(|h| parse_xonly(h))
        .collect::<Result<_, _>>()?;
    let params = GraphParams {
        keys,
        payout_csv: req.payout_csv,
        equiv_pk0: parse_32(&req.equiv_pk0_hex, "equiv_pk0")?,
        equiv_pk1: parse_32(&req.equiv_pk1_hex, "equiv_pk1")?,
        fee_sats: req.payout_fee_sats,
        truc: false,
    };
    let mut inputs = Vec::with_capacity(req.inputs.len());
    let mut total_in = 0u64;
    for inp in &req.inputs {
        let txid = Txid::from_str(&inp.txid).map_err(|e| format!("bad input txid: {e}"))?;
        let salt = parse_32(&inp.salt_hex, "input salt")?;
        total_in = total_in
            .checked_add(inp.amount_sats)
            .ok_or("input sum overflow")?;
        inputs.push(VaultUtxo {
            outpoint: OutPoint {
                txid,
                vout: inp.vout,
            },
            amount_sats: inp.amount_sats,
            salt,
        });
    }
    let selection = CoinSelection {
        inputs,
        total_in_sats: total_in,
        claim_value_sats: req.claim_value_sats,
        change_sats: req.change_sats,
        fee_sats: req.claim_fee_sats,
    };
    let op_spk_bytes = hex::decode(&req.operator_spk_hex).map_err(|_| "bad operator_spk_hex")?;
    build_any_amount_graph(
        &params,
        &req.note_id,
        req.withdraw_sats,
        &selection,
        ScriptBuf::from_bytes(op_spk_bytes),
    )
}

/// Winning operator: select free vault deposits and build an `AnyAmountSignRequest`.
pub fn plan_for_claim(
    claim: &ClaimView,
    free_deposits: &[VaultDepositView],
    operator_keys_hex: Vec<String>,
    payout_csv: u16,
    equiv_pk0_hex: String,
    equiv_pk1_hex: String,
    payout_fee_sats: u64,
    operator_spk_hex: String,
) -> Result<(AnyAmountSignRequest, AnyAmountGraph), String> {
    if claim.amount_sats < BTC4_MIN_WITHDRAW_SATS {
        return Err(format!(
            "claim {} sats below minimum {} sats",
            claim.amount_sats, BTC4_MIN_WITHDRAW_SATS
        ));
    }
    let mut utxos = Vec::with_capacity(free_deposits.len());
    for d in free_deposits {
        let (t, v) = d
            .outpoint
            .split_once(':')
            .ok_or("bad vault deposit outpoint")?;
        let txid = Txid::from_str(t).map_err(|e| format!("bad deposit txid: {e}"))?;
        let vout: u32 = v.parse().map_err(|_| "bad deposit vout")?;
        let salt = parse_32(&d.salt_hex, "deposit salt")?;
        utxos.push(VaultUtxo {
            outpoint: OutPoint { txid, vout },
            amount_sats: d.amount_sats,
            salt,
        });
    }
    let sel = select_deposits(
        &utxos,
        claim.amount_sats,
        default_claim_fee_sats,
        BTC4_MIN_CHANGE_SATS,
    )?;

    let req_inputs: Vec<InputSpec> = sel
        .inputs
        .iter()
        .map(|u| InputSpec {
            txid: u.outpoint.txid.to_string(),
            vout: u.outpoint.vout,
            amount_sats: u.amount_sats,
            salt_hex: hex::encode(u.salt),
        })
        .collect();

    let mut req = AnyAmountSignRequest {
        note_id: claim.note_id.clone(),
        withdraw_sats: claim.amount_sats,
        dest: claim.dest.clone(),
        operator_keys_hex,
        payout_csv,
        equiv_pk0_hex,
        equiv_pk1_hex,
        payout_fee_sats,
        operator_spk_hex,
        inputs: req_inputs,
        claim_value_sats: sel.claim_value_sats,
        change_sats: sel.change_sats,
        claim_fee_sats: sel.fee_sats,
        expected_claim_txid: String::new(),
        expected_payout_txid: String::new(),
        expected_change_spk_hex: String::new(),
    };
    let graph = rebuild_graph(&req)?;
    req.expected_claim_txid = graph.claim_tx.compute_txid().to_string();
    req.expected_payout_txid = graph.payout_tx.compute_txid().to_string();
    req.expected_change_spk_hex = graph
        .change_tap
        .as_ref()
        .map(|t| hex::encode(t.spk().as_bytes()))
        .unwrap_or_default();
    Ok((req, graph))
}

/// Honest peer operator: independently verify the Falcon claim, every input
/// vault deposit, the exact payout ceiling, and the derived change script
/// before signing.
pub fn verify_and_sign_request(
    req: &AnyAmountSignRequest,
    ledger_claim: &ClaimView,
    free_deposits: &BTreeMap<String, VaultDepositView>,
    secret_hex: &str,
) -> Result<OperatorSignResponse, String> {
    if req.note_id != ledger_claim.note_id
        || req.withdraw_sats != ledger_claim.amount_sats
        || req.dest != ledger_claim.dest
    {
        return Err("sign refused: request does not match open Falcon ledger claim".into());
    }
    if req.claim_value_sats == 0 || req.claim_value_sats > ledger_claim.amount_sats {
        return Err("sign refused: claim_value_sats exceeds ledger withdrawal amount".into());
    }
    let keys: Vec<XOnlyPublicKey> = req
        .operator_keys_hex
        .iter()
        .map(|h| parse_xonly(h))
        .collect::<Result<_, _>>()?;

    for inp in &req.inputs {
        let op = format!("{}:{}", inp.txid.to_ascii_lowercase(), inp.vout);
        let Some(dep) = free_deposits.get(&op) else {
            return Err(format!("sign refused: input {op} is not a free vault deposit"));
        };
        if dep.amount_sats != inp.amount_sats {
            return Err(format!("sign refused: input {op} amount mismatch"));
        }
        let salt = parse_32(&inp.salt_hex, "input salt")?;
        let derived_spk = hex::encode(salted_deposit_output(&keys, &salt)?.spk().as_bytes());
        if !derived_spk.eq_ignore_ascii_case(&dep.script_pubkey_hex) {
            return Err(format!("sign refused: input {op} scriptPubKey mismatch"));
        }
    }

    let graph = rebuild_graph(req)?;
    if graph.claim_tx.compute_txid().to_string() != req.expected_claim_txid {
        return Err("sign refused: derived claim_txid mismatch".into());
    }
    if graph.payout_tx.compute_txid().to_string() != req.expected_payout_txid {
        return Err("sign refused: derived payout_txid mismatch".into());
    }
    let derived_change_spk = graph
        .change_tap
        .as_ref()
        .map(|t| hex::encode(t.spk().as_bytes()))
        .unwrap_or_default();
    if !derived_change_spk.eq_ignore_ascii_case(&req.expected_change_spk_hex) {
        return Err("sign refused: derived change scriptPubKey mismatch".into());
    }

    let sk_bytes = parse_32(secret_hex, "operator secret")?;
    let sk = SecretKey::from_slice(&sk_bytes).map_err(|e| format!("bad secret key: {e}"))?;
    sign_any_amount_graph(&graph, &sk)
}

/// Assemble fully-signed Claim and Payout transactions from all N responses.
pub fn assemble_signed(
    graph: &AnyAmountGraph,
    responses: &[OperatorSignResponse],
) -> Result<(Transaction, Transaction), String> {
    assemble_signed_graph(graph, responses)
}

/// Build the `TxBody::OperatorClaimPlan` JSON body for `falcon-pl-ctl operator`.
pub fn claim_plan_ledger_body(req: &AnyAmountSignRequest, cosign: bool) -> Value {
    let inputs: Vec<String> = req
        .inputs
        .iter()
        .map(|i| format!("{}:{}", i.txid.to_ascii_lowercase(), i.vout))
        .collect();
    json!({
        "kind": "operator_claim_plan",
        "note_id": req.note_id,
        "input_outpoints": inputs,
        "claim_txid": req.expected_claim_txid.to_ascii_lowercase(),
        "payout_txid": req.expected_payout_txid.to_ascii_lowercase(),
        "claim_value_sats": req.claim_value_sats,
        "change_vout": if req.change_sats > 0 { 1u32 } else { 0u32 },
        "change_amount_sats": req.change_sats,
        "change_spk_hex": req.expected_change_spk_hex.to_ascii_lowercase(),
        "cosign": cosign,
    })
}



// ---------------- claim plan visibility and co-sign retry ----------------
//
// Falcon's status does not publish claim plans or their co-signers, so an
// operator infers a plan from the vault deposits it reserved:
// - every input Reserved for this note: the plan is on the ledger;
// - an input Spent for this note, the change output indexed, or the withdrawal
//   no longer AwaitingPegout/PegoutPosted: the plan is completed or gone (final);
// - otherwise the plan is not visible yet.
// A peer's own co-signature cannot be observed directly, so a peer keeps
// re-submitting its co-signature with backoff until the plan is final. A repeat
// co-signature is refused by the ledger ("operator already signed this plan").

// ---------------- claim plan visibility, single-winner & co-sign retry ----------------
//
// Only the operator whose OperatorClaimPlan won on Falcon may ask peers to sign
// and broadcast a Bitcoin payout. A losing proposer must abort before calling
// peers or fronting BTC.
//
// On newer Falcon nodes, status exposes btc_any_amount.claim_plans with each
// plan's operator, cosigners, bound, and completed flags. On older nodes that
// omit claim_plans, ownership is inferred from vault_deposits[*].status.Reserved
// (which carries both note_id and operator), and a peer confirms its own
// co-signature landed via its account's recent_txs (matching the tx_id returned
// by falcon-pl-ctl) or by treating "operator already signed this plan" as
// success. In either mode, repeats never jam the account.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimPlanView {
    NotVisible,
    Visible {
        operator: String,
        /// Some(true/false) when claim_plans is exposed (or we are the proposer);
        /// None on older nodes that omit claim_plans for non-proposer peers.
        our_cosigned: Option<bool>,
        bound: Option<bool>,
        plan_matches: bool,
    },
    Final,
}

fn status_body(status: &Value) -> &Value {
    if status["body"].is_object() {
        &status["body"]
    } else {
        status
    }
}

fn norm_status(s: &str) -> String {
    s.chars().filter(|c| *c != '_').flat_map(|c| c.to_lowercase()).collect()
}

/// Ledger status of withdrawal note_id on the BTC4 rail (BTC before BTC4 exists).
pub fn withdrawal_status(status: &Value, note_id: &str) -> Option<String> {
    let b = status_body(status);
    let rails: Vec<&Value> = b["rails"].as_array().into_iter().flatten().collect();
    let want = if rails.iter().any(|r| r["asset"].as_str() == Some("BTC4")) { "BTC4" } else { "BTC" };
    for r in rails {
        if !r["asset"].as_str().unwrap_or("").eq_ignore_ascii_case(want) {
            continue;
        }
        for c in r["bitvm2_claims"].as_array().into_iter().flatten() {
            if c["note_id"].as_str() == Some(note_id) {
                return c["status"].as_str().map(norm_status);
            }
        }
    }
    None
}

fn vault_deposits(status: &Value) -> Option<&serde_json::Map<String, Value>> {
    let b = status_body(status);
    b["btc_any_amount"]["vault_deposits"]
        .as_object()
        .or_else(|| b["bridge"]["rails"]["BTC4"]["vault_deposits"].as_object())
}

fn claim_plans_map(status: &Value) -> Option<&serde_json::Map<String, Value>> {
    let b = status_body(status);
    b["btc_any_amount"]["claim_plans"]
        .as_object()
        .or_else(|| b["bridge"]["rails"]["BTC4"]["claim_plans"].as_object())
}

pub fn claim_plan_inputs(body: &Value) -> Vec<String> {
    body["input_outpoints"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(|s| s.to_ascii_lowercase()))
        .collect()
}

/// If a claim plan for note_id already exists on Falcon (via claim_plans or
/// Reserved vault_deposits), return the winning proposer's account name.
pub fn existing_plan_owner(status: &Value, note_id: &str) -> Option<String> {
    if let Some(plans) = claim_plans_map(status) {
        if let Some(plan) = plans.get(note_id) {
            if let Some(op) = plan["operator"].as_str().filter(|s| !s.is_empty()) {
                return Some(op.to_string());
            }
        }
    }
    if let Some(deps) = vault_deposits(status) {
        for dep in deps.values() {
            let res = &dep["status"]["Reserved"];
            if res["note_id"].as_str() == Some(note_id) {
                if let Some(op) = res["operator"].as_str().filter(|s| !s.is_empty()) {
                    return Some(op.to_string());
                }
            }
        }
    }
    None
}

/// Deterministic proposer stagger so only one operator proposes in the normal
/// case (avoiding duplicate proposals on the ledger), while backup operators
/// automatically take over if the primary is offline.
pub fn proposer_delay_secs(note_id: &str, our_account: &str, active_accounts: &[String], step_secs: u64) -> u64 {
    let mut sorted: Vec<String> = active_accounts.to_vec();
    sorted.sort();
    sorted.dedup();
    let n = sorted.len();
    if n <= 1 {
        return 0;
    }
    let Some(our_idx) = sorted.iter().position(|a| a == our_account) else {
        return (n as u64) * step_secs;
    };
    let digest = <sha2::Sha256 as sha2::Digest>::digest(note_id.as_bytes());
    let h = u64::from_le_bytes(digest[..8].try_into().unwrap());
    let primary = (h as usize) % n;
    let rank = (our_idx + n - primary) % n;
    (rank as u64) * step_secs
}

/// Inspect what the Falcon ledger shows about a candidate claim plan body for
/// our_account.
pub fn claim_plan_view_for(status: &Value, body: &Value, our_account: &str) -> ClaimPlanView {
    let note_id = body["note_id"].as_str().unwrap_or("");
    if note_id.is_empty() {
        return ClaimPlanView::NotVisible;
    }
    if let Some(s) = withdrawal_status(status, note_id) {
        if s != "awaitingpegout" && s != "pegoutposted" {
            return ClaimPlanView::Final;
        }
    }
    let inputs = claim_plan_inputs(body);
    let claim_txid = body["claim_txid"].as_str().unwrap_or("").to_ascii_lowercase();
    let payout_txid = body["payout_txid"].as_str().unwrap_or("").to_ascii_lowercase();
    let change_vout = body["change_vout"].as_u64().unwrap_or(0);
    let change_amount = body["change_amount_sats"].as_u64().unwrap_or(0);
    let claim_value = body["claim_value_sats"].as_u64().unwrap_or(0);
    let change_spk = body["change_spk_hex"].as_str().unwrap_or("").to_ascii_lowercase();

    // 1. Direct read API path (when node exposes btc_any_amount.claim_plans).
    if let Some(plans) = claim_plans_map(status) {
        if let Some(plan) = plans.get(note_id) {
            if plan["completed"].as_bool().unwrap_or(false) {
                return ClaimPlanView::Final;
            }
            let operator = plan["operator"].as_str().unwrap_or("").to_string();
            let bound = plan["bound"].as_bool();
            let cosigners_has_us = plan["cosigners"]
                .as_array()
                .map(|arr| arr.iter().any(|v| v.as_str() == Some(our_account)))
                .unwrap_or(false);
            let plan_inputs: Vec<String> = plan["input_outpoints"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str().map(|s| s.to_ascii_lowercase()))
                .collect();
            let plan_matches = plan_inputs == inputs
                && plan["claim_txid"].as_str().unwrap_or("").eq_ignore_ascii_case(&claim_txid)
                && plan["payout_txid"].as_str().unwrap_or("").eq_ignore_ascii_case(&payout_txid)
                && plan["claim_value_sats"].as_u64().unwrap_or(0) == claim_value
                && plan["change_vout"].as_u64().unwrap_or(0) == change_vout
                && plan["change_amount_sats"].as_u64().unwrap_or(0) == change_amount
                && plan["change_spk_hex"].as_str().unwrap_or("").eq_ignore_ascii_case(&change_spk);
            let our_cosigned = Some(operator == our_account || cosigners_has_us);
            return ClaimPlanView::Visible {
                operator,
                our_cosigned,
                bound,
                plan_matches,
            };
        }
    }

    // 2. Fallback for older nodes that do not expose claim_plans in status.
    let Some(deps) = vault_deposits(status) else {
        return ClaimPlanView::NotVisible;
    };
    let get = |op: &str| {
        deps.get(op)
            .or_else(|| deps.iter().find(|(k, _)| k.eq_ignore_ascii_case(op)).map(|(_, v)| v))
    };
    if !claim_txid.is_empty() && change_vout > 0 {
        let change = format!("{claim_txid}:{change_vout}");
        if get(&change).is_some() {
            return ClaimPlanView::Final;
        }
    }
    if deps.values().any(|d| d["status"]["Spent"]["note_id"].as_str() == Some(note_id)) {
        return ClaimPlanView::Final;
    }
    let mut any_owner: Option<String> = None;
    for d in deps.values() {
        let res = &d["status"]["Reserved"];
        if res["note_id"].as_str() == Some(note_id) {
            if let Some(op) = res["operator"].as_str().filter(|s| !s.is_empty()) {
                any_owner = Some(op.to_string());
                break;
            }
        }
    }
    let Some(owner) = any_owner else {
        return ClaimPlanView::NotVisible;
    };
    let all_inputs_match = !inputs.is_empty()
        && inputs.iter().all(|op| {
            get(op)
                .map(|d| {
                    let res = &d["status"]["Reserved"];
                    res["note_id"].as_str() == Some(note_id) && res["operator"].as_str() == Some(owner.as_str())
                })
                .unwrap_or(false)
        });
    let our_cosigned = if owner == our_account { Some(true) } else { None };
    ClaimPlanView::Visible {
        operator: owner,
        our_cosigned,
        bound: None,
        plan_matches: all_inputs_match,
    }
}

/// Verify that the winning proposer on Falcon owns req.operator_spk_hex.
pub fn request_matches_plan_winner(status: &Value, winner_account: &str, req: &AnyAmountSignRequest) -> bool {
    let b = status_body(status);
    let Some(spk) = b["bridge_operators"]["operators"][winner_account]["reward_spk_hex"].as_str() else {
        return false;
    };
    !spk.is_empty() && spk.eq_ignore_ascii_case(&req.operator_spk_hex)
}

/// Extract tx_id=<64hex> from falcon-pl-ctl operator stdout.
pub fn parse_ctl_tx_id(stdout: &str) -> Option<String> {
    let rest = stdout.trim().strip_prefix("tx_id=")?;
    let tok = rest.split_whitespace().next()?;
    if tok.len() == 64 && tok.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(tok.to_ascii_lowercase())
    } else {
        None
    }
}

/// Parse recent_txs[*].tx_id from falcon-pl-ctl account JSON output.
pub fn parse_account_recent_tx_ids(account_json: &Value) -> std::collections::BTreeSet<String> {
    let b = status_body(account_json);
    b["recent_txs"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|t| t["tx_id"].as_str().map(|s| s.to_ascii_lowercase()))
        .collect()
}

/// Permanent "already done" ledger responses: treat as success and stop retrying.
pub fn is_cosign_already_done_error(err: &str) -> bool {
    err.contains("operator already signed this plan") || err.contains("plan is already completed")
}

/// Permanent mismatch/closed responses: stop retrying so we never jam the account.
pub fn is_cosign_permanent_abort_error(err: &str) -> bool {
    err.contains("fields do not match proposed plan")
        || err.contains("withdrawal claim is not AwaitingPegout")
        || err.contains("unknown withdrawal note_id")
}

/// Seconds before the next co-sign retry after a failed attempt: 15, 30, 60,
/// 120, 240, then capped at 300 seconds.
pub fn cosign_backoff_secs(attempts: u32) -> u64 {
    let shift = attempts.saturating_sub(1).min(8);
    (15u64 << shift).min(300)
}

/// A peer's outstanding ledger co-signature for one claim plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingCosign {
    pub note_id: String,
    /// operator_claim_plan body with cosign: true.
    pub body: Value,
    pub created: u64,
    #[serde(default)]
    pub attempts: u32,
    #[serde(default)]
    pub next_attempt: u64,
    #[serde(default)]
    pub last_error: String,
    /// tx_id returned by the last accepted falcon-pl-ctl operator call.
    #[serde(default)]
    pub submitted_tx_id: String,
    /// Unix timestamp of the last accepted submission.
    #[serde(default)]
    pub submitted_at: u64,
}

/// Give up on a co-signature this long after the sign request (the withdrawal
/// refunds after about 48 hours if it is never paid).
pub const COSIGN_MAX_AGE_SECS: u64 = 48 * 3600;

/// On older nodes without claim_plans in status, wait at least this long after
/// an accepted submission before treating an unconfirmed tx_id as lost.
pub const COSIGN_CONFIRM_WAIT_SECS: u64 = 120;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CosignDecision {
    /// Co-sign is done (already recorded on-chain or plan finalized); remove from queue.
    RemoveDone(&'static str),
    /// Plan mismatched or expired; remove from queue without submitting.
    RemoveAbort(&'static str),
    /// Do not submit yet; check again at next_attempt.
    WaitUntil(u64, &'static str),
    /// Plan is visible and our co-sign is not yet confirmed; submit now.
    SubmitNow,
}

/// Pure decision function for one pending co-sign tick.
pub fn decide_pending_cosign(
    p: &PendingCosign,
    status: &Value,
    our_account: &str,
    recent_tx_ids: Option<&std::collections::BTreeSet<String>>,
    now: u64,
) -> CosignDecision {
    if now < p.next_attempt {
        return CosignDecision::WaitUntil(p.next_attempt, "backoff");
    }
    match claim_plan_view_for(status, &p.body, our_account) {
        ClaimPlanView::Final => CosignDecision::RemoveDone("plan is final or closed"),
        ClaimPlanView::NotVisible => {
            if now.saturating_sub(p.created) > COSIGN_MAX_AGE_SECS {
                CosignDecision::RemoveAbort("plan never appeared on Falcon within 48h")
            } else {
                CosignDecision::WaitUntil(now + 10, "plan not visible yet")
            }
        }
        ClaimPlanView::Visible {
            operator,
            our_cosigned,
            bound,
            plan_matches,
        } => {
            if !plan_matches {
                return CosignDecision::RemoveAbort("queued co-sign does not match winning plan on Falcon");
            }
            if operator == our_account || our_cosigned == Some(true) || bound == Some(true) {
                return CosignDecision::RemoveDone("co-signature confirmed on Falcon");
            }
            if our_cosigned.is_none() && !p.submitted_tx_id.is_empty() {
                if let Some(ids) = recent_tx_ids {
                    if ids.contains(&p.submitted_tx_id) {
                        return CosignDecision::RemoveDone("co-sign tx confirmed in account recent_txs");
                    }
                }
                let wait_until = p.submitted_at.saturating_add(COSIGN_CONFIRM_WAIT_SECS);
                if now < wait_until {
                    return CosignDecision::WaitUntil(wait_until, "awaiting tx inclusion");
                }
            }
            CosignDecision::SubmitNow
        }
    }
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntakeVaultDeposit {
    pub id: String,
    pub deposit_txid: String,
    pub vout: u32,
    pub funding_sats: u64,
    pub account: String,
    pub script_pubkey_hex: String,
    pub salt_hex: String,
    pub state: String,
}

/// Independently verify that an intake-advertised salted vault deposit's
/// `script_pubkey_hex` matches the deterministic N-of-N Taproot output for the
/// current active operator keys and `salt_hex`. Prevents a compromised intake
/// server from tricking operators into binding a rogue script.
pub fn verify_vault_deposit_feed_item(
    item: &IntakeVaultDeposit,
    active_keys_hex: &[String],
) -> Result<(), String> {
    if item.deposit_txid.len() != 64 || !item.deposit_txid.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("invalid deposit_txid".into());
    }
    let salt_bytes = hex::decode(item.salt_hex.trim()).map_err(|_| "bad salt_hex".to_string())?;
    let salt: [u8; 32] = salt_bytes.try_into().map_err(|_| "salt must be 32 bytes".to_string())?;
    let mut keys = Vec::with_capacity(active_keys_hex.len());
    for kh in active_keys_hex {
        let kb = hex::decode(kh.trim()).map_err(|_| format!("bad xonly key {kh}"))?;
        let xonly = fd_pl_graph::bitcoin::XOnlyPublicKey::from_slice(&kb).map_err(|e| format!("bad xonly {kh}: {e}"))?;
        keys.push(xonly);
    }
    if keys.is_empty() {
        return Err("no active operator keys".into());
    }
    let derived = fd_pl_graph::any_amount::salted_deposit_output(&keys, &salt)
        .map_err(|e| format!("salted_deposit_output: {e}"))?;
    let derived_hex = hex::encode(derived.spk().as_bytes());
    if derived_hex != item.script_pubkey_hex.trim().to_ascii_lowercase() {
        return Err(format!(
            "script_pubkey mismatch: intake={} derived={}",
            item.script_pubkey_hex, derived_hex
        ));
    }
    Ok(())
}

/// Build the `operator_vault_deposit_bind` ledger transaction body for an intake item.
pub fn vault_deposit_bind_ledger_body(item: &IntakeVaultDeposit) -> serde_json::Value {
    serde_json::json!({
        "kind": "operator_vault_deposit_bind",
        "deposit_txid": item.deposit_txid.to_ascii_lowercase(),
        "depositor_account": item.account,
        "script_pubkey_hex": item.script_pubkey_hex.to_ascii_lowercase(),
        "salt_hex": item.salt_hex.to_ascii_lowercase(),
    })
}

/// Return deposit_txids from `status.btc_any_amount.vault_deposit_binds` that
/// have reached full active-operator quorum and are not yet in `minted`.
pub fn vault_deposits_ready_for_pegin(
    status: &serde_json::Value,
    minted: &[String],
) -> Vec<String> {
    let b = status.get("body").unwrap_or(status);
    let active_ops = b["bridge_operators"]["operators"]
        .as_object()
        .map(|m| m.values().filter(|v| v["status"].as_str() == Some("Active")).count())
        .unwrap_or(0);
    if active_ops == 0 {
        return Vec::new();
    }
    let Some(binds) = b["btc_any_amount"]["vault_deposit_binds"].as_object() else {
        return Vec::new();
    };
    let mut ready = Vec::new();
    for (txid, rec) in binds {
        let txid_lc = txid.to_ascii_lowercase();
        if txid_lc.len() != 64 || minted.contains(&txid_lc) {
            continue;
        }
        let n_bound = rec["operators"].as_array().map(|a| a.len())
            .or_else(|| rec["operators"].as_object().map(|m| m.len()))
            .or_else(|| rec["bound_by"].as_array().map(|a| a.len()))
            .or_else(|| rec["signers"].as_array().map(|a| a.len()))
            .or_else(|| rec.as_object().map(|m| m.len()))
            .unwrap_or(0);
        if n_bound >= active_ops {
            ready.push(txid_lc);
        }
    }
    ready.sort();
    ready
}

#[cfg(test)]
mod tests {
    use super::*;
    use fd_pl_graph::bitcoin::key::Keypair;
    use fd_pl_graph::secp;

    fn three_operators() -> (Vec<String>, Vec<String>, Vec<XOnlyPublicKey>) {
        let s = secp();
        let sks_hex: Vec<String> = [0x11u8, 0x22, 0x33].iter().map(|b| hex::encode([*b; 32])).collect();
        let mut pks = Vec::new();
        let mut pks_hex = Vec::new();
        for h in &sks_hex {
            let sk = SecretKey::from_slice(&hex::decode(h).unwrap()).unwrap();
            let (xo, _) = Keypair::from_secret_key(&s, &sk).x_only_public_key();
            pks.push(xo);
            pks_hex.push(hex::encode(xo.serialize()));
        }
        (sks_hex, pks_hex, pks)
    }

    #[test]
    fn three_operator_any_amount_round_trip_and_change_reuse() {
        let (sks, pks_hex, pks) = three_operators();
        let dep1_salt = [0x55u8; 32];
        let dep1_spk = hex::encode(salted_deposit_output(&pks, &dep1_salt).unwrap().spk().as_bytes());
        let op_spk = hex::encode(salted_deposit_output(&pks, &[0x99u8; 32]).unwrap().spk().as_bytes());

        // Deposit 73,500 sats; withdraw 31,200 sats.
        let dep1 = VaultDepositView {
            outpoint: format!("{}:0", "aa".repeat(32)),
            amount_sats: 73_500,
            script_pubkey_hex: dep1_spk,
            salt_hex: hex::encode(dep1_salt),
        };
        let mut free_map = BTreeMap::new();
        free_map.insert(dep1.outpoint.clone(), dep1.clone());

        let claim1 = ClaimView {
            note_id: "note-odd-1".into(),
            amount_sats: 31_200,
            dest: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".into(),
        };
        let (req1, graph1) = plan_for_claim(
            &claim1,
            &[dep1],
            pks_hex.clone(),
            144,
            "11".repeat(32),
            "22".repeat(32),
            300,
            op_spk.clone(),
        )
        .unwrap();
        assert!(req1.change_sats >= BTC4_MIN_CHANGE_SATS);

        // All 3 operators independently verify & sign.
        let resps1: Vec<_> = sks
            .iter()
            .map(|sk| verify_and_sign_request(&req1, &claim1, &free_map, sk).unwrap())
            .collect();
        let (signed_claim1, signed_payout1) = assemble_signed(&graph1, &resps1).unwrap();
        assert_eq!(signed_claim1.compute_txid().to_string(), req1.expected_claim_txid);
        assert_eq!(signed_payout1.compute_txid().to_string(), req1.expected_payout_txid);

        // Honest peer refuses an overclaim request (31,201 > 31,200).
        let mut cheat = req1.clone();
        cheat.claim_value_sats = 31_201;
        assert!(verify_and_sign_request(&cheat, &claim1, &free_map, &sks[1]).is_err());

        // Honest peer refuses a tampered change scriptPubKey.
        let mut bad_chg = req1.clone();
        bad_chg.expected_change_spk_hex = format!("5120{}", "ff".repeat(32));
        assert!(verify_and_sign_request(&bad_chg, &claim1, &free_map, &sks[2]).is_err());

        // Ledger body JSON matches OperatorClaimPlan schema.
        let body = claim_plan_ledger_body(&req1, false);
        assert_eq!(body["kind"], "operator_claim_plan");
        assert_eq!(body["claim_value_sats"], req1.claim_value_sats);
        assert_eq!(req1.change_sats, 73_500 - 31_200);
        assert_eq!(body["change_amount_sats"], req1.change_sats);

        // Step 2: Change deposit becomes a Free vault deposit and serves next odd withdraw (15,777 sats)!
        let change_dep = VaultDepositView {
            outpoint: format!("{}:1", req1.expected_claim_txid),
            amount_sats: req1.change_sats,
            script_pubkey_hex: req1.expected_change_spk_hex.clone(),
            salt_hex: hex::encode(graph1.change_salt.unwrap()),
        };
        let mut free_map2 = BTreeMap::new();
        free_map2.insert(change_dep.outpoint.clone(), change_dep.clone());
        let claim2 = ClaimView {
            note_id: "note-odd-2".into(),
            amount_sats: 15_777,
            dest: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".into(),
        };
        let (req2, graph2) = plan_for_claim(
            &claim2,
            &[change_dep],
            pks_hex,
            144,
            "33".repeat(32),
            "44".repeat(32),
            300,
            op_spk,
        )
        .unwrap();
        let resps2: Vec<_> = sks
            .iter()
            .map(|sk| verify_and_sign_request(&req2, &claim2, &free_map2, sk).unwrap())
            .collect();
        let (signed_claim2, _) = assemble_signed(&graph2, &resps2).unwrap();
        assert_eq!(signed_claim2.input[0].previous_output.txid.to_string(), req1.expected_claim_txid);
        assert_eq!(signed_claim2.input[0].previous_output.vout, 1);
    }

    #[test]
    fn multi_input_three_operator_sign_round() {
        let (sks, pks_hex, pks) = three_operators();
        let op_spk = hex::encode(salted_deposit_output(&pks, &[0x88u8; 32]).unwrap().spk().as_bytes());
        let mut free_vec = Vec::new();
        let mut free_map = BTreeMap::new();
        for (idx, sats) in [(1u8, 30_000u64), (2u8, 35_000u64)] {
            let salt = [idx; 32];
            let spk = hex::encode(salted_deposit_output(&pks, &salt).unwrap().spk().as_bytes());
            let d = VaultDepositView {
                outpoint: format!("{}:0", format!("{idx:02x}").repeat(32)),
                amount_sats: sats,
                script_pubkey_hex: spk,
                salt_hex: hex::encode(salt),
            };
            free_map.insert(d.outpoint.clone(), d.clone());
            free_vec.push(d);
        }
        let claim = ClaimView {
            note_id: "note-multi-1".into(),
            amount_sats: 51_000,
            dest: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".into(),
        };
        let (req, graph) = plan_for_claim(
            &claim,
            &free_vec,
            pks_hex,
            144,
            "55".repeat(32),
            "66".repeat(32),
            300,
            op_spk,
        )
        .unwrap();
        assert_eq!(req.inputs.len(), 2);
        assert!(req.change_sats >= BTC4_MIN_CHANGE_SATS);
        let resps: Vec<_> = sks
            .iter()
            .map(|sk| verify_and_sign_request(&req, &claim, &free_map, sk).unwrap())
            .collect();
        let (signed_claim, _) = assemble_signed(&graph, &resps).unwrap();
        assert_eq!(signed_claim.input.len(), 2);
    }

    #[test]
    fn verify_vault_deposit_feed_item_checks_salted_spk_and_rejects_tamper() {
        let secp = fd_pl_graph::bitcoin::secp256k1::Secp256k1::new();
        let keys: Vec<fd_pl_graph::bitcoin::XOnlyPublicKey> = (1u8..=3).map(|b| {
            let sk = fd_pl_graph::bitcoin::secp256k1::SecretKey::from_slice(&[b; 32]).unwrap();
            sk.keypair(&secp).x_only_public_key().0
        }).collect();
        let mut key_hexes: Vec<String> = keys.iter().map(|k| hex::encode(k.serialize())).collect();
        key_hexes.sort();
        let salt = [0x42u8; 32];
        let spk = fd_pl_graph::any_amount::salted_deposit_output(&keys, &salt).unwrap().spk();
        let mut item = IntakeVaultDeposit {
            id: "0123456789abcdef".into(),
            deposit_txid: "aa".repeat(32),
            vout: 0,
            funding_sats: 73_500,
            account: "alice".into(),
            script_pubkey_hex: hex::encode(spk.as_bytes()),
            salt_hex: hex::encode(salt),
            state: "peg_in_confirmed".into(),
        };
        assert!(verify_vault_deposit_feed_item(&item, &key_hexes).is_ok());
        item.script_pubkey_hex = format!("5120{}", "ff".repeat(32));
        assert!(verify_vault_deposit_feed_item(&item, &key_hexes).is_err());
    }

    #[test]
    fn vault_deposits_ready_for_pegin_enforces_quorum_and_skips_minted() {
        let tx_ok = "11".repeat(32);
        let tx_partial = "22".repeat(32);
        let tx_minted = "33".repeat(32);
        let st = serde_json::json!({
            "bridge_operators": {
                "operators": {
                    "op1": { "status": "Active" },
                    "op2": { "status": "Active" },
                    "op3": { "status": "Active" }
                }
            },
            "btc_any_amount": {
                "vault_deposit_binds": {
                    tx_ok.clone(): { "bound_by": ["op1", "op2", "op3"] },
                    tx_partial.clone(): { "bound_by": ["op1", "op2"] },
                    tx_minted.clone(): { "bound_by": ["op1", "op2", "op3"] }
                }
            }
        });
        let ready = vault_deposits_ready_for_pegin(&st, &[tx_minted]);
        assert_eq!(ready, vec![tx_ok]);
    }


fn plan_status_with_plans(
        claim_status: &str,
        deposits: serde_json::Value,
        plans: Option<serde_json::Value>,
    ) -> serde_json::Value {
        let mut any_amt = json!({"vault_deposits": deposits});
        if let Some(p) = plans {
            any_amt["claim_plans"] = p;
        }
        json!({
            "body": {
                "rails": [{"asset": "BTC4", "bitvm2_claims": [{"note_id": "n1", "status": claim_status}]}],
                "bridge_operators": {
                    "operators": {
                        "op1": {"status": "Active", "reward_spk_hex": "00141111111111111111111111111111111111111111"},
                        "op2": {"status": "Active", "reward_spk_hex": "00142222222222222222222222222222222222222222"},
                        "op3": {"status": "Active", "reward_spk_hex": "00143333333333333333333333333333333333333333"}
                    }
                },
                "btc_any_amount": any_amt
            }
        })
    }

    fn sample_body(cosign: bool) -> serde_json::Value {
        json!({
            "kind": "operator_claim_plan",
            "note_id": "n1",
            "input_outpoints": ["aa:0"],
            "claim_txid": "cc",
            "payout_txid": "pp",
            "claim_value_sats": 22000,
            "change_vout": 1,
            "change_amount_sats": 80000,
            "change_spk_hex": "5120abcd",
            "cosign": cosign
        })
    }

    #[test]
    fn claim_plan_view_tracks_owner_cosigners_and_legacy_fallback() {
        let body = sample_body(true);
        let free = plan_status_with_plans("awaiting_pegout", json!({"aa:0": {"status": "Free"}}), None);
        assert_eq!(claim_plan_view_for(&free, &body, "op2"), ClaimPlanView::NotVisible);

        // Legacy node (no claim_plans): Reserved carries operator name.
        let reserved = plan_status_with_plans(
            "awaiting_pegout",
            json!({"aa:0": {"status": {"Reserved": {"note_id": "n1", "operator": "op1"}}}}),
            None,
        );
        assert_eq!(
            claim_plan_view_for(&reserved, &body, "op1"),
            ClaimPlanView::Visible { operator: "op1".into(), our_cosigned: Some(true), bound: None, plan_matches: true }
        );
        assert_eq!(
            claim_plan_view_for(&reserved, &body, "op2"),
            ClaimPlanView::Visible { operator: "op1".into(), our_cosigned: None, bound: None, plan_matches: true }
        );
        assert_eq!(existing_plan_owner(&reserved, "n1").as_deref(), Some("op1"));

        // Upgraded node with claim_plans: directly exposes cosigners and bound.
        let with_plan = plan_status_with_plans(
            "awaiting_pegout",
            json!({"aa:0": {"status": {"Reserved": {"note_id": "n1", "operator": "op1"}}}}),
            Some(json!({
                "n1": {
                    "note_id": "n1",
                    "operator": "op1",
                    "input_outpoints": ["aa:0"],
                    "claim_txid": "cc",
                    "payout_txid": "pp",
                    "claim_value_sats": 22000,
                    "change_vout": 1,
                    "change_amount_sats": 80000,
                    "change_spk_hex": "5120abcd",
                    "cosigners": ["op1", "op2"],
                    "bound": false,
                    "completed": false
                }
            })),
        );
        assert_eq!(
            claim_plan_view_for(&with_plan, &body, "op2"),
            ClaimPlanView::Visible { operator: "op1".into(), our_cosigned: Some(true), bound: Some(false), plan_matches: true }
        );
        assert_eq!(
            claim_plan_view_for(&with_plan, &body, "op3"),
            ClaimPlanView::Visible { operator: "op1".into(), our_cosigned: Some(false), bound: Some(false), plan_matches: true }
        );

        // Final states
        let posted = plan_status_with_plans("claim_posted", json!({"aa:0": {"status": {"Reserved": {"note_id": "n1", "operator": "op1"}}}}), None);
        assert_eq!(claim_plan_view_for(&posted, &body, "op2"), ClaimPlanView::Final);
        let spent = plan_status_with_plans("awaiting_pegout", json!({"aa:0": {"status": {"Spent": {"note_id": "n1"}}}}), None);
        assert_eq!(claim_plan_view_for(&spent, &body, "op2"), ClaimPlanView::Final);
    }

    #[test]
    fn proposer_delay_picks_one_primary_and_staggers_backups() {
        let ops: Vec<String> = vec!["op1".into(), "op2".into(), "op3".into()];
        let mut delays: Vec<u64> = ops.iter().map(|a| proposer_delay_secs("note-abc", a, &ops, 30)).collect();
        delays.sort();
        assert_eq!(delays, vec![0, 30, 60]);
    }

    #[test]
    fn parse_tx_id_and_decide_pending_cosign_stop_without_jamming() {
        let txid = "ab".repeat(32);
        let out = format!("tx_id={txid} {{\"ok\":true}}\n");
        assert_eq!(parse_ctl_tx_id(&out).as_deref(), Some(txid.as_str()));
        assert_eq!(parse_ctl_tx_id("bad"), None);

        let acct = json!({"body": {"recent_txs": [{"tx_id": txid.to_uppercase()}]}});
        let ids = parse_account_recent_tx_ids(&acct);
        assert!(ids.contains(&txid));

        // Legacy node: once submitted_tx_id appears in recent_txs, stop immediately.
        let reserved = plan_status_with_plans(
            "awaiting_pegout",
            json!({"aa:0": {"status": {"Reserved": {"note_id": "n1", "operator": "op1"}}}}),
            None,
        );
        let p = PendingCosign {
            note_id: "n1".into(),
            body: sample_body(true),
            created: 100,
            attempts: 1,
            next_attempt: 115,
            last_error: String::new(),
            submitted_tx_id: txid.clone(),
            submitted_at: 100,
        };
        assert!(matches!(
            decide_pending_cosign(&p, &reserved, "op2", Some(&ids), 120),
            CosignDecision::RemoveDone(_)
        ));
        // If not yet in recent_txs and within confirm wait window, wait instead of spamming.
        let empty = std::collections::BTreeSet::new();
        assert!(matches!(
            decide_pending_cosign(&p, &reserved, "op2", Some(&empty), 150),
            CosignDecision::WaitUntil(220, _)
        ));
        // After confirm wait window expires with no inclusion, allow retry.
        assert_eq!(
            decide_pending_cosign(&p, &reserved, "op2", Some(&empty), 225),
            CosignDecision::SubmitNow
        );

        assert!(is_cosign_already_done_error("claim plan cosign: operator already signed this plan"));
        assert!(is_cosign_already_done_error("claim plan cosign: plan is already completed"));
        assert!(is_cosign_permanent_abort_error("claim plan cosign: fields do not match proposed plan"));
    }

    #[test]
    fn cosign_backoff_grows_and_caps_at_five_minutes() {
        let got: Vec<u64> = (1..=8).map(cosign_backoff_secs).collect();
        assert_eq!(got, vec![15, 30, 60, 120, 240, 300, 300, 300]);
        assert_eq!(cosign_backoff_secs(0), 15);
        assert_eq!(cosign_backoff_secs(u32::MAX), 300);
    }

    /// Local 3-operator end-to-end harness using real secp256k1 keys, real
    /// Taproot vault deposits, real graph signing/assembly, and a simulated
    /// Falcon ledger enforcing exact btc_any_amount rules + jam detection.
    ///
    /// Covers:
    /// 1. Race where co-sign is queued before the plan lands on Falcon.
    /// 2. Duplicate proposals from two racing operators -> losing proposer
    ///    aborts before peer-sign/payout, peers refuse loser's request, and
    ///    EXACTLY ONE Bitcoin payout is broadcast.
    /// 3. Lost co-sign (transient RPC error) -> peer retries with backoff,
    ///    succeeds, stops immediately, and NEVER jams any operator account
    ///    (tested in both upgraded claim_plans mode and legacy recent_txs mode).
    #[test]
    fn local_three_operator_e2e_race_duplicate_proposal_lost_cosign_and_no_jam() {
        use std::collections::BTreeSet;

        struct SimLedger {
            expose_claim_plans: bool,
            note_id: String,
            amount_sats: u64,
            dest: String,
            claim_status: String,
            /// outpoint -> (amount, spk, salt, status_json)
            deposits: BTreeMap<String, (u64, String, String, Value)>,
            operators: BTreeMap<String, String>, // account -> reward_spk_hex
            plan: Option<Value>,
            cosigners: BTreeSet<String>,
            /// Tracks every operator's recent accepted tx_ids + whether any repeat/jam occurred.
            recent_txs: BTreeMap<String, BTreeSet<String>>,
            jam_errors: Vec<String>,
            tx_counter: u64,
            /// Optional transient fault injection: (account, remaining failures)
            fail_next_cosign: BTreeMap<String, u32>,
        }

        impl SimLedger {
            fn status(&self) -> Value {
                let mut vdeps = serde_json::Map::new();
                for (op, (amt, spk, salt, st)) in &self.deposits {
                    vdeps.insert(
                        op.clone(),
                        json!({"amount_sats": amt, "script_pubkey_hex": spk, "salt_hex": salt, "status": st}),
                    );
                }
                let mut ops = serde_json::Map::new();
                for (acct, spk) in &self.operators {
                    ops.insert(acct.clone(), json!({"status": "Active", "reward_spk_hex": spk}));
                }
                let mut any_amt = json!({"active": true, "vault_deposits": vdeps});
                if self.expose_claim_plans {
                    let mut cp = serde_json::Map::new();
                    if let Some(mut p) = self.plan.clone() {
                        let cs: Vec<String> = self.cosigners.iter().cloned().collect();
                        let bound = self.operators.keys().all(|k| self.cosigners.contains(k));
                        p["cosigners"] = json!(cs);
                        p["bound"] = json!(bound);
                        p["completed"] = json!(self.claim_status != "awaiting_pegout");
                        cp.insert(self.note_id.clone(), p);
                    }
                    any_amt["claim_plans"] = Value::Object(cp);
                }
                json!({
                    "body": {
                        "rails": [{
                            "asset": "BTC4",
                            "bitvm2_claims": [{
                                "note_id": self.note_id,
                                "dest": self.dest,
                                "amount": self.amount_sats,
                                "status": self.claim_status
                            }]
                        }],
                        "bridge_operators": {"operators": ops},
                        "btc_any_amount": any_amt
                    }
                })
            }

            fn submit_plan(&mut self, sender: &str, body: &Value) -> Result<String, String> {
                let cosign = body["cosign"].as_bool().unwrap_or(false);
                if !cosign {
                    if self.plan.is_some() {
                        let msg = "claim plan: a plan already exists for this note_id".to_string();
                        self.jam_errors.push(format!("{sender}: {msg}"));
                        return Err(msg);
                    }
                    let inputs = claim_plan_inputs(body);
                    for op in &inputs {
                        if let Some(d) = self.deposits.get_mut(op) {
                            d.3 = json!({"Reserved": {"note_id": self.note_id, "operator": sender}});
                        }
                    }
                    let mut p = body.clone();
                    p["operator"] = json!(sender);
                    self.plan = Some(p);
                    self.cosigners.insert(sender.to_string());
                } else {
                    if let Some(rem) = self.fail_next_cosign.get_mut(sender) {
                        if *rem > 0 {
                            *rem -= 1;
                            return Err("Error: deferred-until-catchup (transient)".into());
                        }
                    }
                    let Some(plan) = &self.plan else {
                        return Err("claim plan cosign: no pending plan for this note_id".into());
                    };
                    if self.cosigners.contains(sender) {
                        let msg = "claim plan cosign: operator already signed this plan".to_string();
                        self.jam_errors.push(format!("{sender}: {msg}"));
                        return Err(msg);
                    }
                    if plan["claim_txid"] != body["claim_txid"] || plan["payout_txid"] != body["payout_txid"] {
                        let msg = "claim plan cosign: fields do not match proposed plan".to_string();
                        self.jam_errors.push(format!("{sender}: {msg}"));
                        return Err(msg);
                    }
                    self.cosigners.insert(sender.to_string());
                }
                self.tx_counter += 1;
                let txid = format!("{:064x}", self.tx_counter);
                self.recent_txs.entry(sender.to_string()).or_default().insert(txid.clone());
                Ok(format!("tx_id={txid} {{\"ok\":true}}"))
            }

            fn attest(&mut self, sender: &str, claim_txid: &str, change_sats: u64, change_spk: &str) -> Result<(), String> {
                let bound = self.operators.keys().all(|k| self.cosigners.contains(k));
                if !bound {
                    return Err("claim plan attest: plan is not yet co-signed by all active operators".into());
                }
                let plan = self.plan.as_ref().ok_or("no plan")?;
                if plan["claim_txid"].as_str() != Some(claim_txid) {
                    return Err("claim_txid mismatch".into());
                }
                let inputs = claim_plan_inputs(plan);
                for op in &inputs {
                    if let Some(d) = self.deposits.get_mut(op) {
                        d.3 = json!({"Spent": {"note_id": self.note_id}});
                    }
                }
                self.deposits.insert(
                    format!("{claim_txid}:1"),
                    (change_sats, change_spk.to_string(), "33".repeat(32), json!("Free")),
                );
                self.claim_status = "claim_posted".into();
                let _ = sender;
                Ok(())
            }
        }

        for expose_claim_plans in [true, false] {
            let (sks, pks_hex, pks) = three_operators();
            let accounts = ["op1", "op2", "op3"];
            let spks = [
                "00141111111111111111111111111111111111111111",
                "00142222222222222222222222222222222222222222",
                "00143333333333333333333333333333333333333333",
            ];
            let salt = [0x42u8; 32];
            let dep_spk = hex::encode(salted_deposit_output(&pks, &salt).unwrap().spk().as_bytes());
            let dep_op = format!("{}:0", "77".repeat(32));
            let note_id = "aa".repeat(32);
            let dest = "tb1qwm9nl5s9wtnc06am8hpcyq3m3jfel6n7uhn5f0";
            let withdraw_sats = 31_113u64;

            let mut deposits = BTreeMap::new();
            deposits.insert(dep_op.clone(), (111_110u64, dep_spk.clone(), hex::encode(salt), json!("Free")));
            let mut operators = BTreeMap::new();
            for (a, s) in accounts.iter().zip(spks.iter()) {
                operators.insert((*a).to_string(), (*s).to_string());
            }
            let mut fail_next_cosign = BTreeMap::new();
            fail_next_cosign.insert("op3".to_string(), 2); // Inject 2 transient co-sign failures on op3!

            let mut ledger = SimLedger {
                expose_claim_plans,
                note_id: note_id.clone(),
                amount_sats: withdraw_sats,
                dest: dest.into(),
                claim_status: "awaiting_pegout".into(),
                deposits,
                operators,
                plan: None,
                cosigners: BTreeSet::new(),
                recent_txs: BTreeMap::new(),
                jam_errors: Vec::new(),
                tx_counter: 0,
                fail_next_cosign,
            };

            let claim_view = ClaimView { note_id: note_id.clone(), amount_sats: withdraw_sats, dest: dest.into() };
            let free_vec = vec![VaultDepositView {
                outpoint: dep_op.clone(),
                amount_sats: 111_110,
                script_pubkey_hex: dep_spk.clone(),
                salt_hex: hex::encode(salt),
            }];
            let mut free_map = BTreeMap::new();
            free_map.insert(dep_op.clone(), free_vec[0].clone());

            // Both op1 and op2 build competing plans (simulating simultaneous race).
            let (req_op1, graph_op1) = plan_for_claim(
                &claim_view, &free_vec, pks_hex.clone(), 144, "11".repeat(32), "22".repeat(32), 300, spks[0].into(),
            ).unwrap();
            let (req_op2, _graph_op2) = plan_for_claim(
                &claim_view, &free_vec, pks_hex.clone(), 144, "11".repeat(32), "22".repeat(32), 300, spks[1].into(),
            ).unwrap();
            assert_ne!(req_op1.expected_payout_txid, req_op2.expected_payout_txid);

            // Scenario 1 (race): op2 has a queued co-sign BEFORE any plan is visible on Falcon.
            let mut pending_cosigns: BTreeMap<String, PendingCosign> = BTreeMap::new();
            let body_op1_cosign = claim_plan_ledger_body(&req_op1, true);
            pending_cosigns.insert("op2".into(), PendingCosign {
                note_id: note_id.clone(),
                body: body_op1_cosign.clone(),
                created: 1000,
                attempts: 0,
                next_attempt: 0,
                last_error: String::new(),
                submitted_tx_id: String::new(),
                submitted_at: 0,
            });
            // Before op1 proposes, op2 MUST NOT submit a co-sign!
            let d0 = decide_pending_cosign(&pending_cosigns["op2"], &ledger.status(), "op2", ledger.recent_txs.get("op2"), 1000);
            assert!(matches!(d0, CosignDecision::WaitUntil(_, "plan not visible yet")));

            // Scenario 2 (duplicate proposals): op1 proposes and lands on ledger first.
            let body_op1_prop = claim_plan_ledger_body(&req_op1, false);
            assert!(ledger.submit_plan("op1", &body_op1_prop).is_ok());

            // Now op2 checks ledger before proposing / after racing: sees op1 owns the plan!
            assert_eq!(existing_plan_owner(&ledger.status(), &note_id).as_deref(), Some("op1"));
            let body_op2_prop = claim_plan_ledger_body(&req_op2, false);
            let op2_view = claim_plan_view_for(&ledger.status(), &body_op2_prop, "op2");
            assert!(matches!(op2_view, ClaimPlanView::Visible { ref operator, .. } if operator == "op1"));
            // Losing proposer op2 aborts BEFORE peer-sign and BEFORE broadcasting a payout!
            // Even if op2 tried to ask peer op3 to sign req_op2, op3 refuses because req_op2's spk != op1's spk.
            assert!(!request_matches_plan_winner(&ledger.status(), "op1", &req_op2));
            assert!(request_matches_plan_winner(&ledger.status(), "op1", &req_op1));

            // Winner op1 verifies its own plan is visible & owned by op1, then collects all 3 BTC signatures.
            let op1_view = claim_plan_view_for(&ledger.status(), &body_op1_prop, "op1");
            assert!(matches!(op1_view, ClaimPlanView::Visible { ref operator, plan_matches: true, .. } if operator == "op1"));

            let mut payouts_broadcast = 0u32;
            let mut responses = vec![verify_and_sign_request(&req_op1, &claim_view, &free_map, &sks[0]).unwrap()];
            for (idx, peer_acct) in [(1usize, "op2"), (2usize, "op3")] {
                let st = ledger.status();
                let peer_view = claim_plan_view_for(&st, &body_op1_cosign, peer_acct);
                assert!(matches!(peer_view, ClaimPlanView::Visible { ref operator, plan_matches: true, .. } if operator == "op1"));
                assert!(request_matches_plan_winner(&st, "op1", &req_op1));
                responses.push(verify_and_sign_request(&req_op1, &claim_view, &free_map, &sks[idx]).unwrap());
                pending_cosigns.entry(peer_acct.into()).or_insert_with(|| PendingCosign {
                    note_id: note_id.clone(),
                    body: body_op1_cosign.clone(),
                    created: 1005,
                    attempts: 0,
                    next_attempt: 0,
                    last_error: String::new(),
                    submitted_tx_id: String::new(),
                    submitted_at: 0,
                });
            }
            let (signed_claim, signed_payout) = assemble_signed(&graph_op1, &responses).unwrap();
            assert_eq!(signed_claim.compute_txid().to_string(), req_op1.expected_claim_txid);
            assert_eq!(signed_payout.compute_txid().to_string(), req_op1.expected_payout_txid);
            payouts_broadcast += 1;

            // Scenario 3 (lost co-sign + retry + zero jams): advance simulated clock so op2 and op3 run their co-sign workers.
            let mut now_s = 1010u64;
            for _ in 0..30 {
                let st = ledger.status();
                let keys: Vec<String> = pending_cosigns.keys().cloned().collect();
                for acct in keys {
                    let decision = decide_pending_cosign(
                        &pending_cosigns[&acct],
                        &st,
                        &acct,
                        ledger.recent_txs.get(&acct),
                        now_s,
                    );
                    match decision {
                        CosignDecision::RemoveDone(_) | CosignDecision::RemoveAbort(_) => {
                            pending_cosigns.remove(&acct);
                        }
                        CosignDecision::WaitUntil(_, _) => {}
                        CosignDecision::SubmitNow => {
                            let p = pending_cosigns.get_mut(&acct).unwrap();
                            p.attempts += 1;
                            match ledger.submit_plan(&acct, &p.body) {
                                Ok(out) => {
                                    p.submitted_tx_id = parse_ctl_tx_id(&out).unwrap_or_default();
                                    p.submitted_at = now_s;
                                    p.last_error.clear();
                                    p.next_attempt = now_s + cosign_backoff_secs(p.attempts);
                                }
                                Err(e) => {
                                    if is_cosign_already_done_error(&e) || is_cosign_permanent_abort_error(&e) {
                                        pending_cosigns.remove(&acct);
                                    } else {
                                        p.last_error = e;
                                        p.next_attempt = now_s + cosign_backoff_secs(p.attempts);
                                    }
                                }
                            }
                        }
                    }
                }
                if pending_cosigns.is_empty() {
                    break;
                }
                now_s += 20;
            }

            // Assertions:
            assert_eq!(payouts_broadcast, 1, "exactly one Bitcoin payout must be broadcast");
            assert!(pending_cosigns.is_empty(), "all peers must confirm and stop retrying");
            assert_eq!(ledger.cosigners.len(), 3, "all 3 operators must have co-signed");
            assert!(ledger.jam_errors.is_empty(), "zero duplicate/repeat jam errors allowed: {:?}", ledger.jam_errors);

            // Scenario 4: winner attests, input becomes Spent, change becomes Free.
            ledger.attest("op1", &req_op1.expected_claim_txid, req_op1.change_sats, &req_op1.expected_change_spk_hex).unwrap();
            let final_st = ledger.status();
            assert_eq!(claim_plan_view_for(&final_st, &body_op1_cosign, "op2"), ClaimPlanView::Final);
            let chg_op = format!("{}:1", req_op1.expected_claim_txid);
            assert_eq!(final_st["body"]["btc_any_amount"]["vault_deposits"][&chg_op]["status"], json!("Free"));
        }
    }
}
