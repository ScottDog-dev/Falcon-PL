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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimPlanView {
    NotVisible,
    Visible,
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

fn deposit_state_for_note(dep: &Value, note_id: &str) -> Option<&'static str> {
    let st = &dep["status"];
    if st["Reserved"]["note_id"].as_str() == Some(note_id) {
        return Some("reserved");
    }
    if st["Spent"]["note_id"].as_str() == Some(note_id) {
        return Some("spent");
    }
    None
}

pub fn claim_plan_inputs(body: &Value) -> Vec<String> {
    body["input_outpoints"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(|s| s.to_ascii_lowercase()))
        .collect()
}

/// What the ledger shows about the claim plan for note_id.
pub fn claim_plan_view(status: &Value, note_id: &str, inputs: &[String], claim_txid: &str, change_vout: u64) -> ClaimPlanView {
    if let Some(s) = withdrawal_status(status, note_id) {
        if s != "awaitingpegout" && s != "pegoutposted" {
            return ClaimPlanView::Final;
        }
    }
    let Some(deps) = vault_deposits(status) else {
        return ClaimPlanView::NotVisible;
    };
    let get = |op: &str| deps.get(op).or_else(|| deps.iter().find(|(k, _)| k.eq_ignore_ascii_case(op)).map(|(_, v)| v));
    if !claim_txid.is_empty() && change_vout > 0 {
        let change = format!("{}:{}", claim_txid.to_ascii_lowercase(), change_vout);
        if get(&change).is_some() {
            return ClaimPlanView::Final;
        }
    }
    if inputs.is_empty() {
        return ClaimPlanView::NotVisible;
    }
    let states: Vec<Option<&'static str>> = inputs
        .iter()
        .map(|op| get(op).and_then(|d| deposit_state_for_note(d, note_id)))
        .collect();
    if states.iter().all(|s| *s == Some("spent")) {
        return ClaimPlanView::Final;
    }
    if states.iter().all(|s| s.is_some()) {
        return ClaimPlanView::Visible;
    }
    ClaimPlanView::NotVisible
}

/// Seconds before the next co-sign attempt after attempts tries: 15, 30, 60,
/// 120, 240, then every 300 seconds.
pub fn cosign_backoff_secs(attempts: u32) -> u64 {
    let shift = attempts.saturating_sub(1).min(8);
    (15u64 << shift).min(300)
}

/// A peer's outstanding ledger co-signature for one claim plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingCosign {
    pub note_id: String,
    /// operator_claim_plan body with cosign true.
    pub body: Value,
    pub created: u64,
    #[serde(default)]
    pub attempts: u32,
    #[serde(default)]
    pub next_attempt: u64,
    #[serde(default)]
    pub last_error: String,
}

/// Give up on a co-signature this long after the sign request (the withdrawal
/// refunds after about 48 hours if it is never paid).
pub const COSIGN_MAX_AGE_SECS: u64 = 48 * 3600;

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


    fn plan_status(claim_status: &str, deposits: serde_json::Value) -> serde_json::Value {
        json!({
            "body": {
                "rails": [{"asset": "BTC4", "bitvm2_claims": [{"note_id": "n1", "status": claim_status}]}],
                "btc_any_amount": {"vault_deposits": deposits}
            }
        })
    }

    #[test]
    fn claim_plan_view_tracks_reserved_inputs_and_finality() {
        let inputs = vec!["aa:0".to_string()];
        let free = plan_status("awaiting_pegout", json!({"aa:0": {"status": "Free"}}));
        assert_eq!(claim_plan_view(&free, "n1", &inputs, "cc", 1), ClaimPlanView::NotVisible);

        let other = plan_status("AwaitingPegout", json!({"aa:0": {"status": {"Reserved": {"note_id": "other"}}}}));
        assert_eq!(claim_plan_view(&other, "n1", &inputs, "cc", 1), ClaimPlanView::NotVisible);

        let reserved = plan_status("awaiting_pegout", json!({"aa:0": {"status": {"Reserved": {"note_id": "n1"}}}}));
        assert_eq!(claim_plan_view(&reserved, "n1", &inputs, "cc", 1), ClaimPlanView::Visible);

        let spent = plan_status("awaiting_pegout", json!({"aa:0": {"status": {"Spent": {"note_id": "n1"}}}}));
        assert_eq!(claim_plan_view(&spent, "n1", &inputs, "cc", 1), ClaimPlanView::Final);

        let change = plan_status("awaiting_pegout", json!({
            "aa:0": {"status": {"Reserved": {"note_id": "n1"}}},
            "cc:1": {"status": "Free"}
        }));
        assert_eq!(claim_plan_view(&change, "n1", &inputs, "cc", 1), ClaimPlanView::Final);

        let posted = plan_status("claim_posted", json!({"aa:0": {"status": {"Reserved": {"note_id": "n1"}}}}));
        assert_eq!(claim_plan_view(&posted, "n1", &inputs, "cc", 1), ClaimPlanView::Final);

        let refunded = plan_status("Refunded", json!({}));
        assert_eq!(claim_plan_view(&refunded, "n1", &inputs, "cc", 1), ClaimPlanView::Final);

        assert_eq!(claim_plan_view(&reserved, "n1", &[], "cc", 1), ClaimPlanView::NotVisible);
        assert_eq!(withdrawal_status(&reserved, "n1").as_deref(), Some("awaitingpegout"));
        assert_eq!(withdrawal_status(&reserved, "missing"), None);
    }

    #[test]
    fn claim_plan_view_requires_every_input_reserved() {
        let inputs = vec!["aa:0".to_string(), "bb:1".to_string()];
        let one = plan_status("awaiting_pegout", json!({
            "aa:0": {"status": {"Reserved": {"note_id": "n1"}}},
            "bb:1": {"status": "Free"}
        }));
        assert_eq!(claim_plan_view(&one, "n1", &inputs, "cc", 1), ClaimPlanView::NotVisible);
        let both = plan_status("awaiting_pegout", json!({
            "aa:0": {"status": {"Reserved": {"note_id": "n1"}}},
            "bb:1": {"status": {"Reserved": {"note_id": "n1"}}}
        }));
        assert_eq!(claim_plan_view(&both, "n1", &inputs, "cc", 1), ClaimPlanView::Visible);
    }

    #[test]
    fn cosign_backoff_grows_and_caps_at_five_minutes() {
        let got: Vec<u64> = (1..=8).map(cosign_backoff_secs).collect();
        assert_eq!(got, vec![15, 30, 60, 120, 240, 300, 300, 300]);
        assert_eq!(cosign_backoff_secs(0), 15);
        assert_eq!(cosign_backoff_secs(u32::MAX), 300);
    }

    #[test]
    fn pending_cosign_round_trips_and_reads_inputs() {
        let body = json!({"kind": "operator_claim_plan", "note_id": "n1", "input_outpoints": ["AA:0"], "cosign": true});
        let p = PendingCosign { note_id: "n1".into(), body: body.clone(), created: 5, attempts: 2, next_attempt: 9, last_error: String::new() };
        let raw = serde_json::to_string(&p).unwrap();
        let back: PendingCosign = serde_json::from_str(&raw).unwrap();
        assert_eq!(back, p);
        assert_eq!(claim_plan_inputs(&body), vec!["aa:0".to_string()]);
    }
}
