// Copyright (c) 2025-2026 Scott Thomas Reynolds. All rights reserved. See LICENSE.
//! Post-activation BTC withdrawal attestation tooling and read-only claim queries.

use crate::bitvm2_exit::*;
use crate::{Node, TxBody};
use serde_json::{json, Value};

pub const GROTH16_REFUSED: &str =
    "bitvm2: Groth16 attestation refused from the BTC PQ activation height (use sha256-direct-v1)";

/// Canonical key of a bridge-generated deposit output. Standard witness
/// scripts map to their testnet address; anything else keeps its script hex.
pub fn deposit_script_key(spk: &[u8]) -> Result<String, String> {
    if spk.is_empty() {
        return Err("btc4 peg-in: empty deposit script".into());
    }
    if spk.len() == 34 && spk[1] == 0x20 {
        match spk[0] {
            0x51 | 0x52 => return crate::vault::bech32m_testnet(spk[0] - 0x50, &spk[2..]),
            _ => {}
        }
    }
    Ok(format!("script:{}", hex::encode(spk)))
}

/// Proof mode for the next ledger, as reported by the node.
/// Older nodes omit the activation parameter and only support Groth16.
pub fn status_uses_direct(status: &Value) -> Result<bool, String> {
    let b = status.get("body").unwrap_or(status);
    let Some(p) = b.get("btc_pq_attest") else {
        return Ok(false);
    };
    let from = p["from_height"]
        .as_u64()
        .ok_or("btc_pq_attest.from_height missing or invalid")?;
    let tip = b["tip_height"]
        .as_u64()
        .or(b["height"].as_u64())
        .ok_or("status has no height")?;
    Ok(tip.saturating_add(1) >= from)
}

impl Node {
    /// After PQ activation, new attestations must be sha256-direct-v1.
    /// Disputes re-verify stored attestations separately and are unaffected.
    pub fn btc_pq_attestation_refusal(&self, body: &TxBody) -> Option<String> {
        if !self.btc_pq_attest_at(self.tip_height.saturating_add(1)) {
            return None;
        }
        match body {
            TxBody::Bitvm2AttestV2 { attest }
                if attest.proof_system == BITVM2_PROOF_SHA256_DIRECT_V1 => None,
            TxBody::Bitvm2AttestV2 { .. } | TxBody::Bitvm2Attest { .. } => {
                Some(GROTH16_REFUSED.to_string())
            }
            _ => None,
        }
    }

    pub fn btc_pq_status(&self) -> Value {
        json!({
            "from_height": crate::params_v2::btc_pq_attest_from_height(self.cfg.network_id),
            "active": self.btc_pq_attest_at(self.tip_height.saturating_add(1)),
        })
    }

    /// Read-only: the claim leaf and SHA-256 inclusion path for one withdrawal.
    pub fn btc_pq_claim_query(&self, note_id: &str) -> Value {
        match self.btc_pq_claim(note_id) {
            Ok(v) => v,
            Err(e) => {
                let mut v = self.btc_pq_status();
                v["ok"] = json!(false);
                v["error"] = json!(e);
                v
            }
        }
    }

    fn btc_pq_claim(&self, note_id: &str) -> Result<Value, String> {
        if note_id.is_empty() || note_id.len() > fd_pl_bitvm2::pq_direct::MAX_DIRECT_ID_LEN {
            return Err("invalid note id".into());
        }
        let next = self.tip_height.saturating_add(1);
        if !self.btc_pq_attest_at(next) {
            return Err("sha256-direct-v1 is not active yet".into());
        }
        let rail_name = self.bitvm2_rail_for_note(note_id);
        let rail = self.bridge.rail(rail_name)?;
        let c = rail.bitvm2_claims.get(note_id).ok_or("no bitvm2 claim")?;
        if !matches!(c.status, Bitvm2Status::AwaitingPegout | Bitvm2Status::PegoutPosted) {
            return Err("bitvm2 claim not awaiting attest".into());
        }
        let dest = crate::bitvm::dest_h160_from_address(&c.dest)?;
        let (leaves, root) = rail.effective_pq_claim_tree();
        let proof = build_direct_proof(note_id, &dest, c.amount, &leaves)?;
        if sha256_claim_root_hex(&leaves)? != *root {
            return Err("pq claim tree does not match stored root".into());
        }
        let checkpoints: std::collections::BTreeMap<String, String> = rail
            .fpl_checkpoints
            .iter()
            .rev()
            .take(16)
            .map(|(h, x)| (h.to_string(), x.clone()))
            .collect();
        Ok(json!({
            "ok": true,
            "from_height": crate::params_v2::btc_pq_attest_from_height(self.cfg.network_id),
            "active": true,
            "tip_height": self.tip_height,
            "network_id": self.cfg.network_id,
            "asset": rail_name,
            "note_id": note_id,
            "dest": c.dest,
            "open_height": c.open_height,
            "leaf_hex": sha256_claim_leaf_hex(note_id, &dest, c.amount),
            "claim": proof,
            "claim_root": root.as_str(),
            "pq_claim_leaves": leaves.as_slice(),
            "fpl_checkpoints": checkpoints,
            "btc_tip_height": rail.tip_height,
        }))
    }
}

fn unwrap(v: &Value) -> &Value {
    v.get("body").unwrap_or(v)
}

fn arr32(s: &str) -> Result<[u8; 32], String> {
    parse_claim_root_hex(s)
}

/// Bitcoin merkle siblings (internal byte order, bottom-up) for display-order txids.
pub fn bitcoin_merkle_path(txids_display: &[String], index: usize) -> Result<Vec<String>, String> {
    let mut level: Vec<[u8; 32]> = txids_display
        .iter()
        .map(|t| crate::btc_spv::display_to_internal(t))
        .collect::<Result<_, _>>()?;
    if index >= level.len() {
        return Err("tx index out of range".into());
    }
    let mut i = index;
    let mut path = vec![];
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            level.push(*level.last().unwrap());
        }
        path.push(hex::encode(level[i ^ 1]));
        level = level
            .chunks(2)
            .map(|p| {
                let mut b = [0u8; 64];
                b[..32].copy_from_slice(&p[0]);
                b[32..].copy_from_slice(&p[1]);
                crate::btc_spv::hash256(&b)
            })
            .collect();
        i /= 2;
    }
    Ok(path)
}

pub struct DirectTxInput<'a> {
    pub operator: &'a str,
    pub raw_tx_hex: &'a str,
    pub btc_height: u64,
    pub block_txids: &'a [String],
    pub claim_txid_hex: &'a str,
    pub checkpoint_height: Option<u64>,
}

/// Build a complete sha256-direct-v1 TxBody from the node's read-only claim response.
pub fn build_direct_attest_body(claim_response: &Value, t: &DirectTxInput<'_>) -> Result<Value, String> {
    let q = unwrap(claim_response);
    if q["ok"].as_bool() != Some(true) {
        return Err(format!(
            "node did not return a claim: {}",
            q["error"].as_str().unwrap_or("unexpected response")
        ));
    }
    let tip = q["tip_height"].as_u64().ok_or("claim response has no tip_height")?;
    if !status_uses_direct(&json!({
        "tip_height": tip,
        "btc_pq_attest": {"from_height": q["from_height"]},
    }))? {
        return Err("sha256-direct-v1 is not active yet".into());
    }
    let next = tip.saturating_add(1);
    let confs = q["btc_tip_height"].as_u64().unwrap_or(0);
    if confs < t.btc_height || confs - t.btc_height + 1 < BITVM2_PEGOUT_MIN_CONFS {
        return Err(format!("peg-out needs {BITVM2_PEGOUT_MIN_CONFS} Bitcoin confirmations on the ledger"));
    }
    let fetched: PqDirectWithdrawProof =
        serde_json::from_value(q["claim"].clone()).map_err(|e| format!("claim response: {e}"))?;
    let note = q["note_id"].as_str().ok_or("claim response note_id")?;
    let dest = crate::bitvm::dest_h160_from_address(q["dest"].as_str().ok_or("claim response dest")?)?;
    let open = q["open_height"].as_u64().ok_or("claim response open_height")?;
    let mut best: Option<(u64, String)> = None;
    for (h, x) in q["fpl_checkpoints"].as_object().into_iter().flatten() {
        let Ok(h) = h.parse::<u64>() else { continue };
        let Some(x) = x.as_str() else { continue };
        if h < open
            || h.saturating_add(BITVM2_CHECKPOINT_FINALITY) > next
            || t.checkpoint_height.map_or(false, |w| w != h)
        {
            continue;
        }
        if best.as_ref().map_or(true, |(b, _)| h > *b) {
            best = Some((h, x.to_string()));
        }
    }
    let (ckh, ckx) = best.ok_or("no final FPL checkpoint after the burn yet")?;

    let raw = t.raw_tx_hex.trim().to_ascii_lowercase();
    let tx = crate::btc_spv::parse_tx(&crate::btc_spv::hex_decode(&raw)?)?;
    let want = tx.txid_display.to_ascii_lowercase();
    let idx = t
        .block_txids
        .iter()
        .position(|x| x.eq_ignore_ascii_case(&want))
        .ok_or("peg-out not in that block")?;
    let path = bitcoin_merkle_path(t.block_txids, idx)?;
    let (_, dest_spk) = crate::btc_tx::decode_address(q["dest"].as_str().unwrap_or(""))?;
    if !tx.outputs.iter().any(|(sats, spk)| *sats == fetched.amount && *spk == dest_spk) {
        return Err("peg-out does not pay the burn amount to the claim dest".into());
    }
    let leaves: Vec<String> = serde_json::from_value(q["pq_claim_leaves"].clone())
        .map_err(|e| format!("claim response leaves: {e}"))?;
    let stmt = PqWithdrawStatement {
        note_id: note.to_string(),
        dest_h160: dest,
        amount: fetched.amount,
        checkpoint_height: ckh,
        checkpoint_header_hash: checkpoint_header_hash(ckh, &ckx),
        pegout_txid: pegout_txid_bytes(&want)?,
        claim_root: arr32(q["claim_root"].as_str().ok_or("claim response claim_root")?)?,
        operator: t.operator.to_string(),
    };
    let (proof_hex, public_hex, digest) = prove_withdraw_direct_hex(&stmt, &leaves)?;
    if fd_pl_bitvm2::pq_direct::decode_direct_proof_hex(&proof_hex)? != fetched {
        return Err("claim leaf or inclusion path from the node is inconsistent".into());
    }
    if q["leaf_hex"].as_str() != Some(sha256_claim_leaf_hex(note, &dest, fetched.amount).as_str()) {
        return Err("claim leaf hash from the node is inconsistent".into());
    }
    let attest = crate::bridge::Bitvm2AttestV2 {
        proof_system: BITVM2_PROOF_SHA256_DIRECT_V1.to_string(),
        note_id: note.to_string(),
        claim_txid_hex: t.claim_txid_hex.to_ascii_lowercase(),
        checkpoint_height: ckh,
        btc_height: t.btc_height,
        pegout_raw_tx_hex: raw,
        merkle_path: path,
        merkle_index: idx as u32,
        dest_lock_abort_commit_hex: String::new(),
        proof_hex,
        public_hex,
        statement_digest_hex: digest,
    };
    serde_json::to_value(TxBody::Bitvm2AttestV2 { attest }).map_err(|e| e.to_string())
}
