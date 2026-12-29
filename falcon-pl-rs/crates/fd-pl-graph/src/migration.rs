// Copyright (c) 2025-2026 Scott Thomas Reynolds. All rights reserved. See LICENSE.
//! V1 (P2TR-NUMS) -> V2 (BIP-360 P2MR) UTXO migration / sweep planner.
//!
//! When Bitcoin activates BIP-360, existing bridge deposit and operator UTXOs
//! locked in V1 P2TR-NUMS outputs can be swept into V2 BIP-360 P2MR outputs
//! preserving the exact script-tree Merkle root.

use crate::output_scheme::{
    bip360_p2mr_spk, encode_bip360_p2mr_address, Bip360ActivationPolicy, CustodyOutputVersion,
};
use bitcoin::{absolute, transaction, Amount, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use serde::{Deserialize, Serialize};
use std::str::FromStr;

pub const DUST_LIMIT_SATS: u64 = 546;
/// Conservative vbyte estimate per V1 script-path input + V2 P2MR output sweep.
pub const ESTIMATED_SWEEP_VBYTES_PER_UTXO: u64 = 165;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveBridgeUtxo {
    pub txid: String,
    pub vout: u32,
    pub amount_sats: u64,
    pub version: CustodyOutputVersion,
    /// 32-byte hex script-tree Merkle root preserved across V1 -> V2 migration.
    pub merkle_root_hex: String,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SweepItem {
    pub txid: String,
    pub vout: u32,
    pub input_sats: u64,
    pub output_sats: u64,
    pub fee_sats: u64,
    pub from_version: CustodyOutputVersion,
    pub to_version: CustodyOutputVersion,
    pub dest_address: String,
    pub dest_spk_hex: String,
    pub merkle_root_hex: String,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationSweepPlan {
    pub network: String,
    pub dry_run: bool,
    pub bip360_activated: bool,
    pub fee_rate_sat_vb: u64,
    pub items: Vec<SweepItem>,
    pub skipped_already_v2: usize,
    pub total_input_sats: u64,
    pub total_output_sats: u64,
    pub total_fee_sats: u64,
}

/// Plan a V1 P2TR-NUMS -> V2 BIP-360 P2MR sweep.
///
/// Refuses non-dry-run plans when BIP-360 is not activated on `network`.
pub fn plan_v1_to_bip360_sweep(
    utxos: &[ActiveBridgeUtxo],
    network: Network,
    fee_rate_sat_vb: u64,
    policy: Bip360ActivationPolicy,
    current_btc_height: Option<u64>,
    dry_run: bool,
) -> Result<MigrationSweepPlan, String> {
    let allowed = policy.is_p2mr_allowed(network, current_btc_height);
    if !dry_run && !allowed {
        return Err(
            "migration sweep refused: BIP-360 is not activated on this network (use dry_run=true to preview)"
                .into(),
        );
    }
    if fee_rate_sat_vb == 0 {
        return Err("fee_rate_sat_vb must be >= 1".into());
    }

    let mut items = Vec::new();
    let mut skipped_already_v2 = 0usize;
    let mut total_in = 0u64;
    let mut total_out = 0u64;
    let mut total_fee = 0u64;

    for u in utxos {
        if u.version == CustodyOutputVersion::V2Bip360P2mr {
            skipped_already_v2 += 1;
            continue;
        }
        let mr_bytes = hex::decode(u.merkle_root_hex.trim())
            .map_err(|e| format!("bad merkle_root_hex for {}:{}: {e}", u.txid, u.vout))?;
        if mr_bytes.len() != 32 {
            return Err(format!("merkle_root_hex must be 32 bytes for {}:{}", u.txid, u.vout));
        }
        let mut mr = [0u8; 32];
        mr.copy_from_slice(&mr_bytes);

        let fee = ESTIMATED_SWEEP_VBYTES_PER_UTXO.saturating_mul(fee_rate_sat_vb);
        if u.amount_sats <= fee.saturating_add(DUST_LIMIT_SATS) {
            return Err(format!(
                "utxo {}:{} ({} sats) too small to sweep at {} sat/vB (fee={} sats)",
                u.txid, u.vout, u.amount_sats, fee_rate_sat_vb, fee
            ));
        }
        let out_sats = u.amount_sats - fee;
        let spk = bip360_p2mr_spk(&mr);
        let dest_address = encode_bip360_p2mr_address(&mr, network)?;

        total_in = total_in.saturating_add(u.amount_sats);
        total_out = total_out.saturating_add(out_sats);
        total_fee = total_fee.saturating_add(fee);

        items.push(SweepItem {
            txid: u.txid.clone(),
            vout: u.vout,
            input_sats: u.amount_sats,
            output_sats: out_sats,
            fee_sats: fee,
            from_version: CustodyOutputVersion::V1TaprootNums,
            to_version: CustodyOutputVersion::V2Bip360P2mr,
            dest_address,
            dest_spk_hex: hex::encode(spk.as_bytes()),
            merkle_root_hex: hex::encode(mr),
            label: u.label.clone(),
        });
    }

    Ok(MigrationSweepPlan {
        network: format!("{network:?}"),
        dry_run,
        bip360_activated: allowed,
        fee_rate_sat_vb,
        items,
        skipped_already_v2,
        total_input_sats: total_in,
        total_output_sats: total_out,
        total_fee_sats: total_fee,
    })
}

/// Construct an unsigned Bitcoin sweep transaction for a single `SweepItem`.
pub fn build_unsigned_sweep_tx(item: &SweepItem) -> Result<Transaction, String> {
    let txid = Txid::from_str(&item.txid).map_err(|e| format!("bad txid: {e}"))?;
    let spk_bytes = hex::decode(&item.dest_spk_hex).map_err(|e| format!("bad spk hex: {e}"))?;
    let spk = ScriptBuf::from_bytes(spk_bytes);
    Ok(Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid,
                vout: item.vout,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(item.output_sats),
            script_pubkey: spk,
        }],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sweep_plan_blocks_live_before_activation_and_builds_valid_v2_tx() {
        let utxos = vec![
            ActiveBridgeUtxo {
                txid: "aa".repeat(32),
                vout: 0,
                amount_sats: 100_000,
                version: CustodyOutputVersion::V1TaprootNums,
                merkle_root_hex: "11".repeat(32),
                label: "deposit-1".into(),
            },
            ActiveBridgeUtxo {
                txid: "bb".repeat(32),
                vout: 1,
                amount_sats: 50_000,
                version: CustodyOutputVersion::V2Bip360P2mr,
                merkle_root_hex: "22".repeat(32),
                label: "already-v2".into(),
            },
        ];

        // Live sweep refused while BIP-360 is unactivated
        assert!(plan_v1_to_bip360_sweep(
            &utxos,
            Network::Testnet4,
            2,
            Bip360ActivationPolicy::default(),
            None,
            false
        )
        .is_err());

        // Dry-run preview works on Testnet4
        let dry = plan_v1_to_bip360_sweep(
            &utxos,
            Network::Testnet4,
            2,
            Bip360ActivationPolicy::default(),
            None,
            true,
        )
        .unwrap();
        assert_eq!(dry.items.len(), 1);
        assert_eq!(dry.skipped_already_v2, 1);
        assert!(dry.items[0].dest_address.starts_with("tb1z"));
        assert!(dry.items[0].dest_spk_hex.starts_with("5220"));
        assert_eq!(dry.items[0].output_sats, 100_000 - ESTIMATED_SWEEP_VBYTES_PER_UTXO * 2);

        // Unsigned sweep tx constructs cleanly with exact P2MR output
        let tx = build_unsigned_sweep_tx(&dry.items[0]).unwrap();
        assert_eq!(tx.input.len(), 1);
        assert_eq!(tx.output.len(), 1);
        assert_eq!(tx.output[0].script_pubkey.as_bytes()[0], 0x52);
        assert_eq!(tx.output[0].script_pubkey.as_bytes()[1], 0x20);
    }
}
