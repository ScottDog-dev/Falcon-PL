// Copyright (c) 2025-2026 Scott Thomas Reynolds. All rights reserved. See LICENSE.
//! Operator single-use address enforcement for fronting, payout, and peg-out outputs.

pub use fd_pl_bitvm2::custody_hygiene::{AddressRole, SingleUseAddressRegistry};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn registry_path(home: &Path) -> PathBuf {
    home.join("used_addresses.json")
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Validate the fixed funding address required by the legacy BitVM2 PEG_OUT.
///
/// The coordinator signs PEG_OUT only for P2WSH(<operator public key> OP_CHECKSIG).
/// Substituting an ordinary fresh wallet address creates an output that this
/// coordinator cannot spend. Each legacy withdrawal still creates its own UTXO.
pub fn legacy_fronting_address(
    home: &Path,
    configured: &str,
    operator_pubkey: &str,
    network: &str,
) -> Result<String, String> {
    use sha2::{Digest, Sha256};
    let configured = configured.trim();
    if configured.is_empty() {
        return Err("custody hygiene: empty configured payout address".into());
    }
    let hrp = match network {
        "regtest" => "bcrt",
        "testnet4" | "testnet" | "testnet3" | "signet" => "tb",
        _ => return Err(format!("legacy fronting: unsupported network {network}")),
    };
    let (actual_hrp, version, program) = bech32::segwit::decode(configured)
        .map_err(|e| format!("legacy fronting: payout address must be the operator P2WSH address: {e}"))?;
    if actual_hrp.as_str() != hrp || version.to_u8() != 0 || program.len() != 32 {
        return Err("legacy fronting: payout address must be the operator P2WSH address on this network".into());
    }
    let pk = hex::decode(operator_pubkey.trim())
        .map_err(|_| "legacy fronting: invalid FPL_OP_BTC_PUBKEY".to_string())?;
    if pk.len() != 33 || (pk[0] != 2 && pk[0] != 3) {
        return Err("legacy fronting: FPL_OP_BTC_PUBKEY must be the compressed operator public key".into());
    }
    let mut script = vec![33u8];
    script.extend_from_slice(&pk);
    script.push(0xac); // OP_CHECKSIG
    if program.as_slice() != &Sha256::digest(&script)[..] {
        return Err("legacy fronting: configured payout address does not match the operator key; not sending funds".into());
    }
    let address = configured.to_ascii_lowercase();
    let reg = SingleUseAddressRegistry::load_or_new(&registry_path(home))?;
    if let Some(entry) = reg.used.get(&address) {
        if entry.role != AddressRole::OperatorFronting {
            return Err(format!("legacy fronting: configured address was already used for {:?}; not sending funds", entry.role));
        }
    }
    Ok(address)
}

/// Record the fixed legacy fronting address once, preserving the original entry.
/// Distinct funding transactions create distinct outpoints at this address.
pub fn record_legacy_fronting(home: &Path, address: &str, txid: &str) -> Result<(), String> {
    let p = registry_path(home);
    let mut reg = SingleUseAddressRegistry::load_or_new(&p)?;
    let key = address.trim().to_ascii_lowercase();
    if let Some(entry) = reg.used.get(&key) {
        return if entry.role == AddressRole::OperatorFronting {
            Ok(())
        } else {
            Err(format!("legacy fronting: address already recorded for {:?}", entry.role))
        };
    }
    reg.record_single_use(AddressRole::OperatorFronting, &key, txid, now_unix())?;
    reg.save_atomic(&p)
}

/// Advisory (never blocking) check for a user-chosen peg-out destination.
pub fn pegout_destination_advisory(home: &Path, dest: &str) -> Option<String> {
    SingleUseAddressRegistry::load_or_new(&registry_path(home))
        .ok()
        .and_then(|reg| reg.check_pegout_destination_advisory(dest))
}

/// Enforce and persist single-use operator address allocation (fronting, payout, or change).
/// User-chosen `PegOut` destinations are recorded but never blocked.
pub fn record_operator_address(
    home: &Path,
    role: AddressRole,
    address: &str,
    ref_id: &str,
) -> Result<(), String> {
    let p = registry_path(home);
    let mut reg = SingleUseAddressRegistry::load_or_new(&p)?;
    reg.record_single_use(role, address, ref_id, now_unix())?;
    reg.save_atomic(&p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operator_blocks_reused_fronting_payout_and_pegout_addresses() {
        let dir = std::env::temp_dir().join(format!("fpl-op-hygiene-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        record_operator_address(&dir, AddressRole::OperatorFronting, "tb1qfront1", "w-1").unwrap();
        record_operator_address(&dir, AddressRole::OperatorPayout, "tb1qpay1", "w-1").unwrap();
        record_operator_address(&dir, AddressRole::PegOut, "tb1qpeg1", "w-1").unwrap();

        // Reloading from disk must still block reuse
        assert!(record_operator_address(&dir, AddressRole::OperatorFronting, "tb1qfront1", "w-2").is_err());
        assert!(record_operator_address(&dir, AddressRole::OperatorPayout, "TB1QPAY1", "w-2").is_err());
        // User-chosen PegOut destination may repeat for returning users (never blocks withdrawals)
        assert!(record_operator_address(&dir, AddressRole::PegOut, "tb1qpeg1", "w-2").is_ok());
        // Change output must still be strictly single-use
        record_operator_address(&dir, AddressRole::Change, "tb1qchg1", "w-1").unwrap();
        assert!(record_operator_address(&dir, AddressRole::Change, "TB1QCHG1", "w-2").is_err());

        // The legacy exception does not change the registry or relax other roles.
        record_legacy_fronting(&dir, "tb1qfront1", "w-2").unwrap();
        let reg = SingleUseAddressRegistry::load_or_new(&registry_path(&dir)).unwrap();
        assert_eq!(reg.used["tb1qfront1"].ref_id, "w-1");
        assert!(record_legacy_fronting(&dir, "tb1qchg1", "w-3").is_err());
        assert!(record_legacy_fronting(&dir, "tb1qpeg1", "w-3").is_err());

        assert!(pegout_destination_advisory(&dir, "tb1qpeg1").is_some());
        assert!(pegout_destination_advisory(&dir, "tb1qnever").is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
