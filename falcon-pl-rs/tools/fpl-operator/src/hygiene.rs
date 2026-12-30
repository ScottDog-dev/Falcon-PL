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

/// True if `address` has not been used yet by any bridge/operator role.
pub fn address_unused(home: &Path, address: &str) -> Result<bool, String> {
    let reg = SingleUseAddressRegistry::load_or_new(&registry_path(home))?;
    Ok(!reg.is_used(address))
}

/// Pick the operator fronting/payout address for one payout.
///
/// Uses `configured` while it is unused. Once it has been used, asks `fresh` for a new
/// wallet address (never reused by the wallet) and checks that one too. Fails closed if
/// no unused address is available, so a bridge-generated payout address is never reused.
pub fn fresh_operator_address<F>(home: &Path, configured: &str, fresh: F) -> Result<String, String>
where
    F: FnOnce() -> Result<String, String>,
{
    if configured.trim().is_empty() {
        return Err("custody hygiene: empty configured payout address".into());
    }
    if address_unused(home, configured)? {
        return Ok(configured.trim().to_string());
    }
    let new_addr = fresh()?.trim().to_string();
    if new_addr.is_empty() {
        return Err("custody hygiene: wallet returned an empty fresh address".into());
    }
    if !address_unused(home, &new_addr)? {
        return Err(format!("custody hygiene: fresh address {new_addr} was already used"));
    }
    Ok(new_addr)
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

        // Fresh-address selection: configured while unused, then a wallet-fresh address
        let pick = fresh_operator_address(&dir, "tb1qpay1", || Ok("tb1qpay2".into())).unwrap();
        assert_eq!(pick, "tb1qpay2");
        assert!(fresh_operator_address(&dir, "tb1qpay1", || Ok("TB1QPAY1".into())).is_err());
        assert_eq!(fresh_operator_address(&dir, "tb1qpay3", || Err("unused".into())).unwrap(), "tb1qpay3");
        assert!(pegout_destination_advisory(&dir, "tb1qpeg1").is_some());
        assert!(pegout_destination_advisory(&dir, "tb1qnever").is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
