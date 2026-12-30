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

/// Enforce and persist single-use operator address allocation (fronting, payout, or peg-out).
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

        let _ = std::fs::remove_dir_all(&dir);
    }
}
