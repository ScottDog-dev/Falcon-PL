// Copyright (c) 2025-2026 Scott Thomas Reynolds. All rights reserved. See LICENSE.
//! Custody hygiene: strict single-use Bitcoin address enforcement for bridge- and
//! operator-generated addresses (deposit vault outputs, operator fronting, operator
//! payouts, and change outputs), while NEVER blocking returning users who reuse
//! their own chosen peg-out destination address.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressRole {
    /// Bridge-generated custody deposit vault address (strict single-use).
    Deposit,
    /// Operator-generated fronting address (strict single-use).
    OperatorFronting,
    /// Operator-generated reimbursement payout address (strict single-use).
    OperatorPayout,
    /// User-chosen withdrawal destination address (advisory only; repeat user withdrawals allowed).
    PegOut,
    /// Bridge/operator change output address (strict single-use).
    Change,
}

impl AddressRole {
    /// True for bridge- and operator-generated custody addresses that must never be reused.
    /// False for user-chosen peg-out destinations, where returning users may withdraw repeatedly.
    pub fn is_strict_single_use(self) -> bool {
        !matches!(self, Self::PegOut)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsedAddressEntry {
    pub role: AddressRole,
    pub ref_id: String,
    pub recorded_at_unix: u64,
}

/// Persistent single-use address registry.
///
/// Bridge- and operator-generated roles (`Deposit`, `OperatorFronting`,
/// `OperatorPayout`, `Change`) are strictly single-use and cannot be reused.
/// User-chosen `PegOut` destinations are allowed to repeat so returning users
/// in the shared pool are never blocked (an advisory warning is available via
/// `check_pegout_destination_advisory`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SingleUseAddressRegistry {
    pub used: BTreeMap<String, UsedAddressEntry>,
}

/// Normalize a Bitcoin address for deduplication: Bech32/Bech32m (bc1/tb1/bcrt1)
/// is case-insensitive so we lowercase it; Base58 is case-sensitive so we trim only.
pub fn normalize_btc_address(addr: &str) -> String {
    let trimmed = addr.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("bc1") || lower.starts_with("tb1") || lower.starts_with("bcrt1") {
        lower
    } else {
        trimmed.to_string()
    }
}

impl SingleUseAddressRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn load_or_new(path: &Path) -> Result<Self, String> {
        if !path.exists() {
            return Ok(Self::new());
        }
        let raw = std::fs::read_to_string(path).map_err(|e| format!("read address registry: {e}"))?;
        serde_json::from_str(&raw).map_err(|e| format!("parse address registry: {e}"))
    }

    pub fn save_atomic(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("mkdir address registry: {e}"))?;
        }
        let tmp = path.with_extension("json.tmp");
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| format!("encode registry: {e}"))?;
        std::fs::write(&tmp, bytes).map_err(|e| format!("write registry tmp: {e}"))?;
        std::fs::rename(&tmp, path).map_err(|e| format!("rename registry: {e}"))?;
        Ok(())
    }

    pub fn is_used(&self, addr: &str) -> bool {
        let key = normalize_btc_address(addr);
        self.used.contains_key(&key)
    }

    /// Strict check for bridge- and operator-generated addresses.
    pub fn check_unused(&self, addr: &str) -> Result<(), String> {
        let key = normalize_btc_address(addr);
        if key.is_empty() {
            return Err("custody hygiene: empty bitcoin address".into());
        }
        if let Some(prev) = self.used.get(&key) {
            return Err(format!(
                "custody hygiene: bitcoin address reuse blocked ({key} already used for {:?} ref={})",
                prev.role, prev.ref_id
            ));
        }
        Ok(())
    }

    /// Non-blocking advisory check for user-chosen peg-out destination addresses.
    /// Returns `Some(warning)` if the user has withdrawn to this address before,
    /// without ever blocking the withdrawal.
    pub fn check_pegout_destination_advisory(&self, addr: &str) -> Option<String> {
        let key = normalize_btc_address(addr);
        self.used.get(&key).map(|prev| {
            format!(
                "advisory: peg-out destination {key} was previously used for {:?} ref={} (allowed for returning users, fresh address recommended for privacy)",
                prev.role, prev.ref_id
            )
        })
    }

    /// Reserve and record an address for `role`.
    ///
    /// - Bridge/operator-generated roles (`Deposit`, `OperatorFronting`, `OperatorPayout`, `Change`)
    ///   fail with `Err` if the address was previously used under ANY role.
    /// - User-chosen `PegOut` destinations are NEVER blocked on repeat use by returning users
    ///   (though a bridge-generated address still cannot be reused for a non-PegOut role).
    pub fn record_single_use(
        &mut self,
        role: AddressRole,
        addr: &str,
        ref_id: &str,
        now_unix: u64,
    ) -> Result<(), String> {
        let key = normalize_btc_address(addr);
        if key.is_empty() {
            return Err("custody hygiene: empty bitcoin address".into());
        }
        if role.is_strict_single_use() {
            self.check_unused(&key)?;
        } else if let Some(prev) = self.used.get(&key) {
            // Returning user withdrawing to the same destination again: allowed.
            if prev.role == AddressRole::PegOut {
                return Ok(());
            }
            // Even if it collided with another entry, do not block a user's peg-out destination;
            // keep the stricter existing entry so bridge-generated roles remain blocked.
            return Ok(());
        }
        self.used.insert(
            key,
            UsedAddressEntry {
                role,
                ref_id: ref_id.to_string(),
                recorded_at_unix: now_unix,
            },
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_bridge_and_operator_reuse_within_and_across_roles_and_case_variants() {
        let mut reg = SingleUseAddressRegistry::new();
        reg.record_single_use(AddressRole::Deposit, "tb1qdepositaddr000000000000000000001", "dep-1", 100)
            .unwrap();
        // Exact reuse blocked
        assert!(reg
            .record_single_use(AddressRole::Deposit, "tb1qdepositaddr000000000000000000001", "dep-2", 101)
            .is_err());
        // Uppercase Bech32 variant blocked
        assert!(reg
            .record_single_use(AddressRole::OperatorFronting, "TB1QDEPOSITADDR000000000000000000001", "op-1", 102)
            .is_err());
        // Operator fronting/payout/change reuse blocked
        reg.record_single_use(AddressRole::OperatorFronting, "tb1qfront001", "w-1", 103).unwrap();
        assert!(reg
            .record_single_use(AddressRole::OperatorFronting, "tb1qfront001", "w-2", 104)
            .is_err());
        reg.record_single_use(AddressRole::OperatorPayout, "tb1qpay001", "w-1", 105).unwrap();
        assert!(reg
            .record_single_use(AddressRole::OperatorPayout, "TB1QPAY001", "w-2", 106)
            .is_err());
        reg.record_single_use(AddressRole::Change, "tb1qchg001", "tx-1", 107).unwrap();
        assert!(reg
            .record_single_use(AddressRole::Change, "tb1qchg001", "tx-2", 108)
            .is_err());
    }

    #[test]
    fn returning_user_pegout_destination_is_allowed_with_advisory() {
        let mut reg = SingleUseAddressRegistry::new();
        let alice_btc = "tb1qalicepersonaldest000000000000001";
        assert!(reg.check_pegout_destination_advisory(alice_btc).is_none());
        reg.record_single_use(AddressRole::PegOut, alice_btc, "w-alice-1", 200).unwrap();
        // Second withdrawal by Alice to her same personal address succeeds, with advisory only
        assert!(reg.check_pegout_destination_advisory(alice_btc).is_some());
        reg.record_single_use(AddressRole::PegOut, alice_btc, "w-alice-2", 201).unwrap();
        reg.record_single_use(AddressRole::PegOut, &alice_btc.to_ascii_uppercase(), "w-alice-3", 202)
            .unwrap();
        // Bridge/operator must still never reuse that address for fronting/payout/deposit
        assert!(reg
            .record_single_use(AddressRole::OperatorFronting, alice_btc, "op-bad", 203)
            .is_err());
    }

    #[test]
    fn persists_atomically_to_disk() {
        let dir = std::env::temp_dir().join(format!("fpl-custody-hygiene-{}", std::process::id()));
        let path = dir.join("used_addresses.json");
        let _ = std::fs::remove_dir_all(&dir);

        let mut reg = SingleUseAddressRegistry::new();
        reg.record_single_use(AddressRole::OperatorPayout, "tb1qpayout00000000000000000000000001", "claim-1", 200)
            .unwrap();
        reg.save_atomic(&path).unwrap();

        let loaded = SingleUseAddressRegistry::load_or_new(&path).unwrap();
        assert!(loaded.is_used("tb1qpayout00000000000000000000000001"));
        assert!(loaded.check_unused("TB1QPAYOUT00000000000000000000000001").is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
