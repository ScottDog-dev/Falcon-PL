// Copyright (c) 2025-2026 Scott Thomas Reynolds. All rights reserved. See LICENSE.
//! Custody hygiene: strict single-use Bitcoin address enforcement for deposits,
//! operator fronting, operator payouts, peg-outs, and change outputs.
//!
//! Address reuse exposes public keys to long-exposure quantum attacks and links
//! bridge UTXOs. Every role must use a fresh address exactly once.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressRole {
    Deposit,
    OperatorFronting,
    OperatorPayout,
    PegOut,
    Change,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsedAddressEntry {
    pub role: AddressRole,
    pub ref_id: String,
    pub recorded_at_unix: u64,
}

/// Persistent single-use address registry. Once an address is recorded under any
/// role, it can never be reused for the same or any other role.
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

    /// Reserve and record an address for `role`. Fails if already used.
    pub fn record_single_use(
        &mut self,
        role: AddressRole,
        addr: &str,
        ref_id: &str,
        now_unix: u64,
    ) -> Result<(), String> {
        self.check_unused(addr)?;
        let key = normalize_btc_address(addr);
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
    fn blocks_reuse_within_and_across_roles_and_case_variants() {
        let mut reg = SingleUseAddressRegistry::new();
        let dep = "tb1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh";
        reg.record_single_use(AddressRole::Deposit, dep, "req-1", 1000).unwrap();
        // Same address, same role -> blocked
        assert!(reg.record_single_use(AddressRole::Deposit, dep, "req-2", 1001).is_err());
        // Uppercase Bech32 variant -> blocked
        assert!(reg
            .record_single_use(AddressRole::OperatorPayout, &dep.to_ascii_uppercase(), "op-1", 1002)
            .is_err());
        // Fresh addresses for fronting, payout, pegout -> all allowed once
        let front = "tb1p0000000000000000000000000000000000000000000000000000000001";
        let pay = "tb1p0000000000000000000000000000000000000000000000000000000002";
        let pegout = "tb1q00000000000000000000000000000000000003";
        reg.record_single_use(AddressRole::OperatorFronting, front, "claim-1", 1003).unwrap();
        reg.record_single_use(AddressRole::OperatorPayout, pay, "claim-1", 1004).unwrap();
        reg.record_single_use(AddressRole::PegOut, pegout, "claim-1", 1005).unwrap();
        // Reusing any of them fails
        assert!(reg.record_single_use(AddressRole::OperatorFronting, front, "claim-2", 1006).is_err());
        assert!(reg.record_single_use(AddressRole::OperatorPayout, pay, "claim-2", 1007).is_err());
        assert!(reg.record_single_use(AddressRole::PegOut, pegout, "claim-2", 1008).is_err());
    }
}
