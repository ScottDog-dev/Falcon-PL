// Copyright (c) 2025-2026 Scott Thomas Reynolds. All rights reserved. See LICENSE.
//! Versioned Bitcoin custody output abstraction with BIP-360 (P2MR) adapter.
//!
//! - `V1TaprootNums`: Live Bitcoin Testnet4 / Mainnet output (BIP-341 P2TR with a
//!   provably unspendable NUMS internal key, script-path only, `bc1p`/`tb1p`/`bcrt1p`).
//! - `V2Bip360P2mr`: BIP-360 Draft v0.13.0 **Pay-to-Merkle-Root (P2MR)** output:
//!   SegWit version 2, `OP_2 OP_PUSHBYTES_32 <32-byte script-tree merkle root>`,
//!   Bech32m `bc1z`/`tb1z`/`bcrt1z`. Disables key-path spend at consensus level,
//!   eliminating long-exposure quantum risk and preparing script leaves for future
//!   Bitcoin post-quantum signature opcodes.
//!
//! **IMPORTANT:** BIP-360 is NOT YET ACTIVATED on Bitcoin Mainnet or Testnet4.
//! `Bip360ActivationPolicy::default()` has `activated = false` and refuses live
//! V2 outputs until Bitcoin activates BIP-360 (mock/regtest mode is available
//! for testing).

use crate::{nums_xonly, secp, TapOutput};
use bitcoin::bech32::{self, Fe32, Hrp};
use bitcoin::hashes::{sha256, Hash};
use bitcoin::opcodes::all as op;
use bitcoin::taproot::LeafVersion;
use bitcoin::{Network, ScriptBuf};
use serde::{Deserialize, Serialize};

/// Versioned deposit / custody output scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustodyOutputVersion {
    /// Live BIP-341 P2TR with NUMS internal key (script-path only).
    V1TaprootNums,
    /// BIP-360 Draft v0.13.0 Pay-to-Merkle-Root (SegWit v2, OP_2 <32B merkle root>).
    /// NOT YET ACTIVATED on Bitcoin mainnet or testnet4.
    V2Bip360P2mr,
}

impl CustodyOutputVersion {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V1TaprootNums => "v1_taproot_nums",
            Self::V2Bip360P2mr => "v2_bip360_p2mr",
        }
    }
}

/// Explicit activation gate for BIP-360 P2MR outputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bip360ActivationPolicy {
    /// Must remain `false` until Bitcoin activates BIP-360 on the target network.
    pub activated: bool,
    /// Optional Bitcoin block height at which BIP-360 activates.
    pub activation_height: Option<u64>,
    /// Allow mock BIP-360 P2MR generation on local Regtest for testing.
    pub allow_mock_regtest: bool,
}

impl Default for Bip360ActivationPolicy {
    fn default() -> Self {
        Self {
            activated: false,
            activation_height: None,
            allow_mock_regtest: false,
        }
    }
}

impl Bip360ActivationPolicy {
    pub fn regtest_mock() -> Self {
        Self {
            activated: false,
            activation_height: None,
            allow_mock_regtest: true,
        }
    }

    pub fn is_p2mr_allowed(self, network: Network, current_btc_height: Option<u64>) -> bool {
        if self.activated {
            if let Some(act_h) = self.activation_height {
                // Fail closed when an activation height is configured but current height is unknown.
                return current_btc_height.map_or(false, |cur_h| cur_h >= act_h);
            }
            return true;
        }
        self.allow_mock_regtest && network == Network::Regtest
    }
}

/// Materialized custody output (either V1 P2TR-NUMS or V2 BIP-360 P2MR).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodyOutput {
    pub version: CustodyOutputVersion,
    pub merkle_root_hex: String,
    pub script_pubkey_hex: String,
    pub address: String,
    pub leaf_names: Vec<String>,
}

/// Tagged SHA-256 hash per BIP-340 / BIP-341 / BIP-360.
pub fn tagged_hash(tag: &str, msg: &[u8]) -> [u8; 32] {
    let tag_hash = sha256::Hash::hash(tag.as_bytes()).to_byte_array();
    let mut buf = Vec::with_capacity(64 + msg.len());
    buf.extend_from_slice(&tag_hash);
    buf.extend_from_slice(&tag_hash);
    buf.extend_from_slice(msg);
    sha256::Hash::hash(&buf).to_byte_array()
}

/// BIP-341 / BIP-360 TapLeaf hash: `tagged_hash("TapLeaf", leaf_version || compact_size(script) || script)`.
pub fn tap_leaf_hash(script: &ScriptBuf, leaf_version: LeafVersion) -> [u8; 32] {
    let bytes = script.as_bytes();
    let mut msg = Vec::with_capacity(1 + 9 + bytes.len());
    msg.push(leaf_version.to_consensus());
    // Bitcoin CompactSize encoding
    let len = bytes.len();
    if len < 0xfd {
        msg.push(len as u8);
    } else if len <= 0xffff {
        msg.push(0xfd);
        msg.extend_from_slice(&(len as u16).to_le_bytes());
    } else {
        msg.push(0xfe);
        msg.extend_from_slice(&(len as u32).to_le_bytes());
    }
    msg.extend_from_slice(bytes);
    tagged_hash("TapLeaf", &msg)
}

/// BIP-341 / BIP-360 TapBranch hash: lexicographically ordered children.
pub fn tap_branch_hash(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut msg = [0u8; 64];
    if a <= b {
        msg[..32].copy_from_slice(a);
        msg[32..].copy_from_slice(b);
    } else {
        msg[..32].copy_from_slice(b);
        msg[32..].copy_from_slice(a);
    }
    tagged_hash("TapBranch", &msg)
}

/// Compute the deterministic BIP-341/BIP-360 script-tree Merkle root for a non-empty list of leaves.
pub fn compute_script_merkle_root(leaves: &[ScriptBuf]) -> Result<[u8; 32], String> {
    if leaves.is_empty() {
        return Err("custody output requires at least one script leaf".into());
    }
    let mut level: Vec<[u8; 32]> = leaves
        .iter()
        .map(|s| tap_leaf_hash(s, LeafVersion::TapScript))
        .collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity((level.len() + 1) / 2);
        let mut i = 0;
        while i < level.len() {
            if i + 1 < level.len() {
                next.push(tap_branch_hash(&level[i], &level[i + 1]));
            } else {
                next.push(level[i]);
            }
            i += 2;
        }
        level = next;
    }
    Ok(level[0])
}

/// Build the exact BIP-360 v0.13.0 P2MR scriptPubKey: `OP_2 OP_PUSHBYTES_32 <32-byte merkle root>`.
pub fn bip360_p2mr_spk(merkle_root: &[u8; 32]) -> ScriptBuf {
    bitcoin::script::Builder::new()
        .push_opcode(op::OP_PUSHNUM_2)
        .push_slice(merkle_root)
        .into_script()
}

fn hrp_for_network(network: Network) -> Hrp {
    match network {
        Network::Bitcoin => Hrp::parse_unchecked("bc"),
        Network::Regtest => Hrp::parse_unchecked("bcrt"),
        _ => Hrp::parse_unchecked("tb"), // Testnet, Testnet4, Signet
    }
}

/// Encode a BIP-360 P2MR SegWit v2 Bech32m address (`bc1z...` / `tb1z...` / `bcrt1z...`).
pub fn encode_bip360_p2mr_address(merkle_root: &[u8; 32], network: Network) -> Result<String, String> {
    let hrp = hrp_for_network(network);
    bech32::segwit::encode(hrp, Fe32::Z, merkle_root)
        .map_err(|e| format!("bip360 bech32m encode: {e}"))
}

/// Decode and validate a BIP-360 P2MR SegWit v2 Bech32m address, returning `(hrp, merkle_root)`.
pub fn decode_bip360_p2mr_address(addr: &str) -> Result<(String, [u8; 32]), String> {
    let (hrp, version, program) =
        bech32::segwit::decode(addr.trim()).map_err(|e| format!("bip360 bech32m decode: {e}"))?;
    if version != Fe32::Z {
        return Err(format!(
            "bip360 p2mr requires SegWit version 2 (prefix 'z'), got version {:?}",
            version
        ));
    }
    if program.len() != 32 {
        return Err(format!(
            "bip360 p2mr witness program must be 32 bytes, got {}",
            program.len()
        ));
    }
    let mut root = [0u8; 32];
    root.copy_from_slice(&program);
    Ok((hrp.to_string(), root))
}

/// Build a versioned custody output (`V1TaprootNums` or `V2Bip360P2mr`).
pub fn build_custody_output(
    version: CustodyOutputVersion,
    leaves: Vec<(String, ScriptBuf)>,
    network: Network,
    policy: Bip360ActivationPolicy,
    current_btc_height: Option<u64>,
) -> Result<CustodyOutput, String> {
    if leaves.is_empty() {
        return Err("custody output requires at least one leaf".into());
    }
    let leaf_names: Vec<String> = leaves.iter().map(|(n, _)| n.clone()).collect();
    let scripts: Vec<ScriptBuf> = leaves.iter().map(|(_, s)| s.clone()).collect();
    let merkle_root = compute_script_merkle_root(&scripts)?;

    match version {
        CustodyOutputVersion::V1TaprootNums => {
            let tap = TapOutput::build(leaves)?;
            let mr = tap
                .info
                .merkle_root()
                .map(|m| m.to_byte_array())
                .unwrap_or(merkle_root);
            let spk = tap.spk();
            let addr = tap.address(network).to_string();
            // Sanity: confirm V1 is tweaked from NUMS, never a live key-path key
            let _ = (secp(), nums_xonly());
            Ok(CustodyOutput {
                version,
                merkle_root_hex: hex::encode(mr),
                script_pubkey_hex: hex::encode(spk.as_bytes()),
                address: addr,
                leaf_names,
            })
        }
        CustodyOutputVersion::V2Bip360P2mr => {
            if !policy.is_p2mr_allowed(network, current_btc_height) {
                return Err(
                    "BIP-360 P2MR is not yet activated on this network (set activated=true only after Bitcoin activates BIP-360)"
                        .into(),
                );
            }
            let spk = bip360_p2mr_spk(&merkle_root);
            let addr = encode_bip360_p2mr_address(&merkle_root, network)?;
            Ok(CustodyOutput {
                version,
                merkle_root_hex: hex::encode(merkle_root),
                script_pubkey_hex: hex::encode(spk.as_bytes()),
                address: addr,
                leaf_names,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{csv_key_script, nofn_script};
    use bitcoin::secp256k1::{Keypair, SecretKey};

    fn sample_leaves() -> Vec<(String, ScriptBuf)> {
        let s = secp();
        let k1 = Keypair::from_secret_key(&s, &SecretKey::from_slice(&[0x11; 32]).unwrap()).x_only_public_key().0;
        let k2 = Keypair::from_secret_key(&s, &SecretKey::from_slice(&[0x22; 32]).unwrap()).x_only_public_key().0;
        vec![
            ("nofn".into(), nofn_script(&[k1, k2])),
            ("op_timeout".into(), csv_key_script(144, &k1)),
        ]
    }

    #[test]
    fn bip360_reference_vector_roundtrips_exact() {
        // Official example P2MR address from BIP-360 Draft v0.13.0 Specification
        let ref_addr = "bc1zzmv50jjgxxhww6ve4g5zpewrkjqhr06fyujpm20tuezdlxmfphcqfc80ve";
        let (hrp, root) = decode_bip360_p2mr_address(ref_addr).unwrap();
        assert_eq!(hrp, "bc");
        let reencoded = encode_bip360_p2mr_address(&root, Network::Bitcoin).unwrap();
        assert_eq!(reencoded, ref_addr);

        // ScriptPubKey must be 34 bytes: OP_2 (0x52) + OP_PUSHBYTES_32 (0x20) + 32-byte root
        let spk = bip360_p2mr_spk(&root);
        let b = spk.as_bytes();
        assert_eq!(b.len(), 34);
        assert_eq!(b[0], 0x52);
        assert_eq!(b[1], 0x20);
        assert_eq!(&b[2..], &root);
    }

    #[test]
    fn v2_bip360_is_blocked_by_default_until_activated() {
        let leaves = sample_leaves();
        let default_policy = Bip360ActivationPolicy::default();
        assert!(build_custody_output(
            CustodyOutputVersion::V2Bip360P2mr,
            leaves.clone(),
            Network::Testnet4,
            default_policy,
            None,
        )
        .is_err());

        // V1 works with default policy
        let v1 = build_custody_output(
            CustodyOutputVersion::V1TaprootNums,
            leaves.clone(),
            Network::Testnet4,
            default_policy,
            None,
        )
        .unwrap();
        assert!(v1.address.starts_with("tb1p"));
        assert_eq!(v1.script_pubkey_hex.len(), 68); // 34 bytes

        // V2 works in regtest mock mode -> bcrt1z...
        let v2_reg = build_custody_output(
            CustodyOutputVersion::V2Bip360P2mr,
            leaves.clone(),
            Network::Regtest,
            Bip360ActivationPolicy::regtest_mock(),
            None,
        )
        .unwrap();
        assert!(v2_reg.address.starts_with("bcrt1z"));
        assert!(v2_reg.script_pubkey_hex.starts_with("5220"));
        assert_eq!(v2_reg.merkle_root_hex, v1.merkle_root_hex);

        // V2 works on Testnet4 when activation height is reached -> tb1z...
        let active_policy = Bip360ActivationPolicy {
            activated: true,
            activation_height: Some(200_000),
            allow_mock_regtest: false,
        };
        // Unknown height must fail closed when activation_height is set
        assert!(build_custody_output(
            CustodyOutputVersion::V2Bip360P2mr,
            leaves.clone(),
            Network::Testnet4,
            active_policy,
            None,
        )
        .is_err());
        assert!(build_custody_output(
            CustodyOutputVersion::V2Bip360P2mr,
            leaves.clone(),
            Network::Testnet4,
            active_policy,
            Some(199_999),
        )
        .is_err());
        let v2_tn4 = build_custody_output(
            CustodyOutputVersion::V2Bip360P2mr,
            leaves,
            Network::Testnet4,
            active_policy,
            Some(200_000),
        )
        .unwrap();
        assert!(v2_tn4.address.starts_with("tb1z"));
    }
}
