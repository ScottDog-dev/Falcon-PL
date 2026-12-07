// Copyright (c) 2025-2026 Scott Thomas Reynolds. All rights reserved. See LICENSE.
//! Multi-chain links v2: per-chain address format checks for known chain ids
//! (consensus from [`crate::params_v2::external_addrs_v2_from_height`]).
//!
//! Self-contained on purpose: the base58 / bech32 helpers in `btc_tx` serve
//! the bridge, and a later bridge change must never silently change which
//! link txs are valid. Every error starts with `external_addrs:` so
//! `Node::is_permanent_tx_failure` treats a malformed link as permanent.
//!
//! Known chains (testnet4 only for BTC):
//! - `btc`: base58check P2PKH (`m`/`n`, version 0x6f) or P2SH (`2`, 0xc4), or
//!   lowercase bech32 / bech32m with hrp `tb` (BIP173 / BIP350). Mainnet
//!   (`1`, `3`, `bc1`) and regtest (`bcrt1`) are refused.
//! - `eth`, `bnb` (EVM): `0x` + 40 hex. Mixed case must pass EIP-55. The zero
//!   address is refused.
//!
//! Any other chain id keeps the generic v2.10.0 rule
//! ([`crate::validate_external_addr`]), so a new chain needs no new tx kind.

use sha2::{Digest, Sha256};
use sha3::Keccak256;

/// Chain ids with a format check.
pub const KNOWN_LINK_CHAINS: &[&str] = &["btc", "eth", "bnb"];

/// Format check for a non-empty, already generic-validated `address` on
/// normalized `chain`. Unknown chains pass.
pub fn check_known_chain_addr(chain: &str, address: &str) -> Result<(), String> {
    match chain {
        "btc" => check_btc_testnet4(address),
        "eth" | "bnb" => check_evm(chain, address),
        _ => Ok(()),
    }
}

// ── BTC testnet4 ────────────────────────────────────────────────────────────

const B58: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BECH32_CHARSET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_CONST: u32 = 1;
const BECH32M_CONST: u32 = 0x2bc8_30a3;

fn check_btc_testnet4(a: &str) -> Result<(), String> {
    let lower = a.to_ascii_lowercase();
    if lower.starts_with("bc1") || lower.starts_with("bcrt1") {
        return Err("external_addrs: btc must be a testnet4 address (tb1…, m/n…, 2…)".into());
    }
    if lower.starts_with("tb1") {
        if a != lower {
            return Err("external_addrs: btc bech32 address must be lowercase".into());
        }
        return check_tb_bech32(a);
    }
    check_b58_testnet(a)
}

fn b58_decode(s: &str) -> Option<Vec<u8>> {
    let mut acc: Vec<u8> = Vec::new();
    for c in s.bytes() {
        let mut carry = B58.iter().position(|&x| x == c)? as u32;
        for b in acc.iter_mut().rev() {
            let t = (*b as u32) * 58 + carry;
            *b = (t & 0xff) as u8;
            carry = t >> 8;
        }
        while carry > 0 {
            acc.insert(0, (carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let pad = s.bytes().take_while(|&c| c == b'1').count();
    let mut out = vec![0u8; pad];
    out.extend_from_slice(&acc);
    Some(out)
}

fn check_b58_testnet(a: &str) -> Result<(), String> {
    let raw = b58_decode(a).ok_or("external_addrs: btc address is not base58 or bech32")?;
    if raw.len() != 25 {
        return Err("external_addrs: btc base58 address has the wrong length".into());
    }
    let (payload, chk) = raw.split_at(21);
    let h = Sha256::digest(Sha256::digest(payload));
    if chk != &h[..4] {
        return Err("external_addrs: btc base58 checksum mismatch".into());
    }
    match payload[0] {
        0x6f | 0xc4 => Ok(()),
        0x00 | 0x05 => {
            Err("external_addrs: btc must be a testnet4 address (tb1…, m/n…, 2…)".into())
        }
        _ => Err("external_addrs: btc base58 version is not P2PKH/P2SH testnet".into()),
    }
}

fn bech32_polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let mut chk = 1u32;
    for v in values {
        let b = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(*v);
        for (i, g) in GEN.iter().enumerate() {
            if (b >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

fn check_tb_bech32(a: &str) -> Result<(), String> {
    const E: &str = "external_addrs: btc bech32 address is invalid";
    if a.len() > 90 {
        return Err(E.into());
    }
    let (hrp, data) = a.rsplit_once('1').ok_or(E)?;
    if hrp != "tb" || data.len() < 7 {
        return Err(E.into());
    }
    let mut values = Vec::with_capacity(data.len());
    for c in data.bytes() {
        values.push(BECH32_CHARSET.iter().position(|&x| x == c).ok_or(E)? as u8);
    }
    let mut chk_in: Vec<u8> = hrp.bytes().map(|b| b >> 5).collect();
    chk_in.push(0);
    chk_in.extend(hrp.bytes().map(|b| b & 31));
    chk_in.extend_from_slice(&values);
    let pm = bech32_polymod(&chk_in);
    let witver = values[0];
    if witver > 16 {
        return Err(E.into());
    }
    let want = if witver == 0 {
        BECH32_CONST
    } else {
        BECH32M_CONST
    };
    if pm != want {
        return Err("external_addrs: btc bech32 checksum mismatch".into());
    }
    // 5-bit program (between version and checksum) -> bytes, no padding.
    let prog5 = &values[1..values.len() - 6];
    let (mut acc, mut bits, mut prog) = (0u32, 0u32, Vec::new());
    for &v in prog5 {
        acc = (acc << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            prog.push(((acc >> bits) & 0xff) as u8);
        }
    }
    if bits >= 5 || (acc & ((1 << bits) - 1)) != 0 {
        return Err(E.into());
    }
    let ok = if witver == 0 {
        prog.len() == 20 || prog.len() == 32
    } else {
        (2..=40).contains(&prog.len())
    };
    if !ok {
        return Err("external_addrs: btc witness program has the wrong length".into());
    }
    Ok(())
}

// ── EVM (eth, bnb) ──────────────────────────────────────────────────────────

fn check_evm(chain: &str, a: &str) -> Result<(), String> {
    let hex = a
        .strip_prefix("0x")
        .filter(|h| h.len() == 40 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| format!("external_addrs: {chain} address must be 0x + 40 hex"))?;
    if hex.bytes().all(|b| b == b'0') {
        return Err(format!("external_addrs: {chain} zero address refused"));
    }
    let has_upper = hex.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = hex.bytes().any(|b| b.is_ascii_lowercase());
    if has_upper && has_lower {
        let lower = hex.to_ascii_lowercase();
        let h = Keccak256::digest(lower.as_bytes());
        for (i, c) in hex.bytes().enumerate() {
            if !c.is_ascii_alphabetic() {
                continue;
            }
            let nib = (h[i / 2] >> (if i % 2 == 0 { 4 } else { 0 })) & 0x0f;
            if (nib >= 8) != c.is_ascii_uppercase() {
                return Err(format!("external_addrs: {chain} EIP-55 checksum mismatch"));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn btc_testnet4_accepts_and_refuses() {
        // BIP173 / BIP350 vectors (testnet hrp).
        for ok in [
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
            "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7",
            "tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c",
        ] {
            check_known_chain_addr("btc", ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
        // Testnet P2PKH / P2SH (base58check, version 0x6f / 0xc4).
        for ok in [
            "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn",
            "2MzQwSSnBHWHqSAqtTVQ6v47XtaisrJa1Vc",
        ] {
            check_known_chain_addr("btc", ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
        for bad in [
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", // mainnet
            "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2",         // mainnet P2PKH
            "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",         // mainnet P2SH
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsy", // bad checksum
            "TB1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KXPJZSX", // uppercase
            "tb1pw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", // v1 with bech32 checksum
            "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfo",         // bad base58 checksum
            "not-an-address",
        ] {
            assert!(
                check_known_chain_addr("btc", bad).is_err(),
                "{bad} should be refused"
            );
        }
    }

    #[test]
    fn evm_accepts_and_refuses() {
        for ok in [
            "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed",
            "0x5AAEB6053F3E94C9B9A09F33669435E7EF1BEAED",
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
            "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
        ] {
            check_known_chain_addr("eth", ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
            check_known_chain_addr("bnb", ok).unwrap();
        }
        for bad in [
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD", // bad EIP-55
            "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beae",  // 39 hex
            "5aaeb6053f3e94c9b9a09f33669435e7ef1beaed",   // no 0x
            "0X5aaeb6053f3e94c9b9a09f33669435e7ef1beaed", // 0X
            "0x0000000000000000000000000000000000000000", // zero
            "0xzzaeb6053f3e94c9b9a09f33669435e7ef1beaed",
        ] {
            assert!(
                check_known_chain_addr("eth", bad).is_err(),
                "{bad} should be refused"
            );
        }
    }

    #[test]
    fn unknown_chains_pass_through() {
        check_known_chain_addr("xrp", "rwvPAZyzCvbrZeG6W8bSkR8FzdwwCpBqZK").unwrap();
        check_known_chain_addr("sol", "anything-printable").unwrap();
    }
}
