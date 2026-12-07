// Copyright (c) 2025-2026 Scott Thomas Reynolds. All rights reserved. See LICENSE.
//! Multi-chain links v2 activation (`external_addrs_v2_from_height`): before
//! the height a node behaves exactly like 2.11.21 (no `SetExternalAddrsBatch`,
//! single links keep the generic v2.10.0 rule, same state root); from it the
//! batch kind applies atomically, can be an account's first signed tx, and
//! known chains (btc testnet4, eth/bnb) get format checks on both kinds.

use super::*;
use crate::params_v2::*;

const NID: u32 = NETWORK_ID_PUBLIC_TESTNET_2300;
/// A tip past every live 2300 gate (2.10.0 external addrs, key bind, ...).
const TIP: u64 = 2_000_000;
/// Test-only v2 height (2300 ships `u64::MAX` until Scott sets it).
const HV2: u64 = TIP + 10;

const BTC: &str = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
const BTC2: &str = "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn";
const ETH: &str = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
const XRP: &str = "rwvPAZyzCvbrZeG6W8bSkR8FzdwwCpBqZK";

fn node(tip: u64) -> (Node, KeyRing) {
    let mut keys = KeyRing::new(CryptoScheme::Falcon512);
    keys.generate_id("alice");
    let mut n = Node::new(
        "v1",
        ChainConfig {
            scheme: CryptoScheme::Falcon512,
            network_id: NID,
            pack_budget_ms: 0,
            min_fee: 0,
            ..ChainConfig::default()
        },
        KeyRing::new(CryptoScheme::Falcon512),
        &[
            ("alice".into(), 1_000_000),
            ("bob".into(), 1_000_000),
            ("faucet".into(), 1_000_000),
        ],
    );
    n.keys.generate_id("faucet");
    // Production 2300 value (activation at 1,110,000).
    assert_eq!(
        n.external_addrs_v2_from_height,
        TESTNET_2300_EXTERNAL_ADDRS_V2_FROM_HEIGHT
    );
    n.external_addrs_v2_from_height = HV2;
    n.tip_height = tip;
    let mut a = n.state.get("alice");
    a.meta.public_key = keys.public_hex("alice").unwrap();
    n.state.accounts.insert("alice".into(), a);
    let mut f = n.state.get("faucet");
    f.meta.public_key = n.keys.public_hex("faucet").unwrap();
    n.state.accounts.insert("faucet".into(), f);
    (n, keys)
}

fn batch(pairs: &[(&str, &str)]) -> TxBody {
    TxBody::SetExternalAddrsBatch {
        addrs: pairs
            .iter()
            .map(|(c, a)| ((*c).to_string(), (*a).to_string()))
            .collect(),
    }
}

fn sign(keys: &KeyRing, n: &Node, body: TxBody) -> Tx {
    Tx::sign_body(
        keys,
        "alice",
        n.state.get("alice").sequence,
        "",
        0,
        2,
        NID,
        body,
    )
    .unwrap()
}

#[test]
fn v2_height_on_2300_and_off_elsewhere_unless_env() {
    assert_eq!(TESTNET_2300_EXTERNAL_ADDRS_V2_FROM_HEIGHT, 1_110_000);
    assert_eq!(external_addrs_v2_from_height(NID), 1_110_000);
    // Later than the last armed 2300 activation.
    assert!(TESTNET_2300_EXTERNAL_ADDRS_V2_FROM_HEIGHT > TESTNET_2300_LEND_LIVE_PRICE_FROM_HEIGHT);
    if std::env::var("FPL_EXTERNAL_ADDRS_V2_FROM_HEIGHT").is_err() {
        assert_eq!(external_addrs_v2_from_height(1), u64::MAX);
    }
    // The 2.10.0 gate it builds on is unchanged.
    assert_eq!(
        external_addrs_from_height(NID),
        TESTNET_2300_V2_10_FROM_HEIGHT
    );
}

#[test]
fn batch_refused_before_activation_without_side_effects() {
    let (mut n, keys) = node(HV2 - 2); // open height HV2 - 1
    let tx = sign(&keys, &n, batch(&[("btc", BTC), ("eth", ETH)]));
    assert!(n.external_addrs_v2_tx_pre_activation(&tx));
    assert!(
        n.v3_deposit_pre_activation(&tx),
        "never relayed / exported before HV2"
    );
    let root = n.state.root();
    let before = n.state.get("alice");
    assert_eq!(
        n.submit_tx(tx.clone()).unwrap_err(),
        EXTERNAL_ADDRS_V2_NOT_ACTIVE
    );
    assert!(n.mempool.is_empty());
    assert_eq!(
        n.apply_protocol_tx(&tx).unwrap_err(),
        EXTERNAL_ADDRS_V2_NOT_ACTIVE
    );
    assert_eq!(n.state.root(), root);
    let after = n.state.get("alice");
    assert_eq!(
        (after.balance, after.sequence),
        (before.balance, before.sequence)
    );
    assert!(after.external_addrs.is_empty());
    assert!(!Node::is_permanent_tx_failure(EXTERNAL_ADDRS_V2_NOT_ACTIVE));
}

#[test]
fn single_links_keep_the_generic_rule_before_activation() {
    // Same as 2.11.21: a non-testnet4 / malformed address still links pre-HV2.
    let (mut n, keys) = node(HV2 - 2);
    let tx = sign(
        &keys,
        &n,
        TxBody::SetExternalAddrs {
            chain: "eth".into(),
            address: "0xnot-hex".into(),
        },
    );
    assert!(n.submit_tx(tx.clone()).unwrap());
    n.apply_protocol_tx(&tx).unwrap();
    assert_eq!(
        n.state
            .get("alice")
            .external_addrs
            .get("eth")
            .map(String::as_str),
        Some("0xnot-hex")
    );
}

#[test]
fn batch_applies_atomically_from_activation() {
    let (mut n, keys) = node(HV2 - 1); // open height HV2
    let root = n.state.root();
    let seq0 = n.state.get("alice").sequence;
    let tx = sign(
        &keys,
        &n,
        batch(&[("btc", BTC), ("ETH", ETH), ("xrp", XRP)]),
    );
    assert!(!n.external_addrs_v2_tx_pre_activation(&tx));
    assert!(n.submit_tx(tx.clone()).unwrap());
    n.apply_protocol_tx(&tx).unwrap();
    let a = n.state.get("alice");
    assert_eq!(a.external_addrs.get("btc").map(String::as_str), Some(BTC));
    assert_eq!(
        a.external_addrs.get("eth").map(String::as_str),
        Some(ETH),
        "chain id normalized"
    );
    assert_eq!(
        a.external_addrs.get("xrp").map(String::as_str),
        Some(XRP),
        "unknown chain accepted"
    );
    assert_eq!(a.sequence, seq0 + 1);
    assert_ne!(n.state.root(), root);

    // Update one, remove one, in a single tx.
    let tx2 = sign(&keys, &n, batch(&[("btc", BTC2), ("xrp", "")]));
    n.apply_protocol_tx(&tx2).unwrap();
    let a = n.state.get("alice");
    assert_eq!(a.external_addrs.get("btc").map(String::as_str), Some(BTC2));
    assert!(!a.external_addrs.contains_key("xrp"));
    assert_eq!(a.external_addrs.len(), 2);

    // One bad entry refuses the whole batch: nothing changes, no fee, no sequence.
    let before = n.state.get("alice");
    let bad = sign(
        &keys,
        &n,
        batch(&[
            ("btc", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"),
            ("sol", "x"),
        ]),
    );
    let e = n.submit_tx(bad.clone()).unwrap_err();
    assert!(e.starts_with("external_addrs:"), "{e}");
    assert!(Node::is_permanent_tx_failure(&e));
    assert!(n
        .apply_protocol_tx(&bad)
        .unwrap_err()
        .starts_with("external_addrs:"));
    let after = n.state.get("alice");
    assert_eq!(after.external_addrs, before.external_addrs);
    assert_eq!(
        (after.balance, after.sequence),
        (before.balance, before.sequence)
    );
}

#[test]
fn batch_shape_and_limit_rules() {
    let (mut n, keys) = node(HV2 - 1);
    // Empty batch.
    let e = n.submit_tx(sign(&keys, &n, batch(&[]))).unwrap_err();
    assert!(e.contains("at least one chain"), "{e}");
    // Two keys that normalize to the same chain.
    let e = n
        .submit_tx(sign(&keys, &n, batch(&[("btc", BTC), ("BTC", BTC2)])))
        .unwrap_err();
    assert!(e.contains("named twice"), "{e}");
    // More than 8 entries in one batch.
    let nine: Vec<(String, String)> = (0..9)
        .map(|i| (format!("c{i}"), "addr".to_string()))
        .collect();
    let body = TxBody::SetExternalAddrsBatch {
        addrs: nine.into_iter().collect(),
    };
    assert!(n
        .submit_tx(sign(&keys, &n, body))
        .unwrap_err()
        .contains("more than 8"));
    // Account total stays capped at 8 (limit unchanged).
    let eight: Vec<(String, String)> = (0..8)
        .map(|i| (format!("c{i}"), "addr".to_string()))
        .collect();
    let fill = sign(
        &keys,
        &n,
        TxBody::SetExternalAddrsBatch {
            addrs: eight.into_iter().collect(),
        },
    );
    n.apply_protocol_tx(&fill).unwrap();
    assert_eq!(
        n.state.get("alice").external_addrs.len(),
        MAX_EXTERNAL_ADDRS_PER_ACCOUNT
    );
    let over = sign(&keys, &n, batch(&[("btc", BTC)]));
    assert!(n.apply_protocol_tx(&over).unwrap_err().contains("max 8"));
    // Swap in: remove one and add one in the same batch fits.
    let swap = sign(&keys, &n, batch(&[("c0", ""), ("btc", BTC)]));
    n.apply_protocol_tx(&swap).unwrap();
    assert_eq!(
        n.state
            .get("alice")
            .external_addrs
            .get("btc")
            .map(String::as_str),
        Some(BTC)
    );
}

#[test]
fn single_links_get_format_checks_from_activation() {
    let (mut n, keys) = node(HV2 - 1);
    for (chain, bad) in [
        ("eth", "0xnot-hex"),
        ("btc", "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2"),
        ("bnb", "0x0000000000000000000000000000000000000000"),
    ] {
        let tx = sign(
            &keys,
            &n,
            TxBody::SetExternalAddrs {
                chain: chain.into(),
                address: bad.into(),
            },
        );
        assert!(
            n.submit_tx(tx.clone())
                .unwrap_err()
                .starts_with("external_addrs:"),
            "{chain} {bad}"
        );
        assert!(n.apply_protocol_tx(&tx).is_err());
    }
    let ok = sign(
        &keys,
        &n,
        TxBody::SetExternalAddrs {
            chain: "eth".into(),
            address: ETH.into(),
        },
    );
    n.apply_protocol_tx(&ok).unwrap();
    // Removing a link never needs a valid format.
    let clear = sign(
        &keys,
        &n,
        TxBody::SetExternalAddrs {
            chain: "eth".into(),
            address: String::new(),
        },
    );
    n.apply_protocol_tx(&clear).unwrap();
    assert!(n.state.get("alice").external_addrs.is_empty());
}

#[test]
fn batch_can_be_the_first_signed_tx_of_a_committed_account() {
    let (mut n, _) = node(HV2 - 1);
    let mut user = KeyRing::new(CryptoScheme::Falcon512);
    user.generate_id("newuser");
    let pk = user.public_hex("newuser").unwrap();
    let commit = key_commit_hash(&pk).unwrap();
    let fund = Tx::sign_body(
        &n.keys,
        "faucet",
        n.state.get("faucet").sequence,
        "newuser",
        2_000,
        2,
        NID,
        TxBody::PayToKey { key_hash: commit },
    )
    .unwrap();
    n.apply_protocol_tx(&fund).unwrap();
    assert!(n.state.get("newuser").meta.public_key.is_empty());

    let first = Tx::sign_body(
        &user,
        "newuser",
        0,
        "",
        0,
        2,
        NID,
        batch(&[("btc", BTC), ("eth", ETH)]),
    )
    .unwrap();
    assert!(n.submit_tx(first.clone()).unwrap());
    n.apply_protocol_tx(&first).unwrap();
    let a = n.state.get("newuser");
    assert_eq!(a.meta.public_key, pk, "first-seen key bound by the batch");
    assert_eq!(a.external_addrs.len(), 2);
    assert_eq!(a.balance, 2_000 - 2);

    // A different key still cannot take a committed account via the batch.
    let mut atk = KeyRing::new(CryptoScheme::Falcon512);
    atk.generate_id("victim2");
    let fund2 = Tx::sign_body(
        &n.keys,
        "faucet",
        n.state.get("faucet").sequence,
        "victim2",
        100,
        2,
        NID,
        TxBody::PayToKey {
            key_hash: "ab".repeat(32),
        },
    )
    .unwrap();
    n.apply_protocol_tx(&fund2).unwrap();
    let evil = Tx::sign_body(&atk, "victim2", 0, "", 0, 2, NID, batch(&[("eth", ETH)])).unwrap();
    assert!(n.submit_tx(evil.clone()).is_err());
    assert!(n.apply_protocol_tx(&evil).is_err());
    assert!(n.state.get("victim2").external_addrs.is_empty());
}

#[test]
fn batch_json_kind_and_state_bytes_unchanged_while_unused() {
    let body = batch(&[("btc", BTC)]);
    let j = serde_json::to_value(&body).unwrap();
    assert_eq!(j["kind"], "set_external_addrs_batch");
    let back: TxBody = serde_json::from_value(j).unwrap();
    assert_eq!(back, body);
    // An account that never links serializes exactly as before.
    let (n, _) = node(HV2 - 1);
    let json = serde_json::to_string(&n.state.get("alice")).unwrap();
    assert!(!json.contains("external_addrs"), "{json}");
}

#[test]
fn status_reports_the_activation_height_for_the_seat_roll_check() {
    let (mut n, _) = node(0);
    n.external_addrs_v2_from_height = TESTNET_2300_EXTERNAL_ADDRS_V2_FROM_HEIGHT;
    let st = n.status_json();
    assert_eq!(st["external_addrs_v2_from_height"], 1_110_000);
}
