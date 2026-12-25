// Copyright (c) 2025-2026 Scott Thomas Reynolds. All rights reserved. See LICENSE.
//! In-process multi-validator demo.
//!   cargo run -p fd-pl --bin falcon-pl-demo -- --nodes 6 --scheme falcon-512 --heights 8 --qc-v4-height 1 --mmr-activation-height 4 --checkpoint-epoch-len 4

use clap::Parser;
use fd_pl::checkpoint::{
    draw_checkpoint_committee, sign_checkpoint, verify_checkpoint, DailyCheckpoint,
};
use fd_pl::crypto::CryptoScheme;
use fd_pl::qc_header::committee_root_for_ids;
use fd_pl::{ChainConfig, Network, NETWORK_NAME};

#[derive(Parser, Debug)]
struct Args {
    #[arg(long, default_value_t = 5)]
    nodes: usize,
    #[arg(long, default_value_t = 40)]
    txs: usize,
    #[arg(long, default_value_t = 6)]
    heights: u64,
    #[arg(long, default_value_t = 8)]
    max_txs_per_ledger: usize,
    #[arg(long, default_value = "hmac")]
    scheme: String,
    #[arg(long, default_value_t = 0)]
    qc_v4_height: u64,
    #[arg(long, default_value_t = 0)]
    mmr_activation_height: u64,
    #[arg(long, default_value_t = 0)]
    checkpoint_epoch_len: u64,
}

fn main() {
    let args = Args::parse();
    let scheme = CryptoScheme::parse(&args.scheme).expect("scheme hmac|falcon-512");
    let cfg = ChainConfig {
        network_id: 9101,
        max_txs_per_ledger: args.max_txs_per_ledger,
        pack_budget_ms: 0,
        pong_window_ms: 5_000,
        confirm_depth: 3,
        slash_equivocation: 100,
        scheme,
        soft_ok_votes: 3,
        hard_ok_ratio: 0.6,
        progress_timeout_ms: 1_000,
        max_mempool_txs: 50_000,
        ..Default::default()
    };

    let val_ids: Vec<String> = (1..=args.nodes).map(|i| format!("v{i}")).collect();
    let val_refs: Vec<&str> = val_ids.iter().map(|s| s.as_str()).collect();
    let users = vec![
        ("alice".into(), 10_000_000u64),
        ("bob".into(), 10_000_000u64),
        ("carol".into(), 10_000_000u64),
        ("dave".into(), 10_000_000u64),
    ];

    let mut net = Network::bootstrap(&val_refs, 1_000, &users, cfg);
    if args.qc_v4_height > 0 {
        for n in net.nodes.values_mut() {
            n.qc_header_version = 4;
            n.qc_start_height = args.qc_v4_height;
            n.header_mmr_from_height = args.mmr_activation_height;
        }
    }

    println!("=== {NETWORK_NAME} ===");
    println!(
        "scheme={} validators={} max_txs/ledger={} qc_v4={} mmr_act={} cp_epoch={}",
        scheme.as_str(),
        args.nodes,
        args.max_txs_per_ledger,
        args.qc_v4_height,
        args.mmr_activation_height,
        args.checkpoint_epoch_len
    );

    let refill = std::env::var("FM35_REFILL").is_ok();
    for i in 0..args.txs {
        let (from, to) = match i % 4 {
            0 => ("alice", "bob"),
            1 => ("bob", "carol"),
            2 => ("carol", "dave"),
            _ => ("dave", "alice"),
        };
        if let Err(e) = net.payment(from, to, 10, 2) {
            eprintln!("submit: {e}");
        }
    }

    let mut cp_epoch: u64 = 0;
    let mut cp_committee: Vec<String> = Vec::new();
    let mut cp_committee_root = String::new();
    if args.checkpoint_epoch_len > 0 {
        let n0 = net.nodes.values().next().unwrap();
        cp_committee = draw_checkpoint_committee(9101, 0, &n0.tip_hash, &n0.validators);
        cp_committee_root = committee_root_for_ids(&cp_committee, &n0.keys).expect("cp root");
        println!("checkpoint_committee[epoch=0]={:?} root={}..", cp_committee, &cp_committee_root[..16]);
    }

    for _k in 0..args.heights {
        if refill && _k % 4 == 0 {
            for i in 0..64 {
                let (from, to) = match i % 4 { 0 => ("alice", "bob"), 1 => ("bob", "carol"), 2 => ("carol", "dave"), _ => ("dave", "alice") };
                let _ = net.payment(from, to, 1, 2);
            }
        }
        net.tick_all(100);
        match net.seal_next_height() {
            Ok(r) => {
                let n0 = net.nodes.values().next().unwrap();
                let led = n0.chain.last().unwrap();
                let seal_tag = if !led.header_mmr_root.is_empty() { "v5-mmr" } else if led.is_v4() { "v4" } else { "v3" };
                println!(
                    "h={} seal={} packer={} txs={} mmr_leaves={} header_mmr_root={}",
                    r.height,
                    seal_tag,
                    r.packer,
                    r.n_txs,
                    n0.header_mmr.leaves,
                    if led.header_mmr_root.is_empty() { "-" } else { &led.header_mmr_root[..16] }
                );
                if args.checkpoint_epoch_len > 0 && r.height % args.checkpoint_epoch_len == 0 {
                    cp_epoch += 1;
                    let next_com = draw_checkpoint_committee(9101, cp_epoch, &led.ledger_hash, &n0.validators);
                    let next_root = committee_root_for_ids(&next_com, &n0.keys).expect("next cp root");
                    let cp = DailyCheckpoint {
                        epoch: cp_epoch,
                        height: r.height,
                        mmr_size: n0.header_mmr.leaves,
                        ledger_hash: led.ledger_hash.clone(),
                        header_mmr_root: hex::encode(n0.header_mmr.root()),
                        next_checkpoint_committee_root: next_root.clone(),
                    };
                    let signed = sign_checkpoint(cp, &cp_committee, &cp_committee[0..4], &n0.keys)
                        .expect("4-of-6 sign");
                    verify_checkpoint(&signed, &cp_committee_root, &n0.keys)
                        .expect("4-of-6 verify");
                    println!(
                        "  checkpoint epoch={} h={} mmr_size={} sigs=4/6 OK digest={}..",
                        cp_epoch,
                        r.height,
                        n0.header_mmr.leaves,
                        &signed.checkpoint.digest_hex().unwrap()[..16]
                    );
                    cp_committee = next_com;
                    cp_committee_root = next_root;
                }
            }
            Err(e) => {
                println!("seal: {e}");
                break;
            }
        }
    }

    let agree = {
        let h: Vec<_> = net.nodes.values().map(|n| n.tip_hash.clone()).collect();
        let m: Vec<_> = net.nodes.values().map(|n| n.header_mmr.root()).collect();
        h.iter().all(|x| x == &h[0]) && m.iter().all(|x| x == &m[0])
    };
    fd_pl::header_mmr::report("demo");
    println!("tip_height={} all_agree={agree}", net.tip_height());
}
