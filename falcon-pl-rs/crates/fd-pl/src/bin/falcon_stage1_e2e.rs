// Copyright (c) 2025-2026 Scott Thomas Reynolds. All rights reserved. See LICENSE.
//! FM-36 local end-to-end exporter: 10-validator Falcon-512 chain crossing v4 -> v5,
//! daily checkpoint committees for epochs 1 and 2, STARK prover header dirs, openings,
//! and a withdrawal MMR inclusion proof. Local test only.
//!
//!   falcon-stage1-e2e --out /workspace/fm36/e2e --epoch-len 4 --heights 8 --mmr-activation 4

use clap::Parser;
use fd_pl::checkpoint::{
    draw_checkpoint_committee, sign_checkpoint, verify_checkpoint, DailyCheckpoint,
};
use fd_pl::crypto::CryptoScheme;
use fd_pl::qc_header::{committee_root_for_ids, parse32};
use fd_pl::{ChainConfig, Network};
use std::fs;
use std::path::Path;

#[derive(Parser, Debug)]
struct Args {
    #[arg(long, default_value = "/workspace/fm36/e2e")]
    out: String,
    #[arg(long, default_value_t = 10)]
    nodes: usize,
    #[arg(long, default_value_t = 4)]
    epoch_len: u64,
    #[arg(long, default_value_t = 8)]
    heights: u64,
    #[arg(long, default_value_t = 1)]
    qc_v4_height: u64,
    #[arg(long, default_value_t = 4)]
    mmr_activation: u64,
    #[arg(long, default_value_t = 9101)]
    network_id: u32,
}

fn stmt_v2(height: u64, parent: &[u8; 32], hash: &[u8; 32], net: u32) -> Vec<u8> {
    let mut m = b"fpl-falcon-qc-v2".to_vec();
    m.extend_from_slice(&height.to_be_bytes());
    m.extend_from_slice(parent);
    m.extend_from_slice(hash);
    m.extend_from_slice(&net.to_be_bytes());
    m
}

fn epoch_parent(epoch: u64) -> [u8; 32] {
    let mut p = [0u8; 32];
    p[24..].copy_from_slice(&epoch.to_be_bytes());
    p
}

fn h32(b: &[u8; 32]) -> String {
    format!("0x{}", hex::encode(b))
}

fn main() {
    let a = Args::parse();
    let out = Path::new(&a.out);
    fs::create_dir_all(out).unwrap();
    let cfg = ChainConfig {
        network_id: a.network_id,
        max_txs_per_ledger: 4,
        pack_budget_ms: 0,
        pong_window_ms: 5_000,
        confirm_depth: 3,
        slash_equivocation: 100,
        scheme: CryptoScheme::Falcon512,
        soft_ok_votes: 3,
        hard_ok_ratio: 0.6,
        progress_timeout_ms: 1_000,
        max_mempool_txs: 50_000,
        ..Default::default()
    };
    let ids: Vec<String> = (1..=a.nodes).map(|i| format!("v{i}")).collect();
    let refs: Vec<&str> = ids.iter().map(|s| s.as_str()).collect();
    let users = vec![
        ("alice".to_string(), 10_000_000u64),
        ("bob".to_string(), 10_000_000u64),
        ("carol".to_string(), 10_000_000u64),
        ("dave".to_string(), 10_000_000u64),
    ];
    let mut net = Network::bootstrap(&refs, 1_000, &users, cfg);
    for n in net.nodes.values_mut() {
        n.qc_header_version = 4;
        n.qc_start_height = a.qc_v4_height;
        n.header_mmr_from_height = a.mmr_activation;
    }

    // epoch 0 checkpoint committee (drawn from genesis tip, validators at bootstrap)
    let n0 = net.nodes.values().next().unwrap();
    let mut cp_com = draw_checkpoint_committee(a.network_id, 0, &n0.tip_hash, &n0.validators);
    let mut cp_root = committee_root_for_ids(&cp_com, &n0.keys).unwrap();
    let mut summary = serde_json::json!({
        "network_id": a.network_id,
        "validators": ids,
        "epoch0_committee": cp_com,
        "epoch0_committee_root": format!("0x{cp_root}"),
        "blocks": [],
        "checkpoints": [],
        "keys": {},
    });
    let mut keys_json = serde_json::Map::new();
    for id in &ids {
        keys_json.insert(id.clone(), serde_json::json!(format!("0x{}", n0.keys.public_hex(id).unwrap())));
    }
    summary["keys"] = serde_json::Value::Object(keys_json);

    let mut cp_epoch = 0u64;
    for _ in 0..a.heights {
        for i in 0..4 {
            let (f, t) = match i % 4 {
                0 => ("alice", "bob"),
                1 => ("bob", "carol"),
                2 => ("carol", "dave"),
                _ => ("dave", "alice"),
            };
            let _ = net.payment(f, t, 1, 2);
        }
        net.tick_all(100);
        let r = net.seal_next_height().expect("seal");
        let n0 = net.nodes.values().next().unwrap();
        let led = n0.chain.last().unwrap().clone();
        let seal = if !led.header_mmr_root.is_empty() { "v5" } else if led.is_v4() { "v4" } else { "v3" };
        summary["blocks"].as_array_mut().unwrap().push(serde_json::json!({
            "height": led.height,
            "seal": seal,
            "packer": r.packer,
            "parent": format!("0x{}", led.parent_hash),
            "ledger_hash": format!("0x{}", led.ledger_hash),
            "inner_hash": format!("0x{}", led.inner_hash),
            "next_committee_root": format!("0x{}", led.next_committee_root),
            "claim_root": format!("0x{}", led.claim_root),
            "header_mmr_root": if led.header_mmr_root.is_empty() { serde_json::Value::Null } else { serde_json::json!(format!("0x{}", led.header_mmr_root)) },
            "block_committee": led.current_committee,
        }));
        println!(
            "h={} seal={} packer={} block_committee={:?} mmr_leaves={}",
            led.height, seal, r.packer, led.current_committee, n0.header_mmr.leaves
        );

        if led.height % a.epoch_len == 0 && cp_epoch < 2 {
            cp_epoch += 1;
            assert_eq!(seal, "v5", "checkpoint block must be post-activation v5");
            let next_com = draw_checkpoint_committee(a.network_id, cp_epoch, &led.ledger_hash, &n0.validators);
            let next_root = committee_root_for_ids(&next_com, &n0.keys).unwrap();
            // header h seals the MMR root over leaves 0..h-1, so mmr_size = h
            let cp = DailyCheckpoint {
                epoch: cp_epoch,
                height: led.height,
                mmr_size: led.height,
                ledger_hash: format!("0x{}", led.ledger_hash),
                header_mmr_root: format!("0x{}", led.header_mmr_root),
                next_checkpoint_committee_root: format!("0x{next_root}"),
            };
            let signers: Vec<String> = cp_com[0..4].to_vec();
            let signed = sign_checkpoint(cp.clone(), &cp_com, &signers, &n0.keys).expect("sign");
            verify_checkpoint(&signed, &cp_root, &n0.keys).expect("verify 4-of-6");
            let digest = cp.digest().unwrap();

            // STARK statement: height = checkpoint height, parent = epoch (be), hash = checkpoint digest
            let parent = epoch_parent(cp_epoch);
            let msg = stmt_v2(led.height, &parent, &digest, a.network_id);
            let dir = out.join(format!("epoch{cp_epoch}")).join(format!("h{}", led.height));
            for slot in 1..=6 {
                fs::create_dir_all(dir.join("committee")).unwrap();
            }
            for (slot, id) in cp_com.iter().enumerate() {
                let pk = n0.keys.public_hex(id).unwrap();
                fs::write(
                    dir.join("committee").join(format!("v{}.pub.json", slot + 1)),
                    serde_json::json!({"id": id, "pk_hex": pk}).to_string(),
                )
                .unwrap();
            }
            // 4 signatures in prover slots (1,v2) (2,v3) (4,v5) (5,v6): committee slots 0,1,3,4
            let mut stmt_sigs = Vec::new();
            for (k, s) in [(1usize, "v2"), (2, "v3"), (4, "v5"), (5, "v6")] {
                let id = &cp_com[k];
                let sig = n0.keys.sign_raw(id, &msg).expect("falcon raw sign");
                let sd = dir.join(format!("sigs-{k}"));
                fs::create_dir_all(&sd).unwrap();
                fs::write(sd.join(format!("{s}.json")), serde_json::json!({"id": id, "sig_hex": sig}).to_string()).unwrap();
                stmt_sigs.push(serde_json::json!({"slot": k, "id": id}));
            }
            fs::write(
                dir.join("header.json"),
                serde_json::json!({
                    "height": led.height,
                    "parent": h32(&parent),
                    "hash": h32(&digest),
                    "network": a.network_id,
                })
                .to_string(),
            )
            .unwrap();

            // Equivocation fixture (epoch 1 only): the SAME epoch-1 checkpoint committee signs a second,
            // conflicting checkpoint for epoch 1 (rewritten header MMR root). Local test fixture only.
            if cp_epoch == 1 {
                let mut bad = cp.clone();
                bad.header_mmr_root = format!("0x{}", hex::encode(fd_pl::crypto::sha256_raw(b"fm36-equivocating-mmr-root")));
                let bad_digest = bad.digest().unwrap();
                assert_ne!(bad_digest, digest);
                let bad_msg = stmt_v2(led.height, &parent, &bad_digest, a.network_id);
                let bdir = out.join("epoch1_conflict").join(format!("h{}", led.height));
                fs::create_dir_all(bdir.join("committee")).unwrap();
                for (slot, id) in cp_com.iter().enumerate() {
                    let pk = n0.keys.public_hex(id).unwrap();
                    fs::write(
                        bdir.join("committee").join(format!("v{}.pub.json", slot + 1)),
                        serde_json::json!({"id": id, "pk_hex": pk}).to_string(),
                    ).unwrap();
                }
                // a different 4-of-6 subset (slots 1,2,4,5 -> members 1,2,4,5) is fine; use slots 2,3,4,5 via prover slots
                for (k, sname) in [(1usize, "v2"), (2, "v3"), (4, "v5"), (5, "v6")] {
                    let id = &cp_com[k];
                    let sig = n0.keys.sign_raw(id, &bad_msg).expect("falcon raw sign");
                    let sd = bdir.join(format!("sigs-{k}"));
                    fs::create_dir_all(&sd).unwrap();
                    fs::write(sd.join(format!("{sname}.json")), serde_json::json!({"id": id, "sig_hex": sig}).to_string()).unwrap();
                }
                fs::write(
                    bdir.join("header.json"),
                    serde_json::json!({"height": led.height, "parent": h32(&parent), "hash": h32(&bad_digest), "network": a.network_id}).to_string(),
                ).unwrap();
                summary["epoch1_conflict"] = serde_json::json!({
                    "epoch": 1,
                    "height": led.height,
                    "mmr_size": bad.mmr_size,
                    "ledger_hash": bad.ledger_hash,
                    "header_mmr_root": bad.header_mmr_root,
                    "next_committee_root": bad.next_checkpoint_committee_root,
                    "digest": h32(&bad_digest),
                    "committee": cp_com,
                    "committee_root": format!("0x{cp_root}"),
                });
            }

            // withdrawal proof: an earlier block (height 2) inside this checkpoint's tree (size = height)
            let wd_index = 2u64;
            let wd_leaf = n0.chain.iter().find(|l| l.height == wd_index).unwrap().ledger_hash.clone();
            // tree as sealed in header h: leaves 0..h-1 (genesis + blocks 1..h-1)
            let mut entries: Vec<(u64, String)> = vec![(0, fd_pl::crypto::sha256_hex(b"pl-genesis-v1"))];
            for l in n0.chain.iter().filter(|l| l.height < led.height) {
                entries.push((l.height, l.ledger_hash.clone()));
            }
            let tree = fd_pl::checkpoint::backfill_mmr_from_hashes(&entries).unwrap();
            assert_eq!(tree.leaves, led.height);
            let proof = tree.prove(wd_index);
            let sealed_root = parse32(&led.header_mmr_root).unwrap();
            let leaf32 = parse32(&wd_leaf).unwrap();
            assert!(proof.verify(wd_index, &leaf32, &sealed_root), "withdrawal proof must open the sealed root");
            let sibs: Vec<String> = proof.siblings.iter().map(h32).collect();
            let ops: Vec<String> = proof.other_peaks.iter().map(h32).collect();
            let ir: String = proof.is_right.iter().map(|b| if *b { "01" } else { "00" }).collect();

            let reused: Vec<String> = cp_com.iter().filter(|x| summary["checkpoints"].as_array().unwrap().last().map(|p| p["committee"].as_array().unwrap().iter().any(|y| y == &serde_json::json!(x))).unwrap_or(false)).cloned().collect();
            summary["checkpoints"].as_array_mut().unwrap().push(serde_json::json!({
                "epoch": cp_epoch,
                "height": led.height,
                "mmr_size": cp.mmr_size,
                "ledger_hash": cp.ledger_hash,
                "header_mmr_root": cp.header_mmr_root,
                "next_committee_root": cp.next_checkpoint_committee_root,
                "digest": h32(&digest),
                "statement_parent": h32(&parent),
                "committee": cp_com,
                "committee_root": format!("0x{cp_root}"),
                "next_committee": next_com,
                "signed_by": signers,
                "stark_signers": stmt_sigs,
                "opens": {
                    "inner_hash": format!("0x{}", led.inner_hash),
                    "next_committee_root": format!("0x{}", led.next_committee_root),
                    "claim_root": format!("0x{}", led.claim_root),
                    "header_mmr_root": format!("0x{}", led.header_mmr_root),
                },
                "withdrawal": {
                    "size": cp.mmr_size,
                    "index": wd_index,
                    "leaf": format!("0x{wd_leaf}"),
                    "siblings": sibs,
                    "isRight": format!("0x{ir}"),
                    "peakIndex": proof.peak_index,
                    "otherPeaks": ops,
                    "root": h32(&sealed_root),
                },
                "reused_from_previous_signing_committee": reused,
                "prover_dir": dir.to_string_lossy(),
            }));
            println!(
                "  checkpoint epoch={} h={} committee={:?} root={}.. digest={}.. 4-of-6 OK",
                cp_epoch, led.height, cp_com, &cp_root[..16], &hex::encode(digest)[..16]
            );
            cp_com = next_com;
            cp_root = next_root;
        }
    }
    let tips: Vec<_> = net.nodes.values().map(|n| n.tip_hash.clone()).collect();
    let agree = tips.iter().all(|x| x == &tips[0]);
    summary["all_agree"] = serde_json::json!(agree);
    summary["tip_height"] = serde_json::json!(net.tip_height());
    fs::write(out.join("summary.json"), serde_json::to_string_pretty(&summary).unwrap()).unwrap();
    println!("tip_height={} all_agree={agree} wrote {}", net.tip_height(), out.join("summary.json").display());
}
