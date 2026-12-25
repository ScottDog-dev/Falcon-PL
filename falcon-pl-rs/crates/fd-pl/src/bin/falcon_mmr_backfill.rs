// Copyright (c) 2025-2026 Scott Thomas Reynolds. All rights reserved. See LICENSE.
//! Historical MMR backfill helper CLI.
//! Reads newline-delimited `<height> <ledger_hash_hex>` (or bare `<ledger_hash_hex>` starting at 0)
//! from a file, builds the SHA-256 header MMR, prints size + root, and optionally outputs a JSON proof.

use clap::Parser;
use fd_pl::checkpoint::{backfill_mmr_from_hashes, prove_from_mmr};
use fd_pl::qc_header::parse32;

#[derive(Parser, Debug)]
struct Args {
    /// Path to newline-delimited header hashes (`<hash>` or `<height> <hash>`).
    #[arg(long)]
    input: String,
    /// Optional height index to emit a Solidity-compatible JSON inclusion proof for.
    #[arg(long)]
    prove: Option<u64>,
}

fn main() {
    let args = Args::parse();
    let text = std::fs::read_to_string(&args.input).expect("read input");
    let mut entries = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = t.split_whitespace().collect();
        let (h, hash) = if parts.len() >= 2 {
            (parts[0].parse::<u64>().expect("height u64"), parts[1].to_string())
        } else {
            (idx as u64, parts[0].to_string())
        };
        entries.push((h, hash));
    }
    let mmr = backfill_mmr_from_hashes(&entries).expect("backfill");
    let root = mmr.root();
    println!("leaves={} root=0x{}", mmr.leaves, hex::encode(root));
    if let Some(i) = args.prove {
        let (r, p) = prove_from_mmr(&mmr, i).expect("prove");
        let lh = parse32(&entries[i as usize].1).unwrap();
        assert!(p.verify(i, &lh, &r), "self-check failed");
        let sibs: Vec<String> = p.siblings.iter().map(|x| format!("0x{}", hex::encode(x))).collect();
        let ops: Vec<String> = p.other_peaks.iter().map(|x| format!("0x{}", hex::encode(x))).collect();
        let ir: String = p.is_right.iter().map(|b| if *b { "01" } else { "00" }).collect();
        println!(
            "{}",
            serde_json::json!({
                "size": mmr.leaves,
                "index": i,
                "leaf": format!("0x{}", hex::encode(lh)),
                "siblings": sibs,
                "isRight": format!("0x{ir}"),
                "peakIndex": p.peak_index,
                "otherPeaks": ops,
                "root": format!("0x{}", hex::encode(r)),
            })
        );
    }
}
