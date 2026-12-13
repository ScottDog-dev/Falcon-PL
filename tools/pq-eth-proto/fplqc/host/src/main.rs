use methods::{FPLQC_GUEST_ELF, FPLQC_GUEST_ID};
use risc0_zkvm::{default_executor, default_prover, ExecutorEnv, ProverOpts};
use std::time::Instant;

fn hx(s: &str) -> Vec<u8> { hex::decode(s.trim_start_matches("0x")).unwrap() }
fn j(p: &str) -> serde_json::Value { serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap() }

fn main() {
    let r = "/root/bridge-test/eth/real";
    let h = j(&format!("{r}/header.json"));
    let mut msg = b"fpl-falcon-qc-v2".to_vec();
    msg.extend_from_slice(&h["height"].as_u64().unwrap().to_be_bytes());
    msg.extend(hx(h["parent"].as_str().unwrap()));
    msg.extend(hx(h["hash"].as_str().unwrap()));
    msg.extend_from_slice(&(h["network"].as_u64().unwrap() as u32).to_be_bytes());
    assert_eq!(msg.len(), 92);
    let ids = ["v1","v2","v3","v4","v5","v6"];
    let pks: Vec<Vec<u8>> = ids.iter().map(|s| hx(j(&format!("{r}/committee/{s}.pub.json"))["pk_hex"].as_str().unwrap())).collect();
    let mut sigs: Vec<(u32, Vec<u8>)> = Vec::new();
    for (k, s) in [(1u32,"v2"),(2,"v3"),(4,"v5"),(5,"v6")] {
        sigs.push((k, hx(j(&format!("{r}/sigs-{k}/{s}.json"))["sig_hex"].as_str().unwrap())));
    }
    let tamper = std::env::args().any(|a| a == "--tamper");
    if tamper { msg[30] ^= 1; }
    let env = ExecutorEnv::builder().write(&msg).unwrap().write(&pks).unwrap().write(&sigs).unwrap().build().unwrap();
    let t = Instant::now();
    let ex = default_executor().execute(env, FPLQC_GUEST_ELF);
    match &ex {
        Ok(s) => println!("EXEC ok cycles_user={} segments={} secs={:.2}", s.cycles(), s.segments.len(), t.elapsed().as_secs_f64()),
        Err(e) => { println!("EXEC rejected: {e}"); return; }
    }
    if tamper { return; }
    for (name, opts) in [("succinct", ProverOpts::succinct())] {
        let env = ExecutorEnv::builder().write(&msg).unwrap().write(&pks).unwrap().write(&sigs).unwrap().build().unwrap();
        let t = Instant::now();
        let info = default_prover().prove_with_opts(env, FPLQC_GUEST_ELF, &opts).unwrap();
        let secs = t.elapsed().as_secs_f64();
        let bytes = bincode::serialize(&info.receipt).unwrap();
        let seal_bytes = info.receipt.inner.succinct().map(|s| s.seal.len() * 4).unwrap_or(0);
        let t2 = Instant::now();
        info.receipt.verify(FPLQC_GUEST_ID).unwrap();
        println!("PROVE {name} secs={secs:.1} total_cycles={} user_cycles={} segments={} receipt_bincode_bytes={} seal_bytes={} journal_bytes={} verify_ms={:.1}",
          info.stats.total_cycles, info.stats.user_cycles, info.stats.segments, bytes.len(), seal_bytes, info.receipt.journal.bytes.len(), t2.elapsed().as_secs_f64()*1e3);
        std::fs::write(format!("/root/bridge-test/pq-eth/receipt-{name}.bin"), &bytes).unwrap();
    }
}
