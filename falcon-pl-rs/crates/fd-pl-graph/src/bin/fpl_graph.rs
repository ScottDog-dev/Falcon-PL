// Copyright (c) 2025-2026 Scott Thomas Reynolds. All rights reserved. See LICENSE.
//! `fpl-graph regtest-acceptance` — end-to-end graph test on a local bitcoind regtest.
//! Env: FPL_BTC_CLI (default "bitcoin-cli"), FPL_BTC_DATADIR.
use fd_pl_graph::bitcoin::{consensus, Address, Amount, Network, OutPoint, ScriptBuf, Transaction, Txid};
use fd_pl_graph::ceremony::{transcript_hash, Participant};
use fd_pl_graph::graph::*;
use fd_pl_graph::*;
use std::process::Command;
use std::str::FromStr;

fn cli(args: &[&str]) -> Result<String, String> {
    let bin = std::env::var("FPL_BTC_CLI").unwrap_or_else(|_| "bitcoin-cli".into());
    let mut c = Command::new(bin);
    if let Ok(d) = std::env::var("FPL_BTC_DATADIR") {
        c.arg(format!("-datadir={d}"));
    }
    let o = c.args(args).output().map_err(|e| e.to_string())?;
    if !o.status.success() {
        return Err(String::from_utf8_lossy(&o.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&o.stdout).trim().to_string())
}
fn mine(n: u32) { let a = cli(&["-rpcwallet=miner", "getnewaddress"]).unwrap(); cli(&["generatetoaddress", &n.to_string(), &a]).unwrap(); }
fn send(tx: &Transaction) -> Result<String, String> { cli(&["sendrawtransaction", &consensus::encode::serialize_hex(tx)]) }

/// Fund `addr` with `sats` from the miner wallet; return the outpoint.
fn fund(addr: &Address, sats: u64) -> OutPoint {
    let btc = format!("{:.8}", sats as f64 / 1e8);
    let txid = cli(&["-rpcwallet=miner", "sendtoaddress", &addr.to_string(), &btc]).unwrap();
    mine(1);
    let raw = cli(&["getrawtransaction", &txid]).unwrap();
    let tx: Transaction = consensus::encode::deserialize_hex(&raw).unwrap();
    let spk = addr.script_pubkey();
    let vout = tx.output.iter().position(|o| o.script_pubkey == spk).unwrap() as u32;
    OutPoint { txid: Txid::from_str(&txid).unwrap(), vout }
}

struct Setup { p: GraphParams, claim: Transaction, payout: Transaction, deposit_value: u64, s0: [u8; 32], s1: [u8; 32], log: Vec<String> }

/// Ceremony: 3 participants (RAM keys), presign Claim + Payout, wipe, attest.
fn setup(deposit_sats: u64, operator_spk: ScriptBuf) -> Setup {
    let mut log = vec![];
    let mut parts: Vec<Participant> = (0..3).map(|i| Participant::new(&format!("p{i}"))).collect();
    let keys: Vec<_> = parts.iter().map(|p| p.xonly).collect();
    for p in &parts { log.push(format!("participant {} xonly {}", p.id, hex::encode(p.xonly.serialize()))); }
    // Operator's one-bit Lamport commitment (split-verifier Assert bit).
    let s0: [u8; 32] = rand32(); let s1: [u8; 32] = rand32();
    let pk0: [u8; 32] = sha(&s0); let pk1: [u8; 32] = sha(&s1);
    let p = GraphParams { keys: keys.clone(), payout_csv: 6, equiv_pk0: pk0, equiv_pk1: pk1, fee_sats: 1000, truc: false };
    let dep = deposit_output(&p).unwrap();
    let dep_out = fund(&dep.address(Network::Regtest), deposit_sats);
    log.push(format!("deposit {}:{} {} sats addr {}", dep_out.txid, dep_out.vout, deposit_sats, dep.address(Network::Regtest)));
    let mut claim = claim_tx(&p, dep_out, deposit_sats).unwrap();
    let mut payout = payout_tx(&p, &claim, operator_spk).unwrap();
    // Presign Claim (deposit nofn leaf).
    let leaf = dep.leaf("nofn").unwrap().clone();
    let prev = vec![fd_pl_graph::bitcoin::TxOut { value: Amount::from_sat(deposit_sats), script_pubkey: dep.spk() }];
    let m = script_path_sighash(&claim, 0, &prev, &leaf).unwrap();
    let sigs: Vec<[u8; 64]> = parts.iter().map(|q| q.sign(&m).unwrap()).collect();
    claim.input[0].witness = nofn_witness(&sigs, &leaf, control_block(&dep.info, &leaf).unwrap());
    // Presign Payout (claim payout leaf).
    let co = claim_output(&p).unwrap();
    let leaf2 = co.leaf("payout").unwrap().clone();
    let prev2 = vec![claim.output[0].clone()];
    let m2 = script_path_sighash(&payout, 0, &prev2, &leaf2).unwrap();
    let sigs2: Vec<[u8; 64]> = parts.iter().map(|q| q.sign(&m2).unwrap()).collect();
    payout.input[0].witness = nofn_witness(&sigs2, &leaf2, control_block(&co.info, &leaf2).unwrap());
    let txids = vec![claim.compute_txid().to_string(), payout.compute_txid().to_string()];
    let th = transcript_hash(&keys, &txids);
    log.push(format!("presigned claim {} payout {} transcript {}", txids[0], txids[1], th));
    for q in parts.iter_mut() {
        let a = q.wipe(&th);
        assert!(q.is_wiped() && a.verify(), "deletion attestation");
        log.push(format!("wiped {} attestation_sig {}", a.participant, &a.sig[..16]));
    }
    Setup { p, claim, payout, deposit_value: deposit_sats, s0, s1, log }
}

fn rand32() -> [u8; 32] { use fd_pl_graph::bitcoin::secp256k1::rand::RngCore; let mut b = [0u8; 32]; fd_pl_graph::bitcoin::secp256k1::rand::thread_rng().fill_bytes(&mut b); b }
fn sha(b: &[u8]) -> [u8; 32] { use sha2::Digest; sha2::Sha256::digest(b).into() }

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("");
    if cmd == "vault-address" {
        cmd_vault_address(&args[2..]);
        return;
    }
    if cmd == "regtest-any-amount" {
        cmd_regtest_any_amount();
        return;
    }
    if cmd != "regtest-acceptance" {
        eprintln!("usage: fpl-graph <regtest-acceptance|regtest-any-amount|vault-address>");
        std::process::exit(2);
    }
    let op_addr = Address::from_str(&cli(&["-rpcwallet=miner", "getnewaddress", "op", "bech32m"]).unwrap()).unwrap().assume_checked();
    let ch_addr = Address::from_str(&cli(&["-rpcwallet=miner", "getnewaddress", "ch", "bech32m"]).unwrap()).unwrap().assume_checked();
    let mut results = vec![];

    // 1) Honest path + operator timeout: Payout refused before CSV, accepted after.
    let s = setup(100_000, op_addr.script_pubkey());
    for l in &s.log { println!("[honest] {l}"); }
    let c = send(&s.claim).expect("claim");
    mine(1);
    let early = send(&s.payout);
    println!("[honest] claim {c}; payout before CSV -> {:?}", early.as_ref().err());
    assert!(early.is_err() && early.unwrap_err().contains("non-BIP68-final"), "timeout must be enforced");
    mine(s.p.payout_csv as u32);
    let p = send(&s.payout).expect("payout after CSV");
    mine(1);
    println!("[honest] payout {p} confirmed");
    results.push("honest path: PASS (claim -> payout only after CSV timeout)".to_string());
    results.push("operator timeout: PASS (payout refused non-BIP68-final before CSV)".to_string());

    // 2) Dishonest claim disproved: operator equivocates (both preimages public) -> Disprove before Payout.
    let s = setup(100_000, op_addr.script_pubkey());
    send(&s.claim).expect("claim2");
    mine(1);
    let d = disprove_tx(&s.p, &s.claim, ch_addr.script_pubkey(), &s.s0, &s.s1).unwrap();
    let dtx = send(&d).expect("disprove");
    mine(s.p.payout_csv as u32);
    let late = send(&s.payout);
    println!("[dishonest] disprove {dtx}; payout after -> {:?}", late.as_ref().err());
    assert!(late.is_err(), "payout must fail once disproved");
    // Disprove with only one preimage (honest operator) must fail.
    let s3 = setup(100_000, op_addr.script_pubkey());
    send(&s3.claim).expect("claim3");
    mine(1);
    let bad = disprove_tx(&s3.p, &s3.claim, ch_addr.script_pubkey(), &s3.s0, &[0u8; 32]).unwrap();
    assert!(send(&bad).is_err(), "disprove without equivocation must fail");
    results.push("dishonest claim disproved: PASS (equivocation leaf spends claim; payout then invalid; no disprove vs honest operator)".to_string());

    // 3) No single machine's files can move funds: any 1 or 2 of 3 keys cannot spend the deposit.
    let mut parts: Vec<Participant> = (0..3).map(|i| Participant::new(&format!("q{i}"))).collect();
    let keys: Vec<_> = parts.iter().map(|p| p.xonly).collect();
    let p = GraphParams { keys, payout_csv: 6, equiv_pk0: [1; 32], equiv_pk1: [2; 32], fee_sats: 1000, truc: false };
    let dep = deposit_output(&p).unwrap();
    let out = fund(&dep.address(Network::Regtest), 50_000);
    let mut tx = claim_tx(&p, out, 50_000).unwrap();
    let leaf = dep.leaf("nofn").unwrap().clone();
    let prev = vec![fd_pl_graph::bitcoin::TxOut { value: Amount::from_sat(50_000), script_pubkey: dep.spk() }];
    let m = script_path_sighash(&tx, 0, &prev, &leaf).unwrap();
    let mut sigs: Vec<[u8; 64]> = parts.iter().map(|q| q.sign(&m).unwrap()).collect();
    sigs[2] = [0u8; 64]; // participant 2 absent (its machine/files not available)
    tx.input[0].witness = nofn_witness(&sigs, &leaf, control_block(&dep.info, &leaf).unwrap());
    let r = send(&tx);
    println!("[single-machine] 2-of-3 sigs -> {:?}", r.as_ref().err());
    assert!(r.is_err(), "fewer than n signatures must not move the deposit");
    for q in parts.iter_mut() { q.wipe("na"); }
    results.push("no single machine can move funds: PASS (deposit has only an n-of-n leaf over a NUMS key; 2-of-3 rejected; keys wiped after presign)".to_string());

    // 4) CPFP fee bump: zero-fee v3 (TRUC) presigned Claim is refused alone,
    //    then confirmed as a package with a child spending its P2A anchor.
    {
        let mut parts: Vec<Participant> = (0..3).map(|i| Participant::new(&format!("c{i}"))).collect();
        let keys: Vec<_> = parts.iter().map(|p| p.xonly).collect();
        let p = GraphParams { keys, payout_csv: 6, equiv_pk0: [1; 32], equiv_pk1: [2; 32], fee_sats: 0, truc: true };
        let dep = deposit_output(&p).unwrap();
        let out = fund(&dep.address(Network::Regtest), 60_000);
        let mut claim = claim_tx(&p, out, 60_000).unwrap();
        let leaf = dep.leaf("nofn").unwrap().clone();
        let prev = vec![fd_pl_graph::bitcoin::TxOut { value: Amount::from_sat(60_000), script_pubkey: dep.spk() }];
        let m = script_path_sighash(&claim, 0, &prev, &leaf).unwrap();
        let sigs: Vec<[u8; 64]> = parts.iter().map(|q| q.sign(&m).unwrap()).collect();
        claim.input[0].witness = nofn_witness(&sigs, &leaf, control_block(&dep.info, &leaf).unwrap());
        for q in parts.iter_mut() { q.wipe("cpfp"); }
        let alone = send(&claim);
        println!("[cpfp] zero-fee claim alone -> {:?}", alone.as_ref().err());
        assert!(alone.is_err(), "zero-fee parent must not relay alone");
        // Child: anchor + one wallet UTXO -> change, pays the package fee.
        let u: serde_json::Value = serde_json::from_str(&cli(&["-rpcwallet=miner", "listunspent", "1"]).unwrap()).unwrap();
        let u = u.as_array().unwrap().iter().find(|x| x["amount"].as_f64().unwrap() >= 0.001 && x["amount"].as_f64().unwrap() < 1.0).or_else(|| u.as_array().unwrap().first()).unwrap().clone();
        let in_sats = (u["amount"].as_f64().unwrap() * 1e8).round() as u64;
        let fee = 5_000u64;
        let change = cli(&["-rpcwallet=miner", "getrawchangeaddress", "bech32m"]).unwrap();
        let inputs = serde_json::json!([{"txid": claim.compute_txid().to_string(), "vout": 1}, {"txid": u["txid"], "vout": u["vout"]}]);
        let outs = serde_json::json!([{ change.clone(): format!("{:.8}", (in_sats + ANCHOR_SATS - fee) as f64 / 1e8) }]);
        let _ = (&inputs, &outs);
        use fd_pl_graph::bitcoin::{transaction, absolute, Sequence, TxIn, TxOut, Witness};
        let child = Transaction {
            version: transaction::Version(3),
            lock_time: absolute::LockTime::ZERO,
            input: vec![
                TxIn { previous_output: OutPoint { txid: claim.compute_txid(), vout: 1 }, script_sig: ScriptBuf::new(), sequence: Sequence::ENABLE_RBF_NO_LOCKTIME, witness: Witness::new() },
                TxIn { previous_output: OutPoint { txid: Txid::from_str(u["txid"].as_str().unwrap()).unwrap(), vout: u["vout"].as_u64().unwrap() as u32 }, script_sig: ScriptBuf::new(), sequence: Sequence::ENABLE_RBF_NO_LOCKTIME, witness: Witness::new() },
            ],
            output: vec![TxOut { value: Amount::from_sat(in_sats + ANCHOR_SATS - fee), script_pubkey: Address::from_str(&change).unwrap().assume_checked().script_pubkey() }],
        };
        let raw = consensus::encode::serialize_hex(&child);
        let prevtxs = serde_json::json!([{"txid": claim.compute_txid().to_string(), "vout": 1, "scriptPubKey": hex::encode(anchor_spk().as_bytes()), "amount": format!("{:.8}", ANCHOR_SATS as f64 / 1e8)}]);
        let signed: serde_json::Value = serde_json::from_str(&cli(&["-rpcwallet=miner", "signrawtransactionwithwallet", &raw, &prevtxs.to_string()]).unwrap()).unwrap();
        let child_hex = signed["hex"].as_str().unwrap().to_string();
        let pkg = serde_json::json!([consensus::encode::serialize_hex(&claim), child_hex]);
        let r = cli(&["submitpackage", &pkg.to_string()]).expect("submitpackage");
        println!("[cpfp] submitpackage -> {}", r.replace('\n', " "));
        assert!(r.contains("\"package_msg\": \"success\""), "package must be accepted");
        mine(1);
        let conf = cli(&["getrawtransaction", &claim.compute_txid().to_string(), "1"]).unwrap();
        assert!(conf.contains("\"confirmations\""), "claim confirmed via CPFP");
        results.push("CPFP fee bump: PASS (zero-fee TRUC presigned claim refused alone; confirmed via P2A anchor child in submitpackage)".to_string());
    }

    println!("\nACCEPTANCE (regtest):");
    for r in &results { println!("  {r}"); }
}

fn cmd_vault_address(args: &[String]) {
    let mut keys_csv = String::new();
    let mut salt_hex = String::new();
    let mut net_str = "testnet4".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--keys" if i + 1 < args.len() => { keys_csv = args[i + 1].clone(); i += 2; }
            "--salt" if i + 1 < args.len() => { salt_hex = args[i + 1].clone(); i += 2; }
            "--network" if i + 1 < args.len() => { net_str = args[i + 1].clone(); i += 2; }
            _ => { i += 1; }
        }
    }
    let mut keys: Vec<fd_pl_graph::bitcoin::secp256k1::XOnlyPublicKey> = keys_csv
        .split(',')
        .filter(|s| !s.trim().is_empty())
        .map(|h| {
            let b = hex::decode(h.trim()).expect("bad xonly hex");
            fd_pl_graph::bitcoin::secp256k1::XOnlyPublicKey::from_slice(&b).expect("invalid xonly pubkey")
        })
        .collect();
    keys.sort_by_key(|k| k.serialize());
    let salt_b = hex::decode(salt_hex.trim()).expect("bad salt hex");
    let salt: [u8; 32] = salt_b.try_into().expect("salt must be 32 bytes");
    let network = match net_str.as_str() {
        "mainnet" | "bitcoin" => Network::Bitcoin,
        "regtest" => Network::Regtest,
        "signet" => Network::Signet,
        _ => Network::Testnet4,
    };
    let tap = fd_pl_graph::any_amount::salted_deposit_output(&keys, &salt).expect("salted_deposit_output");
    let out = serde_json::json!({
        "address": tap.address(network).to_string(),
        "script_pubkey_hex": hex::encode(tap.spk().as_bytes()),
        "salt_hex": hex::encode(salt),
        "keys": keys.iter().map(|k| hex::encode(k.serialize())).collect::<Vec<_>>(),
    });
    println!("{}", serde_json::to_string(&out).unwrap());
}

fn cmd_regtest_any_amount() {
    use fd_pl_graph::any_amount::*;
    use fd_pl_graph::bitcoin::key::Keypair;
    use fd_pl_graph::bitcoin::secp256k1::SecretKey;

    let s = secp();
    let sks: Vec<SecretKey> = [0x11u8, 0x22, 0x33]
        .iter()
        .map(|b| SecretKey::from_slice(&[*b; 32]).unwrap())
        .collect();
    let mut keys: Vec<_> = sks
        .iter()
        .map(|sk| Keypair::from_secret_key(&s, sk).x_only_public_key().0)
        .collect();
    keys.sort_by_key(|k| k.serialize());
    let op_addr = Address::from_str(&cli(&["-rpcwallet=miner", "getnewaddress", "op", "bech32m"]).unwrap()).unwrap().assume_checked();
    let user_addr = Address::from_str(&cli(&["-rpcwallet=miner", "getnewaddress", "user", "bech32"]).unwrap()).unwrap().assume_checked();
    let ch_addr = Address::from_str(&cli(&["-rpcwallet=miner", "getnewaddress", "ch", "bech32m"]).unwrap()).unwrap().assume_checked();

    let s0 = rand32();
    let s1 = rand32();
    let p = GraphParams {
        keys: keys.clone(),
        payout_csv: 6,
        equiv_pk0: sha(&s0),
        equiv_pk1: sha(&s1),
        fee_sats: 1000,
        truc: false,
    };

    // 1. Odd deposit X = 7,350,000 sats (0.07350000 BTC) to salted 3-of-3 Taproot vault address.
    let salt_x = rand32();
    let dep_x_tap = salted_deposit_output(&keys, &salt_x).unwrap();
    let dep_x_addr = dep_x_tap.address(Network::Regtest);
    let dep_x_out = fund(&dep_x_addr, 7_350_000);
    println!("[1.deposit_X] addr={} outpoint={}:{} sats=7350000", dep_x_addr, dep_x_out.txid, dep_x_out.vout);

    // 2. Odd withdraw Y = 3,120,000 sats (0.03120000 BTC): exact PEG_OUT + Claim+Change mined on regtest.
    let ux = VaultUtxo { outpoint: dep_x_out, amount_sats: 7_350_000, salt: salt_x };
    let sel_y = select_deposits(&[ux], 3_120_000, default_claim_fee_sats, BTC4_MIN_CHANGE_SATS).unwrap();
    let gy = build_any_amount_graph(&p, "regtest-note-Y", 3_120_000, &sel_y, op_addr.script_pubkey()).unwrap();
    let resps_y: Vec<_> = sks.iter().map(|sk| sign_any_amount_graph(&gy, sk).unwrap()).collect();

    // 2-of-3 partial sigs must fail assembly.
    assert!(assemble_signed_graph(&gy, &resps_y[..2]).is_err(), "2-of-3 must fail");

    let (claim_y, payout_y) = assemble_signed_graph(&gy, &resps_y).unwrap();
    let pegout_y_txid = cli(&["-rpcwallet=miner", "sendtoaddress", &user_addr.to_string(), "0.03120000"]).unwrap();
    let claim_y_txid = send(&claim_y).expect("regtest broadcast Claim+Change Y");
    mine(1);
    println!("[2.withdraw_Y] pegout_txid={} claim_txid={} claim_sats={} change_outpoint={}:{} change_sats={}",
        pegout_y_txid, claim_y_txid, gy.claim_value_sats, claim_y_txid, gy.change_vout.unwrap(), gy.change_sats);

    // Verify CSV Payout refused before 6 blocks, accepted after 6 blocks.
    let early = send(&payout_y);
    assert!(early.is_err() && early.unwrap_err().contains("non-BIP68-final"), "CSV must hold");
    mine(6);
    let payout_y_txid = send(&payout_y).expect("regtest broadcast Payout Y after CSV");
    mine(1);
    println!("[2.payout_Y] payout_txid={} confirmed after CSV=6", payout_y_txid);

    // 3. Withdraw odd Z = 1,577,700 sats (0.01577700 BTC) DIRECTLY from the real Change UTXO of Y!
    let change_utxo = VaultUtxo {
        outpoint: OutPoint { txid: claim_y.compute_txid(), vout: gy.change_vout.unwrap() },
        amount_sats: gy.change_sats,
        salt: gy.change_salt.unwrap(),
    };
    let sel_z = select_deposits(&[change_utxo], 1_577_700, default_claim_fee_sats, BTC4_MIN_CHANGE_SATS).unwrap();
    let gz = build_any_amount_graph(&p, "regtest-note-Z", 1_577_700, &sel_z, op_addr.script_pubkey()).unwrap();
    let resps_z: Vec<_> = sks.iter().map(|sk| sign_any_amount_graph(&gz, sk).unwrap()).collect();
    let (claim_z, _payout_z) = assemble_signed_graph(&gz, &resps_z).unwrap();
    let pegout_z_txid = cli(&["-rpcwallet=miner", "sendtoaddress", &user_addr.to_string(), "0.01577700"]).unwrap();
    let claim_z_txid = send(&claim_z).expect("regtest broadcast Claim+Change Z from change UTXO");
    mine(1);
    println!("[3.withdraw_Z_from_change] pegout_txid={} claim_txid={} spent_change={}:{} new_change_sats={}",
        pegout_z_txid, claim_z_txid, claim_y_txid, gy.change_vout.unwrap(), gz.change_sats);

    // 4. Multi-input withdrawal: two odd deposits (3,000,000 + 3,500,000) -> withdraw 5,100,000 + Change!
    let salt_m1 = rand32();
    let salt_m2 = rand32();
    let out_m1 = fund(&salted_deposit_output(&keys, &salt_m1).unwrap().address(Network::Regtest), 3_000_000);
    let out_m2 = fund(&salted_deposit_output(&keys, &salt_m2).unwrap().address(Network::Regtest), 3_500_000);
    let um = vec![
        VaultUtxo { outpoint: out_m1, amount_sats: 3_000_000, salt: salt_m1 },
        VaultUtxo { outpoint: out_m2, amount_sats: 3_500_000, salt: salt_m2 },
    ];
    let sel_m = select_deposits(&um, 5_100_000, default_claim_fee_sats, BTC4_MIN_CHANGE_SATS).unwrap();
    assert_eq!(sel_m.inputs.len(), 2);
    let gm = build_any_amount_graph(&p, "regtest-note-MULTI", 5_100_000, &sel_m, op_addr.script_pubkey()).unwrap();
    let resps_m: Vec<_> = sks.iter().map(|sk| sign_any_amount_graph(&gm, sk).unwrap()).collect();
    let (claim_m, payout_m) = assemble_signed_graph(&gm, &resps_m).unwrap();
    let claim_m_txid = send(&claim_m).expect("regtest broadcast multi-input Claim+Change");
    mine(1);
    println!("[4.multi_input] inputs=2 claim_txid={} claim_sats={} change_sats={}",
        claim_m_txid, gm.claim_value_sats, gm.change_sats);

    // 5. Disprove path on real regtest: challenger spends claim_m:0 via equivocation leaf, invalidating Payout!
    let disp = disprove_tx(&p, &claim_m, ch_addr.script_pubkey(), &s0, &s1).unwrap();
    let disp_txid = send(&disp).expect("regtest broadcast Disprove");
    mine(6);
    assert!(send(&payout_m).is_err(), "payout must fail once disproved on regtest");
    println!("[5.disprove] disprove_txid={} confirmed; operator payout rejected", disp_txid);

    println!("REGTEST_ANY_AMOUNT_ALL_PASS");
}
