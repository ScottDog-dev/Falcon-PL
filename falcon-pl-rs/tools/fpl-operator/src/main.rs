// Copyright (c) 2025-2026 Scott Thomas Reynolds. All rights reserved. See LICENSE.
//! fpl-operatord: Falcon PL BitVM2 bridge operator node (operator network).
//!
//! Every operator runs the same kit:
//!  * reads BTC withdrawals from the Falcon ledger (falcon-pl-ctl status ->
//!    rails[BTC].bitvm2_claims) and maps each to a presigned deposit graph;
//!  * gossips signed records (WithdrawalSeen, ClaimIntent, PayoutTx, Kickoff,
//!    Heartbeat, Disagreement, Challenge) to registered peers, persisted + replayed;
//!  * PRE-CLAIM CROSS-CHECK: fronts BTC / kicks off only when a quorum of peers
//!    signed the same withdrawal binding; any mismatch halts and alerts;
//!  * fronts the payout from ITS OWN bitcoind wallet and runs the graph steps;
//!  * WATCHES all operators' claims vs the Falcon ledger and challenges bad ones
//!    (disprove via the presigned graph earns the watcher a bounty on-chain);
//!  * serves /health (local) and a public JSON feed /feed for the status page.
//! Keys stay local (0600 file + own bitcoind wallet). Records carry facts, never
//! keys, never votes over funds: BTC moves only through the presigned graph.

mod any_amount;
mod deposits;
mod ledger;
mod gossip;
mod hygiene;
mod payout;
mod prover;

use gossip::{CrossCheck, Record, Signer_, Store};
use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}
fn log(msg: &str) {
    println!("{} fpl-operatord: {}", now(), msg);
}

// ---------------- config ----------------

#[derive(Debug, Clone, Serialize)]
struct Config {
    home: PathBuf,
    network: String,
    mode: String,
    falcon_ctl: String,
    falcon_rpc: String,
    falcon_account: String,
    bitcoin_cli: String,
    bitcoin_args: Vec<String>,
    btc_wallet: String,
    payout_fee_bps: u64,
    max_payout_sats: u64,
    min_wallet_reserve_sats: u64,
    poll_secs: u64,
    health_listen: String,
    p2p_listen: String,
    pregen_target: u64,
    bin_dir: PathBuf,
    esplora: String,
    kickoff_cmd: String,
    challenge_cmd: String,
    alert_cmd: String,
    btc_xonly_hex: String,
    btc_pubkey_hex: String,
    payout_address: String,
    fee_rate: u64,
    /// PEG_OUT fee rate (sat/vB, floor 2): paid ON TOP of the exact withdrawal amount.
    pegout_fee_rate: u64,
    quorum: Option<usize>,
    intent_wait_secs: u64,
    payout_deadline_secs: u64,
    heartbeat_secs: u64,
    name: String,
    max_peer_fee_bps: u64,
    pegout_fee_allow_sats: u64,
    challenge_retry_secs: u64,
    challenge_vk_dir: String,
    /// BRIDGE ledger duties (used only once the node reports bridge_operators.active).
    falcon_keys_dir: String,
    falcon_scheme: String,
    falcon_network_id: String,
    slash_cmd: String,
    reward_spk_hex: String,
    /// M1 attest via the public snarkjs prover (hook default bin/fpl-operator-attest.sh).
    attest_cmd: String,
    attest_zkey: String,
    attest_vk_json: String,
    attest_vk_hex: String,
    /// FPL_OP_ALLOW_UNATTESTED_PEGOUT=1: front peg-outs even with no attest prover
    /// (the ledger then refunds the claim after the window: double payout).
    allow_unattested: bool,
    /// Groth16 proof set (vk.bin/proof.bin/public.bin) passed as FPL_PROOF_DIR.
    proof_dir: String,
    disprove_vk_sha256: String,
    withdraw_vk_sha256: String,
    /// Optional HTTP(S) bridge intake base URL (FPL_OP_INTAKE_URL), optionally with a path prefix, for post-activation vault deposit auto-bind.
    intake_url: String,
}

fn parse_env_file(p: &Path) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    if let Ok(s) = std::fs::read_to_string(p) {
        for line in s.lines() {
            let l = line.trim();
            if l.is_empty() || l.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = l.split_once('=') {
                m.insert(k.trim().to_string(), v.trim().trim_matches('"').to_string());
            }
        }
    }
    m
}

impl Config {
    fn load(home: &Path) -> Config {
        let f = parse_env_file(&home.join("operator.env"));
        let g = |k: &str, d: &str| std::env::var(k).ok().or_else(|| f.get(k).cloned()).unwrap_or_else(|| d.to_string());
        let n = |k: &str, d: u64| g(k, &d.to_string()).parse().unwrap_or(d);
        Config {
            home: home.to_path_buf(),
            network: g("FPL_OP_NETWORK", "testnet4"),
            mode: g("FPL_OP_MODE", "dry-run"),
            falcon_ctl: g("FPL_OP_FALCON_CTL", "falcon-pl-ctl"),
            falcon_rpc: g("FPL_OP_FALCON_RPC", "127.0.0.1:19401"),
            falcon_account: g("FPL_OP_FALCON_ACCOUNT", ""),
            bitcoin_cli: g("FPL_OP_BITCOIN_CLI", "bitcoin-cli"),
            bitcoin_args: g("FPL_OP_BITCOIN_ARGS", "-testnet4").split_whitespace().map(String::from).collect(),
            btc_wallet: g("FPL_OP_BTC_WALLET", "fpl-operator"),
            payout_fee_bps: n("FPL_OP_PAYOUT_FEE_BPS", 30),
            max_payout_sats: n("FPL_OP_MAX_PAYOUT_SATS", 1_000_000),
            min_wallet_reserve_sats: n("FPL_OP_MIN_RESERVE_SATS", 50_000),
            poll_secs: n("FPL_OP_POLL_SECS", 30),
            health_listen: g("FPL_OP_HEALTH_LISTEN", "127.0.0.1:19480"),
            p2p_listen: g("FPL_OP_P2P_LISTEN", "0.0.0.0:19481"),
            pregen_target: n("FPL_OP_PREGEN_TARGET", 2),
            bin_dir: PathBuf::from(g("FPL_OP_BIN_DIR", &home.join("bin").to_string_lossy())),
            esplora: g("FPL_OP_ESPLORA", "https://mempool.space/testnet4/api"),
            kickoff_cmd: g("FPL_OP_KICKOFF_CMD", ""),
            challenge_cmd: g("FPL_OP_CHALLENGE_CMD", ""),
            alert_cmd: g("FPL_OP_ALERT_CMD", ""),
            btc_xonly_hex: g("FPL_OP_BTC_XONLY", ""),
            btc_pubkey_hex: g("FPL_OP_BTC_PUBKEY", "").to_ascii_lowercase(),
            payout_address: g("FPL_OP_PAYOUT_ADDRESS", ""),
            fee_rate: n("FPL_OP_FEE_RATE", MIN_FEE_RATE).max(MIN_FEE_RATE),
            pegout_fee_rate: n("FPL_OP_PEGOUT_FEE_RATE", MIN_FEE_RATE).max(MIN_FEE_RATE),
            quorum: g("FPL_OP_QUORUM", "").parse().ok(),
            intent_wait_secs: n("FPL_OP_INTENT_WAIT_SECS", 60),
            payout_deadline_secs: n("FPL_OP_PAYOUT_DEADLINE_SECS", 6 * 3600),
            heartbeat_secs: n("FPL_OP_HEARTBEAT_SECS", 600),
            name: g("FPL_OP_NAME", "operator"),
            max_peer_fee_bps: n("FPL_OP_MAX_PEER_FEE_BPS", 100),
            pegout_fee_allow_sats: n("FPL_OP_PEGOUT_FEE_ALLOW_SATS", 1_000),
            challenge_retry_secs: n("FPL_OP_CHALLENGE_RETRY_SECS", 60),
            challenge_vk_dir: g("FPL_OP_CHALLENGE_VK_DIR", ""),
            falcon_keys_dir: g("FPL_OP_FALCON_KEYS_DIR", ""),
            falcon_scheme: g("FPL_OP_FALCON_SCHEME", "falcon"),
            falcon_network_id: g("FPL_OP_FALCON_NETWORK_ID", "2300"),
            slash_cmd: g("FPL_OP_SLASH_CMD", ""),
            reward_spk_hex: g("FPL_OP_REWARD_SPK", ""),
            attest_cmd: g("FPL_OP_ATTEST_CMD", ""),
            attest_zkey: g("FPL_OP_ATTEST_ZKEY", ""),
            attest_vk_json: g("FPL_OP_ATTEST_VK_JSON", ""),
            attest_vk_hex: g("FPL_OP_ATTEST_VK_HEX", ""),
            allow_unattested: g("FPL_OP_ALLOW_UNATTESTED_PEGOUT", "") == "1",
            proof_dir: g("FPL_OP_PROOF_DIR", ""),
            disprove_vk_sha256: g("FPL_OP_DISPROVE_VK_SHA256", ""),
            withdraw_vk_sha256: g("FPL_OP_WITHDRAW_VK_SHA256", ""),
            intake_url: g("FPL_OP_INTAKE_URL", ""),
        }
    }
    /// Checked FPL_PROOF_DIR (pinned disprove VK; no mock fallback off regtest).
    fn proof(&self) -> Result<Option<(PathBuf, String)>, String> {
        let pin = prover::expected_disprove_vk(&self.network, &self.disprove_vk_sha256);
        prover::resolve_proof_dir(&self.proof_dir, &self.challenge_vk_dir, &self.network, &pin)
    }
    fn proof_env(&self) -> Vec<(String, String)> {
        match self.proof() {
            Ok(Some((d, _))) => vec![("FPL_PROOF_DIR".into(), d.to_string_lossy().to_string())],
            _ => vec![],
        }
    }
    /// Withdraw (M1 attest) VK must match the pin when set / on testnet4.
    fn check_withdraw_vk(&self) -> Result<String, String> {
        let pin = if !self.withdraw_vk_sha256.is_empty() { self.withdraw_vk_sha256.to_ascii_lowercase() } else if self.network == "regtest" { String::new() } else { prover::TESTNET_WITHDRAW_VK_SHA256.into() };
        let sha = prover::withdraw_vk_sha(&self.attest_vk_hex)?;
        if !pin.is_empty() && sha != pin { return Err(format!("attest VK sha256 {sha} != pinned {pin}")); }
        Ok(sha)
    }
    fn secret_path(&self) -> PathBuf {
        self.home.join("keys").join("operator.secret")
    }
    fn pool(&self) -> PathBuf {
        self.home.join("pregen")
    }
    fn graphs(&self) -> PathBuf {
        self.home.join("graphs")
    }
    /// Can this operator submit the M1 Bitvm2AttestV2 that records a completed
    /// peg-out on the ledger? Without it the claim stays AwaitingPegout and the
    /// ledger refunds the user after `pegout_refund_ledgers` (double payout).
    fn attest_ready(&self) -> Result<(), String> {
        if self.attest_zkey.is_empty() || self.attest_vk_json.is_empty() {
            return Err("FPL_OP_ATTEST_ZKEY / FPL_OP_ATTEST_VK_JSON not set".into());
        }
        for (label, path) in [("FPL_OP_ATTEST_ZKEY", &self.attest_zkey), ("FPL_OP_ATTEST_VK_JSON", &self.attest_vk_json)] {
            let meta = std::fs::metadata(path).map_err(|e| format!("{label} {path}: {e}"))?;
            if !meta.is_file() {
                return Err(format!("{label} {path}: not a regular file"));
            }
        }
        self.check_withdraw_vk().map(|_| ())
    }

    /// From the PQ activation height reported by the node, attesting needs only
    /// the direct SHA-256 path: no Groth16 proving key or verification key.
    fn attest_ready_for(&self, status: &serde_json::Value) -> Result<(), String> {
        if direct_attestation_active(status)? {
            let tool = self.bin_dir.join("falcon-pl-bitvm2-attest");
            if !tool.is_file() {
                // The hook may run the tool from PATH when it sets FPL_ATTEST.
                if std::env::var("FPL_ATTEST").map(|v| Path::new(&v).is_file()).unwrap_or(false) {
                    return Ok(());
                }
                return Err(format!("{} not found (needed for sha256-direct-v1)", tool.display()));
            }
            return Ok(());
        }
        self.attest_ready()
    }

    fn live(&self) -> bool {
        self.mode == "live"
    }
    fn hook(&self, v: &str, default: &str) -> String {
        if v.is_empty() { self.bin_dir.join(default).to_string_lossy().to_string() } else { v.to_string() }
    }
}

/// Same decision as the node and the attest hook: the next ledger is tip + 1.
/// Older nodes that don't report the parameter support Groth16 only.
pub(crate) fn direct_attestation_active(status: &serde_json::Value) -> Result<bool, String> {
    let b = status.get("body").unwrap_or(status);
    let Some(p) = b.get("btc_pq_attest") else { return Ok(false) };
    let from = p["from_height"].as_u64().ok_or("btc_pq_attest.from_height missing or invalid")?;
    let tip = b["tip_height"].as_u64().or(b["height"].as_u64()).ok_or("status has no height")?;
    Ok(tip.saturating_add(1) >= from)
}

// ---------------- Falcon ledger reader ----------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct LedgerClaim {
    pub note_id: String,
    pub dest: String,
    pub amount: u64,
    pub open_height: u64,
    pub status: String,
    pub operator: String,
    pub pegout_txid_hex: String,
    pub claim_txid_hex: String,
}

impl LedgerClaim {
    fn binding(&self) -> String {
        gossip::binding(&self.note_id, &self.dest, self.amount, self.open_height)
    }
}

/// Ledger status JSON uses snake_case (`awaiting_pegout`); the kit compares CamelCase.
pub fn camel_status(s: &str) -> String {
    if !s.contains('_') && s.chars().next().map_or(false, |c| c.is_ascii_uppercase()) {
        return s.to_string();
    }
    s.split('_')
        .map(|w| {
            let mut c = w.chars();
            c.next().map(|f| f.to_ascii_uppercase().to_string() + c.as_str()).unwrap_or_default()
        })
        .collect()
}

pub fn parse_ledger(v: &serde_json::Value) -> (u64, Vec<LedgerClaim>) {
    // falcon-pl-ctl status wraps the ledger in {"type":..,"body":{..}}; accept both shapes.
    let v = if v["body"].is_object() { &v["body"] } else { v };
    let h = v["height"].as_u64().or(v["tip_height"].as_u64()).unwrap_or(0);
    let s = |c: &serde_json::Value, k: &str| c[k].as_str().unwrap_or("").to_string();
    let mut out = vec![];
    // BRIDGE: once the testnet4 rail exists, only its claims are served
    // (legacy BTC claims name testnet3 destinations).
    let rails: Vec<&serde_json::Value> = v["rails"].as_array().into_iter().flatten().collect();
    let want = if rails.iter().any(|r| r["asset"].as_str() == Some("BTC4")) { "btc4" } else { "btc" };
    for r in rails {
        if !r["asset"].as_str().unwrap_or("").eq_ignore_ascii_case(want) {
            continue;
        }
        for c in r["bitvm2_claims"].as_array().into_iter().flatten() {
            out.push(LedgerClaim {
                note_id: s(c, "note_id"),
                dest: s(c, "dest"),
                amount: c["amount"].as_u64().unwrap_or(0),
                open_height: c["open_height"].as_u64().unwrap_or(0),
                status: camel_status(&s(c, "status")),
                operator: s(c, "operator"),
                pegout_txid_hex: s(c, "pegout_txid_hex"),
                claim_txid_hex: s(c, "claim_txid_hex"),
            });
        }
    }
    (h, out)
}

// ---------------- external calls ----------------

fn run_cmd(prog: &str, args: &[String], envs: &[(String, String)]) -> Result<String, String> {
    let mut c = Command::new(prog);
    c.args(args).stdin(Stdio::null());
    for (k, v) in envs {
        c.env(k, v);
    }
    let o = c.output().map_err(|e| format!("{prog}: {e}"))?;
    if !o.status.success() {
        return Err(format!("{prog} exit {}: {}", o.status, String::from_utf8_lossy(&o.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&o.stdout).to_string())
}

fn btc(cfg: &Config, wallet: bool, args: &[&str]) -> Result<String, String> {
    let mut a = cfg.bitcoin_args.clone();
    if wallet {
        a.push(format!("-rpcwallet={}", cfg.btc_wallet));
    }
    a.extend(args.iter().map(|s| s.to_string()));
    run_cmd(&cfg.bitcoin_cli, &a, &[])
}

fn wallet_sats(cfg: &Config) -> Result<u64, String> {
    let v: serde_json::Value = serde_json::from_str(&btc(cfg, true, &["getbalances"])?).map_err(|e| e.to_string())?;
    let t = v["mine"]["trusted"].as_f64().ok_or("no trusted balance")?;
    Ok((t * 1e8).round() as u64)
}

fn falcon_status(cfg: &Config) -> Result<serde_json::Value, String> {
    let out = run_cmd(&cfg.falcon_ctl, &["--addr".into(), cfg.falcon_rpc.clone(), "status".into()], &[])?;
    serde_json::from_str(&out).map_err(|e| format!("status json: {e}"))
}

fn falcon_ledger(cfg: &Config) -> Result<(u64, Vec<LedgerClaim>), String> {
    Ok(parse_ledger(&falcon_status(cfg)?))
}

fn ctl_operator(cfg: &Config, body: &serde_json::Value, amount: u64) -> Result<String, String> {
    let args = ledger::ctl_args(&cfg.falcon_rpc, &cfg.falcon_account, body, amount, &cfg.falcon_scheme, &cfg.falcon_keys_dir, &cfg.falcon_network_id);
    run_cmd(&cfg.falcon_ctl, &args, &[])
}

// Validate the optional intake base URL without putting it in error messages,
// since a misconfigured URL may contain credentials.
fn split_intake_url(base: &str) -> Result<(bool, &str, &str), String> {
    let base = base.trim();
    let (secure, rest) = if let Some(r) = base.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = base.strip_prefix("http://") {
        (false, r)
    } else {
        return Err("invalid FPL_OP_INTAKE_URL: expected an http:// or https:// base URL".into());
    };
    if rest.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '?' | '#' | '\\')) {
        return Err("invalid FPL_OP_INTAKE_URL: whitespace, control characters, queries and fragments are not supported".into());
    }
    let (host, prefix) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].trim_end_matches('/')),
        None => (rest, ""),
    };
    if host.is_empty() || host.contains('@') {
        return Err("invalid FPL_OP_INTAKE_URL: a host is required and embedded credentials are not supported".into());
    }
    let port = if host.starts_with('[') {
        let end = host.find(']').ok_or("invalid FPL_OP_INTAKE_URL: invalid IPv6 host")?;
        host[1..end].parse::<std::net::Ipv6Addr>().map_err(|_| "invalid FPL_OP_INTAKE_URL: invalid IPv6 host")?;
        let tail = &host[end + 1..];
        if tail.is_empty() { None } else {
            Some(tail.strip_prefix(':').ok_or("invalid FPL_OP_INTAKE_URL: invalid host")?)
        }
    } else {
        match host.split_once(':') {
            Some((h, p)) => {
                if h.is_empty() { return Err("invalid FPL_OP_INTAKE_URL: a host is required".into()); }
                Some(p)
            }
            None => None,
        }
    };
    if let Some(p) = port {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) || !p.parse::<u16>().map(|n| n > 0).unwrap_or(false) {
            return Err("invalid FPL_OP_INTAKE_URL: invalid port".into());
        }
    }
    Ok((secure, host, prefix))
}

fn validate_intake_url(base: &str) -> Result<(), String> {
    if base.trim().is_empty() {
        return Ok(());
    }
    split_intake_url(base).map(|_| ())
}

fn fetch_vault_deposits(base: &str) -> Result<Vec<any_amount::IntakeVaultDeposit>, String> {
    let (secure, host, prefix) = split_intake_url(base).map_err(|e| format!("failed to fetch vault deposits: {e}"))?;
    let raw = if secure {
        let url = format!("{}/v1/vault-deposits", base.trim().trim_end_matches('/'));
        // curl is already used for HTTPS Bitcoin lookups. Keep certificate verification
        // enabled and do not follow redirects. -q must be first to ignore .curlrc.
        let args: Vec<String> = [
            "-q", "--silent", "--show-error", "--fail", "--proto", "=https",
            "--connect-timeout", "10", "--max-time", "20", "--globoff",
            "--write-out", "\n%{http_code}", "--url", &url,
        ].iter().map(|s| s.to_string()).collect();
        let out = run_cmd("curl", &args, &[])
            .map_err(|e| format!("failed to fetch vault deposits over HTTPS: {e}"))?;
        let (body, code) = out.rsplit_once('\n')
            .ok_or("failed to fetch vault deposits over HTTPS: missing status")?;
        if !code.parse::<u16>().map(|c| (200..300).contains(&c)).unwrap_or(false) {
            return Err(format!("failed to fetch vault deposits over HTTPS: HTTP {code}"));
        }
        body.to_string()
    } else {
        let has_port = if host.starts_with('[') {
            host.rsplit_once(']').map(|(_, tail)| tail.starts_with(':')).unwrap_or(false)
        } else {
            host.contains(':')
        };
        let address = if has_port { format!("http://{host}") } else { format!("http://{host}:80") };
        http("GET", &address, &format!("{prefix}/v1/vault-deposits"), None)
            .map_err(|e| format!("failed to fetch vault deposits over HTTP: {e}"))?
    };
    serde_json::from_str(&raw).map_err(|e| {
        // Do not log serde's message verbatim: it can contain values from the feed.
        format!("invalid vault deposits response at line {}, column {} ({:?})", e.line(), e.column(), e.classify())
    })
}

/// BRIDGE: ledger duties once the node reports the bridge height active.
fn ledger_duties(n: &Node, st: &mut State, status: &serde_json::Value, cap: u64) {
    let cfg = &n.cfg;
    if !ledger::bridge_active(status) || !cfg.live() || cfg.falcon_account.is_empty() {
        return;
    }
    if ledger::our_record(status, &cfg.falcon_account).is_none() {
        st.ledger_last_error = "bridge active but this account is not registered (fpl-operatord register)".into();
        return;
    }
    // liveness slot is hourly on the ledger; send twice per slot
    if now() >= st.last_ledger_heartbeat + 1800 {
        match ctl_operator(cfg, &ledger::heartbeat_body(cap), 0) {
            Ok(_) => st.last_ledger_heartbeat = now(),
            Err(e) => st.ledger_last_error = format!("heartbeat: {e}"),
        }
    }
    for g in deposits::index(&cfg.graphs()) {
        let key = g.dir.to_string_lossy().to_string();
        if st.ledger_bound.contains(&key) {
            continue;
        }
        let Ok(raw) = std::fs::read(g.dir.join("final.json")) else { continue };
        let Ok(v) = serde_json::from_slice::<serde_json::Value>(&raw) else { continue };
        // confirmed only when the ledger status shows the binding; resubmit at most every 10 min
        let depositor = ledger::request_depositor(&g.dir);
        let bodies: Vec<serde_json::Value> = ledger::bind_or_cosign_bodies(&v, &n.signer.xonly)
            .into_iter()
            .map(|mut b| {
                if !depositor.is_empty() {
                    b["depositor_account"] = serde_json::Value::String(depositor.clone());
                }
                b
            })
            .collect();
        let mut all = true;
        for b in &bodies {
            let dep = b["deposit_txid"].as_str().unwrap_or("");
            if ledger::is_bound(status, dep, &n.signer.xonly) {
                continue;
            }
            all = false;
            let tk = format!("bind:{dep}");
            if now() < st.bind_tried.get(&tk).copied().unwrap_or(0) + 600 {
                continue;
            }
            st.bind_tried.insert(tk, now());
            match ctl_operator(cfg, b, 0) {
                Ok(_) => log(&format!("ledger: graph bind submitted for deposit {dep}")),
                Err(e) => st.ledger_last_error = format!("graph bind: {e}"),
            }
        }
        if all {
            st.ledger_bound.insert(key);
        }
    }
    // re-check submitted slashes against the ledger; resubmit if not applied in 30 min
    let sub: Vec<(String, (String, String, u64))> = st.slash_submitted.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    for (txid, (op, dep, at)) in sub {
        if ledger::slash_applied(status, &dep, &op) {
            log(&format!("ledger: slash of {op} for deposit {dep} applied (disprove {txid})"));
            st.slash_submitted.remove(&txid);
            st.slash_done.insert(txid, op);
        } else if now() >= at + 1800 {
            st.ledger_last_error = format!("slash {txid} not applied after 30 min; resubmitting");
            st.slash_submitted.remove(&txid);
            st.slash_pending.insert(txid, (op, dep));
        }
    }
    attest_duties(n, st, status);
    btc4_header_duty(n, st, status);
    vault_deposit_bind_duty(n, st, status);
    btc4_pegin_duty(n, st, status);
    let pending: Vec<(String, (String, String))> = st.slash_pending.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    for (txid, (op, dep)) in pending {
        let hook = cfg.hook(&cfg.slash_cmd, "fpl-operator-slash.sh");
        let mut cli = vec![cfg.bitcoin_cli.clone()];
        cli.extend(cfg.bitcoin_args.iter().cloned());
        let (code, _out, err) = run_cmd_full(&hook, &[
            ("FPL_SLASH_TXID".into(), txid.clone()),
            ("FPL_SLASH_OPERATOR".into(), op.clone()),
            ("FPL_SLASH_DEPOSIT".into(), dep.clone()),
            ("FPL_OP_BITCOIN_CLI".into(), cli.join(" ")),
            ("FPL_OP_FALCON_CTL".into(), cfg.falcon_ctl.clone()),
            ("FPL_OP_FALCON_RPC".into(), cfg.falcon_rpc.clone()),
            ("FPL_OP_FALCON_ACCOUNT".into(), cfg.falcon_account.clone()),
            ("FPL_OP_FALCON_KEYS_DIR".into(), cfg.falcon_keys_dir.clone()),
            ("FPL_OP_FALCON_SCHEME".into(), cfg.falcon_scheme.clone()),
            ("FPL_OP_FALCON_NETWORK_ID".into(), cfg.falcon_network_id.clone()),
            ("FPL_OP_BIN_DIR".into(), cfg.bin_dir.to_string_lossy().to_string()),
        ]);
        if code == 0 {
            log(&format!("ledger: slash evidence for {op} (disprove {txid}) submitted; waiting for the ledger to apply it"));
            st.slash_pending.remove(&txid);
            st.slash_submitted.insert(txid, (op, dep, now()));
        } else {
            // not enough confirmations yet / transient: retry next poll
            st.ledger_last_error = format!("slash {txid}: exit {code}: {}", err.trim().chars().take(200).collect::<String>());
        }
    }
}

/// BRIDGE BTC4: relay testnet4 headers from our node to the ledger rail
/// (permissionless; every operator does it, duplicates are refused).
fn btc4_header_duty(n: &Node, st: &mut State, status: &serde_json::Value) {
    let cfg = &n.cfg;
    let Some((rail_tip, _)) = ledger::btc4_rail(status) else { return };
    let Ok(node_tip) = btc(cfg, false, &["getblockcount"]).map(|s| s.trim().parse::<u64>().unwrap_or(0)) else { return };
    let start = if rail_tip == 0 { ledger::btc4_checkpoint_height() } else { rail_tip + 1 };
    if node_tip < start || now() < st.btc4_hdr_tried + 20 {
        return;
    }
    st.btc4_hdr_tried = now();
    let seq0 = ledger::account_sequence(&run_cmd(&cfg.falcon_ctl, &["--addr".into(), cfg.falcon_rpc.clone(), "account".into(), "--account".into(), cfg.falcon_account.clone()], &[]).unwrap_or_default());
    let Some(seq0) = seq0 else { return };
    let end = node_tip.min(start + ledger::BTC4_HEADER_BURST - 1);
    for (i, h) in (start..=end).enumerate() {
        let Ok(hash) = btc(cfg, false, &["getblockhash", &h.to_string()]) else { break };
        let Ok(raw) = btc(cfg, false, &["getblockheader", hash.trim(), "false"]) else { break };
        let mut a = vec!["--addr".to_string(), cfg.falcon_rpc.clone(), "submit-btc-header".into(),
            "--account".into(), cfg.falcon_account.clone(), "--asset".into(), "BTC4".into(),
            "--raw".into(), raw.trim().to_string(), "--height".into(), h.to_string(),
            "--scheme".into(), cfg.falcon_scheme.clone(), "--network-id".into(), cfg.falcon_network_id.clone(),
            "--sequence".into(), (seq0 + i as u64).to_string()];
        if !cfg.falcon_keys_dir.is_empty() {
            a.push("--keys-dir".into());
            a.push(cfg.falcon_keys_dir.clone());
        }
        if let Err(e) = run_cmd(&cfg.falcon_ctl, &a, &[]) {
            st.ledger_last_error = format!("btc4 header {h}: {}", e.chars().take(160).collect::<String>());
            break;
        }
    }
}

/// BRIDGE BTC4: submit the SPV mint for bound peg-ins once confirmed (>= 6).

/// Post-activation auto-bind loop: poll `{intake_url}/v1/vault-deposits`,
/// independently verify each salted N-of-N `script_pubkey_hex`, persist its
/// salt to `graphs/vault-salts.json` (0600), and submit `operator_vault_deposit_bind`
/// so all 3 operators reach quorum with zero manual `falcon-pl-ctl` steps.
fn vault_deposit_bind_duty(n: &Node, st: &mut State, status: &serde_json::Value) {
    let cfg = &n.cfg;
    if !ledger::btc_any_amount_active(status) || cfg.intake_url.trim().is_empty() {
        return;
    }
    let b = status.get("body").unwrap_or(status);
    let mut active_keys: Vec<String> = b["bridge_operators"]["operators"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, v)| v["status"].as_str() == Some("Active"))
        .filter_map(|(_, v)| v["btc_xonly_hex"].as_str().map(|s| s.trim().to_ascii_lowercase()))
        .collect();
    active_keys.sort();
    active_keys.dedup();
    if active_keys.is_empty() {
        return;
    }
    let items = match fetch_vault_deposits(&cfg.intake_url) {
        Ok(v) => v,
        Err(e) => {
            log(&format!("vault-bind: {e}; will retry on the next poll"));
            return;
        }
    };
    let salts_path = cfg.graphs().join("vault-salts.json");
    let mut salts: BTreeMap<String, String> = std::fs::read_to_string(&salts_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    let mut salts_dirty = false;
    for item in &items {
        if let Err(e) = any_amount::verify_vault_deposit_feed_item(item, &active_keys) {
            log(&format!("vault-bind: refusing invalid intake deposit {}: {e}", item.deposit_txid));
            continue;
        }
        let op = format!("{}:{}", item.deposit_txid.to_ascii_lowercase(), item.vout);
        if salts.get(&op).map(|s| s.as_str()) != Some(item.salt_hex.as_str()) {
            salts.insert(op, item.salt_hex.to_ascii_lowercase());
            salts_dirty = true;
        }
        let tk = format!("vbind:{}", item.deposit_txid.to_ascii_lowercase());
        if now() < st.bind_tried.get(&tk).copied().unwrap_or(0) + 60 {
            continue;
        }
        // Skip if already bound on ledger by us or already in vault_deposits
        if b["btc_any_amount"]["vault_deposits"].get(&format!("{}:0", item.deposit_txid.to_ascii_lowercase())).is_some() {
            continue;
        }
        st.bind_tried.insert(tk, now());
        if !cfg.live() {
            log(&format!("vault-bind: dry-run verified {} ({} sats) for {}", item.deposit_txid, item.funding_sats, item.account));
            continue;
        }
        let body = any_amount::vault_deposit_bind_ledger_body(item);
        match ctl_operator(cfg, &body, 0) {
            Ok(_) => log(&format!("vault-bind: submitted operator_vault_deposit_bind for {}", item.deposit_txid)),
            Err(e) => {
                let msg = format!("vault-bind {}: {}", item.deposit_txid, e.chars().take(160).collect::<String>());
                log(&msg);
                st.ledger_last_error = msg;
            }
        }
    }
    if salts_dirty {
        let _ = std::fs::create_dir_all(cfg.graphs());
        if let Ok(json_str) = serde_json::to_string_pretty(&salts) {
            if let Err(e) = std::fs::write(&salts_path, json_str) {
                log(&format!("vault-bind: failed to save {}: {e}", salts_path.display()));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&salts_path, std::fs::Permissions::from_mode(0o600));
            }
        }
    }
}

fn btc4_pegin_duty(n: &Node, st: &mut State, status: &serde_json::Value) {
    let cfg = &n.cfg;
    let Some((_, minted)) = ledger::btc4_rail(status) else { return };
    let mut candidate_txids: Vec<String> = deposits::index(&cfg.graphs())
        .into_iter()
        .filter(|g| !ledger::request_depositor(&g.dir).is_empty())
        .map(|g| g.confirm_outpoint.split(':').next().unwrap_or("").to_ascii_lowercase())
        .collect();
    if ledger::btc_any_amount_active(status) {
        candidate_txids.extend(any_amount::vault_deposits_ready_for_pegin(status, &minted));
    }
    candidate_txids.sort();
    candidate_txids.dedup();
    for txid in candidate_txids {
        if txid.len() != 64 || minted.contains(&txid) {
            continue;
        }
        let tk = format!("pegin:{txid}");
        if now() < st.bind_tried.get(&tk).copied().unwrap_or(0) + 120 {
            continue;
        }
        st.bind_tried.insert(tk, now());
        let hook = cfg.hook("", "fpl-operator-pegin.sh");
        let mut cli = vec![cfg.bitcoin_cli.clone()];
        cli.extend(cfg.bitcoin_args.iter().cloned());
        let (code, _o, err) = run_cmd_full(&hook, &[
            ("FPL_PEGIN_TXID".into(), txid.clone()),
            ("FPL_OP_BITCOIN_CLI".into(), cli.join(" ")),
            ("FPL_OP_FALCON_CTL".into(), cfg.falcon_ctl.clone()),
            ("FPL_OP_FALCON_RPC".into(), cfg.falcon_rpc.clone()),
            ("FPL_OP_FALCON_ACCOUNT".into(), cfg.falcon_account.clone()),
            ("FPL_OP_FALCON_KEYS_DIR".into(), cfg.falcon_keys_dir.clone()),
            ("FPL_OP_FALCON_SCHEME".into(), cfg.falcon_scheme.clone()),
            ("FPL_OP_FALCON_NETWORK_ID".into(), cfg.falcon_network_id.clone()),
            ("FPL_OP_BIN_DIR".into(), cfg.bin_dir.to_string_lossy().to_string()),
        ]);
        if code == 0 {
            log(&format!("ledger: btc4 peg-in mint submitted for {txid}"));
        } else if code != 3 {
            st.ledger_last_error = format!("pegin {txid}: exit {code}: {}", err.trim().chars().take(160).collect::<String>());
        }
    }
}

/// Refuse to front a peg-out the ledger can never see completed: with no
/// attest prover the claim is refunded after the window and the user is paid twice.
pub(crate) fn front_blocked(attest: Result<(), String>, allow_unattested: bool) -> Option<String> {
    match attest {
        Ok(()) => None,
        Err(_) if allow_unattested => None,
        Err(e) => Some(format!("not fronting: attest prover not ready ({e}); ledger would refund after the window (double payout). Set FPL_OP_ALLOW_UNATTESTED_PEGOUT=1 to override")),
    }
}

/// M1: our claims with a mined PEG_OUT still awaiting attest on the ledger.
pub(crate) fn attest_due(ledger: &[LedgerClaim], claims: &BTreeMap<String, (String, String)>) -> Vec<(String, String, String)> {
    claims
        .iter()
        .filter(|(_, (pegout, _))| pegout.len() == 64)
        .filter_map(|(note, (pegout, k1))| {
            let lc = ledger.iter().find(|l| &l.note_id == note)?;
            matches!(lc.status.as_str(), "AwaitingPegout" | "PegoutPosted").then(|| (note.clone(), pegout.clone(), k1.clone()))
        })
        .collect()
}

/// M1 Bitvm2AttestV2 for our peg-outs through the snarkjs prover hook. The hook exits
/// non-zero until the peg-out has the ledger's confirmations and a final checkpoint exists.
fn attest_duties(n: &Node, st: &mut State, status: &serde_json::Value) {
    let cfg = &n.cfg;
    if let Err(e) = cfg.attest_ready_for(status) {
        // Loud, not silent: a mined peg-out we cannot attest will be refunded.
        let (_, ledger) = parse_ledger(status);
        for c in st.claims.iter().filter(|(_, c)| c.peg_out_txid.len() == 64) {
            if let Some(lc) = ledger.iter().find(|l| &l.note_id == c.0 && matches!(l.status.as_str(), "AwaitingPegout" | "PegoutPosted")) {
                let refund_at = ledger::refund_height(status, lc.open_height).unwrap_or(0);
                let msg = format!("attest: cannot record peg-out {} for {} ({e}); ledger refunds it at height {refund_at}", c.1.peg_out_txid, c.0);
                if st.ledger_last_error != msg {
                    log(&msg);
                    st.ledger_last_error = msg;
                }
            }
        }
        return;
    }
    let (_, ledger) = parse_ledger(status);
    let ours: BTreeMap<String, (String, String)> = st
        .claims
        .iter()
        .filter(|(_, c)| matches!(c.phase.as_str(), "kickoff" | "done"))
        .map(|(k, c)| {
            let k1 = std::fs::read_to_string(Path::new(&c.deposit_dir).join("kick_off_1.txid")).unwrap_or_default().trim().to_string();
            (k.clone(), (c.peg_out_txid.clone(), k1))
        })
        .collect();
    for (note, _) in ours.iter() {
        if st.attest_tried.contains_key(note) && ledger.iter().any(|l| &l.note_id == note && !matches!(l.status.as_str(), "AwaitingPegout" | "PegoutPosted")) {
            if st.attest_done.insert(note.clone()) {
                log(&format!("ledger: attest for {note} applied"));
            }
        }
    }
    for (note, pegout, k1) in attest_due(&ledger, &ours) {
        let retry_secs: u64 = std::env::var("FPL_OP_ATTEST_RETRY_SECS").ok().and_then(|v| v.parse().ok()).unwrap_or(30);
        if now() < st.attest_tried.get(&note).copied().unwrap_or(0) + retry_secs {
            continue;
        }
        st.attest_tried.insert(note.clone(), now());
        let hook = cfg.hook(&cfg.attest_cmd, "fpl-operator-attest.sh");
        let mut cli = vec![cfg.bitcoin_cli.clone()];
        cli.extend(cfg.bitcoin_args.iter().cloned());
        let (code, _out, err) = run_cmd_full(&hook, &[
            ("FPL_ATTEST_NOTE".into(), note.clone()),
            ("FPL_ATTEST_PEGOUT_TXID".into(), pegout.clone()),
            ("FPL_ATTEST_CLAIM_TXID".into(), k1),
            ("FPL_ZKEY".into(), cfg.attest_zkey.clone()),
            ("FPL_VK_JSON".into(), cfg.attest_vk_json.clone()),
            ("FPL_VK_HEX".into(), cfg.attest_vk_hex.clone()),
            ("FPL_OP_BITCOIN_CLI".into(), cli.join(" ")),
            ("FPL_OP_BITCOIN_ARGS".into(), String::new()),
            ("FPL_OP_FALCON_CTL".into(), cfg.falcon_ctl.clone()),
            ("FPL_OP_FALCON_RPC".into(), cfg.falcon_rpc.clone()),
            ("FPL_OP_FALCON_ACCOUNT".into(), cfg.falcon_account.clone()),
            ("FPL_OP_FALCON_KEYS_DIR".into(), cfg.falcon_keys_dir.clone()),
            ("FPL_OP_FALCON_SCHEME".into(), cfg.falcon_scheme.clone()),
            ("FPL_OP_FALCON_NETWORK_ID".into(), cfg.falcon_network_id.clone()),
            ("FPL_OP_BIN_DIR".into(), cfg.bin_dir.to_string_lossy().to_string()),
            ("FPL_BITCOIN_INPUT_DIR".into(), cfg.home.join("bitcoin-assert").to_string_lossy().to_string()),
        ]);
        if code == 0 {
            log(&format!("ledger: M1 attest for {note} (peg-out {pegout}) submitted"));
        } else {
            st.ledger_last_error = format!("attest {note}: exit {code}: {}", err.trim().chars().take(200).collect::<String>());
        }
    }
}

/// Outputs (value, scriptPubKey hex) of a BTC tx (own node, txindex=1) and its confirmations.
fn btc_tx_outputs(cfg: &Config, txid: &str) -> Result<(Vec<(u64, String)>, u64), String> {
    let v: serde_json::Value = serde_json::from_str(&btc(cfg, false, &["getrawtransaction", txid, "true"])?).map_err(|e| e.to_string())?;
    let outs = v["vout"].as_array().into_iter().flatten()
        .map(|o| ((o["value"].as_f64().unwrap_or(0.0) * 1e8).round() as u64, o["scriptPubKey"]["hex"].as_str().unwrap_or("").to_ascii_lowercase()))
        .collect();
    Ok((outs, v["confirmations"].as_u64().unwrap_or(0)))
}

/// Run a hook, returning (exit code, stdout, stderr) without failing on non-zero exit.
fn run_cmd_full(prog: &str, envs: &[(String, String)]) -> (i32, String, String) {
    let mut c = Command::new(prog);
    c.stdin(Stdio::null());
    for (k, v) in envs {
        c.env(k, v);
    }
    match c.output() {
        Ok(o) => (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).to_string(), String::from_utf8_lossy(&o.stderr).to_string()),
        Err(e) => (-1, String::new(), format!("{prog}: {e}")),
    }
}

/// Outcome of looking a txid up on Bitcoin for payout verification.
#[derive(Debug, Clone, PartialEq)]
enum TxLookup {
    /// (outputs as (sats, spk_hex), confirmations)
    Found(Vec<(u64, String)>, u64),
    /// Genuinely absent: bitcoind returned RPC -5 with a synced txindex.
    NotFound,
    /// Could not tell (bitcoind down/erroring, index not synced, esplora unreachable): skip, retry later.
    Unavailable(String),
}

/// True only for bitcoind's RPC -5 "No such mempool or blockchain transaction".
fn is_rpc_tx_not_found(err: &str) -> bool {
    err.contains("No such mempool or blockchain transaction") && (err.contains("code: -5") || err.contains("\"code\":-5"))
}

/// Pure resolution logic (unit-tested): a -5 counts as not-found only with a synced txindex;
/// any other bitcoind error falls back to esplora; if esplora can't confirm presence either, Unavailable.
fn resolve_tx_lookup(
    rpc: Result<(Vec<(u64, String)>, u64), String>,
    txindex_synced: impl FnOnce() -> bool,
    esplora: impl FnOnce() -> Result<(Vec<(u64, String)>, u64), String>,
) -> TxLookup {
    match rpc {
        Ok((o, c)) => TxLookup::Found(o, c),
        Err(e) if is_rpc_tx_not_found(&e) && txindex_synced() => TxLookup::NotFound,
        Err(e) => match esplora() {
            Ok((o, c)) => TxLookup::Found(o, c),
            Err(e2) => TxLookup::Unavailable(format!("bitcoind: {e}; esplora: {e2}")),
        },
    }
}

fn btc_txindex_synced(cfg: &Config) -> bool {
    btc(cfg, false, &["getindexinfo", "txindex"])
        .ok()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .and_then(|v| v["txindex"]["synced"].as_bool())
        .unwrap_or(false)
}

/// Parse an esplora `/tx/<txid>` JSON body into (outputs, confirmations-ish: 1 if confirmed else 0).
fn parse_esplora_tx(body: &str) -> Result<(Vec<(u64, String)>, u64), String> {
    let v: serde_json::Value = serde_json::from_str(body).map_err(|e| format!("esplora json: {e}"))?;
    let vout = v["vout"].as_array().ok_or("esplora: no vout")?;
    let outs = vout.iter()
        .map(|o| (o["value"].as_u64().unwrap_or(0), o["scriptpubkey"].as_str().unwrap_or("").to_ascii_lowercase()))
        .collect();
    Ok((outs, if v["status"]["confirmed"].as_bool().unwrap_or(false) { 1 } else { 0 }))
}

fn esplora_tx_outputs(cfg: &Config, txid: &str) -> Result<(Vec<(u64, String)>, u64), String> {
    if cfg.esplora.is_empty() {
        return Err("no esplora configured".into());
    }
    let url = format!("{}/tx/{}", cfg.esplora.trim_end_matches('/'), txid);
    let body = run_cmd("curl", &["-sSf".into(), "--max-time".into(), "20".into(), url], &[])?;
    parse_esplora_tx(&body)
}

fn btc_tx_lookup(cfg: &Config, txid: &str) -> TxLookup {
    resolve_tx_lookup(btc_tx_outputs(cfg, txid), || btc_txindex_synced(cfg), || esplora_tx_outputs(cfg, txid))
}

fn deposit_unspent(cfg: &Config, outpoint: &str) -> bool {
    let (txid, vout) = outpoint.split_once(':').unwrap_or((outpoint, "0"));
    btc(cfg, false, &["gettxout", txid, vout]).map(|s| !s.trim().is_empty()).unwrap_or(false)
}

/// Free fronting capacity: wallet minus amounts committed to in-flight payouts
/// (claims we sent an intent for but have not funded yet; funded payouts have
/// already left the wallet) minus the configured reserve.
fn available_capacity(cfg: &Config, wallet: u64, st: &State) -> u64 {
    let committed: u64 = st.claims.values().filter(|c| c.phase == "intent").map(|c| payout_funding_sats(c.amount, cfg.pegout_fee_rate)).sum();
    wallet.saturating_sub(committed).saturating_sub(cfg.min_wallet_reserve_sats)
}

/// Floor for operator-paid fee rates (sat/vB): 0.125-1 sat/vB payouts sat unconfirmed on testnet4.
pub(crate) const MIN_FEE_RATE: u64 = 2;
/// PEG_OUT vsize estimate (1 P2WSH(P2PK) input, 1 output), as upstream MIN_RELAY_FEE_PEG_OUT.
pub(crate) const PEG_OUT_VSIZE: u64 = 122;

/// Sats the PEG_OUT itself pays in fees at `rate` sat/vB.
pub(crate) fn pegout_fee_sats(rate: u64) -> u64 {
    rate.max(MIN_FEE_RATE) * PEG_OUT_VSIZE
}

/// PEG_OUT input the operator funds: the EXACT withdrawal amount (ledger M1 attest requires an
/// output of exactly the burn amount to the dest) plus the PEG_OUT fee on top.
pub(crate) fn payout_funding_sats(amount: u64, pegout_fee_rate: u64) -> u64 {
    amount + pegout_fee_sats(pegout_fee_rate)
}

fn fronted_amount(cfg: &Config, amount: u64) -> u64 {
    amount - (amount as u128 * cfg.payout_fee_bps as u128 / 10_000) as u64
}

fn pool_ready(cfg: &Config) -> u64 {
    std::fs::read_dir(cfg.pool().join("ready")).map(|d| d.filter_map(|e| e.ok()).count() as u64).unwrap_or(0)
}

fn read_secret(cfg: &Config) -> Result<String, String> {
    let p = cfg.secret_path();
    let s = std::fs::read_to_string(&p).map_err(|_| format!("missing {}", p.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&p).map(|m| m.permissions().mode() & 0o077).unwrap_or(0);
        if mode != 0 {
            return Err(format!("{} must be 0600", p.display()));
        }
    }
    Ok(s.trim().to_string())
}

// ---------------- state ----------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct ClaimState {
    note_id: String,
    dest: String,
    amount: u64,
    binding: String,
    deposit_dir: String,
    deposit_outpoint: String,
    fronted_sats: u64,
    payout_txid: String,
    #[serde(default)]
    peg_out_txid: String,
    phase: String, // seen | intent | fronted | kickoff | done | lost | skipped | halted | error
    detail: String,
    updated: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Disagreement {
    note_id: String,
    kind: String,
    detail: String,
    peer: String,
    ts: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct State {
    claims: BTreeMap<String, ClaimState>,
    halted: bool,
    halt_reason: String,
    disagreements: Vec<Disagreement>,
    challenged: BTreeSet<String>,
    last_heartbeat: u64,
    #[serde(default)]
    last_capacity: Option<u64>,
    peer_cursor: BTreeMap<String, u64>,
    /// on-chain challenges detected but not yet broadcast (keyed chain:<operator>:<deposit>)
    #[serde(default)]
    challenge_pending: BTreeMap<String, PendingChallenge>,
    /// chain key -> challenge txid (or "already:<txid>") once on chain: never challenge twice
    #[serde(default)]
    challenge_txids: BTreeMap<String, String>,
    /// BRIDGE ledger duties (inert before activation).
    #[serde(default)]
    last_ledger_heartbeat: u64,
    #[serde(default)]
    ledger_bound: BTreeSet<String>,
    /// mined Disprove txid -> (cheating operator x-only, deposit confirm txid)
    #[serde(default)]
    slash_pending: BTreeMap<String, (String, String)>,
    #[serde(default)]
    slash_done: BTreeMap<String, String>,
    #[serde(default)]
    ledger_last_error: String,
    #[serde(default)]
    bind_tried: BTreeMap<String, u64>,
    /// submitted slash evidence awaiting ledger application: txid -> (operator, deposit, submitted_at)
    #[serde(default)]
    slash_submitted: BTreeMap<String, (String, String, u64)>,
    /// M1 attest: note -> last attempt (retry every 10 min until the ledger leaves AwaitingPegout/PegoutPosted)
    #[serde(default)]
    attest_tried: BTreeMap<String, u64>,
    #[serde(default)]
    attest_done: BTreeSet<String>,
    #[serde(default)]
    btc4_hdr_tried: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PendingChallenge {
    note_id: String,
    binding: String,
    operator: String,
    deposit: String,
    reason: String,
    attempts: u64,
    last_try: u64,
    last_result: String,
    dry_run_done: bool,
}

impl State {
    fn load(p: &Path) -> State {
        std::fs::read_to_string(p).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
    }
    fn save(&self, p: &Path) {
        let tmp = p.with_extension("tmp");
        if std::fs::write(&tmp, serde_json::to_vec_pretty(self).unwrap()).is_ok() {
            let _ = std::fs::rename(tmp, p);
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
struct Health {
    version: String,
    name: String,
    network: String,
    mode: String,
    operator_xonly: String,
    started: u64,
    last_poll: u64,
    last_error: String,
    falcon_ok: bool,
    falcon_height: u64,
    btc_ok: bool,
    btc_wallet_sats: u64,
    /// Free BTC for fronting: wallet - committed (won/intent, not yet funded) - reserve.
    #[serde(default)]
    available_sats: u64,
    pregen_ready: u64,
    pregen_target: u64,
    pregen_running: bool,
    deposits_indexed: u64,
    registered_peers: u64,
    quorum: u64,
    halted: bool,
    halt_reason: String,
    open_claims_seen: u64,
    fronted_total: u64,
    claims: Vec<ClaimState>,
    ledger: Vec<LedgerClaim>,
    disagreements: Vec<Disagreement>,
}

// ---------------- node shared ----------------

struct Node {
    cfg: Config,
    signer: Signer_,
    registry: Vec<gossip::Peer>,
    store: Mutex<Store>,
    health: Mutex<Health>,
    /// Serializes pending claim-plan co-signature file updates.
    cosign_lock: Mutex<()>,
}

impl Node {
    fn registry_keys(&self) -> BTreeSet<String> {
        let mut s: BTreeSet<String> = self.registry.iter().map(|p| p.xonly.to_ascii_lowercase()).collect();
        s.insert(self.signer.xonly.clone());
        s
    }
    fn quorum(&self) -> usize {
        self.cfg.quorum.unwrap_or_else(|| gossip::quorum(self.registry_keys().len()))
    }
    /// Sign, store, push to peers.
    fn emit(&self, kind: &str, note: &str, binding: &str, data: &[(&str, String)]) {
        let r = self.signer.sign(Record {
            v: 1,
            kind: kind.into(),
            note_id: note.into(),
            binding: binding.into(),
            data: data.iter().map(|(k, v)| (k.to_string(), v.clone())).collect(),
            signer: String::new(),
            ts: now(),
            sig: String::new(),
        });
        self.store.lock().unwrap().accept(r.clone(), &self.registry_keys(), now());
        let body = serde_json::to_string(&r).unwrap();
        for p in &self.registry {
            if p.url.is_empty() || p.xonly.eq_ignore_ascii_case(&self.signer.xonly) {
                continue;
            }
            if let Err(e) = http("POST", &p.url, "/gossip", Some(&body)) {
                log(&format!("push to {}: {e}", p.name));
            }
        }
    }
    fn pull_peers(&self, st: &mut State) {
        for p in &self.registry {
            if p.url.is_empty() || p.xonly.eq_ignore_ascii_case(&self.signer.xonly) {
                continue;
            }
            let since = st.peer_cursor.get(&p.xonly).copied().unwrap_or(0);
            match http("GET", &p.url, &format!("/gossip?since={since}"), None) {
                Ok(body) => {
                    let recs: Vec<Record> = serde_json::from_str(&body).unwrap_or_default();
                    let keys = self.registry_keys();
                    let mut store = self.store.lock().unwrap();
                    let mut max = since;
                    for r in recs {
                        max = max.max(r.ts);
                        store.accept(r, &keys, now());
                    }
                    st.peer_cursor.insert(p.xonly.clone(), max);
                }
                Err(e) => log(&format!("pull from {}: {e}", p.name)),
            }
        }
    }
}

// minimal HTTP/1.1 client (plain TCP; run peers over WireGuard/TLS proxy)
fn http(method: &str, base: &str, path: &str, body: Option<&str>) -> Result<String, String> {
    let hostport = base.trim_start_matches("http://").trim_end_matches('/');
    let mut s = TcpStream::connect(hostport).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(Duration::from_secs(10))).ok();
    s.set_write_timeout(Some(Duration::from_secs(10))).ok();
    let b = body.unwrap_or("");
    write!(s, "{method} {path} HTTP/1.1\r\nHost: {hostport}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len()).map_err(|e| e.to_string())?;
    let mut resp = String::new();
    s.read_to_string(&mut resp).map_err(|e| e.to_string())?;
    let (head, body) = resp.split_once("\r\n\r\n").ok_or("bad response")?;
    if !head.starts_with("HTTP/1.1 2") && !head.starts_with("HTTP/1.0 2") {
        return Err(head.lines().next().unwrap_or("").to_string());
    }
    Ok(body.to_string())
}

// ---------------- operator flow ----------------

fn alert(n: &Node, st: &mut State, d: Disagreement) {
    log(&format!("ALERT {} {}: {}", d.kind, d.note_id, d.detail));
    let hook = n.cfg.alert_cmd.clone();
    if !hook.is_empty() {
        let _ = run_cmd(&hook, &[], &[("FPL_ALERT_KIND".into(), d.kind.clone()), ("FPL_ALERT_NOTE".into(), d.note_id.clone()), ("FPL_ALERT_DETAIL".into(), d.detail.clone())]);
    }
    n.emit("Disagreement", &d.note_id, "", &[("kind", d.kind.clone()), ("detail", d.detail.clone()), ("peer", d.peer.clone())]);
    st.disagreements.push(d);
    if st.disagreements.len() > 500 {
        st.disagreements.remove(0);
    }
}

fn pick_deposit(n: &Node, st: &State, deps: &[deposits::DepositGraph], c: &LedgerClaim) -> Option<deposits::DepositGraph> {
    let taken: BTreeSet<String> = st.claims.values().map(|c| c.deposit_outpoint.clone()).collect();
    let store = n.store.lock().unwrap();
    let gossip_taken: BTreeSet<String> = store.records.iter().filter(|r| r.kind == "ClaimIntent" && r.note_id != c.note_id).filter_map(|r| r.data.get("deposit").cloned()).collect();
    deps.iter()
        .filter(|d| d.amount == c.amount)
        .filter(|d| n.cfg.btc_pubkey_hex.is_empty() || d.operator_pubkeys.contains(&n.cfg.btc_pubkey_hex))
        .filter(|d| !taken.contains(&d.confirm_outpoint) && !gossip_taken.contains(&d.confirm_outpoint))
        .find(|d| deposit_unspent(&n.cfg, &d.confirm_outpoint))
        .cloned()
}

fn write_falcon_claims(n: &Node, c: &ClaimState, ledger: &LedgerClaim) -> Result<PathBuf, String> {
    let p = n.cfg.home.join("claims").join(format!("{}.json", c.note_id));
    std::fs::create_dir_all(p.parent().unwrap()).map_err(|e| e.to_string())?;
    let v = serde_json::json!([{
        "note_id": c.note_id, "dest": c.dest, "amount": c.amount, "open_height": ledger.open_height,
        "deposit_confirm_outpoint": c.deposit_outpoint, "operator_pubkey": n.cfg.btc_pubkey_hex,
    }]);
    std::fs::write(&p, serde_json::to_vec_pretty(&v).unwrap()).map_err(|e| e.to_string())?;
    Ok(p)
}

fn front_payout(cfg: &Config, sats: u64) -> Result<String, String> {
    if cfg.network == "mainnet" {
        return Err("mainnet disabled until the bridge activates".into());
    }
    if cfg.payout_address.is_empty() {
        return Err("FPL_OP_PAYOUT_ADDRESS not set".into());
    }
    // Legacy BitVM2 PEG_OUT can spend only this fixed operator P2WSH script.
    // Validate before sending; never substitute a wallet address.
    let payout_addr = hygiene::legacy_fronting_address(
        &cfg.home, &cfg.payout_address, &cfg.btc_pubkey_hex, &cfg.network,
    )?;
    let btc_amt = format!("{}.{:08}", sats / 100_000_000, sats % 100_000_000);
    let outputs = format!("{{\"{}\":{btc_amt}}}", payout_addr);
    let out = btc(cfg, true, &["-named", "send", &format!("outputs={outputs}"), &format!("fee_rate={}", cfg.fee_rate)])?;
    let v: serde_json::Value = serde_json::from_str(&out).map_err(|e| e.to_string())?;
    let txid = v["txid"].as_str().ok_or_else(|| format!("send: {out}"))?.to_string();
    let t: serde_json::Value = serde_json::from_str(&btc(cfg, true, &["gettransaction", &txid])?).map_err(|e| e.to_string())?;
    let vout = t["details"].as_array().into_iter().flatten()
        .find(|d| d["address"].as_str() == Some(payout_addr.as_str()))
        .and_then(|d| d["vout"].as_u64())
        .ok_or("payout vout not found")?;
    // Record the legacy fronting address once; other tracked outputs remain strict. The tx is
    // already broadcast, so a registry write failure is logged, not fatal.
    if let Err(e) = hygiene::record_legacy_fronting(&cfg.home, &payout_addr, &txid) {
        log(&format!("hygiene: could not record fronting address {payout_addr}: {e}"));
    }
    for d in t["details"].as_array().into_iter().flatten() {
        let addr = d["address"].as_str().unwrap_or("");
        if d["category"].as_str() == Some("send") && !addr.is_empty() && addr != payout_addr {
            if let Err(e) = hygiene::record_operator_address(&cfg.home, hygiene::AddressRole::Change, addr, &txid) {
                log(&format!("hygiene: change address {addr} in {txid}: {e}"));
            }
        }
    }
    Ok(format!("{txid}:{vout}"))
}

fn run_graph_steps(n: &Node, c: &ClaimState, claims_file: &Path) -> Result<(), String> {
    let cmd = n.cfg.hook(&n.cfg.kickoff_cmd, "fpl-operator-graph.sh");
    let envs = vec![
        ("FPL_OPERATOR_SECRET".to_string(), read_secret(&n.cfg)?),
        ("FPL_CLAIM_NOTE_ID".to_string(), c.note_id.clone()),
        ("FPL_CLAIM_AMOUNT".to_string(), c.amount.to_string()),
        ("FPL_CLAIM_DEST".to_string(), c.dest.clone()),
        ("FPL_PAYOUT_OUTPOINT".to_string(), c.payout_txid.clone()),
        ("FPL_PEG_OUT_FEE_SAT_PER_VB".to_string(), n.cfg.pegout_fee_rate.to_string()),
        ("FPL_DEPOSIT_DIR".to_string(), c.deposit_dir.clone()),
        ("FPL_FALCON_CLAIMS".to_string(), claims_file.to_string_lossy().to_string()),
        ("FPL_NETWORK".to_string(), n.cfg.network.clone()),
        ("FPL_ESPLORA".to_string(), n.cfg.esplora.clone()),
        ("FPL_OP_HOME".to_string(), n.cfg.home.to_string_lossy().to_string()),
    ].into_iter().chain(n.cfg.proof_env()).collect::<Vec<_>>();
    run_cmd(&cmd, &[], &envs).map(|_| ())
}

/// Our own claims: see -> cross-check -> intent -> win -> front -> kickoff.
fn operate(n: &Node, st: &mut State, ledger: &[LedgerClaim], h: &mut Health, status: &serde_json::Value, falcon_height: u64) {
    let bridge = ledger::bridge_active(status);
    // BRIDGE refusal rule: once active, only deposits whose every operator graph is
    // bound on the ledger (and matches final.json) are usable for fronting.
    let deps: Vec<deposits::DepositGraph> = deposits::index(&n.cfg.graphs())
        .into_iter()
        .filter(|d| {
            if !bridge {
                return true;
            }
            let v = std::fs::read(d.dir.join("final.json")).ok().and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok());
            match v.as_ref().map(|v| ledger::check_deposit_graphs(v, status)) {
                Some(Ok(_)) => true,
                Some(Err(e)) => {
                    h.last_error = format!("deposit {} refused: {e}", d.confirm_outpoint);
                    false
                }
                None => false,
            }
        })
        .collect();
    h.deposits_indexed = deps.len() as u64;
    let need = n.quorum();
    for lc in ledger.iter().filter(|c| c.status == "AwaitingPegout") {
        let bind = lc.binding();
        let fresh = !st.claims.contains_key(&lc.note_id);
        if fresh {
            n.emit("WithdrawalSeen", &lc.note_id, &bind, &[("dest", lc.dest.clone()), ("amount", lc.amount.to_string()), ("open_height", lc.open_height.to_string())]);
            if let Some(w) = hygiene::pegout_destination_advisory(&n.cfg.home, &lc.dest) {
                log(&format!("claim {}: {w}", lc.note_id));
            }
            let _ = hygiene::record_operator_address(&n.cfg.home, hygiene::AddressRole::PegOut, &lc.dest, &lc.note_id);
            st.claims.insert(lc.note_id.clone(), ClaimState { note_id: lc.note_id.clone(), dest: lc.dest.clone(), amount: lc.amount, binding: bind.clone(), phase: "seen".into(), updated: now(), ..Default::default() });
        }
        let phase = st.claims[&lc.note_id].phase.clone();
        if phase != "seen" && phase != "intent" {
            continue;
        }
        // pre-claim cross-check against peers
        let cc = gossip::cross_check(&n.store.lock().unwrap(), &lc.note_id, &bind, &n.signer.xonly, need);
        match cc {
            CrossCheck::Disagree { peer, theirs } => {
                let e = st.claims.get_mut(&lc.note_id).unwrap();
                e.phase = "halted".into();
                e.detail = format!("peer {peer} binding {theirs} != ours {bind}");
                st.halted = true;
                st.halt_reason = format!("binding disagreement on {}", lc.note_id);
                alert(n, st, Disagreement { note_id: lc.note_id.clone(), kind: "binding".into(), detail: format!("ours {bind} theirs {theirs}"), peer, ts: now() });
                continue;
            }
            CrossCheck::Waiting { have, need } => {
                st.claims.get_mut(&lc.note_id).unwrap().detail = format!("cross-check: {have}/{need} peers agree");
                continue;
            }
            CrossCheck::Agreed { .. } => {}
        }
        if st.halted {
            st.claims.get_mut(&lc.note_id).unwrap().detail = format!("node halted: {}", st.halt_reason);
            continue;
        }
        let e = st.claims.get(&lc.note_id).unwrap().clone();
        if lc.amount == 0 || lc.amount > n.cfg.max_payout_sats {
            let e = st.claims.get_mut(&lc.note_id).unwrap();
            e.phase = "skipped".into();
            e.detail = format!("amount outside policy (max {})", n.cfg.max_payout_sats);
            continue;
        }
        // BRIDGE: stop fronting once half the refund window has passed
        if bridge {
            if let Some(cut) = ledger::front_cutoff(status, lc.open_height) {
                if falcon_height >= cut {
                    let e = st.claims.get_mut(&lc.note_id).unwrap();
                    e.phase = "skipped".into();
                    e.detail = format!("past front cutoff (ledger {cut}): claim may refund; not fronting");
                    continue;
                }
            }
        }
        if e.phase == "seen" {
            let fronted = payout_funding_sats(lc.amount, n.cfg.pegout_fee_rate);
            if available_capacity(&n.cfg, h.btc_wallet_sats, st) < fronted {
                st.claims.get_mut(&lc.note_id).unwrap().detail = "insufficient operator BTC; will retry".into();
                continue;
            }
            let Some(d) = pick_deposit(n, st, &deps, lc) else {
                if ledger::btc_any_amount_active(status) {
                    match try_any_amount_claim(n, st, lc, status) {
                        Ok(msg) => {
                            let e = st.claims.get_mut(&lc.note_id).unwrap();
                            e.detail = msg;
                            e.updated = now();
                        }
                        Err(err) => {
                            st.claims.get_mut(&lc.note_id).unwrap().detail = format!("any-amount: {err}");
                        }
                    }
                    continue;
                }
                st.claims.get_mut(&lc.note_id).unwrap().detail = "no free deposit graph of this amount with our peg-out graph".into();
                continue;
            };
            n.emit("ClaimIntent", &lc.note_id, &bind, &[("deposit", d.confirm_outpoint.clone())]);
            let e = st.claims.get_mut(&lc.note_id).unwrap();
            e.phase = "intent".into();
            e.deposit_dir = d.dir.to_string_lossy().to_string();
            e.deposit_outpoint = d.confirm_outpoint;
            e.updated = now();
            e.detail = format!("intent sent; waiting {}s for competing intents", n.cfg.intent_wait_secs);
            continue;
        }
        // phase intent: decide winner after the wait
        if now() < e.updated + n.cfg.intent_wait_secs {
            continue;
        }
        // only operators whose advertised capacity covered the amount are eligible
        let winner = gossip::intent_winner_eligible(&n.store.lock().unwrap(), &lc.note_id, payout_funding_sats(lc.amount, n.cfg.pegout_fee_rate));
        if winner.as_ref().map(|w| w.0.as_str()) != Some(n.signer.xonly.as_str()) {
            let e = st.claims.get_mut(&lc.note_id).unwrap();
            e.phase = "lost".into();
            e.detail = format!("another operator serves it: {:?}", winner.map(|w| w.0));
            e.deposit_outpoint.clear();
            continue;
        }
        // what leaves the wallet: exact amount + PEG_OUT fee (the ledger attest needs the exact amount)
        let fronted = payout_funding_sats(lc.amount, n.cfg.pegout_fee_rate);
        if let Some(why) = front_blocked(n.cfg.attest_ready_for(status), n.cfg.allow_unattested) {
            st.claims.get_mut(&lc.note_id).unwrap().detail = why;
            continue;
        }
        if !n.cfg.live() {
            st.claims.get_mut(&lc.note_id).unwrap().detail = format!("dry-run: won; would fund PEG_OUT with {fronted} sats for {} using deposit {}", lc.dest, e.deposit_outpoint);
            continue;
        }
        match front_payout(&n.cfg, payout_funding_sats(lc.amount, n.cfg.pegout_fee_rate)) {
            Ok(op) => {
                log(&format!("claim {}: funded PEG_OUT input {op}", lc.note_id));
                deposits::bind_claim(&n.cfg.graphs(), &lc.note_id, Path::new(&e.deposit_dir));
                n.emit("PayoutTx", &lc.note_id, &bind, &[("funding_outpoint", op.clone()), ("deposit", e.deposit_outpoint.clone()), ("fronted", fronted.to_string())]);
                let e = st.claims.get_mut(&lc.note_id).unwrap();
                e.fronted_sats = fronted;
                e.payout_txid = op;
                e.phase = "fronted".into();
                h.fronted_total += fronted;
            }
            Err(err) => {
                let e = st.claims.get_mut(&lc.note_id).unwrap();
                e.phase = "error".into();
                e.detail = err;
            }
        }
    }
    // PEG_OUT txid written by the coordinator: gossip it so watchers verify the exact payout script
    let kicked: Vec<String> = st.claims.iter().filter(|(_, c)| c.phase == "kickoff" && c.peg_out_txid.is_empty()).map(|(k, _)| k.clone()).collect();
    for id in kicked {
        let c = st.claims[&id].clone();
        let dir = Path::new(&c.deposit_dir);
        let Ok(t) = std::fs::read_to_string(dir.join("peg_out.txid")) else { continue };
        let t = t.trim().to_string();
        if t.len() != 64 {
            continue;
        }
        let k1 = std::fs::read_to_string(dir.join("kick_off_1.txid")).unwrap_or_default().trim().to_string();
        n.emit("PegOut", &id, &c.binding, &[("peg_out_txid", t.clone()), ("deposit", c.deposit_outpoint.clone()), ("kick_off_1", k1)]);
        st.claims.get_mut(&id).unwrap().peg_out_txid = t;
    }
    // graph steps (kickoff -> take)
    let ids: Vec<String> = st.claims.iter().filter(|(_, c)| c.phase == "fronted").map(|(k, _)| k.clone()).collect();
    for id in ids {
        let c = st.claims[&id].clone();
        let Some(lc) = ledger.iter().find(|l| l.note_id == id) else { continue };
        // re-check binding right before kickoff
        if lc.binding() != c.binding {
            st.halted = true;
            st.halt_reason = format!("ledger binding changed for {id}");
            alert(n, st, Disagreement { note_id: id.clone(), kind: "ledger-changed".into(), detail: "binding changed between payout and kickoff".into(), peer: String::new(), ts: now() });
            continue;
        }
        let r = write_falcon_claims(n, &c, lc).and_then(|f| run_graph_steps(n, &c, &f));
        let e = st.claims.get_mut(&id).unwrap();
        match r {
            Ok(()) => {
                e.phase = "kickoff".into();
                e.detail = "graph steps started (PEG_OUT -> kickoff -> take)".into();
                let (b, dep) = (c.binding.clone(), c.deposit_outpoint.clone());
                n.emit("Kickoff", &id, &b, &[("deposit", dep)]);
            }
            Err(err) => e.detail = format!("graph steps: {err}"),
        }
        e.updated = now();
    }
}

/// Watcher over ALL operators. Every Kickoff / PayoutTx / PegOut record must match the Falcon
/// ledger; a kickoff must be followed (by the deadline) by a PEG_OUT that pays the EXACT upstream
/// payout script (dest hash + open height + Falcon note id) at least amount - fee. Bad kickoffs
/// are challenged on Bitcoin with fpl_challenge (funded from our wallet), once per graph.
fn watch(n: &Node, st: &mut State, ledger: &[LedgerClaim]) {
    let by_note: BTreeMap<&str, &LedgerClaim> = ledger.iter().map(|c| (c.note_id.as_str(), c)).collect();
    let recs: Vec<Record> = n.store.lock().unwrap().records.iter().filter(|r| matches!(r.kind.as_str(), "Kickoff" | "PayoutTx" | "PegOut") && r.signer != n.signer.xonly).cloned().collect();
    let mut findings = vec![];
    for r in &recs {
        // one evaluation per distinct record (a graph = deposit; a payout = PEG_OUT txid)
        let d = |k: &str| r.data.get(k).cloned().unwrap_or_default();
        let key = format!("{}:{}:{}:{}:{}", r.kind, r.signer, r.note_id, d("deposit"), d("peg_out_txid"));
        if st.challenged.contains(&key) {
            continue;
        }
        let bad = match by_note.get(r.note_id.as_str()) {
            None => Some("no such withdrawal in the Falcon ledger".to_string()),
            Some(lc) if lc.binding() != r.binding => Some("binding differs from the Falcon ledger".into()),
            Some(lc) => check_payout(n, r, lc, &recs),
        };
        if let Some(why) = bad {
            findings.push((key, r.clone(), why));
        }
    }
    for (key, r, why) in findings {
        st.challenged.insert(key);
        let deposit = r.data.get("deposit").cloned().unwrap_or_else(|| {
            recs.iter().find(|k| k.signer == r.signer && k.note_id == r.note_id && k.data.contains_key("deposit")).and_then(|k| k.data.get("deposit").cloned()).unwrap_or_default()
        });
        let ck = format!("chain:{}:{}", r.signer, if deposit.is_empty() { &r.note_id } else { &deposit });
        n.emit("Challenge", &r.note_id, &r.binding, &[("operator", r.signer.clone()), ("reason", why.clone()), ("deposit", deposit.clone())]);
        alert(n, st, Disagreement { note_id: r.note_id.clone(), kind: "challenge".into(), detail: why.clone(), peer: r.signer.clone(), ts: now() });
        if st.challenge_txids.contains_key(&ck) || st.challenge_pending.contains_key(&ck) {
            continue; // same graph already being / been challenged: never double-challenge
        }
        st.challenge_pending.insert(ck, PendingChallenge { note_id: r.note_id.clone(), binding: r.binding.clone(), operator: r.signer.clone(), deposit, reason: why, ..Default::default() });
    }
    run_challenges(n, st, ledger);
}

/// Why a pending challenge is moot: the withdrawal has since been paid.
/// The ledger says claim_posted / paid, or the peg-out the ledger recorded for it is
/// confirmed on Bitcoin and pays the user. None = still unpaid, or cannot tell.
fn paid_since(n: &Node, note_id: &str, ledger: &[LedgerClaim]) -> Option<String> {
    let lc = ledger.iter().find(|c| c.note_id == note_id)?;
    if matches!(lc.status.as_str(), "ClaimPosted" | "PaidOptimistic" | "Paid" | "Attested") {
        return Some(format!("ledger status {}", lc.status));
    }
    let txid = lc.pegout_txid_hex.trim().to_ascii_lowercase();
    if txid.len() != 64 {
        return None;
    }
    let TxLookup::Found(outs, confs) = btc_tx_lookup(&n.cfg, &txid) else { return None };
    if confs == 0 {
        return None;
    }
    let min = payout::min_payout(lc.amount, n.cfg.max_peer_fee_bps, n.cfg.pegout_fee_allow_sats);
    payout::payout_ok(&outs, &lc.dest, lc.open_height, &lc.note_id, lc.amount, min, &n.cfg.network)
        .ok()
        .map(|_| format!("peg-out {txid} confirmed on Bitcoin and pays the user"))
}

/// Payout checks for a record whose withdrawal exists in the ledger with the same binding.
/// True when `txid` is the advertised PEG_OUT of a claim other than `note_id`.
fn pegout_reused(recs: &[Record], note_id: &str, txid: &str) -> bool {
    !txid.is_empty()
        && recs.iter().any(|p| {
            p.kind == "PegOut" && p.note_id != note_id && p.data.get("peg_out_txid").map_or(false, |t| t.eq_ignore_ascii_case(txid))
        })
}

fn check_payout(n: &Node, r: &Record, lc: &LedgerClaim, recs: &[Record]) -> Option<String> {
    let past_deadline = |ts: u64| now() > ts + n.cfg.payout_deadline_secs;
    let pegout_txid = |rec: &Record| rec.data.get("peg_out_txid").cloned().unwrap_or_default();
    // Err("tx-not-found: ..") only for a genuine RPC -5 with synced txindex; Err("unavailable: ..")
    // when bitcoind and esplora can't tell (never grounds for a challenge: skip and retry next poll).
    let verify = |txid: &str| -> Result<(), String> {
        // one Bitcoin payout settles ONE claim (the ledger refuses reuse too): an exact-amount
        // plain-address payout already advertised for another note does not count for this one
        if pegout_reused(recs, &lc.note_id, txid) {
            return Err(format!("PEG_OUT {txid} already advertised for another claim"));
        }
        let min = payout::min_payout(lc.amount, n.cfg.max_peer_fee_bps, n.cfg.pegout_fee_allow_sats);
        let outs = match btc_tx_lookup(&n.cfg, txid) {
            TxLookup::Found(outs, _) => outs,
            TxLookup::NotFound => return Err(format!("tx-not-found: {txid}")),
            TxLookup::Unavailable(e) => return Err(format!("unavailable: {e}")),
        };
        payout::payout_ok(&outs, &lc.dest, lc.open_height, &lc.note_id, lc.amount, min, &n.cfg.network).map(|_| ())
    };
    match r.kind.as_str() {
        "PegOut" => match verify(&pegout_txid(r)) {
            Ok(()) => None,
            Err(e) if e.starts_with("unavailable") => {
                eprintln!("check_payout: skip PEG_OUT {} this round ({e})", pegout_txid(r));
                None
            }
            Err(e) if e.starts_with("tx-not-found") => past_deadline(r.ts).then(|| format!("PEG_OUT {} not found on Bitcoin by the deadline", pegout_txid(r))),
            Err(e) => Some(e),
        },
        "Kickoff" => {
            let pegouts: Vec<&Record> = recs.iter().filter(|p| p.kind == "PegOut" && p.signer == r.signer && p.note_id == r.note_id && p.data.get("deposit") == r.data.get("deposit")).collect();
            let results: Vec<Result<(), String>> = pegouts.iter().map(|p| verify(&pegout_txid(p))).collect();
            if results.iter().any(|v| v.is_ok()) {
                None
            } else if results.iter().any(|v| matches!(v, Err(e) if e.starts_with("unavailable"))) {
                None // can't verify right now: never challenge on our own outage
            } else if past_deadline(r.ts) {
                Some(if pegouts.is_empty() { "kickoff without a PEG_OUT past the payout deadline".into() } else { "kickoff without a valid PEG_OUT past the payout deadline".into() })
            } else {
                None
            }
        }
        _ => None, // PayoutTx = funding of the PEG_OUT input (operator's own address); checked via PegOut
    }
}

/// Broadcast pending on-chain challenges via the challenge hook (fpl_challenge). Idempotent:
/// a graph with a known challenge txid is never challenged again; dry-run plans only.
fn run_challenges(n: &Node, st: &mut State, ledger: &[LedgerClaim]) {
    let keys: Vec<String> = st.challenge_pending.keys().cloned().collect();
    for ck in keys {
        let p = st.challenge_pending[&ck].clone();
        // The payout may have landed after the challenge was queued (late but valid).
        // Recheck before every broadcast attempt; a paid withdrawal is never challenged.
        if let Some(why) = paid_since(n, &p.note_id, ledger) {
            log(&format!("challenge for {} operator {} dropped: withdrawal paid since it was queued ({why}); was: {}", p.note_id, p.operator, p.reason));
            st.challenge_pending.remove(&ck);
            continue;
        }
        if p.dry_run_done && !n.cfg.live() {
            continue;
        }
        if p.attempts > 0 && now() < p.last_try + n.cfg.challenge_retry_secs {
            continue;
        }
        let secret = read_secret(&n.cfg).unwrap_or_default();
        let mut cli = vec![n.cfg.bitcoin_cli.clone()];
        cli.extend(n.cfg.bitcoin_args.iter().cloned());
        cli.push(format!("-rpcwallet={}", n.cfg.btc_wallet));
        let hook = n.cfg.hook(&n.cfg.challenge_cmd, "fpl-operator-challenge.sh");
        let (code, out, err) = run_cmd_full(&hook, &[
            ("FPL_CHALLENGE_NOTE".into(), p.note_id.clone()),
            ("FPL_CHALLENGE_OPERATOR".into(), p.operator.clone()),
            ("FPL_CHALLENGE_DEPOSIT".into(), p.deposit.clone()),
            ("FPL_CHALLENGE_REASON".into(), p.reason.clone()),
            ("FPL_OP_HOME".into(), n.cfg.home.to_string_lossy().to_string()),
            ("FPL_NETWORK".into(), n.cfg.network.clone()),
            ("FPL_ESPLORA".into(), n.cfg.esplora.clone()),
            ("FPL_OP_BITCOIN_CLI".into(), cli.join(" ")),
            ("FPL_DRY_RUN".into(), if n.cfg.live() { "0".into() } else { "1".into() }),
            ("FPL_CHALLENGE_VK_DIR".into(), n.cfg.challenge_vk_dir.clone()),
            ("FPL_OPERATOR_SECRET".into(), secret),
        ].into_iter().chain(n.cfg.proof_env()).collect::<Vec<_>>());
        let tag = |t: &str| out.lines().find_map(|l| l.strip_prefix(t).map(|x| x.trim().to_string()));
        if let Some(d) = ledger::disprove_txid_in(&out) {
            let dep = p.deposit.split(':').next().unwrap_or("").to_string();
            st.slash_pending.entry(d).or_insert((p.operator.clone(), dep));
        }
        let e = st.challenge_pending.get_mut(&ck).unwrap();
        e.attempts += 1;
        e.last_try = now();
        let short = |s: &str| s.trim().chars().take(300).collect::<String>();
        if let Some(txid) = tag("CHALLENGE_TXID ") {
            log(&format!("challenge broadcast for {} operator {}: {txid}", p.note_id, p.operator));
            st.challenge_pending.remove(&ck);
            st.challenge_txids.insert(ck, txid.clone());
            n.emit("ChallengeTx", &p.note_id, &p.binding, &[("operator", p.operator.clone()), ("deposit", p.deposit.clone()), ("challenge_txid", txid), ("reason", p.reason.clone())]);
        } else if let Some(txid) = tag("ALREADY_CHALLENGED ") {
            st.challenge_pending.remove(&ck);
            st.challenge_txids.insert(ck, format!("already:{txid}"));
        } else if let Some(plan) = tag("DRY_RUN ") {
            e.dry_run_done = true;
            e.last_result = format!("dry-run: {}", short(&plan));
        } else if code == 0 {
            // hook without fpl_challenge (records + alerts only)
            e.dry_run_done = !n.cfg.live();
            e.last_result = short(&out);
            if out.contains("recorded (no fpl_challenge") {
                e.dry_run_done = true;
            }
        } else if code == 75 {
            e.last_result = format!("not ready: {}", short(&out));
        } else {
            e.last_result = format!("exit {code}: {}", short(&err));
            log(&format!("challenge {} failed: {}", p.note_id, e.last_result));
        }
    }
}

// ---------------- servers ----------------

fn read_request(s: &mut TcpStream) -> Option<(String, String, String)> {
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let mut r = BufReader::new(s.try_clone().ok()?);
    let mut first = String::new();
    r.read_line(&mut first).ok()?;
    let mut parts = first.split_whitespace();
    let (m, p) = (parts.next()?.to_string(), parts.next()?.to_string());
    let mut len = 0usize;
    loop {
        let mut l = String::new();
        if r.read_line(&mut l).ok()? == 0 || l == "\r\n" {
            break;
        }
        if let Some(v) = l.to_ascii_lowercase().strip_prefix("content-length:") {
            len = v.trim().parse().unwrap_or(0);
        }
    }
    let mut body = vec![0u8; len.min(1 << 20)];
    r.read_exact(&mut body).ok()?;
    Some((m, p, String::from_utf8_lossy(&body).to_string()))
}

fn respond(s: &mut TcpStream, code: &str, body: &str) {
    let _ = write!(s, "HTTP/1.1 {code}\r\nContent-Type: application/json\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
}

fn feed_json(n: &Node) -> String {
    let h = n.health.lock().unwrap().clone();
    let store = n.store.lock().unwrap();
    let mut ops = vec![];
    for k in n.registry_keys() {
        let mine: Vec<&Record> = store.records.iter().filter(|r| r.signer == k).collect();
        let name = n.registry.iter().find(|p| p.xonly.eq_ignore_ascii_case(&k)).map(|p| p.name.clone()).unwrap_or_else(|| if k == n.signer.xonly { n.cfg.name.clone() } else { String::new() });
        ops.push(serde_json::json!({
            "name": name, "xonly": k,
            "last_seen": mine.iter().map(|r| r.ts).max().unwrap_or(0),
            "heartbeats": mine.iter().filter(|r| r.kind == "Heartbeat").count(),
            "available_sats": gossip::capacity_at(&store, &k, u64::MAX),
            "payouts": mine.iter().filter(|r| r.kind == "PayoutTx").count(),
            "kickoffs": mine.iter().filter(|r| r.kind == "Kickoff").count(),
            "challenges_raised": mine.iter().filter(|r| r.kind == "Challenge").count(),
            "challenged": store.records.iter().filter(|r| r.kind == "Challenge" && r.data.get("operator") == Some(&k)).count(),
        }));
    }
    let claims: Vec<serde_json::Value> = h.ledger.iter().map(|c| {
        let recs: Vec<serde_json::Value> = store.for_note(&c.note_id).map(|r| serde_json::json!({"kind": r.kind, "signer": r.signer, "ts": r.ts, "binding_ok": r.binding.is_empty() || r.binding == c.binding(), "data": r.data})).collect();
        serde_json::json!({"note_id": c.note_id, "amount": c.amount, "dest": c.dest, "status": c.status, "binding": c.binding(), "records": recs})
    }).collect();
    let disagreements: Vec<&Record> = store.records.iter().filter(|r| r.kind == "Disagreement" || r.kind == "Challenge" || r.kind == "ChallengeTx").collect();
    serde_json::to_string_pretty(&serde_json::json!({
        "feed_version": 1, "generated": now(), "reporter": n.signer.xonly, "network": h.network,
        "falcon_height": h.falcon_height, "quorum": h.quorum, "halted": h.halted, "halt_reason": h.halt_reason,
        "operators": ops, "claims": claims, "disagreements": disagreements,
    })).unwrap()
}

/// Handle an incoming peer `POST /any-amount/sign` request: independently
/// re-read the Falcon node status, verify the open claim and free vault
/// deposits, sign with our operator secret if valid, and submit our
/// `OperatorClaimPlan { cosign: true }` to Falcon.
/// Any-amount fallback when no legacy exact-match DepositGraph matches `lc`:
/// selects 1..k free vault deposits, collects N-of-N peer signatures via
/// `POST /any-amount/sign`, assembles & persists signed Claim+Payout txs,
/// submits `OperatorClaimPlan`, fronts the payout, and broadcasts `claim_tx`.
fn try_any_amount_claim(
    n: &Node,
    st: &mut State,
    lc: &LedgerClaim,
    status: &serde_json::Value,
) -> Result<String, String> {
    let b = status.get("body").unwrap_or(status);
    let ops = b["bridge_operators"]["operators"]
        .as_object()
        .ok_or("no operator registry in status")?;
    // If another operator already has a ClaimPlan on Falcon for this note, do NOT propose or pay out.
    if let Some(owner) = any_amount::existing_plan_owner(status, &lc.note_id) {
        if owner != n.cfg.falcon_account {
            return Err(format!(
                "claim plan for {} already owned by {}; standing down",
                lc.note_id, owner
            ));
        }
    }
    // Never double-pay if a prior run already persisted a pegout txid on disk.
    let existing_out_dir = n.cfg.graphs().join(format!("any-amount-{}", lc.note_id));
    if existing_out_dir.join("peg_out.txid").exists() {
        return Err(format!(
            "peg_out.txid already exists on disk for {}; refusing duplicate payout",
            lc.note_id
        ));
    }

    let mut active_accounts: Vec<String> = ops
        .iter()
        .filter(|(_, v)| v["status"].as_str() == Some("Active"))
        .map(|(k, _)| k.clone())
        .collect();
    active_accounts.sort();
    active_accounts.dedup();

    // Deterministic proposer stagger so one operator proposes first and others
    // only step in as backups if the primary hasn't proposed yet.
    if n.cfg.live() && any_amount::existing_plan_owner(status, &lc.note_id).is_none() {
        let delay = any_amount::proposer_delay_secs(&lc.note_id, &n.cfg.falcon_account, &active_accounts, 25);
        if delay > 0 {
            let first_seen = st.claims.get(&lc.note_id).map(|e| e.updated).unwrap_or(0);
            let elapsed = now().saturating_sub(first_seen);
            if first_seen > 0 && elapsed < delay {
                return Err(format!(
                    "waiting {}s before backup proposal for {} (stagger {}s)",
                    delay - elapsed,
                    lc.note_id,
                    delay
                ));
            }
        }
    }

    let mut active_keys: Vec<String> = ops
        .values()
        .filter(|v| v["status"].as_str() == Some("Active"))
        .filter_map(|v| v["btc_xonly_hex"].as_str().map(|s| s.to_ascii_lowercase()))
        .collect();
    active_keys.sort();
    active_keys.dedup();
    if active_keys.is_empty() {
        return Err("no active operators".into());
    }

    let salts_path = n.cfg.graphs().join("vault-salts.json");
    let mut salts: BTreeMap<String, String> = std::fs::read_to_string(&salts_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();

    let mut free_vec = Vec::new();
    let mut free_map = BTreeMap::new();
    if let Some(deps) = b["btc_any_amount"]["vault_deposits"].as_object().or_else(|| b["bridge"]["rails"]["BTC4"]["vault_deposits"].as_object()) {
        for (op, v) in deps {
            if v["status"].as_str() != Some("Free") {
                continue;
            }
            let op_lc = op.to_ascii_lowercase();
            let ledger_salt = v["salt_hex"].as_str().unwrap_or("").trim().to_ascii_lowercase();
            let salt_hex = if ledger_salt.len() == 64 {
                ledger_salt
            } else if let Some(s) = salts.get(&op_lc).cloned() {
                s
            } else {
                continue;
            };
            let amount_sats = v["amount_sats"].as_u64().unwrap_or(0);
            let spk = v["script_pubkey_hex"].as_str().unwrap_or("").to_string();
            let view = any_amount::VaultDepositView {
                outpoint: op_lc.clone(),
                amount_sats,
                script_pubkey_hex: spk,
                salt_hex,
            };
            free_map.insert(op_lc, view.clone());
            free_vec.push(view);
        }
    }
    if free_vec.is_empty() {
        return Err("no free salted vault deposits indexed locally".into());
    }

    let claim_view = any_amount::ClaimView {
        note_id: lc.note_id.clone(),
        amount_sats: lc.amount,
        dest: lc.dest.clone(),
    };
    let op_spk_hex = ops
        .get(&n.cfg.falcon_account)
        .and_then(|v| v["reward_spk_hex"].as_str())
        .ok_or("operator reward_spk_hex missing in registry")?
        .to_ascii_lowercase();
    let equiv_pk0 = hex::encode(sha2::Sha256::digest(format!("fpl-equiv0:{}", lc.note_id).as_bytes()));
    let equiv_pk1 = hex::encode(sha2::Sha256::digest(format!("fpl-equiv1:{}", lc.note_id).as_bytes()));
    let (req, graph) = any_amount::plan_for_claim(
        &claim_view,
        &free_vec,
        active_keys,
        144,
        equiv_pk0,
        equiv_pk1,
        300,
        op_spk_hex,
    )?;

    if !n.cfg.live() {
        return Ok(format!(
            "dry-run any-amount: {} inputs -> claim {} sats + change {} sats (claim_txid {})",
            req.inputs.len(),
            req.claim_value_sats,
            req.change_sats,
            req.expected_claim_txid
        ));
    }

    // 1. Propose OperatorClaimPlan on Falcon (atomically reserves inputs).
    let plan_body = any_amount::claim_plan_ledger_body(&req, false);
    if let Err(e) = ctl_operator(&n.cfg, &plan_body, 0) {
        if e.contains("a plan already exists for this note_id") {
            return Err(format!("lost claim plan race for {}: {e}", lc.note_id));
        }
        // Transient RPC/network error: let the visibility wait verify whether we won.
        log(&format!("claim plan for {}: proposal submission returned: {e}", lc.note_id));
    }
    // Peers can only co-sign a plan that is already on the ledger. A co-sign
    // submitted earlier is dropped ("no pending plan"), which used to leave the
    // plan unbound and the attestation stuck.
    wait_for_proposed_claim_plan(&n.cfg, &plan_body, &lc.note_id)?;

    // 2. Collect our own signature + all peer signatures over POST /any-amount/sign.
    let secret = read_secret(&n.cfg)?;
    let mut responses = vec![any_amount::verify_and_sign_request(&req, &claim_view, &free_map, &secret)?];
    let req_json = serde_json::to_string(&req).map_err(|e| e.to_string())?;
    for (acct, rec) in ops {
        if acct == &n.cfg.falcon_account || rec["status"].as_str() != Some("Active") {
            continue;
        }
        let Some(peer) = rec["gossip_url"].as_str().filter(|u| !u.is_empty()) else {
            return Err(format!("active peer {acct} has no gossip_url"));
        };
        let resp_body = http("POST", peer, "/any-amount/sign", Some(&req_json))?;
        let pr: fd_pl_graph::any_amount::OperatorSignResponse =
            serde_json::from_str(&resp_body).map_err(|e| format!("peer sign decode: {e}"))?;
        responses.push(pr);
    }

    // 3. Assemble fully signed Claim + Payout transactions.
    let (signed_claim, signed_payout) = any_amount::assemble_signed(&graph, &responses)?;
    let claim_hex = hex::encode(fd_pl_graph::bitcoin::consensus::serialize(&signed_claim));
    let payout_hex = hex::encode(fd_pl_graph::bitcoin::consensus::serialize(&signed_payout));

    let out_dir = n.cfg.graphs().join(format!("any-amount-{}", lc.note_id));
    let _ = std::fs::create_dir_all(&out_dir);
    let _ = std::fs::write(out_dir.join("claim.hex"), &claim_hex);
    let _ = std::fs::write(out_dir.join("payout.hex"), &payout_hex);
    let _ = std::fs::write(out_dir.join("request.json"), &req_json);

    // Record change deposit salt so future claims can spend it immediately once confirmed.
    if let (Some(salt), Some(vout)) = (graph.change_salt, graph.change_vout) {
        let chg_op = format!("{}:{}", req.expected_claim_txid, vout);
        salts.insert(chg_op, hex::encode(salt));
        if let Ok(raw) = serde_json::to_vec_pretty(&salts) {
            let _ = std::fs::write(&salts_path, raw);
        }
    }

    // 4. Front exact withdrawal amount to user's destination address (PEG_OUT), then broadcast Claim tx.
    if let Some(why) = front_blocked(n.cfg.attest_ready_for(status), n.cfg.allow_unattested) {
        return Err(why);
    }
    let btc_amt = format!("{}.{:08}", lc.amount / 100_000_000, lc.amount % 100_000_000);
    let outputs = format!("{{\"{}\":{btc_amt}}}", lc.dest);
    let send_out = btc(
        &n.cfg,
        true,
        &[
            "-named",
            "send",
            &format!("outputs={outputs}"),
            &format!("fee_rate={}", n.cfg.pegout_fee_rate),
        ],
    )?;
    let send_v: serde_json::Value = serde_json::from_str(&send_out).map_err(|e| e.to_string())?;
    let pegout_txid = send_v["txid"]
        .as_str()
        .ok_or_else(|| format!("any-amount pegout send: {send_out}"))?
        .to_string();
    let claim_txid = btc(&n.cfg, true, &["sendrawtransaction", &claim_hex])?.trim().to_string();
    let _ = std::fs::write(out_dir.join("peg_out.txid"), &pegout_txid);
    let _ = std::fs::write(out_dir.join("claim.txid"), &claim_txid);
    let _ = std::fs::write(out_dir.join("kick_off_1.txid"), &claim_txid);

    let e = st.claims.get_mut(&lc.note_id).unwrap();
    e.phase = "kickoff".into();
    e.fronted_sats = lc.amount;
    e.peg_out_txid = pegout_txid.clone();
    e.deposit_dir = out_dir.to_string_lossy().to_string();
    e.deposit_outpoint = req
        .inputs
        .first()
        .map(|i| format!("{}:{}", i.txid, i.vout))
        .unwrap_or_default();
    Ok(format!(
        "any-amount paid {pegout_txid} + claim {claim_txid} ({} inputs, change {} sats)",
        req.inputs.len(),
        req.change_sats
    ))
}

fn handle_any_amount_sign(n: &Node, body: &str) -> Result<String, String> {
    let req: any_amount::AnyAmountSignRequest =
        serde_json::from_str(body).map_err(|e| format!("bad sign request: {e}"))?;
    let status = falcon_status(&n.cfg)?;
    if !ledger::btc_any_amount_active(&status) {
        return Err("btc_any_amount not active on this node".into());
    }
    let (_, claims) = parse_ledger(&status);
    let lc = claims
        .into_iter()
        .find(|c| c.note_id == req.note_id)
        .ok_or_else(|| "claim not open on Falcon ledger".to_string())?;
    let claim_view = any_amount::ClaimView {
        note_id: lc.note_id,
        amount_sats: lc.amount,
        dest: lc.dest,
    };
    let mut free_map = BTreeMap::new();
    let b = status.get("body").unwrap_or(&status);
    if let Some(deps) = b["btc_any_amount"]["vault_deposits"].as_object().or_else(|| b["bridge"]["rails"]["BTC4"]["vault_deposits"].as_object()) {
        for (op, v) in deps {
            let is_free_or_ours = v["status"].as_str() == Some("Free")
                || v["status"]["Reserved"]["note_id"].as_str() == Some(req.note_id.as_str());
            if is_free_or_ours {
                let amount_sats = v["amount_sats"].as_u64().unwrap_or(0);
                let spk = v["script_pubkey_hex"].as_str().unwrap_or("").to_string();
                let ledger_salt = v["salt_hex"].as_str().unwrap_or("").trim().to_ascii_lowercase();
                let salt_hex = if ledger_salt.len() == 64 {
                    ledger_salt
                } else {
                    req.inputs
                        .iter()
                        .find(|i| format!("{}:{}", i.txid.to_ascii_lowercase(), i.vout) == op.to_ascii_lowercase())
                        .map(|i| i.salt_hex.clone())
                        .unwrap_or_default()
                };
                free_map.insert(
                    op.to_ascii_lowercase(),
                    any_amount::VaultDepositView {
                        outpoint: op.to_ascii_lowercase(),
                        amount_sats,
                        script_pubkey_hex: spk,
                        salt_hex,
                    },
                );
            }
        }
    }
    let cosign_body = any_amount::claim_plan_ledger_body(&req, true);
    let mut need_cosign = false;
    if n.cfg.live() {
        // Only sign and co-sign a plan that is already visible on Falcon AND
        // whose operator_spk_hex matches the winning proposer on Falcon.
        match any_amount::claim_plan_view_for(&status, &cosign_body, &n.cfg.falcon_account) {
            any_amount::ClaimPlanView::Visible {
                operator,
                our_cosigned,
                bound,
                plan_matches,
            } => {
                if !plan_matches {
                    return Err(format!(
                        "claim plan for {} on Falcon does not match peer signing request; refusing to sign",
                        req.note_id
                    ));
                }
                if !any_amount::request_matches_plan_winner(&status, &operator, &req) {
                    return Err(format!(
                        "peer signing request for {} does not match winning operator {} reward_spk; refusing to sign",
                        req.note_id, operator
                    ));
                }
                need_cosign = operator != n.cfg.falcon_account
                    && our_cosigned != Some(true)
                    && bound != Some(true);
            }
            any_amount::ClaimPlanView::NotVisible => {
                return Err(format!(
                    "claim plan for {} is not yet visible on Falcon; refusing to sign until proposed on-chain",
                    req.note_id
                ));
            }
            any_amount::ClaimPlanView::Final => {
                return Err(format!(
                    "claim plan for {} is already final on Falcon; refusing to sign",
                    req.note_id
                ));
            }
        }
    }
    let secret = read_secret(&n.cfg)?;
    let resp = any_amount::verify_and_sign_request(&req, &claim_view, &free_map, &secret)?;
    if need_cosign {
        if let Err(e) = queue_claim_plan_cosign(n, cosign_body) {
            log(&format!("claim plan co-sign for {}: could not queue: {e}", req.note_id));
            return Err(format!("claim plan co-sign for {} could not be queued: {e}", req.note_id));
        }
    }
    serde_json::to_string(&resp).map_err(|e| e.to_string())
}

fn falcon_account_recent_tx_ids(cfg: &Config) -> Option<BTreeSet<String>> {
    let out = run_cmd(
        &cfg.falcon_ctl,
        &[
            "--addr".into(),
            cfg.falcon_rpc.clone(),
            "account".into(),
            "--account".into(),
            cfg.falcon_account.clone(),
        ],
        &[],
    )
    .ok()?;
    let v: serde_json::Value = serde_json::from_str(&out).ok()?;
    Some(any_amount::parse_account_recent_tx_ids(&v))
}

fn pending_cosigns_path(cfg: &Config) -> PathBuf {
    cfg.home.join("state").join("pending-claim-plan-cosigns.json")
}

fn load_pending_cosigns(path: &Path) -> Result<BTreeMap<String, any_amount::PendingCosign>, String> {
    match std::fs::read(path) {
        Ok(raw) => serde_json::from_slice(&raw).map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

fn save_pending_cosigns(path: &Path, pending: &BTreeMap<String, any_amount::PendingCosign>) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let tmp = path.with_extension("json.tmp");
    let raw = serde_json::to_vec_pretty(pending).map_err(|e| e.to_string())?;
    std::fs::write(&tmp, raw).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
}

/// Peer side: remember our ledger co-signature for this plan. The co-sign
/// worker submits it only once the plan is visible on Falcon, retries transient
/// failures with backoff, and stops as soon as the ledger confirms our
/// co-signature (never spamming repeats that could jam the account).
fn queue_claim_plan_cosign(n: &Node, body: serde_json::Value) -> Result<(), String> {
    let note = body["note_id"].as_str().unwrap_or("").to_string();
    if note.is_empty() {
        return Err("claim plan co-sign: missing note_id".into());
    }
    let _guard = n.cosign_lock.lock().map_err(|_| "claim plan co-sign lock poisoned".to_string())?;
    let path = pending_cosigns_path(&n.cfg);
    let mut pending = load_pending_cosigns(&path)?;
    if pending.contains_key(&note) {
        return Ok(());
    }
    pending.insert(
        note.clone(),
        any_amount::PendingCosign {
            note_id: note.clone(),
            body,
            created: now(),
            attempts: 0,
            next_attempt: 0,
            last_error: String::new(),
            submitted_tx_id: String::new(),
            submitted_at: 0,
        },
    );
    save_pending_cosigns(&path, &pending)?;
    log(&format!("claim plan co-sign for {note}: queued until confirmed on Falcon"));
    Ok(())
}

fn run_pending_cosigns(n: &Node) {
    let _guard = match n.cosign_lock.lock() {
        Ok(g) => g,
        Err(_) => return log("claim plan co-sign lock poisoned"),
    };
    let path = pending_cosigns_path(&n.cfg);
    let mut pending = match load_pending_cosigns(&path) {
        Ok(p) => p,
        Err(e) => return log(&format!("claim plan co-sign: cannot read pending co-signatures: {e}")),
    };
    if pending.is_empty() {
        return;
    }
    let t = now();
    if !pending.values().any(|p| t >= p.next_attempt) {
        return;
    }
    let status = match falcon_status(&n.cfg) {
        Ok(s) => s,
        Err(e) => {
            log(&format!("claim plan co-sign: cannot read Falcon status, will retry: {e}"));
            for p in pending.values_mut().filter(|p| t >= p.next_attempt) {
                p.next_attempt = t + 30;
            }
            if let Err(e) = save_pending_cosigns(&path, &pending) {
                log(&format!("claim plan co-sign: cannot save pending co-signatures: {e}"));
            }
            return;
        }
    };
    // Only query account recent_txs if at least one pending entry has a submitted_tx_id.
    let recent_tx_ids = if pending.values().any(|p| !p.submitted_tx_id.is_empty()) {
        falcon_account_recent_tx_ids(&n.cfg)
    } else {
        None
    };

    let mut changed = false;
    let mut done = Vec::new();
    for (note, p) in pending.iter_mut() {
        if t < p.next_attempt {
            continue;
        }
        changed = true;
        match any_amount::decide_pending_cosign(p, &status, &n.cfg.falcon_account, recent_tx_ids.as_ref(), t) {
            any_amount::CosignDecision::RemoveDone(why) => {
                log(&format!("claim plan co-sign for {note}: done ({why}) after {} submission(s); stopping", p.attempts));
                done.push(note.clone());
            }
            any_amount::CosignDecision::RemoveAbort(why) => {
                log(&format!("claim plan co-sign for {note}: aborting ({why})"));
                done.push(note.clone());
            }
            any_amount::CosignDecision::WaitUntil(next, why) => {
                if p.last_error != why {
                    log(&format!("claim plan co-sign for {note}: {why}; waiting"));
                    p.last_error = why.into();
                }
                p.next_attempt = next;
            }
            any_amount::CosignDecision::SubmitNow => {
                p.attempts += 1;
                match ctl_operator(&n.cfg, &p.body, 0) {
                    Ok(out) => {
                        p.submitted_tx_id = any_amount::parse_ctl_tx_id(&out).unwrap_or_default();
                        p.submitted_at = t;
                        p.last_error.clear();
                        log(&format!(
                            "claim plan co-sign for {note}: submitted tx={} (attempt {})",
                            if p.submitted_tx_id.is_empty() { "<unknown>" } else { &p.submitted_tx_id },
                            p.attempts
                        ));
                        p.next_attempt = t + any_amount::cosign_backoff_secs(p.attempts);
                    }
                    Err(e) => {
                        if any_amount::is_cosign_already_done_error(&e) {
                            log(&format!("claim plan co-sign for {note}: already recorded on Falcon ({e}); stopping"));
                            done.push(note.clone());
                        } else if any_amount::is_cosign_permanent_abort_error(&e) {
                            log(&format!("claim plan co-sign for {note}: permanent refusal ({e}); stopping"));
                            done.push(note.clone());
                        } else {
                            p.last_error = e.clone();
                            p.next_attempt = t + any_amount::cosign_backoff_secs(p.attempts);
                            log(&format!("claim plan co-sign for {note}: submission failed (attempt {}): {e}", p.attempts));
                        }
                    }
                }
            }
        }
    }
    for note in done {
        pending.remove(&note);
    }
    if changed {
        if let Err(e) = save_pending_cosigns(&path, &pending) {
            log(&format!("claim plan co-sign: cannot save pending co-signatures: {e}"));
        }
    }
}

fn spawn_cosign_worker(n: Arc<Node>) {
    if !n.cfg.live() {
        return;
    }
    std::thread::spawn(move || loop {
        run_pending_cosigns(&n);
        std::thread::sleep(Duration::from_secs(5));
    });
}

/// Proposer side: wait until OUR proposed claim plan is visible on Falcon
/// before asking peers to sign and paying out. If another operator's plan
/// won on Falcon, abort immediately before peer-sign and before fronting BTC.
fn wait_for_proposed_claim_plan(
    cfg: &Config,
    body: &serde_json::Value,
    note: &str,
) -> Result<(), String> {
    let start = std::time::Instant::now();
    let mut last_submit = std::time::Instant::now();
    let mut resubmits = 0;
    loop {
        match falcon_status(cfg) {
            Ok(status) => match any_amount::claim_plan_view_for(&status, body, &cfg.falcon_account) {
                any_amount::ClaimPlanView::NotVisible => {}
                any_amount::ClaimPlanView::Visible {
                    operator,
                    plan_matches,
                    ..
                } => {
                    if operator != cfg.falcon_account {
                        return Err(format!(
                            "lost claim plan race for {note} to {operator}; aborting before peer sign and payout"
                        ));
                    }
                    if !plan_matches {
                        return Err(format!(
                            "claim plan for {note} on Falcon does not match our candidate plan; aborting"
                        ));
                    }
                    log(&format!(
                        "claim plan for {note}: won and visible on Falcon after {}s",
                        start.elapsed().as_secs()
                    ));
                    return Ok(());
                }
                any_amount::ClaimPlanView::Final => {
                    return Err(format!("claim plan for {note} is already final on Falcon; aborting"));
                }
            },
            Err(e) => log(&format!("claim plan for {note}: cannot read Falcon status while waiting: {e}")),
        }
        if start.elapsed() >= Duration::from_secs(180) {
            return Err(format!(
                "claim plan for {note} not visible on Falcon after {}s; not asking peers to co-sign or paying out",
                start.elapsed().as_secs()
            ));
        }
        if last_submit.elapsed() >= Duration::from_secs(45) && resubmits < 3 {
            resubmits += 1;
            match ctl_operator(cfg, body, 0) {
                Ok(_) => log(&format!("claim plan for {note}: proposal re-submitted ({resubmits})")),
                Err(e) => {
                    if e.contains("a plan already exists for this note_id") {
                        return Err(format!("lost claim plan race for {note}: {e}"));
                    }
                    log(&format!("claim plan for {note}: proposal re-submit failed ({resubmits}): {e}"));
                }
            }
            last_submit = std::time::Instant::now();
        }
        std::thread::sleep(Duration::from_secs(3));
    }
}


/// Public p2p server: POST /gossip, GET /gossip?since=, GET /feed. No secrets here.
fn serve_p2p(n: Arc<Node>) {
    let l = match TcpListener::bind(&n.cfg.p2p_listen) {
        Ok(l) => l,
        Err(e) => return log(&format!("p2p bind {}: {e}", n.cfg.p2p_listen)),
    };
    log(&format!("p2p/feed on http://{}/feed", n.cfg.p2p_listen));
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let n = n.clone();
            std::thread::spawn(move || {
                let mut s = s;
                let Some((m, p, body)) = read_request(&mut s) else { return };
                match (m.as_str(), p.split('?').next().unwrap_or("")) {
                    ("POST", "/gossip") => {
                        let res = serde_json::from_str::<Record>(&body).map(|r| n.store.lock().unwrap().accept(r, &n.registry_keys(), now()));
                        match res {
                            Ok(gossip::Accept::New) | Ok(gossip::Accept::Duplicate) => respond(&mut s, "200 OK", "{\"ok\":true}"),
                            Ok(a) => respond(&mut s, "403 Forbidden", &format!("{{\"ok\":false,\"reason\":\"{a:?}\"}}")),
                            Err(_) => respond(&mut s, "400 Bad Request", "{}"),
                        }
                    }
                    ("GET", "/gossip") => {
                        let since = p.split("since=").nth(1).and_then(|v| v.parse().ok()).unwrap_or(0);
                        let recs: Vec<Record> = n.store.lock().unwrap().since(since).into_iter().take(5000).cloned().collect();
                        respond(&mut s, "200 OK", &serde_json::to_string(&recs).unwrap());
                    }
                    ("POST", "/any-amount/sign") => {
                        match handle_any_amount_sign(&n, &body) {
                            Ok(resp_json) => respond(&mut s, "200 OK", &resp_json),
                            Err(reason) => respond(&mut s, "403 Forbidden", &serde_json::json!({"ok": false, "reason": reason}).to_string()),
                        }
                    }
                    ("GET", "/feed") | ("GET", "/") => respond(&mut s, "200 OK", &feed_json(&n)),
                    _ => respond(&mut s, "404 Not Found", "{}"),
                }
            });
        }
    });
}

/// Local only: /health, /status (+ POST /resume to clear a halt via `falcon-operator resume`).
fn serve_local(n: Arc<Node>, resume: Arc<Mutex<bool>>) {
    let l = match TcpListener::bind(&n.cfg.health_listen) {
        Ok(l) => l,
        Err(e) => return log(&format!("health bind {}: {e}", n.cfg.health_listen)),
    };
    log(&format!("health on http://{}/health", n.cfg.health_listen));
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let mut s = s;
            let Some((m, p, _)) = read_request(&mut s) else { continue };
            let hv = n.health.lock().unwrap().clone();
            let healthy = hv.falcon_ok && hv.btc_ok && !hv.halted;
            match (m.as_str(), p.as_str()) {
                (_, "/health") => respond(&mut s, if healthy { "200 OK" } else { "503 Service Unavailable" }, &serde_json::json!({"ok": healthy, "halted": hv.halted, "version": hv.version}).to_string()),
                ("POST", "/resume") => {
                    *resume.lock().unwrap() = true;
                    respond(&mut s, "200 OK", "{\"ok\":true}")
                }
                (_, "/status") | (_, "/") => respond(&mut s, "200 OK", &serde_json::to_string_pretty(&hv).unwrap()),
                _ => respond(&mut s, "404 Not Found", "{}"),
            }
        }
    });
}

// ---------------- pregen ----------------

fn spawn_pregen(cfg: &Config) -> Result<std::process::Child, String> {
    let secret = read_secret(cfg)?;
    let net = if cfg.network == "regtest" { "regtest" } else { "testnet4" };
    let proof = cfg.proof()?;
    let tag = proof.as_ref().map(|p| p.1.clone()).unwrap_or_else(|| "mock-regtest".into());
    let retired = prover::retag_pool(&cfg.pool(), &tag)?;
    if retired > 0 {
        log(&format!("pregen: retired {retired} pool entries built for another VK"));
    }
    let log = std::fs::OpenOptions::new().create(true).append(true).open(cfg.home.join("logs").join("pregen.log")).map_err(|e| e.to_string())?;
    let mut c = Command::new("nice");
    if let Some((d, _)) = &proof {
        c.env("FPL_PROOF_DIR", d);
    }
    c
        .args(["-n", "10"])
        .arg(cfg.bin_dir.join("fpl_pregen"))
        .args(["--network", net, "--pool"])
        .arg(cfg.pool())
        .args(["--count", "1"])
        .env("FPL_OPERATOR_SECRET", secret)
        .stdin(Stdio::null())
        .stdout(log.try_clone().map_err(|e| e.to_string())?)
        .stderr(log)
        .spawn()
        .map_err(|e| format!("spawn fpl_pregen: {e}"))
}

// ---------------- commands ----------------

fn ensure_dirs(home: &Path) {
    for d in ["keys", "logs", "pregen/ready", "pregen/used", "bin", "graphs/by-claim", "claims"] {
        let _ = std::fs::create_dir_all(home.join(d));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(home, std::fs::Permissions::from_mode(0o700));
        let _ = std::fs::set_permissions(home.join("keys"), std::fs::Permissions::from_mode(0o700));
    }
}

const DEFAULT_ENV: &str = r#"# fpl-operatord config. Keys are NOT here: keys/operator.secret (0600) and your bitcoind wallet.
FPL_OP_NAME=operator
FPL_OP_NETWORK=testnet4
# dry-run logs what it would pay; live actually sends from your wallet.
FPL_OP_MODE=dry-run
FPL_OP_FALCON_CTL=falcon-pl-ctl
FPL_OP_FALCON_RPC=127.0.0.1:19401
FPL_OP_FALCON_ACCOUNT=
FPL_OP_BITCOIN_CLI=bitcoin-cli
# your bitcoind needs txindex=1 (watcher verifies other operators' payouts)
FPL_OP_BITCOIN_ARGS=-testnet4
FPL_OP_BTC_WALLET=fpl-operator
FPL_OP_PAYOUT_FEE_BPS=30
FPL_OP_MAX_PAYOUT_SATS=1000000
FPL_OP_MIN_RESERVE_SATS=50000
FPL_OP_POLL_SECS=30
FPL_OP_HEALTH_LISTEN=127.0.0.1:19480
# public: peers gossip here and the status page reads /feed (put behind TLS/WireGuard)
FPL_OP_P2P_LISTEN=0.0.0.0:19481
FPL_OP_PREGEN_TARGET=2
FPL_OP_ESPLORA=https://mempool.space/testnet4/api
# watcher: max fee (bps) + PEG_OUT relay-fee allowance (sats) a peer may deduct from a payout
FPL_OP_MAX_PEER_FEE_BPS=100
FPL_OP_PEGOUT_FEE_ALLOW_SATS=1000
# watcher: vk.bin dir of the bridge circuit -> follow challenged graphs and broadcast Disprove
# (non-standard; miner channels in submit.json, see OPERATOR_GUIDE)
FPL_OP_CHALLENGE_VK_DIR=
# public operator keys (falcon-operator keys)
FPL_OP_BTC_XONLY=
FPL_OP_BTC_PUBKEY=
FPL_OP_PAYOUT_ADDRESS=
FPL_OP_FEE_RATE=2
# PEG_OUT fee (sat/vB, min 2), paid on top of the exact withdrawal amount
FPL_OP_PEGOUT_FEE_RATE=2
# cross-check quorum (default ceil(2/3) of other registered operators)
#FPL_OP_QUORUM=
FPL_OP_INTENT_WAIT_SECS=60
FPL_OP_PAYOUT_DEADLINE_SECS=21600
FPL_OP_HEARTBEAT_SECS=600
# optional hooks
#FPL_OP_ALERT_CMD=/path/to/notify.sh
"#;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("help");
    let mut home = std::env::var("FPL_OP_HOME").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".into())).join(".falcon-operator"));
    let mut i = 2;
    while i < args.len() {
        if args[i] == "--home" && i + 1 < args.len() {
            home = PathBuf::from(&args[i + 1]);
            i += 1;
        }
        i += 1;
    }
    match cmd {
        "payout-spk" => {
            // payout-spk <dest> <open_height> <note_id> [network]: exact PEG_OUT output script
            let a = |k: usize| args.iter().filter(|x| !x.starts_with("--")).nth(k).cloned().unwrap_or_default();
            let net = if a(5).is_empty() { Config::load(&home).network } else { a(5) };
            match payout::expected_payout_spk(&a(2), a(3).parse().unwrap_or(0), &a(4), &net) {
                Ok(s) => println!("{s}"),
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1)
                }
            }
        }
        "check-deposit" => {
            // check-deposit <graph dir | final.json>: depositor/kit refusal rule. Exit 0 = OK to
            // broadcast the peg-in confirm; 2 = REFUSE; 1 = error. Before the bridge height
            // the rule is not enforced (exit 0, says so).
            let a = args.iter().filter(|x| !x.starts_with("--")).nth(2).cloned().unwrap_or_default();
            let p = PathBuf::from(&a);
            let p = if p.is_dir() { p.join("final.json") } else { p };
            let cfg = Config::load(&home);
            let res = std::fs::read(&p)
                .map_err(|e| format!("{}: {e}", p.display()))
                .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).map_err(|e| e.to_string()))
                .and_then(|f| falcon_status(&cfg).map(|st| (f, st)));
            match res {
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1)
                }
                Ok((_, st)) if !ledger::bridge_active(&st) => println!("bridge not active on this node: binding rule not enforced yet"),
                Ok((f, st)) => match ledger::check_deposit_graphs(&f, &st) {
                    Ok(n) => println!("OK: all {n} operator graphs bound on the ledger and matching"),
                    Err(e) => {
                        println!("REFUSE: {e}");
                        std::process::exit(2)
                    }
                },
            }
        }
        "init" => {
            ensure_dirs(&home);
            let p = home.join("operator.env");
            if !p.exists() {
                std::fs::write(&p, DEFAULT_ENV).unwrap();
            }
            if !home.join("peers.json").exists() {
                std::fs::write(home.join("peers.json"), "[]\n").unwrap();
            }
            println!("initialized {}", home.display());
        }
        "pubkey" => {
            let cfg = Config::load(&home);
            match read_secret(&cfg).and_then(|s| Signer_::from_secret_hex(&s)) {
                Ok(s) => println!("{}", s.xonly), // public x-only key only
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1)
                }
            }
        }
        "register" => {
            let cfg = Config::load(&home);
            let xonly = read_secret(&cfg).and_then(|s| Signer_::from_secret_hex(&s)).map(|s| s.xonly).unwrap_or_default();
            if cfg.falcon_account.is_empty() || xonly.is_empty() {
                eprintln!("set FPL_OP_FALCON_ACCOUNT in operator.env and make sure keys/operator.secret exists");
                std::process::exit(2);
            }
            let req = serde_json::json!({
                "type": "OperatorRegister", "account": cfg.falcon_account, "btc_xonly": xonly,
                "gossip_url": format!("http://<your-public-host>:{}", cfg.p2p_listen.rsplit(':').next().unwrap_or("19481")),
                "network": cfg.network, "payout_fee_bps": cfg.payout_fee_bps, "kit_version": VERSION,
                "note": "public data only; sign + submit with falcon-pl-ctl once operator registration is active on-chain (docs/bridge/OPERATOR_REWARDS.md). Until then share it with the other operators for peers.json.",
                "bond_fpl": 5000,
                "ledger_body": ledger::register_body(&xonly, &cfg.reward_spk_hex, &format!("http://<your-public-host>:{}", cfg.p2p_listen.rsplit(':').next().unwrap_or("19481")), 0),
                "submit": format!("{} --addr {} operator --account {} --amount 5000 --scheme {} --network-id {} --keys-dir <falcon keys dir> --body '<ledger_body>'", cfg.falcon_ctl, cfg.falcon_rpc, cfg.falcon_account, cfg.falcon_scheme, cfg.falcon_network_id),
            });
            let p = home.join("registration.json");
            std::fs::write(&p, serde_json::to_vec_pretty(&req).unwrap()).unwrap();
            println!("wrote {}", p.display());
        }
        "check" => {
            let cfg = Config::load(&home);
            let mut ok = true;
            let mut line = |name: &str, r: Result<String, String>| match r {
                Ok(s) => println!("ok    {name}: {s}"),
                Err(e) => {
                    ok = false;
                    println!("FAIL  {name}: {e}")
                }
            };
            line("btc wallet", wallet_sats(&cfg).map(|s| format!("{s} sats in '{}'", cfg.btc_wallet)));
            line("falcon node", falcon_ledger(&cfg).map(|(h, c)| format!("height {h}, {} BTC claims", c.len())));
            line("operator secret", read_secret(&cfg).and_then(|s| Signer_::from_secret_hex(&s)).map(|s| format!("present, 0600; public x-only {}", s.xonly)));
            line("fpl_pregen", if cfg.bin_dir.join("fpl_pregen").exists() { Ok("found".into()) } else { Err("missing".into()) });
            line("proof dir (FPL_PROOF_DIR)", cfg.proof().map(|p| match p { Some((d, s)) => format!("{} vk sha256 {}…{}", d.display(), &s[..8], &s[s.len()-4..]), None => "none (regtest mock VK)".into() }));
            if !cfg.attest_vk_hex.is_empty() { line("withdraw VK", cfg.check_withdraw_vk().map(|s| format!("sha256 {}…{}", &s[..8], &s[s.len()-4..]))); }
            line("pregen pool", Ok(format!("{} ready (target {})", pool_ready(&cfg), cfg.pregen_target)));
            line("deposit graphs", Ok(format!("{} indexed", deposits::index(&cfg.graphs()).len())));
            line("peers", Ok(format!("{} in peers.json", gossip::load_registry(&home.join("peers.json")).len())));
            line("mode", Ok(format!("{} on {}", cfg.mode, cfg.network)));
            std::process::exit(if ok { 0 } else { 1 });
        }
        "status" => {
            let cfg = Config::load(&home);
            let st = State::load(&home.join("state.json"));
            println!("{}", serde_json::to_string_pretty(&serde_json::json!({"network": cfg.network, "mode": cfg.mode, "halted": st.halted, "halt_reason": st.halt_reason, "pregen_ready": pool_ready(&cfg), "claims": st.claims, "disagreements": st.disagreements})).unwrap());
        }
        "sign-record" => {
            // Sign a record (JSON on stdin: kind, note_id, binding, data) with the local key and
            // print it (public, signed). For manual reports / tests; never prints the key.
            let cfg = Config::load(&home);
            let signer = read_secret(&cfg).and_then(|s| Signer_::from_secret_hex(&s)).unwrap_or_else(|e| { eprintln!("{e}"); std::process::exit(1) });
            let mut inp = String::new();
            std::io::stdin().read_to_string(&mut inp).unwrap();
            let mut r: Record = serde_json::from_str(&inp).unwrap_or_else(|e| { eprintln!("record json: {e}"); std::process::exit(1) });
            r.ts = now();
            println!("{}", serde_json::to_string(&signer.sign(r)).unwrap());
        }
        "run" => run(home),
        _ => println!("fpl-operatord {VERSION}\nusage: fpl-operatord <init|pubkey|register|check|status|sign-record|payout-spk|run> [--home DIR]"),
    }
}

fn run(home: PathBuf) {
    let cfg = Config::load(&home);
    if let Err(e) = validate_intake_url(&cfg.intake_url) {
        eprintln!("{e}");
        std::process::exit(2);
    }
    if cfg.intake_url.trim().starts_with("https://") {
        if let Err(e) = Command::new("curl").arg("--disable").arg("--version").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status() {
            eprintln!("FPL_OP_INTAKE_URL uses https://, which requires curl to be installed and executable: {e}");
            std::process::exit(2);
        }
    }
    ensure_dirs(&home);
    if cfg.network == "mainnet" && cfg.live() {
        eprintln!("mainnet live mode is disabled until the bridge activates");
        std::process::exit(2);
    }
    let signer = match read_secret(&cfg).and_then(|s| Signer_::from_secret_hex(&s)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("operator key: {e}");
            std::process::exit(2)
        }
    };
    let registry = gossip::load_registry(&home.join("peers.json"));
    let store = Store::open(&home.join("records.jsonl"));
    log(&format!("v{VERSION} {} ({}): network={} mode={} peers={} replayed_records={}", cfg.name, signer.xonly, cfg.network, cfg.mode, registry.len(), store.records.len()));
    let node = Arc::new(Node {
        health: Mutex::new(Health { version: VERSION.into(), name: cfg.name.clone(), network: cfg.network.clone(), mode: cfg.mode.clone(), operator_xonly: signer.xonly.clone(), started: now(), pregen_target: cfg.pregen_target, ..Default::default() }),
        cfg,
        signer,
        registry,
        store: Mutex::new(store),
        cosign_lock: Mutex::new(()),
    });
    let resume = Arc::new(Mutex::new(false));
    serve_local(node.clone(), resume.clone());
    serve_p2p(node.clone());
    spawn_cosign_worker(node.clone());
    let sp = home.join("state.json");
    let mut st = State::load(&sp);
    let mut pregen: Option<std::process::Child> = None;
    // retire pool entries built for another VK at startup too (a full pool never spawns pregen)
    match node.cfg.proof() {
        Ok(p) => {
            let tag = p.map(|p| p.1).unwrap_or_else(|| "mock-regtest".into());
            match prover::retag_pool(&node.cfg.pool(), &tag) {
                Ok(n) if n > 0 => log(&format!("pregen: retired {n} pool entries built for another VK")),
                Ok(_) => {}
                Err(e) => log(&format!("pregen: pool retag failed: {e}")),
            }
        }
        Err(e) => log(&format!("pregen: refusing: {e}")),
    }
    loop {
        let cfg = &node.cfg;
        if std::mem::take(&mut *resume.lock().unwrap()) {
            log("halt cleared by operator");
            st.halted = false;
            st.halt_reason.clear();
            for c in st.claims.values_mut().filter(|c| c.phase == "halted") {
                c.phase = "seen".into();
            }
        }
        if let Some(ch) = pregen.as_mut() {
            if let Ok(Some(s)) = ch.try_wait() {
                log(&format!("pregen finished: {s}"));
                pregen = None;
            }
        }
        if pregen.is_none() && pool_ready(cfg) < cfg.pregen_target && cfg.bin_dir.join("fpl_pregen").exists() {
            if let Ok(c) = spawn_pregen(cfg) {
                pregen = Some(c);
            }
        }
        let mut h = node.health.lock().unwrap().clone();
        h.last_poll = now();
        match wallet_sats(cfg) {
            Ok(s) => {
                h.btc_ok = true;
                h.btc_wallet_sats = s;
            }
            Err(e) => {
                h.btc_ok = false;
                h.last_error = format!("btc: {e}");
            }
        }
        node.pull_peers(&mut st);
        let cap = available_capacity(cfg, h.btc_wallet_sats, &st);
        h.available_sats = cap;
        if now() >= st.last_heartbeat + cfg.heartbeat_secs {
            node.emit("Heartbeat", "", "", &[("pregen_ready", pool_ready(cfg).to_string()), ("version", VERSION.into()), ("available_sats", cap.to_string())]);
            st.last_heartbeat = now();
            st.last_capacity = Some(cap);
        } else if h.btc_ok && st.last_capacity != Some(cap) {
            node.emit("Balance", "", "", &[("available_sats", cap.to_string())]);
            st.last_capacity = Some(cap);
        }
        match falcon_status(cfg).map(|v| { ledger_duties(&node, &mut st, &v, cap); let p = parse_ledger(&v); (p, v) }) {
            Ok(((height, ledger), status)) => {
                h.falcon_ok = true;
                h.falcon_height = height;
                h.open_claims_seen = ledger.iter().filter(|c| c.status == "AwaitingPegout").count() as u64;
                operate(&node, &mut st, &ledger, &mut h, &status, height);
                watch(&node, &mut st, &ledger);
                h.ledger = ledger;
            }
            Err(e) => {
                h.falcon_ok = false;
                h.last_error = format!("falcon: {e}");
            }
        }
        h.pregen_ready = pool_ready(cfg);
        h.pregen_running = pregen.is_some();
        h.registered_peers = node.registry.len() as u64;
        h.quorum = node.quorum() as u64;
        h.halted = st.halted;
        h.halt_reason = st.halt_reason.clone();
        h.claims = st.claims.values().rev().take(50).cloned().collect();
        h.disagreements = st.disagreements.iter().rev().take(50).cloned().collect();
        *node.health.lock().unwrap() = h;
        st.save(&sp);
        std::thread::sleep(Duration::from_secs(cfg.poll_secs.max(5)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_btc_ledger_claims() {
        let v = serde_json::json!({"height": 7, "rails": [
            {"asset": "ETH", "bitvm2_claims": [{"note_id":"e","dest":"x","amount":1,"status":"AwaitingPegout"}]},
            {"asset": "BTC", "bitvm2_claims": [
                {"note_id":"a","dest":"tb1qa","amount":5000,"open_height":3,"status":"AwaitingPegout"},
                {"note_id":"b","dest":"tb1qb","amount":9,"status":"PaidOptimistic","operator":"op"}]}]});
        let (h, c) = parse_ledger(&v);
        assert_eq!(h, 7);
        assert_eq!(c.len(), 2);
        assert_eq!(c[0].open_height, 3);
        assert_eq!(c[1].operator, "op");
    }
    #[test]
    fn attest_due_only_for_mined_pegouts_awaiting_attest() {
        let l = |n: &str, st: &str| LedgerClaim { note_id: n.into(), status: st.into(), ..Default::default() };
        let ledger = vec![l("a", "AwaitingPegout"), l("b", "ClaimPosted"), l("c", "PegoutPosted"), l("d", "AwaitingPegout")];
        let mut ours = BTreeMap::new();
        ours.insert("a".to_string(), ("11".repeat(32), "k1".to_string()));
        ours.insert("b".to_string(), ("22".repeat(32), "k1".to_string()));
        ours.insert("c".to_string(), ("33".repeat(32), "k1".to_string()));
        ours.insert("d".to_string(), (String::new(), "k1".to_string())); // no PEG_OUT yet
        let due: Vec<String> = attest_due(&ledger, &ours).into_iter().map(|x| x.0).collect();
        assert_eq!(due, vec!["a".to_string(), "c".to_string()]);
    }

    #[test]
    fn fee_deduction() {
        let mut cfg = Config::load(Path::new("/nonexistent"));
        cfg.payout_fee_bps = 30;
        assert_eq!(fronted_amount(&cfg, 100_000), 99_700);
        // PEG_OUT fee is paid on top of the exact amount, at >= 2 sat/vB
        assert_eq!(pegout_fee_sats(0), 244);
        assert_eq!(pegout_fee_sats(1), 244);
        assert_eq!(pegout_fee_sats(5), 610);
        assert_eq!(payout_funding_sats(50_000, 2), 50_244);
    }

    #[test]
    fn capacity_reserves_full_funding_for_intents() {
        let mut cfg = Config::load(Path::new("/nonexistent"));
        cfg.min_wallet_reserve_sats = 0;
        cfg.pegout_fee_rate = 2;
        let mut st = State::default();
        st.claims.insert("n".into(), ClaimState { phase: "intent".into(), amount: 50_000, ..Default::default() });
        // an intent reserves amount + PEG_OUT fee (50_244), not the old fee-deducted amount
        assert_eq!(available_capacity(&cfg, 100_000, &st), 100_000 - 50_244);
    }

    #[test]
    fn pegout_reuse_across_claims_detected() {
        let rec = |note: &str, t: &str| Record { v: 1, kind: "PegOut".into(), note_id: note.into(), binding: String::new(),
            data: [("peg_out_txid".to_string(), t.to_string())].into_iter().collect(), signer: "s".into(), ts: 0, sig: String::new() };
        let recs = vec![rec("a", "AB"), rec("b", "cd")];
        assert!(pegout_reused(&recs, "b", "ab"), "a's payout cannot settle b");
        assert!(!pegout_reused(&recs, "a", "ab"), "own record is fine");
        assert!(!pegout_reused(&recs, "c", ""));
    }
}

#[cfg(test)]
mod parse_ledger_body_tests {
    #[test]
    fn reads_height_and_claims_inside_body() {
        let v = serde_json::json!({"type":"status","body":{"tip_height":625273,"rails":[{"asset":"BTC","bitvm2_claims":[{"note_id":"n1","amount":5,"status":"AwaitingPegout"}]}]}});
        let (h, c) = super::parse_ledger(&v);
        assert_eq!(h, 625273);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].note_id, "n1");
        let (h2, _) = super::parse_ledger(&serde_json::json!({"height": 7}));
        assert_eq!(h2, 7);
    }

    #[test]
    fn btc4_rail_preferred_and_snake_status_normalized() {
        assert_eq!(crate::camel_status("awaiting_pegout"), "AwaitingPegout");
        assert_eq!(crate::camel_status("PegoutPosted"), "PegoutPosted");
        assert_eq!(crate::camel_status("claim_posted"), "ClaimPosted");
        let v = serde_json::json!({"type":"status","body":{"tip_height":730_100,"rails":[
            {"asset":"BTC","bitvm2_claims":[{"note_id":"legacy","dest":"tb1qa","amount":5,"status":"awaiting_pegout"}]},
            {"asset":"BTC4","tip_height":157_300,"spent_deposits":["AB"],"bitvm2_claims":[{"note_id":"n4","dest":"tb1qb","amount":7,"open_height":730_050,"status":"awaiting_pegout"}]}]}});
        let (h, c) = crate::parse_ledger(&v);
        assert_eq!(h, 730_100);
        assert_eq!(c.len(), 1, "legacy testnet3 claims are not served once BTC4 exists");
        assert_eq!((c[0].note_id.as_str(), c[0].status.as_str()), ("n4", "AwaitingPegout"));
        assert_eq!(crate::ledger::btc4_rail(&v), Some((157_300, vec!["ab".to_string()])));
        assert_eq!(crate::ledger::account_sequence("x {\"type\":\"account\",\"body\":{\"sequence\":42,\"recent_txs\":[{\"sequence\":3}]}}"), Some(42));
    }
}

#[cfg(test)]
mod tx_lookup_tests {
    use super::*;
    const NF: &str = "bitcoin-cli exit exit status: 5: error code: -5\nerror message:\nNo such mempool or blockchain transaction. Use gettransaction for wallet transactions.";
    fn outs() -> (Vec<(u64, String)>, u64) { (vec![(49984, "0020ab".into())], 3) }

    #[test]
    fn rpc_found() {
        assert_eq!(resolve_tx_lookup(Ok(outs()), || panic!("no index check"), || panic!("no esplora")), TxLookup::Found(outs().0, 3));
    }
    #[test]
    fn genuine_minus5_with_synced_index_is_not_found() {
        assert!(is_rpc_tx_not_found(NF));
        assert_eq!(resolve_tx_lookup(Err(NF.into()), || true, || panic!("no esplora")), TxLookup::NotFound);
    }
    #[test]
    fn minus5_with_unsynced_index_falls_back_to_esplora() {
        assert_eq!(resolve_tx_lookup(Err(NF.into()), || false, || Ok(outs())), TxLookup::Found(outs().0, 3));
        assert!(matches!(resolve_tx_lookup(Err(NF.into()), || false, || Err("404".into())), TxLookup::Unavailable(_)));
    }
    #[test]
    fn bitcoind_down_uses_esplora_then_unavailable() {
        // 28 Oct 2026 falcon2 case: bitcoind crash-looping on a corrupt txindex
        let down = "bitcoin-cli exit exit status: 1: error: Could not connect to the server 127.0.0.1:48342";
        assert!(!is_rpc_tx_not_found(down));
        assert_eq!(resolve_tx_lookup(Err(down.into()), || panic!("must not trust index"), || Ok(outs())), TxLookup::Found(outs().0, 3));
        assert!(matches!(resolve_tx_lookup(Err(down.into()), || true, || Err("timeout".into())), TxLookup::Unavailable(_)));
        let warm = "error code: -28\nerror message:\nLoading block index...";
        assert!(matches!(resolve_tx_lookup(Err(warm.into()), || true, || Err("x".into())), TxLookup::Unavailable(_)));
    }
    #[test]
    fn esplora_parse() {
        let b = r#"{"txid":"eb18","vout":[{"value":49984,"scriptpubkey":"00205BB4"}],"status":{"confirmed":true,"block_height":157566}}"#;
        assert_eq!(parse_esplora_tx(b).unwrap(), (vec![(49984, "00205bb4".to_string())], 1));
        assert!(parse_esplora_tx("Transaction not found").is_err());
    }
}

#[cfg(test)]
mod front_guard_tests {
    use super::front_blocked;

    #[test]
    fn blocks_without_attest_unless_overridden() {
        assert!(front_blocked(Ok(()), false).is_none());
        assert!(front_blocked(Err("x".into()), true).is_none());
        let why = front_blocked(Err("no zkey".into()), false).unwrap();
        assert!(why.contains("double payout") && why.contains("no zkey"));
    }
}

#[cfg(test)]
mod pq_attestation_tests {
    use super::*;

    #[test]
    fn operator_switches_to_direct_at_activation_without_groth16_keys() {
        let st = |tip: u64| serde_json::json!({"body": {"tip_height": tip, "btc_pq_attest": {"from_height": 401}}});
        assert!(!direct_attestation_active(&st(399)).unwrap());
        assert!(direct_attestation_active(&st(400)).unwrap());
        assert!(direct_attestation_active(&st(401)).unwrap());
        assert!(!direct_attestation_active(&serde_json::json!({"tip_height": 500})).unwrap());
        assert!(!direct_attestation_active(&serde_json::json!({"tip_height": 500, "btc_pq_attest": {"from_height": u64::MAX}})).unwrap());
        assert!(direct_attestation_active(&serde_json::json!({"tip_height": 500, "btc_pq_attest": {}})).is_err());

        let d = std::env::temp_dir().join(format!("fpl-op-pq-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let mut cfg = Config::load(&d);
        cfg.bin_dir = d.clone();
        cfg.attest_zkey.clear();
        cfg.attest_vk_json.clear();
        std::fs::write(d.join("falcon-pl-bitvm2-attest"), b"test").unwrap();
        assert!(cfg.attest_ready_for(&st(399)).unwrap_err().contains("FPL_OP_ATTEST_ZKEY"));
        assert!(cfg.attest_ready_for(&st(400)).is_ok());
        std::fs::remove_file(d.join("falcon-pl-bitvm2-attest")).unwrap();
        if std::env::var("FPL_ATTEST").is_err() {
            assert!(cfg.attest_ready_for(&st(400)).is_err());
        }
        let _ = std::fs::remove_dir_all(&d);
    }
}

#[cfg(test)]
mod vault_intake_fetch_tests {
    use super::*;

    fn serve(status: &'static str, body: &'static str, expected_path: &'static str) -> (String, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let handle = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut reader = BufReader::new(s.try_clone().unwrap());
            let mut first = String::new();
            reader.read_line(&mut first).unwrap();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" { break; }
            }
            write!(s, "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
            assert_eq!(first, format!("GET {expected_path} HTTP/1.1\r\n"));
        });
        (base, handle)
    }

    #[test]
    fn fetches_with_and_without_base_path() {
        for suffix in ["", "/", "/tn4-intake", "/tn4-intake/"] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let base = format!("http://{}{suffix}", listener.local_addr().unwrap());
            let expected = if suffix.contains("tn4-intake") { "/tn4-intake/v1/vault-deposits" } else { "/v1/vault-deposits" };
            let h = std::thread::spawn(move || {
                let (mut s, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(s.try_clone().unwrap());
                let mut first = String::new();
                reader.read_line(&mut first).unwrap();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" { break; }
                }
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]").unwrap();
                first
            });
            assert!(fetch_vault_deposits(&base).unwrap().is_empty());
            assert_eq!(h.join().unwrap(), format!("GET {expected} HTTP/1.1\r\n"));
        }
    }

    #[test]
    fn reports_http_and_invalid_json_errors() {
        let (base, h) = serve("503 Service Unavailable", "", "/tn4-intake/v1/vault-deposits");
        let e = fetch_vault_deposits(&format!("{base}/tn4-intake")).err().unwrap();
        h.join().unwrap();
        assert!(e.contains("failed to fetch vault deposits") && e.contains("503"), "{e}");

        let (base, h) = serve("200 OK", "[{\"id\":\"private-value\"}]", "/v1/vault-deposits");
        let e = fetch_vault_deposits(&base).err().unwrap();
        h.join().unwrap();
        assert!(e.contains("invalid vault deposits response"), "{e}");
        assert!(!e.contains("private-value"));

        let (base, h) = serve("200 OK", "\"private-value\"", "/v1/vault-deposits");
        let e = fetch_vault_deposits(&base).err().unwrap();
        h.join().unwrap();
        assert!(e.contains("invalid vault deposits response") && !e.contains("private-value"), "{e}");
    }

    #[test]
    fn validates_optional_http_and_https_urls() {
        for ok in ["", "  ", "http://127.0.0.1:8790", "http://100.95.77.59:8790/tn4-intake/", "https://falcon-fpl.com/api/bridge/tn4", "http://[::1]:8790"] {
            assert!(validate_intake_url(ok).is_ok(), "{ok}");
        }
        for bad in ["ftp://example.com", "https://", "http://:80", "http://example.com:bad", "http://user:secret@example.com", "http://example.com?x=1", "http://example.com/\r\nX: y"] {
            let e = validate_intake_url(bad).unwrap_err();
            assert!(e.contains("FPL_OP_INTAKE_URL"));
            assert!(!e.contains("secret"));
        }
        assert_eq!(split_intake_url("https://falcon-fpl.com/api/bridge/tn4/").unwrap(), (true, "falcon-fpl.com", "/api/bridge/tn4"));
    }

    #[test]
    fn https_failure_is_reported_without_falling_back_to_http() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("https://{}/api/bridge/tn4", listener.local_addr().unwrap());
        let h = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut first = [0u8; 1];
            let _ = s.read(&mut first);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n[]");
            first[0]
        });
        let e = fetch_vault_deposits(&base).err().unwrap();
        assert_eq!(h.join().unwrap(), 0x16, "expected a TLS handshake");
        assert!(e.contains("failed to fetch vault deposits over HTTPS"), "{e}");
    }

    #[test]
    #[ignore = "requires public testnet access"]
    fn live_https_vault_deposits() {
        let items = fetch_vault_deposits("https://falcon-fpl.com/api/bridge/tn4").unwrap();
        assert!(items.iter().any(|i| i.deposit_txid == "9c4936691a72d263ab85e0be4ce90b2cf9c798a1c353700ea9caacfa90c338ce"));
    }
}

#[cfg(all(test, unix))]
mod legacy_fronting_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const FIXED: &str = "tb1qjxjaaxnpphu4e7gyqw7pr73e68gqczvewy6n67f9f3wegsr0j44s2txgpw";
    const WRONG: &str = "tb1qlq2d94pmg4nx30r7t3akzr9lfrte6aj3tgla9q";
    const PUBKEY: &str = "0282f3b8c5e0c42a00a5fc34de69069c2c0f8b6425b7b043b153dc006ed010f08f";

    #[test]
    fn repeated_legacy_fronting_uses_only_the_operator_script() {
        let dir = std::env::temp_dir().join(format!("fpl-op-legacy-fronting-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cli = dir.join("mock-bitcoin-cli");
        let mock = r#"#!/usr/bin/env python3
import json, os, sys
d = os.path.dirname(os.path.abspath(__file__))
a = sys.argv[1:]
with open(os.path.join(d, "calls"), "a") as f:
    f.write(json.dumps(a) + "\n")
last = os.path.join(d, "last")
if "send" in a:
    n = int(open(last).read()) + 1 if os.path.exists(last) else 1
    open(last, "w").write(str(n))
    out = json.loads(next(x[len("outputs="):] for x in a if x.startswith("outputs=")))
    json.dump(out, open(os.path.join(d, "out"), "w"))
    print(json.dumps({"txid": "%064x" % n}))
elif "gettransaction" in a:
    out = json.load(open(os.path.join(d, "out")))
    addr, value = next(iter(out.items()))
    print(json.dumps({"details": [{"category": "send", "address": addr, "amount": -value, "vout": 1}]}))
elif "getnewaddress" in a:
    print("tb1qlq2d94pmg4nx30r7t3akzr9lfrte6aj3tgla9q")
else:
    sys.exit(2)
"#;
        std::fs::write(&cli, mock).unwrap();
        std::fs::set_permissions(&cli, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut cfg = Config::load(&dir);
        cfg.network = "testnet4".into();
        cfg.bitcoin_cli = cli.to_string_lossy().into();
        cfg.bitcoin_args.clear();
        cfg.payout_address = FIXED.into();
        cfg.btc_pubkey_hex = PUBKEY.into();

        // Reproduce the live registry left by the first successful withdrawal.
        hygiene::record_operator_address(&dir, hygiene::AddressRole::OperatorFronting, FIXED, "previous").unwrap();
        hygiene::record_operator_address(&dir, hygiene::AddressRole::OperatorFronting, WRONG, "stranded").unwrap();
        let registry = std::fs::read_to_string(hygiene::registry_path(&dir)).unwrap();

        let first = front_payout(&cfg, 54654).unwrap();
        let second = front_payout(&cfg, 54654).unwrap();
        assert_ne!(first, second);
        assert_eq!(std::fs::read_to_string(hygiene::registry_path(&dir)).unwrap(), registry);
        let calls = std::fs::read_to_string(dir.join("calls")).unwrap();
        assert!(!calls.contains("getnewaddress"));
        let sends: Vec<serde_json::Value> = calls.lines()
            .map(|l| serde_json::from_str::<Vec<String>>(l).unwrap())
            .filter(|a| a.iter().any(|x| x == "send"))
            .map(|a| serde_json::from_str(a.iter().find_map(|x| x.strip_prefix("outputs=")).unwrap()).unwrap())
            .collect();
        assert_eq!(sends.len(), 2);
        for out in sends {
            assert_eq!(out.as_object().unwrap().len(), 1);
            assert_eq!(out[FIXED].as_f64(), Some(0.00054654));
        }

        // No wallet call may happen when the configured address is unsafe.
        for (address, key, network) in [
            (WRONG, PUBKEY, "testnet4"),
            (FIXED, PUBKEY, "regtest"),
            (FIXED, "", "testnet4"),
            (FIXED, "03ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "testnet4"),
            ("tb1qy3kg8kpqqmew9sxqytndtlm5qxavsj6rl4dw4klf0jg6395mlv5q726x40", PUBKEY, "testnet4"),
            ("", PUBKEY, "testnet4"),
        ] {
            let mut bad = Config::load(&dir);
            bad.bitcoin_cli = cfg.bitcoin_cli.clone();
            bad.bitcoin_args.clear();
            bad.payout_address = address.into();
            bad.btc_pubkey_hex = key.into();
            bad.network = network.into();
            assert!(front_payout(&bad, 54654).is_err());
        }
        std::fs::write(hygiene::registry_path(&dir), "{broken").unwrap();
        assert!(front_payout(&cfg, 54654).is_err());
        std::fs::remove_file(hygiene::registry_path(&dir)).unwrap();
        hygiene::record_operator_address(&dir, hygiene::AddressRole::Deposit, FIXED, "deposit").unwrap();
        assert!(front_payout(&cfg, 54654).is_err());
        assert_eq!(std::fs::read_to_string(dir.join("calls")).unwrap(), calls);

        // First use records the address; the same validated address works thereafter.
        std::fs::remove_file(hygiene::registry_path(&dir)).unwrap();
        front_payout(&cfg, 54654).unwrap();
        front_payout(&cfg, 54654).unwrap();
        let reg = hygiene::SingleUseAddressRegistry::load_or_new(&hygiene::registry_path(&dir)).unwrap();
        assert_eq!(reg.used.len(), 1);
        assert!(reg.is_used(FIXED));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}


#[cfg(all(test, unix))]
mod paid_challenge_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const NOTE: &str = "3457cb19e1eedda6ac26548a8c0023382487387acdf284db58501f1bf7cc0f30";
    const DEST: &str = "tb1qf6lvq9vcqq3zdfmc6drpyjathlxa8z0m20zrm9";
    const PEGOUT: &str = "2e2c1fc40d0e6aeda9b6c9d6dcdf45518d67fd1100b2790a7a592285628a45c2";
    const OP: &str = "82f3b8c5e0c42a00a5fc34de69069c2c0f8b6425b7b043b153dc006ed010f08f";
    const DEP: &str = "9c7e648d585bc297e6f25bb047f558a5d403256a9670e55dc980e99a288fbe94:0";

    fn setup(tag: &str, confs: u64, pay_sats: u64) -> (PathBuf, Node) {
        let dir = std::env::temp_dir().join(format!("fpl-op-paid-challenge-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        std::fs::create_dir_all(dir.join("keys")).unwrap();
        std::fs::write(dir.join("keys/operator.secret"), format!("{:064x}", 4242)).unwrap();
        // mock bitcoin-cli: the payout tx pays the plain destination
        let cli = dir.join("mock-bitcoin-cli");
        let spk = payout::plain_dest_spk(DEST, "testnet4").unwrap();
        let mock = format!(
            "#!/usr/bin/env bash\nfor a in \"$@\"; do if [ \"$a\" = getrawtransaction ]; then echo '{{\"confirmations\":{confs},\"vout\":[{{\"value\":{}.{:08},\"scriptPubKey\":{{\"hex\":\"{spk}\"}}}}]}}'; exit 0; fi; done\necho '{{}}'\n",
            pay_sats / 100_000_000,
            pay_sats % 100_000_000
        );
        std::fs::write(&cli, mock).unwrap();
        std::fs::set_permissions(&cli, std::fs::Permissions::from_mode(0o700)).unwrap();
        // fake challenge hook: records every call, answers NOT_READY like the live one waiting for kick-off 1
        let hook = dir.join("bin/fpl-operator-challenge.sh");
        std::fs::write(&hook, "#!/usr/bin/env bash\necho \"note=$FPL_CHALLENGE_NOTE\" >> \"$FPL_OP_HOME/hook.calls\"\necho \"NOT_READY kick-off 1 not confirmed\"\nexit 75\n").unwrap();
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut cfg = Config::load(&dir);
        cfg.network = "testnet4".into();
        cfg.mode = "live".into();
        cfg.bitcoin_cli = cli.to_string_lossy().into();
        cfg.bitcoin_args.clear();
        cfg.esplora.clear();
        cfg.challenge_retry_secs = 0;
        let signer = Signer_::from_secret_hex(&format!("{:064x}", 4242)).unwrap();
        let node = Node {
            store: Mutex::new(Store::open(&dir.join("records.jsonl"))),
            health: Mutex::new(Health::default()),
            registry: vec![],
            cosign_lock: Mutex::new(()),
            signer,
            cfg,
        };
        (dir, node)
    }

    fn claim(status: &str, pegout: &str) -> LedgerClaim {
        LedgerClaim { note_id: NOTE.into(), dest: DEST.into(), amount: 54410, open_height: 1577385, status: status.into(), operator: "fpl-op-falcon1".into(), pegout_txid_hex: pegout.into(), claim_txid_hex: String::new() }
    }

    fn pending_state() -> State {
        let mut st = State::default();
        let ck = format!("chain:{OP}:{DEP}");
        st.challenge_pending.insert(ck.clone(), PendingChallenge { note_id: NOTE.into(), binding: "047742cd".into(), operator: OP.into(), deposit: DEP.into(), reason: "kickoff without a PEG_OUT past the payout deadline".into(), attempts: 2389, ..Default::default() });
        st.challenged.insert(format!("Kickoff:{OP}:{NOTE}:{DEP}:"));
        st
    }

    fn hook_calls(dir: &Path) -> usize {
        std::fs::read_to_string(dir.join("hook.calls")).map(|s| s.lines().count()).unwrap_or(0)
    }

    #[test]
    fn late_payout_claim_posted_drops_pending_challenge_without_broadcast() {
        let (dir, n) = setup("posted", 6, 54410);
        let mut st = pending_state();
        run_challenges(&n, &mut st, &[claim("ClaimPosted", PEGOUT)]);
        assert!(st.challenge_pending.is_empty(), "pending challenge must be dropped once claim_posted");
        assert_eq!(hook_calls(&dir), 0, "challenge hook must not run for a paid withdrawal");
        assert!(st.challenge_txids.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn paid_optimistic_drops_pending_challenge() {
        let (dir, n) = setup("optimistic", 6, 54410);
        let mut st = pending_state();
        run_challenges(&n, &mut st, &[claim("PaidOptimistic", PEGOUT)]);
        assert!(st.challenge_pending.is_empty());
        assert_eq!(hook_calls(&dir), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn confirmed_payout_to_user_drops_pending_challenge_before_ledger_posts() {
        let (dir, n) = setup("confirmed", 3, 54410);
        let mut st = pending_state();
        run_challenges(&n, &mut st, &[claim("AwaitingPegout", PEGOUT)]);
        assert!(st.challenge_pending.is_empty(), "confirmed payout to the user must drop the challenge");
        assert_eq!(hook_calls(&dir), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unpaid_withdrawal_still_retries_the_challenge() {
        // ledger still awaiting and the recorded peg-out is unconfirmed: keep the pending challenge
        let (dir, n) = setup("unpaid", 0, 54410);
        let mut st = pending_state();
        run_challenges(&n, &mut st, &[claim("AwaitingPegout", PEGOUT)]);
        assert_eq!(st.challenge_pending.len(), 1);
        assert_eq!(hook_calls(&dir), 1);
        // no peg-out recorded at all
        let mut st = pending_state();
        run_challenges(&n, &mut st, &[claim("AwaitingPegout", "")]);
        assert_eq!(st.challenge_pending.len(), 1);
        assert_eq!(hook_calls(&dir), 2);
        // claim missing from the ledger view: cannot tell, keep it
        let mut st = pending_state();
        run_challenges(&n, &mut st, &[]);
        assert_eq!(st.challenge_pending.len(), 1);
        assert_eq!(hook_calls(&dir), 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn confirmed_tx_that_does_not_pay_the_user_does_not_drop_the_challenge() {
        let (dir, n) = setup("wrongamount", 6, 1000);
        let mut st = pending_state();
        run_challenges(&n, &mut st, &[claim("AwaitingPegout", PEGOUT)]);
        assert_eq!(st.challenge_pending.len(), 1);
        assert_eq!(hook_calls(&dir), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
