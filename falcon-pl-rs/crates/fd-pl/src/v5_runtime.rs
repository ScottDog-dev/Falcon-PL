// Copyright (c) 2025-2026 Scott Thomas Reynolds. All rights reserved. See LICENSE.
//! FM-37: v5 node runtime — restart-safe header MMR and Stage 1 checkpoint
//! committee signing / collection.
//!
//! Everything here is inert while `header_mmr_from_height == 0` (the default):
//! no checkpoint is built, signed or gossiped, and block production is unchanged.

use crate::checkpoint::{
    draw_checkpoint_committee, DailyCheckpoint, CHECKPOINT_COMMITTEE_SIZE, CHECKPOINT_THRESHOLD,
};
use crate::crypto::{CryptoScheme, PublicKey};
use crate::header_mmr::{MemStore, Mmr};
use crate::qc_header::{committee_root_for_ids, parse32};
use crate::snapshot::HeaderMmrSnap;
use crate::{Ledger, Node, ValidatorInfo, WireMsg};
use pqcrypto_traits::sign::DetachedSignature as _;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Default Stage 1 checkpoint epoch on the Falcon testnet (about 2 hours).
pub const DEFAULT_CHECKPOINT_EPOCH_LEN: u64 = 1200;
/// Checkpoints kept in memory / on disk.
const KEEP_CHECKPOINTS: usize = 64;
/// Epoch-boundary records kept (committee draws).
const KEEP_BOUNDARIES: usize = 256;

pub fn genesis_hash_hex() -> String {
    crate::crypto::sha256_hex(b"pl-genesis-v1")
}

/// Raw Falcon-512 statement the STARK circuit proves (same bytes as
/// `fpl-stark-m3` builds from `header.json`):
/// `"fpl-falcon-qc-v2" || height_be64 || parent || hash || network_be32`.
/// For checkpoints `parent = epoch` (32-byte big-endian) and `hash = digest`.
pub fn checkpoint_statement(height: u64, epoch: u64, digest: &[u8; 32], network_id: u32) -> Vec<u8> {
    let mut m = b"fpl-falcon-qc-v2".to_vec();
    m.extend_from_slice(&height.to_be_bytes());
    let mut parent = [0u8; 32];
    parent[24..].copy_from_slice(&epoch.to_be_bytes());
    m.extend_from_slice(&parent);
    m.extend_from_slice(digest);
    m.extend_from_slice(&network_id.to_be_bytes());
    m
}

pub fn verify_falcon_raw(pk_hex: &str, msg: &[u8], sig_hex: &str) -> bool {
    let Ok(pk) = PublicKey::from_hex(CryptoScheme::Falcon512, pk_hex.trim().trim_start_matches("0x")) else {
        return false;
    };
    let PublicKey::Falcon(pk) = pk else {
        return false;
    };
    let Ok(sig_bytes) = hex::decode(sig_hex.trim().trim_start_matches("0x")) else {
        return false;
    };
    let Ok(sig) = pqcrypto_falcon::falcon512::DetachedSignature::from_bytes(&sig_bytes) else {
        return false;
    };
    pqcrypto_falcon::falcon512::verify_detached_signature(&sig, msg, &pk).is_ok()
}

fn hex32(h: &str) -> String {
    format!("0x{}", h.trim().trim_start_matches("0x").to_ascii_lowercase())
}

/// One Falcon-512 signature over the checkpoint statement.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CheckpointStmtSig {
    pub validator_id: String,
    /// Committee slot 0..5.
    pub slot: usize,
    pub signature: String,
}

/// A Stage 1 epoch checkpoint plus the signatures collected so far.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckpointRecord {
    pub checkpoint: DailyCheckpoint,
    pub network_id: u32,
    pub digest: String,
    /// Committee that signs this epoch (drawn at the previous epoch boundary).
    pub committee: Vec<String>,
    pub committee_root: String,
    pub committee_public_keys: Vec<String>,
    /// Committee drawn at this boundary; signs the next epoch.
    pub next_committee: Vec<String>,
    /// v5 opening of the checkpoint ledger hash.
    pub inner_hash: String,
    pub seal_next_committee_root: String,
    pub claim_root: String,
    #[serde(default)]
    pub signatures: Vec<CheckpointStmtSig>,
}

impl CheckpointRecord {
    pub fn statement(&self) -> Option<Vec<u8>> {
        let d = parse32(&self.digest).ok()?;
        Some(checkpoint_statement(
            self.checkpoint.height,
            self.checkpoint.epoch,
            &d,
            self.network_id,
        ))
    }
    pub fn distinct_signers(&self) -> usize {
        self.signatures
            .iter()
            .map(|s| s.validator_id.as_str())
            .collect::<BTreeSet<_>>()
            .len()
    }
    pub fn threshold_met(&self) -> bool {
        self.distinct_signers() >= CHECKPOINT_THRESHOLD
    }
    /// Verify every stored statement signature against the committee keys.
    pub fn verify_signatures(&self) -> Result<usize, String> {
        let msg = self.statement().ok_or("bad digest")?;
        let mut seen = BTreeSet::new();
        for s in &self.signatures {
            let slot = self
                .committee
                .iter()
                .position(|c| c == &s.validator_id)
                .ok_or_else(|| format!("signature from non-member {}", s.validator_id))?;
            if !seen.insert(slot) {
                return Err(format!("duplicate signature from {}", s.validator_id));
            }
            let pk = self
                .committee_public_keys
                .get(slot)
                .ok_or("missing committee public key")?;
            if !verify_falcon_raw(pk, &msg, &s.signature) {
                return Err(format!("invalid signature from {}", s.validator_id));
            }
        }
        if seen.len() < CHECKPOINT_THRESHOLD {
            return Err(format!(
                "insufficient checkpoint signatures: {} < {}",
                seen.len(),
                CHECKPOINT_THRESHOLD
            ));
        }
        Ok(seen.len())
    }

    /// JSON served to the relayer.
    pub fn to_json(&self) -> serde_json::Value {
        let cp = &self.checkpoint;
        let parent = {
            let mut p = [0u8; 32];
            p[24..].copy_from_slice(&cp.epoch.to_be_bytes());
            hex::encode(p)
        };
        serde_json::json!({
            "schema": "falcon.checkpoint.v1",
            "epoch": cp.epoch,
            "height": cp.height,
            "mmr_size": cp.mmr_size,
            "ledger_hash": hex32(&cp.ledger_hash),
            "header_mmr_root": hex32(&cp.header_mmr_root),
            "next_committee_root": hex32(&cp.next_checkpoint_committee_root),
            "digest": hex32(&self.digest),
            "network_id": self.network_id,
            "statement": {
                "height": cp.height,
                "parent": format!("0x{parent}"),
                "hash": hex32(&self.digest),
                "network": self.network_id,
            },
            "committee": self.committee,
            "committee_root": hex32(&self.committee_root),
            "committee_public_keys": self.committee.iter().zip(self.committee_public_keys.iter())
                .map(|(id, pk)| serde_json::json!({"id": id, "pk_hex": pk.trim_start_matches("0x")}))
                .collect::<Vec<_>>(),
            "next_committee": self.next_committee,
            "opens": {
                "inner_hash": hex32(&self.inner_hash),
                "next_committee_root": hex32(&self.seal_next_committee_root),
                "claim_root": hex32(&self.claim_root),
                "header_mmr_root": hex32(&cp.header_mmr_root),
            },
            "signatures": self.signatures,
            "signature_count": self.distinct_signers(),
            "threshold": CHECKPOINT_THRESHOLD,
            "threshold_met": self.threshold_met(),
        })
    }
}

/// Committee drawn at an epoch boundary (signs the following epoch).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BoundaryRecord {
    pub height: u64,
    pub ledger_hash: String,
    /// draw index: 0 at genesis, h / epoch_len at boundary h.
    pub draw_epoch: u64,
    pub committee: Vec<String>,
    pub committee_root: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CheckpointState {
    #[serde(default)]
    pub epoch_len: u64,
    #[serde(default)]
    pub boundaries: BTreeMap<u64, BoundaryRecord>,
    #[serde(default)]
    pub checkpoints: BTreeMap<u64, CheckpointRecord>,
}

/// Runtime-only v5 state on the node (not consensus).
#[derive(Debug, Default)]
pub struct V5Runtime {
    /// Data dir for sidecar files (journal, MMR peaks, checkpoint state).
    pub dir: Option<PathBuf>,
    /// Snapshot path used to find sidecars before `dir` is set.
    pub snap_loaded: Option<HeaderMmrSnap>,
    pub journal_next: u64,
    pub state: CheckpointState,
    pub state_loaded: bool,
    pub outbox: Vec<WireMsg>,
    pub mmr_source: String,
    /// Set when the MMR could not be restored/rebuilt to tip+1 leaves.
    pub mmr_incomplete: bool,
    pub backfill_cursor: u64,
    pub backfill_last_ms: u64,
}

fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)
}

impl Node {
    // ------------------------------------------------------------------
    // header MMR persistence
    // ------------------------------------------------------------------

    pub fn header_mmr_snapshot(&self) -> Option<HeaderMmrSnap> {
        let m = &self.header_mmr;
        if m.leaves != self.tip_height + 1 {
            return None;
        }
        Some(HeaderMmrSnap {
            leaves: m.leaves,
            peaks: m.peaks.clone(),
            peak_hashes: m.peak_hashes.iter().map(hex::encode).collect(),
        })
    }

    fn mmr_from_snap(s: &HeaderMmrSnap, tip: u64) -> Option<Mmr<MemStore>> {
        if s.leaves != tip + 1 || s.peaks.len() != s.peak_hashes.len() {
            return None;
        }
        if s.peaks.len() != s.leaves.count_ones() as usize {
            return None;
        }
        let mut peak_hashes = Vec::with_capacity(s.peak_hashes.len());
        for h in &s.peak_hashes {
            peak_hashes.push(parse32(h).ok()?);
        }
        Some(Mmr {
            store: MemStore::default(),
            leaves: s.leaves,
            peaks: s.peaks.clone(),
            peak_hashes,
        })
    }

    /// Called by `load_snapshot`. Only restores peaks saved at the snapshot tip.
    pub fn restore_header_mmr_from_snapshot(&mut self, s: Option<&HeaderMmrSnap>) {
        self.header_mmr = Mmr::new(MemStore::default());
        self.v5.mmr_source = "empty".into();
        if self.tip_height == 0 && self.tip_hash == genesis_hash_hex() {
            if let Ok(g) = parse32(&genesis_hash_hex()) {
                self.header_mmr.append(0, &g);
                self.v5.mmr_source = "genesis".into();
            }
            return;
        }
        if let Some(s) = s {
            if let Some(m) = Self::mmr_from_snap(s, self.tip_height) {
                self.header_mmr = m;
                self.v5.mmr_source = "snapshot".into();
            }
        }
    }

    fn v5_sidecar(&self, name: &str) -> Option<PathBuf> {
        self.v5.dir.as_ref().map(|d| d.join(name))
    }

    /// Ledger hash at a committed height from local sources.
    fn local_ledger_hash(&self, h: u64) -> Option<String> {
        if h == 0 {
            return Some(genesis_hash_hex());
        }
        if h == self.tip_height {
            return Some(self.tip_hash.clone());
        }
        if let Some((_, hash)) = self.seen_at_height.get(&h) {
            if !hash.is_empty() {
                return Some(hash.clone());
            }
        }
        if let Some(l) = self.chain.iter().find(|l| l.height == h) {
            return Some(l.ledger_hash.clone());
        }
        if let Some(store) = &self.body_store {
            if let Some(hash) = store.hash_at_height(h) {
                return Some(hash);
            }
        }
        None
    }

    fn journal_hashes(&self) -> BTreeMap<u64, String> {
        let mut out = BTreeMap::new();
        let Some(p) = self.v5_sidecar("header_hashes.journal") else {
            return out;
        };
        let Ok(txt) = std::fs::read_to_string(p) else {
            return out;
        };
        for line in txt.lines() {
            let mut it = line.split_whitespace();
            if let (Some(h), Some(x)) = (it.next(), it.next()) {
                if let Ok(h) = h.parse::<u64>() {
                    out.insert(h, x.to_string());
                }
            }
        }
        out
    }

    /// Rebuild the MMR over leaves 0..tip from local history. Returns false if
    /// any height is unavailable locally.
    fn rebuild_header_mmr_local(&mut self) -> bool {
        let tip = self.tip_height;
        let journal = self.journal_hashes();
        let mut entries: Vec<(u64, String)> = Vec::with_capacity(tip as usize + 1);
        for h in 0..=tip {
            let hash = if h == 0 {
                Some(genesis_hash_hex())
            } else {
                journal.get(&h).cloned().or_else(|| self.local_ledger_hash(h))
            };
            let Some(hash) = hash else {
                return false;
            };
            if parse32(&hash).is_err() {
                return false;
            }
            entries.push((h, hash));
        }
        // Continuity: the last hash must be the tip.
        if entries.last().map(|e| e.1.trim_start_matches("0x").to_ascii_lowercase())
            != Some(self.tip_hash.trim_start_matches("0x").to_ascii_lowercase())
        {
            return false;
        }
        match crate::checkpoint::backfill_mmr_from_hashes(&entries) {
            Ok(m) => {
                self.header_mmr = m;
                true
            }
            Err(_) => false,
        }
    }

    /// Startup: make sure the header MMR covers leaves 0..tip. Order:
    /// snapshot peaks → `header_mmr_peaks.json` sidecar → local rebuild
    /// (journal / RAM chain / archive body index) → peer backfill (later).
    pub fn ensure_header_mmr(&mut self, sidecar_dirs: &[PathBuf]) {
        if self.v5.dir.is_none() {
            if let Some(d) = sidecar_dirs.first() {
                self.v5.dir = Some(d.clone());
            }
        }
        let want = self.tip_height + 1;
        if self.header_mmr.leaves != want {
            'restore: {
                for d in sidecar_dirs {
                    let p = d.join("header_mmr_peaks.json");
                    if let Ok(b) = std::fs::read(&p) {
                        if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&b) {
                            let tip = v.get("tip_height").and_then(|x| x.as_u64());
                            let tip_hash = v.get("tip_hash").and_then(|x| x.as_str()).unwrap_or("");
                            if tip == Some(self.tip_height) && tip_hash == self.tip_hash {
                                if let Ok(s) = serde_json::from_value::<HeaderMmrSnap>(v) {
                                    if let Some(m) = Self::mmr_from_snap(&s, self.tip_height) {
                                        self.header_mmr = m;
                                        self.v5.mmr_source = "sidecar".into();
                                        break 'restore;
                                    }
                                }
                            }
                        }
                    }
                }
                if self.rebuild_header_mmr_local() {
                    self.v5.mmr_source = "rebuilt-local".into();
                }
            }
        }
        self.v5.mmr_incomplete = self.header_mmr.leaves != want;
        if self.v5.mmr_incomplete {
            self.v5.backfill_cursor = self.header_mmr.leaves;
            tracing::warn!(
                "header MMR incomplete after load: leaves={} want={} (peer backfill will run before v5 sealing)",
                self.header_mmr.leaves,
                want
            );
        } else {
            tracing::info!(
                "header MMR ready: leaves={} root={} source={}",
                self.header_mmr.leaves,
                hex::encode(self.header_mmr.root()),
                self.v5.mmr_source
            );
        }
        self.rewrite_journal_if_complete();
        self.write_mmr_sidecar();
        self.load_checkpoint_state();
        self.checkpoint_bootstrap_boundaries();
    }

    fn rewrite_journal_if_complete(&mut self) {
        if self.header_mmr.leaves != self.tip_height + 1 {
            return;
        }
        let Some(p) = self.v5_sidecar("header_hashes.journal") else {
            return;
        };
        let existing = self.journal_hashes();
        let complete = (1..=self.tip_height).all(|h| existing.contains_key(&h));
        if complete && self.tip_height > 0 || (complete && existing.is_empty() && self.tip_height == 0) {
            self.v5.journal_next = self.tip_height + 1;
            return;
        }
        // Rebuild the journal from local sources (only if complete).
        let mut out = String::new();
        for h in 1..=self.tip_height {
            let hash = existing.get(&h).cloned().or_else(|| self.local_ledger_hash(h));
            let Some(hash) = hash else {
                self.v5.journal_next = 0;
                return;
            };
            out.push_str(&format!("{h} {hash}\n"));
        }
        if write_atomic(&p, out.as_bytes()).is_ok() {
            self.v5.journal_next = self.tip_height + 1;
        }
    }

    fn write_mmr_sidecar(&self) {
        let Some(p) = self.v5_sidecar("header_mmr_peaks.json") else {
            return;
        };
        let Some(s) = self.header_mmr_snapshot() else {
            return;
        };
        let v = serde_json::json!({
            "tip_height": self.tip_height,
            "tip_hash": self.tip_hash,
            "leaves": s.leaves,
            "peaks": s.peaks,
            "peak_hashes": s.peak_hashes,
        });
        let _ = write_atomic(&p, v.to_string().as_bytes());
    }

    /// Called right after a ledger is appended to the MMR.
    pub fn v5_after_commit(&mut self, ledger: &Ledger) {
        if self.v5.mmr_incomplete && self.header_mmr.leaves == ledger.height {
            // Still missing history: do not append out of sequence.
        }
        if let Some(p) = self.v5_sidecar("header_hashes.journal") {
            if self.v5.journal_next == ledger.height {
                use std::io::Write;
                if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&p) {
                    let _ = write!(f, "{} {}\n", ledger.height, ledger.ledger_hash);
                    self.v5.journal_next = ledger.height + 1;
                }
            }
        }
        if self.header_mmr.leaves == self.tip_height + 1 {
            self.v5.mmr_incomplete = false;
        }
        self.checkpoint_on_commit(ledger);
    }

    /// Peer backfill of header hashes for heights `leaves..tip` when local
    /// history was incomplete. Fed from directed `LedgersBatch` replies.
    pub fn header_mmr_backfill_request(&mut self, now_ms: u64) -> Option<WireMsg> {
        if !self.v5.mmr_incomplete {
            return None;
        }
        if self.header_mmr.leaves >= self.tip_height + 1 {
            self.v5.mmr_incomplete = false;
            return None;
        }
        if now_ms.saturating_sub(self.v5.backfill_last_ms) < 2_000 {
            return None;
        }
        self.v5.backfill_last_ms = now_ms;
        Some(WireMsg::NeedLedgers {
            from_height: self.header_mmr.leaves.max(1),
            max_count: 64,
        })
    }

    pub fn header_mmr_backfill_feed(&mut self, ledgers: &[Ledger]) {
        if !self.v5.mmr_incomplete {
            return;
        }
        let mut by_h: BTreeMap<u64, &Ledger> = BTreeMap::new();
        for l in ledgers {
            by_h.insert(l.height, l);
        }
        if self.header_mmr.leaves == 0 {
            if let Ok(g) = parse32(&genesis_hash_hex()) {
                self.header_mmr.append(0, &g);
            }
        }
        let journal = self.v5_sidecar("header_hashes.journal");
        let mut appended = Vec::new();
        loop {
            let next = self.header_mmr.leaves;
            if next > self.tip_height {
                break;
            }
            let Some(l) = by_h.get(&next) else {
                break;
            };
            // Link check against the following known hash when available.
            if next < self.tip_height {
                if let Some(n) = by_h.get(&(next + 1)) {
                    if n.parent_hash != l.ledger_hash {
                        break;
                    }
                }
            } else if l.ledger_hash != self.tip_hash {
                break;
            }
            let Ok(h32) = parse32(&l.ledger_hash) else {
                break;
            };
            self.header_mmr.append(next, &h32);
            appended.push((next, l.ledger_hash.clone()));
        }
        if let (Some(p), false) = (journal, appended.is_empty()) {
            use std::io::Write;
            if self.v5.journal_next == 0 || appended[0].0 == self.v5.journal_next || self.v5.journal_next == appended[0].0 {
                if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&p) {
                    for (h, x) in &appended {
                        let _ = write!(f, "{h} {x}\n");
                    }
                    self.v5.journal_next = appended.last().unwrap().0 + 1;
                }
            }
        }
        if self.header_mmr.leaves == self.tip_height + 1 {
            self.v5.mmr_incomplete = false;
            self.v5.mmr_source = "peer-backfill".into();
            tracing::info!(
                "header MMR backfill complete: leaves={} root={}",
                self.header_mmr.leaves,
                hex::encode(self.header_mmr.root())
            );
            self.write_mmr_sidecar();
            self.checkpoint_bootstrap_boundaries();
        }
    }

    pub fn reset_header_mmr_to_genesis(&mut self) {
        self.header_mmr = Mmr::new(MemStore::default());
        if let Ok(g) = parse32(&genesis_hash_hex()) {
            self.header_mmr.append(0, &g);
        }
        self.v5.mmr_incomplete = false;
        self.v5.journal_next = 1;
        if let Some(p) = self.v5_sidecar("header_hashes.journal") {
            let _ = write_atomic(&p, b"");
        }
    }

    // ------------------------------------------------------------------
    // checkpoints
    // ------------------------------------------------------------------

    pub fn checkpoint_epoch_len(&self) -> u64 {
        if self.checkpoint_epoch_len == 0 {
            DEFAULT_CHECKPOINT_EPOCH_LEN
        } else {
            self.checkpoint_epoch_len
        }
    }

    pub fn checkpoints_active(&self) -> bool {
        self.header_mmr_from_height > 0
    }

    fn load_checkpoint_state(&mut self) {
        if self.v5.state_loaded {
            return;
        }
        self.v5.state_loaded = true;
        let Some(p) = self.v5_sidecar("checkpoints.json") else {
            return;
        };
        if let Ok(b) = std::fs::read(&p) {
            if let Ok(s) = serde_json::from_slice::<CheckpointState>(&b) {
                if s.epoch_len == 0 || s.epoch_len == self.checkpoint_epoch_len() {
                    self.v5.state = s;
                }
            }
        }
    }

    fn save_checkpoint_state(&self) {
        let Some(p) = self.v5_sidecar("checkpoints.json") else {
            return;
        };
        if let Ok(b) = serde_json::to_vec(&self.v5.state) {
            let _ = write_atomic(&p, &b);
        }
    }

    fn validator_public(&self, id: &str, vals: &BTreeMap<String, ValidatorInfo>) -> String {
        vals.get(id)
            .map(|v| v.public_key.clone())
            .filter(|p| !p.is_empty())
            .or_else(|| self.keys.public_hex(id))
            .unwrap_or_default()
    }

    fn draw_boundary(&self, draw_epoch: u64, height: u64, ledger_hash: &str) -> Option<BoundaryRecord> {
        let committee = draw_checkpoint_committee(
            self.cfg.network_id,
            draw_epoch,
            ledger_hash.trim_start_matches("0x"),
            &self.validators,
        );
        if committee.len() != CHECKPOINT_COMMITTEE_SIZE {
            return None;
        }
        let root = committee_root_for_ids(&committee, &self.keys).ok()?;
        Some(BoundaryRecord {
            height,
            ledger_hash: ledger_hash.to_string(),
            draw_epoch,
            committee,
            committee_root: root,
        })
    }

    /// Record the genesis (epoch 0) draw if missing and we are at/near genesis,
    /// or if the validator set is whatever it is now (best effort only when the
    /// chain is still before the first boundary).
    fn checkpoint_bootstrap_boundaries(&mut self) {
        if !self.checkpoints_active() {
            return;
        }
        if !self.v5.state.boundaries.contains_key(&0) && self.tip_height < self.checkpoint_epoch_len() {
            if let Some(b) = self.draw_boundary(0, 0, &genesis_hash_hex()) {
                self.v5.state.boundaries.insert(0, b);
                self.v5.state.epoch_len = self.checkpoint_epoch_len();
                self.save_checkpoint_state();
            }
        }
    }

    fn checkpoint_on_commit(&mut self, ledger: &Ledger) {
        if !self.checkpoints_active() {
            return;
        }
        let el = self.checkpoint_epoch_len();
        if el == 0 || ledger.height == 0 || ledger.height % el != 0 {
            return;
        }
        let k = ledger.height / el; // draw index at this boundary
        let mut changed = false;
        // Signing committee for epoch k was drawn at boundary k-1.
        let mut signer = self.v5.state.boundaries.get(&(k - 1)).cloned();
        if signer.is_none() {
            // Boundary k-1 happened before this node started recording (upgrade).
            // Redraw it from that boundary's ledger hash and the current
            // validator set (exact while the bonded set has not changed since).
            let prev_h = (k - 1) * el;
            if let Some(prev_hash) = self.local_ledger_hash(prev_h) {
                if let Some(b) = self.draw_boundary(k - 1, prev_h, &prev_hash) {
                    tracing::warn!(
                        "checkpoint epoch={k}: boundary {} committee redrawn from current validators",
                        prev_h
                    );
                    self.v5.state.boundaries.insert(k - 1, b.clone());
                    signer = Some(b);
                }
            }
        }
        let next = self.draw_boundary(k, ledger.height, &ledger.ledger_hash);
        if let Some(n) = next.clone() {
            self.v5.state.boundaries.insert(k, n);
            changed = true;
        }
        let v5_here = self.header_mmr_at(ledger.height) && !ledger.header_mmr_root.is_empty();
        if v5_here && !self.v5.state.checkpoints.contains_key(&k) {
            if let (Some(signer), Some(next)) = (signer, next) {
                let cp = DailyCheckpoint {
                    epoch: k,
                    height: ledger.height,
                    mmr_size: ledger.height,
                    ledger_hash: hex32(&ledger.ledger_hash),
                    header_mmr_root: hex32(&ledger.header_mmr_root),
                    next_checkpoint_committee_root: hex32(&next.committee_root),
                };
                if let Ok(digest) = cp.digest_hex() {
                    let pks = signer
                        .committee
                        .iter()
                        .map(|id| self.validator_public(id, &self.validators))
                        .collect();
                    let mut rec = CheckpointRecord {
                        checkpoint: cp,
                        network_id: self.cfg.network_id,
                        digest: hex32(&digest),
                        committee: signer.committee.clone(),
                        committee_root: signer.committee_root.clone(),
                        committee_public_keys: pks,
                        next_committee: next.committee.clone(),
                        inner_hash: ledger.inner_hash.clone(),
                        seal_next_committee_root: ledger.next_committee_root.clone(),
                        claim_root: ledger.claim_root.clone(),
                        signatures: Vec::new(),
                    };
                    self.checkpoint_sign_own(&mut rec);
                    tracing::info!(
                        "checkpoint epoch={} h={} committee={:?} sigs={}",
                        k,
                        ledger.height,
                        rec.committee,
                        rec.signatures.len()
                    );
                    self.v5.state.checkpoints.insert(k, rec);
                    changed = true;
                }
            } else {
                tracing::warn!(
                    "checkpoint epoch={k} skipped: previous boundary committee not recorded"
                );
            }
        }
        // prune
        while self.v5.state.checkpoints.len() > KEEP_CHECKPOINTS {
            let Some(first) = self.v5.state.checkpoints.keys().next().copied() else { break };
            self.v5.state.checkpoints.remove(&first);
        }
        while self.v5.state.boundaries.len() > KEEP_BOUNDARIES {
            let Some(first) = self.v5.state.boundaries.keys().next().copied() else { break };
            self.v5.state.boundaries.remove(&first);
        }
        if changed {
            self.v5.state.epoch_len = el;
            self.save_checkpoint_state();
        }
    }

    fn checkpoint_sign_own(&mut self, rec: &mut CheckpointRecord) {
        let me = self.id.clone();
        let Some(slot) = rec.committee.iter().position(|c| c == &me) else {
            return;
        };
        let Some(msg) = rec.statement() else {
            return;
        };
        let Ok(sig) = self.keys.sign_raw(&me, &msg) else {
            return;
        };
        if rec.signatures.iter().any(|s| s.validator_id == me) {
            return;
        }
        rec.signatures.push(CheckpointStmtSig {
            validator_id: me.clone(),
            slot,
            signature: sig.clone(),
        });
        self.v5.outbox.push(WireMsg::CheckpointSig {
            epoch: rec.checkpoint.epoch,
            digest: rec.digest.clone(),
            validator_id: me,
            signature: sig,
        });
    }

    /// Accept a gossiped checkpoint signature.
    pub fn ingest_checkpoint_sig(
        &mut self,
        epoch: u64,
        digest: &str,
        validator_id: &str,
        signature: &str,
    ) -> bool {
        let Some(rec) = self.v5.state.checkpoints.get_mut(&epoch) else {
            return false;
        };
        if hex32(&rec.digest) != hex32(digest) {
            return false;
        }
        if rec.signatures.iter().any(|s| s.validator_id == validator_id) {
            return false;
        }
        let Some(slot) = rec.committee.iter().position(|c| c == validator_id) else {
            return false;
        };
        let Some(msg) = rec.statement() else {
            return false;
        };
        let Some(pk) = rec.committee_public_keys.get(slot) else {
            return false;
        };
        if !verify_falcon_raw(pk, &msg, signature) {
            return false;
        }
        rec.signatures.push(CheckpointStmtSig {
            validator_id: validator_id.to_string(),
            slot,
            signature: signature.to_string(),
        });
        let full = rec.signatures.len() >= CHECKPOINT_COMMITTEE_SIZE;
        let _ = full;
        self.save_checkpoint_state();
        true
    }

    /// Re-announce this node's own checkpoint signatures (latest few epochs)
    /// so peers that restarted collect them again.
    pub fn checkpoint_reannounce(&mut self) -> Vec<WireMsg> {
        let me = self.id.clone();
        let mut out = Vec::new();
        for (e, rec) in self.v5.state.checkpoints.iter().rev().take(3) {
            if let Some(s) = rec.signatures.iter().find(|s| s.validator_id == me) {
                out.push(WireMsg::CheckpointSig {
                    epoch: *e,
                    digest: rec.digest.clone(),
                    validator_id: me.clone(),
                    signature: s.signature.clone(),
                });
            }
        }
        out
    }

    pub fn take_checkpoint_outbox(&mut self) -> Vec<WireMsg> {
        std::mem::take(&mut self.v5.outbox)
    }

    /// Read-only checkpoint view for RPC / HTTP.
    pub fn checkpoint_query(&self, epoch: Option<u64>) -> serde_json::Value {
        let rec = match epoch {
            Some(e) => self.v5.state.checkpoints.get(&e),
            None => self.v5.state.checkpoints.values().next_back(),
        };
        let latest = self.v5.state.checkpoints.keys().next_back().copied();
        match rec {
            Some(r) => {
                let mut v = r.to_json();
                if let Some(o) = v.as_object_mut() {
                    o.insert("latest_epoch".into(), serde_json::json!(latest));
                    o.insert("found".into(), serde_json::json!(true));
                }
                v
            }
            None => serde_json::json!({
                "schema": "falcon.checkpoint.v1",
                "found": false,
                "epoch": epoch,
                "latest_epoch": latest,
                "active": self.checkpoints_active(),
                "header_mmr_from_height": self.header_mmr_from_height,
                "checkpoint_epoch_len": self.checkpoint_epoch_len(),
                "tip_height": self.tip_height,
            }),
        }
    }

    pub fn checkpoint_record(&self, epoch: u64) -> Option<&CheckpointRecord> {
        self.v5.state.checkpoints.get(&epoch)
    }

    pub fn v5_status_json(&self) -> serde_json::Value {
        serde_json::json!({
            "header_mmr_from_height": self.header_mmr_from_height,
            "checkpoint_epoch_len": self.checkpoint_epoch_len(),
            "header_mmr_leaves": self.header_mmr.leaves,
            "header_mmr_root": hex::encode(self.header_mmr.root()),
            "header_mmr_source": self.v5.mmr_source,
            "header_mmr_incomplete": self.v5.mmr_incomplete,
            "latest_checkpoint_epoch": self.v5.state.checkpoints.keys().next_back().copied(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::CryptoScheme;
    use crate::{ChainConfig, Network};

    fn cfg(scheme: CryptoScheme) -> ChainConfig {
        ChainConfig {
            network_id: 9101,
            scheme,
            pack_budget_ms: 0,
            max_txs_per_ledger: 8,
            ..Default::default()
        }
    }

    fn boot(scheme: CryptoScheme, n: usize) -> Network {
        let ids: Vec<String> = (1..=n).map(|i| format!("v{i}")).collect();
        let refs: Vec<&str> = ids.iter().map(|s| s.as_str()).collect();
        let users = vec![("alice".to_string(), 1_000_000u64), ("bob".to_string(), 1_000_000u64)];
        Network::bootstrap(&refs, 1_000, &users, cfg(scheme))
    }

    fn step(net: &mut Network, h: u64) {
        let _ = net.payment(
            if h % 2 == 0 { "alice" } else { "bob" },
            if h % 2 == 0 { "bob" } else { "alice" },
            1,
            1,
        );
        net.tick_all(100);
        net.seal_next_height().expect("seal");
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("fdpl-fm37-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("lc")).unwrap();
        d
    }

    #[test]
    fn header_mmr_from_height_defaults_to_zero_and_loads_from_bridge_json() {
        let d = tmp("cfg");
        let mut net = boot(CryptoScheme::HmacDev, 6);
        let n = net.nodes.get_mut("v1").unwrap();
        n.keys_dir = Some(d.clone());
        n.apply_qc_bridge_cfg();
        assert_eq!(n.header_mmr_from_height, 0, "missing bridge.json = unarmed");
        std::fs::write(d.join("lc/bridge.json"), r#"{"network_id":9101,"qc_header_version":4,"qc_start_height":1}"#).unwrap();
        n.apply_qc_bridge_cfg();
        assert_eq!(n.header_mmr_from_height, 0, "absent field = unarmed");
        let st = n.bridge_cfg_status().unwrap();
        assert_eq!(st["drift"], false, "{st}");
        std::fs::write(
            d.join("lc/bridge.json"),
            r#"{"network_id":9101,"qc_header_version":4,"qc_start_height":1,"header_mmr_from_height":1538400,"checkpoint_epoch_len":1200}"#,
        )
        .unwrap();
        let st = n.bridge_cfg_status().unwrap();
        assert_eq!(st["drift"], true, "file changed since start: {st}");
        n.apply_qc_bridge_cfg();
        assert_eq!(n.header_mmr_from_height, 1_538_400);
        assert_eq!(n.checkpoint_epoch_len(), 1200);
        let st = n.bridge_cfg_status().unwrap();
        assert_eq!(st["drift"], false, "{st}");
        assert_eq!(st["loaded_header_mmr_from_height"], 1_538_400);
        // drift when the file's v5 height changes after load
        std::fs::write(
            d.join("lc/bridge.json"),
            r#"{"network_id":9101,"qc_header_version":4,"qc_start_height":1,"header_mmr_from_height":1539600}"#,
        )
        .unwrap();
        let st = n.bridge_cfg_status().unwrap();
        assert_eq!(st["drift"], true);
        let reasons: Vec<String> = st["drift_reasons"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect();
        assert!(reasons.iter().any(|r| r == "file_header_mmr_from_height_differs_from_loaded"), "{reasons:?}");
    }

    #[test]
    fn v4_to_v5_transition_at_configured_height() {
        let d = tmp("trans");
        std::fs::write(
            d.join("lc/bridge.json"),
            r#"{"network_id":9101,"qc_header_version":4,"qc_start_height":1,"header_mmr_from_height":5}"#,
        )
        .unwrap();
        let mut net = boot(CryptoScheme::HmacDev, 6);
        for n in net.nodes.values_mut() {
            n.keys_dir = Some(d.clone());
            n.apply_qc_bridge_cfg();
            assert_eq!(n.header_mmr_from_height, 5);
        }
        for h in 0..7 {
            step(&mut net, h);
        }
        let n0 = net.nodes.values().next().unwrap();
        for l in &n0.chain {
            if l.height < 5 {
                assert!(l.header_mmr_root.is_empty(), "h={} pre-v5", l.height);
            } else {
                assert!(!l.header_mmr_root.is_empty(), "h={} v5", l.height);
                assert!(l.verify_packer(&n0.keys));
            }
        }
    }

    #[test]
    fn snapshot_restart_keeps_header_mmr_root_and_v5_seal() {
        let d = tmp("snap");
        let mut net = boot(CryptoScheme::HmacDev, 6);
        for n in net.nodes.values_mut() {
            n.qc_header_version = 4;
            n.qc_start_height = 1;
            n.header_mmr_from_height = 3;
        }
        for h in 0..9 {
            step(&mut net, h);
        }
        let src = net.nodes.get("v1").unwrap();
        assert_eq!(src.tip_height, 9);
        let snap_path = d.join("v1.snapshot.json");
        src.save_snapshot(&snap_path).unwrap();
        let keys = src.keys.clone();
        let mut loaded = Node::load_snapshot(&snap_path, keys).unwrap();
        assert_eq!(loaded.header_mmr.leaves, 10, "peaks restored from snapshot");
        assert_eq!(loaded.header_mmr.root(), src.header_mmr.root());
        loaded.qc_header_version = 4;
        loaded.qc_start_height = 1;
        loaded.header_mmr_from_height = 3;

        // Old-format snapshot (no header_mmr field) rebuilds from the RAM chain
        // when the chain still reaches genesis.
        let raw = std::fs::read(&snap_path).unwrap();
        let mut v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        assert!(v.get("header_mmr").is_some());
        v.as_object_mut().unwrap().remove("header_mmr");
        let old_path = d.join("old.snapshot.json");
        std::fs::write(&old_path, serde_json::to_vec(&v).unwrap()).unwrap();
        let mut old = Node::load_snapshot(&old_path, src.keys.clone()).unwrap();
        assert_eq!(old.header_mmr.leaves, 0, "legacy snapshot loads empty");
        old.ensure_header_mmr(&[d.clone()]);
        assert_eq!(old.header_mmr.leaves, 10);
        assert_eq!(old.header_mmr.root(), src.header_mmr.root(), "rebuilt root");

    }

    #[test]
    fn restarted_node_matches_continuous_v5_seal() {
        let d = tmp("cont");
        let mut net = boot(CryptoScheme::HmacDev, 6);
        for n in net.nodes.values_mut() {
            n.qc_header_version = 4;
            n.qc_start_height = 1;
            n.header_mmr_from_height = 3;
            n.v5.dir = Some(d.join(&n.id));
            std::fs::create_dir_all(d.join(&n.id)).unwrap();
        }
        for h in 0..8 {
            step(&mut net, h);
        }
        // snapshot every node, reload, and swap in
        let ids: Vec<String> = net.nodes.keys().cloned().collect();
        for id in &ids {
            let p = d.join(format!("{id}.snap.json"));
            let n = net.nodes.get(id).unwrap();
            n.save_snapshot(&p).unwrap();
            let mut l = Node::load_snapshot(&p, n.keys.clone()).unwrap();
            l.qc_header_version = 4;
            l.qc_start_height = 1;
            l.header_mmr_from_height = 3;
            l.ensure_header_mmr(&[d.join(id)]);
            l.started_ms = 0; // test harness has no peer tip ads
            assert_eq!(l.header_mmr.root(), n.header_mmr.root());
            net.nodes.insert(id.clone(), l);
        }
        step(&mut net, 8);
        let n0 = net.nodes.values().next().unwrap();
        let tip = n0.chain.last().unwrap();
        assert_eq!(tip.height, 9);
        assert!(!tip.header_mmr_root.is_empty());
        let mut hashes = vec![(0u64, genesis_hash_hex())];
        for l in n0.chain.iter().filter(|l| l.height < 9) {
            hashes.push((l.height, l.ledger_hash.clone()));
        }
        let bf = crate::checkpoint::backfill_mmr_from_hashes(&hashes).unwrap();
        assert_eq!(tip.header_mmr_root, hex::encode(bf.root()), "v5 seal after restart");
        for n in net.nodes.values() {
            assert_eq!(n.tip_hash, n0.tip_hash);
            assert_eq!(n.header_mmr.leaves, 10);
        }
    }

    #[test]
    fn legacy_snapshot_with_pruned_chain_backfills_from_peer_ledgers() {
        let d = tmp("peer");
        let mut net = boot(CryptoScheme::HmacDev, 6);
        for n in net.nodes.values_mut() {
            n.qc_header_version = 4;
            n.qc_start_height = 1;
            n.header_mmr_from_height = 3;
        }
        for h in 0..12 {
            step(&mut net, h);
        }
        let src = net.nodes.get("v1").unwrap();
        let full: Vec<Ledger> = src.chain.clone();
        let p = d.join("s.json");
        src.save_snapshot(&p).unwrap();
        let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        v.as_object_mut().unwrap().remove("header_mmr");
        // simulate a validator tail: keep only the last 3 ledgers
        let chain = v["chain"].as_array().unwrap().clone();
        v["chain"] = serde_json::Value::Array(chain[chain.len() - 3..].to_vec());
        std::fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
        let mut n = Node::load_snapshot(&p, src.keys.clone()).unwrap();
        n.seen_at_height.clear();
        n.ensure_header_mmr(&[d.clone()]);
        assert!(n.v5.mmr_incomplete, "no local history -> incomplete");
        let req = n.header_mmr_backfill_request(10_000).expect("backfill request");
        assert!(matches!(req, WireMsg::NeedLedgers { from_height: 1, .. }));
        eprintln!("before feed leaves={} tip={} chain_first={:?} incomplete={}", n.header_mmr.leaves, n.tip_height, n.chain.first().map(|l| l.height), n.v5.mmr_incomplete);
        n.header_mmr_backfill_feed(&full[..6]);
        eprintln!("after feed1 leaves={}", n.header_mmr.leaves);
        assert!(n.v5.mmr_incomplete);
        n.header_mmr_backfill_feed(&full[6..]);
        assert!(!n.v5.mmr_incomplete);
        assert_eq!(n.header_mmr.leaves, 13);
        assert_eq!(n.header_mmr.root(), src.header_mmr.root());
    }

    #[test]
    fn checkpoint_committee_collects_4_of_6_across_nodes() {
        let d = tmp("cp");
        let mut net = boot(CryptoScheme::Falcon512, 6);
        for n in net.nodes.values_mut() {
            n.qc_header_version = 4;
            n.qc_start_height = 1;
            n.header_mmr_from_height = 4;
            n.checkpoint_epoch_len = 4;
            let dir = d.join(&n.id);
            std::fs::create_dir_all(&dir).unwrap();
            n.v5.dir = Some(dir.clone());
            n.ensure_header_mmr(&[dir]);
        }
        for h in 0..8 {
            step(&mut net, h);
        }
        // exchange gossiped signatures
        let mut gossip = Vec::new();
        for n in net.nodes.values_mut() {
            gossip.extend(n.take_checkpoint_outbox());
        }
        assert!(!gossip.is_empty(), "committee members signed");
        for n in net.nodes.values_mut() {
            for m in &gossip {
                if let WireMsg::CheckpointSig { epoch, digest, validator_id, signature } = m {
                    n.ingest_checkpoint_sig(*epoch, digest, validator_id, signature);
                }
            }
        }
        let n0 = net.nodes.get("v1").unwrap();
        for e in [1u64, 2] {
            let rec = n0.checkpoint_record(e).unwrap_or_else(|| panic!("epoch {e}"));
            assert_eq!(rec.checkpoint.height, e * 4);
            assert_eq!(rec.signatures.len(), 6, "all six members signed epoch {e}");
            assert!(rec.threshold_met());
            rec.verify_signatures().expect("statement signatures verify");
            // committee root matches the fd-pl checkpoint helpers
            let signed = crate::checkpoint::sign_checkpoint(
                rec.checkpoint.clone(),
                &rec.committee,
                &rec.committee[0..4],
                &n0.keys,
            )
            .unwrap();
            crate::checkpoint::verify_checkpoint(&signed, &rec.committee_root, &n0.keys).unwrap();
            let j = n0.checkpoint_query(Some(e));
            assert_eq!(j["found"], true);
            assert_eq!(j["signature_count"], 6);
            assert_eq!(j["statement"]["network"], 9101);
        }
        // epoch 2 signing committee is the committee drawn at the epoch-1 boundary
        let e1 = n0.checkpoint_record(1).unwrap().clone();
        let e2 = n0.checkpoint_record(2).unwrap();
        assert_eq!(e1.next_committee, e2.committee);
        // bad signature rejected
        let before = e1.signatures.len();
        let n1 = net.nodes.get_mut("v2").unwrap();
        assert!(!n1.ingest_checkpoint_sig(1, &e1.digest, &e1.committee[0], "00"));
        assert_eq!(n1.checkpoint_record(1).unwrap().signatures.len(), before);
        let latest = net.nodes.get("v1").unwrap().checkpoint_query(None);
        assert_eq!(latest["epoch"], 2);
    }

    #[test]
    fn checkpoints_inactive_when_unarmed() {
        let mut net = boot(CryptoScheme::Falcon512, 6);
        for n in net.nodes.values_mut() {
            n.qc_header_version = 4;
            n.qc_start_height = 1;
            n.checkpoint_epoch_len = 2;
        }
        for h in 0..4 {
            step(&mut net, h);
        }
        for n in net.nodes.values() {
            assert!(n.v5.state.checkpoints.is_empty());
            assert!(n.v5.outbox.is_empty());
        }
    }
}
