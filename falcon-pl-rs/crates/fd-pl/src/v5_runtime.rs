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

/// Persisted v5 header opening + claim-tree slice lengths for a ledger that
/// committed one or more Base Sepolia `base-wd-v1|` leaves.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaseHeaderOpening {
    pub height: u64,
    pub ledger_hash: String,
    pub inner_hash: String,
    pub next_committee_root: String,
    pub claim_root: String,
    pub header_mmr_root: String,
    pub eth_leaf_count: usize,
    pub usdc_leaf_count: usize,
    #[serde(default)]
    pub base_eth_leaf_count: usize,
    #[serde(default)]
    pub base_usdc_leaf_count: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CheckpointState {
    #[serde(default)]
    pub epoch_len: u64,
    #[serde(default)]
    pub boundaries: BTreeMap<u64, BoundaryRecord>,
    #[serde(default)]
    pub checkpoints: BTreeMap<u64, CheckpointRecord>,
    #[serde(default)]
    pub base_openings: BTreeMap<u64, BaseHeaderOpening>,
    /// Daily checkpoints (every DAILY_CHECKPOINT_STRIDE = 20 epochs ≈ 24h)
    /// chained k-20 -> k so Ethereum Sepolia posts one STARK proof per day.
    #[serde(default)]
    pub daily_checkpoints: BTreeMap<u64, CheckpointRecord>,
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

    /// Leaf index in the header MMR for a committed height, or `None` if
    /// `header_mmr_base_height > 0` and `height` is before the anchor.
    pub fn header_mmr_leaf_index(&self, height: u64) -> Option<u64> {
        if self.header_mmr_base_height == 0 {
            Some(height)
        } else if height >= self.header_mmr_base_height {
            Some(height - self.header_mmr_base_height)
        } else {
            None
        }
    }

    /// Expected leaf count in `self.header_mmr` after committing `tip_height`,
    /// or `None` when `header_mmr_base_height > 0` and `tip_height` is before it.
    pub fn header_mmr_expected_leaves(&self, tip_height: u64) -> Option<u64> {
        self.header_mmr_leaf_index(tip_height).map(|idx| idx + 1)
    }

    pub fn header_mmr_snapshot(&self) -> Option<HeaderMmrSnap> {
        let want = self.header_mmr_expected_leaves(self.tip_height)?;
        let m = &self.header_mmr;
        if m.leaves != want {
            return None;
        }
        Some(HeaderMmrSnap {
            base_height: self.header_mmr_base_height,
            leaves: m.leaves,
            peaks: m.peaks.clone(),
            peak_hashes: m.peak_hashes.iter().map(hex::encode).collect(),
        })
    }

    fn mmr_from_snap(s: &HeaderMmrSnap, tip: u64, base: u64) -> Option<Mmr<MemStore>> {
        if s.base_height != base {
            return None;
        }
        let want = if base == 0 {
            tip + 1
        } else if tip >= base {
            tip - base + 1
        } else {
            return None;
        };
        if s.leaves != want || s.peaks.len() != s.peak_hashes.len() {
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
        self.v5.snap_loaded = s.cloned();
        if self.tip_height == 0 && self.tip_hash == genesis_hash_hex() {
            if let Ok(g) = parse32(&genesis_hash_hex()) {
                self.header_mmr.append(0, &g);
                self.v5.mmr_source = "genesis".into();
            }
            return;
        }
        if let Some(s) = s {
            if let Some(m) = Self::mmr_from_snap(s, self.tip_height, s.base_height) {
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
        let base = self.header_mmr_base_height;
        let tip = self.tip_height;
        if base > 0 && tip < base {
            return false;
        }
        let count = tip - base + 1;
        let journal = self.journal_hashes();
        let mut entries: Vec<(u64, String)> = Vec::with_capacity(count as usize);
        for h in base..=tip {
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
            entries.push((h - base, hash));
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

    /// Startup: make sure the header MMR covers leaves `base..=tip`. Order:
    /// snapshot peaks → `header_mmr_peaks.json` sidecar → local rebuild
    /// (journal / RAM chain / archive body index) → peer backfill (later).
    pub fn ensure_header_mmr(&mut self, sidecar_dirs: &[PathBuf]) {
        if self.v5.dir.is_none() {
            if let Some(d) = sidecar_dirs.first() {
                self.v5.dir = Some(d.clone());
            }
        }
        let base = self.header_mmr_base_height;
        if base > 0 && self.tip_height < base {
            // Pre-anchor compatibility mode: keep the 1-leaf genesis MMR so
            // pre-anchor v5 blocks match peers during rolling upgrades without
            // running futile height-1 peer backfill.
            if self.header_mmr.leaves != 1 {
                self.header_mmr = Mmr::new(MemStore::default());
                if let Ok(g) = parse32(&genesis_hash_hex()) {
                    self.header_mmr.append(0, &g);
                }
            }
            self.v5.mmr_incomplete = false;
            self.v5.mmr_source = "pre-anchor-genesis".into();
            tracing::info!(
                "header MMR waiting for anchor height {}: tip={} (pre-anchor genesis root={})",
                base,
                self.tip_height,
                hex::encode(self.header_mmr.root())
            );
            self.load_checkpoint_state();
            self.checkpoint_bootstrap_boundaries();
            return;
        }
        // Discard a snapshot restore if its base_height does not match the active config.
        if self.v5.mmr_source == "snapshot" {
            let snap_base = self.v5.snap_loaded.as_ref().map(|s| s.base_height).unwrap_or(0);
            if snap_base != base {
                self.header_mmr = Mmr::new(MemStore::default());
                self.v5.mmr_source = "empty".into();
            }
        }
        let want = self.header_mmr_expected_leaves(self.tip_height).unwrap_or(0);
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
                                    if let Some(m) = Self::mmr_from_snap(&s, self.tip_height, base) {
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
            self.v5.backfill_cursor = base + self.header_mmr.leaves;
            tracing::warn!(
                "header MMR incomplete after load: base={} leaves={} want={} (peer backfill will run)",
                base,
                self.header_mmr.leaves,
                want
            );
        } else {
            tracing::info!(
                "header MMR ready: base={} leaves={} root={} source={}",
                base,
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
        let Some(want) = self.header_mmr_expected_leaves(self.tip_height) else {
            return;
        };
        if self.header_mmr.leaves != want {
            return;
        }
        let Some(p) = self.v5_sidecar("header_hashes.journal") else {
            return;
        };
        let start = if self.header_mmr_base_height > 0 {
            self.header_mmr_base_height
        } else {
            1
        };
        let existing = self.journal_hashes();
        let complete = (start..=self.tip_height).all(|h| existing.contains_key(&h));
        if (complete && self.tip_height >= start)
            || (self.header_mmr_base_height == 0 && existing.is_empty() && self.tip_height == 0)
        {
            self.v5.journal_next = self.tip_height + 1;
            return;
        }
        // Rebuild the journal from local sources (only if complete).
        let mut out = String::new();
        for h in start..=self.tip_height {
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
            "base_height": s.base_height,
            "leaves": s.leaves,
            "peaks": s.peaks,
            "peak_hashes": s.peak_hashes,
        });
        let _ = write_atomic(&p, v.to_string().as_bytes());
    }

    /// Called right after a ledger is appended to the MMR.
    pub fn v5_after_commit(&mut self, ledger: &Ledger) {
        let base = self.header_mmr_base_height;
        if base > 0 && ledger.height == base {
            if let Some(p) = self.v5_sidecar("header_hashes.journal") {
                let line = format!("{} {}\n", ledger.height, ledger.ledger_hash);
                if write_atomic(&p, line.as_bytes()).is_ok() {
                    self.v5.journal_next = ledger.height + 1;
                }
            }
            self.write_mmr_sidecar();
        } else if let Some(p) = self.v5_sidecar("header_hashes.journal") {
            if self.v5.journal_next == ledger.height {
                use std::io::Write;
                if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&p) {
                    let _ = write!(f, "{} {}\n", ledger.height, ledger.ledger_hash);
                    self.v5.journal_next = ledger.height + 1;
                }
            }
        }
        if let Some(want) = self.header_mmr_expected_leaves(self.tip_height) {
            if self.header_mmr.leaves == want {
                self.v5.mmr_incomplete = false;
            }
        }
        if !ledger.header_mmr_root.is_empty()
            && (self.bridge.base_claims.values().any(|c| c.height == ledger.height)
                || self.bridge.eth_pq_claims.values().any(|c| c.height == ledger.height))
            && !self.v5.state.base_openings.contains_key(&ledger.height)
        {
            let eth_n = self
                .bridge
                .rails
                .get(crate::bridge::RAIL_ETH)
                .map(|r| r.claim_leaves.len())
                .unwrap_or(0);
            let usdc_n = self
                .bridge
                .rails
                .get(crate::bridge::RAIL_USDC)
                .map(|r| r.claim_leaves.len())
                .unwrap_or(0);
            let base_eth_n = self
                .bridge
                .rails
                .get(crate::bridge::RAIL_BASE_ETH)
                .map(|r| r.claim_leaves.len())
                .unwrap_or(0);
            let base_usdc_n = self
                .bridge
                .rails
                .get(crate::bridge::RAIL_BASE_USDC)
                .map(|r| r.claim_leaves.len())
                .unwrap_or(0);
            self.v5.state.base_openings.insert(
                ledger.height,
                BaseHeaderOpening {
                    height: ledger.height,
                    ledger_hash: ledger.ledger_hash.clone(),
                    inner_hash: ledger.inner_hash.clone(),
                    next_committee_root: ledger.next_committee_root.clone(),
                    claim_root: ledger.claim_root.clone(),
                    header_mmr_root: ledger.header_mmr_root.clone(),
                    eth_leaf_count: eth_n,
                    usdc_leaf_count: usdc_n,
                    base_eth_leaf_count: base_eth_n,
                    base_usdc_leaf_count: base_usdc_n,
                },
            );
            self.save_checkpoint_state();
        }
        self.checkpoint_on_commit(ledger);
    }

    /// Peer backfill of header hashes for heights `base + leaves..=tip` when local
    /// history was incomplete. Fed from directed `LedgersBatch` replies.
    pub fn header_mmr_backfill_request(&mut self, now_ms: u64) -> Option<WireMsg> {
        if !self.v5.mmr_incomplete {
            return None;
        }
        let Some(want) = self.header_mmr_expected_leaves(self.tip_height) else {
            self.v5.mmr_incomplete = false;
            return None;
        };
        if self.header_mmr.leaves >= want {
            self.v5.mmr_incomplete = false;
            return None;
        }
        if now_ms.saturating_sub(self.v5.backfill_last_ms) < 2_000 {
            return None;
        }
        self.v5.backfill_last_ms = now_ms;
        let from_height = if self.header_mmr_base_height > 0 {
            self.header_mmr_base_height + self.header_mmr.leaves
        } else {
            self.header_mmr.leaves.max(1)
        };
        Some(WireMsg::NeedLedgers {
            from_height,
            max_count: 64,
        })
    }

    pub fn header_mmr_backfill_feed(&mut self, ledgers: &[Ledger]) {
        if !self.v5.mmr_incomplete {
            return;
        }
        let Some(want) = self.header_mmr_expected_leaves(self.tip_height) else {
            self.v5.mmr_incomplete = false;
            return;
        };
        let base = self.header_mmr_base_height;
        let mut by_h: BTreeMap<u64, &Ledger> = BTreeMap::new();
        for l in ledgers {
            by_h.insert(l.height, l);
        }
        if base == 0 && self.header_mmr.leaves == 0 {
            if let Ok(g) = parse32(&genesis_hash_hex()) {
                self.header_mmr.append(0, &g);
            }
        }
        let journal = self.v5_sidecar("header_hashes.journal");
        let mut appended = Vec::new();
        loop {
            let leaf_idx = self.header_mmr.leaves;
            let next = base + leaf_idx;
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
            self.header_mmr.append(leaf_idx, &h32);
            appended.push((next, l.ledger_hash.clone()));
        }
        if let (Some(p), false) = (journal, appended.is_empty()) {
            use std::io::Write;
            if self.v5.journal_next == 0 || appended[0].0 == self.v5.journal_next {
                if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&p) {
                    for (h, x) in &appended {
                        let _ = write!(f, "{h} {x}\n");
                    }
                    self.v5.journal_next = appended.last().unwrap().0 + 1;
                }
            }
        }
        if self.header_mmr.leaves == want {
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

    /// True when v5 is armed, the tip is at/after the anchor, and the in-memory
    /// header MMR does not hold exactly the leaves for `base..=tip`.
    pub fn header_mmr_short(&self) -> bool {
        if self.header_mmr_from_height == 0 {
            return false;
        }
        match self.header_mmr_expected_leaves(self.tip_height) {
            Some(want) => self.header_mmr.leaves != want,
            None => false,
        }
    }

    /// Recompute `mmr_incomplete` from the leaf count so peer backfill runs
    /// (or stops) without waiting for a restart.
    pub fn refresh_header_mmr_incomplete(&mut self) {
        if self.header_mmr_from_height == 0 {
            return;
        }
        let short = self.header_mmr_short();
        if short && !self.v5.mmr_incomplete {
            let base = self.header_mmr_base_height;
            self.v5.backfill_cursor = if base > 0 {
                base + self.header_mmr.leaves
            } else {
                self.header_mmr.leaves.max(1)
            };
        }
        self.v5.mmr_incomplete = short;
    }

    /// Take the header MMR carried by a peer snapshot (`loaded`, as returned by
    /// `Node::load_snapshot`) when our own MMR is short for our tip.
    ///
    /// A snapshot-joining node adopts the peer state while running, and the
    /// adopted copy used to drop the snapshot's MMR peaks, leaving the joiner
    /// with an empty MMR and no journal back to `header_mmr_base_height`.
    /// The peaks are for the snapshot tip: if that is our tip (same hash) they
    /// are used as is; if the snapshot tip is older, the gap up to our tip is
    /// appended from local hashes when we hold all of them. Otherwise the MMR
    /// is left alone and peer backfill continues. Never rewinds state.
    /// Returns true when our MMR is complete for our tip afterwards.
    pub fn import_header_mmr_from_snapshot(&mut self, loaded: &Node) -> bool {
        self.import_header_mmr_peaks(
            loaded.v5.snap_loaded.as_ref(),
            loaded.tip_height,
            &loaded.tip_hash,
        )
    }

    /// As `import_header_mmr_from_snapshot`, from the snapshot's saved peaks.
    pub fn import_header_mmr_peaks(
        &mut self,
        snap: Option<&HeaderMmrSnap>,
        st: u64,
        snap_tip_hash: &str,
    ) -> bool {
        if !self.header_mmr_short() {
            return false;
        }
        let base = self.header_mmr_base_height;
        let Some(s) = snap else {
            return false;
        };
        if s.base_height != base {
            return false;
        }
        let Some(m) = Self::mmr_from_snap(s, st, base) else {
            return false;
        };
        if st > self.tip_height {
            return false;
        }
        if st == self.tip_height {
            if snap_tip_hash != self.tip_hash {
                return false;
            }
        } else if base > 0 && st < base {
            return false;
        } else {
            // Older snapshot: only use it if it sits on our chain.
            match self.local_ledger_hash(st) {
                Some(x) if x.eq_ignore_ascii_case(snap_tip_hash) => {}
                _ => return false,
            }
            // Never replace a longer partial MMR with a shorter prefix.
            if m.leaves <= self.header_mmr.leaves {
                return false;
            }
        }
        // Fill st+1..=tip from local history; stop at the first height we
        // do not hold locally and let peer backfill finish the short tail.
        let mut tail: Vec<(u64, [u8; 32])> = Vec::new();
        for h in (st + 1)..=self.tip_height {
            let Some(x) = self.local_ledger_hash(h) else {
                break;
            };
            let Ok(x32) = parse32(&x) else {
                return false;
            };
            if h == self.tip_height
                && x.trim_start_matches("0x").to_ascii_lowercase()
                    != self.tip_hash.trim_start_matches("0x").to_ascii_lowercase()
            {
                return false;
            }
            let Some(idx) = self.header_mmr_leaf_index(h) else {
                return false;
            };
            tail.push((idx, x32));
        }
        let mut mmr = m;
        for (idx, x32) in tail {
            if mmr.leaves != idx {
                return false;
            }
            mmr.append(idx, &x32);
        }
        let Some(want) = self.header_mmr_expected_leaves(self.tip_height) else {
            return false;
        };
        let complete = mmr.leaves == want;
        if !complete && mmr.leaves <= self.header_mmr.leaves {
            return false;
        }
        self.header_mmr = mmr;
        if !complete {
            self.v5.mmr_incomplete = true;
            self.v5.mmr_source = "peer-snapshot-prefix".into();
            tracing::info!(
                "header MMR prefix restored from peer snapshot tip {}: leaves={} want={} (peer backfill continues)",
                st, self.header_mmr.leaves, want
            );
            return false;
        }
        self.v5.mmr_incomplete = false;
        self.v5.mmr_source = "peer-snapshot".into();
        tracing::info!(
            "header MMR restored from peer snapshot: base={} leaves={} snap_tip={} root={}",
            base,
            self.header_mmr.leaves,
            st,
            hex::encode(self.header_mmr.root())
        );
        self.rewrite_journal_if_complete();
        self.write_mmr_sidecar();
        self.checkpoint_bootstrap_boundaries();
        true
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
                let base = self.header_mmr_base_height;
                let (cp_mmr_size, cp_mmr_root) = if base > 0 && ledger.height == base {
                    // Anchor boundary: the fresh 1-leaf MMR holds leaf 0 = (0, ledger.ledger_hash).
                    (1u64, hex32(&hex::encode(self.header_mmr.root())))
                } else if base > 0 && ledger.height > base {
                    (ledger.height - base, hex32(&ledger.header_mmr_root))
                } else {
                    (ledger.height, hex32(&ledger.header_mmr_root))
                };
                let cp = DailyCheckpoint {
                    epoch: k,
                    height: ledger.height,
                    mmr_size: cp_mmr_size,
                    ledger_hash: hex32(&ledger.ledger_hash),
                    header_mmr_root: cp_mmr_root.clone(),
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
                // Daily checkpoint cadence (stride = 20 epochs ≈ 24h) for Ethereum Sepolia:
                // chained from boundary (k - 20) -> boundary k so Ethereum posts 1 STARK/day.
                const DAILY_STRIDE: u64 = 20;
                if self.separate_evm_bridges_at(ledger.height)
                    && k >= DAILY_STRIDE
                    && k % DAILY_STRIDE == 0
                    && (self.cfg.network_id != crate::NETWORK_ID_PUBLIC_TESTNET_2300 || k > 1316)
                    && !self.v5.state.daily_checkpoints.contains_key(&k)
                {
                    let mut prev_dk = k - DAILY_STRIDE;
                    // The deployed Ethereum bridge starts from the committee at epoch 1316.
                    // Only the first daily checkpoint after activation is signed by it.
                    // Later daily checkpoints use the committee drawn 20 epochs earlier.
                    if self.cfg.network_id == crate::NETWORK_ID_PUBLIC_TESTNET_2300
                        && (prev_dk <= 1316
                            || !self.separate_evm_bridges_at(prev_dk.saturating_mul(el)))
                    {
                        prev_dk = 1316;
                    }
                    let daily_signer = self.v5.state.boundaries.get(&prev_dk).cloned().or_else(|| {
                        let prev_h = prev_dk * el;
                        self.local_ledger_hash(prev_h)
                            .and_then(|h| self.draw_boundary(prev_dk, prev_h, &h))
                    });
                    if let Some(dsigner) = daily_signer {
                        let dcp = DailyCheckpoint {
                            epoch: k,
                            height: ledger.height,
                            mmr_size: cp_mmr_size,
                            ledger_hash: hex32(&ledger.ledger_hash),
                            header_mmr_root: cp_mmr_root.clone(),
                            next_checkpoint_committee_root: hex32(&next.committee_root),
                        };
                        if let Ok(ddigest) = dcp.digest_hex() {
                            let dpks = dsigner
                                .committee
                                .iter()
                                .map(|id| self.validator_public(id, &self.validators))
                                .collect();
                            let mut drec = CheckpointRecord {
                                checkpoint: dcp,
                                network_id: self.cfg.network_id,
                                digest: hex32(&ddigest),
                                committee: dsigner.committee.clone(),
                                committee_root: dsigner.committee_root.clone(),
                                committee_public_keys: dpks,
                                next_committee: next.committee.clone(),
                                inner_hash: ledger.inner_hash.clone(),
                                seal_next_committee_root: ledger.next_committee_root.clone(),
                                claim_root: ledger.claim_root.clone(),
                                signatures: Vec::new(),
                            };
                            self.checkpoint_sign_own(&mut drec);
                            self.v5.state.daily_checkpoints.insert(k, drec);
                            changed = true;
                        }
                    }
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
        // Both checkpoints sign the same payload but may have different committees.
        // Accept the signature into the daily record only if its own committee
        // contains the signer and the signature verifies with that member's key.
        let mut daily_added = false;
        if let Some(d) = self.v5.state.daily_checkpoints.get_mut(&epoch) {
            if hex32(&d.digest) == hex32(digest)
                && !d.signatures.iter().any(|s| s.validator_id == validator_id)
            {
                if let Some(slot) = d.committee.iter().position(|c| c == validator_id) {
                    if let (Some(msg), Some(pk)) = (d.statement(), d.committee_public_keys.get(slot)) {
                        if verify_falcon_raw(pk, &msg, signature) {
                            d.signatures.push(CheckpointStmtSig {
                                validator_id: validator_id.to_string(),
                                slot,
                                signature: signature.to_string(),
                            });
                            daily_added = true;
                        }
                    }
                }
            }
        }
        if daily_added {
            self.save_checkpoint_state();
        }
        let regular_added =
            self.ingest_regular_checkpoint_sig(epoch, digest, validator_id, signature);
        daily_added || regular_added
    }

    fn ingest_regular_checkpoint_sig(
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
        for (e, rec) in self
            .v5
            .state
            .checkpoints
            .iter()
            .rev()
            .take(3)
            .chain(self.v5.state.daily_checkpoints.iter().rev().take(2))
        {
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

    /// Build an MMR proof for leaf `index` against `size` leaves, using the
    /// in-memory MMR store when complete or rebuilding from local history.
    fn prove_header_mmr_at(&self, index: u64, size: u64) -> Option<crate::header_mmr::Proof> {
        if let Some(p) = self.header_mmr.prove_at_size(index, size) {
            return Some(p);
        }
        if size == 0 || index >= size {
            return None;
        }
        let base = self.header_mmr_base_height;
        let journal = self.journal_hashes();
        let mut entries: Vec<(u64, String)> = Vec::with_capacity(size as usize);
        for i in 0..size {
            let h = base + i;
            let hash = if h == 0 {
                Some(genesis_hash_hex())
            } else {
                journal.get(&h).cloned().or_else(|| self.local_ledger_hash(h))
            }?;
            entries.push((i, hash));
        }
        let mmr = crate::checkpoint::backfill_mmr_from_hashes(&entries).ok()?;
        mmr.prove_at_size(index, size)
    }

    /// List recorded Base Sepolia `base-wd-v1|` withdrawal and refund notes,
    /// optionally filtered by Falcon initiator account.
    pub fn base_claims_query(&self, account: Option<&str>) -> serde_json::Value {
        let latest_mmr_size = self
            .v5
            .state
            .checkpoints
            .values()
            .next_back()
            .map(|c| c.checkpoint.mmr_size)
            .unwrap_or(0);
        let acct_filter = account.map(|s| s.trim()).filter(|s| !s.is_empty());
        let mut claims: Vec<serde_json::Value> = self
            .bridge
            .base_claims
            .values()
            .filter(|c| match acct_filter {
                Some(a) => c.from.eq_ignore_ascii_case(a),
                None => true,
            })
            .map(|c| {
                let leaf_idx = self.header_mmr_leaf_index(c.height);
                let cp_epoch = leaf_idx.and_then(|idx| {
                    self.v5
                        .state
                        .checkpoints
                        .values()
                        .find(|cp| cp.checkpoint.height > c.height && cp.checkpoint.mmr_size > idx)
                        .map(|cp| cp.checkpoint.epoch)
                });
                let ready = leaf_idx.is_some_and(|idx| cp_epoch.is_some() && latest_mmr_size > idx);
                serde_json::json!({
                    "noteId": hex32(&c.note_id),
                    "asset": c.asset,
                    "from": c.from,
                    "dest": format!("0x{}", c.dest.trim_start_matches("0x")),
                    "amount": c.amount.to_string(),
                    "isUsdc": c.is_usdc,
                    "height": c.height,
                    "isRefund": c.is_refund,
                    "depositId": if c.deposit_id.is_empty() { serde_json::Value::Null } else { serde_json::json!(hex32(&c.deposit_id)) },
                    "ready": ready,
                    "checkpointEpoch": cp_epoch,
                })
            })
            .collect();
        claims.sort_by(|a, b| {
            let ha = a["height"].as_u64().unwrap_or(0);
            let hb = b["height"].as_u64().unwrap_or(0);
            hb.cmp(&ha)
        });
        serde_json::json!({
            "schema": "falcon.base_claims.v1",
            "tip_height": self.tip_height,
            "separate_evm_active": self.separate_evm_bridges_open(),
            "latest_checkpoint_epoch": self.v5.state.checkpoints.keys().next_back().copied(),
            "claims": claims,
        })
    }

    /// Query a daily checkpoint (stride 20 epochs ≈ 24h) for Ethereum Sepolia.
    pub fn daily_checkpoint_query(&self, epoch: Option<u64>) -> serde_json::Value {
        let rec = match epoch {
            Some(e) => self.v5.state.daily_checkpoints.get(&e),
            None => self.v5.state.daily_checkpoints.values().next_back(),
        };
        let first = self.v5.state.daily_checkpoints.keys().next().copied();
        let latest = self.v5.state.daily_checkpoints.keys().next_back().copied();
        match rec {
            Some(r) => {
                let mut v = r.to_json();
                if let Some(o) = v.as_object_mut() {
                    o.insert("found".into(), serde_json::json!(true));
                    o.insert("first_daily_epoch".into(), serde_json::json!(first));
                    o.insert("latest_daily_epoch".into(), serde_json::json!(latest));
                }
                v
            }
            None => serde_json::json!({
                "found": false,
                "error": "daily checkpoint not found",
                "first_daily_epoch": first,
                "latest_daily_epoch": latest,
                "next_daily_epoch": epoch.and_then(|e| {
                    self.v5.state.daily_checkpoints.range(e..).next().map(|(k, _)| *k)
                }),
            }),
        }
    }

    /// List recorded Ethereum Sepolia `eth-wd-v2|` withdrawal and refund notes.
    pub fn eth_claims_query(&self, account: Option<&str>) -> serde_json::Value {
        let latest_mmr_size = self
            .v5
            .state
            .checkpoints
            .values()
            .next_back()
            .map(|c| c.checkpoint.mmr_size)
            .unwrap_or(0);
        let acct_filter = account.map(|s| s.trim()).filter(|s| !s.is_empty());
        let mut claims: Vec<serde_json::Value> = self
            .bridge
            .eth_pq_claims
            .values()
            .filter(|c| match acct_filter {
                Some(a) => c.from.eq_ignore_ascii_case(a),
                None => true,
            })
            .map(|c| {
                let leaf_idx = self.header_mmr_leaf_index(c.height);
                let cp_epoch = leaf_idx.and_then(|idx| {
                    self.v5
                        .state
                        .daily_checkpoints
                        .values()
                        .find(|cp| cp.checkpoint.height > c.height && cp.checkpoint.mmr_size > idx)
                        .map(|cp| cp.checkpoint.epoch)
                });
                let ready = leaf_idx.is_some_and(|idx| cp_epoch.is_some() && latest_mmr_size > idx);
                serde_json::json!({
                    "noteId": hex32(&c.note_id),
                    "asset": c.asset,
                    "from": c.from,
                    "dest": format!("0x{}", c.dest.trim_start_matches("0x")),
                    "amount": c.amount.to_string(),
                    "isUsdc": c.is_usdc,
                    "height": c.height,
                    "isRefund": c.is_refund,
                    "depositId": if c.deposit_id.is_empty() { serde_json::Value::Null } else { serde_json::json!(hex32(&c.deposit_id)) },
                    "ready": ready,
                    "checkpointEpoch": cp_epoch,
                })
            })
            .collect();
        claims.sort_by(|a, b| {
            let ha = a["height"].as_u64().unwrap_or(0);
            let hb = b["height"].as_u64().unwrap_or(0);
            hb.cmp(&ha)
        });
        serde_json::json!({
            "schema": "falcon.eth_claims.v1",
            "tip_height": self.tip_height,
            "latest_checkpoint_epoch": self.v5.state.checkpoints.keys().next_back().copied(),
            "latest_daily_checkpoint_epoch": self.v5.state.daily_checkpoints.keys().next_back().copied(),
            "claims": claims,
        })
    }

    /// Build the exact JSON claim proof bundle expected by `FalconEthVault.claimWithdrawal`.
    pub fn eth_withdrawal_proof(
        &self,
        note_id: &str,
        epoch: Option<u64>,
        cp_index: Option<u64>,
    ) -> serde_json::Value {
        self.evm_withdrawal_proof_inner(true, note_id, epoch, cp_index)
    }

    /// Build the exact JSON claim proof bundle expected by
    /// `FalconBaseVault.claimWithdrawal` and `Falcon-faucet-wallet`'s
    /// `parseClaimBundle`.
    pub fn base_withdrawal_proof(
        &self,
        note_id: &str,
        epoch: Option<u64>,
        cp_index: Option<u64>,
    ) -> serde_json::Value {
        self.evm_withdrawal_proof_inner(false, note_id, epoch, cp_index)
    }

    fn evm_withdrawal_proof_inner(
        &self,
        is_eth: bool,
        note_id: &str,
        epoch: Option<u64>,
        cp_index: Option<u64>,
    ) -> serde_json::Value {
        let norm_note = note_id
            .trim()
            .trim_start_matches("0x")
            .trim_start_matches("0X")
            .to_ascii_lowercase();
        let claims_map = if is_eth {
            &self.bridge.eth_pq_claims
        } else {
            &self.bridge.base_claims
        };
        let Some(entry) = claims_map.get(&norm_note) else {
            return serde_json::json!({
                "found": false,
                "error": if is_eth { "unknown eth withdrawal note_id" } else { "unknown base withdrawal note_id" },
                "noteId": note_id,
            });
        };

        let Some(leaf_idx) = self.header_mmr_leaf_index(entry.height) else {
            return serde_json::json!({
                "found": false,
                "ready": false,
                "reason": "before_mmr_base_height",
                "noteId": hex32(&entry.note_id),
                "height": entry.height,
                "baseHeight": self.header_mmr_base_height,
                "error": "withdrawal height precedes header_mmr_base_height",
            });
        };

        // Pick the requested checkpoint epoch, or the earliest checkpoint whose
        // header MMR commits `entry.height` (`height > entry.height && mmr_size > leaf_idx`).
        let cp_rec = match epoch {
            Some(e) if is_eth => self
                .v5
                .state
                .daily_checkpoints
                .get(&e)
                .or_else(|| self.v5.state.checkpoints.get(&e)),
            None if is_eth => self
                .v5
                .state
                .daily_checkpoints
                .values()
                .find(|cp| cp.checkpoint.height > entry.height && cp.checkpoint.mmr_size > leaf_idx),
            Some(e) => self.v5.state.checkpoints.get(&e),
            None => self
                .v5
                .state
                .checkpoints
                .values()
                .find(|cp| cp.checkpoint.height > entry.height && cp.checkpoint.mmr_size > leaf_idx),
        };
        let Some(cp_rec) = cp_rec else {
            return serde_json::json!({
                "found": false,
                "ready": false,
                "reason": "awaiting_checkpoint",
                "noteId": hex32(&entry.note_id),
                "height": entry.height,
                "latestEpoch": self.v5.state.checkpoints.keys().next_back().copied(),
                "error": "no checkpoint covering this withdrawal height yet",
            });
        };
        let cp = &cp_rec.checkpoint;
        if cp.height <= entry.height || leaf_idx >= cp.mmr_size {
            return serde_json::json!({
                "found": false,
                "ready": false,
                "reason": "height_not_in_checkpoint",
                "noteId": hex32(&entry.note_id),
                "height": entry.height,
                "leafIndex": leaf_idx,
                "epoch": cp.epoch,
                "mmrSize": cp.mmr_size,
                "error": "checkpoint mmr_size does not include withdrawal height",
            });
        }

        // Resolve the v5 header opening for `entry.height`.
        let opening = if let Some(o) = self.v5.state.base_openings.get(&entry.height) {
            o.clone()
        } else if let Some(l) = self.chain.iter().find(|l| l.height == entry.height) {
            let eth_n = self
                .bridge
                .rails
                .get(crate::bridge::RAIL_ETH)
                .map(|r| r.claim_leaves.len())
                .unwrap_or(0);
            let usdc_n = self
                .bridge
                .rails
                .get(crate::bridge::RAIL_USDC)
                .map(|r| r.claim_leaves.len())
                .unwrap_or(0);
            let base_eth_n = self
                .bridge
                .rails
                .get(crate::bridge::RAIL_BASE_ETH)
                .map(|r| r.claim_leaves.len())
                .unwrap_or(0);
            let base_usdc_n = self
                .bridge
                .rails
                .get(crate::bridge::RAIL_BASE_USDC)
                .map(|r| r.claim_leaves.len())
                .unwrap_or(0);
            BaseHeaderOpening {
                height: l.height,
                ledger_hash: l.ledger_hash.clone(),
                inner_hash: l.inner_hash.clone(),
                next_committee_root: l.next_committee_root.clone(),
                claim_root: l.claim_root.clone(),
                header_mmr_root: l.header_mmr_root.clone(),
                eth_leaf_count: eth_n,
                usdc_leaf_count: usdc_n,
                base_eth_leaf_count: base_eth_n,
                base_usdc_leaf_count: base_usdc_n,
            }
        } else {
            return serde_json::json!({
                "found": false,
                "error": "header opening unavailable for withdrawal height",
                "height": entry.height,
            });
        };

        // Reconstruct the exact claim leaves at `entry.height`.
        let mut leaves: Vec<[u8; 32]> = Vec::new();
        for (asset, cap) in [
            (crate::bridge::RAIL_ETH, opening.eth_leaf_count),
            (crate::bridge::RAIL_USDC, opening.usdc_leaf_count),
            (crate::bridge::RAIL_BASE_ETH, opening.base_eth_leaf_count),
            (crate::bridge::RAIL_BASE_USDC, opening.base_usdc_leaf_count),
        ] {
            let Some(r) = self.bridge.rails.get(asset) else { continue };
            for h in r.claim_leaves.iter().take(cap) {
                if let Ok(a) = parse32(h) {
                    leaves.push(a);
                }
            }
        }
        let Ok(want_leaf) = parse32(&entry.leaf_hex) else {
            return serde_json::json!({ "found": false, "error": "corrupt leaf_hex" });
        };
        let Some(claim_idx) = leaves.iter().position(|l| l == &want_leaf) else {
            return serde_json::json!({
                "found": false,
                "error": "withdrawal leaf not found in claim tree slice",
            });
        };
        let Ok((built_root, siblings)) = crate::evm_spv::build_tree(&leaves, claim_idx) else {
            return serde_json::json!({ "found": false, "error": "failed to build claim tree proof" });
        };
        if built_root.to_ascii_lowercase() != opening.claim_root.trim_start_matches("0x").to_ascii_lowercase() {
            return serde_json::json!({
                "found": false,
                "error": "claim_root mismatch for header opening",
                "builtClaimRoot": hex32(&built_root),
                "headerClaimRoot": hex32(&opening.claim_root),
            });
        }

        // Build and verify the MMR inclusion proof for `leaf_idx` in `cp.mmr_size`.
        let Some(mmr_proof) = self.prove_header_mmr_at(leaf_idx, cp.mmr_size) else {
            return serde_json::json!({
                "found": false,
                "error": "header MMR history unavailable to prove withdrawal height",
                "height": entry.height,
                "leafIndex": leaf_idx,
                "mmrSize": cp.mmr_size,
            });
        };
        let Ok(lh32) = parse32(&opening.ledger_hash) else {
            return serde_json::json!({ "found": false, "error": "bad opening ledger_hash" });
        };
        let Ok(cp_root32) = parse32(&cp.header_mmr_root) else {
            return serde_json::json!({ "found": false, "error": "bad checkpoint header_mmr_root" });
        };
        if !mmr_proof.verify(leaf_idx, &lh32, &cp_root32) {
            return serde_json::json!({
                "found": false,
                "error": "generated MMR proof failed self-verification",
            });
        }

        let is_right_bytes: Vec<u8> = mmr_proof
            .is_right
            .iter()
            .map(|&r| if r { 1u8 } else { 0u8 })
            .collect();
        let is_right_hex = format!("0x{}", hex::encode(&is_right_bytes));
        let mmr_siblings: Vec<String> = mmr_proof
            .siblings
            .iter()
            .map(|h| format!("0x{}", hex::encode(h)))
            .collect();
        let other_peaks: Vec<String> = mmr_proof
            .other_peaks
            .iter()
            .map(|h| format!("0x{}", hex::encode(h)))
            .collect();
        let claim_siblings: Vec<String> = siblings.iter().map(|s| hex32(s)).collect();

        serde_json::json!({
            "found": true,
            "ready": true,
            "epoch": cp.epoch,
            "checkpointHeight": cp.height,
            "mmrSize": cp.mmr_size,
            "isRefund": entry.is_refund,
            "noteId": hex32(&entry.note_id),
            "dest": format!("0x{}", entry.dest.trim_start_matches("0x")),
            "amount": entry.amount.to_string(),
            "isUsdc": entry.is_usdc,
            "header": {
                "innerHash": hex32(&opening.inner_hash),
                "nextCommitteeRoot": hex32(&opening.next_committee_root),
                "claimRoot": hex32(&opening.claim_root),
                "headerMmrRoot": hex32(&opening.header_mmr_root),
            },
            "mmrProof": {
                "cpIndex": cp_index.unwrap_or(cp.epoch),
                "index": leaf_idx,
                "siblings": mmr_siblings,
                "isRight": is_right_hex,
                "peakIndex": mmr_proof.peak_index,
                "otherPeaks": other_peaks,
            },
            "leafCount": leaves.len(),
            "claimIndex": claim_idx,
            "claimSiblings": claim_siblings,
        })
    }


    /// Read-only lookup of a 20-byte Base deposit dest20 (sha256(lowercase account)[:20])
    /// against live on-chain Falcon ledger accounts so the Base auto-mint watcher can credit
    /// any active user account (not just genesis or name-reservations.json).
    pub fn resolve_dest20(&self, dest20_hex: &str) -> serde_json::Value {
        let norm = dest20_hex
            .trim()
            .trim_start_matches("0x")
            .trim_start_matches("0X")
            .to_ascii_lowercase();
        if norm.len() != 40 || !norm.bytes().all(|b| b.is_ascii_hexdigit()) {
            return serde_json::json!({
                "found": false,
                "error": "dest20 must be 40 hex chars",
            });
        }
        let Ok(raw) = hex::decode(&norm) else {
            return serde_json::json!({"found": false, "error": "invalid hex"});
        };
        let mut want = [0u8; 20];
        want.copy_from_slice(&raw);
        for name in self.state.accounts.keys() {
            if crate::btc_spv::dest_id20(name) == want {
                return serde_json::json!({
                    "found": true,
                    "account": name,
                    "dest20": format!("0x{norm}"),
                });
            }
        }
        serde_json::json!({
            "found": false,
            "dest20": format!("0x{norm}"),
        })
    }

    pub fn v5_status_json(&self) -> serde_json::Value {
        serde_json::json!({
            "header_mmr_from_height": self.header_mmr_from_height,
            "header_mmr_base_height": self.header_mmr_base_height,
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

    #[test]
    fn header_mmr_prove_at_earlier_size_matches_historical_roots() {
        let mut m = Mmr::new(MemStore::default());
        let mut roots = Vec::new();
        let mut hashes = Vec::new();
        for h in 0u64..17 {
            let mut lh = [0u8; 32];
            lh[0] = (h as u8).wrapping_mul(17).wrapping_add(3);
            lh[31] = h as u8;
            let root = m.append(h, &lh);
            roots.push(root);
            hashes.push(lh);
        }
        for size in 1u64..=17 {
            let want_root = roots[(size - 1) as usize];
            for idx in 0..size {
                let p = m.prove_at_size(idx, size).expect("prove_at_size");
                assert!(p.verify(idx, &hashes[idx as usize], &want_root), "idx={idx} size={size}");
            }
        }
        assert!(m.prove_at_size(17, 17).is_none());
        assert!(m.prove_at_size(0, 0).is_none());
        assert!(m.prove_at_size(0, 18).is_none());
    }

    #[test]
    fn base_bridge_pre_activation_refused_and_state_unchanged() {
        let mut net = boot(CryptoScheme::HmacDev, 6);
        for n in net.nodes.values_mut() {
            n.qc_header_version = 4;
            n.qc_start_height = 1;
            n.header_mmr_from_height = 5;
        }
        let bridge_before = serde_json::to_vec(&net.nodes["v1"].bridge).unwrap();
        let n = net.nodes.get_mut("v1").unwrap();
        let err_w = n.base_withdraw(
            crate::bridge::RAIL_ETH,
            "alice",
            1_000,
            "0x000000000000000000000000000000000000b0b0",
        );
        assert!(err_w.is_err(), "pre-activation BaseWithdraw must fail");
        let err_d = n.base_deposit(
            "bob",
            crate::bridge::RAIL_ETH,
            &"11".repeat(32),
            "0x000000000000000000000000000000000000a11e",
            &hex::encode(crate::btc_spv::dest_id20("alice")),
            "alice",
            1_000,
            1_700_000_000,
            100,
            "0x00",
        );
        assert!(err_d.is_err(), "pre-activation BaseDeposit must fail");
        assert_eq!(
            serde_json::to_vec(&n.bridge).unwrap(),
            bridge_before,
            "pre-activation BridgeState JSON must stay bit-for-bit identical"
        );
    }

    #[test]
    fn base_bridge_end_to_end_mint_burn_refund_and_proof_bundle() {
        let ids: Vec<String> = (1..=6).map(|i| format!("v{i}")).collect();
        let refs: Vec<&str> = ids.iter().map(|s| s.as_str()).collect();
        let users = vec![
            ("alice".to_string(), 1_000_000u64),
            ("bob".to_string(), 1_000_000u64),
            ("watcher-eth".to_string(), 1_000_000u64),
        ];
        let mut net = Network::bootstrap(&refs, 1_000, &users, cfg(CryptoScheme::HmacDev));
        for n in net.nodes.values_mut() {
            n.qc_header_version = 4;
            n.qc_start_height = 1;
            n.header_mmr_from_height = 2;
            n.checkpoint_epoch_len = 4;
            n.base_watcher_account = "bob".into();
        }
        // Advance to height 2 (v5 active).
        step(&mut net, 0);
        step(&mut net, 1);

        let submit_body = |net: &mut Network, acct: &str, body: crate::TxBody| {
            let seq = *net.account_seqs.get(acct).unwrap_or(&0);
            let tx = crate::Tx::sign_body(&net.user_keys, acct, seq, "", 0, 2, 9101, body).unwrap();
            net.account_seqs.insert(acct.to_string(), seq + 1);
            for n in net.nodes.values_mut() {
                if let Some(pk) = net.user_keys.public_hex(acct) {
                    let _ = n.keys.insert_public(acct, &pk);
                }
                n.submit_tx(tx.clone()).unwrap();
            }
            net.tick_all(100);
            net.seal_next_height().expect("seal tx");
        };

        let alice_dest20 = format!("0x{}", hex::encode(crate::btc_spv::dest_id20("alice")));
        let sender_hex = "0x00000000000000000000000000000000000a11ce";
        let bob_eth = "0x0000000000000000000000000000000000000b0b";

        // 1. Mint 1 ETH and 250 USDC to alice via BaseDeposit
        let now_s = net.nodes["v1"].chain.last().unwrap().sealed_at_ms / 1000;
        submit_body(
            &mut net,
            "bob",
            crate::TxBody::BaseDeposit {
                asset: crate::bridge::RAIL_ETH.into(),
                deposit_id: format!("0x{}", "aa".repeat(32)),
                sender: sender_hex.into(),
                dest20: alice_dest20.clone(),
                credit_to: "alice".into(),
                amount: 1_000_000_000_000_000_000, // 1 ETH
                deposit_timestamp: now_s,
                base_block: 1000,
                tx_hash: format!("0x{}", "01".repeat(32)),
            },
        );
        submit_body(
            &mut net,
            "bob",
            crate::TxBody::BaseDeposit {
                asset: crate::bridge::RAIL_USDC.into(),
                deposit_id: format!("0x{}", "bb".repeat(32)),
                sender: sender_hex.into(),
                dest20: alice_dest20.clone(),
                credit_to: "alice".into(),
                amount: 250_000_000, // 250 USDC
                deposit_timestamp: now_s,
                base_block: 1001,
                tx_hash: format!("0x{}", "02".repeat(32)),
            },
        );
        assert_eq!(net.nodes["v1"].defi.asset_bal("alice", "ETH"), 1_000_000_000_000_000_000);
        assert_eq!(net.nodes["v1"].defi.asset_bal("alice", "USDC"), 250_000_000);

        // 2. Burn 0.5 ETH and 100 USDC to Base (height 5 and 6)
        submit_body(
            &mut net,
            "alice",
            crate::TxBody::BaseWithdraw {
                asset: crate::bridge::RAIL_ETH.into(),
                amount: 500_000_000_000_000_000,
                external_to: bob_eth.into(),
            },
        );
        submit_body(
            &mut net,
            "alice",
            crate::TxBody::BaseWithdraw {
                asset: crate::bridge::RAIL_USDC.into(),
                amount: 100_000_000,
                external_to: bob_eth.into(),
            },
        );

        // 3. Non-creditable dest preimage -> refund leaf for sha256("refund|" || deposit_id) at height 7
        let refund_dep_id = "cc".repeat(32);
        let bad_dest_name = "invalid!name";
        let bad_dest20 = format!("0x{}", hex::encode(crate::btc_spv::dest_id20(bad_dest_name)));
        submit_body(
            &mut net,
            "bob",
            crate::TxBody::BaseDeposit {
                asset: crate::bridge::RAIL_ETH.into(),
                deposit_id: format!("0x{refund_dep_id}"),
                sender: sender_hex.into(),
                dest20: bad_dest20,
                credit_to: bad_dest_name.into(),
                amount: 250_000_000_000_000_000, // 0.25 ETH
                deposit_timestamp: now_s,
                base_block: 1002,
                tx_hash: format!("0x{}", "03".repeat(32)),
            },
        );
        // Also directly test 3-day expiry refund path on BridgeState::resolve_base_deposit
        {
            let mut bs = crate::bridge::BridgeState::with_genesis_rails();
            let bal = |_a: &str, _r: &str| 0u64;
            let view = crate::bridge::V3CreditView { balance_of: &bal };
            // Before 3 days with empty credit_to -> rejected
            assert!(bs.resolve_base_deposit(
                "ETH", &"dd".repeat(32), sender_hex, &format!("0x{}", "22".repeat(20)),
                "", 1000, 1_700_000_000, 10, "0x04", 1_700_000_000 + 3 * 86_400, 10, false, &view
            ).is_err());
            // After 3 days with empty credit_to -> refund leaf committed
            let out = bs.resolve_base_deposit(
                "ETH", &"dd".repeat(32), sender_hex, &format!("0x{}", "22".repeat(20)),
                "", 1000, 1_700_000_000, 10, "0x04", 1_700_000_000 + 3 * 86_400 + 1, 10, false, &view
            ).unwrap();
            assert!(matches!(out, crate::bridge::V3Outcome::Refund { .. }));
        }

        // Advance to height 8 (epoch 2 checkpoint covers heights 0..8) and further to height 10
        // so we also test proving against an earlier checkpoint after chain growth.
        while net.nodes["v1"].tip_height < 14 {
            let h = net.nodes["v1"].tip_height;
            step(&mut net, h);
        }

        let n1 = &net.nodes["v1"];
        assert_eq!(n1.bridge.base_claims.len(), 3, "expected ETH wd + USDC wd + ETH refund");
        let eth_note = n1.bridge.base_claims.values().find(|c| !c.is_refund && !c.is_usdc).unwrap().note_id.clone();
        let usdc_note = n1.bridge.base_claims.values().find(|c| !c.is_refund && c.is_usdc).unwrap().note_id.clone();
        let refund_note = n1.bridge.base_claims.values().find(|c| c.is_refund).unwrap().note_id.clone();

        let eth_proof = n1.base_withdrawal_proof(&eth_note, Some(3), Some(1));
        let usdc_proof = n1.base_withdrawal_proof(&usdc_note, Some(3), Some(1));
        let refund_proof = n1.base_withdrawal_proof(&refund_note, Some(3), Some(1));
        for (label, p) in [("eth", &eth_proof), ("usdc", &usdc_proof), ("refund", &refund_proof)] {
            assert_eq!(p["found"], true, "{label}: {p}");
            assert_eq!(p["ready"], true, "{label}: {p}");
            assert_eq!(p["epoch"], 3, "{label}: {p}");
            assert_eq!(p["mmrProof"]["cpIndex"], 1, "{label}: {p}");
        }
        assert_eq!(eth_proof["amount"], "500000000000000000");
        assert_eq!(eth_proof["isUsdc"], false);
        assert_eq!(usdc_proof["amount"], "100000000");
        assert_eq!(usdc_proof["isUsdc"], true);
        assert_eq!(refund_proof["isRefund"], true);
        assert_eq!(refund_proof["amount"], "250000000000000000");

        let claims_list = n1.base_claims_query(Some("alice"));
        assert_eq!(claims_list["claims"].as_array().unwrap().len(), 2);

        // Optional: emit cross-language test vector for Forge (FalconBaseVault.t.sol)
        if let Ok(out_path) = std::env::var("FPL_WRITE_BASE_VECTOR") {
            let cp = n1.checkpoint_record(3).expect("epoch 3 checkpoint");
            let vector = serde_json::json!({
                "checkpoint": {
                    "epoch": cp.checkpoint.epoch,
                    "height": cp.checkpoint.height,
                    "mmrSize": cp.checkpoint.mmr_size,
                    "ledgerHash": cp.checkpoint.ledger_hash,
                    "headerMmrRoot": cp.checkpoint.header_mmr_root,
                    "nextCommitteeRoot": cp.checkpoint.next_checkpoint_committee_root,
                },
                "ethWithdrawal": eth_proof,
                "usdcWithdrawal": usdc_proof,
                "ethRefund": refund_proof,
                "refundDepositId": format!("0x{refund_dep_id}"),
            });
            if let Some(parent) = std::path::Path::new(&out_path).parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            std::fs::write(&out_path, serde_json::to_string_pretty(&vector).unwrap() + "\n").unwrap();
        }
    }

    #[test]
    fn header_mmr_base_height_loads_from_bridge_json_and_detects_drift() {
        let dir = std::env::temp_dir().join(format!("fpl-v5-base-cfg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let lc = dir.join("lc");
        std::fs::create_dir_all(&lc).unwrap();

        std::fs::write(
            lc.join("bridge.json"),
            r#"{"network_id":9101,"qc_header_version":4,"qc_start_height":1,"header_mmr_from_height":1514400,"header_mmr_base_height":1519200,"checkpoint_epoch_len":1200}"#,
        )
        .unwrap();
        let mut net = boot(CryptoScheme::HmacDev, 4);
        let n = net.nodes.get_mut("v1").unwrap();
        n.keys_dir = Some(dir.clone());
        n.apply_qc_bridge_cfg();
        assert_eq!(n.header_mmr_from_height, 1_514_400);
        assert_eq!(n.header_mmr_base_height, 1_519_200);
        let st = n.bridge_cfg_status().unwrap();
        assert_eq!(st["loaded_header_mmr_base_height"], 1_519_200);
        assert_eq!(st["v5"]["header_mmr_base_height"], 1_519_200);

        // Drift detection when bridge.json changes on disk.
        std::fs::write(
            lc.join("bridge.json"),
            r#"{"network_id":9101,"qc_header_version":4,"qc_start_height":1,"header_mmr_from_height":1514400,"header_mmr_base_height":1520400,"checkpoint_epoch_len":1200}"#,
        )
        .unwrap();
        let st2 = n.bridge_cfg_status().unwrap();
        let reasons: Vec<String> = st2["drift_reasons"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|x| x.as_str().map(String::from))
            .collect();
        assert!(
            reasons.iter().any(|r| r == "file_header_mmr_base_height_differs_from_loaded"),
            "{reasons:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn snapshot_loaded_nodes_anchored_mmr_seals_real_checkpoints_and_base_proofs() {
        let dir = std::env::temp_dir().join(format!("fpl-v5-anchor-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let ids: Vec<String> = (1..=6).map(|i| format!("v{i}")).collect();
        let refs: Vec<&str> = ids.iter().map(|s| s.as_str()).collect();
        let users = vec![
            ("alice".to_string(), 1_000_000u64),
            ("bob".to_string(), 1_000_000u64),
            ("watcher-eth".to_string(), 1_000_000u64),
        ];
        let mut net = Network::bootstrap(&refs, 1_000, &users, cfg(CryptoScheme::Falcon512));
        for n in net.nodes.values_mut() {
            n.qc_header_version = 4;
            n.qc_start_height = 1;
            n.header_mmr_from_height = 4;
            n.checkpoint_epoch_len = 4;
            n.base_watcher_account = "bob".into();
        }
        // Advance to height 6 (past v5 activation at 4).
        for i in 0..6u64 {
            step(&mut net, i);
        }

        // Simulate a snapshot-loaded testnet restart where NO node has height-1 history:
        // strip header_mmr from snapshot, wipe chain & seen_at_height, and reload all 6 nodes
        // with header_mmr_base_height = 8 (future epoch-2 boundary).
        let snap_path = dir.join("snap-h6.json");
        net.nodes["v1"].save_snapshot(&snap_path).unwrap();
        let mut snap_json: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&snap_path).unwrap()).unwrap();
        snap_json.as_object_mut().unwrap().remove("header_mmr");
        snap_json.as_object_mut().unwrap().insert("chain".into(), serde_json::json!([]));
        std::fs::write(&snap_path, serde_json::to_vec(&snap_json).unwrap()).unwrap();

        for id in &ids {
            let keys = net.nodes[id].keys.clone();
            let node_dir = dir.join(id);
            std::fs::create_dir_all(&node_dir).unwrap();
            let mut reloaded = Node::load_snapshot(&snap_path, keys).unwrap();
            reloaded.id = id.clone();
            reloaded.started_ms = 0; // test harness has no peer tip ads
            reloaded.chain.clear();
            reloaded.seen_at_height.clear();
            reloaded.qc_header_version = 4;
            reloaded.qc_start_height = 1;
            reloaded.header_mmr_from_height = 4;
            reloaded.header_mmr_base_height = 12;
            reloaded.checkpoint_epoch_len = 4;
            reloaded.base_watcher_account = "bob".into();
            reloaded.ensure_header_mmr(&[node_dir]);
            assert!(!reloaded.v5.mmr_incomplete, "{id}: pre-anchor should not stall on height-1 backfill");
            assert_eq!(reloaded.header_mmr.leaves, 1, "{id}: pre-anchor must keep 1-leaf genesis root");
            assert_eq!(
                hex::encode(reloaded.header_mmr.root()),
                "e1e2a76af7da803fb2d90c33f5e0d1034492236ce81272e95675259fbf2a350b",
                "{id}: pre-anchor root must match v2.11.28 genesis-only root for rolling upgrade safety"
            );
            net.nodes.insert(id.clone(), reloaded);
        }

        // Heights 7..=11 (pre-anchor, crossing boundary 8): seal cleanly with genesis-only root.
        for h in 6..11u64 {
            step(&mut net, h);
        }
        assert_eq!(net.nodes["v1"].tip_height, 11);
        assert_eq!(net.nodes["v1"].header_mmr.leaves, 1);

        // Height 12 (anchor boundary, epoch 3): resets header_mmr to 1-leaf anchor (0, ledger_12).
        step(&mut net, 11);
        assert_eq!(net.nodes["v1"].tip_height, 12);
        let h12_hash = net.nodes["v1"].tip_hash.clone();
        let expected_anchor_root = {
            let mut m = Mmr::new(MemStore::default());
            m.append(0, &parse32(&h12_hash).unwrap());
            hex::encode(m.root())
        };
        for id in &ids {
            let n = &net.nodes[id];
            assert_eq!(n.header_mmr.leaves, 1, "{id}: anchor leaf count");
            assert_eq!(hex::encode(n.header_mmr.root()), expected_anchor_root, "{id}: anchor root");
            assert!(!n.v5.mmr_incomplete, "{id}: anchored MMR must be complete");
        }
        // Propagate epoch 3 checkpoint signatures.
        let mut msgs = Vec::new();
        for n in net.nodes.values_mut() {
            msgs.extend(n.take_checkpoint_outbox());
        }
        for m in msgs {
            if let WireMsg::CheckpointSig { epoch, digest, validator_id, signature } = m {
                for n in net.nodes.values_mut() {
                    let _ = n.ingest_checkpoint_sig(epoch, &digest, &validator_id, &signature);
                }
            }
        }
        let cp_anchor = net.nodes["v1"].checkpoint_record(3).expect("epoch 3 anchor checkpoint").clone();
        assert_eq!(cp_anchor.checkpoint.mmr_size, 1);
        assert_eq!(cp_anchor.checkpoint.header_mmr_root, format!("0x{expected_anchor_root}"));

        let submit_body = |net: &mut Network, acct: &str, body: crate::TxBody| {
            let seq = *net.account_seqs.get(acct).unwrap_or(&0);
            let tx = crate::Tx::sign_body(&net.user_keys, acct, seq, "", 0, 2, 9101, body).unwrap();
            net.account_seqs.insert(acct.to_string(), seq + 1);
            for n in net.nodes.values_mut() {
                if let Some(pk) = net.user_keys.public_hex(acct) {
                    let _ = n.keys.insert_public(acct, &pk);
                }
                n.submit_tx(tx.clone()).unwrap();
            }
            net.tick_all(100);
            net.seal_next_height().expect("seal tx");
        };

        let alice_dest20 = format!("0x{}", hex::encode(crate::btc_spv::dest_id20("alice")));
        let sender_hex = "0x00000000000000000000000000000000000a11ce";
        let bob_eth = "0x0000000000000000000000000000000000000b0b";
        let now_s = net.nodes["v1"].chain.last().unwrap().sealed_at_ms / 1000;

        // Heights 9, 10: mint ETH + USDC to alice.
        submit_body(
            &mut net,
            "bob",
            crate::TxBody::BaseDeposit {
                asset: crate::bridge::RAIL_ETH.into(),
                deposit_id: format!("0x{}", "1a".repeat(32)),
                sender: sender_hex.into(),
                dest20: alice_dest20.clone(),
                credit_to: "alice".into(),
                amount: 1_000_000_000_000_000_000,
                deposit_timestamp: now_s,
                base_block: 2000,
                tx_hash: format!("0x{}", "11".repeat(32)),
            },
        );
        submit_body(
            &mut net,
            "bob",
            crate::TxBody::BaseDeposit {
                asset: crate::bridge::RAIL_USDC.into(),
                deposit_id: format!("0x{}", "1b".repeat(32)),
                sender: sender_hex.into(),
                dest20: alice_dest20.clone(),
                credit_to: "alice".into(),
                amount: 250_000_000,
                deposit_timestamp: now_s,
                base_block: 2001,
                tx_hash: format!("0x{}", "12".repeat(32)),
            },
        );

        // Heights 11, 12, 13: ETH withdrawal, USDC withdrawal, ETH refund.
        submit_body(
            &mut net,
            "alice",
            crate::TxBody::BaseWithdraw {
                asset: crate::bridge::RAIL_ETH.into(),
                amount: 500_000_000_000_000_000,
                external_to: bob_eth.into(),
            },
        );
        submit_body(
            &mut net,
            "alice",
            crate::TxBody::BaseWithdraw {
                asset: crate::bridge::RAIL_USDC.into(),
                amount: 100_000_000,
                external_to: bob_eth.into(),
            },
        );
        let refund_dep_id = "1c".repeat(32);
        let bad_dest_name = "invalid!name";
        let bad_dest20 = format!("0x{}", hex::encode(crate::btc_spv::dest_id20(bad_dest_name)));
        submit_body(
            &mut net,
            "bob",
            crate::TxBody::BaseDeposit {
                asset: crate::bridge::RAIL_ETH.into(),
                deposit_id: format!("0x{refund_dep_id}"),
                sender: sender_hex.into(),
                dest20: bad_dest20,
                credit_to: bad_dest_name.into(),
                amount: 250_000_000_000_000_000,
                deposit_timestamp: now_s,
                base_block: 2002,
                tx_hash: format!("0x{}", "13".repeat(32)),
            },
        );

        // Advance to height 20 (epoch 5 checkpoint covers heights 12..=19 -> 8 leaves).
        while net.nodes["v1"].tip_height < 20 {
            let h = net.nodes["v1"].tip_height;
            step(&mut net, h);
        }
        // Propagate checkpoint signatures.
        let mut sig_msgs = Vec::new();
        for n in net.nodes.values_mut() {
            sig_msgs.extend(n.take_checkpoint_outbox());
        }
        for m in sig_msgs {
            if let WireMsg::CheckpointSig { epoch, digest, validator_id, signature } = m {
                for n in net.nodes.values_mut() {
                    let _ = n.ingest_checkpoint_sig(epoch, &digest, &validator_id, &signature);
                }
            }
        }

        // All 6 nodes must agree on the exact same real MMR root and 9 leaves (heights 12..=20).
        let ref_root = hex::encode(net.nodes["v1"].header_mmr.root());
        assert_ne!(ref_root, "e1e2a76af7da803fb2d90c33f5e0d1034492236ce81272e95675259fbf2a350b");
        for id in &ids {
            let n = &net.nodes[id];
            assert_eq!(n.header_mmr.leaves, 9, "{id}: expected 9 leaves for 12..=20");
            assert_eq!(hex::encode(n.header_mmr.root()), ref_root, "{id}: MMR root consensus");
        }

        let n1 = &net.nodes["v1"];
        let cp4 = n1.checkpoint_record(4).expect("epoch 4 checkpoint");
        assert_eq!(cp4.checkpoint.height, 16);
        assert_eq!(cp4.checkpoint.mmr_size, 4, "epoch 4 covers heights 12..=15");
        assert!(cp4.threshold_met(), "epoch 4 threshold");

        let cp5 = n1.checkpoint_record(5).expect("epoch 5 checkpoint");
        assert_eq!(cp5.checkpoint.height, 20);
        assert_eq!(cp5.checkpoint.mmr_size, 8, "epoch 5 covers heights 12..=19");
        assert!(cp5.threshold_met(), "epoch 5 threshold");

        let eth_note = n1.bridge.base_claims.values().find(|c| !c.is_refund && !c.is_usdc).unwrap().note_id.clone();
        let usdc_note = n1.bridge.base_claims.values().find(|c| !c.is_refund && c.is_usdc).unwrap().note_id.clone();
        let refund_note = n1.bridge.base_claims.values().find(|c| c.is_refund).unwrap().note_id.clone();

        let eth_proof = n1.base_withdrawal_proof(&eth_note, Some(5), Some(1));
        let usdc_proof = n1.base_withdrawal_proof(&usdc_note, Some(5), Some(1));
        let refund_proof = n1.base_withdrawal_proof(&refund_note, Some(5), Some(1));
        for (label, p) in [("eth", &eth_proof), ("usdc", &usdc_proof), ("refund", &refund_proof)] {
            assert_eq!(p["found"], true, "{label}: {p}");
            assert_eq!(p["ready"], true, "{label}: {p}");
            assert_eq!(p["epoch"], 5, "{label}: {p}");
            assert_eq!(p["mmrSize"], 8, "{label}: {p}");
        }
        assert_eq!(eth_proof["mmrProof"]["index"], 3, "height 15 - base 12 = leaf 3");
        assert_eq!(usdc_proof["mmrProof"]["index"], 4, "height 16 - base 12 = leaf 4");
        assert_eq!(refund_proof["mmrProof"]["index"], 5, "height 17 - base 12 = leaf 5");

        // Post-anchor restart safety: save snapshot at height 20, reload with empty chain,
        // restore from snapshot + journal sidecar, and verify proof generation still succeeds.
        let snap20 = dir.join("snap-h20.json");
        n1.save_snapshot(&snap20).unwrap();
        let mut restarted = Node::load_snapshot(&snap20, n1.keys.clone()).unwrap();
        restarted.chain.clear();
        restarted.seen_at_height.clear();
        restarted.qc_header_version = 4;
        restarted.qc_start_height = 1;
        restarted.header_mmr_from_height = 4;
        restarted.header_mmr_base_height = 12;
        restarted.checkpoint_epoch_len = 4;
        restarted.ensure_header_mmr(&[dir.join("v1")]);
        assert!(!restarted.v5.mmr_incomplete);
        assert_eq!(restarted.header_mmr.leaves, 9);
        assert_eq!(hex::encode(restarted.header_mmr.root()), ref_root);
        let eth_proof_after_restart = restarted.base_withdrawal_proof(&eth_note, Some(5), Some(1));
        assert_eq!(eth_proof_after_restart["found"], true);
        assert_eq!(eth_proof_after_restart["mmrProof"]["index"], 3);

        // Post-anchor peer backfill: reload without sidecars/snapshot peaks and verify
        // backfill starts at base height 12 (NOT height 1) and completes from peer ledgers.
        let mut snap20_no_mmr: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&snap20).unwrap()).unwrap();
        snap20_no_mmr.as_object_mut().unwrap().remove("header_mmr");
        snap20_no_mmr.as_object_mut().unwrap().insert("chain".into(), serde_json::json!([]));
        let snap20_bare = dir.join("snap-h20-bare.json");
        std::fs::write(&snap20_bare, serde_json::to_vec(&snap20_no_mmr).unwrap()).unwrap();
        let fresh_dir = dir.join("fresh-joiner");
        std::fs::create_dir_all(&fresh_dir).unwrap();
        let mut joiner = Node::load_snapshot(&snap20_bare, n1.keys.clone()).unwrap();
        joiner.chain.clear();
        joiner.seen_at_height.clear();
        joiner.qc_header_version = 4;
        joiner.qc_start_height = 1;
        joiner.header_mmr_from_height = 4;
        joiner.header_mmr_base_height = 12;
        joiner.checkpoint_epoch_len = 4;
        joiner.ensure_header_mmr(&[fresh_dir]);
        assert!(joiner.v5.mmr_incomplete);
        let req = joiner.header_mmr_backfill_request(10_000).expect("backfill request");
        match req {
            WireMsg::NeedLedgers { from_height, .. } => {
                assert_eq!(from_height, 12, "anchored backfill must start at base_height 12, not 1");
            }
            other => panic!("unexpected backfill msg: {other:?}"),
        }
        let post_anchor_ledgers: Vec<crate::Ledger> = n1
            .chain
            .iter()
            .filter(|l| l.height >= 12)
            .cloned()
            .collect();
        joiner.header_mmr_backfill_feed(&post_anchor_ledgers);
        assert!(!joiner.v5.mmr_incomplete, "anchored peer backfill must complete without height-1 history");
        assert_eq!(joiner.header_mmr.leaves, 9);
        assert_eq!(hex::encode(joiner.header_mmr.root()), ref_root);

        if let Ok(out_path) = std::env::var("FPL_WRITE_ANCHORED_BASE_VECTOR") {
            let vector = serde_json::json!({
                "anchorCheckpoint": {
                    "epoch": cp_anchor.checkpoint.epoch,
                    "height": cp_anchor.checkpoint.height,
                    "mmrSize": cp_anchor.checkpoint.mmr_size,
                    "ledgerHash": cp_anchor.checkpoint.ledger_hash,
                    "headerMmrRoot": cp_anchor.checkpoint.header_mmr_root,
                    "nextCommitteeRoot": cp_anchor.checkpoint.next_checkpoint_committee_root,
                },
                "checkpoint": {
                    "epoch": cp5.checkpoint.epoch,
                    "height": cp5.checkpoint.height,
                    "mmrSize": cp5.checkpoint.mmr_size,
                    "ledgerHash": cp5.checkpoint.ledger_hash,
                    "headerMmrRoot": cp5.checkpoint.header_mmr_root,
                    "nextCommitteeRoot": cp5.checkpoint.next_checkpoint_committee_root,
                },
                "ethWithdrawal": eth_proof,
                "usdcWithdrawal": usdc_proof,
                "ethRefund": refund_proof,
                "refundDepositId": format!("0x{refund_dep_id}"),
            });
            if let Some(parent) = std::path::Path::new(&out_path).parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            std::fs::write(&out_path, serde_json::to_string_pretty(&vector).unwrap() + "\n").unwrap();
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_dest20_finds_active_non_genesis_accounts() {
        let mut net = boot(CryptoScheme::HmacDev, 4);
        let node = net.nodes.get_mut("v1").unwrap();
        node.state.accounts.insert("scottdog".to_string(), crate::AccountState::default());
        let d20 = hex::encode(crate::btc_spv::dest_id20("scottdog"));

        let hit = node.resolve_dest20(&format!("0x{}", d20.to_uppercase()));
        assert_eq!(hit["found"], serde_json::json!(true));
        assert_eq!(hit["account"], serde_json::json!("scottdog"));

        let miss = node.resolve_dest20("0x0000000000000000000000000000000000000000");
        assert_eq!(miss["found"], serde_json::json!(false));

        let bad = node.resolve_dest20("not-hex");
        assert_eq!(bad["found"], serde_json::json!(false));
    }

    #[test]
    fn snapshot_join_keeps_header_mmr_and_repairs_short_mmr_from_peer_snapshot() {
        let dir = std::env::temp_dir().join(format!("fpl-v5-snapjoin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ids: Vec<String> = (1..=6).map(|i| format!("v{i}")).collect();
        let refs: Vec<&str> = ids.iter().map(|s| s.as_str()).collect();
        let users = vec![
            ("alice".to_string(), 1_000_000u64),
            ("bob".to_string(), 1_000_000u64),
        ];
        let mut net = Network::bootstrap(&refs, 1_000, &users, cfg(CryptoScheme::Falcon512));
        for n in net.nodes.values_mut() {
            n.qc_header_version = 4;
            n.qc_start_height = 1;
            n.header_mmr_from_height = 4;
            n.header_mmr_base_height = 6;
            n.checkpoint_epoch_len = 4;
        }
        for i in 0..20u64 {
            step(&mut net, i);
        }
        let src = &net.nodes["v1"];
        let tip = src.tip_height;
        let want = src.header_mmr_expected_leaves(tip).unwrap();
        assert_eq!(src.header_mmr.leaves, want);
        let ref_root = hex::encode(src.header_mmr.root());
        let snap_old = dir.join("snap-old.json");
        // Older snapshot a few blocks back.
        let net2_tip_snap = dir.join("snap-tip.json");
        src.save_snapshot(&net2_tip_snap).unwrap();
        let keys = src.keys.clone();
        let load = || Node::load_snapshot(&net2_tip_snap, keys.clone()).unwrap(); let loaded = load();
        assert!(loaded.v5.snap_loaded.is_some(), "snapshot carries MMR peaks");

        // Fresh joiner: starts at genesis (pre-anchor), then adopts the peer snapshot.
        let mut joiner = Node::load_snapshot(&net2_tip_snap, keys.clone()).unwrap();
        joiner.id = "joiner".into();
        // Fresh process before the join: empty MMR, no journal.
        joiner.header_mmr = Mmr::new(MemStore::default());
        joiner.qc_header_version = 4;
        joiner.qc_start_height = 1;
        joiner.header_mmr_from_height = 4;
        joiner.header_mmr_base_height = 6;
        joiner.checkpoint_epoch_len = 4;
        let jd = dir.join("joiner");
        std::fs::create_dir_all(&jd).unwrap();
        joiner.ensure_header_mmr(&[jd]);
        joiner.adopt_peer_snapshot(loaded);
        assert_eq!(joiner.tip_height, tip);
        assert_eq!(joiner.header_mmr.leaves, want, "adopt must keep the snapshot MMR");
        assert_eq!(hex::encode(joiner.header_mmr.root()), ref_root);
        assert!(!joiner.v5.mmr_incomplete);

        // Already-stuck node at tip: MMR lost (as after the old adopt), snapshot
        // not adoptable because it is not ahead. Import repairs it.
        joiner.header_mmr = Mmr::new(MemStore::default());
        joiner.v5.mmr_incomplete = false; // old adopt left the flag clear
        assert!(joiner.header_mmr_short());
        let loaded = load(); assert!(!joiner.peer_snapshot_adoptable(loaded.tip_height));
        assert!(joiner.import_header_mmr_from_snapshot(&loaded));
        assert_eq!(hex::encode(joiner.header_mmr.root()), ref_root);
        assert!(!joiner.v5.mmr_incomplete);

        // Wrong base is refused.
        joiner.header_mmr = Mmr::new(MemStore::default());
        joiner.header_mmr_base_height = 7;
        assert!(!joiner.import_header_mmr_from_snapshot(&loaded));
        joiner.header_mmr_base_height = 6;

        // Snapshot without peaks cannot repair.
        let mut bare: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&net2_tip_snap).unwrap()).unwrap();
        bare.as_object_mut().unwrap().remove("header_mmr");
        let bare_path = dir.join("bare.json");
        std::fs::write(&bare_path, serde_json::to_vec(&bare).unwrap()).unwrap();
        let bare_loaded = Node::load_snapshot(&bare_path, keys.clone()).unwrap();
        assert!(!joiner.import_header_mmr_from_snapshot(&bare_loaded));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn separate_evm_bridges_eth_pq_and_base_isolation() {
        // Activate separate EVM bridges at height 2 for this test thread.
        crate::params_v2::TEST_SEPARATE_EVM_BRIDGES_HEIGHT.with(|c| c.set(Some(2)));
        struct Guard;
        impl Drop for Guard {
            fn drop(&mut self) {
                crate::params_v2::TEST_SEPARATE_EVM_BRIDGES_HEIGHT.with(|c| c.set(None));
            }
        }
        let _g = Guard;

        let mut cfg = crate::ChainConfig::default();
        cfg.network_id = 9101;
        let mut node = Node::new("n0", cfg, crate::crypto::KeyRing::default(), &[]);
        node.qc_header_version = 4;
        node.qc_start_height = 1;
        node.header_mmr_from_height = 1;
        node.tip_height = 1; // next height = 2 (active)

        let alice_dest = hex::encode(crate::btc_spv::dest_id20("alice"));
        let sender = "0x1111111111111111111111111111111111111111";

        // 1. Base deposit must mint BASE_ETH / BASE_USDC.
        // A legacy-named deposit from the Base watcher (e.g. queued across activation)
        // is mapped to the Base-only asset, never to Ethereum-backed ETH.
        let bob_dest = hex::encode(crate::btc_spv::dest_id20("bob"));
        node.base_deposit("watcher-eth", "ETH", &"11".repeat(32), sender, &bob_dest, "bob", 500, 100, 10, "0x01")
            .expect("legacy-named Base deposit maps to BASE_ETH");
        assert_eq!(node.defi.asset_bal("bob", "BASE_ETH"), 500);
        assert_eq!(node.defi.asset_bal("bob", "ETH"), 0);
        assert!(node
            .base_deposit("watcher-eth", "BTC", &"13".repeat(32), sender, &alice_dest, "alice", 500, 100, 10, "0x01")
            .is_err());
        node.base_deposit("watcher-eth", "BASE_ETH", &"12".repeat(32), sender, &alice_dest, "alice", 500, 100, 10, "0x02")
            .expect("BASE_ETH deposit mints");
        node.base_deposit("watcher-eth", "BASE_USDC", &"13".repeat(32), sender, &alice_dest, "alice", 250, 100, 11, "0x03")
            .expect("BASE_USDC deposit mints");
        assert_eq!(node.defi.asset_bal("alice", "BASE_ETH"), 500);
        assert_eq!(node.defi.asset_bal("alice", "BASE_USDC"), 250);
        assert_eq!(node.defi.asset_bal("alice", "ETH"), 0);

        // 2. Ethereum PQ deposit must mint ETH / USDC (and reject BASE_ETH)
        assert!(node
            .eth_pq_deposit("watcher-eth", "BASE_ETH", &"21".repeat(32), sender, &alice_dest, "alice", 700, 100, 20, "0x04")
            .is_err());
        node.eth_pq_deposit("watcher-eth", "ETH", &"22".repeat(32), sender, &alice_dest, "alice", 700, 100, 20, "0x05")
            .expect("ETH pq deposit mints");
        node.eth_pq_deposit("watcher-eth", "USDC", &"23".repeat(32), sender, &alice_dest, "alice", 300, 100, 21, "0x06")
            .expect("USDC pq deposit mints");
        assert_eq!(node.defi.asset_bal("alice", "ETH"), 700);
        assert_eq!(node.defi.asset_bal("alice", "USDC"), 300);

        // 3. Withdrawals stay strictly isolated: BaseWithdraw burns only BASE_ETH/BASE_USDC,
        //    EthPqWithdraw burns only ETH/USDC, and their claim leaves carry distinct prefixes.
        assert!(node.base_withdraw("ETH", "alice", 100, sender).is_err());
        assert!(node.eth_pq_withdraw("BASE_ETH", "alice", 100, sender).is_err());

        let base_note = node.base_withdraw("BASE_ETH", "alice", 200, sender).expect("base withdraw BASE_ETH");
        let eth_note = node.eth_pq_withdraw("ETH", "alice", 400, sender).expect("eth pq withdraw ETH");

        assert_eq!(node.defi.asset_bal("alice", "BASE_ETH"), 300);
        assert_eq!(node.defi.asset_bal("alice", "ETH"), 300);
        assert!(node.bridge.base_claims.contains_key(&base_note));
        assert!(node.bridge.eth_pq_claims.contains_key(&eth_note));
        assert_ne!(
            node.bridge.base_claims[&base_note].leaf_hex,
            node.bridge.eth_pq_claims[&eth_note].leaf_hex
        );

        // Verify claim leaves in evm_claim_leaves include both ETH and BASE_ETH rails!
        let leaves = crate::lc::evm_claim_leaves(&node.bridge);
        assert_eq!(leaves.len(), 2);
    }

    #[test]
    fn separate_evm_activation_migrates_outstanding_base_balances_once() {
        struct Guard;
        impl Drop for Guard {
            fn drop(&mut self) {
                crate::params_v2::TEST_SEPARATE_EVM_BRIDGES_HEIGHT.with(|c| c.set(None));
            }
        }
        let _g = Guard;
        crate::params_v2::TEST_SEPARATE_EVM_BRIDGES_HEIGHT.with(|c| c.set(Some(100)));
        let mut cfg = crate::ChainConfig::default();
        cfg.network_id = 9101;
        let mut node = Node::new("n0", cfg, crate::crypto::KeyRing::default(), &[]);
        node.qc_header_version = 4;
        node.qc_start_height = 1;
        node.header_mmr_from_height = 1;
        node.tip_height = 10;

        let alice_dest = hex::encode(crate::btc_spv::dest_id20("alice"));
        let sender = "0x1111111111111111111111111111111111111111";
        let unit = 100_000_000_000_000u64; // 0.0001 ETH
        // Independent Ethereum-backed balance must remain ETH.
        node.defi.credit_asset("alice", "ETH", 20 * unit);
        for id in ["31", "32"] {
            node.base_deposit("watcher-eth", "ETH", &id.repeat(32), sender, &alice_dest, "alice", 5 * unit, 100, 10, "0x01").unwrap();
        }
        node.base_deposit("watcher-eth", "USDC", &"33".repeat(32), sender, &alice_dest, "alice", 900, 100, 10, "0x03").unwrap();
        node.base_withdraw("ETH", "alice", 5 * unit, sender).unwrap();
        node.base_withdraw("ETH", "alice", 2 * unit, sender).unwrap();
        node.base_withdraw("USDC", "alice", 100, sender).unwrap();
        let old_claims = node.bridge.base_claims.clone();

        let mut bridge = node.bridge.clone();
        let mut defi = node.defi.clone();
        node.separate_evm_ledger_hook(&mut bridge, &mut defi, 99);
        assert!(!bridge.separate_evm_migrated);
        assert_eq!(defi.asset_bal("alice", "BASE_ETH"), 0);

        node.separate_evm_ledger_hook(&mut bridge, &mut defi, 100);
        assert_eq!(defi.asset_bal("alice", "BASE_ETH"), 3 * unit);
        assert_eq!(defi.asset_bal("alice", "ETH"), 20 * unit);
        assert_eq!(defi.asset_bal("alice", "BASE_USDC"), 800);
        assert_eq!(defi.asset_bal("alice", "USDC"), 0);
        assert_eq!(bridge.base_claims, old_claims);

        // Later blocks must not convert newly deposited Ethereum funds.
        defi.credit_asset("alice", "ETH", 7 * unit);
        defi.debit_asset("alice", "BASE_ETH", unit).unwrap();
        node.separate_evm_ledger_hook(&mut bridge, &mut defi, 101);
        assert_eq!(defi.asset_bal("alice", "ETH"), 27 * unit);
        assert_eq!(defi.asset_bal("alice", "BASE_ETH"), 2 * unit);
    }

    #[test]
    fn separate_evm_migration_caps_transferred_balances() {
        use crate::bridge::{BaseDepositResolution, BridgeState};
        let mut bridge = BridgeState::default();
        let mut defi = crate::defi::DefiState::default();
        bridge.base_deposits.insert("01".repeat(32), BaseDepositResolution::Mint {
            asset: "ETH".into(), amount: 100, credit_to: "alice".into(),
            base_block: 1, tx_hash: String::new(),
        });
        defi.credit_asset("alice", "ETH", 40);
        defi.credit_asset("bob", "ETH", 60);
        bridge.migrate_separate_evm_balances(&mut defi);
        assert_eq!(defi.asset_bal("alice", "ETH"), 0);
        assert_eq!(defi.asset_bal("alice", "BASE_ETH"), 40);
        assert_eq!(defi.asset_bal("bob", "ETH"), 60);
    }

}
