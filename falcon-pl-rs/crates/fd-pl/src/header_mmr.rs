// FM-35 local prototype (not for production): SHA-256 header MMR.
// FM-35 prototype: append-only SHA-256 Merkle Mountain Range over Falcon header hashes.
// Local experiment only; not wired into any node.
//
// Node layout ("post-order index"): every stored node gets a position 0,1,2,... in the order it is created.
// Leaf i (0-based) is appended; then while the new node's left sibling completes a pair, a parent is created.
// Storage keeps every node so inclusion proofs for any historical leaf can be served.
//
// Domain separation:
//   leaf node   = sha256(0x00 || height_be64 || ledger_hash)
//   inner node  = sha256(0x01 || left || right)
//   peak bag    = fold from the right: acc = sha256(0x02 || peak || acc), starting from acc = sha256(0x02 || size_be64)
// The root committed in a header at height h is the MMR over leaves 0..h-1 (all earlier headers), so a header never
// has to commit to itself.

pub type H = [u8; 32];

#[inline]
pub fn sha(parts: &[&[u8]]) -> H {
    let mut v = Vec::with_capacity(parts.iter().map(|p| p.len()).sum());
    for p in parts { v.extend_from_slice(p); }
    crate::crypto::sha256_raw(&v)
}

pub fn leaf_node(height: u64, ledger_hash: &H) -> H {
    sha(&[&[0x00], &height.to_be_bytes(), ledger_hash])
}
pub fn inner_node(l: &H, r: &H) -> H {
    sha(&[&[0x01], l, r])
}

/// Backing store for nodes.
pub trait Store {
    fn push(&mut self, h: H);
    fn get(&self, pos: u64) -> H;
    fn len(&self) -> u64;
    fn bytes(&self) -> u64;
}

#[derive(Debug, Default)]
pub struct MemStore { pub v: Vec<H> }
impl Store for MemStore {
    fn push(&mut self, h: H) { self.v.push(h); }
    fn get(&self, pos: u64) -> H { self.v[pos as usize] }
    fn len(&self) -> u64 { self.v.len() as u64 }
    fn bytes(&self) -> u64 { (self.v.capacity() * 32) as u64 }
}

/// Flat append-only file, read back with pread. Keeps no nodes in RAM.
pub struct FileStore { f: std::fs::File, n: u64, path: std::path::PathBuf }
impl FileStore {
    pub fn create(path: &std::path::Path) -> std::io::Result<Self> {
        let f = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(true).open(path)?;
        Ok(Self { f, n: 0, path: path.to_path_buf() })
    }
    pub fn sync(&self) -> std::io::Result<()> { self.f.sync_data() }
    pub fn disk_bytes(&self) -> u64 { std::fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0) }
}
impl Store for FileStore {
    fn push(&mut self, h: H) {
        use std::os::unix::fs::FileExt;
        self.f.write_all_at(&h, self.n * 32).expect("write");
        self.n += 1;
    }
    fn get(&self, pos: u64) -> H {
        use std::os::unix::fs::FileExt;
        let mut o = [0u8; 32];
        self.f.read_exact_at(&mut o, pos * 32).expect("read");
        o
    }
    fn len(&self) -> u64 { self.n }
    fn bytes(&self) -> u64 { self.n * 32 }
}

#[derive(Debug)]
pub struct Mmr<S: Store> {
    pub store: S,
    pub leaves: u64,
    /// positions of the peaks, tallest (leftmost) first
    pub peaks: Vec<u64>,
    /// hashes of the peaks, same order (small cache so root needs no reads)
    pub peak_hashes: Vec<H>,
}

impl<S: Store> Mmr<S> {
    pub fn new(store: S) -> Self { Self { store, leaves: 0, peaks: vec![], peak_hashes: vec![] } }

    /// Append header `height` (== current leaf count) with its ledger_hash. Returns new root.
    pub fn append(&mut self, height: u64, ledger_hash: &H) -> H {
        assert_eq!(height, self.leaves, "append-only, contiguous heights");
        let mut node = leaf_node(height, ledger_hash);
        self.store.push(node);
        let mut pos = self.store.len() - 1;
        // number of merges = number of trailing ones in the leaf count before this append
        let mut k = self.leaves;
        while k & 1 == 1 {
            let left_pos = self.peaks.pop().expect("peak");
            let left = self.peak_hashes.pop().expect("peak hash");
            node = inner_node(&left, &node);
            self.store.push(node);
            pos = self.store.len() - 1;
            let _ = left_pos;
            k >>= 1;
        }
        self.peaks.push(pos);
        self.peak_hashes.push(node);
        self.leaves += 1;
        self.root()
    }

    pub fn root(&self) -> H {
        bag(self.leaves, &self.peak_hashes)
    }

    /// Inclusion proof for leaf `i` in the current MMR (size = leaves).
    pub fn prove(&self, i: u64) -> Proof {
        assert!(i < self.leaves);
        // find the mountain containing leaf i: walk peaks left to right
        let mut start = 0u64; // first leaf of mountain
        let mut mtn = 0usize;
        let sizes = mountain_sizes(self.leaves);
        for (j, s) in sizes.iter().enumerate() {
            if i < start + s { mtn = j; break; }
            start += s;
        }
        let height = sizes[mtn].trailing_zeros() as usize;
        // positions: compute leaf position of leaf i = i + number of internal nodes created before it = 2*i - popcount(i)
        let mut idx = i;
        let mut pos = 2 * i - (i.count_ones() as u64);
        let mut sibs = Vec::with_capacity(height);
        let mut is_right = Vec::with_capacity(height);
        for h in 0..height {
            // at height h, node covers 2^h leaves. sibling is left if idx is odd.
            if idx & 1 == 1 {
                // current is right child: left sibling subtree has 2^(h+1)-1 nodes, and sits just before current subtree
                let sib_pos = pos - ((1u64 << (h + 1)) - 1);
                sibs.push(self.store.get(sib_pos));
                is_right.push(true);
                pos += 1; // post-order: parent sits right after the right child's subtree root
            } else {
                // current is left child: right sibling subtree follows current subtree; parent follows right sibling
                let sib_pos = pos + ((1u64 << (h + 1)) - 1);
                sibs.push(self.store.get(sib_pos));
                is_right.push(false);
                pos = sib_pos + 1; // post-order: parent sits right after the right sibling subtree root
            }
            idx >>= 1;
        }
        let mut others = Vec::new();
        for (j, p) in self.peaks.iter().enumerate() { if j != mtn { others.push(self.store.get(*p)); } }
        if std::env::var("DBG").is_ok() { eprintln!("prove {i} mtn {mtn} height {height} sizes {sizes:?}"); }
        Proof { size: self.leaves, index: i, siblings: sibs, is_right, peak_index: mtn, other_peaks: others }
    }
}

#[derive(Clone, Debug)]
pub struct Proof {
    pub size: u64,
    pub index: u64,
    pub siblings: Vec<H>,
    pub is_right: Vec<bool>,
    pub peak_index: usize,
    pub other_peaks: Vec<H>,
}

impl Proof {
    pub fn bytes_len(&self) -> usize { 32 * (self.siblings.len() + self.other_peaks.len()) }
    pub fn verify(&self, height: u64, ledger_hash: &H, root: &H) -> bool {
        if height != self.index || self.index >= self.size { return false; }
        // mountain must be the right one for this index
        let sizes = mountain_sizes(self.size);
        let mut start = 0u64; let mut mtn = usize::MAX;
        for (j, s) in sizes.iter().enumerate() { if self.index < start + s { mtn = j; break; } start += s; }
        if mtn != self.peak_index || self.siblings.len() != sizes[mtn].trailing_zeros() as usize { return false; }
        if self.other_peaks.len() + 1 != sizes.len() { return false; }
        let mut node = leaf_node(height, ledger_hash);
        let mut idx = self.index;
        for (s, r) in self.siblings.iter().zip(self.is_right.iter()) {
            node = if *r { inner_node(s, &node) } else { inner_node(&node, s) };
            idx >>= 1;
        }
        let mut peaks = Vec::with_capacity(sizes.len());
        let mut it = self.other_peaks.iter();
        for j in 0..sizes.len() { if j == mtn { peaks.push(node); } else { peaks.push(*it.next().unwrap()); } }
        bag(self.size, &peaks) == *root
    }
}

pub fn bag(size: u64, peaks: &[H]) -> H {
    let mut acc = sha(&[&[0x02], &size.to_be_bytes()]);
    for p in peaks.iter().rev() { acc = sha(&[&[0x02], p, &acc]); }
    acc
}

/// sizes (leaf counts) of the mountains, largest first = bits set in size
pub fn mountain_sizes(size: u64) -> Vec<u64> {
    let mut v = vec![];
    for b in (0..64).rev() { if size & (1 << b) != 0 { v.push(1 << b); } }
    v
}

/// Independent reference: recompute root from leaves only (for tests).
pub fn reference_root(leaves: &[(u64, H)]) -> H {
    let n = leaves.len() as u64;
    let mut peaks = vec![];
    let nodes: Vec<H> = leaves.iter().map(|(h, x)| leaf_node(*h, x)).collect();
    let mut start = 0usize;
    for s in mountain_sizes(n) {
        let s = s as usize;
        peaks.push(ref_mtn(&nodes[start..start + s]));
        start += s;
    }
    bag(n, &peaks)
}
fn ref_mtn(v: &[H]) -> H {
    if v.len() == 1 { return v[0]; }
    let m = v.len() / 2;
    inner_node(&ref_mtn(&v[..m]), &ref_mtn(&v[m..]))
}

// ---- FM-35 prototype hook: env FM35_MMR=mem|file turns it on; FM35_MMR_DIR sets the file dir. ----
use std::sync::Mutex;
use std::time::Instant;

enum AnyStore { Mem(MemStore), File(FileStore) }
impl Store for AnyStore {
    fn push(&mut self, h: H) { match self { AnyStore::Mem(s) => s.push(h), AnyStore::File(s) => s.push(h) } }
    fn get(&self, pos: u64) -> H { match self { AnyStore::Mem(s) => s.get(pos), AnyStore::File(s) => s.get(pos) } }
    fn len(&self) -> u64 { match self { AnyStore::Mem(s) => s.len(), AnyStore::File(s) => s.len() } }
    fn bytes(&self) -> u64 { match self { AnyStore::Mem(s) => s.bytes(), AnyStore::File(s) => s.bytes() } }
}

struct Hook { base: Option<u64>, on: Option<bool>, m: Mmr<AnyStore>, ns: Vec<u64>, accept_ns: Vec<u64>, logged: Vec<(u64, String, String)> }
static HOOK: Mutex<Option<Hook>> = Mutex::new(None);

fn fresh() -> Hook { Hook { base: None, on: None, m: Mmr::new(AnyStore::Mem(MemStore::default())), ns: vec![], accept_ns: vec![], logged: vec![] } }

fn enabled(h: &mut Hook) -> bool {
    if h.on.is_none() {
        let mode = std::env::var("FM35_MMR").unwrap_or_default();
        h.on = Some(mode == "mem" || mode == "file");
        if mode == "file" {
            let dir = std::env::var("FM35_MMR_DIR").unwrap_or_else(|_| "/workspace/fm35/demo".into());
            let p = std::path::Path::new(&dir).join(format!("hook-{}.mmr", std::process::id()));
            h.m = Mmr::new(AnyStore::File(FileStore::create(&p).expect("mmr file")));
        }
    }
    h.on.unwrap()
}

fn hx(b: &H) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }

/// Called right after a ledger is committed to this node's chain.
pub fn on_commit(_node_id: &str, height: u64, ledger_hash_hex: &str) {
    let mut g = HOOK.lock().unwrap();
    let h = g.get_or_insert_with(fresh);
    if !enabled(h) { return; }
    let base = *h.base.get_or_insert(height);
    if height < base || height - base != h.m.leaves { return; } // already appended (another node commits the same height) or gap
    let height = height - base; // leaf index
    let lh = crate::qc_header::parse32(ledger_hash_hex).expect("ledger hash");
    let t = Instant::now();
    let root = h.m.append(height, &lh);
    h.ns.push(t.elapsed().as_nanos() as u64);
    h.logged.push((height, ledger_hash_hex.to_string(), hx(&root)));
}

pub fn note_accept(ns: u64) {
    let mut g = HOOK.lock().unwrap();
    let h = g.get_or_insert_with(fresh);
    if !enabled(h) { return; }
    h.accept_ns.push(ns);
}

pub fn report(tag: &str) {
    let g = HOOK.lock().unwrap();
    let Some(h) = g.as_ref() else { println!("FM35 {tag}: hook never enabled"); return; };
    if h.on != Some(true) { println!("FM35 {tag}: MMR off"); return; }
    let mut ns = h.ns.clone(); ns.sort();
    let mean = if ns.is_empty() { 0.0 } else { ns.iter().sum::<u64>() as f64 / ns.len() as f64 };
    let mut an = h.accept_ns.clone(); an.sort();
    let amean = if an.is_empty() { 0.0 } else { an.iter().sum::<u64>() as f64 / an.len() as f64 };
    let p = |v: &Vec<u64>, q: f64| if v.is_empty() { 0 } else { v[((v.len() - 1) as f64 * q) as usize] };
    println!("FM35 {tag}: appended {} leaves, nodes {}, store bytes {}, root {}", h.m.leaves, h.m.store.len(), h.m.store.bytes(), hx(&h.m.root()));
    println!("FM35 {tag}: append+root ns mean {:.0} p50 {} p99 {} max {}; accept_ledger calls {} mean ns {:.0} p50 {} p99 {}",
        mean, p(&ns, 0.5), p(&ns, 0.99), p(&ns, 1.0), an.len(), amean, p(&an, 0.5), p(&an, 0.99));
    if let Ok(path) = std::env::var("FM35_MMR_LOG") {
        let mut s = String::new();
        for (hh, lh, r) in &h.logged { s.push_str(&format!("{hh} {lh} {r}\n")); }
        let _ = std::fs::write(path, s);
    }
}
