//! The index as it is right now: the immutable base, a bitset of base
//! entries that are gone, and a small overlay of entries added since.
//!
//! Every FSEvents directory event is handled the same way: list that one
//! directory and diff it against what we have. The diff is idempotent, so
//! replaying history, duplicate events, and events that race a compaction
//! are all harmless.

use crate::index::{Index, enc_size};
use crate::walk::{self, FLAG_MOUNT, KIND_DIR, Listing, NONE, RawEnt};
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Clone, Copy)]
pub struct OEnt {
    pub kind: u8,
    pub size: u64,
    pub mtime: u32,
    /// `index::name_mask` of the entry's name, so a search rejects most of
    /// the overlay with one AND.
    pub mask: u64,
    /// Location prior of the nearest folder the base knows (set on insert).
    pub prior: i8,
    /// Its slot in `Live::flat` (set on insert).
    slot: u32,
}

impl OEnt {
    /// `path` may be the whole path or just the name.
    pub fn new(path: &[u8], kind: u8, size: u64, mtime: u32) -> OEnt {
        let name = &path[path.iter().rposition(|&b| b == b'/').map_or(0, |p| p + 1)..];
        OEnt { kind, size, mtime, mask: crate::index::name_mask(name), prior: 0, slot: 0 }
    }
}

/// The overlay laid out for searches: every entry's name mask in one array
/// to scan (walking the map cost ~7 ns an entry, 0.35 ms a search at 50k
/// entries), its path and value in the same slot. A removed entry's slot
/// is reused; until then its mask is 0, which no name has.
#[derive(Default)]
pub struct Flat {
    pub masks: Vec<u64>,
    pub items: Vec<(Vec<u8>, OEnt)>,
    free: Vec<u32>,
}

impl Flat {
    fn set(&mut self, path: &[u8], e: OEnt) {
        let s = e.slot as usize;
        if s == self.masks.len() {
            self.masks.push(0);
            self.items.push((Vec::new(), e));
        }
        self.masks[s] = e.mask;
        if self.items[s].0 != path {
            self.items[s].0 = path.to_vec();
        }
        self.items[s].1 = e;
    }

    fn clear(&mut self, e: OEnt) {
        self.masks[e.slot as usize] = 0;
        self.items[e.slot as usize].0 = Vec::new();
        self.free.push(e.slot);
    }
}

pub struct Live {
    pub base: Index,
    dead: Vec<u64>,
    pub dead_count: usize,
    /// Base directories whose hidden flag has changed. Replacing the directory
    /// with an overlay entry would disconnect its indexed children.
    hidden_flips: HashSet<u32>,
    pub over: BTreeMap<Vec<u8>, OEnt>,
    /// `over` laid out for searches.
    pub flat: Flat,
    /// Last FSEvents id fully applied.
    pub event_id: u64,
    /// Paths of directories added or removed since last drained; the
    /// content index re-syncs these whole subtrees.
    pub trees: Vec<Vec<u8>>,
    /// The last name search's scored names, reused while you type.
    pub names_cache: crate::query::NameCache,
    /// Wall-clock second up to which every change is known applied.
    pub synced_at: u32,
    /// Overlay folder -> prior of its nearest base folder.
    priors: HashMap<Vec<u8>, i8>,
}

/// What `Live::fetch` read from disk for one folder update.
pub struct Fetched {
    path: Vec<u8>,
    recursive: bool,
    blocked: bool,
    attrs: Option<OEnt>,
    listing: Option<Listing>,
    scans: HashMap<Vec<u8>, Vec<Listing>>,
}

pub enum Applied {
    Done,
    /// The whole disk needs rescanning (history lost at the root).
    Rebuild,
}

impl Live {
    pub fn new(base: Index) -> Live {
        base.prefault();
        Live::lazy(base)
    }

    /// `new` without faulting the index in first: a restart's first search
    /// runs on it as mapped, and `Index::prefault` follows.
    pub fn lazy(base: Index) -> Live {
        let words = base.n.div_ceil(64);
        let event_id = base.event_id;
        let synced_at = base.synced_at;
        Live {
            base,
            dead: vec![0; words],
            dead_count: 0,
            hidden_flips: HashSet::new(),
            over: BTreeMap::new(),
            flat: Flat::default(),
            event_id,
            trees: Vec::new(),
            names_cache: Default::default(),
            synced_at,
            priors: HashMap::new(),
        }
    }

    /// Put an entry in the overlay, stamping the prior it ranks with.
    fn put(&mut self, path: Vec<u8>, mut e: OEnt) {
        let cut = path.iter().rposition(|&b| b == b'/').unwrap_or(0);
        e.prior = match self.priors.get(&path[..cut]) {
            Some(&p) => p,
            None => {
                let mut up = &path[..cut];
                let mut prior = 0;
                while !up.is_empty() {
                    if let Some(d) = self.base.lookup(up).and_then(|e| self.base.dir_of(e)) {
                        prior = self.base.dir_prior()[d as usize];
                        break;
                    }
                    up = &up[..up.iter().rposition(|&b| b == b'/').unwrap_or(0)];
                }
                self.priors.insert(path[..cut].to_vec(), prior);
                prior
            }
        };
        e.slot = match self.over.get(&path) {
            Some(old) => old.slot,
            None => self.flat.free.pop().unwrap_or(self.flat.masks.len() as u32),
        };
        self.flat.set(&path, e);
        self.over.insert(path, e);
    }

    #[inline]
    pub fn is_dead(&self, i: u32) -> bool {
        self.dead[i as usize >> 6] & (1 << (i & 63)) != 0
    }

    /// Current kind and flags of a live base entry.
    #[inline]
    pub fn kind(&self, i: usize) -> u8 {
        let kind = self.base.kind(i);
        if kind & 3 == KIND_DIR && self.hidden_flips.contains(&(i as u32)) { kind ^ walk::FLAG_HIDDEN } else { kind }
    }

    pub(crate) fn pending(&self) -> usize {
        self.over.len() + self.dead_count + self.hidden_flips.len()
    }

    fn kill(&mut self, i: u32) {
        let w = &mut self.dead[i as usize >> 6];
        if *w & (1 << (i & 63)) == 0 {
            *w |= 1 << (i & 63);
            self.dead_count += 1;
            self.hidden_flips.remove(&i);
        }
    }

    fn kill_subtree(&mut self, e: u32) {
        self.kill(e);
        if let Some(d) = self.base.dir_of(e) {
            let (a, b) = (self.base.dir_start(d as usize), self.base.dir_end(d as usize));
            for i in a..b {
                self.kill(i);
            }
        }
    }

    fn drop_over_subtree(&mut self, path: &[u8]) {
        if let Some(o) = self.over.remove(path) {
            self.flat.clear(o);
        }
        let (lo, hi) = subtree_bounds(path);
        let keys: Vec<Vec<u8>> = self.over.range::<Vec<u8>, _>(&lo..&hi).map(|(k, _)| k.clone()).collect();
        for k in keys {
            if let Some(o) = self.over.remove(&k) {
                self.flat.clear(o);
            }
        }
        // Priors are keyed by folder, and a folder need not be in `over`.
        self.priors.retain(|k, _| k.as_slice() != path && !(lo.as_slice()..hi.as_slice()).contains(&k.as_slice()));
    }

    /// Alive base entry for a path, if the base has one.
    fn base_alive(&self, path: &[u8]) -> Option<u32> {
        self.base.lookup(path).filter(|&e| !self.is_dead(e))
    }

    fn remove_path(&mut self, path: &[u8]) {
        self.trees.push(path.to_vec());
        if let Some(e) = self.base_alive(path) {
            self.kill_subtree(e);
        }
        self.drop_over_subtree(path);
    }

    /// Bring one directory (or, with `recursive`, its whole subtree) in line
    /// with the disk.
    pub fn apply_dir(&mut self, path: &[u8], recursive: bool) -> Applied {
        let f = self.fetch(path, recursive);
        self.apply(f)
    }

    /// The disk half of `apply_dir`: list the folder (or stat it) and scan
    /// any folder that will be new to the index. Needs only `&self`, so the
    /// caller does this under a read lock and searches keep answering.
    pub fn fetch(&self, path: &[u8], recursive: bool) -> Fetched {
        let p = normalize(path);
        let mut f = Fetched { path: p, recursive, blocked: false, attrs: None, listing: None, scans: HashMap::new() };
        // Not even an lstat inside folders we may not touch.
        if walk::blocked(&f.path) {
            f.blocked = true;
            return f;
        }
        if recursive {
            if f.path != b"/" {
                f.attrs = lstat(&f.path);
                // Flagged as a scan would, so the mounted volume isn't crawled.
                if let Some(a) = f.attrs.as_mut().filter(|a| a.kind & 3 == KIND_DIR && walk::is_mount(&f.path)) {
                    a.kind |= FLAG_MOUNT;
                }
                if f.attrs.is_some_and(|a| a.kind & 3 == KIND_DIR && a.kind & FLAG_MOUNT == 0) {
                    f.scans.insert(f.path.clone(), walk::scan(&f.path, 4));
                }
            }
            return f;
        }
        let Some(listing) = walk::list_one(&f.path) else {
            f.attrs = lstat(&f.path);
            return f;
        };
        // Children that will be added as folders get their subtree scanned now.
        let cur = self.current_children(&f.path);
        for r in &listing.ents {
            if r.kind & 3 != KIND_DIR || r.kind & FLAG_MOUNT != 0 {
                continue;
            }
            let name = &listing.names[r.name_off as usize..][..r.name_len as usize];
            let was_dir = match cur.get(name) {
                Some(Some(c)) => self.base.kind(*c as usize) & 3 == KIND_DIR,
                Some(None) => self.over.get(&join(&f.path, name)).is_some_and(|o| o.kind & 3 == KIND_DIR),
                None => false,
            };
            if !was_dir {
                let child = join(&f.path, name);
                let ls = walk::scan(&child, 4);
                f.scans.insert(child, ls);
            }
        }
        f.listing = Some(listing);
        f
    }

    /// Children the index holds for `p`: name -> base entry, or None for an
    /// overlay entry.
    fn current_children(&self, p: &[u8]) -> HashMap<Vec<u8>, Option<u32>> {
        let mut cur: HashMap<Vec<u8>, Option<u32>> = HashMap::new();
        if let Some(d) = self.base_alive(p).and_then(|e| self.base.dir_of(e)) {
            for c in self.base.children(d) {
                if !self.is_dead(c as u32) {
                    cur.insert(self.base.name(c).to_vec(), Some(c as u32));
                }
            }
        }
        let (lo, hi) = subtree_bounds(p);
        let plen = lo.len();
        for k in self.over.range(lo..hi).map(|(k, _)| k) {
            if !k[plen..].contains(&b'/') {
                cur.insert(k[plen..].to_vec(), None);
            }
        }
        cur
    }

    /// Child names under `p` that have descendant overlay entries even though
    /// `p/<name>` itself is absent from both `base` and `over` (e.g. a child
    /// directory flushed before its parent).
    fn orphan_children(&self, p: &[u8], cur: &HashMap<Vec<u8>, Option<u32>>) -> HashSet<Vec<u8>> {
        let mut orphans = HashSet::new();
        let (lo, hi) = subtree_bounds(p);
        let plen = lo.len();
        let mut last: Option<&[u8]> = None;
        for k in self.over.range(lo..hi).map(|(k, _)| k) {
            let rest = &k[plen..];
            if let Some(slash) = rest.iter().position(|&b| b == b'/') {
                let comp = &rest[..slash];
                if last != Some(comp) {
                    last = Some(comp);
                    if !cur.contains_key(comp) {
                        orphans.insert(comp.to_vec());
                    }
                }
            }
        }
        orphans
    }

    /// The memory half of `apply_dir`: diff what `fetch` read into the index.
    pub fn apply(&mut self, mut f: Fetched) -> Applied {
        if f.blocked {
            return Applied::Done;
        }
        let p = std::mem::take(&mut f.path);
        if f.recursive {
            if p == b"/" {
                return Applied::Rebuild;
            }
            self.remove_path(&p);
            if let Some(attrs) = f.attrs {
                let scan = f.scans.remove(&p);
                self.add_new(p, attrs, scan);
            }
            return Applied::Done;
        }
        let Some(listing) = f.listing else {
            match f.attrs {
                None => self.remove_path(&p),
                Some(attrs) if attrs.kind & 3 != KIND_DIR => {
                    // Replaced by a non-dir without a parent event: drop the
                    // stale dir subtree and record the new entry (never wipe on
                    // KIND_DIR, where list_one can fail on EACCES/EMFILE).
                    let was_dir = self.base_alive(&p).is_some_and(|e| self.base.kind(e as usize) & 3 == KIND_DIR)
                        || self.over.get(&p).is_some_and(|o| o.kind & 3 == KIND_DIR)
                        || {
                            let (lo, hi) = subtree_bounds(&p);
                            self.over.range(lo..hi).next().is_some()
                        };
                    if was_dir {
                        self.remove_path(&p);
                        self.add_new(p, attrs, None);
                    }
                }
                Some(_) => {}
            }
            return Applied::Done;
        };
        let mut cur = self.current_children(&p);
        let mut orphans = self.orphan_children(&p, &cur);
        for r in &listing.ents {
            let name = &listing.names[r.name_off as usize..][..r.name_len as usize];
            let child = join(&p, name);
            let now = OEnt::new(name, r.kind, r.size, r.mtime);
            match cur.remove(name) {
                None => {
                    if orphans.remove(name) {
                        self.trees.push(child.clone());
                        self.drop_over_subtree(&child);
                    }
                    let scan = f.scans.remove(&child);
                    self.add_new(child, now, scan)
                }
                Some(Some(c)) => {
                    let c = c as usize;
                    let was_kind = self.base.kind(c);
                    if was_kind & 3 != now.kind & 3 {
                        // A folder no more: what was added in it goes too.
                        if was_kind & 3 == KIND_DIR {
                            self.trees.push(child.clone());
                            self.drop_over_subtree(&child);
                        }
                        self.kill_subtree(c as u32);
                        let scan = f.scans.remove(&child);
                        self.add_new(child, now, scan);
                    } else if now.kind & 3 == KIND_DIR {
                        if (was_kind ^ now.kind) & walk::FLAG_HIDDEN != 0 {
                            self.hidden_flips.insert(c as u32);
                        } else {
                            self.hidden_flips.remove(&(c as u32));
                        }
                    } else if was_kind != now.kind || self.base.size_raw(c) != enc_size(now.size) || self.base.mtime(c) != now.mtime {
                        self.kill(c as u32);
                        self.put(child, now);
                    }
                }
                Some(None) => {
                    let old = self.over[&child];
                    if old.kind & 3 != now.kind & 3 {
                        if old.kind & 3 == KIND_DIR {
                            self.trees.push(child.clone());
                        }
                        self.drop_over_subtree(&child);
                        let scan = f.scans.remove(&child);
                        self.add_new(child, now, scan);
                    } else if (old.kind, old.size, old.mtime) != (now.kind, now.size, now.mtime) {
                        self.put(child, now);
                    }
                }
            }
        }
        for (name, c) in cur {
            let child = join(&p, &name);
            match c {
                Some(c) => {
                    if self.base.kind(c as usize) & 3 == KIND_DIR {
                        self.trees.push(child.clone());
                        self.drop_over_subtree(&child);
                    }
                    self.kill_subtree(c)
                }
                None => {
                    if self.over.get(&child).is_some_and(|o| o.kind & 3 == KIND_DIR) {
                        self.trees.push(child.clone());
                    }
                    self.drop_over_subtree(&child)
                }
            }
        }
        for name in orphans {
            let child = join(&p, &name);
            self.trees.push(child.clone());
            self.drop_over_subtree(&child);
        }
        Applied::Done
    }

    /// Add an entry and, if it is a directory, its subtree (`scan`, read
    /// ahead by `fetch`; scanned here if missing).
    fn add_new(&mut self, path: Vec<u8>, e: OEnt, scan: Option<Vec<Listing>>) {
        let is_dir = e.kind & 3 == KIND_DIR && e.kind & FLAG_MOUNT == 0;
        self.put(path.clone(), e);
        if !is_dir {
            return;
        }
        self.trees.push(path.clone());
        let ls = scan.unwrap_or_else(|| walk::scan(&path, 4));
        for_each_path(&ls, &path, |p, r| {
            let e = OEnt::new(&p, r.kind, r.size, r.mtime);
            self.put(p, e);
        });
    }

    /// Folders whose listing may have changed since `since` (a wall-clock
    /// second): adding, removing or renaming an entry bumps its folder's
    /// mtime. One lstat per folder, in parallel, under a read lock;
    /// relisting the few that changed is `apply_dir`'s job. This is how lost
    /// FSEvents history is recovered without crawling the whole disk.
    pub fn changed_dirs(&self, since: u32) -> Vec<Vec<u8>> {
        use rayon::prelude::*;
        let idx = &self.base;
        let de = idx.dir_entries();
        let check = |p: &[u8]| !walk::blocked(p) && lstat(p).is_some_and(|o| o.mtime >= since);
        let pool = stat_pool();
        let mut out: Vec<Vec<u8>> = pool.install(|| {
            (1..idx.d)
                .into_par_iter()
                .with_min_len(1024)
                .filter(|&k| !self.is_dead(de.get(k)))
                .map_init(Vec::new, |buf, k| {
                    idx.path(de.get(k) as usize, buf);
                    check(buf).then(|| buf.clone())
                })
                .flatten()
                .collect()
        });
        out.extend(self.over.iter().filter(|(p, o)| o.kind & 3 == KIND_DIR && o.kind & FLAG_MOUNT == 0 && check(p)).map(|(p, _)| p.clone()));
        if lstat(b"/").is_some_and(|o| o.mtime >= since) {
            out.push(b"/".to_vec());
        }
        out.sort();
        out
    }

    /// Everything alive, as listings for Index::build.
    pub fn to_listings(&self) -> Vec<Listing> {
        let mut by_parent: HashMap<&[u8], Vec<(&[u8], OEnt)>> = HashMap::new();
        for (k, v) in &self.over {
            let cut = k.iter().rposition(|&b| b == b'/').unwrap_or(0);
            let parent: &[u8] = if cut == 0 { b"/" } else { &k[..cut] };
            by_parent.entry(parent).or_default().push((&k[cut + 1..], *v));
        }
        let mut out = Vec::new();
        // (base dir id if alive in base, path, listing id)
        let mut stack: Vec<(Option<u32>, Vec<u8>, u32)> = vec![(Some(0), b"/".to_vec(), 0)];
        let mut next = 1u32;
        while let Some((bd, path, id)) = stack.pop() {
            let mut l = Listing { id, names: Vec::new(), ents: Vec::new() };
            let mut push = |l: &mut Listing, name: &[u8], kind: u8, size: u64, mtime: u32, child_path: Option<Vec<u8>>, bdir: Option<u32>| {
                let child = match child_path {
                    Some(cp) => {
                        let c = next;
                        next += 1;
                        stack.push((bdir, cp, c));
                        c
                    }
                    None => NONE,
                };
                l.ents.push(RawEnt { name_off: l.names.len() as u32, name_len: name.len() as u16, kind, size, mtime, child });
                l.names.extend_from_slice(name);
            };
            if let Some(d) = bd {
                for c in self.base.children(d) {
                    if self.is_dead(c as u32) {
                        continue;
                    }
                    let name = self.base.name(c);
                    let k = self.kind(c);
                    let sub = self.base.dir_of(c as u32);
                    let cp = sub.map(|_| join(&path, &name));
                    push(&mut l, &name, k, self.base.size_of(c), self.base.mtime(c), cp, sub);
                }
            }
            if let Some(kids) = by_parent.get(path.as_slice()) {
                for &(name, o) in kids {
                    let descend = o.kind & 3 == KIND_DIR && o.kind & FLAG_MOUNT == 0;
                    push(&mut l, name, o.kind, o.size, o.mtime, descend.then(|| join(&path, name)), None);
                }
            }
            out.push(l);
        }
        out
    }
}

/// Threads for bulk lstat: path lookups scale further than opens do.
pub fn stat_pool() -> rayon::ThreadPool {
    rayon::ThreadPoolBuilder::new().num_threads(12).start_handler(|_| crate::no_materialize()).build().unwrap()
}

/// Visit every entry of a scan with its full path.
pub fn for_each_path(ls: &[Listing], root: &[u8], mut f: impl FnMut(Vec<u8>, &RawEnt)) {
    let mut by_id: HashMap<u32, &Listing> = HashMap::with_capacity(ls.len());
    for l in ls {
        by_id.insert(l.id, l);
    }
    let mut stack = vec![(0u32, root.to_vec())];
    while let Some((id, path)) = stack.pop() {
        let Some(l) = by_id.get(&id) else { continue };
        for r in &l.ents {
            let p = join(&path, &l.names[r.name_off as usize..][..r.name_len as usize]);
            if r.child != NONE {
                stack.push((r.child, p.clone()));
            }
            f(p, r);
        }
    }
}

pub(crate) fn normalize(path: &[u8]) -> Vec<u8> {
    let mut p = path.to_vec();
    while p.len() > 1 && p.last() == Some(&b'/') {
        p.pop();
    }
    p
}

pub fn join(dir: &[u8], name: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(dir.len() + 1 + name.len());
    p.extend_from_slice(dir);
    if dir != b"/" {
        p.push(b'/');
    }
    p.extend_from_slice(name);
    p
}

/// Key range holding everything strictly under `path`.
fn subtree_bounds(path: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let lo = join(path, b"");
    let mut hi = lo.clone();
    *hi.last_mut().unwrap() += 1; // '/' + 1 == '0'
    (lo, hi)
}

pub fn lstat(path: &[u8]) -> Option<OEnt> {
    let c = std::ffi::CString::new(path).ok()?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::lstat(c.as_ptr(), &mut st) } != 0 {
        return None;
    }
    let mut kind = match st.st_mode & libc::S_IFMT {
        libc::S_IFREG => walk::KIND_FILE,
        libc::S_IFDIR => KIND_DIR,
        libc::S_IFLNK => walk::KIND_LINK,
        _ => walk::KIND_OTHER,
    };
    // As a listing reports it.
    if st.st_flags & libc::UF_HIDDEN != 0 {
        kind |= walk::FLAG_HIDDEN;
    }
    Some(OEnt::new(path, kind, st.st_size as u64, st.st_mtime.clamp(0, u32::MAX as i64) as u32))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An index of `root` with real paths: the folders above it as one-entry
    /// listings, then a scan of it.
    fn base_for(root: &[u8]) -> Index {
        let comps: Vec<&[u8]> = root.split(|&b| b == b'/').filter(|c| !c.is_empty()).collect();
        let k = comps.len() as u32;
        let above = |(i, c): (usize, &&[u8])| {
            let e = RawEnt { name_off: 0, name_len: c.len() as u16, kind: KIND_DIR, size: 0, mtime: 0, child: i as u32 + 1 };
            Listing { id: i as u32, names: c.to_vec(), ents: vec![e] }
        };
        let mut ls: Vec<Listing> = comps.iter().enumerate().map(above).collect();
        for mut l in walk::scan(root, 2) {
            l.id += k;
            for e in l.ents.iter_mut().filter(|e| e.child != NONE) {
                e.child += k;
            }
            ls.push(l);
        }
        Index::build(ls, 0, 0, b"")
    }

    /// A folder deleted (or made a file) while only its parent's event
    /// arrives: what was added inside it since the save goes too, and its
    /// content is resynced.
    #[test]
    fn folder_gone_takes_what_was_added() {
        let d = std::env::temp_dir().join(format!("fsearch-live-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        for f in ["sub/old", "swap/old"] {
            std::fs::create_dir_all(d.join(f).parent().unwrap()).unwrap();
            std::fs::write(d.join(f), "x").unwrap();
        }
        let d = d.canonicalize().unwrap();
        let root = d.as_os_str().as_encoded_bytes().to_vec();
        let mut live = Live::new(base_for(&root));
        for f in ["sub", "swap"] {
            std::fs::write(d.join(f).join("new"), "x").unwrap();
            live.apply_dir(&join(&root, f.as_bytes()), false);
        }
        std::fs::remove_dir_all(d.join("sub")).unwrap();
        std::fs::remove_dir_all(d.join("swap")).unwrap();
        std::fs::write(d.join("swap"), "x").unwrap();
        live.trees.clear();
        live.apply_dir(&root, false);
        let _ = std::fs::remove_dir_all(&d);
        let rel = |k: &Vec<u8>| String::from_utf8_lossy(&k[root.len()..]).into_owned();
        assert_eq!(live.over.keys().filter(|k| k.starts_with(&root)).map(rel).collect::<Vec<_>>(), ["/swap"]);
        live.trees.sort();
        assert_eq!(live.trees.iter().map(rel).collect::<Vec<_>>(), ["/sub", "/swap"]);
    }

    /// A recursive event on a mount point (/dev here) doesn't crawl the
    /// mounted volume: it is an entry flagged as a scan flags it.
    #[test]
    fn mount_point_not_crawled() {
        let live = Live::new(Index::build(vec![Listing::default()], 0, 0, b""));
        let f = live.fetch(b"/dev", true);
        assert!(f.scans.is_empty() && f.attrs.is_some_and(|a| a.kind & FLAG_MOUNT != 0));
        assert!(!walk::is_mount(b"/usr/bin") && !walk::is_mount(b"/Users") && walk::is_mount(b"/System/Volumes/Data"));
    }

    /// Orphaned overlay descendants whose parent dir is in neither `base` nor
    /// `over` (child flushed before parent) are dropped when the parent
    /// flushes and the dir has been deleted.
    #[test]
    fn orphan_dir_deleted_before_parent_flush() {
        let d = std::env::temp_dir().join(format!("fsearch-live-orphan-gone-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let d = d.canonicalize().unwrap();
        let root = d.as_os_str().as_encoded_bytes().to_vec();
        let mut live = Live::new(base_for(&root));

        std::fs::create_dir_all(d.join("app/sub")).unwrap();
        std::fs::write(d.join("app/sub/ghost.txt"), "x").unwrap();
        live.apply_dir(&join(&root, b"app"), false);

        std::fs::remove_dir_all(d.join("app")).unwrap();
        live.trees.clear();
        live.apply_dir(&root, false);
        let _ = std::fs::remove_dir_all(&d);

        let rel = |k: &Vec<u8>| String::from_utf8_lossy(&k[root.len()..]).into_owned();
        assert_eq!(live.over.keys().filter(|k| k.starts_with(&root)).map(rel).collect::<Vec<_>>(), Vec::<String>::new());
        assert_eq!(live.trees.iter().map(rel).collect::<Vec<_>>(), ["/app"]);
    }

    /// Orphaned overlay descendants under an unrecorded dir are dropped and
    /// `trees` is notified when that dir is replaced by a regular file before
    /// the parent flushes.
    #[test]
    fn orphan_dir_replaced_by_file_before_parent_flush() {
        let d = std::env::temp_dir().join(format!("fsearch-live-orphan-file-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let d = d.canonicalize().unwrap();
        let root = d.as_os_str().as_encoded_bytes().to_vec();
        let mut live = Live::new(base_for(&root));

        std::fs::create_dir_all(d.join("app/sub")).unwrap();
        std::fs::write(d.join("app/sub/ghost.txt"), "x").unwrap();
        live.apply_dir(&join(&root, b"app"), false);

        std::fs::remove_dir_all(d.join("app")).unwrap();
        std::fs::write(d.join("app"), "x").unwrap();
        live.trees.clear();
        live.apply_dir(&root, false);
        let _ = std::fs::remove_dir_all(&d);

        let rel = |k: &Vec<u8>| String::from_utf8_lossy(&k[root.len()..]).into_owned();
        assert_eq!(live.over.keys().filter(|k| k.starts_with(&root)).map(rel).collect::<Vec<_>>(), ["/app"]);
        assert_eq!(live.over[&join(&root, b"app")].kind & 3, walk::KIND_FILE);
        assert_eq!(live.trees.iter().map(rel).collect::<Vec<_>>(), ["/app"]);
    }

    /// Orphaned overlay descendants under an unrecorded dir that still exists
    /// are dropped before the new scan is inserted when the parent flushes.
    #[test]
    fn orphan_dir_with_stale_child_before_parent_flush() {
        let d = std::env::temp_dir().join(format!("fsearch-live-orphan-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let d = d.canonicalize().unwrap();
        let root = d.as_os_str().as_encoded_bytes().to_vec();
        let mut live = Live::new(base_for(&root));

        std::fs::create_dir_all(d.join("app/sub")).unwrap();
        std::fs::write(d.join("app/sub/ghost.txt"), "x").unwrap();
        live.apply_dir(&join(&root, b"app"), false);

        std::fs::remove_file(d.join("app/sub/ghost.txt")).unwrap();
        std::fs::write(d.join("app/new.txt"), "x").unwrap();
        live.trees.clear();
        live.apply_dir(&root, false);
        let _ = std::fs::remove_dir_all(&d);

        let rel = |k: &Vec<u8>| String::from_utf8_lossy(&k[root.len()..]).into_owned();
        assert_eq!(live.over.keys().filter(|k| k.starts_with(&root)).map(rel).collect::<Vec<_>>(), ["/app", "/app/new.txt", "/app/sub"]);
        live.trees.sort();
        live.trees.dedup();
        assert_eq!(live.trees.iter().map(rel).collect::<Vec<_>>(), ["/app"]);
    }

    /// Replacing a directory (base or overlay) with a regular file without a
    /// parent event must drop the stale directory and its descendants when
    /// `apply_dir(p, false)` runs on `p` itself.
    #[test]
    fn dir_replaced_by_file_via_apply_dir_on_base_and_overlay() {
        let d = std::env::temp_dir().join(format!("fsearch-live-dir2file-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("base_dir")).unwrap();
        std::fs::write(d.join("base_dir/old.txt"), "x").unwrap();
        let d = d.canonicalize().unwrap();
        let root = d.as_os_str().as_encoded_bytes().to_vec();
        let base_dir = join(&root, b"base_dir");
        let over_dir = join(&root, b"over_dir");
        let orphan_dir = join(&root, b"orphan_dir");

        let mut live = Live::new(base_for(&root));
        // Add an overlay child under the base dir, a new overlay dir with a
        // child, and an orphan descendant whose parent dir was never inserted.
        std::fs::write(d.join("base_dir/added.txt"), "x").unwrap();
        live.apply_dir(&base_dir, false);
        std::fs::create_dir_all(d.join("over_dir")).unwrap();
        std::fs::write(d.join("over_dir/child.txt"), "x").unwrap();
        live.apply_dir(&root, false);
        std::fs::create_dir_all(d.join("orphan_dir/sub")).unwrap();
        std::fs::write(d.join("orphan_dir/sub/leaf.txt"), "x").unwrap();
        live.apply_dir(&join(&orphan_dir, b"sub"), false);
        assert!(live.over.contains_key(&join(&base_dir, b"added.txt")));
        assert!(live.over.get(&over_dir).is_some_and(|o| o.kind & 3 == KIND_DIR));
        assert!(live.over.contains_key(&join(&over_dir, b"child.txt")));
        assert!(!live.over.contains_key(&orphan_dir));
        assert!(live.over.contains_key(&join(&orphan_dir, b"sub/leaf.txt")));

        // Replace all three dirs with regular files on disk, and apply directly on each path.
        std::fs::remove_dir_all(d.join("base_dir")).unwrap();
        std::fs::write(d.join("base_dir"), "file").unwrap();
        std::fs::remove_dir_all(d.join("over_dir")).unwrap();
        std::fs::write(d.join("over_dir"), "file").unwrap();
        std::fs::remove_dir_all(d.join("orphan_dir")).unwrap();
        std::fs::write(d.join("orphan_dir"), "file").unwrap();
        live.trees.clear();
        live.apply_dir(&base_dir, false);
        live.apply_dir(&over_dir, false);
        live.apply_dir(&orphan_dir, false);
        let _ = std::fs::remove_dir_all(&d);

        assert!(live.base_alive(&base_dir).is_none(), "base_dir should be killed");
        assert!(live.base_alive(&join(&base_dir, b"old.txt")).is_none(), "base_dir/old.txt should be killed");
        assert!(!live.over.contains_key(&join(&base_dir, b"added.txt")), "stale overlay child under base_dir remained");
        assert!(!live.over.contains_key(&join(&over_dir, b"child.txt")), "stale overlay child under over_dir remained");
        assert!(!live.over.contains_key(&join(&orphan_dir, b"sub/leaf.txt")), "stale orphan child remained");
        assert_eq!(live.over.get(&base_dir).map(|o| o.kind & 3), Some(walk::KIND_FILE));
        assert_eq!(live.over.get(&over_dir).map(|o| o.kind & 3), Some(walk::KIND_FILE));
        assert_eq!(live.over.get(&orphan_dir).map(|o| o.kind & 3), Some(walk::KIND_FILE));
        live.trees.sort();
        let rel = |k: &Vec<u8>| String::from_utf8_lossy(&k[root.len()..]).into_owned();
        assert_eq!(live.trees.iter().map(rel).collect::<Vec<_>>(), ["/base_dir", "/orphan_dir", "/over_dir"]);
    }

    /// An unreadable directory (`list_one` fails with EACCES while `lstat`
    /// still reports `KIND_DIR`) must never be wiped by `apply_dir(p, false)`.
    #[test]
    fn unreadable_dir_not_wiped_by_apply_dir() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let d = std::env::temp_dir().join(format!("fsearch-live-eacces-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let locked = d.join("locked");
        std::fs::create_dir_all(&locked).unwrap();
        std::fs::write(locked.join("keep.txt"), "x").unwrap();
        let d = d.canonicalize().unwrap();
        let locked = d.join("locked");
        let root = d.as_os_str().as_encoded_bytes().to_vec();
        let locked_bytes = locked.as_os_str().as_encoded_bytes().to_vec();

        let mut live = Live::new(base_for(&root));
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        assert!(walk::list_one(&locked_bytes).is_none());
        live.trees.clear();
        live.apply_dir(&locked_bytes, false);
        let _ = std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755));
        let _ = std::fs::remove_dir_all(&d);

        assert!(live.base_alive(&locked_bytes).is_some(), "unreadable dir was wiped");
        assert!(live.base_alive(&join(&locked_bytes, b"keep.txt")).is_some(), "child of unreadable dir was wiped");
        assert!(live.trees.is_empty(), "unreadable dir emitted tree resync");
    }

    /// A file's hidden flag is read by `lstat`, and a change to it alone is applied.
    #[test]
    fn hidden_flag_kept_and_applied() {
        let d = std::env::temp_dir().join(format!("fsearch-live-hidden-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let d = d.canonicalize().unwrap();
        std::fs::write(d.join("a.txt"), "x").unwrap();
        let root = d.as_os_str().as_encoded_bytes().to_vec();
        let a = join(&root, b"a.txt");
        let mut live = Live::new(base_for(&root));
        let c = std::ffi::CString::new(a.as_slice()).unwrap();
        assert_eq!(unsafe { libc::chflags(c.as_ptr(), libc::UF_HIDDEN) }, 0);
        let st = lstat(&a).unwrap();
        live.apply_dir(&root, false);
        let _ = std::fs::remove_dir_all(&d);
        assert_ne!(st.kind & walk::FLAG_HIDDEN, 0, "lstat dropped the hidden flag");
        assert!(live.over.get(&a).is_some_and(|o| o.kind & walk::FLAG_HIDDEN != 0), "hidden flag change not applied");
    }

    /// Removing a folder frees the ranking priors of the folders in it, and only those.
    #[test]
    fn priors_pruned_with_their_folder() {
        let d = std::env::temp_dir().join(format!("fsearch-live-priors-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("sub/nested")).unwrap();
        std::fs::create_dir_all(d.join("sub2")).unwrap();
        let d = d.canonicalize().unwrap();
        let root = d.as_os_str().as_encoded_bytes().to_vec();
        let mut live = Live::new(base_for(&root));
        let _ = std::fs::remove_dir_all(&d);
        for p in [&b"sub/c.txt"[..], b"sub/nested/b.txt", b"sub2/x.txt"] {
            live.put(join(&root, p), OEnt::new(b"f", walk::KIND_FILE, 1, 1));
        }
        live.remove_path(&join(&root, b"sub"));
        let mut left: Vec<String> = live.priors.keys().map(|k| String::from_utf8_lossy(&k[root.len()..]).into_owned()).collect();
        left.sort();
        assert_eq!(left, ["/sub2"]);
    }

    #[test]
    fn directory_hidden_flag_survives_compaction_with_its_children() {
        let d = std::env::temp_dir().join(format!("fsearch-hidden-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let d = d.canonicalize().unwrap();
        std::fs::create_dir_all(d.join("child/sub")).unwrap();
        let root = d.as_os_str().as_encoded_bytes().to_vec();
        let a = join(&root, b"child");
        let mut live = Live::new(base_for(&root));
        let i = live.base_alive(&a).unwrap() as usize;
        let query = crate::Query::parse("child kind:dir", "/").unwrap();
        let score = |live: &Live| crate::query::Searcher { live }.search(&query).into_iter().find(|h| h.idx as usize == i).unwrap().score;
        let visible = score(&live);
        let c = std::ffi::CString::new(a.as_slice()).unwrap();
        assert_eq!(unsafe { libc::chflags(c.as_ptr(), libc::UF_HIDDEN) }, 0);
        live.apply_dir(&root, false);
        live.apply_dir(&root, false);
        assert_ne!(live.kind(i) & walk::FLAG_HIDDEN, 0);
        assert!(score(&live) < visible);
        let saved = Index::build(live.to_listings(), 0, 0, b"");
        assert_ne!(saved.kind(saved.lookup(&a).unwrap() as usize) & walk::FLAG_HIDDEN, 0);
        assert!(saved.lookup(&join(&a, b"sub")).is_some());

        assert_eq!(unsafe { libc::chflags(c.as_ptr(), 0) }, 0);
        live.apply_dir(&root, false);
        assert_eq!(score(&live), visible);
        assert!(live.hidden_flips.is_empty());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
