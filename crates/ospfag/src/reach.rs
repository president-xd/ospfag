//! Reachability (Parts C and D): traffic groups, two-direction reach, on-path routers.
//! The rules are written out in docs/proofs/theory.md, Section 1.3; tests/reach.rs checks them by brute force.

use crate::fx::{FxMap, FxSet};
use crate::routing::{key_adj, key_nh, Routing};
use std::collections::VecDeque;

/// Traffic group: (source is a router, source router, source zone, destination is management,
/// destination router, destination zone, service key). Zones and services are symbol ids.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Group {
    pub src_router: bool,
    pub sr: usize,
    /// Routing target of the source address (replies are routed towards it); sr in one area.
    pub st: usize,
    pub sz: u32,
    pub dst_mgmt: bool,
    /// Terminated by router dr itself (a prefix lie): no filter at dr in either direction.
    pub dst_local: bool,
    pub dr: usize,
    /// Routing target of the destination address; dr in one area.
    pub dt: usize,
    pub dz: u32,
    pub svc: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct GroupResult {
    pub fwd: bool,
    pub ret: bool,
    pub ok: bool,
    pub must: bool,
    pub onpath: Vec<usize>,  // sorted
    pub free_ok: Vec<usize>, // sorted
    pub keys: Vec<u64>,      // sorted, unique
}

struct Blocked {
    fwd: Vec<bool>,
    ret: Vec<bool>,
    stateful: Vec<bool>,
    any_stateful: bool,
}

pub struct ReachCalc {
    pub n: usize,
    deny: FxSet<(usize, u32, u32, u32)>, // (router, src zone, dst zone, service or STAR)
    pub acl_services: FxSet<u32>,
    stateful: Vec<bool>,
    pub controllable: Vec<bool>,
    mgmt_from: Vec<FxSet<u32>>,
    star: u32,
    mgmt: u32,
    blocked: FxMap<Group, Blocked>,
    keys: Keys,
    /// Old rule for stateful routers (replies pass if the router is on any permitted forward
    /// path), kept only to replay the saved answers of the retired Python reference. Set by the
    /// environment variable OSPFAG_LEGACY_STATEFUL.
    legacy_stateful: bool,
    /// List every forwarding path for stateful routers (the reference method) instead of working
    /// with sets of stateful routers. Set by `set_stateful_enumeration` or OSPFAG_STATEFUL_ENUM.
    enumerate_paths: bool,
    /// Scratch space of the common case (no stateful router): stamped visited sets of the forward
    /// and return searches, the on-path marks, the visited lists, the queue and the DFS stack. They
    /// are reused, so one evaluation allocates nothing of size n (theory.md, Corollary 4.9).
    vf: Mark,
    vr: Mark,
    on: Mark,
    done: Mark,
    fl: Vec<usize>,
    rl: Vec<usize>,
    q: VecDeque<usize>,
    stack: Vec<(usize, usize)>,
    /// Marker table over the key space, for comparing two key sets without sorting them.
    kset: Mark,
}

/// A set over 0..space cleared in O(1) by a new stamp: x is in the set iff mark[x] == stamp.
struct Mark {
    mark: Vec<u32>,
    stamp: u32,
}

impl Mark {
    fn new(space: usize) -> Self {
        Mark { mark: vec![0; space], stamp: 0 }
    }
    fn start(&mut self) {
        self.stamp = self.stamp.wrapping_add(1);
        if self.stamp == 0 {
            self.mark.fill(0);
            self.stamp = 1;
        }
    }
    #[inline]
    fn has(&self, x: usize) -> bool {
        self.mark[x] == self.stamp
    }
    #[inline]
    fn put(&mut self, x: usize) {
        self.mark[x] = self.stamp;
    }
}

/// Upper limit on listed forwarding paths in one per-connection evaluation.
const MAX_PATHS: usize = 1_000_000;

static LEGACY_STATEFUL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Use the old rule for stateful routers in analyzers built from now on (only to replay the saved
/// answers of the retired Python reference; the environment variable OSPFAG_LEGACY_STATEFUL does
/// the same).
pub fn set_legacy_stateful(on: bool) {
    LEGACY_STATEFUL.store(on, std::sync::atomic::Ordering::SeqCst);
}

static STATEFUL_ENUM: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Judge stateful routers by listing every forwarding path (the reference method, exponential in
/// the number of equal-cost paths) in analyzers built from now on; the tests compare both methods.
pub fn set_stateful_enumeration(on: bool) {
    STATEFUL_ENUM.store(on, std::sync::atomic::Ordering::SeqCst);
}

struct Search {
    seen: Vec<bool>,
    ok: bool,
}

/// Index keys of one evaluation, de-duplicated with a marker table instead of a sort.
pub struct Keys {
    mark: Vec<u32>,
    stamp: u32,
    list: Vec<u64>,
}

impl Keys {
    fn new(space: usize) -> Self {
        Keys { mark: vec![0; space], stamp: 0, list: Vec::new() }
    }
    fn start(&mut self) {
        self.stamp = self.stamp.wrapping_add(1);
        if self.stamp == 0 {
            self.mark.fill(0);
            self.stamp = 1;
        }
        self.list.clear();
    }
    #[inline]
    fn push(&mut self, k: u64) {
        let m = &mut self.mark[k as usize];
        if *m != self.stamp {
            *m = self.stamp;
            self.list.push(k);
        }
    }
}

impl ReachCalc {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        n: usize,
        nt: usize,
        deny: FxSet<(usize, u32, u32, u32)>,
        acl_services: FxSet<u32>,
        stateful: Vec<bool>,
        controllable: Vec<bool>,
        mgmt_from: Vec<FxSet<u32>>,
        star: u32,
        mgmt: u32,
    ) -> Self {
        ReachCalc { n, deny, acl_services, stateful, controllable, mgmt_from, star, mgmt, blocked: FxMap::default(),
                    keys: Keys::new(n * nt + n), legacy_stateful: LEGACY_STATEFUL.load(std::sync::atomic::Ordering::SeqCst)
                        || std::env::var("OSPFAG_LEGACY_STATEFUL").is_ok(),
                    enumerate_paths: STATEFUL_ENUM.load(std::sync::atomic::Ordering::SeqCst)
                        || std::env::var("OSPFAG_STATEFUL_ENUM").is_ok(),
                    vf: Mark::new(n), vr: Mark::new(n), on: Mark::new(n), done: Mark::new(n), fl: Vec::new(), rl: Vec::new(),
                    q: VecDeque::new(), stack: Vec::new(), kset: Mark::new(n * nt + n) }
    }

    /// Whether two key lists hold the same set of keys (each list has no repeats), with the marker
    /// table instead of sorting: O(|a| + |b|).
    pub fn same_key_set(&mut self, a: &[u64], b: &[u64]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        self.kset.start();
        for &k in a {
            self.kset.put(k as usize);
        }
        b.iter().all(|&k| self.kset.has(k as usize))
    }

    /// The normal (exhaustive, no free router) search of `bfs` with a stamped visited set: the
    /// visited routers go into `list` in discovery order. Returns whether dst was reached.
    #[allow(clippy::too_many_arguments)]
    fn bfs_fast(r: &Routing, src: usize, dst: usize, dt: usize, blocked: &[bool], keys: &mut Keys, seen: &mut Mark,
                list: &mut Vec<usize>, q: &mut VecDeque<usize>) -> bool {
        seen.start();
        list.clear();
        q.clear();
        if blocked[src] {
            return false;
        }
        seen.put(src);
        list.push(src);
        q.push_back(src);
        let mut ok = false;
        while let Some(u) = q.pop_front() {
            if u == dst {
                ok = true;
                continue;
            }
            keys.push(key_nh(r.nt, u, dt));
            for &v in r.nh(u, dt) {
                let v = v as usize;
                if !seen.has(v) && !blocked[v] {
                    seen.put(v);
                    list.push(v);
                    q.push_back(v);
                }
            }
        }
        ok
    }

    /// The on-path set of `on_path` (routers of the visited set that reach dst inside it along next
    /// hops), by one memoized depth-first pass over the visited routers: each router is finished once
    /// and each next-hop list is scanned once, so the cost is O(visited + scanned), not O(n) per pass.
    #[allow(clippy::too_many_arguments)]
    fn on_path_fast(r: &Routing, seen: &Mark, list: &[usize], dst: usize, dt: usize, on: &mut Mark, done: &mut Mark,
                    stack: &mut Vec<(usize, usize)>) {
        on.start();
        done.start();
        for &s in list {
            if done.has(s) {
                continue;
            }
            stack.clear();
            stack.push((s, 0));
            while let Some(&(u, i)) = stack.last() {
                let nh = r.nh(u, dt);
                if u != dst && i < nh.len() {
                    stack.last_mut().unwrap().1 += 1;
                    let v = nh[i] as usize;
                    if !seen.has(v) {
                        continue;
                    }
                    if done.has(v) {
                        if on.has(v) {
                            on.put(u);
                        }
                        continue;
                    }
                    stack.push((v, 0)); // the next-hop graph is acyclic (Lemma 1.4), so no cycle
                } else {
                    if u == dst {
                        on.put(u);
                    }
                    done.put(u);
                    stack.pop();
                    if on.has(u) {
                        if let Some(&(p, _)) = stack.last() {
                            on.put(p);
                        }
                    }
                }
            }
        }
    }

    /// New filter tables (deny rules, services named in deny rules, management sources); every
    /// cached blocked set is dropped.
    pub fn set_filters(&mut self, deny: FxSet<(usize, u32, u32, u32)>, acl_services: FxSet<u32>, mgmt_from: Vec<FxSet<u32>>) {
        self.deny = deny;
        self.acl_services = acl_services;
        self.mgmt_from = mgmt_from;
        self.blocked.clear();
    }

    pub fn svc_key(&self, svc: u32) -> u32 {
        if self.acl_services.contains(&svc) || svc == self.mgmt { svc } else { self.star }
    }

    fn ensure_blocked(&mut self, g: &Group) {
        if self.blocked.contains_key(g) {
            return;
        }
        let n = self.n;
        let mut fwd = vec![false; n];
        let mut ret = vec![false; n];
        let mut stateful = self.stateful.clone();
        for u in 0..n {
            fwd[u] = self.deny.contains(&(u, g.sz, g.dz, g.svc)) || self.deny.contains(&(u, g.sz, g.dz, self.star));
            ret[u] = !self.stateful[u] && self.deny.contains(&(u, g.dz, g.sz, self.star));
        }
        if g.dst_mgmt {
            fwd[g.dr] = !self.mgmt_from[g.dr].contains(&g.sz);
            ret[g.dr] = false;
            stateful[g.dr] = false;
        }
        if g.dst_local {
            fwd[g.dr] = false;
            ret[g.dr] = false;
            stateful[g.dr] = false;
        }
        if g.src_router {
            fwd[g.sr] = false;
            ret[g.sr] = false;
            stateful[g.sr] = false;
        }
        let any_stateful = stateful.iter().any(|&x| x);
        self.blocked.insert(*g, Blocked { fwd, ret, stateful, any_stateful });
    }

    /// With `stop_early`, the search ends as soon as dst is reached (only yes/no is needed, and
    /// every key the found path depends on has been recorded).
    fn bfs(r: &Routing, src: usize, dst: usize, dt: usize, blocked: &[bool], free: Option<usize>, keys: &mut Keys, stop_early: bool) -> Search {
        let (n, nt) = (r.n, r.nt);
        let mut seen = vec![false; n];
        if blocked[src] {
            return Search { seen, ok: false };
        }
        seen[src] = true;
        let mut q = VecDeque::with_capacity(16);
        q.push_back(src);
        let mut ok = false;
        while let Some(u) = q.pop_front() {
            if u == dst {
                ok = true;
                if stop_early {
                    break;
                }
                continue;
            }
            if Some(u) == free {
                keys.push(key_adj(n, nt, u));
                for &(v, _) in &r.adj[u] {
                    if !seen[v] && !blocked[v] {
                        seen[v] = true;
                        q.push_back(v);
                    }
                }
            } else {
                keys.push(key_nh(nt, u, dt));
                for &v in r.nh(u, dt) {
                    let v = v as usize;
                    if !seen[v] && !blocked[v] {
                        seen[v] = true;
                        q.push_back(v);
                    }
                }
            }
        }
        Search { seen, ok }
    }

    fn on_path(r: &Routing, seen: &[bool], dst: usize, dt: usize) -> Vec<bool> {
        let n = r.n;
        let mut out = vec![false; n];
        out[dst] = true;
        // repeat until no change: a router is on the path if one of its next hops is (within seen)
        let mut changed = true;
        while changed {
            changed = false;
            for u in 0..n {
                if seen[u] && !out[u] && r.nh(u, dt).iter().any(|&v| out[v as usize] && seen[v as usize]) {
                    out[u] = true;
                    changed = true;
                }
            }
        }
        out
    }

    fn must(r: &Routing, src: usize, dst: usize, dt: usize, blocked: &[bool]) -> bool {
        if blocked[src] {
            return false;
        }
        let mut seen = vec![false; r.n];
        seen[src] = true;
        let mut q = VecDeque::from([src]);
        let mut reached = false;
        while let Some(u) = q.pop_front() {
            if u == dst {
                reached = true;
                continue;
            }
            let hops = r.nh(u, dt);
            if hops.is_empty() {
                return false;
            }
            for &v in hops {
                let v = v as usize;
                if !seen[v] {
                    if blocked[v] {
                        return false;
                    }
                    seen[v] = true;
                    q.push_back(v);
                }
            }
        }
        reached
    }

    /// Forward and return search. Returns (forward, return, forward nodes for stateful checks, return-blocked).
    fn both(&self, g: &Group, r: &Routing, free: Option<usize>, keys: &mut Keys, need_nodes: bool)
        -> (Search, Search, Vec<bool>, Option<Vec<bool>>) {
        let n = self.n;
        let b = &self.blocked[g];
        let early = free.is_some() && !b.any_stateful; // stateful replies need the full forward set
        let f = Self::bfs(r, g.sr, g.dr, g.dt, &b.fwd, free, keys, early);
        if early && !f.ok {
            let none = Search { seen: Vec::new(), ok: false };
            return (f, none, Vec::new(), None);
        }
        let fnodes = if free.is_some() {
            f.seen.clone()
        } else if need_nodes || b.any_stateful {
            if f.ok { Self::on_path(r, &f.seen, g.dr, g.dt) } else { vec![false; n] }
        } else {
            Vec::new()
        };
        if b.any_stateful {
            let rb: Vec<bool> = (0..n).map(|u| b.ret[u] || (b.stateful[u] && !fnodes[u])).collect();
            let rs = Self::bfs(r, g.dr, g.sr, g.st, &rb, free, keys, early);
            (f, rs, fnodes, Some(rb))
        } else {
            let rs = Self::bfs(r, g.dr, g.sr, g.st, &b.ret, free, keys, early);
            (f, rs, fnodes, None)
        }
    }

    /// Every simple forwarding path from src to dst (at `free` any link, elsewhere the next hops
    /// towards dst), the routers touched on the way (dead ends included), and whether some router
    /// on the way has no next hop. Records the index key of every next-hop set or link list read.
    fn paths(r: &Routing, src: usize, dst: usize, dt: usize, free: Option<usize>, keys: &mut Keys, touched: &mut [bool])
        -> (Vec<Vec<usize>>, bool) {
        #[allow(clippy::too_many_arguments)]
        fn go(r: &Routing, u: usize, dst: usize, dt: usize, free: Option<usize>, keys: &mut Keys, touched: &mut [bool],
              path: &mut Vec<usize>, on: &mut [bool], out: &mut Vec<Vec<usize>>, dead: &mut bool) {
            touched[u] = true;
            if u == dst {
                out.push(path.clone());
                assert!(out.len() <= MAX_PATHS, "more than {MAX_PATHS} forwarding paths through stateful routers");
                return;
            }
            let (n, nt) = (r.n, r.nt);
            let hops: Vec<usize> = if Some(u) == free {
                keys.push(key_adj(n, nt, u));
                r.adj[u].iter().map(|x| x.0).collect()
            } else {
                keys.push(key_nh(nt, u, dt));
                r.nh(u, dt).iter().map(|&v| v as usize).collect()
            };
            if hops.is_empty() && Some(u) != free {
                *dead = true;
            }
            for v in hops {
                if !on[v] {
                    on[v] = true;
                    path.push(v);
                    go(r, v, dst, dt, free, keys, touched, path, on, out, dead);
                    path.pop();
                    on[v] = false;
                }
            }
        }
        let (mut out, mut dead) = (Vec::new(), false);
        let mut on = vec![false; r.n];
        on[src] = true;
        go(r, src, dst, dt, free, keys, touched, &mut vec![src], &mut on, &mut out, &mut dead);
        (out, dead)
    }

    /// Reach with stateful routers, per connection. Per-flow hashing gives each connection one
    /// forward path and one return path. The connection works when the forward path passes the
    /// filters for new traffic, the return path passes the filters for replies, and every stateful
    /// router is on both paths or on neither: a stateful firewall that sees only one direction of
    /// a TCP connection drops it (its handshake ACK, or the replies, are INVALID to conntrack).
    /// Must-reach: every forward and every return path passes, none dead-ends, and all of them
    /// cross the same stateful routers. On-path: the routers on forward paths of working
    /// connections. Exact, by listing every simple path; used only for groups that meet a stateful
    /// router. Returns (fwd, ok, must, onpath, touched).
    fn per_connection(&self, g: &Group, r: &Routing, free: Option<usize>, keys: &mut Keys)
        -> (bool, bool, bool, Vec<bool>, Vec<bool>) {
        if !self.enumerate_paths {
            let b = &self.blocked[g];
            if let Some(x) = conn_sets(r, g, &b.fwd, &b.ret, &b.stateful, free, keys) {
                return x;
            }
            // a forwarding loop (not possible with OSPF routes): list the paths instead
        }
        self.per_connection_enum(g, r, free, keys)
    }

    /// The reference method: every simple path listed.
    fn per_connection_enum(&self, g: &Group, r: &Routing, free: Option<usize>, keys: &mut Keys)
        -> (bool, bool, bool, Vec<bool>, Vec<bool>) {
        let n = self.n;
        let b = &self.blocked[g];
        let mut bit = vec![0u64; n];
        let mut k = 0;
        for u in 0..n {
            if b.stateful[u] {
                assert!(k < 64, "more than 64 stateful routers");
                bit[u] = 1u64 << k;
                k += 1;
            }
        }
        let sig = |p: &[usize]| p.iter().fold(0u64, |m, &u| m | bit[u]);
        let mut touched = vec![false; n];
        let (fp, fdead) = Self::paths(r, g.sr, g.dr, g.dt, free, keys, &mut touched);
        let (rp, rdead) = Self::paths(r, g.dr, g.sr, g.st, free, keys, &mut touched);
        let fgood: Vec<(u64, &Vec<usize>)> =
            fp.iter().filter(|p| p.iter().all(|&u| !b.fwd[u])).map(|p| (sig(p), p)).collect();
        let rgood: Vec<u64> = rp.iter().filter(|p| p.iter().all(|&u| !b.ret[u])).map(|p| sig(p)).collect();
        let fwd = !fgood.is_empty();
        let mut onpath = vec![false; n];
        let mut ok = false;
        for (m, p) in &fgood {
            if rgood.contains(m) {
                ok = true;
                for &u in p.iter() {
                    onpath[u] = true;
                }
            }
        }
        let mut must = ok && !fdead && !rdead && fgood.len() == fp.len() && rgood.len() == rp.len();
        if must {
            let m0 = sig(&fp[0]);
            must = fp.iter().chain(rp.iter()).all(|p| sig(p) == m0);
        }
        (fwd, ok, must, onpath, touched)
    }

    pub fn evaluate(&mut self, g: &Group, r: &Routing, with_free: bool, need_onpath: bool, need_must: bool) -> GroupResult {
        self.ensure_blocked(g);
        let n = self.n;
        if self.blocked[g].any_stateful && !self.legacy_stateful {
            let mut keys = std::mem::replace(&mut self.keys, Keys::new(0));
            keys.start();
            let (fwd, ok, must, onpath, touched) = self.per_connection(g, r, None, &mut keys);
            let mut free_ok = Vec::new();
            if with_free && !ok {
                for c in 0..n {
                    if touched[c] && self.controllable[c] && self.per_connection(g, r, Some(c), &mut keys).1 {
                        free_ok.push(c);
                    }
                }
            }
            let onpath = if ok && need_onpath { (0..n).filter(|&u| onpath[u]).collect() } else { Vec::new() };
            let mut list = keys.list.clone();
            list.sort_unstable();
            self.keys = keys;
            return GroupResult { fwd, ret: ok, ok, must: must && need_must, onpath, free_ok, keys: list };
        }
        if !self.blocked[g].any_stateful {
            // the common case: stamped visited sets, the on-path set by one memoized pass, and keys
            // in discovery order compared as sets (theory.md, Corollary 4.9); the same answers as below
            let mut keys = std::mem::replace(&mut self.keys, Keys::new(0));
            keys.start();
            let (mut fl, mut rl, mut q, mut stack) =
                (std::mem::take(&mut self.fl), std::mem::take(&mut self.rl), std::mem::take(&mut self.q), std::mem::take(&mut self.stack));
            let b = &self.blocked[g];
            let fok = Self::bfs_fast(r, g.sr, g.dr, g.dt, &b.fwd, &mut keys, &mut self.vf, &mut fl, &mut q);
            let rok = Self::bfs_fast(r, g.dr, g.sr, g.st, &b.ret, &mut keys, &mut self.vr, &mut rl, &mut q);
            let ok = fok && rok;
            let mut onpath = Vec::new();
            if ok && need_onpath {
                Self::on_path_fast(r, &self.vf, &fl, g.dr, g.dt, &mut self.on, &mut self.done, &mut stack);
                onpath = fl.iter().copied().filter(|&u| self.on.has(u)).collect();
                onpath.sort_unstable();
            }
            let must = ok && need_must && Self::must(r, g.sr, g.dr, g.dt, &b.fwd) && Self::must(r, g.dr, g.sr, g.st, &b.ret);
            let mut free_ok = Vec::new();
            if with_free && !ok {
                let mut cand: Vec<usize> = fl.iter().chain(rl.iter()).copied().filter(|&c| self.controllable[c]).collect();
                cand.sort_unstable();
                cand.dedup();
                for c in cand {
                    let (f2, r2, ..) = self.both(g, r, Some(c), &mut keys, false);
                    if f2.ok && r2.ok {
                        free_ok.push(c);
                    }
                }
            }
            let list = keys.list.clone();
            self.keys = keys;
            (self.fl, self.rl, self.q, self.stack) = (fl, rl, q, stack);
            return GroupResult { fwd: fok, ret: rok, ok, must, onpath, free_ok, keys: list };
        }
        let mut keys = std::mem::replace(&mut self.keys, Keys::new(0));
        keys.start();
        let (f, rs, fnodes, rb) = self.both(g, r, None, &mut keys, need_onpath);
        let ok = f.ok && rs.ok;
        let mut must = false;
        if ok && need_must {
            let b = &self.blocked[g];
            let rblocked: &[bool] = rb.as_deref().unwrap_or(&b.ret);
            must = Self::must(r, g.sr, g.dr, g.dt, &b.fwd) && Self::must(r, g.dr, g.sr, g.st, rblocked);
        }
        let mut free_ok = Vec::new();
        if with_free && !ok {
            for c in 0..n {
                if (f.seen[c] || rs.seen[c]) && self.controllable[c] {
                    let (f2, r2, ..) = self.both(g, r, Some(c), &mut keys, false);
                    if f2.ok && r2.ok {
                        free_ok.push(c);
                    }
                }
            }
        }
        let onpath = if ok && need_onpath { (0..n).filter(|&u| fnodes[u]).collect() } else { Vec::new() };
        let mut list = keys.list.clone();
        list.sort_unstable();
        self.keys = keys;
        GroupResult { fwd: f.ok, ret: rs.ok, ok, must, onpath, free_ok, keys: list }
    }
}

// ------------------------------------------------------------ stateful routers without listing paths
//
// A connection works when some good forward path and some good return path cross the same set of
// stateful routers. Instead of listing paths, each router keeps the sets of stateful routers of the
// good paths from it to the destination (its "signatures"). The forwarding graph towards one target
// is acyclic (costs fall along next hops inside each routing phase, and OSPF never leaves an area's
// intra-area routing again), so this is a dynamic program over the graph. Its cost grows with the
// number of distinct signatures (at most 2^k for k stateful routers on the paths), not with the
// number of paths. A router that may forward anywhere (a controlled router c) can send traffic back
// towards where it came from; a simple path must then not meet itself again, which is handled
// exactly by listing only the part of the prefix that the suffix could meet: the routers upstream
// of c and downstream of c's chosen neighbour, a region that is empty unless c sends traffic back.

/// Set of stateful routers on a path: one bit per stateful router the connection can meet.
type Sig = u128;

fn put(v: &mut Vec<Sig>, s: Sig) {
    if !v.contains(&s) {
        v.push(s);
    }
}

/// The forwarding graph of one direction: next hops towards target dt, at `free` every link, and
/// nothing after the destination router.
struct Fg<'a> {
    r: &'a Routing,
    dst: usize,
    dt: usize,
    free: Option<usize>,
}

impl Fg<'_> {
    fn hops(&self, u: usize) -> Vec<usize> {
        if u == self.dst {
            Vec::new()
        } else if Some(u) == self.free {
            self.r.adj[u].iter().map(|x| x.0).collect()
        } else {
            self.r.nh(u, self.dt).iter().map(|&v| v as usize).collect()
        }
    }

    /// Routers reachable from src (marked in touched), the index key of every next-hop set or link
    /// list read, and whether some router other than the destination and `free` has no next hop.
    fn reach(&self, src: usize, keys: &mut Keys, touched: &mut [bool]) -> (Vec<bool>, bool) {
        let (n, nt) = (self.r.n, self.r.nt);
        let mut seen = vec![false; n];
        let mut dead = false;
        let mut st = vec![src];
        seen[src] = true;
        while let Some(u) = st.pop() {
            touched[u] = true;
            if u == self.dst {
                continue;
            }
            keys.push(if Some(u) == self.free { key_adj(n, nt, u) } else { key_nh(nt, u, self.dt) });
            let h = self.hops(u);
            if h.is_empty() && Some(u) != self.free {
                dead = true;
            }
            for v in h {
                if !seen[v] {
                    seen[v] = true;
                    st.push(v);
                }
            }
        }
        (seen, dead)
    }
}

/// Paths from one router to the destination: signatures of the good ones (every router passes),
/// whether a complete path exists, signatures of every complete path (two at most are kept), and
/// whether every complete path is good.
#[derive(Clone, Default)]
struct Suf {
    good: Vec<Sig>,
    complete: bool,
    all: Vec<Sig>,
    allgood: bool,
}

/// Suffix sets of u and of everything reachable from it, skipping routers in `cut`. Err on a cycle.
/// `order` receives the routers in post-order (children first).
#[allow(clippy::too_many_arguments)]
fn suffix(fg: &Fg, u: usize, blocked: &[bool], cut: &[bool], bit: &[Sig], memo: &mut [Option<Suf>], on: &mut [bool],
          order: &mut Vec<usize>) -> Result<(), ()> {
    if memo[u].is_some() {
        return Ok(());
    }
    if on[u] {
        return Err(());
    }
    if u == fg.dst {
        memo[u] = Some(Suf { good: if blocked[u] { vec![] } else { vec![bit[u]] }, complete: true, all: vec![bit[u]],
                             allgood: !blocked[u] });
        order.push(u);
        return Ok(());
    }
    on[u] = true;
    let mut s = Suf { allgood: true, ..Default::default() };
    for v in fg.hops(u) {
        if cut[v] {
            continue;
        }
        suffix(fg, v, blocked, cut, bit, memo, on, order)?;
        let sv = memo[v].as_ref().unwrap();
        if sv.complete {
            s.complete = true;
            s.allgood &= sv.allgood;
        }
        if !blocked[u] {
            for &x in &sv.good {
                put(&mut s.good, x | bit[u]);
            }
        }
        for &x in &sv.all {
            if s.all.len() < 2 {
                put(&mut s.all, x | bit[u]);
            }
        }
    }
    if blocked[u] && s.complete {
        s.allgood = false;
    }
    on[u] = false;
    memo[u] = Some(s);
    order.push(u);
    Ok(())
}

type Table = Vec<Option<Suf>>;

/// Suffix sets from src with the routers in `cut` removed (a fresh table).
fn suffix_from(fg: &Fg, src: usize, blocked: &[bool], cut: &[bool], bit: &[Sig]) -> Result<(Table, Vec<usize>), ()> {
    let n = fg.r.n;
    let (mut memo, mut on, mut order) = (vec![None; n], vec![false; n], Vec::new());
    if !cut[src] {
        suffix(fg, src, blocked, cut, bit, &mut memo, &mut on, &mut order)?;
    }
    Ok((memo, order))
}

/// Signatures of the good simple paths from src to the destination when router c may forward over
/// any of its links (c reachable from src and not the destination). Err on a cycle.
fn free_sigs(fg: &Fg, src: usize, c: usize, blocked: &[bool], bit: &[Sig]) -> Result<Vec<Sig>, ()> {
    let n = fg.r.n;
    let mut cut_c = vec![false; n];
    cut_c[c] = true;
    // the graph without c's own (free) links: next hops only, c is an end point
    let nofree = Fg { r: fg.r, dst: fg.dst, dt: fg.dt, free: None };
    let hops_nc = |u: usize| -> Vec<usize> { if u == c { Vec::new() } else { nofree.hops(u) } };
    let mut sigs = Vec::new();
    // paths that avoid c
    if src != c {
        let (m, _) = suffix_from(&nofree, src, blocked, &cut_c, bit)?;
        if let Some(sf) = &m[src] {
            sigs.extend(sf.good.iter().copied());
        }
    }
    if blocked[c] {
        return Ok(sigs);
    }
    // topological order of the routers reachable from src (next hops, c an end point)
    let mut order = Vec::new();
    {
        let (mut state, mut st) = (vec![0u8; n], vec![(src, false)]);
        while let Some((u, done)) = st.pop() {
            if done {
                state[u] = 2;
                order.push(u);
                continue;
            }
            if state[u] != 0 {
                continue;
            }
            state[u] = 1;
            st.push((u, true));
            for v in hops_nc(u) {
                if state[v] == 1 {
                    return Err(());
                }
                if state[v] == 0 {
                    st.push((v, false));
                }
            }
        }
    }
    order.reverse(); // src first
    // good prefixes src -> x (x included), avoiding the routers in skip
    let prefixes = |skip: &[bool]| -> Vec<Vec<Sig>> {
        let mut pre: Vec<Vec<Sig>> = vec![Vec::new(); n];
        if !blocked[src] && !skip[src] {
            pre[src].push(bit[src]);
        }
        for &u in &order {
            if pre[u].is_empty() {
                continue;
            }
            let pu = pre[u].clone();
            for v in hops_nc(u) {
                if !blocked[v] && !skip[v] {
                    for &p in &pu {
                        put(&mut pre[v], p | bit[v]);
                    }
                }
            }
        }
        pre
    };
    let pre = prefixes(&vec![false; n]);
    if pre[c].is_empty() {
        return Ok(sigs);
    }
    // up[x]: x reaches c over next hops
    let mut up = vec![false; n];
    up[c] = true;
    for &u in order.iter().rev() {
        if u != c && hops_nc(u).iter().any(|&v| up[v]) {
            up[u] = true;
        }
    }
    // suffixes from c's neighbours, avoiding c
    let mut shared: Table = vec![None; n];
    {
        let (mut on, mut o) = (vec![false; n], Vec::new());
        for &(v, _) in &fg.r.adj[c] {
            suffix(&nofree, v, blocked, &cut_c, bit, &mut shared, &mut on, &mut o)?;
        }
    }
    let combine = |heads: &[Sig], tails: &[Sig], out: &mut Vec<Sig>| {
        for &h in heads {
            for &t in tails {
                put(out, h | t);
            }
        }
    };
    for &(v, _) in &fg.r.adj[c] {
        let Some(sv) = &shared[v] else { continue };
        if sv.good.is_empty() {
            continue;
        }
        // z: routers the suffix from v can meet that lie on good prefixes towards c
        let mut down = vec![false; n];
        let mut st = vec![v];
        down[v] = true;
        while let Some(u) = st.pop() {
            for w in hops_nc(u) {
                if w != c && !down[w] {
                    down[w] = true;
                    st.push(w);
                }
            }
        }
        let z: Vec<bool> = (0..n).map(|x| x != c && down[x] && up[x] && !blocked[x] && !pre[x].is_empty()).collect();
        if !z.iter().any(|&x| x) {
            combine(&pre[c], &sv.good, &mut sigs);
            continue;
        }
        // prefixes that avoid z cannot meet the suffix
        let pre_nz = prefixes(&z);
        combine(&pre_nz[c], &sv.good, &mut sigs);
        // prefixes whose tail runs through z: list the tails (inside z, ending next to c)
        for x in (0..n).filter(|&x| z[x]) {
            let heads: Vec<Sig> = if x == src {
                vec![0]
            } else {
                let mut h = Vec::new();
                for y in (0..n).filter(|&y| !z[y] && !pre_nz[y].is_empty() && hops_nc(y).contains(&x)) {
                    for &p in &pre_nz[y] {
                        put(&mut h, p);
                    }
                }
                h
            };
            if heads.is_empty() {
                continue;
            }
            let mut path = vec![x];
            let mut stack: Vec<(usize, usize)> = vec![(x, 0)];
            while let Some(&(t, i)) = stack.last() {
                let h = hops_nc(t);
                if i == 0 && h.contains(&c) && !path.contains(&v) {
                    let mut cut = cut_c.clone();
                    for &q in &path {
                        cut[q] = true;
                    }
                    let (m, _) = suffix_from(&nofree, v, blocked, &cut, bit)?;
                    if let Some(sfx) = &m[v] {
                        let tsig = path.iter().fold(bit[c], |a, &q| a | bit[q]);
                        let tails: Vec<Sig> = sfx.good.iter().map(|&s| s | tsig).collect();
                        combine(&heads, &tails, &mut sigs);
                    }
                }
                if i < h.len() {
                    stack.last_mut().unwrap().1 += 1;
                    let w = h[i];
                    if z[w] && !path.contains(&w) {
                        path.push(w);
                        stack.push((w, 0));
                    }
                } else {
                    stack.pop();
                    path.pop();
                }
            }
        }
    }
    Ok(sigs)
}

/// Per-connection reach with stateful routers from signature sets (see above). Returns the same
/// (fwd, ok, must, onpath, touched) as the path-listing method (with `free`, only fwd, ok and
/// touched), or None on a forwarding loop.
fn conn_sets(r: &Routing, g: &Group, bfwd: &[bool], bret: &[bool], stateful: &[bool], free: Option<usize>, keys: &mut Keys)
    -> Option<(bool, bool, bool, Vec<bool>, Vec<bool>)> {
    let n = r.n;
    let ff = Fg { r, dst: g.dr, dt: g.dt, free };
    let rf = Fg { r, dst: g.sr, dt: g.st, free };
    let mut touched = vec![false; n];
    let (fseen, fdead) = ff.reach(g.sr, keys, &mut touched);
    let (rseen, rdead) = rf.reach(g.dr, keys, &mut touched);
    let mut bit = vec![0 as Sig; n];
    let mut k = 0;
    for u in 0..n {
        if stateful[u] && touched[u] {
            assert!(k < 128, "more than 128 stateful routers on the paths of one connection");
            bit[u] = 1 << k;
            k += 1;
        }
    }
    let none = vec![false; n];
    if let Some(c) = free {
        let side = |fg: &Fg, src: usize, seen: &[bool], blocked: &[bool]| -> Result<Vec<Sig>, ()> {
            if c == fg.dst || !seen[c] {
                let plain = Fg { r, dst: fg.dst, dt: fg.dt, free: None };
                let (m, _) = suffix_from(&plain, src, blocked, &none, &bit)?;
                Ok(m[src].as_ref().map(|s| s.good.clone()).unwrap_or_default())
            } else {
                free_sigs(fg, src, c, blocked, &bit)
            }
        };
        let fs = side(&ff, g.sr, &fseen, bfwd).ok()?;
        let rs = side(&rf, g.dr, &rseen, bret).ok()?;
        let ok = fs.iter().any(|x| rs.contains(x));
        return Some((!fs.is_empty(), ok, false, Vec::new(), touched));
    }
    let (fm, forder) = suffix_from(&ff, g.sr, bfwd, &none, &bit).ok()?;
    let (rm, _) = suffix_from(&rf, g.dr, bret, &none, &bit).ok()?;
    let fsuf = fm[g.sr].clone().unwrap_or_default();
    let rsuf = rm[g.dr].clone().unwrap_or_default();
    let matched: Vec<Sig> = fsuf.good.iter().copied().filter(|x| rsuf.good.contains(x)).collect();
    let ok = !matched.is_empty();
    let fwd = !fsuf.good.is_empty();
    let mut must = ok && !fdead && !rdead && fsuf.allgood && rsuf.allgood;
    if must {
        let mut all = fsuf.all.clone();
        for &x in &rsuf.all {
            put(&mut all, x);
        }
        must = all.len() == 1;
    }
    let mut onpath = vec![false; n];
    if ok {
        // good prefixes in topological order (reverse post-order from the source)
        let mut pre: Vec<Vec<Sig>> = vec![Vec::new(); n];
        if !bfwd[g.sr] {
            pre[g.sr].push(bit[g.sr]);
        }
        for &u in forder.iter().rev() {
            let gu = match &fm[u] {
                Some(s) if !s.good.is_empty() && !pre[u].is_empty() => s.good.clone(),
                _ => continue,
            };
            onpath[u] = pre[u].iter().any(|&p| gu.iter().any(|&s| matched.contains(&(p | s))));
            let pu = pre[u].clone();
            for v in ff.hops(u) {
                if fm[v].as_ref().is_some_and(|s| !s.good.is_empty()) {
                    for &p in &pu {
                        put(&mut pre[v], p | bit[v]);
                    }
                }
            }
        }
    }
    Some((fwd, ok, must, onpath, touched))
}
