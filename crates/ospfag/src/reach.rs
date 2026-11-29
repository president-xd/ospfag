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
    pub sz: u32,
    pub dst_mgmt: bool,
    /// Terminated by router dr itself (a prefix lie): no filter at dr in either direction.
    pub dst_local: bool,
    pub dr: usize,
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
        deny: FxSet<(usize, u32, u32, u32)>,
        acl_services: FxSet<u32>,
        stateful: Vec<bool>,
        controllable: Vec<bool>,
        mgmt_from: Vec<FxSet<u32>>,
        star: u32,
        mgmt: u32,
    ) -> Self {
        ReachCalc { n, deny, acl_services, stateful, controllable, mgmt_from, star, mgmt, blocked: FxMap::default(),
                    keys: Keys::new(n * n + n), legacy_stateful: LEGACY_STATEFUL.load(std::sync::atomic::Ordering::SeqCst)
                        || std::env::var("OSPFAG_LEGACY_STATEFUL").is_ok() }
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
    fn bfs(r: &Routing, src: usize, dst: usize, blocked: &[bool], free: Option<usize>, keys: &mut Keys, stop_early: bool) -> Search {
        let n = r.n;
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
                keys.push(key_adj(n, u));
                for &(v, _) in &r.adj[u] {
                    if !seen[v] && !blocked[v] {
                        seen[v] = true;
                        q.push_back(v);
                    }
                }
            } else {
                keys.push(key_nh(n, u, dst));
                for &v in r.nh(u, dst) {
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

    fn on_path(r: &Routing, seen: &[bool], dst: usize) -> Vec<bool> {
        let n = r.n;
        let mut out = vec![false; n];
        out[dst] = true;
        // repeat until no change: a router is on the path if one of its next hops is (within seen)
        let mut changed = true;
        while changed {
            changed = false;
            for u in 0..n {
                if seen[u] && !out[u] && r.nh(u, dst).iter().any(|&v| out[v as usize] && seen[v as usize]) {
                    out[u] = true;
                    changed = true;
                }
            }
        }
        out
    }

    fn must(r: &Routing, src: usize, dst: usize, blocked: &[bool]) -> bool {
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
            let hops = r.nh(u, dst);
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
        let f = Self::bfs(r, g.sr, g.dr, &b.fwd, free, keys, early);
        if early && !f.ok {
            let none = Search { seen: Vec::new(), ok: false };
            return (f, none, Vec::new(), None);
        }
        let fnodes = if free.is_some() {
            f.seen.clone()
        } else if need_nodes || b.any_stateful {
            if f.ok { Self::on_path(r, &f.seen, g.dr) } else { vec![false; n] }
        } else {
            Vec::new()
        };
        if b.any_stateful {
            let rb: Vec<bool> = (0..n).map(|u| b.ret[u] || (b.stateful[u] && !fnodes[u])).collect();
            let rs = Self::bfs(r, g.dr, g.sr, &rb, free, keys, early);
            (f, rs, fnodes, Some(rb))
        } else {
            let rs = Self::bfs(r, g.dr, g.sr, &b.ret, free, keys, early);
            (f, rs, fnodes, None)
        }
    }

    /// Every simple forwarding path from src to dst (at `free` any link, elsewhere the next hops
    /// towards dst), the routers touched on the way (dead ends included), and whether some router
    /// on the way has no next hop. Records the index key of every next-hop set or link list read.
    fn paths(r: &Routing, src: usize, dst: usize, free: Option<usize>, keys: &mut Keys, touched: &mut [bool])
        -> (Vec<Vec<usize>>, bool) {
        #[allow(clippy::too_many_arguments)]
        fn go(r: &Routing, u: usize, dst: usize, free: Option<usize>, keys: &mut Keys, touched: &mut [bool],
              path: &mut Vec<usize>, on: &mut [bool], out: &mut Vec<Vec<usize>>, dead: &mut bool) {
            touched[u] = true;
            if u == dst {
                out.push(path.clone());
                assert!(out.len() <= MAX_PATHS, "more than {MAX_PATHS} forwarding paths through stateful routers");
                return;
            }
            let n = r.n;
            let hops: Vec<usize> = if Some(u) == free {
                keys.push(key_adj(n, u));
                r.adj[u].iter().map(|x| x.0).collect()
            } else {
                keys.push(key_nh(n, u, dst));
                r.nh(u, dst).iter().map(|&v| v as usize).collect()
            };
            if hops.is_empty() && Some(u) != free {
                *dead = true;
            }
            for v in hops {
                if !on[v] {
                    on[v] = true;
                    path.push(v);
                    go(r, v, dst, free, keys, touched, path, on, out, dead);
                    path.pop();
                    on[v] = false;
                }
            }
        }
        let (mut out, mut dead) = (Vec::new(), false);
        let mut on = vec![false; r.n];
        on[src] = true;
        go(r, src, dst, free, keys, touched, &mut vec![src], &mut on, &mut out, &mut dead);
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
        let (fp, fdead) = Self::paths(r, g.sr, g.dr, free, keys, &mut touched);
        let (rp, rdead) = Self::paths(r, g.dr, g.sr, free, keys, &mut touched);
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
        let mut keys = std::mem::replace(&mut self.keys, Keys::new(0));
        keys.start();
        let (f, rs, fnodes, rb) = self.both(g, r, None, &mut keys, need_onpath);
        let ok = f.ok && rs.ok;
        let mut must = false;
        if ok && need_must {
            let b = &self.blocked[g];
            let rblocked: &[bool] = rb.as_deref().unwrap_or(&b.ret);
            must = Self::must(r, g.sr, g.dr, &b.fwd) && Self::must(r, g.dr, g.sr, rblocked);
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
