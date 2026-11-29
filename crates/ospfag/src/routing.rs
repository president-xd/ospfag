//! Routing layer (Part B): per-router SPF with equal-cost next-hop sets.
//! Next hops are kept per router u in one flat row (offsets + data over all targets t), so an
//! update can replace exactly the rows whose inputs changed, in place, and an undo puts back only
//! those rows. An update therefore costs time in proportion to the affected sources and routers,
//! not to n squared.

use crate::model::{Network, INF};
use std::cmp::Reverse;
use std::collections::BinaryHeap;

/// Next hops of one router: those towards t are dat[off[t] .. off[t + 1]], sorted.
#[derive(Clone, PartialEq, Debug, Default)]
pub struct NhRow {
    off: Vec<u32>,
    dat: Vec<u32>,
}

impl NhRow {
    #[inline]
    fn get(&self, t: usize) -> &[u32] {
        &self.dat[self.off[t] as usize..self.off[t + 1] as usize]
    }
}

#[derive(Clone, PartialEq, Debug)]
pub struct Routing {
    pub n: usize,
    pub adj: Vec<Vec<(usize, i64)>>, // usable links only, sorted by neighbour
    pub dist: Vec<i64>,              // dist[u * n + t], INF if unreachable
    nh: Vec<NhRow>,                  // next-hop row of each router
}

impl Routing {
    #[inline]
    pub fn nh(&self, u: usize, t: usize) -> &[u32] {
        self.nh[u].get(t)
    }
    #[inline]
    pub fn d(&self, u: usize, t: usize) -> i64 {
        self.dist[u * self.n + t]
    }
}

pub fn adjacency(net: &Network, idx: &dyn Fn(&str) -> usize) -> Vec<Vec<(usize, i64)>> {
    let mut adj = vec![Vec::new(); net.routers.len()];
    for l in &net.links {
        if l.usable() {
            let (a, b) = (idx(&l.a), idx(&l.b));
            adj[a].push((b, l.cost_ab));
            adj[b].push((a, l.cost_ba));
        }
    }
    for row in adj.iter_mut() {
        row.sort();
    }
    adj
}

fn dijkstra(adj: &[Vec<(usize, i64)>], s: usize, d: &mut [i64], pq: &mut BinaryHeap<Reverse<(i64, usize)>>) {
    d.fill(INF);
    d[s] = 0;
    pq.clear();
    pq.push(Reverse((0i64, s)));
    while let Some(Reverse((du, u))) = pq.pop() {
        if du > d[u] {
            continue;
        }
        for &(v, c) in &adj[u] {
            let nd = du + c;
            if nd < d[v] {
                d[v] = nd;
                pq.push(Reverse((nd, v)));
            }
        }
    }
}

/// Next-hop row of router u: the neighbours v with c(u, v) + d(v, t) == d(u, t), for every t.
fn nh_row(adj: &[Vec<(usize, i64)>], dist: &[i64], n: usize, u: usize) -> NhRow {
    let mut off = Vec::with_capacity(n + 1);
    let mut dat = Vec::new();
    for t in 0..n {
        off.push(dat.len() as u32);
        let dut = dist[u * n + t];
        if t == u || dut == INF {
            continue;
        }
        for &(v, c) in &adj[u] {
            let dvt = dist[v * n + t];
            if dvt != INF && c + dvt == dut {
                dat.push(v as u32);
            }
        }
    }
    off.push(dat.len() as u32);
    NhRow { off, dat }
}

pub fn compute(net: &Network, idx: &dyn Fn(&str) -> usize) -> Routing {
    let adj = adjacency(net, idx);
    let n = adj.len();
    let mut dist = vec![INF; n * n];
    let mut pq = BinaryHeap::new();
    for s in 0..n {
        dijkstra(&adj, s, &mut dist[s * n..(s + 1) * n], &mut pq);
    }
    let nh = (0..n).map(|u| nh_row(&adj, &dist, n, u)).collect();
    Routing { n, adj, dist, nh }
}

/// What an in-place update changed: the index keys whose forwarding changed (next hops of
/// (router, target) pairs, then router adjacencies), and the replaced rows, for an exact undo.
#[derive(Debug, Default)]
pub struct Delta {
    pub keys: Vec<u64>,
    /// Number of (router, target) pairs whose next-hop set changed.
    pub changed_nh: usize,
    old_adj: Vec<(usize, Vec<(usize, i64)>)>,
    old_dist: Vec<(usize, Vec<i64>)>,
    old_nh: Vec<(usize, NhRow)>,
}

/// Incremental SPF after link changes, in place. A source's distances can change only if a
/// changed link is (or becomes) on one of its shortest paths:
///   * cost increase or removal of u->v: only if d(s,u) + old cost == d(s,v);
///   * cost decrease or addition of u->v: only if d(s,u) + new cost < d(s,v).
/// Next hops of router u depend only on u's links and the distance rows of u and its neighbours,
/// so they are rebuilt only where one of those changed. The result equals `compute` exactly
/// (tests/routing.rs checks it after every change of long random sequences).
/// Cost: O(m + n * |changed arcs|) to find the affected sources, one Dijkstra per affected
/// source, and O(n * deg(u)) per rebuilt next-hop row; no n-squared copy or comparison.
pub fn update_in_place(r: &mut Routing, net: &Network, idx: &dyn Fn(&str) -> usize) -> Delta {
    let adj = adjacency(net, idx);
    let n = r.n;
    assert_eq!(adj.len(), n, "the router set cannot change");
    // changed directed edges: (u, v, old cost or INF, new cost or INF)
    let mut changed: Vec<(usize, usize, i64, i64)> = Vec::new();
    let mut adj_changed = vec![false; n];
    for u in 0..n {
        if r.adj[u] == adj[u] {
            continue;
        }
        adj_changed[u] = true;
        let (mut i, mut j) = (0, 0);
        let (a, b) = (&r.adj[u], &adj[u]);
        while i < a.len() || j < b.len() {
            if j == b.len() || (i < a.len() && a[i].0 < b[j].0) {
                changed.push((u, a[i].0, a[i].1, INF));
                i += 1;
            } else if i == a.len() || b[j].0 < a[i].0 {
                changed.push((u, b[j].0, INF, b[j].1));
                j += 1;
            } else {
                if a[i].1 != b[j].1 {
                    changed.push((u, a[i].0, a[i].1, b[j].1));
                }
                i += 1;
                j += 1;
            }
        }
    }
    let mut d = Delta::default();
    if changed.is_empty() {
        return d;
    }
    let mut row_changed = vec![false; n];
    let mut pq = BinaryHeap::new();
    let mut fresh = vec![INF; n];
    for s in 0..n {
        let row = &r.dist[s * n..(s + 1) * n];
        let affected = changed.iter().any(|&(u, v, co, cn)| {
            if row[u] == INF {
                return false;
            }
            (co != INF && (cn == INF || cn > co) && row[u] + co == row[v])
                || (cn != INF && (co == INF || cn < co) && (row[v] == INF || row[u] + cn < row[v]))
        });
        if affected {
            dijkstra(&adj, s, &mut fresh, &mut pq);
            if fresh[..] != row[..] {
                d.old_dist.push((s, row.to_vec()));
                r.dist[s * n..(s + 1) * n].copy_from_slice(&fresh);
                row_changed[s] = true;
            }
        }
    }
    let mut rebuild = adj_changed.clone();
    for u in 0..n {
        if row_changed[u] || r.adj[u].iter().chain(adj[u].iter()).any(|&(v, _)| row_changed[v]) {
            rebuild[u] = true;
        }
    }
    for u in 0..n {
        if adj_changed[u] {
            let old = std::mem::replace(&mut r.adj[u], adj[u].clone());
            d.old_adj.push((u, old));
        }
    }
    for u in 0..n {
        if rebuild[u] {
            let row = nh_row(&r.adj, &r.dist, n, u);
            if row != r.nh[u] {
                for t in 0..n {
                    if row.get(t) != r.nh[u].get(t) {
                        d.keys.push(key_nh(n, u, t));
                        d.changed_nh += 1;
                    }
                }
                let old = std::mem::replace(&mut r.nh[u], row);
                d.old_nh.push((u, old));
            }
        }
        if adj_changed[u] {
            d.keys.push(key_adj(n, u));
        }
    }
    d
}

/// Undo an in-place update exactly: the rows it replaced are put back.
pub fn undo(r: &mut Routing, d: Delta) {
    let n = r.n;
    for (u, row) in d.old_nh {
        r.nh[u] = row;
    }
    for (s, row) in d.old_dist {
        r.dist[s * n..(s + 1) * n].copy_from_slice(&row);
    }
    for (u, row) in d.old_adj {
        r.adj[u] = row;
    }
}

/// Incremental SPF that leaves `old` unchanged (a copy, then `update_in_place`).
pub fn update(old: &Routing, net: &Network, idx: &dyn Fn(&str) -> usize) -> Routing {
    let mut r = old.clone();
    update_in_place(&mut r, net, idx);
    r
}

pub fn key_nh(n: usize, u: usize, t: usize) -> u64 {
    (u * n + t) as u64
}

pub fn key_adj(n: usize, u: usize) -> u64 {
    (n * n + u) as u64
}

/// Index keys whose forwarding differs between two routing states (next hops and adjacencies).
pub fn diff(old: &Routing, new: &Routing) -> Vec<u64> {
    let n = new.n;
    let mut keys = Vec::new();
    for u in 0..n {
        if old.nh[u] != new.nh[u] {
            for t in 0..n {
                if old.nh(u, t) != new.nh(u, t) {
                    keys.push(key_nh(n, u, t));
                }
            }
        }
        if old.adj[u] != new.adj[u] {
            keys.push(key_adj(n, u));
        }
    }
    keys
}
