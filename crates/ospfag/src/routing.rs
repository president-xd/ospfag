//! Routing layer (Part B): per-router SPF with equal-cost next-hop sets, in one OSPF area or several.
//! Next hops are kept per router u in one flat row (offsets + data over all targets t), so an
//! update can replace exactly the rows whose inputs changed, in place, and an undo puts back only
//! those rows. An update therefore costs time in proportion to the affected sources and routers,
//! not to n squared.
//!
//! A routing target is the set of a router's addresses in one area. In a single-area network every
//! router has one target, itself (target t is router t), and everything below reduces to plain SPF.
//! With several areas (RFC 2328 sections 16.1 and 16.2, no virtual links):
//!   * intra-area: a router in the target's area that reaches the target's router inside that area
//!     uses the area's shortest paths, whatever any other route costs;
//!   * an area border router (ABR, in the backbone and in other areas) advertises its intra-area
//!     routes into its other areas, and its routes learned over the backbone into its non-backbone
//!     areas (summary-LSAs; never a route back into the area it came from);
//!   * an ABR without an intra-area route uses only backbone summaries: the cheapest
//!     d0(u, B) + (B's intra-area cost) over the other ABRs B;
//!   * any other router uses the summaries of its one area: the cheapest dA(u, B) + (B's cost) over
//!     the ABRs B of that area whose route is not associated with that area;
//!   * equal costs merge their next hops (equal-cost multipath across ABRs).

use crate::model::{Network, INF};
use std::cmp::Reverse;
use std::collections::BinaryHeap;

/// Next hops of one router: those towards target t are dat[off[t] .. off[t + 1]], sorted.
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

/// The areas of a network with more than one area (or one area other than the backbone).
#[derive(Clone, PartialEq, Debug)]
struct Areas {
    /// Area ids, sorted.
    ids: Vec<u32>,
    /// member[a][u]: router u has an interface in area a (a link, up or not, or a subnet).
    member: Vec<Vec<bool>>,
    /// adj[a][u]: u's usable links in area a, sorted by neighbour.
    adj: Vec<Vec<Vec<(usize, i64)>>>,
    /// dist[a][u * n + v]: shortest path inside area a (INF if none or if u is not in a).
    dist: Vec<Vec<i64>>,
    /// Routers in more than one area (the model's checks put every one of them in the backbone).
    abr: Vec<bool>,
    abrs: Vec<usize>,
    /// Index of the backbone (area 0) in ids.
    bb: Option<usize>,
}

#[derive(Clone, PartialEq, Debug)]
pub struct Routing {
    pub n: usize,
    /// Number of routing targets (n in a single-area network).
    pub nt: usize,
    /// Target -> (router, area id). A router's targets are consecutive, by area.
    pub tgt: Vec<(usize, u32)>,
    /// first[u]..first[u + 1]: the targets of router u.
    first: Vec<usize>,
    /// Target of each router's own addresses (its lowest area).
    home_t: Vec<usize>,
    pub adj: Vec<Vec<(usize, i64)>>, // usable links only (every area), sorted by neighbour
    pub dist: Vec<i64>,              // dist[u * nt + t], INF if unreachable
    nh: Vec<NhRow>,                  // next-hop row of each router
    areas: Option<Areas>,
}

impl Routing {
    #[inline]
    pub fn nh(&self, u: usize, t: usize) -> &[u32] {
        self.nh[u].get(t)
    }
    #[inline]
    pub fn d(&self, u: usize, t: usize) -> i64 {
        self.dist[u * self.nt + t]
    }
    /// The target of router r's addresses in area `area` (None if r has no interface there).
    pub fn target(&self, r: usize, area: u32) -> Option<usize> {
        (self.first[r]..self.first[r + 1]).find(|&t| self.tgt[t].1 == area)
    }
    /// The target of router r's own addresses (management, router-sourced traffic, prefix lies).
    #[inline]
    pub fn home(&self, r: usize) -> usize {
        self.home_t[r]
    }
    #[inline]
    pub fn owner(&self, t: usize) -> usize {
        self.tgt[t].0
    }
    pub fn multi_area(&self) -> bool {
        self.areas.is_some()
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

/// Usable links of one area.
fn area_adjacency(net: &Network, idx: &dyn Fn(&str) -> usize, area: u32) -> Vec<Vec<(usize, i64)>> {
    let mut adj = vec![Vec::new(); net.routers.len()];
    for l in &net.links {
        if l.usable() && l.area == area {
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

/// Cost of the link w -> v in a sorted adjacency, if it exists.
#[inline]
fn link_cost(adj: &[Vec<(usize, i64)>], w: usize, v: usize) -> Option<i64> {
    adj[w].binary_search_by_key(&v, |x| x.0).ok().map(|i| adj[w][i].1)
}

/// Reusable buffers of the dynamic shortest-path update.
#[derive(Default)]
struct DynBuf {
    affected: Vec<bool>,
    list: Vec<usize>,
    cand: BinaryHeap<Reverse<(i64, usize)>>,
}

/// Distances from s after the link changes `changed` ((u, v, old cost or INF, new cost or INF) per
/// directed link), updated from the old distances `old` instead of a new Dijkstra (the dynamic
/// shortest-path method of Ramalingam and Reps, for positive costs). Only routers whose distance
/// can change are touched:
///   1. a router is affected if a change took away its last shortest-path link from an unaffected
///      router (the far ends of changed shortest-path links are checked in order of old distance,
///      so every parent is decided first; children of affected routers are checked in turn);
///   2. affected routers get their best distance over links from unaffected routers;
///   3. cost decreases and new links relax their far end;
///   4. Dijkstra continues from every router lowered in 2 and 3.
/// The result equals a fresh Dijkstra (tests/routing.rs compares them after every change).
#[allow(clippy::too_many_arguments)]
fn dynamic_sssp(adj: &[Vec<(usize, i64)>], s: usize, changed: &[(usize, usize, i64, i64)], old: &[i64], d: &mut [i64],
                pq: &mut BinaryHeap<Reverse<(i64, usize)>>, buf: &mut DynBuf) {
    let n = adj.len();
    d.copy_from_slice(old);
    buf.affected.clear();
    buf.affected.resize(n, false);
    buf.list.clear();
    buf.cand.clear();
    // the far end of every changed link that was on a shortest path (a cost decrease included: the
    // near end may itself become affected, and then the far end must be checked)
    for &(u, v, co, _) in changed {
        if co != INF && old[u] != INF && old[u] + co == old[v] {
            buf.cand.push(Reverse((old[v], v)));
        }
    }
    while let Some(Reverse((dv, v))) = buf.cand.pop() {
        if buf.affected[v] || v == s {
            continue;
        }
        let supported = adj[v].iter().any(|&(w, _)| {
            !buf.affected[w] && old[w] != INF && link_cost(adj, w, v).is_some_and(|c| old[w] + c == dv)
        });
        if !supported {
            buf.affected[v] = true;
            buf.list.push(v);
            for &(x, c) in &adj[v] {
                if old[x] != INF && dv + c == old[x] {
                    buf.cand.push(Reverse((old[x], x)));
                }
            }
        }
    }
    pq.clear();
    for &v in &buf.list {
        d[v] = INF;
    }
    for &v in &buf.list {
        let mut best = INF;
        for &(w, _) in &adj[v] {
            if !buf.affected[w] && d[w] != INF {
                if let Some(c) = link_cost(adj, w, v) {
                    best = best.min(d[w] + c);
                }
            }
        }
        if best != INF {
            d[v] = best;
            pq.push(Reverse((best, v)));
        }
    }
    for &(u, v, co, cn) in changed {
        if cn != INF && (co == INF || cn < co) && d[u] != INF && d[u] + cn < d[v] {
            d[v] = d[u] + cn;
            pq.push(Reverse((d[v], v)));
        }
    }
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

/// Router names by index (the inverse of idx).
fn names(net: &Network, idx: &dyn Fn(&str) -> usize) -> Vec<String> {
    let mut v = vec![String::new(); net.routers.len()];
    for r in net.routers.keys() {
        v[idx(r)] = r.clone();
    }
    v
}

/// The targets of a network: (router, area) for every area a router has an interface in.
fn targets(net: &Network, idx: &dyn Fn(&str) -> usize) -> (Vec<(usize, u32)>, Vec<usize>, Vec<usize>) {
    let nm = names(net, idx);
    let (mut tgt, mut first, mut home) = (Vec::new(), Vec::new(), Vec::new());
    for (u, r) in nm.iter().enumerate() {
        first.push(tgt.len());
        home.push(tgt.len());
        for a in net.router_areas(r) {
            tgt.push((u, a));
        }
    }
    first.push(tgt.len());
    (tgt, first, home)
}

fn build_areas(net: &Network, idx: &dyn Fn(&str) -> usize) -> Areas {
    let nm = names(net, idx);
    let n = nm.len();
    let ra: Vec<Vec<u32>> = nm.iter().map(|r| net.router_areas(r)).collect();
    let mut ids: Vec<u32> = ra.iter().flatten().copied().collect();
    ids.sort_unstable();
    ids.dedup();
    let member: Vec<Vec<bool>> = ids.iter().map(|a| ra.iter().map(|x| x.contains(a)).collect()).collect();
    let adj: Vec<Vec<Vec<(usize, i64)>>> = ids.iter().map(|&a| area_adjacency(net, idx, a)).collect();
    let mut pq = BinaryHeap::new();
    let mut dist = Vec::with_capacity(ids.len());
    for (ai, _) in ids.iter().enumerate() {
        let mut d = vec![INF; n * n];
        for s in 0..n {
            if member[ai][s] {
                dijkstra(&adj[ai], s, &mut d[s * n..(s + 1) * n], &mut pq);
            }
        }
        dist.push(d);
    }
    let abr: Vec<bool> = ra.iter().map(|x| x.len() > 1).collect();
    let abrs = (0..n).filter(|&u| abr[u]).collect();
    let bb = ids.iter().position(|&a| a == 0);
    Areas { ids, member, adj, dist, abr, abrs, bb }
}

/// Neighbours of u on shortest paths to b inside one area, appended to out.
fn area_hops(ar: &Areas, n: usize, a: usize, u: usize, b: usize, out: &mut Vec<u32>) {
    let dub = ar.dist[a][u * n + b];
    for &(v, c) in &ar.adj[a][u] {
        let dvb = ar.dist[a][v * n + b];
        if dvb != INF && c + dvb == dub {
            out.push(v as u32);
        }
    }
}

/// Cost of ABR b's route to router d in area x: (cost, area the route is associated with).
fn abr_route(ar: &Areas, n: usize, b: usize, d: usize, x: usize) -> (i64, usize) {
    if ar.member[x][b] && ar.dist[x][b * n + d] != INF {
        return (ar.dist[x][b * n + d], x);
    }
    let Some(bb) = ar.bb else { return (INF, x) };
    if x == bb {
        return (INF, x); // backbone prefixes are never summarised into the backbone
    }
    let mut best = INF;
    for &b2 in &ar.abrs {
        if b2 != b && ar.member[x][b2] && ar.dist[x][b2 * n + d] != INF && ar.dist[bb][b * n + b2] != INF {
            best = best.min(ar.dist[bb][b * n + b2] + ar.dist[x][b2 * n + d]);
        }
    }
    (best, bb)
}

/// Route-table row of router u in a network with areas: the cost to every target and its next hops.
fn area_row(ar: &Areas, tgt: &[(usize, u32)], n: usize, u: usize, abr_rt: &[Vec<(i64, usize)>]) -> (Vec<i64>, NhRow) {
    let nt = tgt.len();
    let mut dist = vec![INF; nt];
    let mut off = Vec::with_capacity(nt + 1);
    let mut dat: Vec<u32> = Vec::new();
    let my_area = ar.member.iter().position(|m| m[u]).expect("every router is in an area");
    for (t, &(d, xid)) in tgt.iter().enumerate() {
        off.push(dat.len() as u32);
        if d == u {
            dist[t] = 0;
            continue;
        }
        let x = ar.ids.binary_search(&xid).unwrap();
        if ar.member[x][u] && ar.dist[x][u * n + d] != INF {
            dist[t] = ar.dist[x][u * n + d];
            area_hops(ar, n, x, u, d, &mut dat);
            continue;
        }
        // inter-area: (area of the summaries, candidate ABRs with their advertised cost)
        let mut best = INF;
        let mut via: Vec<(usize, usize)> = Vec::new(); // (area, ABR)
        if ar.abr[u] {
            let Some(bb) = ar.bb else { continue };
            if x == bb {
                continue;
            }
            for &b in &ar.abrs {
                if b != u && ar.member[x][b] && ar.dist[x][b * n + d] != INF && ar.dist[bb][u * n + b] != INF {
                    let c = ar.dist[bb][u * n + b] + ar.dist[x][b * n + d];
                    if c < best {
                        best = c;
                        via.clear();
                    }
                    if c == best {
                        via.push((bb, b));
                    }
                }
            }
        } else {
            let a = my_area;
            for (k, &b) in ar.abrs.iter().enumerate() {
                if b == u || !ar.member[a][b] || ar.dist[a][u * n + b] == INF {
                    continue;
                }
                let (cb, assoc) = abr_rt[k][t];
                if cb == INF || assoc == a {
                    continue;
                }
                let c = ar.dist[a][u * n + b] + cb;
                if c < best {
                    best = c;
                    via.clear();
                }
                if c == best {
                    via.push((a, b));
                }
            }
        }
        if best == INF {
            continue;
        }
        dist[t] = best;
        let mut hops = Vec::new();
        for (a, b) in via {
            area_hops(ar, n, a, u, b, &mut hops);
        }
        hops.sort_unstable();
        hops.dedup();
        dat.extend(hops);
    }
    off.push(dat.len() as u32);
    (dist, NhRow { off, dat })
}

/// Every route-table row of a network with areas.
fn area_rows(ar: &Areas, tgt: &[(usize, u32)], n: usize) -> Vec<(Vec<i64>, NhRow)> {
    let abr_rt: Vec<Vec<(i64, usize)>> = ar
        .abrs
        .iter()
        .map(|&b| tgt.iter().map(|&(d, xid)| abr_route(ar, n, b, d, ar.ids.binary_search(&xid).unwrap())).collect())
        .collect();
    (0..n).map(|u| area_row(ar, tgt, n, u, &abr_rt)).collect()
}

pub fn compute(net: &Network, idx: &dyn Fn(&str) -> usize) -> Routing {
    let adj = adjacency(net, idx);
    let n = adj.len();
    let (tgt, first, home_t) = targets(net, idx);
    if !net.multi_area() {
        let mut dist = vec![INF; n * n];
        let mut pq = BinaryHeap::new();
        for s in 0..n {
            dijkstra(&adj, s, &mut dist[s * n..(s + 1) * n], &mut pq);
        }
        let nh = (0..n).map(|u| nh_row(&adj, &dist, n, u)).collect();
        return Routing { n, nt: n, tgt, first, home_t, adj, dist, nh, areas: None };
    }
    let ar = build_areas(net, idx);
    let nt = tgt.len();
    let mut dist = Vec::with_capacity(n * nt);
    let mut nh = Vec::with_capacity(n);
    for (d, row) in area_rows(&ar, &tgt, n) {
        dist.extend(d);
        nh.push(row);
    }
    Routing { n, nt, tgt, first, home_t, adj, dist, nh, areas: Some(ar) }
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
    old_area_adj: Vec<(usize, usize, Vec<(usize, i64)>)>,
    old_area_dist: Vec<(usize, usize, Vec<i64>)>,
}

/// Directed edges that differ between two adjacencies, (u, v, old cost or INF, new cost or INF),
/// and the routers whose link list changed.
fn changed_edges(old: &[Vec<(usize, i64)>], new: &[Vec<(usize, i64)>]) -> (Vec<(usize, usize, i64, i64)>, Vec<bool>) {
    let n = new.len();
    let mut changed = Vec::new();
    let mut adj_changed = vec![false; n];
    for u in 0..n {
        if old[u] == new[u] {
            continue;
        }
        adj_changed[u] = true;
        let (mut i, mut j) = (0, 0);
        let (a, b) = (&old[u], &new[u]);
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
    (changed, adj_changed)
}

/// A source's distances can change only if a changed link is (or becomes) on one of its shortest
/// paths: a cost increase or removal of u->v only if d(s,u) + old cost == d(s,v); a cost decrease
/// or addition of u->v only if d(s,u) + new cost < d(s,v).
fn affected(row: &[i64], changed: &[(usize, usize, i64, i64)]) -> bool {
    changed.iter().any(|&(u, v, co, cn)| {
        if row[u] == INF {
            return false;
        }
        (co != INF && (cn == INF || cn > co) && row[u] + co == row[v])
            || (cn != INF && (co == INF || cn < co) && (row[v] == INF || row[u] + cn < row[v]))
    })
}

/// Incremental SPF after link changes, in place. Only the sources a changed link can affect are
/// updated, each by the dynamic shortest-path method (`dynamic_sssp`), which touches only the routers
/// whose distance from that source can change (per area, with several areas). In a single-area network, next hops of router u
/// depend only on u's links and the distance rows of u and its neighbours, so they are rebuilt only
/// where one of those changed. With several areas every route-table row is recomputed from the
/// area distances (inter-area routes of one router depend on distances among the ABRs) and only
/// the rows that differ are replaced. The result equals `compute` exactly (tests/routing.rs and
/// tests/areas.rs check it after every change of long random sequences).
/// Cost (one area): O(m + n * |changed arcs|) to find the affected sources, one Dijkstra per affected
/// source, and O(n * deg(u)) per rebuilt next-hop row; no n-squared copy or comparison.
pub fn update_in_place(r: &mut Routing, net: &Network, idx: &dyn Fn(&str) -> usize) -> Delta {
    if r.areas.is_some() {
        return update_areas(r, net, idx);
    }
    let adj = adjacency(net, idx);
    let n = r.n;
    assert_eq!(adj.len(), n, "the router set cannot change");
    let (changed, adj_changed) = changed_edges(&r.adj, &adj);
    let mut d = Delta::default();
    if changed.is_empty() {
        return d;
    }
    let mut row_changed = vec![false; n];
    let mut pq = BinaryHeap::new();
    let mut buf = DynBuf::default();
    let mut fresh = vec![INF; n];
    for s in 0..n {
        let row = &r.dist[s * n..(s + 1) * n];
        if affected(row, &changed) {
            dynamic_sssp(&adj, s, &changed, row, &mut fresh, &mut pq, &mut buf);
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
            d.keys.push(key_adj(n, n, u));
        }
    }
    d
}

fn update_areas(r: &mut Routing, net: &Network, idx: &dyn Fn(&str) -> usize) -> Delta {
    let (n, nt) = (r.n, r.nt);
    let adj = adjacency(net, idx);
    assert_eq!(adj.len(), n, "the router set cannot change");
    let (changed, adj_changed) = changed_edges(&r.adj, &adj);
    let mut d = Delta::default();
    if changed.is_empty() {
        return d;
    }
    let ar = r.areas.as_mut().unwrap();
    let mut pq = BinaryHeap::new();
    let mut buf = DynBuf::default();
    let mut fresh = vec![INF; n];
    for a in 0..ar.ids.len() {
        let new_adj = area_adjacency(net, idx, ar.ids[a]);
        let (ch, ach) = changed_edges(&ar.adj[a], &new_adj);
        if ch.is_empty() {
            continue;
        }
        for s in 0..n {
            if !ar.member[a][s] {
                continue;
            }
            let row = &ar.dist[a][s * n..(s + 1) * n];
            if affected(row, &ch) {
                dynamic_sssp(&new_adj, s, &ch, row, &mut fresh, &mut pq, &mut buf);
                if fresh[..] != row[..] {
                    d.old_area_dist.push((a, s, row.to_vec()));
                    ar.dist[a][s * n..(s + 1) * n].copy_from_slice(&fresh);
                }
            }
        }
        for u in 0..n {
            if ach[u] {
                let old = std::mem::replace(&mut ar.adj[a][u], new_adj[u].clone());
                d.old_area_adj.push((a, u, old));
            }
        }
    }
    for u in 0..n {
        if adj_changed[u] {
            let old = std::mem::replace(&mut r.adj[u], adj[u].clone());
            d.old_adj.push((u, old));
        }
    }
    let rows = area_rows(r.areas.as_ref().unwrap(), &r.tgt, n);
    for (u, (dist, row)) in rows.into_iter().enumerate() {
        if r.dist[u * nt..(u + 1) * nt] != dist[..] {
            d.old_dist.push((u, r.dist[u * nt..(u + 1) * nt].to_vec()));
            r.dist[u * nt..(u + 1) * nt].copy_from_slice(&dist);
        }
        if row != r.nh[u] {
            for t in 0..nt {
                if row.get(t) != r.nh[u].get(t) {
                    d.keys.push(key_nh(nt, u, t));
                    d.changed_nh += 1;
                }
            }
            let old = std::mem::replace(&mut r.nh[u], row);
            d.old_nh.push((u, old));
        }
        if adj_changed[u] {
            d.keys.push(key_adj(n, nt, u));
        }
    }
    d
}

/// Undo an in-place update exactly: the rows it replaced are put back.
pub fn undo(r: &mut Routing, d: Delta) {
    let nt = r.nt;
    let n = r.n;
    for (u, row) in d.old_nh {
        r.nh[u] = row;
    }
    for (s, row) in d.old_dist {
        r.dist[s * nt..(s + 1) * nt].copy_from_slice(&row);
    }
    for (u, row) in d.old_adj {
        r.adj[u] = row;
    }
    if let Some(ar) = r.areas.as_mut() {
        for (a, s, row) in d.old_area_dist {
            ar.dist[a][s * n..(s + 1) * n].copy_from_slice(&row);
        }
        for (a, u, row) in d.old_area_adj {
            ar.adj[a][u] = row;
        }
    }
}

/// Incremental SPF that leaves `old` unchanged (a copy, then `update_in_place`).
pub fn update(old: &Routing, net: &Network, idx: &dyn Fn(&str) -> usize) -> Routing {
    let mut r = old.clone();
    update_in_place(&mut r, net, idx);
    r
}

/// Index key of the next hops of router u towards target t (nt targets).
pub fn key_nh(nt: usize, u: usize, t: usize) -> u64 {
    (u * nt + t) as u64
}

/// Index key of router u's link list (n routers, nt targets).
pub fn key_adj(n: usize, nt: usize, u: usize) -> u64 {
    (n * nt + u) as u64
}

/// Index keys whose forwarding differs between two routing states (next hops and adjacencies).
pub fn diff(old: &Routing, new: &Routing) -> Vec<u64> {
    let (n, nt) = (new.n, new.nt);
    let mut keys = Vec::new();
    for u in 0..n {
        if old.nh[u] != new.nh[u] {
            for t in 0..nt {
                if old.nh(u, t) != new.nh(u, t) {
                    keys.push(key_nh(nt, u, t));
                }
            }
        }
        if old.adj[u] != new.adj[u] {
            keys.push(key_adj(n, nt, u));
        }
    }
    keys
}
