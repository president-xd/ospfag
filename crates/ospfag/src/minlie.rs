//! N3, the minimum lie (docs/proofs/theory.md, Section 7.6): a router r the attacker controls
//! changes only its own outgoing link costs so that the traffic of a target flow s -> t (router to
//! router) passes through r, optionally while a set of protected flows keeps exactly its set of
//! shortest paths (a stealthy lie). Single-area networks.
//!
//! Every path either avoids r or reaches r once and leaves it over one link r -> x; r's own costs
//! change neither the distances to r nor any distance that avoids r (Lemma 7.13). So a flow's paths
//! fall into route classes (avoid r; leave r over link x) whose costs move only by the shift of their
//! link, and a flow keeps its set of shortest paths iff its cheapest classes stay the cheapest
//! together: equal shifts inside, strictly dearer outside. Those are difference constraints on the
//! shifts of r's links, so whether a given set of links can be changed is decided by Bellman-Ford,
//! and the fewest changed links by trying sets of r's links in order of size (Proposition 7.15).
//! Without protected flows one link always suffices.

use crate::model::{Network, INF};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};

/// One working change: the links of r that change, each (neighbour, link index, old cost, new cost).
/// For a single changed link, `interval` is the exact range of working new costs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub links: Vec<(String, usize, i64, i64)>,
    pub interval: Option<(i64, i64)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MinLie {
    /// The target already passes r with the current costs.
    Already,
    /// The fewest links r must change, and every set of that many links that works, with a working
    /// assignment (`exhaustive` is false when r has more than MAX_DEGREE links and only sets of at
    /// most three links were tried).
    Change { count: usize, options: Vec<Change>, exhaustive: bool },
    /// No change of r's own costs puts the target on r with the protected flows kept.
    Impossible { exhaustive: bool },
}

/// Above this many links of r, only sets of at most three changed links are tried.
pub const MAX_DEGREE: usize = 14;

/// Distances from `src` (forward) or to `src` (backward, along reversed arcs), never entering `avoid`.
fn dijkstra(adj: &[Vec<(usize, i64)>], src: usize, avoid: Option<usize>) -> Vec<i64> {
    let mut d = vec![INF; adj.len()];
    if Some(src) == avoid {
        return d;
    }
    d[src] = 0;
    let mut pq = BinaryHeap::from([Reverse((0i64, src))]);
    while let Some(Reverse((du, u))) = pq.pop() {
        if du > d[u] {
            continue;
        }
        for &(v, c) in &adj[u] {
            if Some(v) == avoid {
                continue;
            }
            let nd = du + c;
            if nd < d[v] {
                d[v] = nd;
                pq.push(Reverse((nd, v)));
            }
        }
    }
    d
}

fn add(a: i64, b: i64) -> i64 {
    if a == INF || b == INF { INF } else { a + b }
}

/// Difference constraints x_u - x_v <= k over the shifts of r's links (0..nvar) and a zero node
/// (index nvar). Returns the largest solution (shortest distances from the zero node), or None.
fn solve(nvar: usize, cons: &[(usize, usize, i64)]) -> Option<Vec<i64>> {
    let zero = nvar;
    let mut d = vec![INF; nvar + 1];
    d[zero] = 0;
    for _ in 0..=nvar + 1 {
        let mut changed = false;
        for &(u, v, k) in cons {
            if d[v] != INF && d[v] + k < d[u] {
                d[u] = d[v] + k;
                changed = true;
            }
        }
        if !changed {
            return if d[zero] == 0 { Some(d[..nvar].to_vec()) } else { None };
        }
    }
    None // still changing after |V| rounds: a negative cycle, infeasible
}

/// The minimum own-link cost lie by router `r` that puts the flow `s` -> `t` (routers) on a path
/// through `r`: on some shortest path (`exclusive` false) or on all of them (`exclusive` true), while
/// every `protected` flow (router pairs) keeps exactly its set of shortest paths.
pub fn min_lie(net: &Network, r: &str, s: &str, t: &str, protected: &[(String, String)], exclusive: bool) -> Result<MinLie, String> {
    if net.multi_area() {
        return Err("the minimum lie is defined for single-area networks".into());
    }
    let names: Vec<&String> = net.routers.keys().collect();
    let idx: BTreeMap<&str, usize> = names.iter().enumerate().map(|(i, n)| (n.as_str(), i)).collect();
    let id = |x: &str| idx.get(x).copied().ok_or_else(|| format!("unknown router {x}"));
    let (ri, si, ti) = (id(r)?, id(s)?, id(t)?);
    if ri == si || ri == ti {
        return Ok(MinLie::Already);
    }
    let n = names.len();
    let (mut fwd, mut bwd) = (vec![Vec::new(); n], vec![Vec::new(); n]);
    let mut links: Vec<(usize, usize, i64)> = Vec::new(); // r's own links: (neighbour, link index, r's cost)
    for (li, l) in net.links.iter().enumerate() {
        if !l.usable() {
            continue;
        }
        let (a, b) = (idx[l.a.as_str()], idx[l.b.as_str()]);
        fwd[a].push((b, l.cost_ab));
        fwd[b].push((a, l.cost_ba));
        bwd[b].push((a, l.cost_ab));
        bwd[a].push((b, l.cost_ba));
        if a == ri {
            links.push((b, li, l.cost_ab));
        } else if b == ri {
            links.push((a, li, l.cost_ba));
        }
    }
    let m = links.len();
    let zero = m;
    // route classes of a flow (a, b): the cost of avoiding r, and of leaving r over each link
    let classes = |a: usize, b: usize| -> (i64, Vec<i64>) {
        let (da, db) = (dijkstra(&fwd, a, None), dijkstra(&bwd, b, Some(ri)));
        let avoid = if a == ri { INF } else { db[a] };
        (avoid, links.iter().map(|&(v, _, c)| add(add(da[ri], c), db[v])).collect())
    };
    // the target
    let (t_avoid, t_via) = classes(si, ti);
    let best_via = t_via.iter().copied().min().unwrap_or(INF);
    if best_via != INF && (if exclusive { best_via < t_avoid } else { best_via <= t_avoid }) {
        return Ok(MinLie::Already);
    }
    // constraints shared by every candidate set: boxes, and the protected flows
    let mut base: Vec<(usize, usize, i64)> = Vec::new();
    for (k, &(_, _, c)) in links.iter().enumerate() {
        base.push((k, zero, 65535 - c)); // shift <= 65535 - c
        base.push((zero, k, c - 1)); // -shift <= c - 1, so the new cost is at least 1
    }
    for (a, b) in protected {
        let (ai, bi) = (id(a)?, id(b)?);
        if (ai, bi) == (si, ti) || ai == bi || bi == ri {
            continue; // a flow into r never leaves r, so r's own costs do not touch it
        }
        let (avoid, via) = classes(ai, bi);
        let d = via.iter().copied().min().unwrap_or(INF).min(avoid);
        if d == INF {
            continue; // unreachable, and changing costs cannot make it reachable
        }
        let cheapest: Vec<usize> = (0..m).filter(|&k| via[k] == d).collect();
        if avoid == d {
            // the class that avoids r cannot move: the cheapest links keep their cost, and the others
            // stay strictly dearer than d
            for &k in &cheapest {
                base.push((k, zero, 0));
                base.push((zero, k, 0));
            }
            for k in (0..m).filter(|&k| via[k] != INF && via[k] != d) {
                base.push((zero, k, via[k] - d - 1)); // shift_k >= d - via_k + 1
            }
        } else {
            // the cheapest links move together by one shift (that of x0), which must keep them below
            // the class that avoids r; every other link stays strictly dearer than the moved ones
            let x0 = cheapest[0];
            for &k in &cheapest[1..] {
                base.push((k, x0, 0));
                base.push((x0, k, 0));
            }
            if avoid != INF {
                base.push((x0, zero, avoid - d - 1));
            }
            for k in (0..m).filter(|&k| via[k] != INF && via[k] != d) {
                base.push((x0, k, via[k] - d - 1)); // shift_k - shift_x0 >= d - via_k + 1
            }
        }
    }
    // the target over link k: d(s, r) + c_k + shift_k + d_{-r}(v_k, t) <= t_avoid (or < for exclusive)
    let target_bound = |k: usize| -> Option<i64> {
        if t_via[k] == INF {
            None
        } else if t_avoid == INF {
            Some(65535)
        } else {
            Some(t_avoid - t_via[k] - exclusive as i64)
        }
    };
    let exhaustive = m <= MAX_DEGREE;
    let max_size = if exhaustive { m } else { 3.min(m) };
    for size in 1..=max_size {
        let mut options: Vec<Change> = Vec::new();
        let mut set: Vec<usize> = (0..size).collect(); // every set of `size` links, in lexicographic order
        loop {
            let mut cons = base.clone();
            for k in (0..m).filter(|k| !set.contains(k)) {
                cons.push((k, zero, 0));
                cons.push((zero, k, 0));
            }
            for &v in &set {
                let Some(bound) = target_bound(v) else { continue };
                let mut c2 = cons.clone();
                c2.push((v, zero, bound)); // the target rides on link v
                if let Some(sol) = solve(m, &c2) {
                    let ch: Vec<(String, usize, i64, i64)> =
                        set.iter().map(|&k| (names[links[k].0].clone(), links[k].1, links[k].2, links[k].2 + sol[k])).collect();
                    // one changed link: its shift has an upper bound (sol) and a lower bound, the largest
                    // solution of the mirrored system (x -> -x) negated
                    let interval = (size == 1).then(|| {
                        let mirror: Vec<(usize, usize, i64)> = c2.iter().map(|&(u, w, k)| (w, u, k)).collect();
                        let lo = solve(m, &mirror).map_or(sol[v], |s2| -s2[v]);
                        (links[v].2 + lo, links[v].2 + sol[v])
                    });
                    options.push(Change { links: ch, interval });
                    break;
                }
            }
            // the next set
            let mut i = size;
            while i > 0 && set[i - 1] == m - size + i - 1 {
                i -= 1;
            }
            if i == 0 {
                break;
            }
            set[i - 1] += 1;
            for j in i..size {
                set[j] = set[j - 1] + 1;
            }
        }
        if !options.is_empty() {
            return Ok(MinLie::Change { count: size, options, exhaustive });
        }
    }
    Ok(MinLie::Impossible { exhaustive })
}
