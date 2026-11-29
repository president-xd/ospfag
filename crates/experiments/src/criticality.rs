//! RQ4: which routers are most dangerous when taken over, and does that ranking match simple
//! centrality scores (degree, betweenness)?
//!
//! For each router R alone: make R the only router that can be taken over (management reachable
//! from every zone), run the ladder, and count the goals that taking over R makes reachable or
//! cheaper, against the C0 baseline with no weak router:
//!   * without lies (C1: R as a stepping stone and as a reader of traffic on normal paths), and
//!   * with own-link lies (C3: R may also change its own link advertisements), and
//!   * with every lie (C4: own-link or prefix lies, and stopping a lie afterwards).
//! Then rank routers by each score and compare the rankings with degree and betweenness (Spearman).

use crate::util::{median, num, results, spearman, write_csv, write_meta, Row};
use ospfag::engine::router_criticality;
use ospfag::generate::{enterprise, Opts};
use ospfag::model::{from_value, Network};
use serde_json::json;
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::time::Instant;

/// Betweenness centrality on the directed graph of links weighted by OSPF cost (Brandes), with
/// shortest paths counted exactly and the normalisation 1 / ((n - 1)(n - 2)) of a directed graph.
pub fn betweenness(net: &Network) -> Vec<(String, f64, usize)> {
    let names: Vec<String> = net.routers.keys().cloned().collect();
    let n = names.len();
    let ix = |s: &str| names.iter().position(|x| x == s).unwrap();
    let mut adj: Vec<Vec<(usize, i64)>> = vec![Vec::new(); n];
    for l in &net.links {
        let (a, b) = (ix(&l.a), ix(&l.b));
        adj[a].push((b, l.cost_ab));
        adj[b].push((a, l.cost_ba));
    }
    let mut cb = vec![0.0f64; n];
    for s in 0..n {
        let mut dist = vec![i64::MAX; n];
        let mut sigma = vec![0.0f64; n];
        let mut pred: Vec<Vec<usize>> = vec![Vec::new(); n];
        let mut order = Vec::new();
        let mut pq = BinaryHeap::new();
        dist[s] = 0;
        sigma[s] = 1.0;
        pq.push(Reverse((0i64, s)));
        let mut done = vec![false; n];
        while let Some(Reverse((d, u))) = pq.pop() {
            if done[u] || d > dist[u] {
                continue;
            }
            done[u] = true;
            order.push(u);
            for &(v, c) in &adj[u] {
                let nd = d + c;
                if nd < dist[v] {
                    dist[v] = nd;
                    sigma[v] = sigma[u];
                    pred[v] = vec![u];
                    pq.push(Reverse((nd, v)));
                } else if nd == dist[v] {
                    sigma[v] += sigma[u];
                    pred[v].push(u);
                }
            }
        }
        let mut delta = vec![0.0f64; n];
        for &w in order.iter().rev() {
            for &v in &pred[w] {
                delta[v] += sigma[v] / sigma[w] * (1.0 + delta[w]);
            }
            if w != s {
                cb[w] += delta[w];
            }
        }
    }
    let scale = if n > 2 { 1.0 / ((n - 1) * (n - 2)) as f64 } else { 1.0 };
    (0..n).map(|i| (names[i].clone(), cb[i] * scale, adj[i].len())).collect()
}

pub const PAIRS: [(&str, &str, &str); 7] = [
    ("spearman_C3_C1", "c3", "c1"),
    ("spearman_C3_degree", "c3", "degree"),
    ("spearman_C3_betweenness", "c3", "betweenness"),
    ("spearman_C1_betweenness", "c1", "betweenness"),
    ("spearman_C4_C1", "c4", "c1"),
    ("spearman_C4_C3", "c4", "c3"),
    ("spearman_C4_betweenness", "c4", "betweenness"),
];

pub fn run(args: &[String]) -> Result<(), String> {
    let seeds: u64 = num(args, "--seeds", 30)?;
    let size: usize = num(args, "--size", 8)?;
    let out = results().join("criticality");
    write_meta(&out, json!({"seeds": seeds, "size": size, "acl_mode": "planted", "vuln_frac": 0.15, "n_sessions": 8,
                            "router_weakness_p": 0.5}))?;
    let (mut rows, mut corr) = (Vec::new(), Vec::new());
    let t = Instant::now();
    for seed in 0..seeds {
        let o = Opts { seed, n_access: size, acl_mode: "planted".into(), vuln_frac: 0.15, n_sessions: 8, weak_frac: 0.0,
                       ..Default::default() };
        let net = from_value(&enterprise(&o)?)?;
        let crit = router_criticality(&net);
        let bt = betweenness(&net);
        let (mut s1, mut s3, mut s4, mut deg, mut btw) = (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let (mut adds3, mut adds4) = (0, 0);
        for (c, (name, b, d)) in crit.iter().zip(&bt) {
            assert_eq!(&c.router, name);
            let a1 = (c.c1_new * 1000 + c.c1_cheaper) as f64;
            let a3 = (c.c3_new * 1000 + c.c3_cheaper) as f64;
            let a4 = (c.c4_new * 1000 + c.c4_cheaper) as f64;
            s1.push(a1);
            s3.push(a3);
            s4.push(a4);
            deg.push(*d as f64);
            btw.push(*b);
            adds3 += (a3 > a1) as usize;
            adds4 += (a4 > a1) as usize;
            let mut r = Row::new();
            r.set("seed", seed).set("router", name).set("degree", d).set("betweenness", format!("{b:.4}"));
            r.set("C1_new_goals", c.c1_new).set("C1_cheaper", c.c1_cheaper).set("C3_new_goals", c.c3_new);
            r.set("C3_cheaper", c.c3_cheaper).set("C4_new_goals", c.c4_new).set("C4_cheaper", c.c4_cheaper);
            r.set("score_C1", a1).set("score_C3", a3).set("score_C4", a4);
            rows.push(r);
        }
        let get = |k: &str| match k {
            "c1" => &s1,
            "c3" => &s3,
            "c4" => &s4,
            "degree" => &deg,
            _ => &btw,
        };
        let distinct = |v: &Vec<f64>| {
            let mut x = v.clone();
            x.sort_by(|a, b| a.partial_cmp(b).unwrap());
            x.dedup();
            x.len()
        };
        let mut c = Row::new();
        c.set("seed", seed).set("routers", crit.len()).set("routers_where_C3_adds", adds3).set("routers_where_C4_adds", adds4);
        c.set("distinct_scores_C1", distinct(&s1)).set("distinct_scores_C3", distinct(&s3)).set("distinct_scores_C4", distinct(&s4));
        for (k, x, y) in PAIRS {
            c.set(k, spearman(get(x), get(y)));
        }
        println!("seed {seed}: {:?} ({:.0}s)", c.0, t.elapsed().as_secs_f64());
        corr.push(c);
    }
    write_csv(&out.join("routers.csv"), &rows)?;
    write_csv(&out.join("correlation.csv"), &corr)?;
    for (k, _, _) in PAIRS {
        let v: Vec<f64> = corr.iter().map(|c| c.f(k)).filter(|x| !x.is_nan()).collect();
        if !v.is_empty() {
            println!("{k}: median {:.2} over {} networks", median(v.clone()), v.len());
        }
    }
    Ok(())
}
