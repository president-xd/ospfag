//! Baseline BL6: the static AND/OR path algorithm of Levner and Tsadikovich ("Fast Algorithm for
//! Cyber-Attack Estimation and Attack Path Extraction Using Attack Graphs with AND/OR Nodes",
//! Algorithms 17(11):504, 2024), Algorithm 1. A Dijkstra-type labelling with node times and edge
//! times: an AND node becomes permanent once all its predecessors are, at its own time plus the
//! largest predecessor time (their (4)); an OR node gets a temporal label, its time plus the smallest
//! permanent predecessor time (their (5); their (6), for OR-to-OR edges, never applies because our
//! graph alternates facts and rules), and the OR node with the least temporal label becomes permanent
//! (their (7)), several at once on ties. The minimum is found by scanning, as in their complexity
//! claim (O(nm)); this implementation is O(n^2 + m).
//!
//! On our attack graph the facts are the OR nodes (time 0), the rules the AND nodes (time = rule
//! weight), all edge times 0, and the start node is the attacker's fact: the labels are then exactly
//! the max-rule values (LB). Per network: every fact value against our max solver, and the time
//! against Knuth's method (max rule, with a heap) from scratch and against our incremental what-if.

use crate::util::{list, median, num, results, write_csv, write_meta, Row};
use ospfag::engine::Analyzer;
use ospfag::generate::{enterprise, Opts, Rng};
use ospfag::model::{from_value, INF};
use ospfag::solver::{knuth, Rule, Sem};
use serde_json::json;
use std::time::Instant;

/// Algorithm 1 of Levner and Tsadikovich on facts (OR) and rules (AND): the permanent label of every
/// fact (INF if it never becomes permanent).
pub fn levner_tsadikovich(n_facts: usize, rules: &[Rule], start: u32) -> Vec<i64> {
    let mut users: Vec<Vec<usize>> = vec![Vec::new(); n_facts];
    let mut waiting: Vec<usize> = Vec::with_capacity(rules.len());
    for (i, r) in rules.iter().enumerate() {
        waiting.push(r.body.len());
        for &b in &r.body {
            users[b as usize].push(i);
        }
    }
    let mut t = vec![INF; n_facts]; // permanent labels of OR nodes
    let mut u = vec![INF; n_facts]; // temporal labels of OR nodes
    let mut perm = vec![false; n_facts];
    let mut fresh: Vec<u32> = vec![start];
    t[start as usize] = 0;
    perm[start as usize] = true;
    // AND nodes with no predecessor are permanent at once (Step 1 with an empty predecessor set)
    for r in rules.iter().filter(|r| r.body.is_empty()) {
        let h = r.head as usize;
        if !perm[h] && r.w < u[h] {
            u[h] = r.w;
        }
    }
    loop {
        // Step 1: AND nodes whose predecessors are now all permanent; their time, eq. (4), and
        // Step 2.1: the temporal label of their OR successor, eq. (5)
        while let Some(f) = fresh.pop() {
            for &i in &users[f as usize] {
                waiting[i] -= 1;
                if waiting[i] == 0 {
                    let r = &rules[i];
                    let tj = r.w + r.body.iter().map(|&b| t[b as usize]).max().unwrap_or(0);
                    let h = r.head as usize;
                    if !perm[h] && tj < u[h] {
                        u[h] = tj;
                    }
                }
            }
        }
        // Step 3: the least temporal label among OR nodes not yet permanent, by scanning, eq. (7)
        let mut best = INF;
        for f in 0..n_facts {
            if !perm[f] && u[f] < best {
                best = u[f];
            }
        }
        if best == INF {
            break;
        }
        for f in 0..n_facts {
            if !perm[f] && u[f] == best {
                perm[f] = true;
                t[f] = best;
                fresh.push(f as u32);
            }
        }
    }
    t
}

pub fn run(args: &[String]) -> Result<(), String> {
    let sizes: Vec<usize> = list(args, "--sizes", vec![4, 8, 16, 32, 64])?;
    let seeds: u64 = num(args, "--seeds", 10)?;
    let out = results().join("bl6");
    write_meta(&out, json!({"sizes": sizes, "seeds": seeds, "acl_mode": "planted", "level": "C2",
        "algorithm": "Levner and Tsadikovich 2024, Algorithm 1 (linear-scan minimum)", "compared_with": "our max-rule solver"}))?;
    let mut rows = Vec::new();
    let mut bad = 0usize;
    for &size in &sizes {
        for seed in 0..seeds {
            let o = Opts { seed, n_access: size, acl_mode: "planted".into(), ..Default::default() };
            let net = from_value(&enterprise(&o)?)?;
            let mut a = Analyzer::new(&net, "C2");
            let rules: Vec<Rule> = a.live_rules().into_iter().map(|(_, h, b, w)| Rule { head: h, body: b, w }).collect();
            let start = a.attacker_fact();
            let t0 = Instant::now();
            let lt = levner_tsadikovich(a.facts.len(), &rules, start);
            let lt_s = t0.elapsed().as_secs_f64();
            let t0 = Instant::now();
            let kn = knuth(a.facts.len(), &rules, &[(start, 0)], Sem::Max);
            let knuth_s = t0.elapsed().as_secs_f64();
            let ours = &a.solvers[1].val;
            let diff = (0..a.facts.len()).filter(|&f| lt[f] != ours[f]).count() + (0..a.facts.len()).filter(|&f| kn[f] != ours[f]).count();
            bad += diff;
            // our incremental what-if of single link failures, for scale
            let mut rng = Rng::new(600 + 10 * size as u64 + seed);
            let fails = a.failures();
            let picked = rng.sample(&fails, 10.min(fails.len()));
            let mut w = Vec::new();
            for (_, ch) in &picked {
                let t0 = Instant::now();
                a.whatif_links(ch, false, false);
                w.push(t0.elapsed().as_secs_f64());
            }
            let mut row = Row::new();
            row.set("size", size).set("seed", seed).set("routers", net.routers.len()).set("facts", a.facts.len()).set("rules", rules.len())
                .set("bl6_s", lt_s).set("knuth_max_s", knuth_s).set("whatif_s", median(w)).set("differing_facts", diff);
            println!("size {size} seed {seed}: {} facts, {} rules, BL6 {:.4} s, Knuth {:.5} s, differing {diff}", a.facts.len(), rules.len(), lt_s, knuth_s);
            rows.push(row);
        }
    }
    write_csv(&out.join("networks.csv"), &rows)?;
    let mut l = vec![
        "BL6: the AND/OR path algorithm of Levner and Tsadikovich (Algorithms 2024, Algorithm 1) on our attack graphs (level C2), \
         against our max-rule solver (every fact value), Knuth's method with a heap (max rule, from scratch) and our incremental \
         what-if of a single link failure (medians over the seeds).\n".to_string(),
        "| Access routers | Routers | Facts | Rules | Differing facts | BL6 from scratch (ms) | Knuth from scratch (ms) | BL6 / Knuth | Our what-if (ms) |".into(),
        "|---|---|---|---|---|---|---|---|---|".into(),
    ];
    for &size in &sizes {
        let s: Vec<&Row> = rows.iter().filter(|r| r.i("size") == size as i64).collect();
        let m = |k: &str| median(s.iter().map(|r| r.f(k)).collect());
        l.push(format!("| {size} | {:.0} | {:.0} | {:.0} | {} | {:.3} | {:.3} | {:.0}x | {:.3} |", m("routers"), m("facts"), m("rules"),
                       s.iter().map(|r| r.i("differing_facts")).sum::<i64>(), m("bl6_s") * 1e3, m("knuth_max_s") * 1e3,
                       m("bl6_s") / m("knuth_max_s").max(1e-12), m("whatif_s") * 1e3));
    }
    let md = l.join("\n") + "\n";
    std::fs::write(out.join("summary.md"), &md).map_err(|e| e.to_string())?;
    println!("{md}");
    if bad > 0 { Err(format!("{bad} fact values differ")) } else { Ok(()) }
}
