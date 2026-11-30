//! RQ1 and RQ5: which capability level first reaches each goal (C0..C4, plus F1 and F2), under three
//! filter placements and two vulnerability densities; how much routing lies lower attack cost;
//! what the prefix lie and lie-then-retreat (C4) add; how wide the cost bracket is; and how wrong
//! the plain-sum (tree) cost is.

use crate::util::{list, median, num, results, sorted, write_csv, write_meta, Row};
use ospfag::engine::ladder;
use ospfag::generate::{enterprise, Opts};
use ospfag::model::{from_value, to_cost};
use serde_json::json;
use std::collections::BTreeMap;
use std::time::Instant;

pub const LEVELS: [&str; 7] = ["C0", "C1", "C2", "C3", "C4", "F1", "F2"];
pub const MODES: [&str; 3] = ["policy", "planted", "random"];
pub const VULN: [f64; 2] = [0.1, 0.4];

pub fn run(args: &[String]) -> Result<(), String> {
    let seeds: u64 = num(args, "--seeds", 30)?;
    let sizes: Vec<usize> = list(args, "--sizes", vec![8, 16])?;
    let out = results().join("ladder");
    write_meta(&out, json!({"seeds": seeds, "sizes": sizes, "modes": MODES, "vuln_frac": VULN,
                            "n_sessions": 8, "weak_frac": 0.4}))?;
    let mut rows = Vec::new();
    let mut nets = Vec::new();
    let t = Instant::now();
    for &size in &sizes {
        for mode in MODES {
            for vf in VULN {
                for seed in 0..seeds {
                    let o = Opts { seed, n_access: size, acl_mode: mode.into(), vuln_frac: vf, n_sessions: 8, weak_frac: 0.4,
                                   ..Default::default() };
                    let net = from_value(&enterprise(&o)?)?;
                    let res = ladder(&net, false);
                    let mut nr = Row::new();
                    nr.set("size", size).set("mode", mode).set("vuln_frac", vf).set("seed", seed);
                    nr.set("routers", net.routers.len()).set("goals", net.goals.len()).set("lies", res.lies);
                    nr.set("prefix_lies", res.prefix_lies).set("failures", res.failures).set("failure_pairs", res.failure_pairs)
                        .set("seconds", res.seconds);
                    nets.push(nr);
                    for (gi, g) in net.goals.iter().enumerate() {
                        let mut row = Row::new();
                        row.set("size", size).set("mode", mode).set("vuln_frac", vf).set("seed", seed).set("goal", g);
                        row.set("first_level", res.first[gi].1.clone().unwrap_or_else(|| "none".into()));
                        for lv in LEVELS {
                            let v = &res.levels[lv][gi].1;
                            let f = |x: Option<i64>| x.map_or(String::new(), |w| to_cost(w).to_string());
                            row.set(&format!("{lv}_lb"), f(v.as_ref().map(|v| v.lb)));
                            row.set(&format!("{lv}_ub"), f(v.as_ref().map(|v| v.ub)));
                            row.set(&format!("{lv}_tree"), f(v.as_ref().map(|v| v.tree)));
                        }
                        for lv in ["C3", "C4"] {
                            let sc = res.levels[lv][gi].1.as_ref().map_or(String::new(), |v| v.scenario.clone());
                            row.set(&format!("{lv}_scenario"), sc);
                        }
                        rows.push(row);
                    }
                }
                println!("size {size} {mode} vuln={vf}: done ({:.0}s)", t.elapsed().as_secs_f64());
            }
        }
    }
    write_csv(&out.join("goals.csv"), &rows)?;
    write_csv(&out.join("networks.csv"), &nets)?;
    summary(&rows);
    Ok(())
}

pub fn cheaper(r: &Row, lo: &str, hi: &str) -> bool {
    r.has(&format!("{lo}_ub")) && r.has(&format!("{hi}_ub")) && r.f(&format!("{hi}_ub")) < r.f(&format!("{lo}_ub")) - 1e-9
}

fn summary(rows: &[Row]) {
    println!("\nFirst level reached, per size, filter placement and vulnerability density:");
    let mut keys: Vec<(i64, String, String)> = rows.iter().map(|r| (r.i("size"), r.get("mode").into(), r.get("vuln_frac").into())).collect();
    keys.sort();
    keys.dedup();
    for (s, m, v) in keys {
        let sub: Vec<&Row> = rows.iter().filter(|r| r.i("size") == s && r.get("mode") == m && r.get("vuln_frac") == v).collect();
        let mut c: BTreeMap<String, usize> = BTreeMap::new();
        for r in &sub {
            *c.entry(r.get("first_level").into()).or_default() += 1;
        }
        let l3 = sub.iter().filter(|r| cheaper(r, "C2", "C3")).count();
        let l4 = sub.iter().filter(|r| cheaper(r, "C3", "C4")).count();
        println!("  size {s} {m:8} vuln={v}: {c:?}; cheaper with an own-link lie: {l3}; cheaper again at C4: {l4}");
    }
    let reach: Vec<&Row> = rows.iter().filter(|r| r.has("C4_ub")).collect();
    let ratios = sorted(reach.iter().map(|r| (-r.f("C4_ub")).exp() / (-r.f("C4_tree")).exp()).collect());
    let gaps = sorted(reach.iter().map(|r| r.f("C4_ub") - r.f("C4_lb")).collect());
    if !ratios.is_empty() {
        println!("\nPlain-sum error (pay-once / sum probability): median {:.2}x, max {:.2}x over {} goals", median(ratios.clone()),
                 ratios.last().unwrap(), ratios.len());
        println!("Bracket width (UB - LB): median {:.4}, max {:.4}; exact to 0.001 for {} of {}", median(gaps.clone()),
                 gaps.last().unwrap(), gaps.iter().filter(|g| **g < 0.001).count(), gaps.len());
    }
}
