//! N3, the minimum lie in company networks (docs/proofs/theory.md, Proposition 7.15): for every router
//! that can be taken over and every cleartext session it is not an end of, the fewest of its own links
//! it must re-cost so that the session's traffic passes it (shared: on some shortest path), without
//! stealth and with every other flow between subnet routers protected (stealth: their shortest paths
//! must not change). How often a quiet lie exists says how visible the C3 attacks are bound to be.

use crate::util::{list, median, num, results, write_csv, write_meta, Row};
use ospfag::generate::{enterprise, Opts};
use ospfag::minlie::{min_lie, MinLie};
use ospfag::model::from_value;
use serde_json::json;
use std::collections::BTreeSet;
use std::time::Instant;

fn kind(m: &MinLie) -> (String, String) {
    match m {
        MinLie::Already => ("already".into(), String::new()),
        MinLie::Impossible { .. } => ("impossible".into(), String::new()),
        MinLie::Change { count, options, .. } => {
            // for one changed link: the gentlest working change (smallest drop from the old cost)
            let gentlest = options.iter().filter_map(|o| o.interval.map(|(_, hi)| o.links[0].2 - hi)).min();
            (count.to_string(), gentlest.map_or(String::new(), |g| g.to_string()))
        }
    }
}

pub fn run(args: &[String]) -> Result<(), String> {
    let sizes: Vec<usize> = list(args, "--sizes", vec![8, 16])?;
    let seeds: u64 = num(args, "--seeds", 10)?;
    let out = results().join("minlie");
    write_meta(&out, json!({"sizes": sizes, "seeds": seeds, "modes": ["planted", "policy"], "n_sessions": 8, "weak_frac": 0.4,
                            "target": "router of the session client -> router of the session server, shared variant",
                            "stealth": "every other ordered pair of subnet routers keeps its set of shortest paths"}))?;
    let mut rows = Vec::new();
    for &size in &sizes {
        for mode in ["planted", "policy"] {
            for seed in 0..seeds {
                let o = Opts { seed, n_access: size, acl_mode: mode.into(), n_sessions: 8, weak_frac: 0.4, ..Default::default() };
                let net = from_value(&enterprise(&o)?)?;
                let router_of = |h: &str| net.subnets[&net.hosts[h].subnet].router.clone();
                let subnet_routers: BTreeSet<String> = net.subnets.values().map(|s| s.router.clone()).collect();
                let pairs: BTreeSet<(String, String)> = net.sessions.iter().filter(|s| s.cleartext)
                    .map(|s| (router_of(&s.client), router_of(&s.server))).filter(|(a, b)| a != b).collect();
                for (r, rt) in &net.routers {
                    if rt.weakness.is_none() {
                        continue;
                    }
                    for (a, b) in &pairs {
                        if r == a || r == b {
                            continue;
                        }
                        let protected: Vec<(String, String)> = subnet_routers.iter()
                            .flat_map(|x| subnet_routers.iter().map(move |y| (x.clone(), y.clone())))
                            .filter(|(x, y)| x != y && (x, y) != (a, b)).collect();
                        let t = Instant::now();
                        let free = min_lie(&net, r, a, b, &[], false)?;
                        let t1 = t.elapsed().as_secs_f64();
                        let t = Instant::now();
                        let quiet = min_lie(&net, r, a, b, &protected, false)?;
                        let t2 = t.elapsed().as_secs_f64();
                        let (fk, fg) = kind(&free);
                        let (qk, qg) = kind(&quiet);
                        let mut row = Row::new();
                        row.set("size", size).set("mode", mode).set("seed", seed).set("routers", net.routers.len()).set("router", r)
                            .set("degree", net.links.iter().filter(|l| l.usable() && (&l.a == r || &l.b == r)).count())
                            .set("from", a).set("to", b).set("protected", protected.len())
                            .set("free", fk).set("free_gentlest_drop", fg).set("quiet", qk).set("quiet_gentlest_drop", qg)
                            .set("free_s", t1).set("quiet_s", t2);
                        rows.push(row);
                    }
                }
            }
            println!("size {size} {mode}: {} cases so far", rows.len());
        }
    }
    write_csv(&out.join("cases.csv"), &rows)?;
    let md = summary(&rows);
    std::fs::write(out.join("summary.md"), &md).map_err(|e| e.to_string())?;
    println!("{md}");
    Ok(())
}

pub fn summary(rows: &[Row]) -> String {
    let mut l = vec![
        "For every router with a weakness and every cleartext session it does not end: the fewest of its own links it must \
         re-cost so that the session passes it (on some shortest path), with no flow protected (free) and with every other \
         flow between subnet routers protected (quiet). Counts of cases.\n".to_string(),
        "| Access routers | Filters | Cases | Free: already / 1 link / impossible | Quiet: already / 1 / 2 / 3 or more / impossible | Quiet, gentlest 1-link drop (median) | Time per quiet case (median ms) |".into(),
        "|---|---|---|---|---|---|---|".into(),
    ];
    let mut keys: Vec<(i64, String)> = rows.iter().map(|r| (r.i("size"), r.get("mode").to_string())).collect();
    keys.sort();
    keys.dedup();
    for (size, mode) in keys {
        let s: Vec<&Row> = rows.iter().filter(|r| r.i("size") == size && r.get("mode") == mode).collect();
        let c = |col: &str, v: &str| s.iter().filter(|r| r.get(col) == v).count();
        let big = s.iter().filter(|r| r.get("quiet").parse::<usize>().is_ok_and(|k| k >= 3)).count();
        let drops: Vec<f64> = s.iter().filter(|r| r.get("quiet") == "1" && r.has("quiet_gentlest_drop")).map(|r| r.f("quiet_gentlest_drop")).collect();
        l.push(format!("| {size} | {mode} | {} | {} / {} / {} | {} / {} / {} / {big} / {} | {} | {:.2} |", s.len(),
                       c("free", "already"), c("free", "1"), c("free", "impossible"),
                       c("quiet", "already"), c("quiet", "1"), c("quiet", "2"), c("quiet", "impossible"),
                       if drops.is_empty() { "-".to_string() } else { format!("{:.0}", median(drops)) },
                       median(s.iter().map(|r| r.f("quiet_s") * 1000.0).collect())));
    }
    l.join("\n") + "\n"
}
