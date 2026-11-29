//! Stateful firewalls in company networks. The same networks (same seeds) are analyzed with every
//! router stateless, with stateful edge and data-centre routers, and with stateful core routers.
//! A stateful router drops a connection whose two directions do not both cross it, so a lie that
//! makes routing asymmetric around a firewall can break the attacker's own connection. A firewall
//! on the router a subnet hangs off always sees both directions, so "edge+dc" can never change an
//! outcome (a check of the exact rule); transit firewalls on the core can. The model
//! judges this exactly per connection by listing every forwarding path (reach.rs); this run reports
//! how often the outcome of a goal changes, and what the exact rule costs in time.

use crate::ladder::{cheaper, LEVELS};
use crate::util::{list, median, num, results, write_csv, write_meta, Row};
use ospfag::engine::ladder;
use ospfag::generate::{enterprise, Opts};
use ospfag::model::{from_value, to_cost};
use serde_json::json;
use std::time::Instant;

pub const KINDS: [&str; 3] = ["none", "edge+dc", "core"];

pub fn run(args: &[String]) -> Result<(), String> {
    let seeds: u64 = num(args, "--seeds", 20)?;
    let sizes: Vec<usize> = list(args, "--sizes", vec![8, 16])?;
    let out = results().join("stateful");
    write_meta(&out, json!({"seeds": seeds, "sizes": sizes, "modes": crate::ladder::MODES, "stateful": KINDS, "vuln_frac": 0.4,
                            "n_sessions": 8, "weak_frac": 0.4}))?;
    let t = Instant::now();
    let (mut rows, mut nets) = (Vec::new(), Vec::new());
    for &size in &sizes {
        for mode in crate::ladder::MODES {
            for seed in 0..seeds {
                for st in KINDS {
                    let o = Opts { seed, n_access: size, acl_mode: mode.into(), vuln_frac: 0.4, n_sessions: 8, weak_frac: 0.4,
                                   stateful: st.into(), ..Default::default() };
                    let net = from_value(&enterprise(&o)?)?;
                    let res = ladder(&net, false);
                    let mut nr = Row::new();
                    nr.set("size", size).set("mode", mode).set("seed", seed).set("stateful", st).set("routers", net.routers.len());
                    nr.set("seconds", res.seconds);
                    nets.push(nr);
                    for (gi, g) in net.goals.iter().enumerate() {
                        let mut row = Row::new();
                        row.set("size", size).set("mode", mode).set("seed", seed).set("stateful", st).set("goal", g);
                        row.set("first_level", res.first[gi].1.clone().unwrap_or_else(|| "none".into()));
                        for lv in LEVELS {
                            let v = &res.levels[lv][gi].1;
                            row.set(&format!("{lv}_ub"), v.as_ref().map_or(String::new(), |v| to_cost(v.ub).to_string()));
                        }
                        rows.push(row);
                    }
                }
            }
            println!("size {size} {mode}: done ({:.0}s)", t.elapsed().as_secs_f64());
        }
    }
    write_csv(&out.join("goals.csv"), &rows)?;
    write_csv(&out.join("networks.csv"), &nets)?;
    let md = summary(&rows, &nets).join("\n") + "\n";
    println!("{md}");
    std::fs::write(out.join("summary.md"), md).map_err(|e| e.to_string())?;
    Ok(())
}

/// Per stateful setting: goals whose first level or C2..C4 cost differs from the stateless network,
/// the share of goals that lies make reachable or cheaper, and the ladder time.
pub fn summary(rows: &[Row], nets: &[Row]) -> Vec<String> {
    let key = |r: &Row| (r.get("size").to_string(), r.get("mode").to_string(), r.get("seed").to_string(), r.get("goal").to_string());
    let base: std::collections::HashMap<_, &Row> = rows.iter().filter(|r| r.get("stateful") == "none").map(|r| (key(r), r)).collect();
    let mut out = vec!["| Stateful routers | Goals | First level differs | Some C2..C4 cost differs | Lies help (C3 or C4 first or cheaper) | Ladder time (median s) |".into(),
                       "|---|---|---|---|---|---|".into()];
    for st in KINDS {
        let sub: Vec<&Row> = rows.iter().filter(|r| r.get("stateful") == st).collect();
        let n = sub.len().max(1) as f64;
        let first = sub.iter().filter(|r| base.get(&key(r)).is_some_and(|b| b.get("first_level") != r.get("first_level"))).count();
        let cost = sub
            .iter()
            .filter(|r| base.get(&key(r)).is_some_and(|b| ["C2", "C3", "C4"].iter().any(|lv| b.get(&format!("{lv}_ub")) != r.get(&format!("{lv}_ub")))))
            .count();
        let lies = sub
            .iter()
            .filter(|r| ["C3", "C4"].contains(&r.get("first_level")) || cheaper(r, "C2", "C3") || cheaper(r, "C3", "C4"))
            .count();
        let secs = median(nets.iter().filter(|x| x.get("stateful") == st).map(|x| x.f("seconds")).collect());
        out.push(format!("| {st} | {} | {first} ({:.1}%) | {cost} ({:.1}%) | {lies} ({:.1}%) | {secs:.3} |", sub.len(),
                         100.0 * first as f64 / n, 100.0 * cost as f64 / n, 100.0 * lies as f64 / n));
    }
    out
}
