//! Plans with more than one routing lie. The ladder tries one lie per scenario; planning several
//! is NP-hard in general (Theorem N2), but small networks can be searched exactly. For each network
//! we try every sequence of up to two own-link lies by routers the attacker controls at that point:
//! stage 0 is normal routing; each lie changes the network for good and starts a new stage, with
//! privileges (code execution, control of routers, credentials) carried over with their costs as
//! floors, and network facts recomputed. Per goal we report whether it is reachable with 0, 1 and 2
//! lies and its lower bound LB (the max rule, which the staged semantics bounds exactly) at each.

use crate::util::{median, num, results, write_csv, write_meta, Row};
use ospfag::engine::{Analyzer, Fact};
use ospfag::generate::{enterprise, Opts};
use ospfag::model::{from_value, to_cost, Network, INF};
use serde_json::json;
use std::collections::{BTreeMap, HashMap};
use std::time::Instant;

type Carry = [BTreeMap<String, i64>; 2];

/// One stage: the network in its current state, with privileges carried in as initial values.
fn stage(net: &Network, carried: &Carry) -> Analyzer {
    let mut a = Analyzer::new(net, "C2");
    let ids: HashMap<String, u32> = a.facts.iter().enumerate().map(|(i, &f)| (a.canon(f), i as u32)).collect();
    for sem in 0..2 {
        for (name, &v) in &carried[sem] {
            if let Some(&id) = ids.get(name) {
                let cur = a.solvers[sem].init[id as usize];
                a.solvers[sem].set_init(id, cur.min(v));
            }
        }
    }
    a.commit();
    a
}

fn privileges(a: &Analyzer) -> Carry {
    let mut out: Carry = [BTreeMap::new(), BTreeMap::new()];
    for (sem, o) in out.iter_mut().enumerate() {
        for (i, f) in a.facts.iter().enumerate() {
            let v = a.solvers[sem].val[i];
            if f.is_privilege() && v != INF {
                o.insert(a.canon(*f), v);
            }
        }
    }
    out
}

/// LB (max rule) of every goal in this stage.
fn goal_lb(a: &Analyzer, goals: &[String]) -> Vec<i64> {
    goals.iter().map(|g| a.value(Fact::Exec(a.syms.get(g)), 1)).collect()
}

/// Best LB per goal over all plans of at most `k` lies from this state, and the number of stages built.
fn search(net: &Network, a: &Analyzer, goals: &[String], k: usize, best: &mut [Vec<i64>], depth: usize, built: &mut usize) {
    let lb = goal_lb(a, goals);
    for (i, v) in lb.iter().enumerate() {
        for b in best.iter_mut().skip(depth) {
            b[i] = b[i].min(*v);
        }
    }
    if depth == k {
        return;
    }
    let carry = privileges(a);
    for r in a.ctrl.clone() {
        if a.value(Fact::Ctrl(r as u32), 0) == INF {
            continue;
        }
        for (_, changes) in a.lie_menu(r) {
            let mut next = net.clone();
            for c in &changes {
                next.apply(c);
            }
            let b = stage(&next, &carry);
            *built += 1;
            search(&next, &b, goals, k, best, depth + 1, built);
        }
    }
}

pub fn run(args: &[String]) -> Result<(), String> {
    let seeds: u64 = num(args, "--seeds", 10)?;
    let out = results().join("multilie");
    write_meta(&out, json!({"seeds": seeds, "sizes": [4, 8], "modes": ["planted", "policy"], "vuln_frac": 0.1, "n_sessions": 8,
                            "weak_frac": 0.4, "max_lies": 2}))?;
    let t0 = Instant::now();
    let mut rows = Vec::new();
    for size in [4usize, 8] {
        for mode in ["planted", "policy"] {
            for seed in 0..seeds {
                let o = Opts { seed, n_access: size, acl_mode: mode.into(), vuln_frac: 0.1, n_sessions: 8, weak_frac: 0.4,
                               ..Default::default() };
                let net = from_value(&enterprise(&o)?)?;
                let goals = net.goals.clone();
                let a = stage(&net, &[BTreeMap::new(), BTreeMap::new()]);
                let mut best = vec![vec![INF; goals.len()]; 3];
                let mut built = 1usize;
                let t = Instant::now();
                search(&net, &a, &goals, 2, &mut best, 0, &mut built);
                for (i, g) in goals.iter().enumerate() {
                    let c = |v: i64| if v == INF { String::new() } else { to_cost(v).to_string() };
                    let mut row = Row::new();
                    row.set("size", size).set("mode", mode).set("seed", seed).set("goal", g).set("routers", net.routers.len());
                    row.set("lb_0_lies", c(best[0][i])).set("lb_1_lie", c(best[1][i])).set("lb_2_lies", c(best[2][i]));
                    row.set("stages_built", built).set("seconds", t.elapsed().as_secs_f64());
                    rows.push(row);
                }
                println!("size {size} {mode} seed {seed}: {built} stages in {:.1}s ({:.0}s)", t.elapsed().as_secs_f64(),
                         t0.elapsed().as_secs_f64());
            }
        }
    }
    write_csv(&out.join("goals.csv"), &rows)?;
    let n = rows.len();
    let new2 = rows.iter().filter(|r| !r.has("lb_1_lie") && r.has("lb_2_lies")).count();
    let cheaper2 = rows.iter().filter(|r| r.has("lb_1_lie") && r.f("lb_2_lies") < r.f("lb_1_lie") - 1e-9).count();
    let new1 = rows.iter().filter(|r| !r.has("lb_0_lies") && r.has("lb_1_lie")).count();
    println!("{n} goals: one lie newly reaches {new1}; a second lie newly reaches {new2} and lowers LB for {cheaper2}");
    let md = summary(&rows);
    std::fs::write(out.join("summary.md"), &md).map_err(|e| e.to_string())?;
    println!("{md}");
    Ok(())
}

/// Markdown summary per size and filter placement.
pub fn summary(rows: &[Row]) -> String {
    let mut l = vec![
        "Every plan of up to two own-link lies by routers the attacker controls at that point, searched exhaustively; costs are the \
         lower bound LB (max rule). \"Second lie\" columns compare the best plan with two lies against the best with at most one.\n"
            .to_string(),
        "| Access routers | Filters | Goals | Reachable with 0 / 1 / 2 lies | Second lie makes reachable | Second lie lowers LB | Stages built (median) | Seconds per network (median) |".into(),
        "|---|---|---|---|---|---|---|---|".into(),
    ];
    let mut keys: Vec<(i64, String)> = rows.iter().map(|r| (r.i("size"), r.get("mode").to_string())).collect();
    keys.sort();
    keys.dedup();
    for (size, mode) in keys {
        let sub: Vec<&Row> = rows.iter().filter(|r| r.i("size") == size && r.get("mode") == mode).collect();
        let reach = |k: &str| sub.iter().filter(|r| r.has(k)).count();
        let new2 = sub.iter().filter(|r| !r.has("lb_1_lie") && r.has("lb_2_lies")).count();
        let cheaper2 = sub.iter().filter(|r| r.has("lb_1_lie") && r.f("lb_2_lies") < r.f("lb_1_lie") - 1e-9).count();
        let mut seen = std::collections::BTreeMap::new();
        for r in &sub {
            seen.insert(r.get("seed").to_string(), (r.f("stages_built"), r.f("seconds")));
        }
        let st = median(seen.values().map(|x| x.0).collect());
        let sec = median(seen.values().map(|x| x.1).collect());
        l.push(format!("| {size} | {mode} | {} | {} / {} / {} | {new2} | {cheaper2} | {st:.0} | {sec:.1} |", sub.len(), reach("lb_0_lies"),
                       reach("lb_1_lie"), reach("lb_2_lies")));
    }
    l.join("\n") + "\n"
}
