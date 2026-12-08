//! Plans with more than one routing lie. The ladder tries one lie per scenario; planning several
//! is NP-hard in general (Theorem N2), but small networks can be searched exactly. For each network
//! we try every sequence of up to two own-link lies by routers the attacker controls at that point:
//! stage 0 is normal routing; each lie changes the network for good and starts a new stage, with
//! privileges (code execution, control of routers, credentials) carried over with their costs as
//! floors, and network facts recomputed. Per goal we report whether it is reachable with 0, 1 and 2
//! lies and its lower bound LB (the max rule, which the staged semantics bounds exactly) at each.

use crate::util::{arg, list, median, num, read_csv, results, write_csv, write_meta, Row};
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

/// Column name of the best LB with at most i lies.
fn col(i: usize) -> String {
    if i == 1 { "lb_1_lie".into() } else { format!("lb_{i}_lies") }
}

/// Every network is written to its own file `parts/<size>_<mode>_<seed>.csv` and skipped when that
/// file exists, so a run can be resumed and split over processes: `--workers N --worker I` takes the
/// networks whose position in the list is I modulo N. `goals.csv` and the summary are written once
/// every network has its file. `--modes` and `--vuln` pick the filter placements and vulnerability
/// densities (the ladder uses `policy planted random` and `0.1 0.4`); when `--vuln` is not the default
/// 0.1, the density goes into the part file name (`<size>_<mode>_<vuln>_<seed>.csv`), into every row
/// and into the summary. `--out` names the results folder; it is required when `--modes` or `--vuln`
/// differ from the defaults, so that such a run never writes into the folder of the default run.
pub fn run(args: &[String]) -> Result<(), String> {
    let seeds: u64 = num(args, "--seeds", 10)?;
    let k: usize = num(args, "--max-lies", 2)?;
    let sizes: Vec<usize> = list(args, "--sizes", vec![4, 8])?;
    let modes: Vec<String> = list(args, "--modes", vec!["planted".to_string(), "policy".to_string()])?;
    let vulns: Vec<f64> = list(args, "--vuln", vec![0.1])?;
    let workers: usize = num(args, "--workers", 1)?;
    let worker: usize = num(args, "--worker", 0)?;
    if workers == 0 || worker >= workers {
        return Err("--worker must be below --workers".into());
    }
    let tagged = vulns != [0.1];
    let out = match arg(args, "--out") {
        Some(name) => results().join(name),
        None if tagged || modes != ["planted", "policy"] => {
            return Err("--out is required when --modes or --vuln differ from the defaults".into())
        }
        None => results().join(if k == 2 { "multilie".to_string() } else { format!("multilie_k{k}") }),
    };
    let parts = out.join("parts");
    std::fs::create_dir_all(&parts).map_err(|e| e.to_string())?;
    let vuln_meta = if tagged { json!(vulns) } else { json!(0.1) };
    write_meta(&out, json!({"seeds": seeds, "sizes": sizes, "modes": modes, "vuln_frac": vuln_meta, "n_sessions": 8,
                            "weak_frac": 0.4, "max_lies": k, "workers": workers}))?;
    let t0 = Instant::now();
    let mut jobs = Vec::new();
    for &size in &sizes {
        for mode in &modes {
            for &vf in &vulns {
                for seed in 0..seeds {
                    jobs.push((size, mode.as_str(), vf, seed));
                }
            }
        }
    }
    let name = |size: usize, mode: &str, vf: f64, seed: u64| {
        if tagged { format!("{size}_{mode}_{vf}_{seed}") } else { format!("{size}_{mode}_{seed}") }
    };
    let file = |size: usize, mode: &str, vf: f64, seed: u64| parts.join(format!("{}.csv", name(size, mode, vf, seed)));
    for (j, &(size, mode, vf, seed)) in jobs.iter().enumerate() {
        if j % workers != worker || file(size, mode, vf, seed).exists() {
            continue;
        }
        let o = Opts { seed, n_access: size, acl_mode: mode.into(), vuln_frac: vf, n_sessions: 8, weak_frac: 0.4,
                       ..Default::default() };
        let net = from_value(&enterprise(&o)?)?;
        let goals = net.goals.clone();
        let a = stage(&net, &[BTreeMap::new(), BTreeMap::new()]);
        let mut best = vec![vec![INF; goals.len()]; k + 1];
        let mut built = 1usize;
        let t = Instant::now();
        search(&net, &a, &goals, k, &mut best, 0, &mut built);
        let mut rows = Vec::new();
        for (i, g) in goals.iter().enumerate() {
            let c = |v: i64| if v == INF { String::new() } else { to_cost(v).to_string() };
            let mut row = Row::new();
            row.set("size", size).set("mode", mode);
            if tagged {
                row.set("vuln_frac", vf);
            }
            row.set("seed", seed).set("goal", g).set("routers", net.routers.len());
            for (j, b) in best.iter().enumerate() {
                row.set(&col(j), c(b[i]));
            }
            row.set("stages_built", built).set("seconds", t.elapsed().as_secs_f64());
            rows.push(row);
        }
        // write to a temporary name first, so an interrupted run leaves no partial file behind
        let tmp = parts.join(format!("{}.tmp", name(size, mode, vf, seed)));
        write_csv(&tmp, &rows)?;
        std::fs::rename(&tmp, file(size, mode, vf, seed)).map_err(|e| e.to_string())?;
        let vtag = if tagged { format!(" vuln={vf}") } else { String::new() };
        println!("size {size} {mode}{vtag} seed {seed}: {built} stages in {:.1}s ({:.0}s)", t.elapsed().as_secs_f64(),
                 t0.elapsed().as_secs_f64());
    }
    let missing = jobs.iter().filter(|&&(s, m, v, d)| !file(s, m, v, d).exists()).count();
    if missing > 0 {
        println!("{missing} of {} networks not done yet; goals.csv is written when all are", jobs.len());
        return Ok(());
    }
    let mut rows = Vec::new();
    for &(size, mode, vf, seed) in &jobs {
        let n = name(size, mode, vf, seed);
        rows.extend(read_csv(&file(size, mode, vf, seed)).ok_or_else(|| format!("cannot read part {n}"))?);
    }
    write_csv(&out.join("goals.csv"), &rows)?;
    let md = summary(&rows, k);
    std::fs::write(out.join("summary.md"), &md).map_err(|e| e.to_string())?;
    println!("{md}");
    Ok(())
}

/// Markdown summary per size and filter placement, and per vulnerability density when the rows carry one.
pub fn summary(rows: &[Row], k: usize) -> String {
    let words = ["", "one", "two", "three", "four", "five"];
    let w = words.get(k).copied().unwrap_or("k");
    let (last, prev) = (col(k), col(k - 1));
    let counts = (0..=k).map(|i| i.to_string()).collect::<Vec<_>>().join(" / ");
    let by_vuln = rows.iter().any(|r| r.has("vuln_frac"));
    let (vh, vs) = if by_vuln { (" Vuln frac |", "---|") } else { ("", "") };
    let mut l = vec![
        format!("Every plan of up to {w} own-link lies by routers the attacker controls at that point, searched exhaustively; costs are the \
                 lower bound LB (max rule). The last two columns compare the best plan with up to {w} lies against the best with one fewer.\n"),
        format!("| Access routers | Filters |{vh} Goals | Reachable with {counts} lies | Lie {k} makes reachable | Lie {k} lowers LB | Stages built (median) | Seconds per network (median) |"),
        format!("|---|---|{vs}---|---|---|---|---|---|"),
    ];
    let mut keys: Vec<(i64, String, String)> =
        rows.iter().map(|r| (r.i("size"), r.get("mode").to_string(), r.get("vuln_frac").to_string())).collect();
    keys.sort();
    keys.dedup();
    for (size, mode, vf) in keys {
        let sub: Vec<&Row> =
            rows.iter().filter(|r| r.i("size") == size && r.get("mode") == mode && r.get("vuln_frac") == vf).collect();
        let vcell = if by_vuln { format!(" {vf} |") } else { String::new() };
        let reach = (0..=k).map(|i| sub.iter().filter(|r| r.has(&col(i))).count().to_string()).collect::<Vec<_>>().join(" / ");
        let newk = sub.iter().filter(|r| !r.has(&prev) && r.has(&last)).count();
        let cheaperk = sub.iter().filter(|r| r.has(&prev) && r.f(&last) < r.f(&prev) - 1e-9).count();
        let mut seen = std::collections::BTreeMap::new();
        for r in &sub {
            seen.insert(r.get("seed").to_string(), (r.f("stages_built"), r.f("seconds")));
        }
        let st = median(seen.values().map(|x| x.0).collect());
        let sec = median(seen.values().map(|x| x.1).collect());
        l.push(format!("| {size} | {mode} |{vcell} {} | {reach} | {newk} | {cheaperk} | {st:.0} | {sec:.1} |", sub.len()));
    }
    l.join("\n") + "\n"
}
