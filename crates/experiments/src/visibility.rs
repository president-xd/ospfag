//! How visible are attacks that use routing lies? A lie that breaks normal user traffic is likely
//! to be noticed; a lie that only moves traffic is not. For each generated network and goal:
//!   * the cheapest attack at C3 (one own-link lie) and at C4 (also prefix lies and retreat), and how
//!     many normal user connections (subnet pair and service, both directions) its lie breaks;
//!   * the cheapest "quiet" attack at C3 and C4: one whose lie breaks no user connection.
//! The outage of a lie is measured by Analyzer::outage (tested against independent predictions in
//! crates/ospfag/tests/engine.rs).

use crate::ladder::{MODES, VULN};
use crate::util::{list, median, num, results, write_csv, write_meta, Row};
use ospfag::engine::{Action, Analyzer, Fact, GoalRes};
use ospfag::generate::{enterprise, Opts};
use ospfag::model::{from_value, to_cost, INF};
use serde_json::json;
use std::time::Instant;

/// The better of two results: lower UB, then lower LB (the ladder's rule).
fn better(cur: &mut Option<(GoalRes, usize)>, new: &GoalRes, outage: usize) {
    if cur.as_ref().is_none_or(|(c, _)| (new.ub, new.lb) < (c.ub, c.lb)) {
        *cur = Some((new.clone(), outage));
    }
}

pub fn run(args: &[String]) -> Result<(), String> {
    let seeds: u64 = num(args, "--seeds", 10)?;
    let sizes: Vec<usize> = list(args, "--sizes", vec![8, 16])?;
    let out = results().join("visibility");
    write_meta(&out, json!({"seeds": seeds, "sizes": sizes, "modes": MODES, "vuln_frac": VULN, "n_sessions": 8, "weak_frac": 0.4}))?;
    let t = Instant::now();
    let mut rows = Vec::new();
    for &size in &sizes {
        for mode in MODES {
            for vf in VULN {
                for seed in 0..seeds {
                    let o = Opts { seed, n_access: size, acl_mode: mode.into(), vuln_frac: vf, n_sessions: 8, weak_frac: 0.4,
                                   ..Default::default() };
                    let net = from_value(&enterprise(&o)?)?;
                    let mut a = Analyzer::new(&net, "C2");
                    let base = a.goal_results();
                    let n = base.len();
                    // (result, outage of its lie); C2 results have no lie and outage 0
                    let start: Vec<Option<(GoalRes, usize)>> = base.iter().map(|(_, r)| r.clone().map(|x| (x, 0))).collect();
                    let (mut c3, mut c3q, mut c4, mut c4q) = (start.clone(), start.clone(), start.clone(), start);
                    let total = a.user_reach().len();
                    for r in a.ctrl.clone() {
                        if a.value(Fact::Ctrl(r as u32), 0) == INF {
                            continue;
                        }
                        for (name, ch) in a.lie_menu(r) {
                            let sc = a.run_scenario(r, &name, Action::Links(&ch), true, false, false).unwrap();
                            let (lost, _) = a.outage(Action::Links(&ch));
                            for i in 0..n {
                                if let Some(v) = &sc.sigma1[i].1 {
                                    let mut v = v.clone();
                                    v.scenario = name.clone();
                                    better(&mut c3[i], &v, lost);
                                    if lost == 0 {
                                        better(&mut c3q[i], &v, 0);
                                    }
                                }
                                if let Some(v) = &sc.best[i].1 {
                                    let mut v = v.clone();
                                    if v.scenario.is_empty() {
                                        v.scenario = name.clone();
                                    }
                                    better(&mut c4[i], &v, lost);
                                    if lost == 0 {
                                        better(&mut c4q[i], &v, 0);
                                    }
                                }
                            }
                        }
                        for (name, s) in a.prefix_menu(r) {
                            let sc = a.run_scenario(r, &name, Action::Prefix(s), true, false, false).unwrap();
                            let (lost, _) = a.outage(Action::Prefix(s));
                            for i in 0..n {
                                if let Some(v) = &sc.best[i].1 {
                                    let mut v = v.clone();
                                    if v.scenario.is_empty() {
                                        v.scenario = name.clone();
                                    }
                                    better(&mut c4[i], &v, lost);
                                    if lost == 0 {
                                        better(&mut c4q[i], &v, 0);
                                    }
                                }
                            }
                        }
                    }
                    // C4 keeps the best of C3 too
                    for i in 0..n {
                        if let Some((v, l)) = c3[i].clone() {
                            better(&mut c4[i], &v, l);
                        }
                        if let Some((v, _)) = c3q[i].clone() {
                            better(&mut c4q[i], &v, 0);
                        }
                    }
                    for (i, (g, b)) in base.iter().enumerate() {
                        let cost = |x: &Option<(GoalRes, usize)>| x.as_ref().map_or(String::new(), |(v, _)| to_cost(v.ub).to_string());
                        let lost = |x: &Option<(GoalRes, usize)>| x.as_ref().map_or(String::new(), |(_, l)| l.to_string());
                        let scen = |x: &Option<(GoalRes, usize)>| x.as_ref().map_or(String::new(), |(v, _)| v.scenario.clone());
                        let mut row = Row::new();
                        row.set("size", size).set("mode", mode).set("vuln_frac", vf).set("seed", seed).set("goal", g);
                        row.set("user_connections", total);
                        row.set("C2_ub", b.as_ref().map_or(String::new(), |v| to_cost(v.ub).to_string()));
                        row.set("C3_ub", cost(&c3[i])).set("C3_outage", lost(&c3[i])).set("C3_scenario", scen(&c3[i]));
                        row.set("C3quiet_ub", cost(&c3q[i]));
                        row.set("C4_ub", cost(&c4[i])).set("C4_outage", lost(&c4[i])).set("C4_scenario", scen(&c4[i]));
                        row.set("C4quiet_ub", cost(&c4q[i]));
                        rows.push(row);
                    }
                }
                println!("size {size} {mode} vuln={vf}: done ({:.0}s)", t.elapsed().as_secs_f64());
            }
        }
    }
    write_csv(&out.join("goals.csv"), &rows)?;
    let md = summary(&rows);
    println!("{md}");
    std::fs::write(out.join("summary.md"), md).map_err(|e| e.to_string())?;
    Ok(())
}

/// A strictly better (cheaper or newly reachable) cost at `hi` than at `lo`.
pub fn gains(r: &Row, lo: &str, hi: &str) -> bool {
    r.has(hi) && (!r.has(lo) || r.f(hi) < r.f(lo) - 1e-9)
}

/// Markdown summary: per filter placement, how many goals a lie helps (cheaper or newly reachable
/// than without lies), how many of those cheapest attacks break no user connection, how many goals
/// a quiet lie alone still helps, and how much user traffic the cheapest attack breaks.
pub fn summary(rows: &[Row]) -> String {
    let mut l = vec![
        "A lie \"helps\" a goal when it makes the goal reachable or cheaper (upper bound) than without lies (C2). \
         \"Quiet\" means the lie breaks no normal user connection (every subnet pair and service, both directions). \
         Outage = share of the user connections that work normally and fail during the cheapest attack's lie.\n"
            .to_string(),
        "| Filters | Goals | Own-link lie helps | ... cheapest is quiet | Quiet own-link lie helps | Any lie helps (C4) | ... cheapest is quiet | Quiet lie helps (C4) | Outage of cheapest C4 attack (median / max) |".into(),
        "|---|---|---|---|---|---|---|---|---|".into(),
    ];
    let mut modes: Vec<&str> = MODES.to_vec();
    modes.push("all");
    for m in modes {
        let sub: Vec<&Row> = rows.iter().filter(|r| m == "all" || r.get("mode") == m).collect();
        let n = sub.len();
        let cnt = |f: &dyn Fn(&Row) -> bool| sub.iter().filter(|r| f(r)).count();
        let pc = |k: usize| if n == 0 { "n/a".to_string() } else { format!("{k} ({:.0}%)", 100.0 * k as f64 / n as f64) };
        let c3 = cnt(&|r| gains(r, "C2_ub", "C3_ub"));
        let q3 = cnt(&|r| gains(r, "C2_ub", "C3_ub") && r.get("C3_outage") == "0");
        let c3q = cnt(&|r| gains(r, "C2_ub", "C3quiet_ub"));
        let c4 = cnt(&|r| gains(r, "C2_ub", "C4_ub"));
        let q4 = cnt(&|r| gains(r, "C2_ub", "C4_ub") && r.get("C4_outage") == "0");
        let c4q = cnt(&|r| gains(r, "C2_ub", "C4quiet_ub"));
        let out: Vec<f64> = sub.iter().filter(|r| gains(r, "C2_ub", "C4_ub")).map(|r| r.f("C4_outage") / r.f("user_connections").max(1.0)).collect();
        let mx = out.iter().copied().fold(0.0f64, f64::max);
        l.push(format!("| {m} | {n} | {} | {q3} of {c3} | {} | {} | {q4} of {c4} | {} | {:.1}% / {:.1}% |", pc(c3), pc(c3q), pc(c4), pc(c4q),
                       median(out) * 100.0, mx * 100.0));
    }
    l.join("\n") + "\n"
}
