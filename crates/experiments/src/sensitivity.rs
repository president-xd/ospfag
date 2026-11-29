//! Sensitivity of the main findings to the numbers we had to choose by hand: the success
//! probabilities of reading a password, logging in and lying, the share of routers with a weak
//! management login, and the share of admin sessions that are cleartext (the rest are SSH or TLS,
//! whose passwords cannot be stolen). A full grid, each point with the same seeds, so every
//! difference comes from the parameter and not from the network.

use crate::ladder::cheaper;
use crate::util::{median, num, results, sorted, write_csv, write_meta, Row};
use ospfag::engine::ladder;
use ospfag::generate::{enterprise, Opts};
use ospfag::model::{from_value, to_cost};
use serde_json::json;
use std::collections::BTreeMap;
use std::time::Instant;

pub const SNIFF: [f64; 4] = [0.3, 0.5, 0.7, 0.9];
pub const LIE: [f64; 2] = [0.5, 0.95];
pub const LOGIN: [f64; 2] = [0.5, 0.95];
pub const WEAK: [f64; 3] = [0.1, 0.25, 0.4];
pub const CLEAR: [f64; 2] = [0.5, 1.0];
pub const VULN: [f64; 2] = [0.1, 0.4];

pub fn run(args: &[String]) -> Result<(), String> {
    let seeds: u64 = num(args, "--seeds", 10)?;
    let size: usize = num(args, "--size", 8)?;
    let out = results().join("sensitivity");
    write_meta(&out, json!({"seeds": seeds, "size": size, "acl_mode": "planted", "n_sessions": 8, "sniff_p": SNIFF, "lie_p": LIE,
                            "login_p": LOGIN, "weak_frac": WEAK, "cleartext_frac": CLEAR, "vuln_frac": VULN}))?;
    let t = Instant::now();
    let mut rows = Vec::new();
    let mut points = Vec::new();
    for vf in VULN {
        for wf in WEAK {
            for cf in CLEAR {
                for sp in SNIFF {
                    for lp in LIE {
                        for gp in LOGIN {
                            let mut goals = Vec::new();
                            for seed in 0..seeds {
                                let o = Opts { seed, n_access: size, acl_mode: "planted".into(), vuln_frac: vf, n_sessions: 8,
                                               weak_frac: wf, cleartext_frac: cf, sniff_p: sp, lie_p: lp, login_p: gp,
                                               ..Default::default() };
                                let net = from_value(&enterprise(&o)?)?;
                                let res = ladder(&net, false);
                                for (gi, g) in net.goals.iter().enumerate() {
                                    let mut row = Row::new();
                                    row.set("vuln_frac", vf).set("weak_frac", wf).set("cleartext_frac", cf).set("sniff_p", sp);
                                    row.set("lie_p", lp).set("login_p", gp).set("seed", seed).set("goal", g);
                                    row.set("first_level", res.first[gi].1.clone().unwrap_or_else(|| "none".into()));
                                    for lv in ["C2", "C3", "C4"] {
                                        let v = &res.levels[lv][gi].1;
                                        row.set(&format!("{lv}_ub"), v.as_ref().map_or(String::new(), |v| to_cost(v.ub).to_string()));
                                        row.set(&format!("{lv}_tree"), v.as_ref().map_or(String::new(), |v| to_cost(v.tree).to_string()));
                                    }
                                    goals.push(row.clone());
                                    rows.push(row);
                                }
                            }
                            points.push(point(&goals, vf, wf, cf, sp, lp, gp));
                        }
                    }
                }
            }
        }
        println!("vuln={vf}: done ({:.0}s)", t.elapsed().as_secs_f64());
    }
    write_csv(&out.join("goals.csv"), &rows)?;
    write_csv(&out.join("points.csv"), &points)?;
    println!("{} grid points, {} goals", points.len(), rows.len());
    let md = summary(&rows, &points, seeds);
    println!("{md}");
    std::fs::write(out.join("summary.md"), md).map_err(|e| e.to_string())?;
    Ok(())
}

/// A lie helps a goal: first reached at C3 or C4, or cheaper at C3 than C2, or at C4 than C3.
fn lies_help(g: &Row) -> bool {
    ["C3", "C4"].contains(&g.get("first_level")) || cheaper(g, "C2", "C3") || cheaper(g, "C3", "C4")
}

/// Markdown summary: the main findings at every value of every parameter (all other parameters
/// over their whole grid), and their range over the grid points.
pub fn summary(rows: &[Row], points: &[Row], seeds: u64) -> String {
    let mut l = vec![
        format!("{} grid points x {seeds} seeds, {} goals. \"Lies help\" = first reached at C3 or C4, or cheaper at C3 than C2, or at C4 than C3. \
                 \"Plain sum >= 2x\" = the plain-sum (tree) cost at C3 is at least twice the pay-once upper bound (as a probability).\n",
                points.len(), rows.len()),
        "| Parameter | Value | Goals | Reached at all | Lies help | Plain sum >= 2x |".into(),
        "|---|---|---|---|---|---|".into(),
    ];
    for (k, vals) in [("sniff_p", SNIFF.to_vec()), ("lie_p", LIE.to_vec()), ("login_p", LOGIN.to_vec()), ("weak_frac", WEAK.to_vec()),
                      ("cleartext_frac", CLEAR.to_vec()), ("vuln_frac", VULN.to_vec())] {
        for v in vals {
            let sub: Vec<&Row> = rows.iter().filter(|r| (r.f(k) - v).abs() < 1e-9).collect();
            let n = sub.len().max(1) as f64;
            let reached = sub.iter().filter(|r| r.get("first_level") != "none").count();
            let help = sub.iter().filter(|r| lies_help(r)).count();
            let over2 = sub.iter().filter(|r| r.has("C3_ub") && (r.f("C3_tree") - r.f("C3_ub")).exp() >= 2.0).count();
            l.push(format!("| {k} | {v} | {} | {:.1}% | {:.1}% | {:.1}% |", sub.len(), 100.0 * reached as f64 / n, 100.0 * help as f64 / n,
                           100.0 * over2 as f64 / n));
        }
    }
    let keys = ["vuln_frac", "weak_frac", "cleartext_frac", "sniff_p", "lie_p", "login_p"];
    let mut by_point: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for r in rows {
        let k = keys.iter().map(|k| r.get(k)).collect::<Vec<_>>().join(",");
        let e = by_point.entry(k).or_default();
        e.0 += 1;
        e.1 += lies_help(r) as usize;
    }
    let share: Vec<f64> = by_point.values().map(|(n, h)| *h as f64 / (*n).max(1) as f64).collect();
    let (lo, hi) = (share.iter().copied().fold(f64::INFINITY, f64::min), share.iter().copied().fold(0.0f64, f64::max));
    let zero = share.iter().filter(|x| **x <= 1e-12).count();
    l.push(String::new());
    l.push(format!("Over the {} grid points, the share of goals that lies help ranges from {:.1}% to {:.1}% (median {:.1}%); \
                    it is zero at {zero} points.\n",
                   share.len(), lo * 100.0, hi * 100.0, median(share.clone()) * 100.0));
    l.join("\n") + "\n"
}

/// One grid point: the main outcomes over its goals.
fn point(goals: &[Row], vf: f64, wf: f64, cf: f64, sp: f64, lp: f64, gp: f64) -> Row {
    let n = goals.len().max(1) as f64;
    let mut c: BTreeMap<&str, usize> = BTreeMap::new();
    for g in goals {
        *c.entry(match g.get("first_level") {
            "C0" => "C0",
            "C1" => "C1",
            "C2" => "C2",
            "C3" => "C3",
            "C4" => "C4",
            _ => "none",
        })
        .or_default() += 1;
    }
    let ratio = sorted(goals.iter().filter(|g| g.has("C3_ub")).map(|g| (g.f("C3_tree") - g.f("C3_ub")).exp()).collect());
    let mut r = Row::new();
    r.set("vuln_frac", vf).set("weak_frac", wf).set("cleartext_frac", cf).set("sniff_p", sp).set("lie_p", lp).set("login_p", gp);
    r.set("goals", goals.len());
    for lv in ["C0", "C1", "C2", "C3", "C4", "none"] {
        r.set(&format!("first_{lv}"), format!("{:.4}", *c.get(lv).unwrap_or(&0) as f64 / n));
    }
    r.set("cheaper_C3", format!("{:.4}", goals.iter().filter(|g| cheaper(g, "C2", "C3")).count() as f64 / n));
    r.set("cheaper_C4", format!("{:.4}", goals.iter().filter(|g| cheaper(g, "C3", "C4")).count() as f64 / n));
    r.set("plainsum_median", format!("{:.4}", median(ratio.clone())));
    r.set("plainsum_over2", format!("{:.4}", ratio.iter().filter(|x| **x >= 2.0).count() as f64 / n));
    r
}
