//! ospfag-lab: check ospfag predictions against real routers in Docker (FRRouting, BIRD, or both).
//!
//! Run from the project root (D:\DAA-Research\project), Docker running:
//!
//!   ospfag-lab run NET.json [--scenario SPEC]... [--runs K] [--ports N] [--tries T] [--timeout S]
//!                           [--stats] [--keep] [--internal] [--conntrack strict|replies-only] [--results DIR]
//!                           [--router-impl frr|bird|mixed]
//!   ospfag-lab stats [--out FILE]     memory of every running ospfag-lab- container (docker stats)
//!   ospfag-lab table NET_STEM [--results DIR]   rewrite results/lab/<NET_STEM>/table.md
//!   ospfag-lab teardown               remove every ospfag-lab- container and network
//!   ospfag-lab exploit NET.json [--router-impl frr|bird|mixed] [--results DIR]
//!                                     a real exploit (CVE-2021-41773 on httpd 2.4.49) and a pivot from
//!                                     the compromised server, through the real routers (see exploit.rs)
//!
//! SPEC is "baseline" or a change in the model's syntax: "cost A B N" | "fail A B" | "withdraw A B" |
//! "prefix R S", or a sequence of them separated by ";", where "retreat" undoes the last event
//! (for example "prefix R1 dc; retreat": lie, then stop lying). Each run builds a fresh lab, waits
//! for OSPF convergence, applies each change at
//! runtime, waits again, observes routes / reach (who answered) / management / on-path routers /
//! hijacks, compares them with ospfag::predict and writes <results>/<net>/<scenario>/run<k>/.
//! See lab/README.md.

mod bird;
mod compare;
mod exploit;
mod lab;
mod plan;
mod util;

use compare::{categorize, check_summary, comparable, compare, csv_line, CATEGORIES};
use bird::BIRD_IMAGE;
use lab::{impls_for, Lab, Params, FRR_IMAGE, NETSHOOT_IMAGE};
use plan::{Conntrack, Plan};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Instant;
use util::{log, log_add, log_remove, safe, utc_now, Res};

const USAGE: &str = "usage:
  ospfag-lab run NET.json [--scenario SPEC]... [--runs K] [--ports N] [--tries T] [--timeout S]
                          [--stats] [--keep] [--internal] [--conntrack strict|replies-only] [--results DIR]
                          [--router-impl frr|bird|mixed]
  ospfag-lab stats [--out FILE]
  ospfag-lab table NET_STEM [--results DIR]
  ospfag-lab teardown
  ospfag-lab exploit NET.json [--router-impl frr|bird|mixed] [--results DIR]
SPEC: baseline | \"cost A B N\" | \"fail A B\" | \"withdraw A B\" | \"prefix R S\", or a sequence such as \"prefix R S; retreat\"";

struct Args {
    net: PathBuf,
    scenarios: Vec<Option<String>>,
    runs: usize,
    pr: Params,
    stats: bool,
    keep: bool,
    internal: bool,
    conntrack: Conntrack,
    results: PathBuf,
    router_impl: String,
}

fn write_json(path: &Path, v: &Value) -> Res<()> {
    std::fs::write(path, serde_json::to_string_pretty(v).unwrap() + "\n").map_err(|e| format!("{}: {e}", path.display()))
}

fn read_json(path: &Path) -> Option<Value> {
    serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()
}

fn scenario_name(spec: &Option<String>, a: &Args) -> String {
    let mut n = match spec {
        None => "baseline".to_string(),
        Some(s) => s
            .split(';')
            .map(|x| safe(&x.split_whitespace().collect::<Vec<_>>().join("_")))
            .filter(|x| !x.is_empty())
            .collect::<Vec<_>>()
            .join("__then__"),
    };
    if a.router_impl != "frr" {
        n.push_str(&format!("__{}", a.router_impl));
    }
    if a.internal {
        n.push_str("__docker_internal");
    }
    if a.conntrack == Conntrack::RepliesOnly {
        n.push_str("__replies_only_conntrack");
    }
    n
}

/// The core's stateful rule in this process: per connection (since 2026-11-29), or the retired
/// rule when OSPFAG_LEGACY_STATEFUL is set (only for replaying the Python reference).
fn model_rule() -> &'static str {
    if std::env::var("OSPFAG_LEGACY_STATEFUL").is_ok() { "legacy (OSPFAG_LEGACY_STATEFUL set)" } else { "per-connection" }
}

fn round1(x: f64) -> f64 {
    (x * 10.0).round() / 10.0
}

/// One run from a fresh lab. Returns (summary, observed).
fn one_run(a: &Args, spec: &Option<String>, k: usize) -> Res<(Value, Value)> {
    let stem = a.net.file_stem().unwrap().to_string_lossy().to_string();
    let rdir = a.results.join(&stem).join(scenario_name(spec, a)).join(format!("run{k}"));
    std::fs::create_dir_all(&rdir).map_err(|e| e.to_string())?;
    let logf = std::fs::File::create(rdir.join("run.log")).map_err(|e| e.to_string())?;
    let lid = log_add(logf);
    let t0 = Instant::now();
    let started = utc_now();
    let fname = a.net.file_name().unwrap().to_string_lossy().to_string();
    let res = (|| -> Res<(Value, Value)> {
        log(&format!("=== {fname} scenario={} run={k} ports={} tries={} conntrack={} model={}",
                     spec.as_deref().unwrap_or("baseline"), a.pr.ports, a.pr.tries, a.conntrack.name(), model_rule()));
        let net = ospfag::model::load(&a.net.to_string_lossy())?;
        let parts: Vec<String> =
            spec.as_deref().map(|x| x.split(';').map(|y| y.trim().to_string()).filter(|y| !y.is_empty()).collect()).unwrap_or_default();
        let sequence = parts.len() > 1;
        let plan = Plan::new(&net, a.conntrack)?;
        let impls = impls_for(&plan.routers, &a.router_impl)?;
        let impl_map: serde_json::Map<String, Value> = impls.iter().map(|(r, m)| (r.clone(), json!(m.name()))).collect();
        let mut lab = Lab::new(plan, rdir.join("config"), a.internal, impls);
        lab.build()?;
        let mut conv = vec![lab.converge("build")];
        let stateful: Vec<&String> = net.routers.values().filter(|r| r.stateful).map(|r| &r.id).collect();
        // phases: one per part of the scenario (a plain scenario has one phase, baseline has one)
        let steps: Vec<Option<String>> = if parts.is_empty() { vec![None] } else { parts.iter().cloned().map(Some).collect() };
        let mut active: Vec<String> = Vec::new();
        let (mut all_rows, mut phase_obs, mut phase_sum) = (Vec::new(), Vec::new(), Vec::new());
        for (pi, step) in steps.iter().enumerate() {
            let pdir = if sequence { rdir.join(format!("phase{}", pi + 1)) } else { rdir.clone() };
            std::fs::create_dir_all(&pdir).map_err(|e| e.to_string())?;
            let mut event = Value::Null;
            if let Some(x) = step {
                if x == "retreat" {
                    let (undone, cmds) = lab.retreat()?;
                    let pos = active.iter().rposition(|y| *y == undone).ok_or("retreat: event not active")?;
                    active.remove(pos);
                    event = json!({"retreat_from": undone, "commands": cmds});
                } else {
                    event = json!(lab.apply(x)?);
                    active.push(x.clone());
                }
                conv.push(lab.converge(&format!("after {x}")));
            }
            let pred = ospfag::predict::predict(&net, &active)?;
            write_json(&pdir.join("predicted.json"), &pred)?;
            if a.stats && pi == steps.len() - 1 {
                let st = lab::stats()?;
                write_json(&rdir.join("stats.json"), &st)?;
                log(&format!("docker stats: {}", st["summary"]));
            }
            let converged = conv.iter().all(|c| c["converged"] == true);
            let mut obs = lab.observe(&pred, a.pr)?;
            obs["network"] = json!(net.name);
            obs["file"] = json!(fname);
            obs["scenario"] = json!(spec.as_deref().unwrap_or("baseline"));
            obs["phase"] = json!({"index": pi + 1, "step": step, "active_events": active});
            obs["run"] = json!(k);
            obs["converged"] = json!(converged);
            obs["convergence"] = json!(conv);
            obs["event_commands"] = event;
            obs["stateful_routers"] = json!(stateful);
            obs["router_impl"] = json!(impl_map);
            obs["images"] = json!({"frr": FRR_IMAGE, "bird": BIRD_IMAGE, "netshoot": NETSHOOT_IMAGE});
            obs["params"] = json!({"source_ports": a.pr.ports, "tries": a.pr.tries, "timeout_s": a.pr.timeout_s,
                                   "internal_networks": a.internal, "conntrack": a.conntrack.name(),
                                   "model_stateful_rule": model_rule(), "router_impl": a.router_impl});
            obs["started_utc"] = json!(started);
            let rows = compare(&lab.p, &pred, &obs);
            let keys: BTreeSet<(String, String)> = rows
                .iter()
                .filter(|r| !r.agree && r.kind != "route")
                .map(|r| (r.kind.to_string(), r.key.clone()))
                .collect();
            obs["rechecks"] = lab.recheck(&keys, &pred, &obs, a.pr)?;
            let mut rows = rows;
            categorize(&mut rows, &obs);
            write_json(&pdir.join("observed.json"), &obs)?;
            let mut csv = String::from("kind,key,field,predicted,observed,category,note\n");
            for r in rows.iter().filter(|r| !r.agree) {
                csv.push_str(&csv_line(r));
            }
            std::fs::write(pdir.join("diffs.csv"), csv).map_err(|e| e.to_string())?;
            let nd = rows.iter().filter(|r| !r.agree).count();
            phase_sum.push(json!({"phase": pi + 1, "step": step, "checks": check_summary(&rows), "differences": nd}));
            log(&format!("phase {} ({}): {} differences", pi + 1, step.as_deref().unwrap_or("baseline"), nd));
            all_rows.extend(rows);
            phase_obs.push(obs);
        }
        let converged = conv.iter().all(|c| c["converged"] == true);
        let rows = all_rows;
        let diffs: Vec<_> = rows.iter().filter(|r| !r.agree).collect();
        let mut by = serde_json::Map::new();
        for c in CATEGORIES {
            by.insert(c.into(), json!(diffs.iter().filter(|r| r.category == c).count()));
        }
        let last = phase_obs.last().unwrap();
        let mut summary = json!({"network": net.name, "file": fname, "scenario": spec.as_deref().unwrap_or("baseline"), "run": k,
            "status": if converged { "ok" } else { "failed" }, "convergence": conv,
            "checks": check_summary(&rows), "differences": diffs.len(), "by_category": by,
            "routes_stable": phase_obs.iter().all(|o| o["routes_stable"] == true), "sanity": last["sanity"],
            "seconds": round1(t0.elapsed().as_secs_f64()), "params": last["params"], "images": last["images"],
            "router_impl": last["router_impl"], "driver": "ospfag-lab (Rust)", "started_utc": started});
        if sequence {
            summary["phases"] = json!(phase_sum);
        }
        write_json(&rdir.join("summary.json"), &summary)?;
        log(&format!("run done: {} differences {} in {} s", diffs.len(), summary["by_category"], summary["seconds"]));
        let obs = if sequence { json!({"phases": phase_obs, "run": k}) } else { phase_obs.pop().unwrap() };
        Ok((summary, obs))
    })();
    if let Err(e) = &res {
        log(&format!("run FAILED: {e}"));
    }
    if !a.keep {
        if let Err(e) = lab::teardown(false) {
            log(&format!("teardown failed: {e}"));
        }
    }
    log_remove(lid);
    res
}

fn cmd_run(a: &Args) -> Res<()> {
    let stem = a.net.file_stem().unwrap().to_string_lossy().to_string();
    // check every scenario against the model before building anything
    let net = ospfag::model::load(&a.net.to_string_lossy())?;
    for s in a.scenarios.iter().flatten() {
        let mut depth = 0usize;
        for part in s.split(';').map(|x| x.trim()).filter(|x| !x.is_empty()) {
            if part == "retreat" {
                if depth == 0 {
                    return Err(format!("{s:?}: retreat without an earlier event"));
                }
                depth -= 1;
            } else {
                ospfag::model::parse_event(&net, part)?;
                depth += 1;
            }
        }
    }
    for spec in &a.scenarios {
        let mut runs = Vec::new();
        for k in 1..=a.runs {
            runs.push(one_run(a, spec, k)?);
        }
        let sdir = a.results.join(&stem).join(scenario_name(spec, a));
        let cmp = |o: &Value| -> Value {
            match o["phases"].as_array() {
                Some(ph) => Value::Array(ph.iter().map(comparable).collect()),
                None => comparable(o),
            }
        };
        let reference = cmp(&runs[0].1);
        let differing: Vec<usize> =
            runs.iter().skip(1).filter(|r| cmp(&r.1) != reference).map(|r| r.1["run"].as_u64().unwrap() as usize).collect();
        write_json(&sdir.join("repeats.json"), &json!({"runs": runs.len(), "identical": differing.is_empty(),
                                                         "runs_differing_from_run1": differing}))?;
        log(&format!("scenario {}: {} runs, identical: {}", spec.as_deref().unwrap_or("baseline"), runs.len(), differing.is_empty()));
    }
    log(&format!("table: {}", write_table(&a.results, &stem)?.display()));
    Ok(())
}

/// Table of every run of one network (all scenario directories).
fn write_table(results: &Path, stem: &str) -> Res<PathBuf> {
    let base = results.join(stem);
    let cols = ["routes", "reach_ok", "reach_must", "answers", "mgmt_ok", "session_ok", "onpath", "hijack"];
    let mut lines = vec![
        format!("# Lab runs: {stem}"),
        String::new(),
        format!(
            "Generated {} UTC by `ospfag-lab table {stem}` from `results/lab/{stem}/<scenario>/run<k>/summary.json` \
             (Rust driver `ospfag-lab`). One row per run: `started` is the run's start (UTC), `conntrack` the lab's \
             stateful-router mode, `model` the core's stateful rule when the run was predicted. Superseded runs are \
             not in this folder.",
            utc_now()
        ),
        String::new(),
        "| scenario | run | started (UTC) | routers | conntrack / model | status | conv. s | routes | reach ok | reach must | answers | mgmt | session ok | on-path | hijack | diffs (model bug / lab / timing) |".to_string(),
        format!("|{}", "---|".repeat(16)),
    ];
    let mut sdirs: Vec<PathBuf> = std::fs::read_dir(&base).map_err(|e| e.to_string())?.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.is_dir()).collect();
    sdirs.sort();
    for sdir in sdirs {
        let sname = sdir.file_name().unwrap().to_string_lossy().to_string();
        let mut rdirs: Vec<PathBuf> = std::fs::read_dir(&sdir).map_err(|e| e.to_string())?.filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.is_dir() && p.file_name().unwrap().to_string_lossy().starts_with("run")).collect();
        rdirs.sort();
        for rdir in rdirs {
            let Some(s) = read_json(&rdir.join("summary.json")) else { continue };
            let c = &s["checks"];
            let cell = |n: &str| if c[n].is_null() { "-".to_string() } else { format!("{}/{}", c[n]["agree"], c[n]["checks"]) };
            let conv: Vec<String> = s["convergence"].as_array().into_iter().flatten().map(|x| x["seconds"].to_string()).collect();
            let b = &s["by_category"];
            let cells: Vec<String> = cols.iter().map(|n| cell(n)).collect();
            let txt = |v: &Value| v.as_str().unwrap_or("-").to_string();
            let rimpl = s["params"]["router_impl"].as_str().unwrap_or("frr").to_string();
            lines.push(format!("| {sname} | {} | {} | {rimpl} | {} / {} | {} | {} | {} | {} ({} / {} / {}) |", s["run"], txt(&s["started_utc"]),
                               txt(&s["params"]["conntrack"]), txt(&s["params"]["model_stateful_rule"]),
                               s["status"].as_str().unwrap_or(""), conv.join("+"), cells.join(" | "), s["differences"],
                               b["model bug"], b["lab problem"], b["timing"]));
        }
        if let Some(r) = read_json(&sdir.join("repeats.json")) {
            lines.push(format!("| {sname} | all | repeats identical: {} ({} runs) |{}", r["identical"], r["runs"], " |".repeat(13)));
        }
    }
    let out = base.join("table.md");
    std::fs::write(&out, lines.join("\n") + "\n").map_err(|e| e.to_string())?;
    Ok(out)
}

fn parse_args(v: &[String]) -> Res<Args> {
    let mut a = Args {
        net: PathBuf::new(),
        scenarios: Vec::new(),
        runs: 3,
        pr: Params { ports: 16, tries: 3, timeout_s: 3.0 },
        stats: false,
        keep: false,
        internal: false,
        conntrack: Conntrack::Strict,
        results: PathBuf::from("results").join("lab"),
        router_impl: "frr".into(),
    };
    let mut i = 0;
    let val = |i: &mut usize| -> Res<String> {
        *i += 1;
        v.get(*i).cloned().ok_or_else(|| format!("{} needs a value", v[*i - 1]))
    };
    while i < v.len() {
        match v[i].as_str() {
            "--scenario" => {
                let s = val(&mut i)?;
                a.scenarios.push(if s == "baseline" { None } else { Some(s) });
            }
            "--runs" => a.runs = val(&mut i)?.parse().map_err(|_| "bad --runs")?,
            "--ports" => a.pr.ports = val(&mut i)?.parse().map_err(|_| "bad --ports")?,
            "--tries" => a.pr.tries = val(&mut i)?.parse().map_err(|_| "bad --tries")?,
            "--timeout" => a.pr.timeout_s = val(&mut i)?.parse().map_err(|_| "bad --timeout")?,
            "--stats" => a.stats = true,
            "--keep" => a.keep = true,
            "--internal" => a.internal = true,
            "--conntrack" => {
                a.conntrack = match val(&mut i)?.as_str() {
                    "strict" => Conntrack::Strict,
                    "replies-only" => Conntrack::RepliesOnly,
                    x => return Err(format!("--conntrack must be strict or replies-only, not {x}")),
                }
            }
            "--results" => a.results = PathBuf::from(val(&mut i)?),
            "--router-impl" => a.router_impl = val(&mut i)?,
            x if x.starts_with("--") => return Err(format!("unknown option {x}\n{USAGE}")),
            x => {
                if !a.net.as_os_str().is_empty() {
                    return Err(format!("unexpected argument {x}\n{USAGE}"));
                }
                a.net = PathBuf::from(x);
            }
        }
        i += 1;
    }
    if a.net.as_os_str().is_empty() {
        return Err(USAGE.into());
    }
    if a.scenarios.is_empty() {
        a.scenarios.push(None);
    }
    if a.runs == 0 || a.pr.ports == 0 || a.pr.tries == 0 {
        return Err("--runs, --ports and --tries must be at least 1".into());
    }
    Ok(a)
}

/// One lab at a time: `run` and `teardown` hold an exclusive lock on a file in the temp directory
/// (a second run would tear down the first one's lab).
fn lab_lock() -> Res<std::fs::File> {
    let path = std::env::temp_dir().join("ospfag-lab.lock");
    let f = std::fs::File::create(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    f.try_lock().map_err(|_| format!("another ospfag-lab run or teardown is active (lock {})", path.display()))?;
    Ok(f)
}

fn main() {
    let v: Vec<String> = std::env::args().skip(1).collect();
    let r = match v.first().map(|s| s.as_str()) {
        Some("run") => parse_args(&v[1..]).and_then(|a| {
            let _lock = lab_lock()?;
            cmd_run(&a)
        }),
        Some("teardown") => lab_lock().and_then(|_lock| lab::teardown(false)),
        Some("exploit") if v.len() >= 2 => lab_lock().and_then(|_lock| {
            let get = |k: &str| v.iter().position(|x| x == k).and_then(|i| v.get(i + 1)).cloned();
            let results = get("--results").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("results").join("lab"));
            exploit::run(Path::new(&v[1]), &get("--router-impl").unwrap_or_else(|| "frr".into()), &results)
        }),
        Some("stats") => lab::stats().and_then(|st| {
            if let Some(i) = v.iter().position(|x| x == "--out") {
                write_json(Path::new(v.get(i + 1).ok_or("--out needs a value")?), &st)?;
            }
            println!("{}", serde_json::to_string_pretty(&st["summary"]).unwrap());
            Ok(())
        }),
        Some("table") if v.len() >= 2 => {
            let results = v.iter().position(|x| x == "--results").and_then(|i| v.get(i + 1)).map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("results").join("lab"));
            write_table(&results, &v[1]).map(|p| println!("{}", p.display()))
        }
        _ => Err(USAGE.into()),
    };
    if let Err(e) = r {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
