//! ospfag: the OSPF-aware attack-graph analyzer.
//!
//!   analyze  NET [--json OUT] [--check-undo] [--top K]   capability ladder C0..C4, F1 and F2; with --top, the K cheapest plans per goal at C2
//!   predict  NET [--change SPEC]... --out OUT      routes, two-direction reach, on-path (for the lab)
//!   generate [options] -o OUT                      company-style network maker
//!   validate FILE...                               file checks
//!   routers  NET                                   router criticality (C1, C3, C4)
//!   trace    NET --level L --events EV --out OUT   apply events, dump every fact value
//!   bench    NET --events EV [--full K] --out OUT  what-if timings and exactness against full rebuilds
//!   whatif   NET --config SPEC... [--level L] [--all-routers]
//!                                                  configuration what-ifs (vulnerability, deny rule,
//!                                                  management source, weakness), checked against a rebuild;
//!                                                  --all-routers prepares every router, so a weakness can
//!                                                  also be added or removed in place ("weak R ID P", "unweak R")
//!   minlie   NET R SRC DST [--protect A B]... [--protect-all] [--exclusive]
//!                                                  the minimum own-link cost lie by router R that puts the
//!                                                  traffic SRC -> DST (routers or subnets) through R, keeping
//!                                                  the protected flows' shortest paths (all subnet pairs with
//!                                                  --protect-all)
//!
//! Tests: crates/ospfag/tests (including the saved answers of the retired Python reference).

use ospfag::model;

use ospfag::engine::{attacker_values, ladder, staged_full_values, Analyzer, GoalRes, Stats};
use ospfag::model::{change_from_json, Change};
use serde_json::{json, Map, Value};
use std::time::Instant;

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned())
}

fn args_all(args: &[String], name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == name && i + 1 < args.len() {
            out.push(args[i + 1].clone());
            i += 1;
        }
        i += 1;
    }
    out
}

fn goal_json(r: &Option<GoalRes>, a: &Analyzer) -> Value {
    let tech = |l: &str| a.technique(l).map_or(Value::Null, |(id, name)| json!(format!("{id} {name}")));
    match r {
        None => Value::Null,
        // costs in whole units of -ln p (1e-6); "steps" counts the steps of the pay-once witness
        Some(g) => json!({"lb": model::cost_part(g.lb), "ub": model::cost_part(g.ub), "tree": model::cost_part(g.tree),
                          "ub_steps": model::steps_part(g.ub), "scenario": g.scenario,
                          "steps": g.steps.iter().map(|(l, w)| json!([l, model::cost_part(*w), tech(l)])).collect::<Vec<_>>()}),
    }
}

fn stats_json(s: &Stats) -> Value {
    json!({"sum_pops": s.sum.pops, "sum_rhs": s.sum.rhs, "max_pops": s.max.pops, "max_rhs": s.max.rhs,
           "delta": s.sum.delta, "changed_facts": s.sum.changed_facts, "changed_nh": s.changed_nh,
           "groups_rewalked": s.groups_rewalked, "flows_refreshed": s.flows_refreshed,
           "network_s": s.seconds_network, "apply_s": s.seconds})
}

fn read_events(path: &str) -> Result<Vec<Value>, String> {
    let t = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let v: Value = serde_json::from_str(&t).map_err(|e| format!("{path}: {e}"))?;
    v.as_array().cloned().ok_or_else(|| "events file must be a list".into())
}

fn changes_of(ev: &Value) -> Result<Vec<Change>, String> {
    ev["changes"].as_array().ok_or("event without changes")?.iter().map(change_from_json).collect()
}


fn cmd_analyze(args: &[String]) -> Result<(), String> {
    let net = model::load(&args[0])?;
    let out = ladder(&net, args.iter().any(|a| a == "--check-undo"));
    let labeller = Analyzer::new(&net, "C0"); // only for ATT&CK labels of the steps
    let mut levels = Map::new();
    for (lv, res) in &out.levels {
        let mut m = Map::new();
        for (g, r) in res {
            m.insert(g.clone(), goal_json(r, &labeller));
        }
        levels.insert(lv.clone(), Value::Object(m));
    }
    let first: Map<String, Value> = out.first.iter().map(|(g, l)| (g.clone(), json!(l))).collect();
    let v = json!({"levels": levels, "first_level": first,
                   "scenarios": {"lies": out.lies, "prefix_lies": out.prefix_lies, "failures": out.failures, "failure_pairs": out.failure_pairs},
                   "seconds": out.seconds});
    println!("Network: {}", net.name);
    println!("Scenarios tried: {} own-link lies, {} prefix lies, {} link failures, {} pairs of link failures ({:.3} s)", out.lies,
             out.prefix_lies, out.failures, out.failure_pairs, out.seconds);
    for (g, l) in &out.first {
        let lv = l.clone().unwrap_or_else(|| "none".into());
        let r = l.as_ref().and_then(|l| out.levels[l].iter().find(|(x, _)| x == g).and_then(|(_, r)| r.clone()));
        match r {
            Some(r) => println!("  {g}: first reached at {lv}; cost in [{:.3}, {:.3}], plain sum {:.3}",
                                model::to_cost(r.lb), model::to_cost(r.ub), model::to_cost(r.tree)),
            None => println!("  {g}: not reachable"),
        }
    }
    let mut v = v;
    if let Some(k) = arg(args, "--top") {
        // the k cheapest single-stage plans per goal at C2 (no lie), ranked by the plain sum
        let k: usize = k.parse().map_err(|_| format!("--top: not a number: {k}"))?;
        let a = Analyzer::new(&net, "C2");
        let mut tops = Map::new();
        for g in &net.goals {
            let plans = a.top_plans(g, k);
            println!("  {g}: {} cheapest plans at C2 (ranked by plain sum; pay-once cost in brackets)", plans.len());
            for (i, p) in plans.iter().enumerate() {
                let names: Vec<&str> = p.steps.iter().map(|(l, _)| l.as_str()).collect();
                println!("    {}. {:.3} [{:.3}]: {}", i + 1, model::to_cost(p.tree), model::to_cost(p.pay_once), names.join("; "));
            }
            tops.insert(g.clone(), json!(plans.iter().map(|p| json!({"tree": model::cost_part(p.tree), "pay_once": model::cost_part(p.pay_once),
                "steps": p.steps.iter().map(|(l, w)| json!([l, model::cost_part(*w),
                    a.technique(l).map_or(Value::Null, |(id, name)| json!(format!("{id} {name}")))])).collect::<Vec<_>>()})).collect::<Vec<_>>()));
        }
        v["top_plans_C2"] = Value::Object(tops);
    }
    if let Some(p) = arg(args, "--json") {
        std::fs::write(&p, serde_json::to_string_pretty(&v).unwrap()).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn cmd_predict(args: &[String]) -> Result<(), String> {
    let net = model::load(&args[0])?;
    let specs = args_all(args, "--change");
    let v = ospfag::predict::predict(&net, &specs)?;
    let out = arg(args, "--out").ok_or("--out is required")?;
    std::fs::write(&out, serde_json::to_string_pretty(&v).unwrap()).map_err(|e| e.to_string())?;
    println!("wrote {out}: {} reach checks, {} sessions", v["reach"].as_array().map_or(0, |a| a.len()),
             v["sessions"].as_array().map_or(0, |a| a.len()));
    Ok(())
}

fn cmd_trace(args: &[String]) -> Result<(), String> {
    let net = model::load(&args[0])?;
    let level = arg(args, "--level").unwrap_or_else(|| "C2".into());
    let events = read_events(&arg(args, "--events").ok_or("--events is required")?)?;
    let (out, spf_checks) = ospfag::trace::replay(&net, &level, &events)?;
    let p = arg(args, "--out").ok_or("--out is required")?;
    std::fs::write(&p, serde_json::to_string(&out).unwrap()).map_err(|e| e.to_string())?;
    if spf_checks > 0 {
        eprintln!("incremental SPF checked against full SPF {spf_checks} times: all equal");
    }
    Ok(())
}

fn cmd_minlie(args: &[String]) -> Result<(), String> {
    if args.len() < 4 {
        return Err("usage: ospfag minlie NET R SRC DST [--protect A B]... [--protect-all] [--exclusive]".into());
    }
    let net = model::load(&args[0])?;
    // a subnet name stands for its router
    let router = |x: &str| net.subnets.get(x).map_or(x.to_string(), |s| s.router.clone());
    let (r, s, t) = (router(&args[1]), router(&args[2]), router(&args[3]));
    let mut protected: Vec<(String, String)> = Vec::new();
    let mut i = 4;
    while i < args.len() {
        if args[i] == "--protect" && i + 2 < args.len() {
            protected.push((router(&args[i + 1]), router(&args[i + 2])));
            i += 3;
        } else {
            i += 1;
        }
    }
    if args.iter().any(|x| x == "--protect-all") {
        let rs: std::collections::BTreeSet<String> = net.subnets.values().map(|x| x.router.clone()).collect();
        for a in &rs {
            for b in &rs {
                if a != b && (a, b) != (&s, &t) {
                    protected.push((a.clone(), b.clone()));
                }
            }
        }
    }
    let ex = args.iter().any(|x| x == "--exclusive");
    match ospfag::minlie::min_lie(&net, &r, &s, &t, &protected, ex)? {
        ospfag::minlie::MinLie::Already => println!("{s} -> {t} already passes {r}"),
        ospfag::minlie::MinLie::Impossible { exhaustive } => println!("no change of {r}'s own costs puts {s} -> {t} on {r} with {} protected flows kept{}",
            protected.len(), if exhaustive { "" } else { " (sets of at most three links tried)" }),
        ospfag::minlie::MinLie::Change { count, options, exhaustive } => {
            println!("fewest changed links: {count}{} ({} protected flows kept)", if exhaustive { "" } else { " (sets of at most three links tried)" }, protected.len());
            for o in options {
                let l: Vec<String> = o.links.iter().map(|(v, _, old, new)| format!("cost {r}->{v} {old} -> {new}")).collect();
                match o.interval {
                    Some((lo, hi)) => println!("  {} (any new cost from {lo} to {hi})", l.join(", ")),
                    None => println!("  {}", l.join(", ")),
                }
            }
        }
    }
    Ok(())
}

fn cmd_whatif(args: &[String]) -> Result<(), String> {
    let net = model::load(&args[0])?;
    let level = arg(args, "--level").unwrap_or_else(|| "C2".into());
    let specs = args_all(args, "--config");
    if specs.is_empty() {
        return Err("give at least one --config SPEC".into());
    }
    let all = args.iter().any(|x| x == "--all-routers");
    let t = Instant::now();
    let mut a = if all { Analyzer::new_all(&net, &level) } else { Analyzer::new(&net, &level) };
    println!("Network: {} (level {level}{}, built in {:.3} s)", net.name, if all { ", every router prepared" } else { "" },
             t.elapsed().as_secs_f64());
    let base = a.goal_results();
    let show = |r: &Option<GoalRes>| match r {
        Some(r) => format!("[{:.3}, {:.3}]", model::to_cost(r.lb), model::to_cost(r.ub)),
        None => "unreachable".into(),
    };
    for spec in &specs {
        let c = model::parse_config(spec)?;
        let t0 = Instant::now();
        let w = a.whatif_config(&c, true, true)?;
        let whatif_s = t0.elapsed().as_secs_f64();
        let mut n2 = a.net.clone();
        n2.apply_config(&c)?;
        let t1 = Instant::now();
        let b = Analyzer::new(&n2, &level);
        let full_s = t1.elapsed().as_secs_f64();
        let v = w.values.unwrap();
        let exact = if all {
            // the prepared build also holds network facts of routers without a weakness
            (0..2).all(|s| attacker_values(&v[s]) == attacker_values(&b.canon_values(s)))
                && w.goals.iter().map(|(g, r)| (g.clone(), r.as_ref().map(|r| (r.lb, r.ub)))).eq(
                    b.goal_results().iter().map(|(g, r)| (g.clone(), r.as_ref().map(|r| (r.lb, r.ub)))))
        } else {
            v == [b.canon_values(0), b.canon_values(1)]
        };
        println!("{spec}: what-if {:.4} s, rebuild {:.4} s, equal to the rebuild: {exact}", whatif_s, full_s);
        for ((g, before), (_, after)) in base.iter().zip(w.goals.iter()) {
            if before.as_ref().map(|r| (r.lb, r.ub)) != after.as_ref().map(|r| (r.lb, r.ub)) {
                println!("  {g}: {} -> {}", show(before), show(after));
            }
        }
        if !exact {
            return Err(format!("{spec}: the what-if differs from a rebuild"));
        }
    }
    Ok(())
}

fn cmd_bench(args: &[String]) -> Result<(), String> {
    let net = model::load(&args[0])?;
    let events = read_events(&arg(args, "--events").ok_or("--events is required")?)?;
    let full: usize = arg(args, "--full").and_then(|x| x.parse().ok()).unwrap_or(0);
    let t = Instant::now();
    let mut a = Analyzer::new(&net, "C2");
    let build_s = t.elapsed().as_secs_f64();
    let mut left = [full, full];
    let mut rows = Vec::new();
    for ev in &events {
        let ch = changes_of(ev)?;
        let kind = ev["op"].as_str().unwrap_or("");
        let k = if kind == "fail" { 0 } else { 1 };
        let check = left[k] > 0;
        let t0 = Instant::now();
        let w = if kind == "fail" {
            Some(a.whatif_links(&ch, check, false))
        } else {
            let r = a.router_index(ev["router"].as_str().ok_or("lie without router")?);
            a.whatif_lie(r, ev["name"].as_str().unwrap_or(""), &ch, check, false)
        };
        let whatif_s = t0.elapsed().as_secs_f64();
        let Some(w) = w else { continue };
        let mut row = stats_json(&w.stats);
        row["kind"] = json!(kind);
        row["event"] = ev["name"].clone();
        row["whatif_s"] = json!(whatif_s);
        row["groups_total"] = json!(a.group_count());
        row["rules"] = json!(a.rule_count());
        if check {
            left[k] -= 1;
            let t1 = Instant::now();
            let want = if kind == "fail" {
                let mut n2 = a.net.clone();
                for c in &ch {
                    n2.apply(c);
                }
                let b = Analyzer::new(&n2, "C2");
                [b.canon_values(0), b.canon_values(1)]
            } else {
                let r = a.router_index(ev["router"].as_str().unwrap());
                staged_full_values(&a, r, ev["name"].as_str().unwrap_or(""), &ch).unwrap()
            };
            row["full_s"] = json!(t1.elapsed().as_secs_f64());
            row["exact"] = json!(w.values.as_ref().unwrap() == &want);
        }
        rows.push(row);
    }
    let v = json!({"build_s": build_s, "routers": a.routers.len(), "rules": a.rule_count(),
                   "groups": a.group_count(), "flows": a.flow_count(), "profile_s": a.prof, "events": rows});
    let p = arg(args, "--out").ok_or("--out is required")?;
    std::fs::write(&p, serde_json::to_string(&v).unwrap()).map_err(|e| e.to_string())?;
    Ok(())
}

fn cmd_validate(args: &[String]) -> Result<(), String> {
    let mut bad = 0;
    for p in args.iter().filter(|a| !a.starts_with("--")) {
        match model::load(p) {
            Ok(n) => println!("ok   {p}: {} routers, {} links, {} subnets, {} hosts, {} goals",
                              n.routers.len(), n.links.len(), n.subnets.len(), n.hosts.len(), n.goals.len()),
            Err(e) => {
                bad += 1;
                println!("FAIL {p}: {e}");
            }
        }
    }
    if bad > 0 { Err(format!("{bad} file(s) failed the checks")) } else { Ok(()) }
}

fn cmd_generate(args: &[String]) -> Result<(), String> {
    let num = |k: &str, d: f64| arg(args, k).map(|x| x.parse::<f64>().map_err(|_| format!("bad {k}"))).unwrap_or(Ok(d));
    let o = ospfag::generate::Opts {
        seed: num("--seed", 0.0)? as u64,
        n_access: num("--access", 8.0)? as usize,
        hosts_per_subnet: num("--hosts", 3.0)? as usize,
        n_dc: num("--dc", 2.0)? as usize,
        acl_mode: arg(args, "--acl-mode").unwrap_or_else(|| "policy".into()),
        weak_frac: num("--weak-frac", 0.3)?,
        vuln_frac: num("--vuln-frac", 0.4)?,
        n_sessions: num("--sessions", 4.0)? as usize,
        asym_frac: num("--asym-frac", 0.15)?,
        cleartext_frac: num("--cleartext-frac", 1.0)?,
        lie_p: num("--lie-p", 0.95)?,
        reroute_p: num("--reroute-p", 0.99)?,
        sniff_p: num("--sniff-p", 0.7)?,
        login_p: num("--login-p", 0.95)?,
        stateful: arg(args, "--stateful").unwrap_or_else(|| "none".into()),
        areas: args.iter().any(|x| x == "--areas"),
    };
    let d = ospfag::generate::enterprise(&o)?;
    let out = arg(args, "-o").or_else(|| arg(args, "--out")).ok_or("-o OUT is required")?;
    std::fs::write(&out, serde_json::to_string_pretty(&d).unwrap() + "\n").map_err(|e| e.to_string())?;
    println!("wrote {out}: {} routers, {} links, {} subnets, {} hosts", d["routers"].as_array().unwrap().len(),
             d["links"].as_array().unwrap().len(), d["subnets"].as_array().unwrap().len(), d["hosts"].as_array().unwrap().len());
    Ok(())
}

/// RQ4: routing-aware router criticality. For each router alone, the goals its takeover makes
/// reachable or cheaper, without lies (C1), with own-link lies (C3) and with every lie (C4).
fn cmd_routers(args: &[String]) -> Result<(), String> {
    let net = model::load(&args[0])?;
    let rows = ospfag::engine::router_criticality(&net);
    println!("Router   goals made reachable / cheaper:  no lies (C1)   own-link lies (C3)   all lies (C4)");
    for r in rows {
        println!("{:8} {:>34} / {:<6} {:>10} / {:<8} {:>6} / {}", r.router, r.c1_new, r.c1_cheaper, r.c3_new, r.c3_cheaper,
                 r.c4_new, r.c4_cheaper);
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || (args.len() < 2 && args[0] != "generate") {
        eprintln!("usage: ospfag analyze|predict|generate|validate|routers|trace|bench ...");
        std::process::exit(2);
    }
    let rest = &args[1..];
    let r = match args[0].as_str() {
        "analyze" => cmd_analyze(rest),
        "predict" => cmd_predict(rest),
        "generate" => cmd_generate(rest),
        "validate" => cmd_validate(rest),
        "routers" => cmd_routers(rest),
        "trace" => cmd_trace(rest),
        "bench" => cmd_bench(rest),
        "whatif" => cmd_whatif(rest),
        "minlie" => cmd_minlie(rest),
        c => Err(format!("unknown command {c}")),
    };
    if let Err(e) = r {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
