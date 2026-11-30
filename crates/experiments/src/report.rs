//! Write results/RESULTS.md from the raw CSV files and the summaries the other tools write
//! (no hand-typed numbers).

use crate::ladder::cheaper;
use crate::util::{fmt_ci, median, read_csv, results, sorted, Row};
use std::collections::BTreeMap;
use std::path::Path;

fn pct(a: usize, b: usize) -> String {
    if b == 0 { "n/a".into() } else { format!("{:.0}%", 100.0 * a as f64 / b as f64) }
}

fn meta_line(dir: &Path) -> String {
    let Ok(t) = std::fs::read_to_string(dir.join("meta.json")) else { return String::new() };
    let v: serde_json::Value = serde_json::from_str(&t).unwrap_or_default();
    let m = &v["machine"];
    format!(
        "Run on {} ({} {}, {}, {} threads, {}, {} build, one thread used); parameters `{}`.\n",
        m["date_utc"].as_str().or(m["date"].as_str()).unwrap_or("?"),
        m["os"].as_str().or(m["platform"].as_str()).unwrap_or("?"),
        m["arch"].as_str().unwrap_or(""),
        m["processor"].as_str().unwrap_or("?"),
        m["threads"].as_u64().or(m["cpu_count"].as_u64()).unwrap_or(0),
        m["rustc"].as_str().unwrap_or("Python"),
        m["build"].as_str().unwrap_or("?"),
        v["params"]
    )
}

fn scaling(l: &mut Vec<String>) {
    let dir = results().join("scaling");
    let (Some(rows), Some(inst)) = (read_csv(&dir.join("events.csv")), read_csv(&dir.join("instances.csv"))) else {
        l.push("_Scaling experiment not run yet._\n".into());
        return;
    };
    l.push(meta_line(&dir));
    l.push("BL1 time = building a fresh analyzer on the changed network (routing, reach, ground rules and the full solve; \
            for a prefix lie, with the lie active). Exactness compares every fact value of the what-if, under both cost rules, \
            with a batch recomputation (fresh build for failures and configuration changes; staged Knuth batch for lies; plus the retreat stage for \
            prefix lies).\n".into());
    l.push("| Access routers | Routers | Rules | Groups | Events | Checked | Exact | Full build (median s) | What-if fail / lie / prefix / config (median ms) | \
            Speed-up fail / lie / prefix / config (median) | Groups re-checked (median share) |".into());
    l.push("|---|---|---|---|---|---|---|---|---|---|---|".into());
    let mut sizes: Vec<i64> = inst.iter().map(|i| i.i("size")).collect();
    sizes.dedup();
    for s in &sizes {
        let sub: Vec<&Row> = rows.iter().filter(|r| r.i("size") == *s).collect();
        let ins: Vec<&Row> = inst.iter().filter(|i| i.i("size") == *s).collect();
        let chk: Vec<&&Row> = sub.iter().filter(|r| r.has("exact")).collect();
        let ex = chk.iter().filter(|r| r.get("exact") == "true").count();
        let med_i = |k: &str| median(ins.iter().map(|i| i.f(k)).collect());
        let per = |f: &dyn Fn(&Row) -> f64, only_chk: bool, fmt: &dyn Fn(f64) -> String| {
            crate::scaling::KINDS
                .iter()
                .map(|k| {
                    let v: Vec<f64> = sub.iter().filter(|r| r.get("kind") == *k && (!only_chk || r.has("exact"))).map(|r| f(r)).collect();
                    if v.is_empty() { "-".to_string() } else { fmt(median(v)) }
                })
                .collect::<Vec<_>>()
                .join(" / ")
        };
        let wif = per(&|r| r.f("whatif_s") * 1000.0, false, &|v| format!("{v:.2}"));
        let sp = per(&|r| r.f("full_s") / r.f("whatif_s"), true, &|v| format!("{v:.0}x"));
        let share = median(sub.iter().map(|r| r.f("groups_rewalked") / r.f("groups_total").max(1.0)).collect());
        l.push(format!(
            "| {s} | {:.0} | {:.0} | {:.0} | {} | {} | {ex} of {} | {:.3} | {wif} | {sp} | {:.0}% |",
            med_i("routers"), med_i("rules"), med_i("groups"), sub.len(), chk.len(), chk.len(), med_i("build_s"), share * 100.0
        ));
    }
    // one value per network (its median over its events), then mean, 95% CI and standard deviation over the networks
    l.push("\nAcross the networks of a size (one value per network: its median over its events; mean ± half-width of the 95% \
            confidence interval of the mean, standard deviation in brackets):\n".into());
    l.push("| Access routers | Networks | What-if, all events (ms) | Speed-up over a fresh build, checked events | Groups re-checked (share) |".into());
    l.push("|---|---|---|---|---|".into());
    for s in &sizes {
        let seeds: Vec<i64> = {
            let mut v: Vec<i64> = inst.iter().filter(|i| i.i("size") == *s).map(|i| i.i("seed")).collect();
            v.sort();
            v.dedup();
            v
        };
        let per = |f: &dyn Fn(&Row) -> Option<f64>| -> Vec<f64> {
            seeds.iter().filter_map(|sd| {
                let v: Vec<f64> = rows.iter().filter(|r| r.i("size") == *s && r.i("seed") == *sd).filter_map(|r| f(r)).collect();
                if v.is_empty() { None } else { Some(median(v)) }
            }).collect()
        };
        let w = per(&|r| Some(r.f("whatif_s") * 1000.0));
        let sp = per(&|r| if r.has("full_s") { Some(r.f("full_s") / r.f("whatif_s")) } else { None });
        let sh = per(&|r| Some(r.f("groups_rewalked") / r.f("groups_total").max(1.0)));
        l.push(format!("| {s} | {} | {} | {} | {} |", seeds.len(), fmt_ci(&w, 3), fmt_ci(&sp, 1), fmt_ci(&sh, 4)));
    }
    if rows.iter().any(|r| r.has("goals_changed")) {
        l.push("\nHow the goals' cost brackets move (Q6), per event kind: events that change at least one goal (bracket, or \
                reachable or not), goals that become reachable or stop being reachable, and the largest change of UB among goals \
                reachable before and after (cost units of -ln p; median and maximum over the events that change something):\n".into());
        l.push("| Kind | Events | Change a goal | Goals made reachable | Goals made unreachable | Largest UB change (median / max) |".into());
        l.push("|---|---|---|---|---|---|".into());
        for k in crate::scaling::KINDS {
            let ev: Vec<&Row> = rows.iter().filter(|r| r.get("kind") == k).collect();
            let ch: Vec<&&Row> = ev.iter().filter(|r| r.i("goals_changed") > 0).collect();
            let ubs: Vec<f64> = ch.iter().map(|r| r.f("max_ub_change")).collect();
            let mx = ubs.iter().copied().fold(0.0, f64::max);
            l.push(format!("| {k} | {} | {} ({}) | {} | {} | {} |", ev.len(), ch.len(), pct(ch.len(), ev.len()),
                           ev.iter().map(|r| r.i("goals_new")).sum::<i64>(), ev.iter().map(|r| r.i("goals_lost")).sum::<i64>(),
                           if ubs.is_empty() { "-".into() } else { format!("{:.3} / {:.3}", median(ubs), mx) }));
        }
    }
    let chk: Vec<&Row> = rows.iter().filter(|r| r.has("full_s")).collect();
    let slower = chk.iter().filter(|r| r.f("full_s") < r.f("whatif_s")).count();
    l.push(format!("\nFull recomputation was faster than the incremental what-if in {slower} of {} checked events.", chk.len()));
    let mut worst: Vec<(f64, String)> =
        chk.iter().map(|r| (r.f("full_s") / r.f("whatif_s"), format!("{} {} ({} access)", r.get("kind"), r.get("event"), r.get("size")))).collect();
    worst.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap());
    if let Some(w) = worst.first() {
        l.push(format!("Smallest speed-up: {:.1}x, for {}.", w.0, w.1));
    }
    let pops: Vec<f64> = rows.iter().map(|r| r.f("sum_pops")).collect();
    l.push(format!(
        "Attack-graph solver work per event (sum rule): median {:.0} heap pops, maximum {:.0}.\n",
        median(pops.clone()),
        pops.iter().copied().fold(0.0, f64::max)
    ));
    if inst.iter().any(|i| i.has("prof_routing_s")) {
        let parts = ["routing", "index", "groups", "rules", "solver", "goals", "undo"];
        l.push("Where the what-if time goes (share of the profiled time of all events of an instance, median over the instances of a size; \
                 routing = the incremental SPF, groups = reach re-checks, rules = rule refresh, solver = both attack-graph solvers):\n".into());
        l.push(format!("| Access routers | {} |", parts.join(" | ")));
        l.push(format!("|---|{}", "---|".repeat(parts.len())));
        for s in &sizes {
            let ins: Vec<&Row> = inst.iter().filter(|i| i.i("size") == *s).collect();
            let cells: Vec<String> = parts
                .iter()
                .map(|p| {
                    let v: Vec<f64> = ins
                        .iter()
                        .map(|i| {
                            let tot: f64 = parts.iter().map(|q| i.f(&format!("prof_{q}_s"))).sum();
                            i.f(&format!("prof_{p}_s")) / tot.max(1e-12)
                        })
                        .collect();
                    format!("{:.0}%", median(v) * 100.0)
                })
                .collect();
            l.push(format!("| {s} | {} |", cells.join(" | ")));
        }
        l.push(String::new());
    }
}

fn ladder(l: &mut Vec<String>) {
    let dir = results().join("ladder");
    let Some(rows) = read_csv(&dir.join("goals.csv")) else {
        l.push("_Ladder experiment not run yet._\n".into());
        return;
    };
    l.push(meta_line(&dir));
    l.push("| Access routers | Filter placement | Vuln. density | Goals | C0 | C1 | C2 | C3 | C4 | Not reachable | Cheaper with an own-link lie (C3 < C2) | \
            Cheaper again at C4 (C4 < C3) | Failure-only (one failure, F1) | Failure-only (two failures, F2, not F1) |".into());
    l.push("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|".into());
    let mut keys: Vec<(i64, String, String)> = rows.iter().map(|r| (r.i("size"), r.get("mode").into(), r.get("vuln_frac").into())).collect();
    keys.sort();
    keys.dedup();
    for (s, m, v) in &keys {
        let sub: Vec<&Row> = rows.iter().filter(|r| r.i("size") == *s && r.get("mode") == m && r.get("vuln_frac") == v).collect();
        let mut c: BTreeMap<&str, usize> = BTreeMap::new();
        for r in &sub {
            *c.entry(r.get("first_level")).or_default() += 1;
        }
        let n = |k: &str| c.get(k).copied().unwrap_or(0);
        let l3 = sub.iter().filter(|r| cheaper(r, "C2", "C3")).count();
        let l4 = sub.iter().filter(|r| cheaper(r, "C3", "C4")).count();
        let f1 = sub.iter().filter(|r| r.get("first_level") == "none" && r.has("F1_ub")).count();
        let f2 = sub.iter().filter(|r| r.get("first_level") == "none" && !r.has("F1_ub") && r.has("F2_ub")).count();
        l.push(format!(
            "| {s} | {m} | {v} | {} | {} | {} | {} | {} | {} | {} | {l3} ({}) | {l4} ({}) | {f1} | {f2} |",
            sub.len(), n("C0"), n("C1"), n("C2"), n("C3"), n("C4"), n("none"), pct(l3, sub.len()), pct(l4, sub.len())
        ));
    }
    // per network: the share of its goals that only a routing lie reaches (first reached at C3 or C4)
    let mut nets: BTreeMap<(i64, String, String, i64), (usize, usize)> = BTreeMap::new();
    for r in &rows {
        let e = nets.entry((r.i("size"), r.get("mode").to_string(), r.get("vuln_frac").to_string(), r.i("seed"))).or_insert((0, 0));
        e.1 += 1;
        if matches!(r.get("first_level"), "C3" | "C4") {
            e.0 += 1;
        }
    }
    let mut sizes: Vec<i64> = nets.keys().map(|k| k.0).collect();
    sizes.dedup();
    let share = |f: &dyn Fn(&(i64, String, String, i64)) -> bool| -> Vec<f64> {
        nets.iter().filter(|(k, _)| f(k)).map(|(_, v)| 100.0 * v.0 as f64 / v.1.max(1) as f64).collect()
    };
    let mut parts: Vec<String> = sizes.iter().map(|s| format!("{s} access routers {}", fmt_ci(&share(&|k| k.0 == *s), 2))).collect();
    parts.push(format!("all {} networks {}", nets.len(), fmt_ci(&share(&|_| true), 2)));
    l.push(format!("\nPer network, the percentage of its goals that only a routing lie reaches (first reached at C3 or C4), mean ± \
                    half-width of the 95% confidence interval (standard deviation in brackets): {}.", parts.join("; ")));
    // what C4 adds, by kind of winning scenario
    let gain: Vec<&Row> = rows.iter().filter(|r| r.get("first_level") == "C4" || cheaper(r, "C3", "C4")).collect();
    let prefix = gain.iter().filter(|r| r.get("C4_scenario").contains("more-specific prefix")).count();
    let retreat = gain.iter().filter(|r| r.get("C4_scenario").ends_with("then stop lying")).count();
    l.push(format!(
        "\nGoals where C4 adds something (first reached at C4, or cheaper than at C3): {} of {}. \
         The winning scenario uses a prefix lie in {prefix} and ends by stopping the lie (retreat) in {retreat}.",
        gain.len(),
        rows.len()
    ));
    let reach: Vec<&Row> = rows.iter().filter(|r| r.has("C3_ub")).collect();
    let ratios = sorted(reach.iter().map(|r| (r.f("C3_tree") - r.f("C3_ub")).exp()).collect());
    let reach4: Vec<&Row> = rows.iter().filter(|r| r.has("C4_ub")).collect();
    let gaps = sorted(reach4.iter().map(|r| r.f("C4_ub") - r.f("C4_lb")).collect());
    if !ratios.is_empty() {
        l.push(format!(
            "Plain-sum error (C3): the pay-once probability of the best attack is a median {:.2}x and up to {:.2}x the plain-sum value \
             ({} reachable goals).",
            median(ratios.clone()),
            ratios.last().unwrap(),
            ratios.len()
        ));
    }
    if !gaps.is_empty() {
        l.push(format!(
            "Cost bracket (C4): exact to 0.001 for {} of {} goals (median width {:.4}, widest {:.3}).\n",
            gaps.iter().filter(|g| **g < 0.001).count(),
            gaps.len(),
            median(gaps.clone()),
            gaps.last().unwrap()
        ));
    }
}

fn criticality(l: &mut Vec<String>) {
    let dir = results().join("criticality");
    let Some(rows) = read_csv(&dir.join("correlation.csv")) else {
        l.push("_Criticality experiment not run yet._\n".into());
        return;
    };
    l.push(meta_line(&dir));
    l.push("Each router is made the only router that can be taken over; its score counts goals it makes reachable (x1000) \
            plus goals it makes cheaper, against the C0 baseline with no weak router. C1: takeover only. C3: plus own-link lies. \
            C4: plus prefix lies and stopping a lie.\n"
        .into());
    for (k, name) in [
        ("spearman_C3_C1", "own-link lies (C3) vs no lies (C1)"),
        ("spearman_C3_degree", "own-link lies (C3) vs degree"),
        ("spearman_C3_betweenness", "own-link lies (C3) vs betweenness"),
        ("spearman_C1_betweenness", "no lies (C1) vs betweenness"),
        ("spearman_C4_C1", "all lies (C4) vs no lies (C1)"),
        ("spearman_C4_C3", "all lies (C4) vs own-link lies (C3)"),
        ("spearman_C4_betweenness", "all lies (C4) vs betweenness"),
    ] {
        let all = rows.len();
        let v = sorted(rows.iter().filter(|r| r.has(k) && r.f(k).is_finite()).map(|r| r.f(k)).collect());
        if !v.is_empty() {
            l.push(format!(
                "- Rank correlation, {name}: median {:.2} (range {:.2} to {:.2}; mean ± 95% CI {}; defined in {} of {all} networks, \
                 undefined when every router has the same score).",
                median(v.clone()),
                v[0],
                v.last().unwrap(),
                fmt_ci(&v, 2),
                v.len()
            ));
        }
    }
    let total: i64 = rows.iter().map(|r| r.i("routers")).sum();
    let sum = |k: &str| rows.iter().map(|r| r.i(k)).sum::<i64>();
    l.push(format!(
        "- Routers whose own-link lies add something beyond plain takeover: {} of {total} router-network pairs; with every lie \
         (C4): {}.",
        sum("routers_where_C3_adds"),
        sum("routers_where_C4_adds")
    ));
    if let Some(routers) = read_csv(&dir.join("routers.csv")) {
        // share of routers that make as many goals reachable as the best router of their network
        for lv in ["C1", "C3", "C4"] {
            let k = format!("{lv}_new_goals");
            let mut best: BTreeMap<i64, i64> = BTreeMap::new();
            for r in &routers {
                let e = best.entry(r.i("seed")).or_insert(0);
                *e = (*e).max(r.i(&k));
            }
            let top = routers.iter().filter(|r| r.i(&k) == best[&r.i("seed")] && best[&r.i("seed")] > 0).count();
            l.push(format!(
                "- {lv}: {top} of {} routers make as many goals newly reachable as the most dangerous router of their network.",
                routers.len()
            ));
        }
    }
    let med = |k: &str| median(rows.iter().map(|r| r.f(k)).collect());
    l.push(format!(
        "- Distinct router scores per network (median): C1 {:.0}, C3 {:.0}, C4 {:.0} (out of a median {:.0} routers). Fewer \
         distinct scores means the ranking says less.\n",
        med("distinct_scores_C1"),
        med("distinct_scores_C3"),
        med("distinct_scores_C4"),
        med("routers")
    ));
}

fn rust(l: &mut Vec<String>) {
    let dir = results().join("rust");
    let (Some(rows), Some(inst)) = (read_csv(&dir.join("events.csv")), read_csv(&dir.join("instances.csv"))) else {
        l.push("_Rust benchmark not run._\n".into());
        return;
    };
    l.push("Historic run, kept as a record: the Python reference was retired after this comparison and its answers were saved \
            as golden files (`tests/golden/`), which the Rust tests replay.\n".into());
    l.push(meta_line(&dir));
    l.push("| Access routers | Routers | Rust what-if (median ms) | Python what-if (median ms) | Rust faster per what-if | \
            Rust build (median s) | Python build (median s) | Exact checks (Rust / Python) |".into());
    l.push("|---|---|---|---|---|---|---|---|".into());
    let mut sizes: Vec<i64> = inst.iter().map(|i| i.i("size")).collect();
    sizes.dedup();
    for s in sizes {
        let w = |imp: &str| rows.iter().filter(|r| r.i("size") == s && r.get("impl") == imp).map(|r| r.f("whatif_s")).collect::<Vec<_>>();
        let ins: Vec<&Row> = inst.iter().filter(|i| i.i("size") == s).collect();
        let ex = |imp: &str| {
            let c: Vec<&Row> = rows.iter().filter(|r| r.i("size") == s && r.get("impl") == imp && r.has("exact")).collect();
            if c.is_empty() { "-".into() } else { format!("{}/{}", c.iter().filter(|r| r.get("exact") == "True").count(), c.len()) }
        };
        let (rr, pr) = (w("rust"), w("python"));
        let rb = median(ins.iter().map(|i| i.f("rust_build_s")).collect());
        let pb: Vec<f64> = ins.iter().filter(|i| i.has("python_build_s")).map(|i| i.f("python_build_s")).collect();
        let routers = median(ins.iter().map(|i| i.f("routers")).collect());
        if pr.is_empty() {
            l.push(format!("| {s} | {routers:.0} | {:.2} | - | - | {rb:.3} | - | {} / - |", median(rr) * 1000.0, ex("rust")));
        } else {
            let (mr, mp) = (median(rr), median(pr));
            l.push(format!(
                "| {s} | {routers:.0} | {:.2} | {:.2} | {:.0}x | {rb:.3} | {:.3} | {} / {} |",
                mr * 1000.0, mp * 1000.0, mp / mr, median(pb), ex("rust"), ex("python")
            ));
        }
    }
    l.push(String::new());
}

fn include(l: &mut Vec<String>, path: &Path, missing: &str) {
    match std::fs::read_to_string(path) {
        Ok(t) => {
            // demote the included file's headings by two levels so they sit under this report's sections
            for line in t.trim().lines() {
                if line.starts_with('#') { l.push(format!("##{line}")) } else { l.push(line.to_string()) }
            }
            l.push(String::new());
        }
        Err(_) => l.push(format!("_{missing}_\n")),
    }
}

pub fn write() -> Result<(), String> {
    let r = results();
    let mut l = vec!["# Results\n".to_string(),
                     "Generated by `ospfag-exp report` from the raw files in `results/` (no hand-typed numbers). Figures: `results/figures/`.\n".to_string()];
    l.push("## RQ3: update work, speed-up and exactness (`ospfag-exp scaling`)\n".into());
    scaling(&mut l);
    l.push("## RQ1 and RQ5: capability ladder, lies, double counting (`ospfag-exp ladder`)\n".into());
    ladder(&mut l);
    l.push("## RQ4: router criticality against centrality (`ospfag-exp criticality`)\n".into());
    criticality(&mut l);
    l.push("## Long exactness check (`ospfag-exp stress`)\n".into());
    for (dir, what) in [("stress", ""), ("stress_areas", "Networks with several OSPF areas (`--areas`): "),
                        ("stress_all_routers", "Every router prepared, router weaknesses added and removed in place (`--all-routers`): "),
                        ("stress_areas_all_routers", "Both (`--areas --all-routers`): ")] {
        match std::fs::read_to_string(r.join(dir).join("summary.txt")) {
            Ok(t) => {
                l.push(meta_line(&r.join(dir)));
                l.push(format!("{what}{}\n", t.trim()));
            }
            Err(_) if dir == "stress" => l.push("_Stress check not run yet._\n".into()),
            Err(_) => {}
        }
    }
    for (dir, title) in [
        ("visibility", "How visible lie attacks are (`ospfag-exp visibility`)"),
        ("sensitivity", "Sensitivity to the hand-set parameters (`ospfag-exp sensitivity`)"),
        ("exact", "Exact pay-once optimum against the cost bracket (`ospfag-exp exact`)"),
        ("multilie", "Plans with two lies (`ospfag-exp multilie`)"),
        ("multilie_k3", "Plans with three lies (`ospfag-exp multilie --max-lies 3 --sizes 4`)"),
        ("stateful", "Stateful firewalls (`ospfag-exp stateful`)"),
        ("prepared", "Router weakness added or removed in place (`ospfag-exp prepared`)"),
        ("crossover", "Batches of changes: the crossover and the batch fallback (`ospfag-exp crossover`)"),
        ("scale", "Host scale and peak memory (`ospfag-exp scale`)"),
        ("minlie", "The minimum lie, N3 (`ospfag-exp minlie`)"),
    ] {
        l.push(format!("## {title}\n"));
        l.push(meta_line(&r.join(dir)));
        include(&mut l, &r.join(dir).join("summary.md"), "Not run yet.");
    }
    l.push("## Real topologies and real vulnerability data (`ospfag-exp realmaps`)\n".into());
    include(&mut l, &r.join("realmaps").join("summary.md"), "Real-topology experiment not run yet.");
    l.push("## Synthetic topologies (`ospfag-exp realmaps --inputs inputs/synthetic --out synthetic`)\n".into());
    l.push("Barabasi-Albert, Holme-Kim, grid-mesh and Erdos-Renyi router graphs with the enterprise parts of the real maps \
            (`inputs/synthetic/INDEX.md`); the same measurement as for the real maps.\n".into());
    l.push(meta_line(&r.join("synthetic")));
    include(&mut l, &r.join("synthetic").join("summary.md"), "Synthetic-topology run not made yet.");
    l.push("## Baselines\n".into());
    l.push("BL1 (full recomputation with our own code) is part of the scaling and real-map experiments above. BL3 (a strong \
            routing-blind attack graph) is level C1 and BL3' (a weak one) is level C0 of the ladder.\n"
        .into());
    l.push("### BL2: MulVAL (routing-blind attack graphs)\n".into());
    include(&mut l, &r.join("bl_mulval").join("summary.md"), "MulVAL comparison not run yet.");
    l.push("### BL6: Levner and Tsadikovich's AND/OR path algorithm (`ospfag-exp bl6`)\n".into());
    l.push(meta_line(&r.join("bl6")));
    include(&mut l, &r.join("bl6").join("summary.md"), "BL6 not run yet.");
    l.push("### BL4: NetworKit dynamic shortest paths (routing graph only)\n".into());
    include(&mut l, &r.join("bl_networkit").join("summary.md"), "NetworKit comparison not run yet.");
    l.push("### BL5: Batfish (configuration-level reachability)\n".into());
    include(&mut l, &r.join("bl_batfish").join("summary.md"), "Batfish comparison not run yet.");
    l.push("### BL7: incremental Datalog (Differential Dataflow)\n".into());
    include(&mut l, &r.join("bl_ddflow").join("summary.md"), "Differential Dataflow comparison not run yet.");
    for sub in [["max"].as_slice(), &["lies"], &["max", "lies"]] {
        let p = sub.iter().fold(r.join("bl_ddflow"), |p, x| p.join(x)).join("summary.md");
        if p.exists() {
            include(&mut l, &p, "");
        }
    }
    l.push("### BL8: DNA, differential network analysis (NSDI 2022) (`bl-batfish dna`)\n".into());
    include(&mut l, &r.join("bl8").join("summary.md"), "DNA comparison not run yet.");
    l.push("## RQ2: model against real FRR routers (`ospfag-lab`)\n".into());
    let mut tables: Vec<_> = std::fs::read_dir(r.join("lab")).map(|d| d.filter_map(|e| e.ok()).map(|e| e.path()).collect()).unwrap_or_default();
    tables.sort();
    let mut any = false;
    for t in tables {
        if t.join("table.md").exists() {
            any = true;
            l.push(format!("### {}\n", t.file_name().unwrap().to_string_lossy()));
            include(&mut l, &t.join("table.md"), "");
        }
    }
    if !any {
        l.push("_Lab not run yet._\n".into());
    } else {
        l.push("The `baseline__docker_internal` run is a deliberate diagnostic: Docker internal networks drop routed traffic in \
                Docker Desktop, so the lab uses plain bridge networks (see `lab/README.md`). Earlier runs made before the \
                stateful-router fix are kept in `results/lab/superseded_2026-11-29_old_stateful_rule/`.\n"
            .into());
        l.push("### What the lab found in the model\n".into());
        include(&mut l, &r.join("lab").join("model_bugs.md"), "No model findings recorded.");
    }
    l.push("## Part K: Rust version against the Python reference\n".into());
    rust(&mut l);
    let text = l.join("\n");
    std::fs::write(r.join("RESULTS.md"), &text).map_err(|e| e.to_string())?;
    println!("wrote {}", r.join("RESULTS.md").display());
    Ok(())
}
