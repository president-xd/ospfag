//! Real topologies and real vulnerability data: the networks in inputs/real/ built by
//! `ospfag-ingest` from Rocketfuel maps (inferred OSPF weights, via REPETITA) and Topology Zoo maps
//! (great-circle distance costs), with vulnerabilities from NVD, CISA KEV and EPSS.
//! For each network: the capability ladder (C0..C4, F1), and the what-if measurement of the
//! scaling experiment (timings, speed-up over BL1, exactness).

use crate::ladder::{cheaper, LEVELS};
use crate::scaling::measure;
use crate::util::{arg, median, num, read_csv, results, root, write_csv, write_meta, Row};
use ospfag::engine::ladder;
use ospfag::model::{from_value, to_cost};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Instant;

pub fn run(args: &[String]) -> Result<(), String> {
    let dir = arg(args, "--inputs").map(PathBuf::from).unwrap_or_else(|| root().join("inputs").join("real"));
    let n_events: usize = num(args, "--events", 20)?;
    let n_full: usize = num(args, "--full", 4)?;
    let only = arg(args, "--only").unwrap_or_default();
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "json") && p.to_string_lossy().contains(&only))
        .collect();
    files.sort();
    let out = arg(args, "--out").map_or_else(|| results().join("realmaps"), |o| results().join(o));
    if args.iter().any(|a| a == "--summary-only") {
        return summary(&out); // the summary again from the CSV files of an earlier run
    }
    write_meta(&out, json!({"inputs": dir.to_string_lossy(), "files": files.len(), "events": n_events, "full": n_full,
                            "only": only}))?;
    let (mut goals, mut nets, mut events) = (Vec::new(), Vec::new(), Vec::new());
    let t_all = Instant::now();
    for (i, f) in files.iter().enumerate() {
        let raw: Value = serde_json::from_str(&std::fs::read_to_string(f).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        let net = from_value(&raw)?;
        let src = &raw["source"];
        let file = f.file_stem().unwrap().to_string_lossy().to_string();
        let id = |r: &mut Row| {
            r.set("file", &file).set("dataset", src["dataset"].as_str().unwrap_or("")).set("map", src["network"].as_str().unwrap_or(""));
            r.set("placement", src["acl_mode"].as_str().unwrap_or("")).set("seed", src["seed"].as_i64().unwrap_or(0));
        };
        let t = Instant::now();
        let res = ladder(&net, false);
        let ladder_s = t.elapsed().as_secs_f64();
        let mut first: BTreeMap<String, usize> = BTreeMap::new();
        for (gi, g) in net.goals.iter().enumerate() {
            let lv = res.first[gi].1.clone().unwrap_or_else(|| "none".into());
            *first.entry(lv.clone()).or_default() += 1;
            let mut row = Row::new();
            id(&mut row);
            row.set("goal", g).set("first_level", lv);
            for l in LEVELS {
                let v = &res.levels[l][gi].1;
                let c = |x: Option<i64>| x.map_or(String::new(), |w| to_cost(w).to_string());
                row.set(&format!("{l}_lb"), c(v.as_ref().map(|v| v.lb)));
                row.set(&format!("{l}_ub"), c(v.as_ref().map(|v| v.ub)));
                row.set(&format!("{l}_tree"), c(v.as_ref().map(|v| v.tree)));
            }
            for l in ["C3", "C4", "F1"] {
                row.set(&format!("{l}_scenario"), res.levels[l][gi].1.as_ref().map_or(String::new(), |v| v.scenario.clone()));
            }
            goals.push(row);
        }
        let (mut ev, mut ir) = measure(&net, 7_000 + i as u64, n_events, n_full);
        for r in ev.iter_mut() {
            let mut x = Row::new();
            id(&mut x);
            x.0.extend(std::mem::take(&mut r.0));
            *r = x;
        }
        let mut nr = Row::new();
        id(&mut nr);
        nr.0.extend(std::mem::take(&mut ir.0));
        nr.set("goals", net.goals.len()).set("ladder_s", ladder_s).set("lies", res.lies).set("prefix_lies", res.prefix_lies);
        nr.set("failures", res.failures);
        for l in ["C0", "C1", "C2", "C3", "C4", "none"] {
            nr.set(&format!("first_{l}"), first.get(l).copied().unwrap_or(0));
        }
        println!("{file}: {} routers, ladder {ladder_s:.1}s, first levels {first:?}, {} events ({:.0}s)", net.routers.len(), ev.len(),
                 t_all.elapsed().as_secs_f64());
        events.extend(ev);
        nets.push(nr);
        // write as we go, so a long run can be inspected (and survives an interruption)
        write_csv(&out.join("goals.csv"), &goals)?;
        write_csv(&out.join("networks.csv"), &nets)?;
        write_csv(&out.join("events.csv"), &events)?;
    }
    summary(&out)?;
    let bad = events.iter().filter(|r| r.has("exact") && r.get("exact") != "true").count();
    if bad > 0 { Err(format!("{bad} events differ from full recomputation")) } else { Ok(()) }
}

/// summary.md in the output folder (results/realmaps, or the folder of --out), one row per map (all
/// filter placements and seeds together).
pub fn summary(dir: &std::path::Path) -> Result<(), String> {
    let (Some(nets), Some(goals), Some(events)) =
        (read_csv(&dir.join("networks.csv")), read_csv(&dir.join("goals.csv")), read_csv(&dir.join("events.csv")))
    else {
        return Ok(());
    };
    let mut maps: Vec<(String, String, i64)> = nets.iter().map(|n| (n.get("dataset").into(), n.get("map").into(), n.i("routers"))).collect();
    maps.sort_by(|a, b| (&a.0, a.2, &a.1).cmp(&(&b.0, b.2, &b.1)));
    maps.dedup();
    let intro = if nets.iter().all(|n| n.get("dataset") == "synthetic") {
        "Synthetic router graphs (`inputs/synthetic/INDEX.md`): Barabasi-Albert, Holme-Kim, grid mesh and Erdos-Renyi, about 50, 100 and \
         200 routers, two graph seeds each, link costs drawn from 1..20, with the enterprise parts of the real-map networks (filters \
         planted, seed 1). Vulnerability probabilities are EPSS scores of real CVEs matched to each service.\n"
    } else {
        "Each map is used with three filter placements (policy, planted, random) and two seeds (where the enterprise parts sit). \
         Vulnerability probabilities are EPSS scores of real CVEs matched to each service (see `crates/ingest/README.md`). \
         Rocketfuel costs are inferred OSPF weights; Topology Zoo costs are great-circle distances.\n"
    };
    let mut l = vec![
        intro.to_string(),
        "| Dataset | Map | Routers | Links | Networks | Goals | First reached at C0 / C1 / C2 / C3 / C4 / never | Cheaper with a lie (C3 < C2) | \
         Cheaper at C4 (C4 < C3) | Ladder (median s) | What-if fail / lie / prefix / config (median ms) | Speed-up fail / lie / prefix / config (median) | Exact |"
            .to_string(),
        "|---|---|---|---|---|---|---|---|---|---|---|---|---|".to_string(),
    ];
    for (ds, map, routers) in &maps {
        let ns: Vec<&Row> = nets.iter().filter(|n| n.get("map") == map).collect();
        let gs: Vec<&Row> = goals.iter().filter(|g| g.get("map") == map).collect();
        let es: Vec<&Row> = events.iter().filter(|e| e.get("map") == map).collect();
        let cnt = |lv: &str| gs.iter().filter(|g| g.get("first_level") == lv).count();
        let firsts = ["C0", "C1", "C2", "C3", "C4", "none"].map(cnt).map(|c| c.to_string()).join(" / ");
        let c3 = gs.iter().filter(|g| cheaper(g, "C2", "C3")).count();
        let c4 = gs.iter().filter(|g| cheaper(g, "C3", "C4")).count();
        let per = |f: &dyn Fn(&Row) -> f64, chk: bool, fmt: &dyn Fn(f64) -> String| {
            crate::scaling::KINDS
                .iter()
                .map(|k| {
                    let v: Vec<f64> = es.iter().filter(|e| e.get("kind") == *k && (!chk || e.has("exact"))).map(|e| f(e)).collect();
                    if v.is_empty() { "-".into() } else { fmt(median(v)) }
                })
                .collect::<Vec<_>>()
                .join(" / ")
        };
        let chk: Vec<&&Row> = es.iter().filter(|e| e.has("exact")).collect();
        let exact = chk.iter().filter(|e| e.get("exact") == "true").count();
        l.push(format!(
            "| {ds} | {map} | {routers} | {} | {} | {} | {firsts} | {c3} | {c4} | {:.2} | {} | {} | {exact} of {} |",
            ns[0].get("links"),
            ns.len(),
            gs.len(),
            median(ns.iter().map(|n| n.f("ladder_s")).collect()),
            per(&|e| e.f("whatif_s") * 1000.0, false, &|v| format!("{v:.2}")),
            per(&|e| e.f("full_s") / e.f("whatif_s"), true, &|v| format!("{v:.0}x")),
            chk.len()
        ));
    }
    let total = goals.len();
    let lie_first = goals.iter().filter(|g| matches!(g.get("first_level"), "C2" | "C3" | "C4")).count();
    let c4_gain: Vec<&Row> = goals.iter().filter(|g| g.get("first_level") == "C4" || cheaper(g, "C3", "C4")).collect();
    let prefix = c4_gain.iter().filter(|g| g.get("C4_scenario").contains("more-specific prefix")).count();
    l.push(format!(
        "\nOver all {} networks and {total} goals: {lie_first} goals are first reached only with local re-route or a lie (C2 to C4); \
         C4 adds something for {} goals ({prefix} of them through a prefix lie).",
        nets.len(),
        c4_gain.len()
    ));
    let chk: Vec<&Row> = events.iter().filter(|e| e.has("exact")).collect();
    let slower = chk.iter().filter(|e| e.f("full_s") < e.f("whatif_s")).count();
    l.push(format!(
        "Exactness: {} of {} checked what-ifs equal a full recomputation. Full recomputation was faster in {slower} of them.\n",
        chk.iter().filter(|e| e.get("exact") == "true").count(),
        chk.len()
    ));
    std::fs::write(dir.join("summary.md"), l.join("\n")).map_err(|e| e.to_string())?;
    println!("wrote {}", dir.join("summary.md").display());
    Ok(())
}
