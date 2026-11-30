//! Q10 and the batch fallback (docs/proofs/theory.md, Proposition 4.11): from which change size on is
//! a full rebuild faster than the incremental what-if, and what does the fallback cost there?
//! For each network size and seed, batches of k random link changes (k = 1, 2, 4, ... and all links):
//! each changed link gets a random new cost in 1..100 in one direction, or (one time in four) fails.
//! Per batch: the incremental what-if (fallback off), a fresh build of the changed network (BL1), the
//! share of traffic groups the update re-checks, and the what-if with the fallback at two thresholds.
//! Timed runs read every goal and undo; a second, untimed run of each checks every fact value
//! against the fresh build. Timing experiment: run on an otherwise idle machine.

use crate::util::{list, median, num, results, write_csv, write_meta, Row};
use ospfag::engine::Analyzer;
use ospfag::generate::{enterprise, Opts, Rng};
use ospfag::model::{from_value, Attr, Change, Network};
use serde_json::json;
use std::time::Instant;

pub const THETAS: [f64; 2] = [0.3, 0.6];

fn batch(rng: &mut Rng, net: &Network, k: usize) -> Vec<Change> {
    let idx: Vec<usize> = (0..net.links.len()).collect();
    rng.sample(&idx, k.min(idx.len()))
        .into_iter()
        .map(|i| {
            if rng.random() < 0.25 {
                (i, Attr::Up(false))
            } else {
                let c = rng.randint(1, 100);
                if rng.random() < 0.5 { (i, Attr::CostAb(c)) } else { (i, Attr::CostBa(c)) }
            }
        })
        .collect()
}

pub fn run(args: &[String]) -> Result<(), String> {
    let sizes: Vec<usize> = list(args, "--sizes", vec![16, 64, 256])?;
    let seeds: u64 = num(args, "--seeds", 10)?;
    let out = results().join("crossover");
    write_meta(&out, json!({"sizes": sizes, "seeds": seeds, "acl_mode": "planted", "level": "C2", "thetas": THETAS,
                            "batch": "k random links: new cost 1..100 in one direction, or (1 in 4) failed"}))?;
    let mut rows = Vec::new();
    let mut bad = 0usize;
    for &size in &sizes {
        for seed in 0..seeds {
            let o = Opts { seed, n_access: size, acl_mode: "planted".into(), ..Default::default() };
            let net = from_value(&enterprise(&o)?)?;
            let mut a = Analyzer::new(&net, "C2");
            let mut rng = Rng::new(7_000 + 100 * size as u64 + seed);
            let nl = net.links.len();
            let mut ks: Vec<usize> = std::iter::successors(Some(1usize), |k| Some(k * 2)).take_while(|&k| k < nl).collect();
            ks.push(nl);
            for &k in &ks {
                let ch = batch(&mut rng, &net, k);
                let mut n2 = net.clone();
                for c in &ch {
                    n2.apply(c);
                }
                let t = Instant::now();
                let w = a.whatif_links(&ch, false, false);
                let inc_s = t.elapsed().as_secs_f64();
                let t = Instant::now();
                let b = Analyzer::new(&n2, "C2");
                let full_s = t.elapsed().as_secs_f64();
                let want = [b.canon_values(0), b.canon_values(1)];
                drop(b);
                let exact = a.whatif_links(&ch, true, true).values.unwrap() == want;
                let mut row = Row::new();
                row.set("size", size).set("seed", seed).set("routers", net.routers.len()).set("links", nl).set("k", k)
                    .set("groups_total", a.group_count()).set("groups_rewalked", w.stats.groups_rewalked)
                    .set("share", w.stats.groups_rewalked as f64 / a.group_count().max(1) as f64)
                    .set("incremental_s", inc_s).set("full_s", full_s).set("exact", exact);
                bad += (!exact) as usize;
                for th in THETAS {
                    a.set_fallback(Some(th));
                    let t = Instant::now();
                    let wf = a.whatif_links(&ch, false, false);
                    let fb_s = t.elapsed().as_secs_f64();
                    let ok = a.whatif_links(&ch, true, true).values.unwrap() == want;
                    a.set_fallback(None);
                    bad += (!ok) as usize;
                    row.set(&format!("fallback_{th}_s"), fb_s).set(&format!("fallback_{th}_taken"), wf.stats.fallback)
                        .set(&format!("fallback_{th}_exact"), ok);
                }
                rows.push(row);
            }
            println!("size {size} seed {seed}: {} routers, {nl} links, batches {:?}", net.routers.len(), ks);
        }
    }
    write_csv(&out.join("batches.csv"), &rows)?;
    let md = summary(&rows);
    std::fs::write(out.join("summary.md"), &md).map_err(|e| e.to_string())?;
    println!("{md}");
    if bad > 0 { Err(format!("{bad} what-ifs differ from a fresh build")) } else { Ok(()) }
}

pub fn summary(rows: &[Row]) -> String {
    let mut l = vec![
        format!("Batches of k random link changes as one what-if (fallback off), against a fresh build of the changed network, and the \
                 what-if with the batch fallback at thresholds {} (Proposition 4.11). Medians over the seeds; every what-if checked \
                 against the fresh build.\n", THETAS.map(|t| t.to_string()).join(" and ")),
        "| Routers | k (links changed) | Groups re-checked | Incremental (ms) | Fresh build (ms) | Incremental / build | Fallback 0.3 (ms, taken) | Fallback 0.6 (ms, taken) | Exact |".into(),
        "|---|---|---|---|---|---|---|---|---|".into(),
    ];
    let mut keys: Vec<(i64, i64, i64)> = rows.iter().map(|r| (r.i("routers"), r.i("k"), r.i("links"))).collect();
    keys.sort();
    keys.dedup();
    let mut first: std::collections::BTreeMap<i64, Option<(i64, f64)>> = std::collections::BTreeMap::new();
    for (routers, k, links) in keys {
        let s: Vec<&Row> = rows.iter().filter(|r| r.i("routers") == routers && r.i("k") == k).collect();
        let m = |f: &dyn Fn(&Row) -> f64| median(s.iter().map(|r| f(r)).collect());
        let (inc, full) = (m(&|r| r.f("incremental_s")), m(&|r| r.f("full_s")));
        let ex = s.iter().filter(|r| r.get("exact") == "true" && THETAS.iter().all(|t| r.get(&format!("fallback_{t}_exact")) == "true")).count();
        let fb = |t: f64| {
            format!("{:.2}, {}/{}", m(&|r| r.f(&format!("fallback_{t}_s"))) * 1000.0,
                    s.iter().filter(|r| r.get(&format!("fallback_{t}_taken")) == "true").count(), s.len())
        };
        l.push(format!("| {routers} | {k}{} | {:.1}% | {:.2} | {:.2} | {:.2} | {} | {} | {ex}/{} |", if k == links { " (all)" } else { "" },
                       100.0 * m(&|r| r.f("share")), inc * 1000.0, full * 1000.0, inc / full.max(1e-12), fb(THETAS[0]), fb(THETAS[1]), s.len()));
        let e = first.entry(routers).or_insert(None);
        if e.is_none() && inc >= full {
            *e = Some((k, 100.0 * m(&|r| r.f("share"))));
        }
    }
    l.push(String::new());
    let cross: Vec<String> = first
        .iter()
        .map(|(r, c)| match c {
            Some((k, sh)) => format!("{r} routers: from k = {k} changed links ({sh:.0}% of groups re-checked)"),
            None => format!("{r} routers: none, the incremental what-if was faster up to changing every link"),
        })
        .collect();
    l.push(format!("Crossover (first batch size whose median incremental time is at least the fresh build time): {}.", cross.join("; ")));
    l.join("\n") + "\n"
}
