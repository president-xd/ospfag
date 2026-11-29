//! What a build with every router prepared costs, and what it buys: giving a router a weakness or
//! taking it away in place (`ConfigChange::Takeover`) instead of a rebuild. Per generated company
//! network: rules and build time of a normal and of a prepared build, then for every router a
//! what-if that adds a weakness (to a router without one) or removes it (from a router with one),
//! timed and checked against a fresh normal build of the changed network (attacker values and goal
//! results). Timing experiment: run on an otherwise idle machine.

use crate::util::{list, median, num, results, write_csv, write_meta, Row};
use ospfag::engine::{attacker_values, Analyzer};
use ospfag::generate::{enterprise, Opts};
use ospfag::model::{from_value, ConfigChange, Vuln};
use serde_json::json;
use std::time::Instant;

pub fn run(args: &[String]) -> Result<(), String> {
    let sizes: Vec<usize> = list(args, "--sizes", vec![8, 16, 32, 64])?;
    let seeds: u64 = num(args, "--seeds", 3)?;
    let out = results().join("prepared");
    write_meta(&out, json!({"sizes": sizes, "seeds": seeds, "acl_mode": "planted", "level": "C2"}))?;
    let (mut rows, mut nets) = (Vec::new(), Vec::new());
    let mut bad = 0;
    for &size in &sizes {
        for seed in 0..seeds {
            let o = Opts { seed, n_access: size, acl_mode: "planted".into(), ..Default::default() };
            let net = from_value(&enterprise(&o)?)?;
            let t = Instant::now();
            let normal = Analyzer::new(&net, "C2");
            let build_normal = t.elapsed().as_secs_f64();
            let t = Instant::now();
            let mut a = Analyzer::new_all(&net, "C2");
            let build_all = t.elapsed().as_secs_f64();
            let mut nr = Row::new();
            nr.set("size", size).set("seed", seed).set("routers", net.routers.len()).set("rules_normal", normal.rule_count())
                .set("rules_prepared", a.rule_count()).set("build_normal_s", build_normal).set("build_prepared_s", build_all);
            nets.push(nr);
            drop(normal);
            for r in net.routers.keys() {
                let had = net.routers[r].weakness.is_some();
                let c = if had {
                    ConfigChange::Takeover { router: r.clone(), weakness: None }
                } else {
                    ConfigChange::Takeover { router: r.clone(), weakness: Some(Vuln { id: format!("added-{r}"), p: 0.5 }) }
                };
                let t = Instant::now();
                let w = a.whatif_config(&c, true, false)?;
                let whatif_s = t.elapsed().as_secs_f64();
                let mut n2 = a.net.clone();
                n2.apply_config(&c)?;
                let t = Instant::now();
                let b = Analyzer::new(&n2, "C2");
                let rebuild_s = t.elapsed().as_secs_f64();
                let v = w.values.unwrap();
                let exact = (0..2).all(|s| attacker_values(&v[s]) == attacker_values(&b.canon_values(s)))
                    && w.goals.iter().map(|(_, r)| r.as_ref().map(|r| (r.lb, r.ub))).eq(b.goal_results().iter().map(|(_, r)| r.as_ref().map(|r| (r.lb, r.ub))));
                bad += (!exact) as usize;
                let mut row = Row::new();
                row.set("size", size).set("seed", seed).set("router", r).set("change", if had { "remove" } else { "add" })
                    .set("whatif_s", whatif_s).set("rebuild_s", rebuild_s).set("exact", exact);
                rows.push(row);
            }
            println!("size {size} seed {seed}: {} routers, build {:.3} s normal, {:.3} s prepared", net.routers.len(), build_normal, build_all);
        }
    }
    write_csv(&out.join("networks.csv"), &nets)?;
    write_csv(&out.join("changes.csv"), &rows)?;
    let mut md = vec![
        "Every router prepared as a possible take-over: build size and time against a normal build, and a router weakness \
         added or removed in place against a fresh normal build (medians per size; every what-if checked).\n".to_string(),
        "| Access routers | Routers | Rules normal / prepared | Build normal / prepared (s) | Weakness what-if (ms) | Rebuild (ms) | Speed-up | Exact |".into(),
        "|---|---|---|---|---|---|---|---|".into(),
    ];
    for &size in &sizes {
        let ns: Vec<&Row> = nets.iter().filter(|r| r.i("size") == size as i64).collect();
        let cs: Vec<&Row> = rows.iter().filter(|r| r.i("size") == size as i64).collect();
        let m = |v: Vec<f64>| median(v);
        let w = m(cs.iter().map(|r| r.f("whatif_s")).collect());
        let rb = m(cs.iter().map(|r| r.f("rebuild_s")).collect());
        let sp = m(cs.iter().map(|r| r.f("rebuild_s") / r.f("whatif_s").max(1e-9)).collect());
        md.push(format!("| {size} | {} | {:.0} / {:.0} | {:.3} / {:.3} | {:.2} | {:.1} | {:.0}x | {}/{} |", ns[0].get("routers"),
                        m(ns.iter().map(|r| r.f("rules_normal")).collect()), m(ns.iter().map(|r| r.f("rules_prepared")).collect()),
                        m(ns.iter().map(|r| r.f("build_normal_s")).collect()), m(ns.iter().map(|r| r.f("build_prepared_s")).collect()),
                        w * 1000.0, rb * 1000.0, sp, cs.iter().filter(|r| r.get("exact") == "true").count(), cs.len()));
    }
    let md = md.join("\n") + "\n";
    std::fs::write(out.join("summary.md"), &md).map_err(|e| e.to_string())?;
    println!("{md}");
    if bad > 0 { Err(format!("{bad} what-ifs differ from a rebuild")) } else { Ok(()) }
}
