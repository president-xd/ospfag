//! Q7 and the host scale of the plan (10^2 to 10^5 hosts): graph size, build time, what-if time and
//! peak memory as the number of hosts grows. Each configuration (access routers, hosts per subnet,
//! seed) runs in its own child process (`ospfag-exp scale-one`), so the peak working set is that
//! configuration's alone; a child that only makes its network gives the base line of the process.
//! Per configuration: build, then what-ifs of single link failures and of configuration changes
//! (timed, every goal read, undone), and a fresh build of the changed network for the first ones,
//! checked value by value. Timing experiment: run on an otherwise idle machine.

use crate::util::{fmt_ci, list, median, num, peak_memory_bytes, results, write_csv, write_meta, Row};
use ospfag::engine::Analyzer;
use ospfag::generate::{enterprise, Opts, Rng};
use ospfag::model::from_value;
use ospfag::testgen::random_config;
use serde_json::{json, Value};
use std::time::Instant;

pub fn run(args: &[String]) -> Result<(), String> {
    let sizes: Vec<usize> = list(args, "--sizes", vec![16, 64, 256])?;
    let hosts: Vec<usize> = list(args, "--hosts", vec![3, 30, 120, 390])?;
    let seeds: u64 = num(args, "--seeds", 10)?;
    let events: usize = num(args, "--events", 10)?;
    let full: usize = num(args, "--full", 2)?;
    let out = results().join("scale");
    write_meta(&out, json!({"sizes": sizes, "hosts_per_subnet": hosts, "seeds": seeds, "events_per_kind": events, "full": full,
                            "acl_mode": "planted", "level": "C2", "memory": "peak working set of a child process per configuration"}))?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut rows = Vec::new();
    let mut bad = 0usize;
    for &size in &sizes {
        for &h in &hosts {
            for seed in 0..seeds {
                let one = |extra: &[&str]| -> Result<Value, String> {
                    let mut c = std::process::Command::new(&exe);
                    c.args(["scale-one", "--size", &size.to_string(), "--hosts", &h.to_string(), "--seed", &seed.to_string(),
                            "--events", &events.to_string(), "--full", &full.to_string()]);
                    c.args(extra);
                    let o = c.output().map_err(|e| e.to_string())?;
                    if !o.status.success() {
                        return Err(format!("scale-one size {size} hosts {h} seed {seed}: {}", String::from_utf8_lossy(&o.stderr)));
                    }
                    let s = String::from_utf8_lossy(&o.stdout);
                    serde_json::from_str(s.lines().last().unwrap_or("")).map_err(|e| format!("scale-one output: {e}"))
                };
                let v = one(&[])?;
                let base = one(&["--load-only"])?;
                let mut row = Row::new();
                row.set("size", size).set("hosts_per_subnet", h).set("seed", seed);
                for k in ["routers", "links", "subnets", "hosts", "rules", "facts", "groups", "flows", "build_s", "whatif_fail_ms",
                          "whatif_config_ms", "rebuild_s", "checked", "exact", "peak_bytes"] {
                    row.set(k, v[k].to_string().trim_matches('"'));
                }
                row.set("base_peak_bytes", base["peak_bytes"].to_string());
                bad += v["checked"].as_u64().unwrap_or(0).saturating_sub(v["exact"].as_u64().unwrap_or(0)) as usize;
                println!("size {size} hosts/subnet {h} seed {seed}: {} hosts, {} rules, build {:.2} s, peak {:.0} MB",
                         v["hosts"], v["rules"], v["build_s"].as_f64().unwrap_or(0.0), v["peak_bytes"].as_f64().unwrap_or(0.0) / 1e6);
                rows.push(row);
            }
        }
    }
    write_csv(&out.join("configs.csv"), &rows)?;
    let md = summary(&rows);
    std::fs::write(out.join("summary.md"), &md).map_err(|e| e.to_string())?;
    println!("{md}");
    if bad > 0 { Err(format!("{bad} what-ifs differ from a fresh build")) } else { Ok(()) }
}

/// One configuration, in a child process: prints one JSON line.
pub fn one(args: &[String]) -> Result<(), String> {
    let size: usize = num(args, "--size", 16)?;
    let h: usize = num(args, "--hosts", 3)?;
    let seed: u64 = num(args, "--seed", 0)?;
    let events: usize = num(args, "--events", 10)?;
    let full: usize = num(args, "--full", 2)?;
    let o = Opts { seed, n_access: size, hosts_per_subnet: h, acl_mode: "planted".into(), ..Default::default() };
    let net = from_value(&enterprise(&o)?)?;
    if args.iter().any(|x| x == "--load-only") {
        println!("{}", json!({"peak_bytes": peak_memory_bytes()}));
        return Ok(());
    }
    let t = Instant::now();
    let mut a = Analyzer::new(&net, "C2");
    let build_s = t.elapsed().as_secs_f64();
    let mut rng = Rng::new(9_000 + 1000 * size as u64 + 10 * h as u64 + seed);
    let fails = a.failures();
    let picked = rng.sample(&fails, events.min(fails.len()));
    let (mut tf, mut tc, mut rb) = (Vec::new(), Vec::new(), Vec::new());
    let (mut checked, mut exact) = (0usize, 0usize);
    for (i, (_, ch)) in picked.iter().enumerate() {
        let t = Instant::now();
        a.whatif_links(ch, false, false);
        tf.push(t.elapsed().as_secs_f64() * 1000.0);
        if i < full {
            let w = a.whatif_links(ch, true, false);
            let mut n2 = a.net.clone();
            for c in ch {
                n2.apply(c);
            }
            let t = Instant::now();
            let b = Analyzer::new(&n2, "C2");
            rb.push(t.elapsed().as_secs_f64());
            checked += 1;
            exact += (w.values.unwrap() == [b.canon_values(0), b.canon_values(1)]) as usize;
        }
    }
    for i in 0..events {
        let c = random_config(&mut rng, &a.net);
        let t = Instant::now();
        a.whatif_config(&c, false, false)?;
        tc.push(t.elapsed().as_secs_f64() * 1000.0);
        if i < full {
            let w = a.whatif_config(&c, true, false)?;
            let mut n2 = a.net.clone();
            n2.apply_config(&c)?;
            let b = Analyzer::new(&n2, "C2");
            checked += 1;
            exact += (w.values.unwrap() == [b.canon_values(0), b.canon_values(1)]) as usize;
        }
    }
    let v = json!({
        "routers": net.routers.len(), "links": net.links.len(), "subnets": net.subnets.len(), "hosts": net.hosts.len(),
        "rules": a.rule_count(), "facts": a.facts.len(), "groups": a.group_count(), "flows": a.flow_count(),
        "build_s": build_s, "whatif_fail_ms": median(tf), "whatif_config_ms": median(tc), "rebuild_s": median(rb),
        "checked": checked, "exact": exact, "peak_bytes": peak_memory_bytes(),
    });
    println!("{v}");
    Ok(())
}

pub fn summary(rows: &[Row]) -> String {
    let mut l = vec![
        "Hosts per subnet against graph size, time and peak memory (planted filters, level C2; medians over the seeds; every \
         configuration in its own process, peak working set; the base line is a process that only makes the network).\n".to_string(),
        "| Routers | Hosts | Rules | Facts | Groups | Build (s) | What-if, link failure (ms) | What-if, configuration (ms) | Fresh build (s) | Peak memory (MB) | Base line (MB) | Exact |".into(),
        "|---|---|---|---|---|---|---|---|---|---|---|---|".into(),
    ];
    let mut keys: Vec<(i64, i64)> = rows.iter().map(|r| (r.i("size"), r.i("hosts_per_subnet"))).collect();
    keys.sort();
    keys.dedup();
    for (size, h) in keys {
        let s: Vec<&Row> = rows.iter().filter(|r| r.i("size") == size && r.i("hosts_per_subnet") == h).collect();
        let m = |k: &str| median(s.iter().map(|r| r.f(k)).collect());
        let ex: i64 = s.iter().map(|r| r.i("exact")).sum();
        let ch: i64 = s.iter().map(|r| r.i("checked")).sum();
        l.push(format!("| {} | {:.0} | {:.0} | {:.0} | {:.0} | {:.3} | {:.3} | {:.3} | {:.3} | {:.0} | {:.0} | {ex}/{ch} |", s[0].get("routers"),
                       m("hosts"), m("rules"), m("facts"), m("groups"), m("build_s"), m("whatif_fail_ms"), m("whatif_config_ms"),
                       m("rebuild_s"), m("peak_bytes") / 1e6, m("base_peak_bytes") / 1e6));
    }
    l.push("\nThe same over the seeds as mean ± half-width of the 95% confidence interval (standard deviation in brackets):\n".into());
    l.push("| Routers | Hosts | Build (s) | What-if, link failure (ms) | Peak memory (MB) |".into());
    l.push("|---|---|---|---|---|".into());
    let mut keys: Vec<(i64, i64)> = rows.iter().map(|r| (r.i("size"), r.i("hosts_per_subnet"))).collect();
    keys.sort();
    keys.dedup();
    for (size, h) in keys {
        let s: Vec<&Row> = rows.iter().filter(|r| r.i("size") == size && r.i("hosts_per_subnet") == h).collect();
        let v = |k: &str, f: f64| s.iter().map(|r| r.f(k) / f).collect::<Vec<f64>>();
        l.push(format!("| {} | {:.0} | {} | {} | {} |", s[0].get("routers"), median(v("hosts", 1.0)), fmt_ci(&v("build_s", 1.0), 3),
                       fmt_ci(&v("whatif_fail_ms", 1.0), 3), fmt_ci(&v("peak_bytes", 1e6), 0)));
    }
    l.join("\n") + "\n"
}
