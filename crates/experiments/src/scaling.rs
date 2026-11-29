//! RQ3 (with Q1, Q2, Q3, Q8, Q10): how update work grows with the change size, the speed-up over
//! full recomputation (baseline BL1), what-if throughput, and where full recomputation wins.
//!
//! For every instance (size x seed) and every sampled event (single link failures, own-link
//! routing lies, prefix lies with retreat, and random configuration changes: a vulnerability, deny
//! rule, management source or weakness):
//!   * incremental: apply the event, read every goal, undo it (what-if), timed;
//!   * BL1 time: build a fresh analyzer on the changed network (routing, reach, ground rules and
//!     the full solve; for a prefix lie, with the lie active);
//!   * exactness (first K events of each kind): every fact value of the what-if is compared with a
//!     batch recomputation (fresh build for failures, staged Knuth batch for lies, plus the
//!     retreat stage for prefix lies). Writing values out by name is not timed.

use crate::util::{list, median, num, arg, results, write_csv, write_meta, Row};
use ospfag::engine::{retreat_full_values, staged_full_prefix, staged_full_values, Action, Analyzer, Fact};
use ospfag::generate::{enterprise, Opts, Rng};
use ospfag::model::{from_value, Change, ConfigChange, Network, INF};
use ospfag::testgen::random_config;
use serde_json::json;
use std::time::Instant;

enum Ev {
    Fail(String, Vec<Change>),
    Lie(usize, String, Vec<Change>),
    Prefix(usize, String, u32),
    Config(String, ConfigChange),
}

impl Ev {
    fn kind(&self) -> usize {
        match self {
            Ev::Fail(..) => 0,
            Ev::Lie(..) => 1,
            Ev::Prefix(..) => 2,
            Ev::Config(..) => 3,
        }
    }
}

pub const KINDS: [&str; 4] = ["fail", "lie", "prefix", "config"];

pub fn run(args: &[String]) -> Result<(), String> {
    let sizes: Vec<usize> = list(args, "--sizes", vec![4, 8, 16, 32, 64, 128, 256])?;
    let seeds: u64 = num(args, "--seeds", 10)?;
    let n_events: usize = num(args, "--events", 30)?;
    let n_full: usize = num(args, "--full", 6)?;
    let mode = arg(args, "--mode").unwrap_or_else(|| "planted".into());
    let out = results().join("scaling");
    write_meta(&out, json!({"sizes": sizes, "seeds": seeds, "events": n_events, "full": n_full, "mode": mode}))?;
    let t_all = Instant::now();
    let (mut rows, mut inst) = (Vec::new(), Vec::new());
    for &size in &sizes {
        for seed in 0..seeds {
            let o = Opts { seed, n_access: size, acl_mode: mode.clone(), ..Default::default() };
            let net = from_value(&enterprise(&o)?)?;
            let (mut ev, mut ir) = measure(&net, 1000 * size as u64 + seed, n_events, n_full);
            for r in ev.iter_mut() {
                r.0.splice(0..0, [("size".to_string(), size.to_string()), ("seed".to_string(), seed.to_string())]);
            }
            ir.0.splice(0..0, [("size".to_string(), size.to_string()), ("seed".to_string(), seed.to_string())]);
            println!("size={size} seed={seed}: routers={} rules={} events={} build={:.3}s ({:.0}s)", net.routers.len(), ir.get("rules"),
                     ev.len(), ir.f("build_s"), t_all.elapsed().as_secs_f64());
            rows.extend(ev);
            inst.push(ir);
        }
    }
    write_csv(&out.join("events.csv"), &rows)?;
    write_csv(&out.join("instances.csv"), &inst)?;
    let checked: Vec<&Row> = rows.iter().filter(|r| r.has("exact")).collect();
    let exact = checked.iter().filter(|r| r.get("exact") == "true").count();
    println!("\n{} events, {} checked against full recomputation, {exact} exact ({:.0}s)", rows.len(), checked.len(),
             t_all.elapsed().as_secs_f64());
    for &size in &sizes {
        for kind in KINDS {
            let sp: Vec<f64> = checked
                .iter()
                .filter(|r| r.i("size") == size as i64 && r.get("kind") == kind)
                .map(|r| r.f("full_s") / r.f("whatif_s"))
                .collect();
            if !sp.is_empty() {
                println!("size {size} {kind}: median speed-up {:.1}x", median(sp));
            }
        }
    }
    if exact != checked.len() {
        return Err(format!("{} events differ from full recomputation", checked.len() - exact));
    }
    Ok(())
}

/// Sample up to `n_events` events of each kind (failure, own-link lie, prefix lie with retreat) on
/// one network, time each what-if, and check the first `n_full` of each kind against BL1.
/// Returns one row per event and one row for the instance.
pub fn measure(net: &Network, rng_seed: u64, n_events: usize, n_full: usize) -> (Vec<Row>, Row) {
    let t = Instant::now();
    let mut a = Analyzer::new(net, "C2");
    let build = t.elapsed().as_secs_f64();
    let mut rng = Rng::new(rng_seed);
    let fails = a.failures();
    let (mut lies, mut prefixes) = (Vec::new(), Vec::new());
    for r in a.ctrl.clone() {
        if a.value(Fact::Ctrl(r as u32), 0) != INF {
            lies.extend(a.lie_menu(r).into_iter().map(|(n, c)| (r, n, c)));
            prefixes.extend(a.prefix_menu(r).into_iter().map(|(n, s)| (r, n, s)));
        }
    }
    let mut events: Vec<Ev> = Vec::new();
    events.extend(rng.sample(&fails, n_events.min(fails.len())).into_iter().map(|(n, c)| Ev::Fail(n, c)));
    events.extend(rng.sample(&lies, n_events.min(lies.len())).into_iter().map(|(r, n, c)| Ev::Lie(r, n, c)));
    events.extend(rng.sample(&prefixes, n_events.min(prefixes.len())).into_iter().map(|(r, n, s)| Ev::Prefix(r, n, s)));
    for _ in 0..n_events {
        let c = random_config(&mut rng, &a.net);
        events.push(Ev::Config(format!("{c:?}"), c));
    }
    let mut ir = Row::new();
    ir.set("routers", net.routers.len()).set("links", net.links.len());
    ir.set("subnets", net.subnets.len()).set("hosts", net.hosts.len()).set("rules", a.rule_count());
    ir.set("groups", a.group_count()).set("flows", a.flow_count()).set("build_s", build);
    for (k, name) in KINDS.iter().enumerate() {
        ir.set(&format!("events_{name}"), events.iter().filter(|e| e.kind() == k).count());
    }
    let mut rows = Vec::new();
    let mut left = [n_full; 4];
    let mut prof_events = [0.0f64; 7];
    for ev in &events {
        let k = ev.kind();
        let p0 = a.prof;
        let t0 = Instant::now();
        let (stats, name) = match ev {
            Ev::Fail(n, ch) => (a.whatif_links(ch, false, false).stats, n),
            Ev::Lie(r, n, ch) => (a.whatif_lie(*r, n, ch, false, false).unwrap().stats, n),
            Ev::Prefix(r, n, s) => (a.run_scenario(*r, n, Action::Prefix(*s), true, false, false).unwrap().stats, n),
            Ev::Config(n, c) => (a.whatif_config(c, false, false).expect("configuration what-if").stats, n),
        };
        let whatif_s = t0.elapsed().as_secs_f64();
        for (x, (now, before)) in prof_events.iter_mut().zip(a.prof.iter().zip(p0.iter())) {
            *x += now - before;
        }
        let mut row = Row::new();
        row.set("kind", KINDS[k]).set("event", name);
        row.set("whatif_s", whatif_s).set("apply_s", stats.seconds).set("network_s", stats.seconds_network);
        row.set("changed_nh", stats.changed_nh).set("groups_rewalked", stats.groups_rewalked);
        row.set("groups_total", a.group_count()).set("flows_refreshed", stats.flows_refreshed);
        row.set("sum_pops", stats.sum.pops).set("sum_rhs", stats.sum.rhs).set("max_pops", stats.max.pops);
        row.set("max_rhs", stats.max.rhs).set("delta", stats.sum.delta).set("changed_facts", stats.sum.changed_facts);
        row.set("rules", a.rule_count());
        if left[k] > 0 {
            left[k] -= 1;
            let (full_s, exact) = check(&mut a, ev);
            row.set("full_s", full_s).set("exact", exact);
        }
        rows.push(row);
    }
    // where the what-if time went, over all events of this instance (Analyzer::prof, exactness checks excluded)
    for (k, name) in ["routing", "index", "groups", "rules", "solver", "goals", "undo"].iter().enumerate() {
        ir.set(&format!("prof_{name}_s"), prof_events[k]);
    }
    (rows, ir)
}

/// BL1 time (fresh build on the changed network) and exactness of every fact value.
fn check(a: &mut Analyzer, ev: &Ev) -> (f64, bool) {
    match ev {
        Ev::Fail(_, ch) => {
            let w = a.whatif_links(ch, true, false);
            let mut n2 = a.net.clone();
            for c in ch {
                n2.apply(c);
            }
            let t = Instant::now();
            let b = Analyzer::new(&n2, "C2");
            let full_s = t.elapsed().as_secs_f64();
            (full_s, w.values.unwrap() == [b.canon_values(0), b.canon_values(1)])
        }
        Ev::Lie(r, n, ch) => {
            let w = a.whatif_lie(*r, n, ch, true, false).unwrap();
            let mut n2 = a.net.clone();
            for c in ch {
                n2.apply(c);
            }
            let t = Instant::now();
            let _b = Analyzer::new(&n2, "C2");
            let full_s = t.elapsed().as_secs_f64();
            (full_s, w.values.unwrap() == staged_full_values(a, *r, n, ch).unwrap())
        }
        Ev::Prefix(r, n, s) => {
            let sc = a.run_scenario(*r, n, Action::Prefix(*s), true, true, false).unwrap();
            let subnet = a.syms.name(*s).to_string();
            let t = Instant::now();
            let _b = Analyzer::new_opts(&a.net, "C2", Some((&subnet, &a.routers[*r])));
            let full_s = t.elapsed().as_secs_f64();
            let s1 = sc.values.unwrap();
            let ok1 = s1 == staged_full_prefix(a, *r, &subnet, n).unwrap();
            let ok2 = sc.values_retreat.is_none_or(|v| v == retreat_full_values(a, &s1));
            (full_s, ok1 && ok2)
        }
        Ev::Config(_, c) => {
            let w = a.whatif_config(c, true, false).expect("configuration what-if");
            let mut n2 = a.net.clone();
            n2.apply_config(c).expect("configuration change");
            let t = Instant::now();
            let b = Analyzer::new(&n2, "C2");
            let full_s = t.elapsed().as_secs_f64();
            (full_s, w.values.unwrap() == [b.canon_values(0), b.canon_values(1)])
        }
    }
}
