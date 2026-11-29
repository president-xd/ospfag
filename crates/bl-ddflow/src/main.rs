//! bl-ddflow (baseline BL7): the analyzer's ground rules in Differential Dataflow.
//!
//!   check NET|DIR... [--levels C0,C1,C2] [--events N] [--seed S] [--walk targeted|random] [--no-retract]
//!       exact agreement of DD values with our solver's sum values, from scratch and after each event
//!       (--no-retract: negative control, DD is never told about removed rules, so differences must appear)
//!   bench [--sizes 4,8,16,32,64] [--seeds 3] [--events 40] [--repeat R] [--golden DIR|none] [--golden-events 12] [--out DIR]
//!       correctness on the golden networks (C0..C2) and timing on generated networks (C2);
//!       writes DIR/events.csv, DIR/runs.csv, DIR/summary.md, DIR/summary.json
//!
//!   lies [NET|DIR...] [--lies N] [--sizes 8,16,32] [--out DIR]
//!       staged own-link lies as Differential Dataflow input: the sigma1 rule system (ospfag's
//!       staged batch) is fed to DD as the difference from sigma0 (rules and carried initial values),
//!       compared with the staged batch values; then the difference is taken back (the lie ends)
//!       and DD must return to sigma0 exactly; writes DIR/lies.csv and DIR/summary.md
//!
//! Every command takes --sem sum|max (default sum): the cost rule DD computes and is compared with
//! (sum: our solver's sum values; max: its max values, the lower bound LB).
//!
//! Events are permanent link changes (`Analyzer::apply_permanent`): failures, restorations, cost
//! changes and cost restorations, as a random walk or a targeted walk (see `Walk`). The input
//! change for DD and for our stand-alone solver is the rule-set difference `live_rules()`
//! before vs after the event.

mod dd;

use ospfag::engine::{staged_full_values, staged_system, Analyzer, Fact};
use ospfag::model::{self, Attr, Change, Network, INF};
use ospfag::solver::{knuth, DynamicSolver, Rule, Sem};
use serde_json::json;
use std::fmt::Write as _;
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

/// The cost rule of this run: false = sum, true = max (set once from --sem).
static MAX: AtomicBool = AtomicBool::new(false);

fn max_sem() -> bool {
    MAX.load(Ordering::Relaxed)
}

fn sem() -> Sem {
    if max_sem() { Sem::Max } else { Sem::Sum }
}

/// Index of the analyzer's solver for this run's cost rule.
fn si() -> usize {
    max_sem() as usize
}

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned())
}

// ------------------------------------------------------------------ events
struct Event {
    kind: &'static str,
    desc: String,
    changes: Vec<Change>,
}

/// splitmix64: a small deterministic generator, so the same seed gives the same events.
struct Mix(u64);
impl Mix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// A seeded random walk of permanent link changes: fail a link (at most two down at once),
/// restore a failed link, set one direction's cost (to 1, to 65535 or to a random value in
/// 1..=100), or restore a changed cost. In a *targeted* walk, each failure and cost change is the
/// one of 40 random candidates that changes the most values (then: refreshes the most flows),
/// judged by a what-if on a separate screening analyzer, so the timed analyzer never sees it.
struct Walk {
    rng: Mix,
    orig: Network,
    down: Vec<usize>,
    changed: Vec<(usize, bool)>,
    screen: Option<Analyzer>,
}

fn link_name(c: &Network, i: usize) -> String {
    format!("{}-{}", c.links[i].a, c.links[i].b)
}

impl Walk {
    fn new(net: &Network, level: &str, seed: u64, targeted: bool) -> Walk {
        let screen = if targeted { Some(Analyzer::new(net, level)) } else { None };
        Walk { rng: Mix(seed), orig: net.clone(), down: Vec::new(), changed: Vec::new(), screen }
    }

    fn fail(&mut self, cur: &Network, up: &[usize]) -> (usize, Event) {
        let i = up[self.rng.below(up.len())];
        (i, Event { kind: "fail", desc: format!("fail {}", link_name(cur, i)), changes: vec![(i, Attr::Up(false))] })
    }

    fn cost(&mut self, cur: &Network) -> ((usize, bool), Event) {
        let i = self.rng.below(cur.links.len());
        let ab = self.rng.below(2) == 0;
        let l = &cur.links[i];
        let old = if ab { l.cost_ab } else { l.cost_ba };
        let mut c = match self.rng.below(3) {
            0 => 1,
            1 => 65535,
            _ => 1 + self.rng.below(100) as i64,
        };
        if c == old {
            c = if c == 65535 { 1 } else { c + 1 };
        }
        let (x, y) = if ab { (&l.a, &l.b) } else { (&l.b, &l.a) };
        let desc = format!("cost {x}->{y} {old}->{c}");
        ((i, ab), Event { kind: "cost", desc, changes: vec![(i, if ab { Attr::CostAb(c) } else { Attr::CostBa(c) })] })
    }

    fn impact(&mut self, ev: &Event) -> (u64, usize) {
        let st = self.screen.as_mut().unwrap().whatif_links(&ev.changes, false, false).stats;
        (st.sum.changed_facts, st.flows_refreshed)
    }

    /// The next event for the network in state `cur` (the timed analyzer's current network).
    fn next(&mut self, cur: &Network) -> Option<Event> {
        if cur.links.is_empty() {
            return None;
        }
        let tries = if self.screen.is_some() { 40 } else { 1 };
        let mut op = self.rng.below(4);
        let up: Vec<usize> = (0..cur.links.len()).filter(|&i| cur.links[i].usable()).collect();
        if op == 0 && (self.down.len() >= 2 || up.is_empty()) {
            op = 1;
        }
        if op == 1 && self.down.is_empty() {
            op = if up.is_empty() { 2 } else { 0 };
        }
        if op == 3 && self.changed.is_empty() {
            op = 2;
        }
        let ev = match op {
            0 => {
                let (mut i, mut ev) = self.fail(cur, &up);
                if tries > 1 {
                    let mut best = self.impact(&ev);
                    for _ in 1..tries {
                        let (j, e) = self.fail(cur, &up);
                        let sc = self.impact(&e);
                        if sc > best {
                            (i, ev, best) = (j, e, sc);
                        }
                    }
                }
                self.down.push(i);
                ev
            }
            1 => {
                let i = self.down.swap_remove(self.rng.below(self.down.len()));
                Event { kind: "restore", desc: format!("restore {}", link_name(cur, i)), changes: vec![(i, Attr::Up(true))] }
            }
            2 => {
                let (mut k, mut ev) = self.cost(cur);
                if tries > 1 {
                    let mut best = self.impact(&ev);
                    for _ in 1..tries {
                        let (j, e) = self.cost(cur);
                        let sc = self.impact(&e);
                        if sc > best {
                            (k, ev, best) = (j, e, sc);
                        }
                    }
                }
                if !self.changed.contains(&k) {
                    self.changed.push(k);
                }
                ev
            }
            _ => {
                let (i, ab) = self.changed.swap_remove(self.rng.below(self.changed.len()));
                let (l, o) = (&cur.links[i], &self.orig.links[i]);
                let (old, c) = if ab { (l.cost_ab, o.cost_ab) } else { (l.cost_ba, o.cost_ba) };
                let (x, y) = if ab { (&l.a, &l.b) } else { (&l.b, &l.a) };
                let desc = format!("cost-restore {x}->{y} {old}->{c}");
                Event { kind: "cost_restore", desc, changes: vec![(i, if ab { Attr::CostAb(c) } else { Attr::CostBa(c) })] }
            }
        };
        if let Some(b) = self.screen.as_mut() {
            b.apply_permanent(&ev.changes);
        }
        Some(ev)
    }
}

// ------------------------------------------------------------------ one run
#[derive(Clone)]
struct EvRow {
    idx: usize,
    kind: &'static str,
    desc: String,
    removed: usize,
    added: usize,
    rules: usize,
    facts: usize,
    facts_changed: u64,
    dd_updates: usize,
    engine_total_s: f64,
    engine_network_s: f64,
    engine_solvers_s: f64,
    ours_s: f64,
    dd_s: f64,
    knuth_s: f64,
    dd_bad: usize,
    ours_bad: usize,
    knuth_bad: usize,
}

struct RunOut {
    set: String,
    name: String,
    level: String,
    walk: &'static str,
    routers: usize,
    links: usize,
    facts: usize,
    finite: usize,
    rules: usize,
    engine_build_s: f64,
    ours_scratch_s: f64,
    knuth_scratch_s: f64,
    dd_scratch_s: f64,
    dd_scratch_bad: usize,
    ours_scratch_bad: usize,
    knuth_scratch_bad: usize,
    rows: Vec<EvRow>,
    examples: Vec<String>,
}

/// Number of facts whose value differs (absent in `got` means no value, i.e. INF).
fn diff_count(got: &dyn Fn(u32) -> i64, n_extra: usize, want: &[i64], a: &Analyzer, ex: &mut Vec<String>, what: &str) -> usize {
    let mut bad = n_extra;
    for (f, &w) in want.iter().enumerate() {
        let g = got(f as u32);
        if g != w {
            bad += 1;
            if ex.len() < 10 {
                ex.push(format!("{what}: {} ours {} theirs {}", a.canon(a.facts[f]), show(w), show(g)));
            }
        }
    }
    bad
}

fn show(v: i64) -> String {
    if v == INF { "none".into() } else { v.to_string() }
}

fn dd_bad(dd: &dd::Dd, a: &Analyzer, ex: &mut Vec<String>, what: &str) -> usize {
    match dd.values() {
        Err(e) => {
            ex.push(format!("{what}: DD output is not a function: {e}"));
            usize::MAX / 2
        }
        Ok(m) => {
            let n = a.facts.len() as u32;
            let extra = m.keys().filter(|&&f| f >= n).count();
            let want = &a.solvers[si()].val;
            diff_count(&|f| *m.get(&f).unwrap_or(&INF), extra, want, a, ex, what)
        }
    }
}

fn knuth_values(a: &Analyzer) -> (Vec<i64>, f64) {
    let rules: Vec<Rule> = a.live_rules().into_iter().map(|(_, h, b, w)| Rule { head: h, body: b, w }).collect();
    let t = Instant::now();
    let v = knuth(a.facts.len(), &rules, &[(a.attacker_fact(), 0)], sem());
    (v, t.elapsed().as_secs_f64())
}

fn rec(r: &(u32, u32, Vec<u32>, i64)) -> dd::RuleRec {
    (r.0, r.1, r.2.clone(), r.3)
}

/// `no_retract` is a negative control for the check itself: DD never receives rule removals.
fn run(set: &str, name: &str, net: &Network, level: &str, n_events: usize, seed: u64, targeted: bool, no_retract: bool) -> RunOut {
    let (set, name, net, level) = (set.to_string(), name.to_string(), net.clone(), level.to_string());
    timely::execute_directly(move |worker| {
        let mut ex: Vec<String> = Vec::new();
        let t = Instant::now();
        let mut a = Analyzer::new(&net, &level);
        let engine_build_s = t.elapsed().as_secs_f64();
        let mut cur = a.live_rules();
        for r in &cur {
            let mut b = r.2.clone();
            b.sort_unstable();
            b.dedup();
            assert_eq!(b.len(), r.2.len(), "rule {} has a repeated body fact", r.0);
        }
        let att = a.attacker_fact();

        // our incremental solver, stand-alone, fed exactly what DD is fed
        let t = Instant::now();
        let mut s = DynamicSolver::new(sem());
        for f in &a.facts {
            s.add_fact(f.is_privilege());
        }
        for r in &cur {
            s.add_rule(r.0, r.1, &r.2, r.3);
        }
        s.set_init(att, 0);
        s.commit();
        let ours_scratch_s = t.elapsed().as_secs_f64();
        let mut s_facts = a.facts.len();

        let (kv, knuth_scratch_s) = knuth_values(&a);

        let mut d = dd::Dd::new(worker, max_sem());
        let t = Instant::now();
        d.init.insert((att, 0));
        for r in &cur {
            d.rules.insert(rec(r));
        }
        d.step(worker);
        let dd_scratch_s = t.elapsed().as_secs_f64();
        d.absorb();

        let want = a.solvers[si()].val.clone();
        let dd_scratch_bad = dd_bad(&d, &a, &mut ex, "build DD");
        let ours_scratch_bad = diff_count(&|f| s.val[f as usize], 0, &want, &a, &mut ex, "build stand-alone");
        let knuth_scratch_bad = diff_count(&|f| kv[f as usize], 0, &want, &a, &mut ex, "build Knuth");
        let finite = want.iter().filter(|&&v| v != INF).count();
        let (facts0, rules0) = (a.facts.len(), cur.len());

        let mut walk = Walk::new(&net, &level, seed, targeted);
        let mut rows = Vec::new();
        for idx in 0..n_events {
            let Some(ev) = walk.next(&a.net) else { break };
            let st = a.apply_permanent(&ev.changes);
            let next = a.live_rules();
            // rule-set difference (both lists are sorted by rule id; ids are never reused)
            let (mut removed, mut added) = (Vec::new(), Vec::new());
            let (mut i, mut j) = (0, 0);
            while i < cur.len() || j < next.len() {
                if j == next.len() || (i < cur.len() && cur[i].0 < next[j].0) {
                    removed.push(i);
                    i += 1;
                } else if i == cur.len() || next[j].0 < cur[i].0 {
                    added.push(j);
                    j += 1;
                } else {
                    assert_eq!(cur[i], next[j], "rule {} changed in place", cur[i].0);
                    i += 1;
                    j += 1;
                }
            }

            let t = Instant::now();
            while s_facts < a.facts.len() {
                s.add_fact(a.facts[s_facts].is_privilege());
                s_facts += 1;
            }
            for &i in &removed {
                s.remove_rule(cur[i].0);
            }
            for &j in &added {
                let r = &next[j];
                s.add_rule(r.0, r.1, &r.2, r.3);
            }
            s.commit();
            let ours_s = t.elapsed().as_secs_f64();

            let t = Instant::now();
            for &i in removed.iter().filter(|_| !no_retract) {
                d.rules.remove(rec(&cur[i]));
            }
            for &j in &added {
                d.rules.insert(rec(&next[j]));
            }
            d.step(worker);
            let dd_s = t.elapsed().as_secs_f64();
            let dd_updates = d.absorb();

            let what = format!("event {idx} ({})", ev.desc);
            let want = &a.solvers[si()].val;
            let dd_bad_n = dd_bad(&d, &a, &mut ex, &what);
            let ours_bad = diff_count(&|f| s.val[f as usize], 0, want, &a, &mut ex, &what);
            let (kv, knuth_s) = knuth_values(&a);
            let knuth_bad = diff_count(&|f| kv[f as usize], 0, want, &a, &mut ex, &what);
            rows.push(EvRow {
                idx,
                kind: ev.kind,
                desc: ev.desc,
                removed: removed.len(),
                added: added.len(),
                rules: next.len(),
                facts: a.facts.len(),
                facts_changed: st.sum.changed_facts,
                dd_updates,
                engine_total_s: st.seconds,
                engine_network_s: st.seconds_network,
                engine_solvers_s: st.seconds - st.seconds_network,
                ours_s,
                dd_s,
                knuth_s,
                dd_bad: dd_bad_n,
                ours_bad,
                knuth_bad,
            });
            cur = next;
        }
        RunOut {
            set,
            name,
            level,
            walk: if targeted { "targeted" } else { "random" },
            routers: a.routers.len(),
            links: a.net.links.len(),
            facts: facts0,
            finite,
            rules: rules0,
            engine_build_s,
            ours_scratch_s,
            knuth_scratch_s,
            dd_scratch_s,
            dd_scratch_bad,
            ours_scratch_bad,
            knuth_scratch_bad,
            rows,
            examples: ex,
        }
    })
}

/// Fold a repeat of the same run (same events, same rule differences) into `r`: every time is the
/// minimum over the repeats (the least disturbed measurement), every difference count the maximum.
fn merge_repeat(r: &mut RunOut, o: RunOut) {
    assert_eq!(r.rows.len(), o.rows.len(), "repeat produced a different event sequence");
    let min = |a: &mut f64, b: f64| *a = a.min(b);
    min(&mut r.engine_build_s, o.engine_build_s);
    min(&mut r.ours_scratch_s, o.ours_scratch_s);
    min(&mut r.knuth_scratch_s, o.knuth_scratch_s);
    min(&mut r.dd_scratch_s, o.dd_scratch_s);
    r.dd_scratch_bad = r.dd_scratch_bad.max(o.dd_scratch_bad);
    r.ours_scratch_bad = r.ours_scratch_bad.max(o.ours_scratch_bad);
    r.knuth_scratch_bad = r.knuth_scratch_bad.max(o.knuth_scratch_bad);
    for (e, f) in r.rows.iter_mut().zip(o.rows) {
        assert!(e.desc == f.desc && e.removed == f.removed && e.added == f.added, "repeat differs at event {}", e.idx);
        min(&mut e.engine_total_s, f.engine_total_s);
        min(&mut e.engine_network_s, f.engine_network_s);
        min(&mut e.engine_solvers_s, f.engine_solvers_s);
        min(&mut e.ours_s, f.ours_s);
        min(&mut e.dd_s, f.dd_s);
        min(&mut e.knuth_s, f.knuth_s);
        e.dd_bad = e.dd_bad.max(f.dd_bad);
        e.ours_bad = e.ours_bad.max(f.ours_bad);
        e.knuth_bad = e.knuth_bad.max(f.knuth_bad);
    }
    r.examples.extend(o.examples);
}

fn run_ok(r: &RunOut) -> bool {
    r.dd_scratch_bad == 0
        && r.ours_scratch_bad == 0
        && r.knuth_scratch_bad == 0
        && r.rows.iter().all(|e| e.dd_bad == 0 && e.ours_bad == 0 && e.knuth_bad == 0)
}

fn report_line(r: &RunOut) -> String {
    let ev_ok = r.rows.iter().filter(|e| e.dd_bad == 0).count();
    let bad: usize = r.dd_scratch_bad + r.rows.iter().map(|e| e.dd_bad).sum::<usize>();
    format!(
        "{} {} {}: {} routers, {} facts ({} with a value), {} rules | from scratch: DD {} | events: {}/{} exact (rules removed {}, added {}) | facts differing: {} | stand-alone and Knuth cross-checks: {}",
        r.name,
        r.level,
        r.walk,
        r.routers,
        r.facts,
        r.finite,
        r.rules,
        if r.dd_scratch_bad == 0 { "exact" } else { "DIFFERENT" },
        ev_ok,
        r.rows.len(),
        r.rows.iter().map(|e| e.removed).sum::<usize>(),
        r.rows.iter().map(|e| e.added).sum::<usize>(),
        bad,
        if run_ok(r) { "ok" } else { "see below" }
    )
}

fn nets_in(paths: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for p in paths {
        let path = Path::new(p);
        if path.is_dir() {
            let mut v: Vec<String> = std::fs::read_dir(path)
                .map_err(|e| format!("{p}: {e}"))?
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.extension().is_some_and(|x| x == "json"))
                .map(|p| p.to_string_lossy().into_owned())
                .collect();
            v.sort();
            out.extend(v);
        } else {
            out.push(p.clone());
        }
    }
    Ok(out)
}

fn stem(p: &str) -> String {
    Path::new(p).file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| p.to_string())
}

fn seed_of(s: &str) -> u64 {
    s.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100_0000_01b3))
}

// ------------------------------------------------------------------ check
fn cmd_check(args: &[String]) -> Result<(), String> {
    let mut files = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--no-retract" {
            i += 1;
            continue;
        }
        if args[i].starts_with("--") {
            i += 2;
            continue;
        }
        files.push(args[i].clone());
        i += 1;
    }
    let files = nets_in(&files)?;
    if files.is_empty() {
        return Err("usage: bl-ddflow check NET.json|DIR... [--levels C0,C1,C2] [--events N] [--seed S] [--walk targeted|random] [--no-retract]".into());
    }
    let levels: Vec<String> = arg(args, "--levels").unwrap_or_else(|| "C0,C1,C2".into()).split(',').map(String::from).collect();
    let n_ev: usize = arg(args, "--events").and_then(|x| x.parse().ok()).unwrap_or(20);
    let seed: Option<u64> = arg(args, "--seed").and_then(|x| x.parse().ok());
    let no_retract = args.iter().any(|a| a == "--no-retract");
    let targeted = arg(args, "--walk").as_deref() != Some("random");
    let (mut runs, mut bad_runs, mut events, mut facts_cmp) = (0, 0, 0, 0usize);
    for f in &files {
        let net = model::load(f)?;
        for lv in &levels {
            let r = run("check", &stem(f), &net, lv, n_ev, seed.unwrap_or_else(|| seed_of(f)), targeted, no_retract);
            println!("{}", report_line(&r));
            runs += 1;
            events += r.rows.len();
            facts_cmp += r.facts + r.rows.iter().map(|e| e.facts).sum::<usize>();
            if !run_ok(&r) {
                bad_runs += 1;
                for e in &r.examples {
                    println!("    {e}");
                }
            }
        }
    }
    println!(
        "SUMMARY: {} network(s) x {} level(s) = {runs} runs, {events} events, {facts_cmp} fact values compared; runs with any difference: {bad_runs}",
        files.len(),
        levels.len()
    );
    if bad_runs > 0 { Err(format!("{bad_runs} run(s) differ")) } else { Ok(()) }
}

// ------------------------------------------------------------------ bench
fn quant(v: &mut Vec<f64>, q: f64) -> f64 {
    if v.is_empty() {
        return f64::NAN;
    }
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let i = ((v.len() - 1) as f64 * q).round() as usize;
    v[i]
}

fn med(it: impl Iterator<Item = f64>) -> f64 {
    let mut v: Vec<f64> = it.collect();
    quant(&mut v, 0.5)
}

fn p90(it: impl Iterator<Item = f64>) -> f64 {
    let mut v: Vec<f64> = it.collect();
    quant(&mut v, 0.9)
}

fn ms(x: f64) -> String {
    if x.is_nan() {
        "-".into()
    } else if x < 0.01 {
        format!("{:.4}", x * 1e3)
    } else {
        format!("{:.2}", x * 1e3)
    }
}

fn cmd_bench(args: &[String]) -> Result<(), String> {
    let sizes: Vec<usize> = arg(args, "--sizes")
        .unwrap_or_else(|| "4,8,16,32,64".into())
        .split(',')
        .map(|x| x.trim().parse().map_err(|_| format!("bad size {x}")))
        .collect::<Result<_, _>>()?;
    let seeds: u64 = arg(args, "--seeds").and_then(|x| x.parse().ok()).unwrap_or(3);
    let n_ev: usize = arg(args, "--events").and_then(|x| x.parse().ok()).unwrap_or(40);
    let golden = arg(args, "--golden").unwrap_or_else(|| "tests/golden/nets".into());
    let g_ev: usize = arg(args, "--golden-events").and_then(|x| x.parse().ok()).unwrap_or(12);
    let repeat: usize = arg(args, "--repeat").and_then(|x| x.parse().ok()).unwrap_or(1).max(1);
    let out = arg(args, "--out").unwrap_or_else(|| "results/bl_ddflow".into());
    std::fs::create_dir_all(format!("{out}/nets")).map_err(|e| e.to_string())?;
    let mut runs: Vec<RunOut> = Vec::new();

    // correctness on the golden networks, every level without lies
    if golden != "none" {
        for f in nets_in(&[golden.clone()])? {
            let net = model::load(&f)?;
            for lv in ["C0", "C1", "C2"] {
                for targeted in [false, true] {
                    let r = run("golden", &stem(&f), &net, lv, g_ev, seed_of(&f), targeted, false);
                    eprintln!("{}", report_line(&r));
                    runs.push(r);
                }
            }
        }
    }
    // timing on generated networks (C2, the full rule set without lies)
    let modes = ["policy", "planted", "random"];
    for &n in &sizes {
        for seed in 0..seeds {
            let o = ospfag::generate::Opts {
                seed,
                n_access: n,
                acl_mode: modes[(seed % 3) as usize].into(),
                ..Default::default()
            };
            let v = ospfag::generate::enterprise(&o)?;
            let name = format!("ent_a{n}_s{seed}_{}", o.acl_mode);
            std::fs::write(format!("{out}/nets/{name}.json"), serde_json::to_string_pretty(&v).unwrap() + "\n")
                .map_err(|e| e.to_string())?;
            let net = model::from_value(&v)?;
            for targeted in [false, true] {
                let mut r = run("gen", &name, &net, "C2", n_ev, 1000 + seed, targeted, false);
                for _ in 1..repeat {
                    merge_repeat(&mut r, run("gen", &name, &net, "C2", n_ev, 1000 + seed, targeted, false));
                }
                eprintln!("{}", report_line(&r));
                runs.push(r);
            }
        }
    }

    // events.csv and runs.csv
    let mut csv = String::from(
        "set,net,level,walk,routers,event,kind,change,rules_removed,rules_added,rules,facts,facts_changed,dd_output_updates,\
         engine_total_s,engine_network_s,engine_solvers_s,ours_sum_solver_s,dd_s,knuth_scratch_s,dd_exact,ours_exact,knuth_exact\n",
    );
    for r in &runs {
        for e in &r.rows {
            let _ = writeln!(
                csv,
                "{},{},{},{},{},{},{},\"{}\",{},{},{},{},{},{},{:.9},{:.9},{:.9},{:.9},{:.9},{:.9},{},{},{}",
                r.set, r.name, r.level, r.walk, r.routers, e.idx, e.kind, e.desc, e.removed, e.added, e.rules, e.facts,
                e.facts_changed, e.dd_updates, e.engine_total_s, e.engine_network_s, e.engine_solvers_s, e.ours_s,
                e.dd_s, e.knuth_s, e.dd_bad == 0, e.ours_bad == 0, e.knuth_bad == 0
            );
        }
    }
    std::fs::write(format!("{out}/events.csv"), csv).map_err(|e| e.to_string())?;
    let mut csv = String::from(
        "set,net,level,walk,routers,links,facts,facts_with_value,rules,engine_build_s,ours_scratch_s,knuth_scratch_s,dd_scratch_s,dd_scratch_exact,events,events_dd_exact\n",
    );
    for r in &runs {
        let _ = writeln!(
            csv,
            "{},{},{},{},{},{},{},{},{},{:.9},{:.9},{:.9},{:.9},{},{},{}",
            r.set, r.name, r.level, r.walk, r.routers, r.links, r.facts, r.finite, r.rules, r.engine_build_s,
            r.ours_scratch_s, r.knuth_scratch_s, r.dd_scratch_s, r.dd_scratch_bad == 0, r.rows.len(),
            r.rows.iter().filter(|e| e.dd_bad == 0).count()
        );
    }
    std::fs::write(format!("{out}/runs.csv"), csv).map_err(|e| e.to_string())?;

    // summary
    let mut md = String::new();
    let mut js_sizes = Vec::new();
    let _ = writeln!(md, "# BL7: Differential Dataflow vs. our incremental solver ({} rule)\n", if max_sem() { "max" } else { "sum" });
    let _ = writeln!(
        md,
        "differential-dataflow 0.26.1, timely 0.32.0, one worker thread. Times in milliseconds. \
         Written by `bl-ddflow bench`; per-event rows in `events.csv`, per-run rows in `runs.csv`. \
         Generated networks: each run repeated {repeat} time(s) with the same events; every time is the minimum over \
         the repeats.\n"
    );
    let _ = writeln!(md, "## Correctness\n");
    let _ = writeln!(md, "| set | walk | runs | events | events with removals | fact values compared | runs exact (DD) | events exact (DD) | differing facts | stand-alone solver and Knuth agree |");
    let _ = writeln!(md, "|---|---|---:|---:|---:|---:|---:|---:|---:|---|");
    let mut all_ok = true;
    for (set, walk) in [("golden", "random"), ("golden", "targeted"), ("gen", "random"), ("gen", "targeted")] {
        let rs: Vec<&RunOut> = runs.iter().filter(|r| r.set == set && r.walk == walk).collect();
        if rs.is_empty() {
            continue;
        }
        let evs: usize = rs.iter().map(|r| r.rows.len()).sum();
        let cmp: usize = rs.iter().map(|r| r.facts + r.rows.iter().map(|e| e.facts).sum::<usize>()).sum();
        let r_ok = rs.iter().filter(|r| r.dd_scratch_bad == 0 && r.rows.iter().all(|e| e.dd_bad == 0)).count();
        let e_ok: usize = rs.iter().map(|r| r.rows.iter().filter(|e| e.dd_bad == 0).count()).sum();
        let bad: usize = rs.iter().map(|r| r.dd_scratch_bad + r.rows.iter().map(|e| e.dd_bad).sum::<usize>()).sum();
        let cross = rs.iter().all(|r| run_ok(r));
        all_ok &= cross;
        let rem: usize = rs.iter().map(|r| r.rows.iter().filter(|e| e.removed > 0).count()).sum();
        let _ = writeln!(md, "| {set} | {walk} | {} | {evs} | {rem} | {cmp} | {r_ok} | {e_ok} | {bad} | {} |", rs.len(), if cross { "yes" } else { "NO" });
    }
    let _ = writeln!(md, "\nEvery comparison is over every fact id (a fact without a value must be absent from the DD output).\n");

    let _ = writeln!(md, "## Update time per event (generated networks, level C2)\n");
    let _ = writeln!(
        md,
        "Medians over all events of all seeds of a size (p90 in brackets). *random*: a random walk of link changes; \
         *targeted*: every failure and cost change is the one of 40 random candidates that changes the most values (restorations follow). \
         *DD* and *ours* get the same input: the rule-set difference. *engine solvers* is \
         `Stats.seconds - Stats.seconds_network` (our sum and max solvers inside `apply_permanent`); *engine total* is \
         `Stats.seconds` (routing, reach re-checks, rule refresh, both solvers). *Knuth* is a from-scratch \
         recomputation of the new rule set.\n"
    );
    let _ = writeln!(md, "| walk | routers | access | nets | events | events with removals / any rule change | rules | +/- rules per event (median / max) | values changed (median / max) | DD update | ours (our solver, same rule) | DD / ours | engine solvers | engine total | Knuth from scratch |");
    let _ = writeln!(md, "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|");
    let gens: Vec<&RunOut> = runs.iter().filter(|r| r.set == "gen").collect();
    let of_size = |n: usize| -> Vec<&RunOut> { gens.iter().copied().filter(|r| r.name.starts_with(&format!("ent_a{n}_"))).collect() };
    for walk in ["random", "targeted"] {
        for &n in &sizes {
            let rs: Vec<&RunOut> = of_size(n).into_iter().filter(|r| r.walk == walk).collect();
            if rs.is_empty() {
                continue;
            }
            let ev = || rs.iter().flat_map(|r| r.rows.iter());
            let dd = med(ev().map(|e| e.dd_s));
            let ours = med(ev().map(|e| e.ours_s));
            let ratio = med(ev().map(|e| e.dd_s / e.ours_s.max(1e-9)));
            let row = json!({
                "walk": walk, "access": n, "routers": rs[0].routers, "nets": rs.len(), "events": ev().count(),
                "events_with_removals": ev().filter(|e| e.removed > 0).count(),
                "events_with_rule_changes": ev().filter(|e| e.removed + e.added > 0).count(),
                "rules_median": med(rs.iter().map(|r| r.rules as f64)),
                "rule_changes_median": med(ev().map(|e| (e.removed + e.added) as f64)),
                "rule_changes_max": ev().map(|e| e.removed + e.added).max().unwrap_or(0),
                "values_changed_median": med(ev().map(|e| e.facts_changed as f64)),
                "values_changed_max": ev().map(|e| e.facts_changed).max().unwrap_or(0),
                "dd_update_s": {"median": dd, "p90": p90(ev().map(|e| e.dd_s)), "max": ev().map(|e| e.dd_s).fold(0.0, f64::max)},
                "ours_sum_solver_s": {"median": ours, "p90": p90(ev().map(|e| e.ours_s)), "max": ev().map(|e| e.ours_s).fold(0.0, f64::max)},
                "dd_over_ours_median": ratio,
                "engine_solvers_s": {"median": med(ev().map(|e| e.engine_solvers_s)), "p90": p90(ev().map(|e| e.engine_solvers_s))},
                "engine_total_s": {"median": med(ev().map(|e| e.engine_total_s)), "p90": p90(ev().map(|e| e.engine_total_s))},
                "knuth_scratch_per_event_s": {"median": med(ev().map(|e| e.knuth_s))},
            });
            let _ = writeln!(
                md,
                "| {walk} | {} | {n} | {} | {} | {} / {} | {:.0} | {:.0} / {} | {:.0} / {} | {} ({}) | {} ({}) | {:.0}x | {} ({}) | {} ({}) | {} |",
                rs[0].routers,
                rs.len(),
                ev().count(),
                row["events_with_removals"],
                row["events_with_rule_changes"],
                row["rules_median"].as_f64().unwrap(),
                row["rule_changes_median"].as_f64().unwrap(),
                row["rule_changes_max"],
                row["values_changed_median"].as_f64().unwrap(),
                row["values_changed_max"],
                ms(dd),
                ms(row["dd_update_s"]["p90"].as_f64().unwrap()),
                ms(ours),
                ms(row["ours_sum_solver_s"]["p90"].as_f64().unwrap()),
                ratio,
                ms(row["engine_solvers_s"]["median"].as_f64().unwrap()),
                ms(row["engine_solvers_s"]["p90"].as_f64().unwrap()),
                ms(row["engine_total_s"]["median"].as_f64().unwrap()),
                ms(row["engine_total_s"]["p90"].as_f64().unwrap()),
                ms(row["knuth_scratch_per_event_s"]["median"].as_f64().unwrap()),
            );
            js_sizes.push(row);
        }
    }
    let _ = writeln!(md, "\n## From scratch (generated networks, level C2; medians over all runs of a size)\n");
    let _ = writeln!(md, "| routers | facts | rules | engine build (routing + reach + rules + both solvers) | ours: incremental solver, all rules | ours: Knuth batch | DD: load all rules to fixpoint | DD / Knuth |");
    let _ = writeln!(md, "|---:|---:|---:|---:|---:|---:|---:|---:|");
    let mut js_scratch = Vec::new();
    for &n in &sizes {
        let rs = of_size(n);
        if rs.is_empty() {
            continue;
        }
        let sc = json!({
            "access": n, "routers": rs[0].routers, "runs": rs.len(),
            "facts_median": med(rs.iter().map(|r| r.facts as f64)),
            "rules_median": med(rs.iter().map(|r| r.rules as f64)),
            "engine_build_s": med(rs.iter().map(|r| r.engine_build_s)),
            "ours_incremental_solver_s": med(rs.iter().map(|r| r.ours_scratch_s)),
            "knuth_s": med(rs.iter().map(|r| r.knuth_scratch_s)),
            "dd_s": med(rs.iter().map(|r| r.dd_scratch_s)),
        });
        let f = |k: &str| sc[k].as_f64().unwrap();
        let _ = writeln!(
            md,
            "| {} | {:.0} | {:.0} | {} | {} | {} | {} | {:.0}x |",
            rs[0].routers,
            f("facts_median"),
            f("rules_median"),
            ms(f("engine_build_s")),
            ms(f("ours_incremental_solver_s")),
            ms(f("knuth_s")),
            ms(f("dd_s")),
            f("dd_s") / f("knuth_s").max(1e-9)
        );
        js_scratch.push(sc);
    }
    // only events that change at least one rule (both walks pooled): both systems have work to do
    let _ = writeln!(md, "\n## Events that change at least one rule (generated networks, C2, both walks pooled)\n");
    let _ = writeln!(
        md,
        "Events with no rule change cost DD an empty epoch and our solver an empty commit; a deployment would skip both, \
         so this table is the like-for-like one. *network + DD* is `engine_network_s + dd_s`: the engine with DD in \
         place of our solvers (sum values only; the max values would come on top).\n"
    );
    let _ = writeln!(md, "| routers | events | with removals | +/- rules (median / max) | values changed (median / max) | DD update | ours (our solver, same rule) | DD / ours | engine solvers | engine total | network + DD |");
    let _ = writeln!(md, "|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|");
    let mut js_changed = Vec::new();
    for &n in &sizes {
        let rs = of_size(n);
        let ev: Vec<&EvRow> = rs.iter().flat_map(|r| r.rows.iter()).filter(|e| e.removed + e.added > 0).collect();
        if ev.is_empty() {
            continue;
        }
        let row = json!({
            "access": n, "routers": rs[0].routers, "events": ev.len(),
            "events_with_removals": ev.iter().filter(|e| e.removed > 0).count(),
            "rule_changes_median": med(ev.iter().map(|e| (e.removed + e.added) as f64)),
            "rule_changes_max": ev.iter().map(|e| e.removed + e.added).max().unwrap_or(0),
            "values_changed_median": med(ev.iter().map(|e| e.facts_changed as f64)),
            "values_changed_max": ev.iter().map(|e| e.facts_changed).max().unwrap_or(0),
            "dd_update_s": {"median": med(ev.iter().map(|e| e.dd_s)), "p90": p90(ev.iter().map(|e| e.dd_s))},
            "ours_sum_solver_s": {"median": med(ev.iter().map(|e| e.ours_s)), "p90": p90(ev.iter().map(|e| e.ours_s))},
            "dd_over_ours_median": med(ev.iter().map(|e| e.dd_s / e.ours_s.max(1e-9))),
            "engine_solvers_s": {"median": med(ev.iter().map(|e| e.engine_solvers_s))},
            "engine_total_s": {"median": med(ev.iter().map(|e| e.engine_total_s))},
            "engine_network_plus_dd_s": {"median": med(ev.iter().map(|e| e.engine_network_s + e.dd_s))},
        });
        let g = |a: &str, b: &str| row[a][b].as_f64().unwrap();
        let _ = writeln!(
            md,
            "| {} | {} | {} | {:.0} / {} | {:.0} / {} | {} ({}) | {} ({}) | {:.0}x | {} | {} | {} |",
            rs[0].routers,
            ev.len(),
            row["events_with_removals"],
            row["rule_changes_median"].as_f64().unwrap(),
            row["rule_changes_max"],
            row["values_changed_median"].as_f64().unwrap(),
            row["values_changed_max"],
            ms(g("dd_update_s", "median")),
            ms(g("dd_update_s", "p90")),
            ms(g("ours_sum_solver_s", "median")),
            ms(g("ours_sum_solver_s", "p90")),
            row["dd_over_ours_median"].as_f64().unwrap(),
            ms(g("engine_solvers_s", "median")),
            ms(g("engine_total_s", "median")),
            ms(g("engine_network_plus_dd_s", "median")),
        );
        js_changed.push(row);
    }
    // update time against the size of the change (all generated events that change a rule)
    let _ = writeln!(md, "\n## Update time by number of values changed (all generated events that change a rule)\n");
    let _ = writeln!(md, "| values changed | events | +/- rules (median) | DD update (median) | ours (median) | DD / ours (median) | Knuth from scratch (median) |");
    let _ = writeln!(md, "|---|---:|---:|---:|---:|---:|---:|");
    let all: Vec<&EvRow> = gens.iter().flat_map(|r| r.rows.iter()).filter(|e| e.removed + e.added > 0).collect();
    let mut js_buckets = Vec::new();
    for (lo, hi, label) in [(0u64, 0u64, "0"), (1, 3, "1-3"), (4, 30, "4-30"), (31, 300, "31-300"), (301, u64::MAX, "> 300")] {
        let ev: Vec<&EvRow> = all.iter().copied().filter(|e| e.facts_changed >= lo && e.facts_changed <= hi).collect();
        if ev.is_empty() {
            continue;
        }
        let (dd, ours) = (med(ev.iter().map(|e| e.dd_s)), med(ev.iter().map(|e| e.ours_s)));
        let ratio = med(ev.iter().map(|e| e.dd_s / e.ours_s.max(1e-9)));
        let rc = med(ev.iter().map(|e| (e.removed + e.added) as f64));
        let kn = med(ev.iter().map(|e| e.knuth_s));
        let _ = writeln!(md, "| {label} | {} | {rc:.0} | {} | {} | {ratio:.0}x | {} |", ev.len(), ms(dd), ms(ours), ms(kn));
        js_buckets.push(json!({"values_changed": label, "events": ev.len(), "rule_changes_median": rc,
                               "dd_update_s_median": dd, "ours_sum_solver_s_median": ours, "dd_over_ours_median": ratio,
                               "knuth_scratch_s_median": kn}));
    }
    // retractions vs insertions (all generated events that change a rule)
    let _ = writeln!(md, "\n## Rule removals vs insertions (all generated events that change a rule)\n");
    let _ = writeln!(md, "| events | n | values changed (median) | DD update (median) | ours (median) | DD / ours (median) |");
    let _ = writeln!(md, "|---|---:|---:|---:|---:|---:|");
    let mut js_retract = Vec::new();
    let groups: [(&str, fn(&EvRow) -> bool); 3] = [
        ("with removals", |e| e.removed > 0),
        ("removals only", |e| e.removed > 0 && e.added == 0),
        ("insertions only", |e| e.removed == 0),
    ];
    for (label, keep) in groups {
        let ev: Vec<&EvRow> = all.iter().copied().filter(|e| keep(e)).collect();
        if ev.is_empty() {
            continue;
        }
        let (dd, ours) = (med(ev.iter().map(|e| e.dd_s)), med(ev.iter().map(|e| e.ours_s)));
        let ratio = med(ev.iter().map(|e| e.dd_s / e.ours_s.max(1e-9)));
        let vc = med(ev.iter().map(|e| e.facts_changed as f64));
        let _ = writeln!(md, "| {label} | {} | {vc:.0} | {} | {} | {ratio:.0}x |", ev.len(), ms(dd), ms(ours));
        js_retract.push(json!({"events": label, "n": ev.len(), "values_changed_median": vc,
                               "dd_update_s_median": dd, "ours_sum_solver_s_median": ours, "dd_over_ours_median": ratio}));
    }
    // by event kind, largest size, events that change a rule
    if let Some(&n) = sizes.iter().max() {
        let rs = of_size(n);
        if !rs.is_empty() {
            let _ = writeln!(md, "\n## By event kind ({} routers, events that change a rule, both walks)\n", rs[0].routers);
            let _ = writeln!(md, "| kind | events | rules removed (median) | rules added (median) | values changed (median) | DD update | ours (our solver, same rule) | engine total |");
            let _ = writeln!(md, "|---|---:|---:|---:|---:|---:|---:|---:|");
            for k in ["fail", "restore", "cost", "cost_restore"] {
                let ev: Vec<&EvRow> = rs.iter().flat_map(|r| r.rows.iter()).filter(|e| e.kind == k && e.removed + e.added > 0).collect();
                if ev.is_empty() {
                    continue;
                }
                let _ = writeln!(
                    md,
                    "| {k} | {} | {:.0} | {:.0} | {:.0} | {} | {} | {} |",
                    ev.len(),
                    med(ev.iter().map(|e| e.removed as f64)),
                    med(ev.iter().map(|e| e.added as f64)),
                    med(ev.iter().map(|e| e.facts_changed as f64)),
                    ms(med(ev.iter().map(|e| e.dd_s))),
                    ms(med(ev.iter().map(|e| e.ours_s))),
                    ms(med(ev.iter().map(|e| e.engine_total_s)))
                );
            }
        }
    }
    let bad: Vec<String> = runs.iter().filter(|r| !run_ok(r)).flat_map(|r| r.examples.iter().map(move |e| format!("{} {} {}: {e}", r.name, r.level, r.walk))).collect();
    if !bad.is_empty() {
        let _ = writeln!(md, "\n## Differences\n");
        for b in &bad {
            let _ = writeln!(md, "- {b}");
        }
    }
    std::fs::write(format!("{out}/summary.md"), &md).map_err(|e| e.to_string())?;
    let js = json!({
        "versions": {"differential-dataflow": "0.26.1", "timely": "0.32.0", "workers": 1},
        "repeat": repeat,
        "all_exact": all_ok,
        "runs": runs.len(),
        "events": runs.iter().map(|r| r.rows.len()).sum::<usize>(),
        "update": js_sizes,
        "scratch": js_scratch,
        "update_rule_changing_events": js_changed,
        "update_by_values_changed": js_buckets,
        "update_removals_vs_insertions": js_retract,
        "differences": bad,
    });
    std::fs::write(format!("{out}/summary.json"), serde_json::to_string_pretty(&js).unwrap()).map_err(|e| e.to_string())?;
    print!("{md}");
    if all_ok { Ok(()) } else { Err("some values differ (see summary.md)".into()) }
}

// ------------------------------------------------------------------ staged lies
struct LieRow {
    net: String,
    lie: String,
    removed: usize,
    added: usize,
    init_added: usize,
    dd_s: f64,
    dd_back_s: f64,
    ours_s: f64,
    exact: bool,
    back_exact: bool,
}

type Key = (String, Vec<String>, i64);

fn lies_run(name: &str, net: &Network, per: usize) -> (Vec<LieRow>, Vec<String>) {
    let (name, net) = (name.to_string(), net.clone());
    timely::execute_directly(move |worker| {
        let mut ex = Vec::new();
        let mut a = Analyzer::new(&net, "C2");
        let att = a.attacker_fact();
        let cur = a.live_rules();
        let mut d = dd::Dd::new(worker, max_sem());
        d.init.insert((att, 0));
        for r in &cur {
            d.rules.insert(rec(r));
        }
        d.step(worker);
        d.absorb();
        let mut names: Vec<String> = a.facts.iter().map(|&f| a.canon(f)).collect();
        let n0 = names.len();
        let mut id_of: HashMap<String, u32> = names.iter().enumerate().map(|(i, n)| (n.clone(), i as u32)).collect();
        let key = |names: &[String], h: u32, body: &[u32], w: i64| -> Key {
            let mut b: Vec<String> = body.iter().map(|&x| names[x as usize].clone()).collect();
            b.sort();
            (names[h as usize].clone(), b, w)
        };
        let mut s0: HashMap<Key, Vec<dd::RuleRec>> = HashMap::new();
        for r in &cur {
            s0.entry(key(&names, r.1, &r.2, r.3)).or_default().push(rec(r));
        }
        let mut next_rid = cur.iter().map(|r| r.0).max().unwrap_or(0) + 1;
        let sigma0: Vec<i64> = a.solvers[si()].val.clone();
        let check = |d: &dd::Dd, names: &[String], want: &std::collections::BTreeMap<String, i64>, ex: &mut Vec<String>, what: &str| -> bool {
            match d.values() {
                Err(e) => {
                    ex.push(format!("{what}: DD output is not a function: {e}"));
                    false
                }
                Ok(m) => {
                    let got: std::collections::BTreeMap<String, i64> = m.iter().map(|(&f, &v)| (names[f as usize].clone(), v)).collect();
                    if &got != want {
                        let diff = got.iter().filter(|(k, v)| want.get(*k) != Some(v)).map(|(k, _)| k.clone()).chain(
                            want.keys().filter(|k| !got.contains_key(*k)).cloned()).take(3).collect::<Vec<_>>();
                        ex.push(format!("{what}: differs at {diff:?}"));
                        false
                    } else {
                        true
                    }
                }
            }
        };
        let base_want: std::collections::BTreeMap<String, i64> =
            sigma0.iter().enumerate().filter(|(_, v)| **v != INF).map(|(i, &v)| (names[i].clone(), v)).collect();
        if !check(&d, &names, &base_want, &mut ex, &format!("{name} sigma0")) {
            return (Vec::new(), ex);
        }
        let mut lies = Vec::new();
        for r in a.ctrl.clone() {
            if a.value(Fact::Ctrl(r as u32), 0) != INF {
                for (n, ch) in a.lie_menu(r) {
                    lies.push((r, n, ch));
                }
            }
        }
        let step = (lies.len() / per.max(1)).max(1);
        let mut rows = Vec::new();
        for (r, lname, ch) in lies.into_iter().step_by(step).take(per) {
            let sys = staged_system(&a, r, &lname, &ch).expect("controllable");
            let want = staged_full_values(&a, r, &lname, &ch).expect("controllable")[si()].clone();
            let map: Vec<u32> = sys
                .names
                .iter()
                .map(|n| {
                    *id_of.entry(n.clone()).or_insert_with(|| {
                        names.push(n.clone());
                        (names.len() - 1) as u32
                    })
                })
                .collect();
            let mut s1: HashMap<Key, Vec<(u32, Vec<u32>, i64)>> = HashMap::new();
            for x in &sys.rules {
                let (h, b) = (map[x.head as usize], x.body.iter().map(|&y| map[y as usize]).collect::<Vec<u32>>());
                s1.entry(key(&names, h, &b, x.w)).or_default().push((h, b, x.w));
            }
            let (mut removed, mut added) = (Vec::new(), Vec::new());
            for (k, recs) in &s0 {
                let keep = s1.get(k).map_or(0, |v| v.len());
                removed.extend(recs.iter().skip(keep).cloned());
            }
            for (k, v) in &s1 {
                let have = s0.get(k).map_or(0, |x| x.len());
                for (h, b, w) in v.iter().skip(have) {
                    added.push((next_rid, *h, b.clone(), *w));
                    next_rid += 1;
                }
            }
            let init_add: Vec<(u32, i64)> = sys.init[si()].iter().map(|&(f, v)| (map[f as usize], v)).filter(|&(f, _)| f != att).collect();
            let t = Instant::now();
            for x in &removed {
                d.rules.remove(x.clone());
            }
            for x in &added {
                d.rules.insert(x.clone());
            }
            for &x in &init_add {
                d.init.insert(x);
            }
            d.step(worker);
            let dd_s = t.elapsed().as_secs_f64();
            d.absorb();
            let exact = check(&d, &names, &want, &mut ex, &format!("{name} {lname}"));
            let t = Instant::now();
            for x in &added {
                d.rules.remove(x.clone());
            }
            for x in &removed {
                d.rules.insert(x.clone());
            }
            for &x in &init_add {
                d.init.remove(x);
            }
            d.step(worker);
            let dd_back_s = t.elapsed().as_secs_f64();
            d.absorb();
            let back_exact = check(&d, &names, &base_want, &mut ex, &format!("{name} {lname} (lie taken back)"));
            let t = Instant::now();
            let _ = a.whatif_lie(r, &lname, &ch, false, false);
            let ours_s = t.elapsed().as_secs_f64();
            rows.push(LieRow { net: name.clone(), lie: lname, removed: removed.len(), added: added.len(), init_added: init_add.len(), dd_s,
                               dd_back_s, ours_s, exact, back_exact });
        }
        let _ = n0;
        (rows, ex)
    })
}

fn cmd_lies(args: &[String]) -> Result<(), String> {
    let per: usize = arg(args, "--lies").and_then(|x| x.parse().ok()).unwrap_or(5);
    let sizes: Vec<usize> = arg(args, "--sizes")
        .unwrap_or_else(|| "8,16,32".into())
        .split(',')
        .filter(|x| !x.trim().is_empty())
        .map(|x| x.trim().parse().map_err(|_| format!("bad size {x}")))
        .collect::<Result<_, _>>()?;
    let default_out = if max_sem() { "results/bl_ddflow/max/lies" } else { "results/bl_ddflow/lies" };
    let out = arg(args, "--out").unwrap_or_else(|| default_out.into());
    std::fs::create_dir_all(&out).map_err(|e| e.to_string())?;
    let mut paths: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i].starts_with("--") {
            i += 2;
            continue;
        }
        paths.push(args[i].clone());
        i += 1;
    }
    if paths.is_empty() {
        paths.push("tests/golden/nets".into());
    }
    let mut nets: Vec<(String, Network)> = Vec::new();
    for f in nets_in(&paths)? {
        nets.push((stem(&f), model::load(&f)?));
    }
    for &a in &sizes {
        let o = ospfag::generate::Opts { seed: 1, n_access: a, acl_mode: "planted".into(), weak_frac: 0.4, n_sessions: 8, ..Default::default() };
        nets.push((format!("gen_a{a}_planted_s1"), model::from_value(&ospfag::generate::enterprise(&o)?)?));
    }
    let (mut rows, mut ex) = (Vec::new(), Vec::new());
    for (name, net) in &nets {
        let (r, e) = lies_run(name, net, per);
        if !r.is_empty() {
            eprintln!("{name}: {} lies, exact {}, taken back exactly {}", r.len(), r.iter().filter(|x| x.exact).count(),
                      r.iter().filter(|x| x.back_exact).count());
        }
        rows.extend(r);
        ex.extend(e);
    }
    let mut csv = String::from("network,lie,rules_removed,rules_added,initial_values_added,dd_lie_s,dd_back_s,ours_whatif_s,exact,back_exact\n");
    for r in &rows {
        let _ = writeln!(csv, "{},\"{}\",{},{},{},{:.6},{:.6},{:.6},{},{}", r.net, r.lie.replace('"', "'"), r.removed, r.added, r.init_added,
                         r.dd_s, r.dd_back_s, r.ours_s, r.exact, r.back_exact);
    }
    std::fs::write(format!("{out}/lies.csv"), csv).map_err(|e| e.to_string())?;
    let rule = if max_sem() { "max" } else { "sum" };
    let ok = rows.iter().filter(|r| r.exact).count();
    let back = rows.iter().filter(|r| r.back_exact).count();
    let mut md = String::new();
    let _ = writeln!(md, "# BL7: staged own-link lies in Differential Dataflow ({rule} rule)\n");
    let _ = writeln!(md, "Written by `bl-ddflow lies`. For each lie, DD gets the difference between the sigma0 rules and the sigma1 system of \
                          ospfag's staged batch (rules removed and added, plus the sigma0 privileges carried in as initial values), and must \
                          give the staged batch values; then the difference is taken back and DD must give sigma0 again. Times in ms; \
                          *ours* is a full what-if of the lie (`whatif_lie`: routing, reach, rules, both solvers, every goal, undo).\n");
    let _ = writeln!(md, "{} networks with lies, {} lies: DD equal to the staged batch for {ok}, back to sigma0 exactly for {back}.\n",
                     rows.iter().map(|r| r.net.as_str()).collect::<std::collections::BTreeSet<_>>().len(), rows.len());
    let _ = writeln!(md, "| networks | lies | rules removed / added (median) | DD lie (median) | DD back (median) | ours, whole what-if (median) |");
    let _ = writeln!(md, "|---|---:|---:|---:|---:|---:|");
    for (label, f) in [("golden", Box::new(|r: &&LieRow| !r.net.starts_with("gen_")) as Box<dyn Fn(&&LieRow) -> bool>),
                       ("generated", Box::new(|r: &&LieRow| r.net.starts_with("gen_")))] {
        let rs: Vec<&LieRow> = rows.iter().filter(|r| f(r)).collect();
        if rs.is_empty() {
            continue;
        }
        let _ = writeln!(md, "| {label} | {} | {:.0} / {:.0} | {} | {} | {} |", rs.len(), med(rs.iter().map(|r| r.removed as f64)),
                         med(rs.iter().map(|r| r.added as f64)), ms(med(rs.iter().map(|r| r.dd_s))), ms(med(rs.iter().map(|r| r.dd_back_s))),
                         ms(med(rs.iter().map(|r| r.ours_s))));
    }
    if !ex.is_empty() {
        let _ = writeln!(md, "\n## Differences\n");
        for e in &ex {
            let _ = writeln!(md, "- {e}");
        }
    }
    std::fs::write(format!("{out}/summary.md"), &md).map_err(|e| e.to_string())?;
    println!("{md}");
    if ok == rows.len() && back == rows.len() && ex.is_empty() { Ok(()) } else { Err("differences found (see summary.md)".into()) }
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(i) = args.iter().position(|a| a == "--sem") {
        match args.get(i + 1).map(String::as_str) {
            Some("sum") => {}
            Some("max") => MAX.store(true, Ordering::Relaxed),
            _ => {
                eprintln!("error: --sem must be sum or max");
                std::process::exit(2);
            }
        }
        args.drain(i..i + 2);
    }
    let r = match args.first().map(String::as_str) {
        Some("check") => cmd_check(&args[1..]),
        Some("bench") => cmd_bench(&args[1..]),
        Some("lies") => cmd_lies(&args[1..]),
        _ => Err("usage: bl-ddflow check NET.json|DIR... [--levels L,..] [--events N] [--seed S] [--walk targeted|random] [--no-retract]\n       bl-ddflow bench [--sizes 4,8,16,32,64] [--seeds 3] [--events 40] [--repeat R] [--golden DIR|none] [--golden-events 12] [--out DIR]".into()),
    };
    if let Err(e) = r {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

