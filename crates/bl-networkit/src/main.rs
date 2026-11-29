//! bl-networkit (baseline BL4): NetworKit's dynamic shortest paths against our incremental SPF
//! (`ospfag::routing::{compute, update}`), on the routing graph only.
//!
//!   bl-networkit check [--sizes 4,8,16,32,64,128,256] [--seeds 1,2,3] [--no-real] [--events 40] [--repeats 1]
//!       distances of every NetworKit class against ours after every event; writes only
//!       <out>/check_log.txt; exit code 1 if DynAPSP (with rebuilds) or static APSP differs from
//!       ours anywhere, or our update differs from our compute. DynDijkstra's differences are
//!       counted and printed but do not set the exit code: they are a NetworKit 11.3 error
//!       (baselines/networkit/dyndijkstra_bug.py reproduces it on a 14-node graph).
//!   bench [same options, --repeats 3] [--out results/bl_networkit]
//!       the same comparison plus timing (minimum of the repeats); writes <out>/events.csv,
//!       summary.md, summary.json, bench_log.txt and runs/<network>.{in,out}.json
//!
//! The routing graph: one arc per direction of each usable link, weight cost_ab for a->b and
//! cost_ba for b->a. Router index = order of `net.routers.keys()`. The events are the same for
//! both sides: we apply them to the `Network`; NetworKit gets the resulting arc changes.

mod nk;
mod report;

use ospfag::generate::{self, Rng};
use ospfag::model::{self, Attr, Change, Network, INF};
use ospfag::routing;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Base seed of the event generator (mixed with the network name), fixed so runs repeat exactly.
pub const EVENT_SEED: u64 = 4;
/// Real maps: one file per map (the routing graph does not depend on filters or seeds).
pub const REAL_SUFFIX: &str = "_policy_s1.json";
/// The distance matrices the adapter writes per state, in this order. DynDijkstra = long-lived
/// instances; DynDijkstra-fresh = new instances on the graph just before the event.
pub const CLASSES: [&str; 4] = ["DynDijkstra", "DynAPSP", "APSP", "DynDijkstra-fresh"];

pub struct Log(Option<std::fs::File>);
impl Log {
    pub fn line(&mut self, s: &str) {
        println!("{s}");
        if let Some(f) = self.0.as_mut() {
            let _ = writeln!(f, "{s}");
        }
    }
}

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned())
}

fn list<T: std::str::FromStr>(s: &str) -> Vec<T> {
    s.split(',').filter_map(|x| x.trim().parse().ok()).collect()
}

// ------------------------------------------------------------------ networks
pub struct NetInfo {
    pub name: String,
    pub family: &'static str, // enterprise | rocketfuel | zoo
    pub n_access: Option<usize>,
    pub seed: Option<u64>,
    pub routers: usize,
    pub links: usize,
    pub arcs: usize,
}

fn networks(root: &Path, sizes: &[usize], seeds: &[u64], real: bool) -> Result<Vec<(NetInfo, Network)>, String> {
    let mut v = Vec::new();
    for &a in sizes {
        for &s in seeds {
            let o = generate::Opts { seed: s, n_access: a, acl_mode: "planted".into(), ..Default::default() };
            let net = model::from_value(&generate::enterprise(&o)?)?;
            let info = NetInfo {
                name: format!("ent-a{a}-s{s}"),
                family: "enterprise",
                n_access: Some(a),
                seed: Some(s),
                routers: 0,
                links: 0,
                arcs: 0,
            };
            v.push((info, net));
        }
    }
    if real {
        let dir = root.join("inputs").join("real");
        let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.file_name().is_some_and(|f| f.to_string_lossy().ends_with(REAL_SUFFIX)))
            .collect();
        files.sort();
        for p in files {
            let net = model::load(&p.to_string_lossy())?;
            let f = p.file_name().unwrap().to_string_lossy().to_string();
            let name = f.trim_end_matches(REAL_SUFFIX).to_string();
            let family = if name.starts_with("rf-") { "rocketfuel" } else { "zoo" };
            v.push((NetInfo { name, family, n_access: None, seed: None, routers: 0, links: 0, arcs: 0 }, net));
        }
    }
    for (info, net) in v.iter_mut() {
        info.routers = net.routers.len();
        info.links = net.links.len();
        info.arcs = 2 * net.links.iter().filter(|l| l.usable()).count();
    }
    Ok(v)
}

// ------------------------------------------------------------------ events
pub struct Ev {
    pub label: &'static str,
    pub changes: Vec<Change>,
}

fn fnv1a(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// Pairs of events, each pair putting the network back as it was: fail a link then repair it;
/// set one direction's cost to a random value in 1..=65535 then restore it; set it to 1 then
/// restore it. The three kinds take turns; links and directions are drawn at random.
fn make_events(net: &Network, name: &str, count: usize) -> Vec<Ev> {
    let mut rng = Rng::new(EVENT_SEED ^ fnv1a(name));
    let cand: Vec<usize> = (0..net.links.len()).filter(|&i| net.links[i].usable()).collect();
    let mut evs = Vec::new();
    let mut k = 0usize;
    while evs.len() < count && !cand.is_empty() {
        let li = *rng.choice(&cand);
        let l = &net.links[li];
        if k % 3 == 0 {
            evs.push(Ev { label: "fail", changes: vec![(li, Attr::Up(false))] });
            evs.push(Ev { label: "repair", changes: vec![(li, Attr::Up(true))] });
        } else {
            let ab = rng.random() < 0.5;
            let c = if k % 3 == 1 { rng.randint(1, 65535) } else { 1 };
            let (set, back) = if ab {
                (Attr::CostAb(c), Attr::CostAb(l.cost_ab))
            } else {
                (Attr::CostBa(c), Attr::CostBa(l.cost_ba))
            };
            let (a, b) = if k % 3 == 1 { ("cost_random", "restore_random") } else { ("cost_one", "restore_one") };
            evs.push(Ev { label: a, changes: vec![(li, set)] });
            evs.push(Ev { label: b, changes: vec![(li, back)] });
        }
        k += 1;
    }
    evs.truncate(count);
    evs
}

/// Arc changes between two adjacency lists: (u, v, old weight, new weight), None = no arc.
type ArcChange = (usize, usize, Option<i64>, Option<i64>);

fn arc_diff(old: &[Vec<(usize, i64)>], new: &[Vec<(usize, i64)>]) -> Vec<ArcChange> {
    let mut out = Vec::new();
    for u in 0..old.len() {
        let a: BTreeMap<usize, i64> = old[u].iter().copied().collect();
        let b: BTreeMap<usize, i64> = new[u].iter().copied().collect();
        for (&v, &w) in &a {
            match b.get(&v) {
                None => out.push((u, v, Some(w), None)),
                Some(&w2) if w2 != w => out.push((u, v, Some(w), Some(w2))),
                _ => {}
            }
        }
        for (&v, &w) in &b {
            if !a.contains_key(&v) {
                out.push((u, v, None, Some(w)));
            }
        }
    }
    out
}

fn change_kind(ch: &[ArcChange]) -> String {
    let mut ks: Vec<&str> = ch
        .iter()
        .map(|&(_, _, o, n)| match (o, n) {
            (None, _) => "add",
            (_, None) => "remove",
            (Some(o), Some(n)) if n > o => "increase",
            _ => "decrease",
        })
        .collect();
    ks.sort();
    ks.dedup();
    if ks.is_empty() { "none".into() } else { ks.join("+") }
}

// ------------------------------------------------------------------ one network
/// One row of events.csv.
pub struct Row {
    pub net: usize,
    pub event: usize,
    pub label: &'static str,
    pub change: String,
    pub arcs_changed: usize,
    pub changed_distances: usize,
    pub nk_dd_ms: f64,
    pub nk_ap_ms: f64,
    pub nk_ap_rebuilt: bool,
    pub nk_scratch_ms: f64,
    pub ours_upd_ms: f64,
    pub ours_cmp_ms: f64,
    pub diff: [usize; 4], // distance differences, in the order of `CLASSES`
    pub small: [usize; 4], // of those, NetworKit's value is below ours (or finite where ours is INF)
    pub ours_dist_diff: usize, // our update vs our compute, distances
    pub ours_equal: bool, // our update == our compute (distances, next hops and adjacency)
}

pub struct NetResult {
    pub info: NetInfo,
    pub states: usize,         // start state + one per event
    pub start_diff: [usize; 4], // differences in the start state
    pub start_small: [usize; 4],
    pub nk_init_ms: [f64; 3],  // DynDijkstra (n instances, run), DynAPSP run, static APSP run
    pub empty_calls_ms: f64,   // n updateBatch([]) calls: Python-to-C++ call cost
    pub ours_compute0_ms: f64,
    pub non_integral: u64,
    pub unreachable: usize, // unreachable (source, target) pairs over all compared states, ours
    pub versions: Value,
    pub probe: Value,
    pub image_id: String,
}

fn ms(d: std::time::Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

fn nk_min(reps: &[Value], f: impl Fn(&Value) -> f64) -> f64 {
    reps.iter().map(f).fold(f64::INFINITY, f64::min)
}

/// (differences, of which NetworKit's value is too small) for one n*n matrix in the distance file.
fn count_diffs(bytes: &[u8], off: usize, ours: &[i64], log: &mut Log, what: &str, shown: &mut usize) -> (usize, usize) {
    let n = (ours.len() as f64).sqrt() as usize;
    let (mut d, mut small) = (0, 0);
    for (i, &o) in ours.iter().enumerate() {
        let p = off + 4 * i;
        let v = i32::from_le_bytes(bytes[p..p + 4].try_into().unwrap());
        let ok = if o == INF { v == -1 } else { v >= 0 && v as i64 == o };
        if !ok {
            d += 1;
            if v >= 0 && (o == INF || (v as i64) < o) {
                small += 1;
            }
            if *shown < 5 {
                *shown += 1;
                let ov = if o == INF { "unreachable".to_string() } else { o.to_string() };
                log.line(&format!("    DIFF {what}: s={} t={} ours={ov} networkit={v}", i / n, i % n));
            }
        }
    }
    (d, small)
}

fn run_net(
    k: usize,
    info: NetInfo,
    net0: &Network,
    nevents: usize,
    repeats: usize,
    nkd: &nk::Nk,
    runs: &Path,
    log: &mut Log,
    rows: &mut Vec<Row>,
) -> Result<NetResult, String> {
    let pos: HashMap<String, usize> = net0.routers.keys().enumerate().map(|(i, r)| (r.clone(), i)).collect();
    let idx = |s: &str| pos[s];
    let n = net0.routers.len();
    let events = make_events(net0, &info.name, nevents);
    let ne = events.len();

    // ours: replay the events `repeats` times; keep the minimum time, and from the first pass
    // the distances after every event, the arc changes and our own update-vs-compute check
    let mut upd_ms = vec![f64::INFINITY; ne];
    let mut cmp_ms = vec![f64::INFINITY; ne];
    let mut compute0_ms = f64::INFINITY;
    let mut dists: Vec<Vec<i64>> = Vec::with_capacity(ne + 1);
    let mut arcs0: Vec<Vec<(usize, i64)>> = Vec::new();
    let mut arc_changes: Vec<Vec<ArcChange>> = Vec::with_capacity(ne);
    let mut changed: Vec<usize> = Vec::with_capacity(ne);
    let mut ours_eq: Vec<(usize, bool)> = Vec::with_capacity(ne);
    for rep in 0..repeats {
        let mut net = net0.clone();
        let t = Instant::now();
        let mut cur = routing::compute(&net, &idx);
        compute0_ms = compute0_ms.min(ms(t.elapsed()));
        if rep == 0 {
            dists.push(cur.dist.clone());
            arcs0 = cur.adj.clone();
        }
        for (e, ev) in events.iter().enumerate() {
            for ch in &ev.changes {
                net.apply(ch);
            }
            // our update works in place (no copy of the n x n tables); keep the old state for the
            // checks outside the timed region
            let before = if rep == 0 { Some(cur.clone()) } else { None };
            let t = Instant::now();
            let _delta = routing::update_in_place(&mut cur, &net, &idx);
            upd_ms[e] = upd_ms[e].min(ms(t.elapsed()));
            let t = Instant::now();
            let cmp = routing::compute(&net, &idx);
            cmp_ms[e] = cmp_ms[e].min(ms(t.elapsed()));
            if let Some(old) = before {
                arc_changes.push(arc_diff(&old.adj, &cur.adj));
                changed.push(old.dist.iter().zip(&cur.dist).filter(|(a, b)| a != b).count());
                let dd = cur.dist.iter().zip(&cmp.dist).filter(|(a, b)| a != b).count();
                ours_eq.push((dd, cur == cmp));
                dists.push(cur.dist.clone());
            }
        }
    }

    // NetworKit: the same arc changes, in the container
    let arcs: Vec<Value> =
        arcs0.iter().enumerate().flat_map(|(u, row)| row.iter().map(move |&(v, w)| json!([u, v, w]))).collect();
    let evs: Vec<Value> = arc_changes
        .iter()
        .map(|ch| Value::Array(ch.iter().map(|&(u, v, o, w)| json!([u, v, o, w])).collect()))
        .collect();
    let input = json!({"network": info.name, "n": n, "arcs": arcs, "events": evs, "repeats": repeats});
    let inp = runs.join(format!("{}.in.json", info.name));
    let outp = runs.join(format!("{}.out.json", info.name));
    std::fs::write(&inp, serde_json::to_string(&input).unwrap()).map_err(|e| format!("{}: {e}", inp.display()))?;
    let t = Instant::now();
    let bytes = nkd.run(&inp, &outp)?;
    let wall = t.elapsed().as_secs_f64();
    let out: Value = serde_json::from_str(&std::fs::read_to_string(&outp).map_err(|e| e.to_string())?)
        .map_err(|e| format!("{}: {e}", outp.display()))?;
    let reps = out["repeats"].as_array().ok_or("adapter output: no repeats")?.clone();
    let expect = (ne + 1) * CLASSES.len() * n * n * 4;
    if bytes.len() != expect {
        return Err(format!("{}: distance file has {} bytes, expected {expect}", info.name, bytes.len()));
    }

    // compare every distance of every state, for each NetworKit class
    let mut shown = 0usize;
    let mut state_diff = vec![[0usize; 4]; ne + 1];
    let mut state_small = vec![[0usize; 4]; ne + 1];
    for (s, d) in dists.iter().enumerate() {
        for (c, cname) in CLASSES.iter().enumerate() {
            let off = (s * CLASSES.len() + c) * n * n * 4;
            (state_diff[s][c], state_small[s][c]) =
                count_diffs(&bytes, off, d, log, &format!("state {s} {cname}"), &mut shown);
        }
    }
    let ns = |v: &Value| v.as_f64().unwrap_or(f64::NAN) / 1e6;
    for e in 0..ne {
        let ev0 = &reps[0]["events"][e];
        rows.push(Row {
            net: k,
            event: e + 1,
            label: events[e].label,
            change: change_kind(&arc_changes[e]),
            arcs_changed: arc_changes[e].len(),
            changed_distances: changed[e],
            nk_dd_ms: nk_min(&reps, |r| ns(&r["events"][e]["dyndijkstra_ns"])),
            nk_ap_ms: nk_min(&reps, |r| ns(&r["events"][e]["dynapsp_ns"])),
            nk_ap_rebuilt: ev0["dynapsp_rebuilt"].as_bool().unwrap_or(false),
            nk_scratch_ms: nk_min(&reps, |r| ns(&r["events"][e]["apsp_scratch_ns"])),
            ours_upd_ms: upd_ms[e],
            ours_cmp_ms: cmp_ms[e],
            diff: state_diff[e + 1],
            small: state_small[e + 1],
            ours_dist_diff: ours_eq[e].0,
            ours_equal: ours_eq[e].1,
        });
    }
    let r = NetResult {
        states: ne + 1,
        start_diff: state_diff[0],
        start_small: state_small[0],
        nk_init_ms: [
            nk_min(&reps, |r| ns(&r["init_dyndijkstra_ns"])),
            nk_min(&reps, |r| ns(&r["init_dynapsp_ns"])),
            nk_min(&reps, |r| ns(&r["init_apsp_ns"])),
        ],
        empty_calls_ms: nk_min(&reps, |r| ns(&r["empty_batch_calls_ns"])),
        ours_compute0_ms: compute0_ms,
        non_integral: out["non_integral_values"].as_u64().unwrap_or(0),
        unreachable: dists.iter().map(|d| d.iter().filter(|&&x| x == INF).count()).sum(),
        versions: out["versions"].clone(),
        probe: out["probe"].clone(),
        image_id: nkd.image_id.clone(),
        info,
    };
    let tot: [usize; 4] = (0..4)
        .map(|c| state_diff.iter().map(|d| d[c]).sum())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let own = rows.iter().filter(|x| x.net == k && !x.ours_equal).count();
    log.line(&format!(
        "{:<16} routers={:<4} arcs={:<5} events={ne} distances compared per class={} | differences: DynAPSP={} APSP={} DynDijkstra={} DynDijkstra-fresh={} | ours update!=compute events={own} | docker {:.1}s",
        r.info.name,
        n,
        arcs.len(),
        (ne + 1) * n * n,
        tot[1],
        tot[2],
        tot[0],
        tot[3],
        wall
    ));
    Ok(r)
}

fn project_root() -> PathBuf {
    let cwd = std::env::current_dir().unwrap_or_default();
    if cwd.join("baselines").join("networkit").join("Dockerfile").exists() {
        return cwd;
    }
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..")
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("");
    if cmd != "check" && cmd != "bench" {
        eprintln!("usage: bl-networkit check|bench [--sizes 4,8,16,32,64,128,256] [--seeds 1,2,3] [--no-real] [--events 40] [--repeats R] [--out DIR]");
        std::process::exit(2);
    }
    let bench = cmd == "bench";
    let root = project_root();
    let sizes: Vec<usize> = list(&arg(&args, "--sizes").unwrap_or("4,8,16,32,64,128,256".into()));
    let seeds: Vec<u64> = list(&arg(&args, "--seeds").unwrap_or("1,2,3".into()));
    let real = !args.iter().any(|a| a == "--no-real");
    let nevents: usize = arg(&args, "--events").and_then(|x| x.parse().ok()).unwrap_or(40);
    let repeats: usize = arg(&args, "--repeats").and_then(|x| x.parse().ok()).unwrap_or(if bench { 3 } else { 1 }).max(1);
    let out = arg(&args, "--out").map(PathBuf::from).unwrap_or(root.join("results").join("bl_networkit"));
    if let Err(e) = std::fs::create_dir_all(&out) {
        eprintln!("{}: {e}", out.display());
        std::process::exit(2);
    }
    let runs = if bench { out.join("runs") } else { std::env::temp_dir().join("bl-networkit-check") };
    let _ = std::fs::create_dir_all(&runs);
    let logname = if bench { "bench_log.txt" } else { "check_log.txt" };
    let mut log = Log(std::fs::File::create(out.join(logname)).ok());
    let code = match run(&root, &out, &runs, bench, &sizes, &seeds, real, nevents, repeats, &mut log) {
        Ok(true) => 0,
        Ok(false) => 1,
        Err(e) => {
            log.line(&format!("error: {e}"));
            2
        }
    };
    std::process::exit(code);
}

#[allow(clippy::too_many_arguments)]
fn run(
    root: &Path,
    out: &Path,
    runs: &Path,
    bench: bool,
    sizes: &[usize],
    seeds: &[u64],
    real: bool,
    nevents: usize,
    repeats: usize,
    log: &mut Log,
) -> Result<bool, String> {
    let t0 = Instant::now();
    let nets = networks(root, sizes, seeds, real)?;
    log.line(&format!(
        "bl-networkit {}: {} networks, {nevents} events each, {repeats} repeat(s); building image {} and starting the container",
        if bench { "bench" } else { "check" },
        nets.len(),
        nk::IMAGE
    ));
    let nkd = nk::Nk::start(root)?;
    log.line(&format!("image {} id {}", nk::IMAGE, nkd.image_id));
    let mut rows = Vec::new();
    let mut results = Vec::new();
    for (k, (info, net)) in nets.into_iter().enumerate() {
        let r = run_net(k, info, &net, nevents, repeats, &nkd, runs, log, &mut rows)?;
        results.push(r);
    }
    drop(nkd);
    let s = report::Summary::new(&results, &rows);
    for line in s.correctness_lines(&results, &rows) {
        log.line(&line);
    }
    if bench {
        report::write_all(out, &s, &results, &rows, &report::Settings { sizes, seeds, real, nevents, repeats })?;
        log.line(&format!("wrote {}", out.display()));
    }
    let exact = report::bl4_exact(&results, &rows);
    let dd_wrong: usize = rows.iter().map(|r| r.diff[0]).sum::<usize>() + results.iter().map(|r| r.start_diff[0]).sum::<usize>();
    let dd_fresh: usize = rows.iter().filter(|r| r.diff[3] > 0).count();
    log.line(&format!(
        "total {:.1}s; DynAPSP (with rebuilds) and APSP vs ours: {}; DynDijkstra: {dd_wrong} wrong distances, {dd_fresh} events wrong even from a correct state (a NetworKit error, see README)",
        t0.elapsed().as_secs_f64(),
        if exact { "ALL EXACT" } else { "DIFFERENCES FOUND" }
    ));
    Ok(exact)
}
