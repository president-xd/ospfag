//! events.csv, summary.md and summary.json. Every number in them comes from the run.

use crate::{NetInfo, NetResult, Row, CLASSES, EVENT_SEED, REAL_SUFFIX};
use serde_json::{json, Value};
use std::fmt::Write as _;
use std::path::Path;

pub struct Settings<'a> {
    pub sizes: &'a [usize],
    pub seeds: &'a [u64],
    pub real: bool,
    pub nevents: usize,
    pub repeats: usize,
}

// indices into Row::diff (the order of CLASSES)
const DD: usize = 0;
const AP: usize = 1;
const ST: usize = 2;
const FR: usize = 3;

/// The BL4 result: NetworKit's correct dynamic option (DynAPSP, rebuilt for the events it does not
/// support) and static APSP equal ours everywhere, and our update equals our compute.
pub fn bl4_exact(results: &[NetResult], rows: &[Row]) -> bool {
    results.iter().all(|r| r.start_diff[AP] == 0 && r.start_diff[ST] == 0 && r.non_integral == 0)
        && rows.iter().all(row_exact)
}

fn row_exact(r: &Row) -> bool {
    r.diff[AP] == 0 && r.diff[ST] == 0 && r.ours_equal
}

fn med(v: &[f64]) -> f64 {
    let mut s: Vec<f64> = v.iter().copied().filter(|x| x.is_finite()).collect();
    if s.is_empty() {
        return f64::NAN;
    }
    s.sort_by(f64::total_cmp);
    let n = s.len();
    if n % 2 == 1 { s[n / 2] } else { (s[n / 2 - 1] + s[n / 2]) / 2.0 }
}

/// Nearest-rank 90th percentile.
fn p90(v: &[f64]) -> f64 {
    let mut s: Vec<f64> = v.iter().copied().filter(|x| x.is_finite()).collect();
    if s.is_empty() {
        return f64::NAN;
    }
    s.sort_by(f64::total_cmp);
    s[((0.9 * s.len() as f64).ceil() as usize).max(1) - 1]
}

fn f(x: f64) -> String {
    if !x.is_finite() {
        "-".into()
    } else if x >= 100.0 {
        format!("{x:.1}")
    } else if x >= 10.0 {
        format!("{x:.2}")
    } else if x >= 1.0 {
        format!("{x:.3}")
    } else {
        format!("{x:.4}")
    }
}

fn q(v: &[f64]) -> Value {
    json!({"median": med(v), "p90": p90(v)})
}

fn mq(v: &Value) -> String {
    format!("{} ({})", f(v["median"].as_f64().unwrap_or(f64::NAN)), f(v["p90"].as_f64().unwrap_or(f64::NAN)))
}

fn vs(v: &Value, k: &str) -> String {
    v.get(k).map(|x| x.as_str().map(String::from).unwrap_or_else(|| x.to_string())).unwrap_or_else(|| "?".into())
}

/// A table row of networks: one enterprise size (all seeds), one real map, or everything.
pub struct Group {
    pub label: String,
    pub nets: Vec<usize>,
    pub rows: Vec<usize>,
}

pub struct Summary {
    pub groups: Vec<Group>,
    pub all: Group,
}

fn group_label(i: &NetInfo) -> String {
    match i.n_access {
        Some(a) => format!("enterprise, {a} access"),
        None => i.name.clone(),
    }
}

impl Summary {
    pub fn new(results: &[NetResult], rows: &[Row]) -> Summary {
        let mut order: Vec<usize> = (0..results.len()).collect();
        order.sort_by_key(|&k| {
            let i = &results[k].info;
            (i.family != "enterprise", i.n_access.unwrap_or(0), i.routers, i.name.clone())
        });
        let mut groups: Vec<Group> = Vec::new();
        for k in order {
            let label = group_label(&results[k].info);
            match groups.iter_mut().find(|g| g.label == label) {
                Some(g) => g.nets.push(k),
                None => groups.push(Group { label, nets: vec![k], rows: vec![] }),
            }
        }
        for g in groups.iter_mut() {
            g.rows = (0..rows.len()).filter(|&r| g.nets.contains(&rows[r].net)).collect();
        }
        let all = Group { label: "all".into(), nets: (0..results.len()).collect(), rows: (0..rows.len()).collect() };
        Summary { groups, all }
    }

    fn with_all(&self) -> impl Iterator<Item = &Group> {
        self.groups.iter().chain(std::iter::once(&self.all))
    }

    /// Text lines for the log (check and bench).
    pub fn correctness_lines(&self, results: &[NetResult], rows: &[Row]) -> Vec<String> {
        let fmt = |a: &str, b: &str, c: &str, d: &str, e: &str, x: &str, y: &str, z: &str, w: &str, o: &str| {
            format!("{a:<24} {b:>8} {c:>5} {d:>7} {e:>14} {x:>8} {y:>6} {z:>12} {w:>18} {o:>13}")
        };
        let mut v = vec![fmt(
            "set", "routers", "nets", "events", "dist/class", "DynAPSP", "APSP", "DynDijkstra", "DD-fresh (events)", "ours upd=cmp",
        )];
        for g in self.with_all() {
            let c = correctness(g, results, rows);
            let d = &c["differences"];
            v.push(fmt(
                &vs(&c, "set"),
                &vs(&c, "routers"),
                &c["nets"].to_string(),
                &c["events"].to_string(),
                &c["distances_compared_per_class"].to_string(),
                &d["DynAPSP"].to_string(),
                &d["APSP"].to_string(),
                &d["DynDijkstra"].to_string(),
                &format!("{} ({})", d["DynDijkstra-fresh"], c["dyndijkstra_fresh_wrong_events"]),
                &format!("{}/{}", c["ours_update_equals_compute_events"], c["events"]),
            ));
        }
        v
    }
}

fn routers_range(g: &Group, results: &[NetResult]) -> String {
    let lo = g.nets.iter().map(|&k| results[k].info.routers).min().unwrap_or(0);
    let hi = g.nets.iter().map(|&k| results[k].info.routers).max().unwrap_or(0);
    if lo == hi { lo.to_string() } else { format!("{lo}-{hi}") }
}

fn correctness(g: &Group, results: &[NetResult], rows: &[Row]) -> Value {
    let compared: usize = g.nets.iter().map(|&k| results[k].states * results[k].info.routers.pow(2)).sum();
    let mut diff = [0usize; 4];
    for c in 0..4 {
        diff[c] = g.nets.iter().map(|&k| results[k].start_diff[c]).sum::<usize>()
            + g.rows.iter().map(|&r| rows[r].diff[c]).sum::<usize>();
    }
    let wrong = |c: usize| g.rows.iter().filter(|&&r| rows[r].diff[c] > 0).count();
    let small = |c: usize| {
        g.nets.iter().map(|&k| results[k].start_small[c]).sum::<usize>() + g.rows.iter().map(|&r| rows[r].small[c]).sum::<usize>()
    };
    let mut d = serde_json::Map::new();
    for (c, name) in CLASSES.iter().enumerate() {
        d.insert(name.to_string(), json!(diff[c]));
    }
    json!({
        "set": g.label, "nets": g.nets.len(), "routers": routers_range(g, results), "events": g.rows.len(),
        "states_compared": g.nets.iter().map(|&k| results[k].states).sum::<usize>(),
        "distances_compared_per_class": compared,
        "differences": d,
        "events_exact": g.rows.iter().filter(|&&r| row_exact(&rows[r])).count(),
        "dynapsp_wrong_events": wrong(AP),
        "dyndijkstra_wrong_events": wrong(DD),
        "dyndijkstra_fresh_wrong_events": wrong(FR),
        "dyndijkstra_too_small": small(DD),
        "dyndijkstra_fresh_too_small": small(FR),
        "ours_update_equals_compute_events": g.rows.iter().filter(|&&r| rows[r].ours_equal).count(),
        "ours_update_vs_compute_distance_differences": g.rows.iter().map(|&r| rows[r].ours_dist_diff).sum::<usize>(),
        "non_integral_values": g.nets.iter().map(|&k| results[k].non_integral).sum::<u64>(),
        "unreachable_pairs_compared": g.nets.iter().map(|&k| results[k].unreachable).sum::<usize>(),
    })
}

fn timing(g: &Group, results: &[NetResult], rows: &[Row]) -> Value {
    let col = |fx: &dyn Fn(&Row) -> f64| -> Vec<f64> { g.rows.iter().map(|&r| fx(&rows[r])).collect() };
    let ap = col(&|r| r.nk_ap_ms);
    let ou = col(&|r| r.ours_upd_ms);
    let ch = col(&|r| r.changed_distances as f64);
    let arcs: Vec<f64> = g.nets.iter().map(|&k| results[k].info.arcs as f64).collect();
    let calls: Vec<f64> = g.nets.iter().map(|&k| results[k].empty_calls_ms).collect();
    json!({
        "set": g.label, "nets": g.nets.len(), "routers": routers_range(g, results),
        "arcs_median": med(&arcs), "events": g.rows.len(),
        "changed_distances": {"median": med(&ch), "max": ch.iter().copied().fold(0.0, f64::max)},
        "nk_dynapsp_ms": q(&ap),
        "supported": split(&g.rows, rows, false),
        "rebuilt": split(&g.rows, rows, true),
        "nk_dynapsp_rebuilt_events": g.rows.iter().filter(|&&r| rows[r].nk_ap_rebuilt).count(),
        "nk_apsp_scratch_ms": q(&col(&|r| r.nk_scratch_ms)),
        "nk_dyndijkstra_update_ms": q(&col(&|r| r.nk_dd_ms)),
        "nk_dyndijkstra_empty_batch_calls_ms_median": med(&calls),
        "ours_update_ms": q(&ou),
        "ours_compute_ms": q(&col(&|r| r.ours_cmp_ms)),
        "ratio_nk_dynapsp_to_ours_update_medians": med(&ap) / med(&ou),
    })
}

/// DynAPSP vs our update on the events DynAPSP can update (repairs, cost decreases; `rebuilt` =
/// false) or on the events it must rebuild for (failures, cost increases; `rebuilt` = true).
fn split(sel: &[usize], rows: &[Row], rebuilt: bool) -> Value {
    let s: Vec<&Row> = sel.iter().map(|&r| &rows[r]).filter(|r| r.nk_ap_rebuilt == rebuilt && r.change != "none").collect();
    let ap: Vec<f64> = s.iter().map(|r| r.nk_ap_ms).collect();
    let ou: Vec<f64> = s.iter().map(|r| r.ours_upd_ms).collect();
    json!({"events": s.len(), "nk_dynapsp_ms": q(&ap), "ours_update_ms": q(&ou), "ratio_medians": med(&ap) / med(&ou)})
}

fn num(v: &Value) -> String {
    v.as_f64().map(|x| format!("{x}")).unwrap_or_else(|| "-".into())
}

fn by_change(rows: &[Row]) -> Vec<Value> {
    let mut kinds: Vec<String> = rows.iter().map(|r| r.change.clone()).collect();
    kinds.sort();
    kinds.dedup();
    kinds
        .iter()
        .map(|k| {
            let sel: Vec<&Row> = rows.iter().filter(|r| &r.change == k).collect();
            let col = |fx: &dyn Fn(&Row) -> f64| -> Vec<f64> { sel.iter().map(|r| fx(r)).collect() };
            json!({
                "change": k, "events": sel.len(),
                "nk_dynapsp_rebuilt_events": sel.iter().filter(|r| r.nk_ap_rebuilt).count(),
                "nk_dynapsp_ms": q(&col(&|r| r.nk_ap_ms)),
                "nk_apsp_scratch_ms": q(&col(&|r| r.nk_scratch_ms)),
                "nk_dyndijkstra_update_ms": q(&col(&|r| r.nk_dd_ms)),
                "ours_update_ms": q(&col(&|r| r.ours_upd_ms)),
                "ours_compute_ms": q(&col(&|r| r.ours_cmp_ms)),
                "ratio_nk_dynapsp_to_ours_update_medians": med(&col(&|r| r.nk_ap_ms)) / med(&col(&|r| r.ours_upd_ms)),
                "dynapsp_wrong_events": sel.iter().filter(|r| r.diff[AP] > 0).count(),
                "dyndijkstra_wrong_events": sel.iter().filter(|r| r.diff[DD] > 0).count(),
                "dyndijkstra_fresh_wrong_events": sel.iter().filter(|r| r.diff[FR] > 0).count(),
                "dyndijkstra_fresh_wrong_distances": sel.iter().map(|r| r.diff[FR]).sum::<usize>(),
            })
        })
        .collect()
}

fn utc_now() -> String {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let (days, rem) = (secs / 86400, secs % 86400);
    // civil date from days since 1970-01-01 (Howard Hinnant's algorithm)
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02} UTC", rem / 3600, (rem % 3600) / 60)
}

fn csv(results: &[NetResult], rows: &[Row]) -> String {
    let mut s = String::from(
        "network,family,seed,n_access,routers,links,arcs,event,kind,arc_change,arcs_changed,changed_distances,\
nk_dynapsp_ms,nk_dynapsp_rebuilt,nk_apsp_scratch_ms,nk_dyndijkstra_update_ms,ours_update_ms,ours_compute_ms,\
diff_dynapsp,diff_apsp,diff_dyndijkstra,diff_dyndijkstra_fresh,ours_update_equals_compute,exact\n",
    );
    for r in rows {
        let i = &results[r.net].info;
        let _ = writeln!(
            s,
            "{},{},{},{},{},{},{},{},{},{},{},{},{:.6},{},{:.6},{:.6},{:.6},{:.6},{},{},{},{},{},{}",
            i.name,
            i.family,
            i.seed.map(|x| x.to_string()).unwrap_or_default(),
            i.n_access.map(|x| x.to_string()).unwrap_or_default(),
            i.routers,
            i.links,
            i.arcs,
            r.event,
            r.label,
            r.change,
            r.arcs_changed,
            r.changed_distances,
            r.nk_ap_ms,
            r.nk_ap_rebuilt,
            r.nk_scratch_ms,
            r.nk_dd_ms,
            r.ours_upd_ms,
            r.ours_cmp_ms,
            r.diff[AP],
            r.diff[ST],
            r.diff[DD],
            r.diff[FR],
            r.ours_equal,
            row_exact(r)
        );
    }
    s
}

pub fn write_all(out: &Path, s: &Summary, results: &[NetResult], rows: &[Row], st: &Settings) -> Result<(), String> {
    let w = |name: &str, text: &str| std::fs::write(out.join(name), text).map_err(|e| format!("{name}: {e}"));
    w("events.csv", &csv(results, rows))?;

    let ver = results.first().map(|r| r.versions.clone()).unwrap_or(Value::Null);
    let image_lines: Vec<String> = ver["image_versions"]
        .as_array()
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    let base = image_lines.iter().find_map(|l| l.strip_prefix("base_image=")).unwrap_or("?").to_string();
    let pips: Vec<String> = image_lines.iter().filter_map(|l| l.strip_prefix("pip=")).map(String::from).collect();
    let image_id = results.first().map(|r| r.image_id.clone()).unwrap_or_default();
    let probe: Value = results.first().map(|r| r.probe.clone()).unwrap_or(Value::Null);
    let corr: Vec<Value> = s.with_all().map(|g| correctness(g, results, rows)).collect();
    let tim: Vec<Value> = s.with_all().map(|g| timing(g, results, rows)).collect();
    let bych = by_change(rows);
    let exact = bl4_exact(results, rows);
    let call_ms: Vec<f64> = results.iter().map(|r| r.empty_calls_ms).collect();
    let when = utc_now();
    let total = corr.last().cloned().unwrap_or(Value::Null);

    // ------------------------------------------------------------ summary.json
    let nets: Vec<Value> = results
        .iter()
        .map(|r| {
            let i = &r.info;
            let mut sd = serde_json::Map::new();
            for (c, name) in CLASSES.iter().enumerate() {
                sd.insert(name.to_string(), json!(r.start_diff[c]));
            }
            json!({
                "name": i.name, "family": i.family, "seed": i.seed, "n_access": i.n_access,
                "routers": i.routers, "links": i.links, "arcs": i.arcs, "states_compared": r.states,
                "start_state_differences": sd,
                "nk_init_ms": {"DynDijkstra_all_sources_run": r.nk_init_ms[0], "DynAPSP_run": r.nk_init_ms[1], "APSP_run": r.nk_init_ms[2]},
                "nk_dyndijkstra_empty_batch_calls_ms": r.empty_calls_ms,
                "ours_compute_start_ms": r.ours_compute0_ms,
                "non_integral_values": r.non_integral,
            })
        })
        .collect();
    let j = json!({
        "baseline": "BL4: NetworKit dynamic shortest paths vs ospfag::routing::{compute, update}",
        "written": when,
        "bl4_exact": exact,
        "bl4_networkit_configuration": "DynAPSP: update() for arc additions and weight decreases, run() (rebuild) for arc removals and weight increases",
        "versions": ver,
        "image": {"tag": crate::nk::IMAGE, "id": image_id, "base": base},
        "settings": {"n_access": st.sizes, "seeds": st.seeds, "real_maps": st.real, "real_file_suffix": REAL_SUFFIX,
                     "events_per_network": st.nevents, "repeats": st.repeats, "event_seed": EVENT_SEED,
                     "acl_mode": "planted", "timing": "minimum over the repeats, per event", "classes": CLASSES},
        "support_probe": probe,
        "correctness": corr,
        "timing": tim,
        "by_change": bych,
        "networks": nets,
    });
    w("summary.json", &serde_json::to_string_pretty(&j).unwrap())?;

    // ------------------------------------------------------------ summary.md
    let mut m = String::new();
    let _ = writeln!(m, "# BL4: NetworKit dynamic shortest paths vs. our incremental SPF\n");
    let _ = writeln!(
        m,
        "Written by `bl-networkit bench` on {when}. NetworKit {} on Python {} (numpy {}), in Docker image `{}` (image id `{image_id}`), base image `{base}`. Pinned packages: {}. NetworKit threads: {}. CPU: {}. Our side: `ospfag::routing` in a release build, one thread, on the host ({}).\n",
        vs(&ver, "networkit"),
        vs(&ver, "python"),
        vs(&ver, "numpy"),
        crate::nk::IMAGE,
        pips.join(", "),
        vs(&ver, "threads"),
        vs(&ver, "cpu"),
        std::env::consts::OS
    );
    let _ = writeln!(
        m,
        "**The machine was shared with other experiments while this ran (Docker containers for the router lab, MulVAL, Batfish), so times may be noisy. Final numbers should come from a rerun on an idle machine:** `CARGO_TARGET_DIR=target/bl-networkit cargo run --release -p bl-networkit -- bench`.\n"
    );
    let _ = writeln!(
        m,
        "Networks: generated company networks (`ospfag::generate::enterprise`, filters `planted`) with {} access routers, seeds {}; {}. Events: {} per network, in pairs that put the network back: a link failure and its repair, a cost change of one direction to a random value in 1..65535 and its restoration, a cost change to 1 and its restoration (seeded, `ospfag::generate::Rng`, base seed {EVENT_SEED}). Both sides get the same events: we apply them to the `Network`; NetworKit gets the arcs they change. Every time is the minimum over {} identical repeats of the whole event sequence. Per-event rows are in `events.csv`; raw adapter input and output in `runs/`.\n",
        st.sizes.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(", "),
        st.seeds.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(", "),
        if st.real { format!("and one file per real map in `inputs/real/` (`*{REAL_SUFFIX}`)") } else { "no real maps".into() },
        st.nevents,
        st.repeats
    );
    let dd_total = &total["differences"]["DynDijkstra"];
    let _ = writeln!(
        m,
        "**Main findings.** (1) NetworKit's `DynAPSP`, rebuilt from scratch for the events it does not support, and static `APSP` give exactly our distances: {}. This DynAPSP setup is the BL4 NetworKit result in the tables below. (2) NetworKit's `DynDijkstra` (one instance per source) is **not** correct on these graphs: {dd_total} wrong distances in {} of {} events when the instances live through the event sequence, and {} events wrong even when the instances are built fresh just before the event. Wrong values are both too small and too large: {} of {} (long-lived) and {} of {} (fresh) are smaller than the true distance. `baselines/networkit/dyndijkstra_bug.py` shows two such errors cut down to small graphs (14 nodes, undirected, one edge removal; 6 nodes, directed, one link repair) and where in DynDijkstra's code they come from (see the README). DynDijkstra times are listed for reference only.\n",
        if exact { "0 differences".to_string() } else { "DIFFERENCES FOUND (see the log)".to_string() },
        total["dyndijkstra_wrong_events"],
        total["events"],
        total["dyndijkstra_fresh_wrong_events"],
        total["dyndijkstra_too_small"],
        dd_total,
        total["dyndijkstra_fresh_too_small"],
        total["differences"]["DynDijkstra-fresh"]
    );

    let _ = writeln!(m, "## What NetworKit supports\n");
    let _ = writeln!(
        m,
        "The dynamic shortest-path classes in `networkit.distance` are `DynDijkstra` (weighted, one source), `DynBFS` (unweighted, one source), `DynAPSP` (all pairs) and `DynPrunedLandmarkLabeling` (unweighted). Our routing graph is weighted and directed, so `DynDijkstra` and `DynAPSP` are the two that apply. The table is a probe that runs inside the container on every run: a 4-node directed graph is changed, the class is told, and its distances are checked against static `APSP`. *Accepted* means no error and right distances on that small graph; it does not mean correct in general (see Correctness).\n"
    );
    let _ = writeln!(m, "| event type | DynDijkstra | DynAPSP |\n|---|---|---|");
    if let Some(a) = probe.as_array() {
        let mut evs: Vec<String> = a.iter().map(|x| vs(x, "event")).collect();
        evs.dedup();
        for e in evs {
            let get = |c: &str| {
                a.iter().find(|x| vs(x, "event") == e && vs(x, "class") == c).map(|x| vs(x, "outcome")).unwrap_or_default()
            };
            let _ = writeln!(m, "| {e} | {} | {} |", get("DynDijkstra"), get("DynAPSP"));
        }
    }
    let _ = writeln!(
        m,
        "\nHow each class is used (always: change the graph first, then tell the class):\n\n\
- **DynAPSP** (the BL4 NetworKit result): `update` accepts only `EDGE_ADDITION` and `EDGE_WEIGHT_INCREMENT` with a negative increment. A repair is passed as two additions, one arc at a time; a cost decrease as one negative increment. A failure (arc removal) or a cost increase is not supported, so for those events the instance is rebuilt from scratch with `run()`, as a user of the library would have to do. These events are counted as *rebuilt* and their time is the rebuild time.\n\
- **APSP** (static): run from scratch on the changed graph after every event (the from-scratch reference).\n\
- **DynDijkstra**: one instance per source router, kept through the whole event sequence. Every event goes to `updateBatch` of every instance: a failure as two `EDGE_REMOVAL`s, a repair as two `EDGE_ADDITION`s, a cost change as `EDGE_WEIGHT_UPDATE` with the new weight (its code reads the event weight as the new weight; the probe shows that `EDGE_WEIGHT_INCREMENT` gives wrong distances). It accepts every event type we use. Its Python constructor always keeps predecessor lists and path counts. The time is a Python loop over the instances, one call per source; the same loop with empty batches takes {} ms (median over networks). *DynDijkstra-fresh* (correctness only, not timed): new instances built on the graph just before the event, then given the event.\n\n\
Only the update or run calls are timed inside the container (`time.perf_counter_ns`); Docker, JSON, graph edits and reading distances out are not. Python's garbage collector is off during the run.\n",
        f(med(&call_ms))
    );

    let _ = writeln!(m, "## Correctness\n");
    let _ = writeln!(
        m,
        "In the start state and after every event, every source-target distance of each NetworKit result is compared with ours, unreachable pairs included (NetworKit's largest double = our INF). *Ours* = `routing::update_in_place` applied event by event (it changes only the affected rows and records them for undo); it is also compared with `routing::compute` on the changed network (all distances, next hops and arcs). **The comparison is distances only**: NetworKit gives distances, while our update also keeps the equal-cost next-hop sets, and our times include building them. *events exact* = DynAPSP and APSP equal ours and our update equals our compute.\n"
    );
    let _ = writeln!(
        m,
        "| set | routers | nets | events | states compared | distances compared per result | of which unreachable | differences DynAPSP | differences APSP | events exact | ours update = compute (events) | DynDijkstra: wrong distances (events) | DynDijkstra-fresh: wrong distances (events) |\n|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"
    );
    for c in &corr {
        let d = &c["differences"];
        let _ = writeln!(
            m,
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} ({}) | {} ({}) |",
            vs(c, "set"),
            vs(c, "routers"),
            c["nets"],
            c["events"],
            c["states_compared"],
            c["distances_compared_per_class"],
            c["unreachable_pairs_compared"],
            d["DynAPSP"],
            d["APSP"],
            c["events_exact"],
            c["ours_update_equals_compute_events"],
            d["DynDijkstra"],
            c["dyndijkstra_wrong_events"],
            d["DynDijkstra-fresh"],
            c["dyndijkstra_fresh_wrong_events"]
        );
    }
    let _ = writeln!(
        m,
        "\nResult: **{}**. Values in NetworKit's output that were not whole numbers: {}. A wrong distance in a long-lived DynDijkstra instance can stay wrong through later events, so its counts include carried-over errors; the *fresh* column counts only errors made by the event's own update.\n",
        if exact {
            "DynAPSP (with rebuilds) and static APSP equal ours in every distance, after every event, on every network; our update equals our compute after every event"
        } else {
            "DIFFERENCES FOUND (see the log)"
        },
        total["non_integral_values"]
    );

    let _ = writeln!(m, "## Update time per event, by network size\n");
    let _ = writeln!(
        m,
        "Milliseconds, median over the events of the set (p90 in brackets). DynAPSP handles two kinds of events very differently, so the first table compares like with like. *Can update*: repairs and cost decreases, which DynAPSP updates incrementally. *Must rebuild*: failures and cost increases, where DynAPSP is rebuilt from scratch. *ratio* = NK DynAPSP median / our update median (below 1: NetworKit faster). Our update always includes the next-hop sets; NetworKit's numbers are distances only.\n"
    );
    let _ = writeln!(
        m,
        "| set | routers | arcs | nets | can update: events | NK DynAPSP update | ours update | ratio | must rebuild: events | NK DynAPSP rebuild | ours update | ratio |\n|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"
    );
    for t in &tim {
        let (a, b) = (&t["supported"], &t["rebuilt"]);
        let _ = writeln!(
            m,
            "| {} | {} | {} | {} | {} | {} | {} | {}x | {} | {} | {} | {}x |",
            vs(t, "set"),
            vs(t, "routers"),
            t["arcs_median"].as_f64().map(|x| format!("{x:.0}")).unwrap_or_default(),
            t["nets"],
            a["events"],
            mq(&a["nk_dynapsp_ms"]),
            mq(&a["ours_update_ms"]),
            f(a["ratio_medians"].as_f64().unwrap_or(f64::NAN)),
            b["events"],
            mq(&b["nk_dynapsp_ms"]),
            mq(&b["ours_update_ms"]),
            f(b["ratio_medians"].as_f64().unwrap_or(f64::NAN))
        );
    }
    let _ = writeln!(
        m,
        "\nAll events of the set together, with the from-scratch times. *NK DynAPSP* = its time for every event (update or rebuild). DynDijkstra gives wrong distances (see Correctness); its column is for reference only.\n"
    );
    let _ = writeln!(
        m,
        "| set | routers | events | changed distances per event (median / max) | NK DynAPSP | ours update | ratio | NK APSP from scratch | ours compute | NK DynDijkstra (reference) |\n|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|"
    );
    for t in &tim {
        let _ = writeln!(
            m,
            "| {} | {} | {} | {} / {} | {} | {} | {}x | {} | {} | {} |",
            vs(t, "set"),
            vs(t, "routers"),
            t["events"],
            num(&t["changed_distances"]["median"]),
            num(&t["changed_distances"]["max"]),
            mq(&t["nk_dynapsp_ms"]),
            mq(&t["ours_update_ms"]),
            f(t["ratio_nk_dynapsp_to_ours_update_medians"].as_f64().unwrap_or(f64::NAN)),
            mq(&t["nk_apsp_scratch_ms"]),
            mq(&t["ours_compute_ms"]),
            mq(&t["nk_dyndijkstra_update_ms"])
        );
    }

    let _ = writeln!(m, "\n## By kind of arc change (all networks)\n");
    let _ = writeln!(
        m,
        "*remove* = link failure (two arcs), *add* = repair (two arcs), *increase* / *decrease* = one arc's cost, *none* = the new cost equals the old one. Milliseconds, median (p90). The last two columns count events where DynDijkstra was wrong (long-lived / fresh instances).\n"
    );
    let _ = writeln!(
        m,
        "| arc change | events | NK DynAPSP | DynAPSP rebuilt events | ours update | ratio | NK APSP from scratch | ours compute | NK DynDijkstra (reference) | DynDijkstra wrong events | DynDijkstra-fresh wrong events |\n|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"
    );
    for b in &bych {
        let _ = writeln!(
            m,
            "| {} | {} | {} | {} | {} | {}x | {} | {} | {} | {} | {} |",
            vs(b, "change"),
            b["events"],
            mq(&b["nk_dynapsp_ms"]),
            b["nk_dynapsp_rebuilt_events"],
            mq(&b["ours_update_ms"]),
            f(b["ratio_nk_dynapsp_to_ours_update_medians"].as_f64().unwrap_or(f64::NAN)),
            mq(&b["nk_apsp_scratch_ms"]),
            mq(&b["ours_compute_ms"]),
            mq(&b["nk_dyndijkstra_update_ms"]),
            b["dyndijkstra_wrong_events"],
            b["dyndijkstra_fresh_wrong_events"]
        );
    }
    let _ = writeln!(
        m,
        "\n## Limits\n\n\
- Distances only. NetworKit is not asked for next hops; our update and compute times include them.\n\
- NetworKit runs in a Linux container (Docker Desktop's VM), our code on the host: same CPU, different operating systems.\n\
- NetworKit is driven from Python, its own interface. DynAPSP is one call per arc or per rebuild; DynDijkstra pays one Python call per source.\n\
- DynAPSP cannot handle failures or cost increases; its times for those events are rebuild times, not update times.\n\
- Our `routing::update_in_place` rebuilds the arc list from the `Network` and finds the changed arcs itself; NetworKit is handed the changed arcs.\n\
- One thread on both sides (NetworKit is set to one thread; our code is single-threaded).\n"
    );
    w("summary.md", &m)?;
    Ok(())
}
