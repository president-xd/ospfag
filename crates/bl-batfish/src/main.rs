//! bl-batfish (baseline BL5): check our routing and two-direction reach against Batfish.
//!
//!   bl-batfish export NET --out DIR [--change SPEC]...   write one Batfish snapshot (IOS configs + hosts)
//!   bl-batfish run [--only SUBSTR] [--sizes 16,32,64] [--no-golden] [--no-changes] [--keep] [--from-raw]
//!                                                         export, run Batfish in Docker, compare, report
//!                                                         (--from-raw: report again from saved answers)
//!   bl-batfish dna [--only SUBSTR] [--sizes 16,32,64] [--no-golden] [--from-raw]
//!                                                         baseline BL8: DNA (NSDI 2022) on the same
//!                                                         snapshots, single link failures (src/dna.rs)
//!
//! Batfish runs in the container `ospfag-batfish` (batfish/allinone, pinned below); the adapter
//! baselines/batfish/bf_adapter.py runs inside it with pybatfish. Output: results/bl_batfish/.

mod compare;
mod dna;
mod export;

use export::{ip, Layout};
use ospfag::model::{self, Network, SERVICES};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

pub const IMAGE: &str = "batfish/allinone@sha256:54cb0ed94fd9a3c1ca0985f73e5be479e955cee9b9f6a6799b66be3364fd8e5c";
pub const IMAGE_TAG: &str = "2026.08.27.3685";
const CONTAINER: &str = "ospfag-batfish";
const SPORT: u16 = 49152;
/// Sources per bidirectionalTraceroute question. The adapter always passes an explicit maxTraces
/// (Batfish's default keeps only 32 forward traces per question) and splits a chunk whose answer
/// still reaches it.
const CHUNK: usize = 100;

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned())
}

fn args_all(args: &[String], name: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (i, a) in args.iter().enumerate() {
        if a == name {
            if let Some(v) = args.get(i + 1) {
                out.push(v.clone());
            }
        }
    }
    out
}

fn snap_id(spec: &str) -> String {
    spec.split_whitespace().collect::<Vec<_>>().join("_")
}

/// One network of the corpus and the changes to check on it.
pub struct Case {
    pub name: String,
    pub source: String,
    pub net: Network,
    pub changes: Vec<String>,
}

/// A change of the form "prefix R S", split into (R, S).
pub fn prefix_lie(spec: &str) -> Option<(String, String)> {
    let p: Vec<&str> = spec.split_whitespace().collect();
    if p.len() == 3 && p[0] == "prefix" { Some((p[1].to_string(), p[2].to_string())) } else { None }
}

/// Default changes: two link failures, two cost changes, one withdrawal and one prefix lie, picked
/// by position (the liar is one end of link n/5, the victim the last subnet it does not serve).
fn default_changes(net: &Network) -> Vec<String> {
    let n = net.links.len();
    let mut out: Vec<String> = Vec::new();
    if n == 0 {
        return out;
    }
    for i in [0, n / 2] {
        let l = &net.links[i];
        out.push(format!("fail {} {}", l.a, l.b));
    }
    let l = &net.links[n / 3];
    out.push(format!("cost {} {} 1", l.a, l.b));
    let l = &net.links[(2 * n) / 3];
    out.push(format!("cost {} {} {}", l.b, l.a, (l.cost_ba + 30).min(65535)));
    let l = &net.links[n / 4];
    out.push(format!("withdraw {} {}", l.a, l.b));
    let liar = &net.links[n / 5].a;
    if let Some(s) = net.subnets.values().filter(|s| &s.router != liar).last() {
        out.push(format!("prefix {liar} {}", s.id));
    }
    let mut seen = std::collections::HashSet::new();
    out.retain(|s| seen.insert(s.clone()));
    out
}

fn corpus(root: &Path, out: &Path, sizes: &[usize], golden: bool, log: &mut String) -> Result<Vec<Case>, String> {
    let mut cases = Vec::new();
    let mut seen: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut add = |name: String, source: String, text: &str, changes: Option<Vec<String>>, cases: &mut Vec<Case>,
                   log: &mut String| -> Result<(), String> {
        let v: Value = serde_json::from_str(text).map_err(|e| format!("{source}: {e}"))?;
        let canon = serde_json::to_string(&v).unwrap();
        if let Some(first) = seen.get(&canon) {
            log.push_str(&format!("skip {name}: same content as {first}\n"));
            return Ok(());
        }
        seen.insert(canon, name.clone());
        let net = model::from_value(&v).map_err(|e| format!("{source}: {e}"))?;
        if net.routers.values().any(|r| r.stateful) {
            log.push_str(&format!("skip {name}: has a stateful router (IOS stateless ACLs cannot express it)\n"));
            return Ok(());
        }
        let changes = changes.unwrap_or_else(|| default_changes(&net));
        cases.push(Case { name, source, net, changes });
        Ok(())
    };
    for we in ["worked_example_ii", "worked_example_i"] {
        let p = root.join("inputs").join(format!("{we}.json"));
        let text = std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        let net = model::from_value(&serde_json::from_str(&text).map_err(|e| e.to_string())?)?;
        let mut ch: Vec<String> = net.links.iter().map(|l| format!("fail {} {}", l.a, l.b)).collect();
        ch.extend(["cost R1 R3 1", "withdraw R1 R2", "prefix R1 dc", "prefix R1 office"].map(String::from));
        add(we.to_string(), format!("inputs/{we}.json"), &text, Some(ch), &mut cases, log)?;
    }
    if golden {
        let dir = root.join("tests").join("golden").join("nets");
        let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "json"))
            .collect();
        // natural order: rand2 before rand10
        files.sort_by_key(|p| {
            let s = p.file_stem().unwrap().to_string_lossy().to_string();
            let k = s.trim_end_matches(|c: char| c.is_ascii_digit()).len();
            (s[..k].to_string(), s[k..].parse::<u64>().unwrap_or(0))
        });
        for p in files {
            let stem = p.file_stem().unwrap().to_string_lossy().to_string();
            let text = std::fs::read_to_string(&p).map_err(|e| e.to_string())?;
            add(stem.clone(), format!("tests/golden/nets/{stem}.json"), &text, None, &mut cases, log)?;
        }
    }
    let nets_dir = out.join("nets");
    std::fs::create_dir_all(&nets_dir).map_err(|e| e.to_string())?;
    for &a in sizes {
        // the same company layout in several OSPF areas (one per distribution router) as a third case
        for (mode, seed, areas) in [("planted", 1u64, false), ("random", 2u64, false), ("planted", 1u64, true)] {
            let o = ospfag::generate::Opts { seed, n_access: a, acl_mode: mode.into(), areas, ..Default::default() };
            let v = ospfag::generate::enterprise(&o)?;
            let name = format!("gen_a{a}_{mode}_s{seed}{}", if areas { "_areas" } else { "" });
            let text = serde_json::to_string_pretty(&v).unwrap();
            std::fs::write(nets_dir.join(format!("{name}.json")), &text).map_err(|e| e.to_string())?;
            add(name.clone(), format!("results/bl_batfish/nets/{name}.json"), &text, None, &mut cases, log)?;
        }
    }
    Ok(cases)
}

/// The job for the adapter: snapshots (base, failure forks, cost-changed configs) and the
/// bidirectional-traceroute questions (one per destination and service, all sources at once).
fn build_job(case: &Case, lay: &Layout, out: &Path) -> Result<Value, String> {
    let snap_root = out.join("snapshots").join(&case.name);
    let base_id = format!("{}__base", case.name);
    export::write_snapshot(&snap_root.join("base"), &case.net, lay, None)?;
    let mut snaps = vec![json!({"id": base_id, "dir": format!("/work/snapshots/{}/base", case.name)})];
    for spec in &case.changes {
        let id = format!("{}__{}", case.name, snap_id(spec));
        let p: Vec<&str> = spec.split_whitespace().collect();
        if p[0] == "fail" {
            let i = case.net.link_between(p[1], p[2])?;
            let ends = lay.link_ends(&case.net, i);
            snaps.push(json!({"id": id, "fork_of": base_id, "deactivate": [[ends[0].0, ends[0].1], [ends[1].0, ends[1].1]]}));
        } else if let Some((r, s)) = prefix_lie(spec) {
            model::parse_event(&case.net, spec)?; // checks the router and the subnet
            export::write_snapshot(&snap_root.join(snap_id(spec)), &case.net, lay, Some((&r, &s)))?;
            snaps.push(json!({"id": id, "dir": format!("/work/snapshots/{}/{}", case.name, snap_id(spec))}));
        } else {
            let mut n2 = case.net.clone();
            for ch in model::parse_change(&n2, spec)? {
                n2.apply(&ch);
            }
            export::write_snapshot(&snap_root.join(snap_id(spec)), &n2, lay, None)?;
            snaps.push(json!({"id": id, "dir": format!("/work/snapshots/{}/{}", case.name, snap_id(spec))}));
        }
    }
    let mut qs = Vec::new();
    for s2 in case.net.subnets.keys() {
        let sources: Vec<&String> = lay.host.iter().filter(|(s, _)| *s != s2).map(|(_, (h, _))| h).collect();
        for (svc, port) in SERVICES {
            if svc == "mgmt" {
                continue;
            }
            qs.push(json!({"qid": format!("{s2}|{svc}"), "sources": sources, "dst": ip(lay.host[s2].1),
                           "dport": port, "sport": SPORT}));
        }
    }
    let all: Vec<&String> = lay.host.values().map(|(h, _)| h).collect();
    for (r, x) in &case.net.routers {
        if !x.mgmt_from.is_empty() {
            qs.push(json!({"qid": format!("mgmt|{r}"), "sources": all, "dst": ip(lay.loopback[r]),
                           "dport": export::MGMT_PORT, "sport": SPORT}));
        }
    }
    let routers: Vec<&String> = lay.node.values().collect();
    Ok(json!({"network": "ospfag-bl5", "routers": routers, "snapshots": snaps, "questions": qs, "chunk": CHUNK,
              "diagnostics": true}))
}

fn docker(args: &[&str]) -> Result<std::process::Output, String> {
    Command::new("docker").args(args).output().map_err(|e| format!("docker: {e}"))
}

fn ensure_container(out: &Path, adapter: &Path) -> Result<(), String> {
    let st = docker(&["inspect", "-f", "{{.State.Running}}", CONTAINER])?;
    let running = String::from_utf8_lossy(&st.stdout).trim() == "true";
    if !running {
        let _ = docker(&["rm", "-f", CONTAINER]);
        let m1 = format!("type=bind,source={},target=/work", out.display());
        let m2 = format!("type=bind,source={},target=/adapter,readonly", adapter.display());
        let r = docker(&["run", "-d", "--name", CONTAINER, "--mount", &m1, "--mount", &m2, IMAGE])?;
        if !r.status.success() {
            return Err(format!("docker run: {}", String::from_utf8_lossy(&r.stderr)));
        }
    }
    let t = Instant::now();
    loop {
        let r = docker(&["exec", CONTAINER, "python3", "-c",
                         "from pybatfish.client.session import Session; Session(host='localhost').list_networks()"])?;
        if r.status.success() {
            return Ok(());
        }
        if t.elapsed().as_secs() > 300 {
            return Err(format!("Batfish did not start: {}", String::from_utf8_lossy(&r.stderr)));
        }
        std::thread::sleep(std::time::Duration::from_secs(3));
    }
}

fn cmd_export(args: &[String]) -> Result<(), String> {
    let net = model::load(&args[0])?;
    let out = PathBuf::from(arg(args, "--out").ok_or("--out is required")?);
    let lay = Layout::new(&net)?;
    let mut n2 = net.clone();
    let mut lie: Option<(String, String)> = None;
    for spec in args_all(args, "--change") {
        if let Some(rs) = prefix_lie(&spec) {
            model::parse_event(&n2, &spec)?;
            lie = Some(rs);
            continue;
        }
        for ch in model::parse_change(&n2, &spec)? {
            n2.apply(&ch);
        }
    }
    export::write_snapshot(&out, &n2, &lay, lie.as_ref().map(|(r, s)| (r.as_str(), s.as_str())))?;
    println!("wrote {}: {} router configs, {} hosts", out.display(), net.routers.len(), net.subnets.len());
    Ok(())
}

fn cmd_run(args: &[String]) -> Result<(), String> {
    let root = std::env::current_dir().map_err(|e| e.to_string())?;
    let out = root.join("results").join("bl_batfish");
    let adapter = root.join("baselines").join("batfish");
    for d in ["jobs", "raw", "logs"] {
        std::fs::create_dir_all(out.join(d)).map_err(|e| e.to_string())?;
    }
    let sizes: Vec<usize> = arg(args, "--sizes")
        .unwrap_or_else(|| "16,32,64".into())
        .split(',')
        .filter(|s| !s.is_empty())
        .map(|s| s.parse().map_err(|_| format!("bad size {s}")))
        .collect::<Result<_, _>>()?;
    let mut log = String::new();
    let mut cases = corpus(&root, &out, &sizes, !args.iter().any(|a| a == "--no-golden"), &mut log)?;
    if let Some(o) = arg(args, "--only") {
        cases.retain(|c| c.name.contains(&o));
    }
    if args.iter().any(|a| a == "--no-changes") {
        for c in cases.iter_mut() {
            c.changes.clear();
        }
    }
    print!("{log}");
    println!("{} networks to check", cases.len());
    // --from-raw: compare and report again from the saved Batfish answers (no Docker)
    let from_raw = args.iter().any(|a| a == "--from-raw");
    if !from_raw {
        ensure_container(&out, &adapter)?;
    }
    let mut results = Vec::new();
    for case in &cases {
        let lay = Layout::new(&case.net).map_err(|e| format!("{}: {e}", case.name))?;
        let raw_path = out.join("raw").join(format!("{}.json", case.name));
        if from_raw {
            if !raw_path.exists() {
                // Batfish failed on this network in the run, so there are no saved answers
                let msg = format!("{}: Batfish failed in the run, network not compared (see results/bl_batfish/logs/{}.log)", case.name, case.name);
                println!("{msg}");
                log.push_str(&msg);
                log.push('\n');
                continue;
            }
            let raw: Value = serde_json::from_str(&std::fs::read_to_string(&raw_path).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
            results.push(compare::compare_case(case, &lay, &raw, 0.0)?);
            continue;
        }
        let job = build_job(case, &lay, &out)?;
        let job_path = out.join("jobs").join(format!("{}.json", case.name));
        std::fs::write(&job_path, serde_json::to_string_pretty(&job).unwrap()).map_err(|e| e.to_string())?;
        let t = Instant::now();
        let r = docker(&["exec", CONTAINER, "python3", "/adapter/bf_adapter.py", &format!("/work/jobs/{}.json", case.name),
                         &format!("/work/raw/{}.json", case.name)])?;
        let wall = t.elapsed().as_secs_f64();
        std::fs::write(out.join("logs").join(format!("{}.log", case.name)),
                       [r.stdout.as_slice(), r.stderr.as_slice()].concat()).map_err(|e| e.to_string())?;
        if !r.status.success() {
            // a Batfish failure on one network (for example its own data-plane computation failing)
            // is recorded in the report and the other networks are still checked
            let last = String::from_utf8_lossy(&r.stderr).lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("").to_string();
            let msg = format!("{}: Batfish failed, network not compared (see results/bl_batfish/logs/{}.log): {}", case.name, case.name, last.trim());
            println!("{msg}");
            log.push_str(&msg);
            log.push('\n');
            continue;
        }
        let raw: Value = serde_json::from_str(&std::fs::read_to_string(&raw_path).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        let res = compare::compare_case(case, &lay, &raw, wall)?;
        println!("{:<24} {}", case.name, res.line());
        results.push(res);
    }
    compare::write_reports(&results, &out, &log)?;
    if !from_raw && !args.iter().any(|a| a == "--keep") {
        let _ = docker(&["rm", "-f", CONTAINER]);
    }
    Ok(())
}

fn cmd_dna(args: &[String]) -> Result<(), String> {
    let root = std::env::current_dir().map_err(|e| e.to_string())?;
    let out = root.join("results").join("bl_batfish");
    let sizes: Vec<usize> = arg(args, "--sizes")
        .unwrap_or_else(|| "16,32,64".into())
        .split(',')
        .filter(|s| !s.is_empty())
        .map(|s| s.parse().map_err(|_| format!("bad size {s}")))
        .collect::<Result<_, _>>()?;
    let mut log = String::new();
    let mut cases = corpus(&root, &out, &sizes, !args.iter().any(|a| a == "--no-golden"), &mut log)?;
    if let Some(o) = arg(args, "--only") {
        cases.retain(|c| c.name.contains(&o));
    }
    print!("{log}");
    println!("{} networks for DNA", cases.len());
    dna::cmd_dna(&root, &cases, args.iter().any(|a| a == "--from-raw"))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = match args.first().map(|s| s.as_str()) {
        Some("export") if args.len() > 1 => cmd_export(&args[1..]),
        Some("run") => cmd_run(&args[1..]),
        Some("dna") => cmd_dna(&args[1..]),
        _ => Err("usage: bl-batfish export NET --out DIR [--change SPEC]... | run [--only S] [--sizes 16,32,64] [--no-golden] [--no-changes] [--keep] [--from-raw] | dna [--only S] [--sizes 16,32,64] [--no-golden] [--from-raw]".into()),
    };
    if let Err(e) = r {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
