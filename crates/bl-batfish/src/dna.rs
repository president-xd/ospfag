//! Baseline BL8: DNA (Zhang, Gember-Jacobson, Zuo, Huang, Liu, Li, "Differential Network
//! Analysis", NSDI 2022), the authors' prototype, pinned and built in Docker (baselines/dna).
//!
//!   bl-batfish dna [--only SUBSTR] [--sizes 16,32,64] [--no-golden] [--from-raw]
//!
//! DNA runs its own single link failure experiment (EvalLinkFailure, restored after each failure;
//! baselines/dna/Bl8.java) on the same exported snapshots as BL5. This compares DNA's forwarding
//! tables with our routing after init and after every router-to-router link failure (the same route
//! check as BL5: for router u and every prefix of another router, the next-hop routers), checks that
//! DNA's restore brings back the base tables, and sets DNA's incremental update times next to ours
//! (an incremental what-if of the attack graph on the same failure, and a fresh prediction).
//! Output: results/bl8/ (raw/ and logs/ from DNA, compare.csv, times.csv, summary.md).

use crate::export::{ip, Layout};
use crate::Case;
use ospfag::engine::Analyzer;
use ospfag::model::Attr;
use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;
use std::path::Path;
use std::time::Instant;

pub const IMAGE: &str = "ospfag-dna:1";

/// One FIB entry of DNA: (node, prefix, interface, next-hop address).
type Entry = (String, String, String, String);

/// "+ fwd NODE IPNUM LEN INTF LEN NEXTHOP" (DDlogWrapper.collectFibs, the length twice) into
/// (insert?, entry).
fn parse_line(l: &str) -> Option<(bool, Entry)> {
    let p: Vec<&str> = l.split_whitespace().collect();
    if p.len() < 8 || p[1] != "fwd" {
        return None;
    }
    let num: u64 = p[3].parse().ok()?;
    Some((p[0] == "+", (p[2].to_string(), format!("{}/{}", ip(num as u32), p[4]), p[5].to_string(), p[7].to_string())))
}

fn apply(fib: &mut BTreeSet<Entry>, lines: &[&str]) -> usize {
    let mut n = 0;
    for l in lines {
        if let Some((ins, e)) = parse_line(l) {
            n += 1;
            if ins {
                fib.insert(e);
            } else {
                fib.remove(&e);
            }
        }
    }
    n
}

/// Next-hop routers per (node, prefix), as in BL5 (an unknown address stays "?addr").
fn next_hops(fib: &BTreeSet<Entry>, lay: &Layout) -> HashMap<(String, String), BTreeSet<String>> {
    let mut m: HashMap<(String, String), BTreeSet<String>> = HashMap::new();
    for (node, pfx, _, nh) in fib {
        let r = nh.parse::<std::net::Ipv4Addr>().ok().and_then(|a| lay.ip_owner.get(&u32::from(a)));
        m.entry((node.clone(), pfx.clone())).or_default().insert(r.cloned().unwrap_or_else(|| format!("?{nh}")));
    }
    m
}

/// Route rows: (from, prefix label, ours, DNA, agree).
fn compare_routes(case: &Case, lay: &Layout, pred: &serde_json::Value, fib: &BTreeSet<Entry>) -> Vec<(String, String, String, String, bool)> {
    let net = &case.net;
    let nh = next_hops(fib, lay);
    let hops_of = |x: Option<&serde_json::Value>| -> Option<Vec<String>> {
        x.and_then(|v| v.as_array()).map(|a| {
            let mut v: Vec<String> = a.iter().filter_map(|x| x.as_str().map(String::from)).collect();
            v.sort();
            v
        }).filter(|v| !v.is_empty())
    };
    let show = |x: &Option<Vec<String>>| x.as_ref().map_or("none".to_string(), |v| v.join(" "));
    let mut rows = Vec::new();
    for u in net.routers.keys() {
        for t in net.routers.keys().filter(|t| *t != u) {
            let mut prefixes = vec![(format!("lo {t}"), format!("{}/32", ip(lay.loopback[t])), hops_of(pred["routes"][u].get(t)))];
            for s in net.subnets.values().filter(|s| &s.router == t) {
                let ours = match pred.get("subnet_routes") {
                    Some(sr) => hops_of(sr[u].get(&s.id)),
                    None => hops_of(pred["routes"][u].get(t)),
                };
                prefixes.push((format!("subnet {}", s.id), lay.subnet_pfx[&s.id].text(), ours));
            }
            for (label, pfx, ours) in prefixes {
                let dna: Option<Vec<String>> = nh.get(&(lay.node[u].clone(), pfx.clone())).map(|s| s.iter().cloned().collect());
                let agree = ours == dna;
                rows.push((u.clone(), format!("{label} {pfx}"), show(&ours), show(&dna), agree));
            }
        }
    }
    rows
}

fn median(v: &mut [f64]) -> f64 {
    if v.is_empty() {
        return f64::NAN;
    }
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = v.len();
    if n % 2 == 1 { v[n / 2] } else { (v[n / 2 - 1] + v[n / 2]) / 2.0 }
}

struct NetRes {
    name: String,
    routers: usize,
    links: usize,
    status: String,
    init_ms: f64,
    dna_links: usize,
    router_failures: usize,
    base: (usize, usize),
    failures: (usize, usize),
    restored: (usize, usize),
    dna_fail_ms: Vec<f64>,
    dna_fib_ms: Vec<f64>,
    dna_check_ms: Vec<f64>,
    dna_both_ms: Vec<f64>,
    ours_whatif_ms: Vec<f64>,
    ours_predict_ms: Vec<f64>,
}

pub fn cmd_dna(root: &Path, cases: &[Case], from_raw: bool) -> Result<(), String> {
    let out = root.join("results").join("bl8");
    for d in ["raw", "logs"] {
        std::fs::create_dir_all(out.join(d)).map_err(|e| e.to_string())?;
    }
    let snaps = root.join("results").join("bl_batfish").join("snapshots");
    let mut lays = Vec::new();
    for case in cases {
        let lay = Layout::new(&case.net).map_err(|e| format!("{}: {e}", case.name))?;
        crate::export::write_snapshot(&snaps.join(&case.name).join("base"), &case.net, &lay, None)?;
        lays.push(lay);
    }
    let mut run_log = String::new();
    if !from_raw {
        let mount = format!("type=bind,source={},target=/work", root.display());
        let mut a: Vec<String> = ["run", "--rm", "--mount", &mount, IMAGE, "sh", "/work/baselines/dna/run_bl8.sh"]
            .iter().map(|s| s.to_string()).collect();
        a.extend(cases.iter().map(|c| c.name.clone()));
        let args: Vec<&str> = a.iter().map(|s| s.as_str()).collect();
        let t = Instant::now();
        let r = std::process::Command::new("docker").args(&args).output().map_err(|e| format!("docker: {e}"))?;
        run_log = format!("{}{}", String::from_utf8_lossy(&r.stdout), String::from_utf8_lossy(&r.stderr));
        let _ = writeln!(run_log, "docker run: exit {:?}, {:.1} s", r.status.code(), t.elapsed().as_secs_f64());
        std::fs::write(out.join("run_log.txt"), &run_log).map_err(|e| e.to_string())?;
        print!("{run_log}");
    } else if let Ok(s) = std::fs::read_to_string(out.join("run_log.txt")) {
        run_log = s;
    }
    let mut cmp = String::from("network,change,from,prefix,ours,dna,agree\n");
    let mut times = String::from("network,link,dna_fail_fib_ms,dna_fail_check_ms,dna_restore_fib_ms,dna_restore_check_ms,ours_whatif_ms,ours_predict_ms\n");
    let mut res = Vec::new();
    for (case, lay) in cases.iter().zip(&lays) {
        let net = &case.net;
        let raw = out.join("raw").join(&case.name);
        let mut nr = NetRes { name: case.name.clone(), routers: net.routers.len(), links: net.links.len(), status: String::new(),
                              init_ms: f64::NAN, dna_links: 0, router_failures: 0, base: (0, 0), failures: (0, 0), restored: (0, 0),
                              dna_fail_ms: vec![], dna_fib_ms: vec![], dna_check_ms: vec![], dna_both_ms: vec![],
                              ours_whatif_ms: vec![], ours_predict_ms: vec![] };
        let exit = run_log.lines().find(|l| l.starts_with(&format!("{} exit ", case.name))).map(|l| l.to_string());
        let read = |f: &str| std::fs::read_to_string(raw.join(f));
        let (Ok(base_txt), Ok(times_txt)) = (read("fib_base.txt"), read("times.csv")) else {
            let log = std::fs::read_to_string(out.join("logs").join(format!("{}.log", case.name))).unwrap_or_default();
            let last = log.lines().filter(|l| !l.trim().is_empty()).find(|l| l.contains("Exception") || l.contains("Error"))
                .or_else(|| log.lines().rev().find(|l| !l.trim().is_empty())).unwrap_or("").trim().to_string();
            nr.status = format!("DNA failed ({}): {}", exit.unwrap_or_else(|| "no exit line".into()), last);
            println!("{:<26} {}", case.name, nr.status);
            res.push(nr);
            continue;
        };
        let complete = exit.as_deref().is_some_and(|l| l.contains(" exit 0 "));
        nr.init_ms = read("init.txt").ok().and_then(|s| s.split_whitespace().nth(1).and_then(|x| x.parse().ok())).unwrap_or(f64::NAN);
        let mut base = BTreeSet::new();
        apply(&mut base, &base_txt.lines().collect::<Vec<_>>());
        let pred0 = ospfag::predict::predict(net, &[])?;
        for (u, p, o, d, ag) in compare_routes(case, lay, &pred0, &base) {
            nr.base.1 += 1;
            nr.base.0 += ag as usize;
            if !ag {
                let _ = writeln!(cmp, "{},base,{u},{p},{o},{d},0", case.name);
            }
        }
        // our link index per DNA link end pair
        let mut link_of: HashMap<BTreeSet<String>, usize> = HashMap::new();
        for (j, l) in net.links.iter().enumerate() {
            let e = &lay.link_if[j];
            let k: BTreeSet<String> = [format!("{}:{}", lay.node[&l.a], e[0].0), format!("{}:{}", lay.node[&l.b], e[1].0)].into();
            link_of.insert(k, j);
        }
        let mut an = Analyzer::new(net, "C1");
        for row in times_txt.lines().skip(1) {
            let c: Vec<&str> = row.split(',').collect();
            if c.len() < 7 {
                continue;
            }
            nr.dna_links += 1;
            let key: BTreeSet<String> = [c[1].to_string(), c[2].to_string()].into();
            let Some(&j) = link_of.get(&key) else { continue }; // a host's link to its router
            let l = &net.links[j];
            if !l.usable() {
                continue;
            }
            nr.router_failures += 1;
            let f: Vec<f64> = c[3..7].iter().map(|x| x.parse().unwrap_or(f64::NAN)).collect();
            nr.dna_fib_ms.push(f[0]);
            nr.dna_check_ms.push(f[1]);
            nr.dna_fail_ms.push(f[0] + f[1]);
            nr.dna_both_ms.push(f[0] + f[1] + f[2] + f[3]);
            // DNA's tables after the failure and after the restore
            let txt = read(&format!("fail_{}.txt", c[0])).unwrap_or_default();
            let lines: Vec<&str> = txt.lines().collect();
            let fi = lines.iter().position(|x| *x == "fail").unwrap_or(lines.len());
            let ri = lines.iter().position(|x| *x == "restore").unwrap_or(lines.len());
            let mut after = base.clone();
            apply(&mut after, &lines[fi.min(ri)..ri]);
            let spec = format!("fail {} {}", l.a, l.b);
            let t = Instant::now();
            let pred = ospfag::predict::predict(net, std::slice::from_ref(&spec))?;
            nr.ours_predict_ms.push(t.elapsed().as_secs_f64() * 1e3);
            for (u, p, o, d, ag) in compare_routes(case, lay, &pred, &after) {
                nr.failures.1 += 1;
                nr.failures.0 += ag as usize;
                if !ag {
                    let _ = writeln!(cmp, "{},{spec},{u},{p},{o},{d},0", case.name);
                }
            }
            let mut back = after;
            apply(&mut back, &lines[(ri + 1).min(lines.len())..]);
            nr.restored.1 += 1;
            nr.restored.0 += (back == base) as usize;
            // our incremental what-if of the same failure (apply, goal costs, undo): median of 5
            let mut w = Vec::new();
            for _ in 0..5 {
                let t = Instant::now();
                let _ = an.whatif_links(&[(j, Attr::Up(false))], false, false);
                w.push(t.elapsed().as_secs_f64() * 1e3);
            }
            let wm = median(&mut w);
            nr.ours_whatif_ms.push(wm);
            let _ = writeln!(times, "{},{spec},{:.3},{:.3},{:.3},{:.3},{:.4},{:.3}", case.name, f[0], f[1], f[2], f[3], wm,
                             nr.ours_predict_ms.last().unwrap());
        }
        nr.status = if complete { "ok".into() } else { format!("DNA stopped early ({}), {} links done", exit.unwrap_or_else(|| "no exit line".into()), nr.dna_links) };
        println!("{:<26} {}  base routes {}/{}  failure routes {}/{}  restored {}/{}", case.name, nr.status, nr.base.0, nr.base.1,
                 nr.failures.0, nr.failures.1, nr.restored.0, nr.restored.1);
        res.push(nr);
    }
    std::fs::write(out.join("compare.csv"), cmp).map_err(|e| e.to_string())?;
    std::fs::write(out.join("times.csv"), times).map_err(|e| e.to_string())?;
    write_summary(&out, &res)
}

fn write_summary(out: &Path, res: &[NetRes]) -> Result<(), String> {
    let mut s = String::new();
    let _ = writeln!(s, "# BL8: DNA (NSDI 2022) against our engine, single link failures\n");
    let _ = writeln!(s, "DNA: the authors' prototype at commit 6dc8c7f, built in `baselines/dna/Dockerfile` (DDlog v1.2.3, Java 11), \
run by `baselines/dna/run_bl8.sh` with `Bl8.java` (DNA's own `EvalLinkFailure`, each failure restored in its own transaction). \
DNA's FIB stage is its Differential Dataflow control-plane model (`routing.dl`), its check stage the incremental data-plane \
verifier (APKeep). Ours: an incremental what-if of the attack graph at C1 (apply the failure, all goal costs, undo; median of \
5) and a fresh prediction of routing and reach (`ospfag::predict`). Times in ms; medians over the router-to-router links \
of each network. Routes: for every router and every prefix of another router (its loopback and its subnets), DNA's next-hop \
routers equal ours.\n");
    let _ = writeln!(s, "| Network | Routers | Links | DNA status | DNA init | Router links failed | Routes after init | Routes after each failure | Restore gives the base tables | DNA failure: FIB | DNA failure: check | DNA failure: both | DNA failure and restore | Ours: what-if | Ours: fresh prediction |");
    let _ = writeln!(s, "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|");
    let f = |x: f64| if x.is_nan() { "-".to_string() } else if x < 1.0 { format!("{x:.3}") } else { format!("{x:.1}") };
    let (mut tb, mut tf, mut tr) = ((0, 0), (0, 0), (0, 0));
    let mut ratio = Vec::new();
    for r in res {
        let mut a = r.dna_fib_ms.clone();
        let mut b = r.dna_check_ms.clone();
        let mut c = r.dna_fail_ms.clone();
        let mut d = r.dna_both_ms.clone();
        let mut w = r.ours_whatif_ms.clone();
        let mut p = r.ours_predict_ms.clone();
        for (x, y) in r.dna_fail_ms.iter().zip(&r.ours_whatif_ms) {
            if *y > 0.0 {
                ratio.push(x / y);
            }
        }
        tb = (tb.0 + r.base.0, tb.1 + r.base.1);
        tf = (tf.0 + r.failures.0, tf.1 + r.failures.1);
        tr = (tr.0 + r.restored.0, tr.1 + r.restored.1);
        let _ = writeln!(s, "| {} | {} | {} | {} | {} | {} | {}/{} | {}/{} | {}/{} | {} | {} | {} | {} | {} | {} |", r.name, r.routers, r.links,
                         r.status, f(r.init_ms), r.router_failures, r.base.0, r.base.1, r.failures.0, r.failures.1, r.restored.0, r.restored.1,
                         f(median(&mut a)), f(median(&mut b)), f(median(&mut c)), f(median(&mut d)), f(median(&mut w)), f(median(&mut p)));
    }
    let ok = res.iter().filter(|r| r.status == "ok").count();
    let _ = writeln!(s, "\nNetworks: {}, DNA finished on {ok}. Routes after init: {}/{} agree; after each failure: {}/{} agree; \
restores that give back the base tables: {}/{}.", res.len(), tb.0, tb.1, tf.0, tf.1, tr.0, tr.1);
    if !ratio.is_empty() {
        let n = ratio.len();
        let mut q = ratio.clone();
        let m = median(&mut q);
        let _ = writeln!(s, "\nDNA's failure update (FIB and check) over our what-if, per failure ({n} failures): median {m:.1}x, \
smallest {:.1}x, largest {:.1}x. The two do different work: DNA computes forwarding tables and edge-to-edge reachability from \
parsed configurations; ours computes OSPF routes, flow reach and attack costs from our network model. Both are incremental.",
                         q.first().unwrap(), q.last().unwrap());
    }
    let _ = writeln!(s, "\nDifferences: `compare.csv` (only disagreeing rows). Per failure times: `times.csv`. DNA's own output: `raw/`, logs: `logs/`.");
    std::fs::write(out.join("summary.md"), s).map_err(|e| e.to_string())
}
