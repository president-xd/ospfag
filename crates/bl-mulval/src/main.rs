//! bl-mulval: baseline BL2. Runs MulVAL (Ou et al. 2005/2006) on our networks at capability level
//! C0 and compares the goal sets with our ladder's C0 level; also times MulVAL's full regeneration.
//!
//!   bl-mulval export  NET [-o OUT.P] [--all-hosts]   write the MulVAL input facts
//!   bl-mulval compare NET [--reps K] [--ladder-max-hosts N]   run MulVAL (Docker), print both goal sets and the verdict
//!   bl-mulval gen     [--sizes 4,8,..] [--seed S]    generated networks -> results/bl_mulval/nets/
//!   bl-mulval bench   [--reps K] [--only S] [--ladder-max-hosts N]   all networks -> results/bl_mulval/{compare,timing}.csv
//!
//! The image must exist: docker build -t ospfag-mulval:1 baselines/mulval

mod export;
mod mulval;
mod summary;

use mulval::Container;
use ospfag::engine::{ladder, Analyzer};
use ospfag::model::{self, Network};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Instant;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap().to_path_buf()
}

fn out_dir() -> PathBuf {
    root().join("results").join("bl_mulval")
}

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned())
}

fn median(v: &[f64]) -> f64 {
    let mut s = v.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap());
    if s.is_empty() { f64::NAN } else { s[s.len() / 2] }
}

fn set_str(s: &BTreeSet<String>) -> String {
    if s.is_empty() { "{}".into() } else { format!("{{{}}}", s.iter().cloned().collect::<Vec<_>>().join(", ")) }
}

// ------------------------------------------------------------------ one comparison
struct Row {
    name: String,
    file: String,
    routers: usize,
    subnets: usize,
    hosts: usize,
    goals: Vec<String>,
    hacl: usize,
    facts: usize,
    ours_goals: BTreeSet<String>,
    mv_goals: BTreeSet<String>,
    ours_exec: BTreeSet<String>,
    mv_exec: BTreeSet<String>,
    graph: mulval::RunOut,
    mv_total: Vec<f64>,
    mv_xsb: Vec<f64>,
    mv_java: Vec<f64>,
    mv_other: Vec<f64>,
    ours_build: Vec<f64>,
    ladder_s: f64,
    export_s: f64,
    cause: String,
}

impl Row {
    fn goals_equal(&self) -> bool {
        self.ours_goals == self.mv_goals
    }
    fn exec_equal(&self) -> bool {
        self.ours_exec == self.mv_exec
    }
    fn verdict(&self) -> &'static str {
        match (self.goals_equal(), self.exec_equal()) {
            (true, true) => "AGREE",
            (true, false) => "GOALS AGREE, HOST SETS DIFFER",
            _ => "DIFFER",
        }
    }
}

/// Differences we can explain without looking (see README, "Differences").
fn known_cause(net: &Network, ours: &BTreeSet<String>, mv: &BTreeSet<String>) -> String {
    let diff: BTreeSet<&String> = ours.symmetric_difference(mv).collect();
    if diff.is_empty() {
        return String::new();
    }
    if diff.iter().all(|h| **h == net.attacker) {
        return "our-model difference: the attacker's start host is compromised by definition in our model; \
                MulVAL's attackerLocated does not imply execCode".into();
    }
    "UNEXPLAINED".into()
}

/// `ladder_max_hosts`: above this many hosts the full ladder (C0..C3 and F1, minutes on the largest
/// networks) is skipped and the C0 goals come from `Analyzer::new(net, "C0").goal_results()`, which
/// is exactly what `ladder()` computes for its C0 level.
fn compare_one(c: &Container, path: &Path, name: &str, reps: usize, ladder_max_hosts: usize, overhead: f64) -> Result<Row, String> {
    let file = path.to_string_lossy().to_string();
    let net = model::load(&file)?;
    let mut ours_build = Vec::new();
    let mut ours_exec = BTreeSet::new();
    let mut ours_goals = BTreeSet::new();
    for i in 0..reps.max(1) {
        let a = Analyzer::new(&net, "C0");
        ours_build.push(a.build_seconds);
        if i == 0 {
            ours_goals = a.goal_results().into_iter().filter(|(_, r)| r.is_some()).map(|(g, _)| g).collect();
            ours_exec = a
                .canon_values(0)
                .keys()
                .filter_map(|k| k.strip_prefix("exec|").map(String::from))
                .filter(|h| *h != net.attacker)
                .collect();
        }
    }
    // ours: the ladder's C0 level (levels.C0[goal] != null, and first_level == "C0")
    let mut ladder_s = f64::NAN;
    if net.hosts.len() <= ladder_max_hosts {
        let t = Instant::now();
        let lad = ladder(&net, false);
        ladder_s = t.elapsed().as_secs_f64();
        let c0: BTreeSet<String> = lad.levels["C0"].iter().filter(|(_, r)| r.is_some()).map(|(g, _)| g.clone()).collect();
        let first_c0: BTreeSet<String> =
            lad.first.iter().filter(|(_, l)| l.as_deref() == Some("C0")).map(|(g, _)| g.clone()).collect();
        if c0 != first_c0 || c0 != ours_goals {
            return Err(format!("{name}: ladder levels.C0 {c0:?}, first_level==C0 {first_c0:?} and the C0 analyzer \
                                {ours_goals:?} disagree"));
        }
    }
    // MulVAL, the network's own goals (timed)
    let t = Instant::now();
    let ex = export::export(&net, &net.goals)?;
    let export_s = t.elapsed().as_secs_f64();
    let runs = out_dir().join("runs");
    let mut mv_total = Vec::new();
    let mut mv_xsb = Vec::new();
    let mut mv_java = Vec::new();
    let mut mv_other = Vec::new();
    let mut graph = mulval::RunOut::default();
    for i in 0..reps.max(1) {
        let dir = runs.join(name);
        let r = c.run(name, &ex.text, if i == 0 { Some(dir.as_path()) } else { None })?;
        // MulVAL's time: the run timed on the host with a monotonic clock, minus the fixed cost of an
        // empty docker exec. The container's own timers use its wall clock, which jumps when Docker's
        // VM syncs its time (backwards by up to a second, and a few percent fast over long runs), so
        // they give only the split into XSB, Java and the rest.
        mv_total.push((r.host_s - overhead).max(0.0));
        mv_xsb.push(r.xsb_s);
        mv_java.push(r.java_s);
        mv_other.push(r.total_s - r.xsb_s - r.java_s);
        if i == 0 {
            graph = r;
        } else if r.rc != graph.rc {
            return Err(format!("{name}: MulVAL exit code changed between runs ({} then {})", graph.rc, r.rc));
        }
    }
    let goal_set: BTreeSet<&String> = net.goals.iter().collect();
    let mv_goals: BTreeSet<String> = graph.exec.iter().filter(|h| goal_set.contains(h)).cloned().collect();
    // MulVAL, every host except the start host as a goal (which hosts it can compromise at all)
    let all: Vec<String> = net.hosts.keys().filter(|h| **h != net.attacker).cloned().collect();
    let ex_all = export::export(&net, &all)?;
    let name_all = format!("{name}_all");
    let r_all = c.run(&name_all, &ex_all.text, Some(runs.join(&name_all).as_path()))?;
    let mv_exec: BTreeSet<String> = r_all.exec.iter().filter(|h| **h != net.attacker).cloned().collect();
    let mut cause = known_cause(&net, &ours_goals, &mv_goals);
    if cause.is_empty() {
        cause = known_cause(&net, &ours_exec, &mv_exec);
    }
    Ok(Row {
        name: name.to_string(),
        file: path.strip_prefix(root()).unwrap_or(path).to_string_lossy().replace('\\', "/"),
        routers: net.routers.len(),
        subnets: net.subnets.len(),
        hosts: net.hosts.len(),
        goals: net.goals.clone(),
        hacl: ex.hacl,
        facts: ex.facts,
        ours_goals,
        mv_goals,
        ours_exec,
        mv_exec,
        graph,
        mv_total,
        mv_xsb,
        mv_java,
        mv_other,
        ours_build,
        ladder_s,
        export_s,
        cause,
    })
}

fn print_row(r: &Row) {
    let g = &r.graph;
    println!("network: {} ({})", r.name, r.file);
    println!("  size: {} routers, {} subnets, {} hosts; goals: {}", r.routers, r.subnets, r.hosts, r.goals.join(", "));
    println!("  MulVAL input: {} facts, {} of them hacl", r.facts, r.hacl);
    println!("  ours, ladder level C0  : {}{}", set_str(&r.ours_goals),
             if r.ladder_s.is_nan() { "  (C0 analyzer; full ladder skipped for this size)" } else { "" });
    println!("  MulVAL execCode goals  : {}", set_str(&r.mv_goals));
    println!("  goal sets              : {}", if r.goals_equal() { "IDENTICAL" } else { "DIFFERENT" });
    println!("  all compromisable hosts: ours {}, MulVAL {} -> {}", r.ours_exec.len(), r.mv_exec.len(),
             if r.exec_equal() { "IDENTICAL" } else { "DIFFERENT" });
    if !r.exec_equal() {
        let a: BTreeSet<String> = r.ours_exec.difference(&r.mv_exec).cloned().collect();
        let b: BTreeSet<String> = r.mv_exec.difference(&r.ours_exec).cloned().collect();
        println!("    only ours: {}   only MulVAL: {}", set_str(&a), set_str(&b));
    }
    println!("  MulVAL attack graph    : {} vertices ({} AND, {} OR, {} LEAF), {} arcs; graph_gen exit {}",
             g.vertices, g.and_n, g.or_n, g.leaf_n, g.arcs, g.rc);
    println!("  MulVAL time (median of {}): {:.3} s full graph_gen.sh (XSB {:.3} s, Java XML {:.3} s)",
             r.mv_total.len(), median(&r.mv_total), median(&r.mv_xsb), median(&r.mv_java));
    println!("  ours: C0 build {:.6} s (median of {}), full ladder C0..C3+F1 {}; export {:.3} s",
             median(&r.ours_build), r.ours_build.len(),
             if r.ladder_s.is_nan() { "skipped".to_string() } else { format!("{:.3} s", r.ladder_s) }, r.export_s);
    println!("  verdict: {}{}", r.verdict(), if r.cause.is_empty() { String::new() } else { format!(" ({})", r.cause) });
}

// ------------------------------------------------------------------ commands
fn cmd_export(args: &[String]) -> Result<(), String> {
    let net = model::load(args.first().ok_or("usage: bl-mulval export NET [-o OUT.P] [--all-hosts]")?)?;
    let goals: Vec<String> = if args.iter().any(|a| a == "--all-hosts") {
        net.hosts.keys().filter(|h| **h != net.attacker).cloned().collect()
    } else {
        net.goals.clone()
    };
    let ex = export::export(&net, &goals)?;
    match arg(args, "-o") {
        Some(p) => {
            std::fs::write(&p, &ex.text).map_err(|e| format!("{p}: {e}"))?;
            println!("wrote {p}: {} facts ({} hacl)", ex.facts, ex.hacl);
        }
        None => print!("{}", ex.text),
    }
    Ok(())
}

fn stem(p: &Path) -> String {
    p.file_stem().unwrap().to_string_lossy().to_string()
}

fn cmd_compare(args: &[String]) -> Result<(), String> {
    let p = PathBuf::from(args.first().ok_or("usage: bl-mulval compare NET [--reps K]")?);
    let reps: usize = arg(args, "--reps").and_then(|x| x.parse().ok()).unwrap_or(1);
    let c = Container::start()?;
    let lmax: usize = arg(args, "--ladder-max-hosts").and_then(|x| x.parse().ok()).unwrap_or(usize::MAX);
    let overhead = c.exec_overhead()?;
    let r = compare_one(&c, &p, &stem(&p), reps, lmax, overhead)?;
    print_row(&r);
    Ok(())
}

/// The networks of the comparison: worked examples, golden rand*/ent*, inputs/, generated.
fn bench_networks() -> Vec<(String, PathBuf)> {
    let rt = root();
    let mut out = vec![
        ("we_i".to_string(), rt.join("inputs/worked_example_i.json")),
        ("we_ii".to_string(), rt.join("inputs/worked_example_ii.json")),
    ];
    let mut golden: Vec<PathBuf> = std::fs::read_dir(rt.join("tests/golden/nets"))
        .map(|d| d.filter_map(|e| e.ok().map(|e| e.path())).collect())
        .unwrap_or_default();
    golden.retain(|p| {
        let s = stem(p);
        p.extension().is_some_and(|e| e == "json") && (s.starts_with("rand") || s.starts_with("ent"))
    });
    let key = |p: &PathBuf| {
        let s = stem(p);
        let digits: String = s.chars().filter(|c| c.is_ascii_digit()).collect();
        (!s.starts_with("rand"), s.chars().take_while(|c| !c.is_ascii_digit()).collect::<String>(),
         digits.parse::<u64>().unwrap_or(0), s)
    };
    golden.sort_by_key(key);
    out.extend(golden.into_iter().map(|p| (stem(&p), p)));
    for f in ["ent_s1_a8", "pilot"] {
        out.push((f.to_string(), rt.join(format!("inputs/{f}.json"))));
    }
    let mut generated: Vec<PathBuf> = std::fs::read_dir(out_dir().join("nets"))
        .map(|d| d.filter_map(|e| e.ok().map(|e| e.path())).collect())
        .unwrap_or_default();
    generated.retain(|p| p.extension().is_some_and(|e| e == "json"));
    generated.sort_by_key(|p| (std::fs::metadata(p).map(|m| m.len()).unwrap_or(0), stem(p)));
    out.extend(generated.into_iter().map(|p| (stem(&p), p)));
    out.retain(|(_, p)| p.exists());
    out
}

fn csv(s: &str) -> String {
    if s.contains([',', '"', '\n']) { format!("\"{}\"", s.replace('"', "\"\"")) } else { s.to_string() }
}

fn join(s: &BTreeSet<String>) -> String {
    s.iter().cloned().collect::<Vec<_>>().join(";")
}

fn cmd_bench(args: &[String]) -> Result<(), String> {
    let reps: usize = arg(args, "--reps").and_then(|x| x.parse().ok()).unwrap_or(3);
    let only: Option<String> = arg(args, "--only");
    let lmax: usize = arg(args, "--ladder-max-hosts").and_then(|x| x.parse().ok()).unwrap_or(300);
    let nets: Vec<(String, PathBuf)> =
        bench_networks().into_iter().filter(|(n, _)| only.as_ref().is_none_or(|o| n.contains(o.as_str()))).collect();
    let c = Container::start()?;
    let dir = out_dir();
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let mut log = String::new();
    let overhead = c.exec_overhead()?;
    let _ = writeln!(log, "bl-mulval bench, {} networks, {} timing runs each\nimage {}:\n{}\nempty docker exec (subtracted \
                           from every MulVAL time): {:.4} s, median of 9", nets.len(), reps, mulval::IMAGE, c.versions(), overhead);
    print!("{log}");
    let mut rows = Vec::new();
    for (name, p) in &nets {
        let r = compare_one(&c, p, name, reps, lmax, overhead)?;
        println!("{:<14} hosts {:>4} hacl {:>7}  goals ours {} MulVAL {}  {}  MulVAL {:.3} s, ours {:.6} s",
                 r.name, r.hosts, r.hacl, r.ours_goals.len(), r.mv_goals.len(), r.verdict(),
                 median(&r.mv_total), median(&r.ours_build));
        let _ = writeln!(log, "{}", capture_row(&r));
        rows.push(r);
    }
    let mut cmp = String::from(
        "network,file,routers,subnets,hosts,goals,hacl_facts,input_facts,ours_c0_goals,mulval_goals,goals_equal,\
         ours_compromised_hosts,mulval_compromised_hosts,hosts_equal,only_ours,only_mulval,vertices,and_nodes,or_nodes,\
         leaf_nodes,arcs,graph_gen_exit,verdict,cause\n",
    );
    for r in &rows {
        let g = &r.graph;
        let a: BTreeSet<String> = r.ours_exec.difference(&r.mv_exec).cloned().collect();
        let b: BTreeSet<String> = r.mv_exec.difference(&r.ours_exec).cloned().collect();
        let f = [
            r.name.clone(), r.file.clone(), r.routers.to_string(), r.subnets.to_string(), r.hosts.to_string(),
            r.goals.join(";"), r.hacl.to_string(), r.facts.to_string(), join(&r.ours_goals), join(&r.mv_goals),
            r.goals_equal().to_string(), r.ours_exec.len().to_string(), r.mv_exec.len().to_string(),
            r.exec_equal().to_string(), join(&a), join(&b), g.vertices.to_string(), g.and_n.to_string(),
            g.or_n.to_string(), g.leaf_n.to_string(), g.arcs.to_string(), g.rc.to_string(), r.verdict().to_string(),
            r.cause.clone(),
        ];
        cmp += &f.iter().map(|x| csv(x)).collect::<Vec<_>>().join(",");
        cmp.push('\n');
    }
    let mut tim = String::from(
        "network,routers,subnets,hosts,hacl_facts,input_facts,vertices,arcs,reps,mulval_s,mulval_min_s,\
         mulval_xsb_s,mulval_java_s,mulval_other_s,export_s,ours_c0_build_s,ours_c0_build_min_s,ours_ladder_s,\
         mulval_over_ours\n",
    );
    let mut by_size: Vec<&Row> = rows.iter().collect();
    by_size.sort_by_key(|r| (r.hosts, r.hacl, r.name.clone()));
    for r in by_size {
        let (mt, mx, mj, mo) = (median(&r.mv_total), median(&r.mv_xsb), median(&r.mv_java), median(&r.mv_other));
        let ob = median(&r.ours_build);
        let min = |v: &[f64]| v.iter().cloned().fold(f64::INFINITY, f64::min);
        let _ = writeln!(
            tim,
            "{},{},{},{},{},{},{},{},{},{:.4},{:.4},{:.4},{:.4},{:.4},{:.4},{:.6},{:.6},{},{:.0}",
            csv(&r.name), r.routers, r.subnets, r.hosts, r.hacl, r.facts, r.graph.vertices, r.graph.arcs,
            r.mv_total.len(), mt, min(&r.mv_total), mx, mj, mo, r.export_s, ob, min(&r.ours_build),
            if r.ladder_s.is_nan() { String::new() } else { format!("{:.4}", r.ladder_s) }, mt / ob
        );
    }
    let w = |f: &str, s: &str| std::fs::write(dir.join(f), s).map_err(|e| format!("{f}: {e}"));
    w("compare.csv", &cmp)?;
    w("timing.csv", &tim)?;
    w("bench_log.txt", &log)?;
    let agree = rows.iter().filter(|r| r.goals_equal()).count();
    let hosts = rows.iter().filter(|r| r.exec_equal()).count();
    println!("\ngoal sets identical on {agree} of {} networks; compromisable-host sets identical on {hosts} of {}",
             rows.len(), rows.len());
    for r in rows.iter().filter(|r| !r.goals_equal() || !r.exec_equal()) {
        println!("  {}: {} ({})", r.name, r.verdict(), r.cause);
    }
    println!("wrote {}, {}, {}", dir.join("compare.csv").display(), dir.join("timing.csv").display(),
             dir.join("bench_log.txt").display());
    Ok(())
}

fn capture_row(r: &Row) -> String {
    let g = &r.graph;
    format!(
        "{}: hosts {}, hacl {}, ours C0 {} | MulVAL {} | {} | hosts ours {} MulVAL {} | graph {}V/{}A | MulVAL runs {:?} s | ours builds {:?} s{}",
        r.name, r.hosts, r.hacl, set_str(&r.ours_goals), set_str(&r.mv_goals), r.verdict(), r.ours_exec.len(),
        r.mv_exec.len(), g.vertices, g.arcs, r.mv_total, r.ours_build,
        if r.cause.is_empty() { String::new() } else { format!(" | cause: {}", r.cause) }
    )
}

/// Generated networks of growing size, with the core network maker (the same output as
/// `ospfag generate --seed S --access N -o OUT`).
fn cmd_gen(args: &[String]) -> Result<(), String> {
    let sizes: Vec<usize> = arg(args, "--sizes")
        .unwrap_or_else(|| "4,8,16,32,64,128".into())
        .split(',')
        .filter_map(|x| x.trim().parse().ok())
        .collect();
    let seed: u64 = arg(args, "--seed").unwrap_or_else(|| "1".into()).parse().map_err(|_| "bad --seed")?;
    let dir = out_dir().join("nets");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    for n in sizes {
        let out = dir.join(format!("gen_s{seed}_a{n:03}.json"));
        let o = ospfag::generate::Opts { seed, n_access: n, ..Default::default() };
        let d = ospfag::generate::enterprise(&o)?;
        std::fs::write(&out, serde_json::to_string_pretty(&d).unwrap() + "\n").map_err(|e| e.to_string())?;
        let net = model::load(&out.to_string_lossy())?;
        println!("{}: {} routers, {} subnets, {} hosts", out.display(), net.routers.len(), net.subnets.len(), net.hosts.len());
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first() else {
        eprintln!("usage: bl-mulval export|compare|gen|bench|summary ...");
        std::process::exit(2);
    };
    let rest = &args[1..];
    let r = match cmd.as_str() {
        "export" => cmd_export(rest),
        "compare" => cmd_compare(rest),
        "gen" => cmd_gen(rest),
        "bench" => cmd_bench(rest),
        "summary" => summary::write(&out_dir()),
        c => Err(format!("unknown command {c}")),
    };
    if let Err(e) = r {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
