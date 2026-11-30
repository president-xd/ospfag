//! `bl-mulval summary`: results/bl_mulval/summary.md from compare.csv and timing.csv (no hand-typed
//! numbers), for the project's RESULTS.md.

use std::collections::BTreeMap;
use std::path::Path;

fn split(line: &str) -> Vec<String> {
    let (mut out, mut cur, mut q, mut it) = (Vec::new(), String::new(), false, line.chars().peekable());
    while let Some(c) = it.next() {
        match (c, q) {
            ('"', true) if it.peek() == Some(&'"') => {
                cur.push('"');
                it.next();
            }
            ('"', _) => q = !q,
            (',', false) => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out
}

fn read(path: &Path) -> Result<Vec<BTreeMap<String, String>>, String> {
    let t = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut lines = t.lines();
    let keys = split(lines.next().ok_or("empty csv")?);
    Ok(lines.filter(|l| !l.is_empty()).map(|l| keys.iter().cloned().zip(split(l)).collect()).collect())
}

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    if v.is_empty() {
        return f64::NAN;
    }
    let m = v.len() / 2;
    if v.len() % 2 == 1 { v[m] } else { (v[m - 1] + v[m]) / 2.0 }
}

fn set_of(file: &str, name: &str) -> &'static str {
    if name.starts_with("we_") {
        "worked examples"
    } else if file.contains("tests/golden") && name.starts_with("rand") {
        "golden random"
    } else if file.contains("tests/golden") {
        "golden company"
    } else if file.contains("results/bl_mulval/nets") {
        "generated (ospfag generate)"
    } else {
        "inputs/"
    }
}

pub fn write(dir: &Path) -> Result<(), String> {
    let cmp = read(&dir.join("compare.csv"))?;
    let tim = read(&dir.join("timing.csv"))?;
    let g = |r: &BTreeMap<String, String>, k: &str| r.get(k).cloned().unwrap_or_default();
    let n = |s: String| s.split(';').filter(|x| !x.is_empty()).count();
    let mut l = vec![
        "MulVAL (XSB 3.8.0, risksense/mulval commit 07d279f, in Docker; see `baselines/mulval/README.md`) gets the same \
         two-direction reach as our model as `hacl` facts, so this checks the attack-graph part: exploit chaining from the \
         start host. It is compared with our level C0 (no router can be taken over, routing fixed). Written by \
         `bl-mulval summary` from `compare.csv` and `timing.csv`.\n"
            .to_string(),
        "| Set | Networks | Goals | Goals reached, ours / MulVAL | Goal sets identical | Compromisable-host sets identical |".into(),
        "|---|---|---|---|---|---|".into(),
    ];
    let mut by: BTreeMap<&str, Vec<&BTreeMap<String, String>>> = BTreeMap::new();
    for r in &cmp {
        by.entry(set_of(&g(r, "file").replace('\\', "/"), &g(r, "network"))).or_default().push(r);
    }
    let row = |name: &str, rs: &[&BTreeMap<String, String>]| {
        let goals: usize = rs.iter().map(|r| n(g(r, "goals"))).sum();
        let ours: usize = rs.iter().map(|r| n(g(r, "ours_c0_goals"))).sum();
        let mv: usize = rs.iter().map(|r| n(g(r, "mulval_goals"))).sum();
        let ge = rs.iter().filter(|r| g(r, "goals_equal") == "true").count();
        let he = rs.iter().filter(|r| g(r, "hosts_equal") == "true").count();
        format!("| {name} | {} | {goals} | {ours} / {mv} | {ge} of {} | {he} of {} |", rs.len(), rs.len(), rs.len())
    };
    for (k, rs) in &by {
        l.push(row(k, rs));
    }
    let all: Vec<&BTreeMap<String, String>> = cmp.iter().collect();
    l.push(row("**all**", &all));
    let mut causes: BTreeMap<String, usize> = BTreeMap::new();
    for r in &cmp {
        if g(r, "verdict") != "AGREE" {
            *causes.entry(format!("{} ({})", g(r, "verdict"), g(r, "cause"))).or_default() += 1;
        }
    }
    l.push(if causes.is_empty() {
        "\nDifferences: none.\n".into()
    } else {
        format!("\nDifferences: {causes:?}.\n")
    });
    l.push("Timing: MulVAL's full run (`graph_gen.sh -l`: XSB reasoning, attack-graph construction and output), \
            timed on the host with a monotonic clock minus the cost of an empty `docker exec`, against our C0 build \
            (routing, reach, rules and solve). Minimum of the repeats. Our reach computation that produced MulVAL's \
            `hacl` facts is not in MulVAL's time (`export_s`).\n"
        .into());
    l.push("| Network | Routers | Hosts | hacl facts | MulVAL (s) | Ours, C0 build (s) | MulVAL / ours |".into());
    l.push("|---|---|---|---|---|---|---|".into());
    let generated: Vec<&BTreeMap<String, String>> = tim.iter().filter(|r| g(r, "network").starts_with("gen_")).collect();
    for r in &generated {
        let (m, o) = (g(r, "mulval_min_s").parse::<f64>().unwrap_or(f64::NAN), g(r, "ours_c0_build_min_s").parse::<f64>().unwrap_or(f64::NAN));
        l.push(format!("| {} | {} | {} | {} | {m:.3} | {o:.5} | {:.0}x |", g(r, "network"), g(r, "routers"), g(r, "hosts"),
                       g(r, "hacl_facts"), m / o));
    }
    let small: Vec<f64> = tim.iter().filter(|r| !g(r, "network").starts_with("gen_")).filter_map(|r| g(r, "mulval_min_s").parse().ok()).collect();
    l.push(format!(
        "\nOn the {} smaller networks (worked examples, golden and inputs/), MulVAL takes a median {:.2} s, mostly the fixed cost \
         of starting XSB and Java. Every repeat is in `bench_log.txt`; the conditions of the final run (power, other jobs) are in \
         `results/final_logs/steps.txt`.\n",
        small.len(),
        median(small)
    ));
    std::fs::write(dir.join("summary.md"), l.join("\n")).map_err(|e| e.to_string())?;
    println!("wrote {}", dir.join("summary.md").display());
    Ok(())
}
