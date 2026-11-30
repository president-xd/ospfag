//! `synthetic`: networks on synthetic router graphs, with the same enterprise parts as the real maps
//! (`topo::build`): Barabasi-Albert (power-law degrees), Holme-Kim (power-law degrees with
//! clustering), a square grid mesh, and Erdos-Renyi random graphs (largest component). Link costs are
//! whole numbers drawn uniformly from 1..=20, the same in both directions. Same arguments, same bytes.

use crate::check::check_value;
use crate::topo::{build_net, Topo};
use crate::util::{arg, json_bytes, root, write_file};
use ospfag::generate::Rng;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

pub const KINDS: [&str; 4] = ["ba", "hk", "grid", "er"];
pub const COST_SYN: &str = "a whole number drawn uniformly from 1..20 per link, the same in both directions";

fn edges(kind: &str, n: usize, rng: &mut Rng) -> BTreeSet<(usize, usize)> {
    let mut e = BTreeSet::new();
    let add = |e: &mut BTreeSet<(usize, usize)>, a: usize, b: usize| {
        if a != b {
            e.insert((a.min(b), a.max(b)));
        }
    };
    match kind {
        // preferential attachment, m = 2, starting from a triangle; "hk" adds a triangle step with p = 0.5
        "ba" | "hk" => {
            let mut ends: Vec<usize> = Vec::new();
            for (a, b) in [(0, 1), (1, 2), (0, 2)] {
                add(&mut e, a, b);
                ends.extend([a, b]);
            }
            for v in 3..n {
                let mut chosen: Vec<usize> = Vec::new();
                while chosen.len() < 2 {
                    let mut u = ends[rng.randint(0, ends.len() as i64 - 1) as usize];
                    if kind == "hk" && !chosen.is_empty() && rng.random() < 0.5 {
                        // triad formation: a neighbour of the first target
                        let first = chosen[0];
                        let nb: Vec<usize> = e.iter().filter_map(|&(a, b)| if a == first { Some(b) } else if b == first { Some(a) } else { None })
                            .filter(|x| *x != v && !chosen.contains(x)).collect();
                        if !nb.is_empty() {
                            u = nb[rng.randint(0, nb.len() as i64 - 1) as usize];
                        }
                    }
                    if !chosen.contains(&u) {
                        chosen.push(u);
                    }
                }
                for u in chosen {
                    add(&mut e, v, u);
                    ends.extend([v, u]);
                }
            }
        }
        "grid" => {
            let k = (n as f64).sqrt().round().max(2.0) as usize;
            for i in 0..k {
                for j in 0..k {
                    let v = i * k + j;
                    if j + 1 < k {
                        add(&mut e, v, v + 1);
                    }
                    if i + 1 < k {
                        add(&mut e, v, v + k);
                    }
                }
            }
        }
        // G(n, p) with mean degree 4
        _ => {
            let p = 4.0 / (n as f64 - 1.0);
            for a in 0..n {
                for b in a + 1..n {
                    if rng.random() < p {
                        add(&mut e, a, b);
                    }
                }
            }
        }
    }
    e
}

fn topo(kind: &str, n: usize, gseed: u64) -> Topo {
    let mut rng = Rng::new(0x5EED_0000 + 1000 * gseed + n as u64 + 7 * KINDS.iter().position(|k| *k == kind).unwrap_or(0) as u64);
    let e = edges(kind, n, &mut rng);
    let nodes: BTreeSet<usize> = e.iter().flat_map(|&(a, b)| [a, b]).collect();
    // largest connected component
    let mut comp: BTreeMap<usize, usize> = BTreeMap::new();
    let mut best: Vec<usize> = Vec::new();
    for &s in &nodes {
        if comp.contains_key(&s) {
            continue;
        }
        let mut c = vec![s];
        comp.insert(s, s);
        let mut i = 0;
        while i < c.len() {
            let u = c[i];
            for &(a, b) in &e {
                let w = if a == u { b } else if b == u { a } else { continue };
                if !comp.contains_key(&w) {
                    comp.insert(w, s);
                    c.push(w);
                }
            }
            i += 1;
        }
        if c.len() > best.len() {
            best = c;
        }
    }
    let keep: BTreeSet<usize> = best.into_iter().collect();
    let links: Vec<(usize, usize, i64, i64)> = e
        .iter()
        .filter(|(a, _)| keep.contains(a))
        .map(|&(a, b)| {
            let c = rng.randint(1, 20);
            (a, b, c, c)
        })
        .collect();
    let mut notes = Map::new();
    notes.insert("nodes_dropped_outside_largest_component".into(), Value::from((nodes.len() - keep.len()) as u64));
    Topo {
        dataset: "synthetic",
        name: format!("{kind}-n{n}-g{gseed}"),
        file: format!("generated: {kind}, {n} nodes, graph seed {gseed}"),
        sha256: String::new(),
        member: None,
        labels: keep.iter().map(|&i| (i, format!("{kind}{i}"))).collect(),
        links,
        cost_rule: COST_SYN,
        nodes_total: n,
        notes,
    }
}

pub fn run(args: &[String]) -> Result<(), String> {
    let root = root(args)?;
    let list = |name: &str, def: &str| -> Result<Vec<u64>, String> {
        arg(args, name).unwrap_or_else(|| def.into()).split(',').map(|s| s.trim().parse().map_err(|_| format!("bad {name} value {s}"))).collect()
    };
    let sizes = list("--sizes", "50,100,200")?;
    let gseeds = list("--graphs", "1,2")?;
    let rule = arg(args, "--p-rule").unwrap_or_else(|| "epss".into());
    let out_dir = root.join(arg(args, "--out").unwrap_or_else(|| "inputs/synthetic".into()));
    let mut idx = String::from("# Synthetic-topology networks\n\nBuilt by `ospfag-ingest synthetic`: router graphs of four kinds \
        (Barabasi-Albert m = 2; Holme-Kim m = 2 with triad formation p = 0.5; a square grid mesh; Erdos-Renyi with mean degree 4, \
        largest component), link costs ");
    idx.push_str(COST_SYN);
    idx.push_str(", and the enterprise parts of the real-topology networks (`inputs/real/INDEX.md`), filters `planted`, seed 1.\n\n\
        | File | Kind | Routers | Links | Hosts | CVEs | Controllable routers |\n|---|---|---|---|---|---|---|\n");
    let mut count = 0;
    for kind in KINDS {
        for &n in &sizes {
            for &g in &gseeds {
                let t = topo(kind, n as usize, g);
                let v = build_net(&root, &t, 1, "planted", &rule)?;
                let bytes = json_bytes(&v);
                let back: Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
                let s = check_value(&back).map_err(|e| format!("{}: generated file is invalid: {e}", t.name))?;
                let name = format!("syn-{}.json", t.name);
                write_file(&out_dir.join(&name), &bytes)?;
                idx.push_str(&format!("| `{name}` | {kind} | {} | {} | {} | {} | {} |\n", s.routers, s.links, s.hosts, s.vulns, s.controllable));
                count += 1;
            }
        }
    }
    write_file(&out_dir.join("INDEX.md"), idx.as_bytes())?;
    println!("wrote {count} files and INDEX.md to {}", out_dir.display());
    Ok(())
}
