//! `topology`: analyzable networks from real router maps plus real CVEs.
//!
//! Routers and links come from the maps: Rocketfuel ISP maps with inferred OSPF weights (REPETITA)
//! and Internet Topology Zoo networks (no weights; costs from great-circle distance). The
//! enterprise parts are attached from a seed with the rules of the network maker (the retired Python
//! src/ospfag/generate.py, ported as crates/ospfag/src/generate.rs): an Internet subnet with the attacker X and a DMZ on a high-degree edge
//! router, data-centre and office subnets, zone filters in three placements, management weaknesses
//! on a share of the routers, cleartext admin sessions, and host services whose vulnerabilities are
//! real CVEs from data/vuln_catalog.json with the chosen p rule.

use crate::check::{check_value, line};
use crate::util::{arg, fnv1a, json_bytes, root, sha256_file, write_file, Manifest, Rng};
use flate2::read::GzDecoder;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::Read;
use std::path::Path;

/// Topology Zoo networks used: all IP-layer maps (the layer OSPF runs on), one connected
/// component each, from 11 to 197 routers.
pub const ZOO: [&str; 10] =
    ["Abilene", "Aarnet", "AttMpls", "Geant2010", "Bellcanada", "Surfnet", "Uninett2010", "GtsCe", "Colt", "Cogentco"];

// Settings of the enterprise parts (the Python network maker's defaults).
const HOSTS_PER_SUBNET: usize = 3;
const N_DC: usize = 2;
const WEAK_FRAC: f64 = 0.3;
const VULN_FRAC: f64 = 0.4;
const N_SESSIONS: usize = 4;
const POLICY: [(&str, &str, &str); 8] = [
    ("INET", "DC", "*"), ("INFRA", "DC", "*"), ("INET", "OFFICE", "*"),
    ("DMZ", "DC", "login"), ("DMZ", "DC", "ssh"), ("DMZ", "DC", "smb"),
    ("DMZ", "OFFICE", "*"), ("OFFICE", "DC", "smb"),
];

pub const COST_RF: &str = "Rocketfuel inferred link weights as given by REPETITA (one weight per direction), rounded to whole \
    numbers and clipped to 1..65535. Parallel edges in one direction: the smallest weight. A pair with only one direction \
    listed uses that weight both ways.";
pub const COST_ZOO: &str = "cost = max(1, round(d)) clipped to 65535, where d is the great-circle distance in km between \
    the two nodes' coordinates (haversine, R = 6371 km); the same cost in both directions. Links touching a node without \
    coordinates (map junctions or external nodes) get the median of the network's distance costs. Parallel links are merged \
    into one; self-loops are dropped.";

pub struct Topo {
    pub dataset: &'static str,
    pub name: String,
    pub file: String,
    pub sha256: String,
    pub member: Option<String>,
    /// node index -> label
    pub labels: BTreeMap<usize, String>,
    /// (a, b, cost a->b, cost b->a), a < b, sorted
    pub links: Vec<(usize, usize, i64, i64)>,
    pub cost_rule: &'static str,
    pub nodes_total: usize,
    pub notes: Map<String, Value>,
}

fn clip(w: f64, clipped: &mut usize) -> i64 {
    let c = w.round() as i64;
    if !(1..=65535).contains(&c) {
        *clipped += 1;
    }
    c.clamp(1, 65535)
}

/// Keep the largest connected component (ties: the one with the smallest node index).
fn largest_component(nodes: &BTreeSet<usize>, pairs: &BTreeMap<(usize, usize), (i64, i64)>) -> BTreeSet<usize> {
    let mut adj: BTreeMap<usize, Vec<usize>> = nodes.iter().map(|&n| (n, Vec::new())).collect();
    for &(a, b) in pairs.keys() {
        adj.get_mut(&a).unwrap().push(b);
        adj.get_mut(&b).unwrap().push(a);
    }
    let mut seen = BTreeSet::new();
    let mut best: BTreeSet<usize> = BTreeSet::new();
    for &s in nodes {
        if seen.contains(&s) {
            continue;
        }
        let mut comp = BTreeSet::from([s]);
        seen.insert(s);
        let mut q = VecDeque::from([s]);
        while let Some(u) = q.pop_front() {
            for &v in &adj[&u] {
                if seen.insert(v) {
                    comp.insert(v);
                    q.push_back(v);
                }
            }
        }
        if comp.len() > best.len() {
            best = comp;
        }
    }
    best
}

fn finish(t: &mut Topo, nodes: BTreeSet<usize>, pairs: BTreeMap<(usize, usize), (i64, i64)>) {
    let keep = largest_component(&nodes, &pairs);
    t.nodes_total = nodes.len();
    t.notes.insert("nodes_dropped_outside_largest_component".into(), json!(nodes.len() - keep.len()));
    t.labels.retain(|k, _| keep.contains(k));
    t.links = pairs.into_iter().filter(|((a, _), _)| keep.contains(a)).map(|((a, b), (x, y))| (a, b, x, y)).collect();
}

/// REPETITA .graph: "NODES n", a header line, n lines "label x y"; "EDGES m", a header line,
/// m lines "label src dest weight bw delay" (directed).
pub fn parse_repetita(asn: &str, path: &Path, file: &str, sha: &str) -> Result<Topo, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{file}: {e}"))?;
    let lines: Vec<&str> = text.lines().map(|l| l.trim()).filter(|l| !l.is_empty()).collect();
    let bad = |m: &str| format!("{file}: {m}");
    let n: usize = lines.first().and_then(|l| l.strip_prefix("NODES ")).and_then(|x| x.trim().parse().ok()).ok_or_else(|| bad("no NODES line"))?;
    let mut labels = BTreeMap::new();
    for (i, l) in lines[2..2 + n].iter().enumerate() {
        labels.insert(i, l.split_whitespace().next().unwrap_or("").replace('+', " "));
    }
    let eh = 2 + n;
    let m: usize = lines.get(eh).and_then(|l| l.strip_prefix("EDGES ")).and_then(|x| x.trim().parse().ok()).ok_or_else(|| bad("no EDGES line"))?;
    let mut dir: BTreeMap<(usize, usize), f64> = BTreeMap::new();
    let mut parallel = 0;
    let mut loops = 0;
    for l in &lines[eh + 2..eh + 2 + m] {
        let c: Vec<&str> = l.split_whitespace().collect();
        if c.len() < 4 {
            return Err(bad(&format!("bad edge line {l:?}")));
        }
        let (s, d): (usize, usize) = (c[1].parse().map_err(|_| bad("bad src"))?, c[2].parse().map_err(|_| bad("bad dest"))?);
        let w: f64 = c[3].parse().map_err(|_| bad("bad weight"))?;
        if s >= n || d >= n {
            return Err(bad("edge to unknown node"));
        }
        if s == d {
            loops += 1;
            continue;
        }
        dir.entry((s, d)).and_modify(|x| {
            parallel += 1;
            *x = x.min(w)
        }).or_insert(w);
    }
    let (mut one_way, mut asym, mut clipped) = (0, 0, 0);
    let mut pairs = BTreeMap::new();
    for (&(s, d), &w) in &dir {
        let (a, b) = (s.min(d), s.max(d));
        if pairs.contains_key(&(a, b)) {
            continue;
        }
        let ab = dir.get(&(a, b)).copied();
        let ba = dir.get(&(b, a)).copied();
        let (x, y) = match (ab, ba) {
            (Some(x), Some(y)) => (x, y),
            _ => {
                one_way += 1;
                (w, w)
            }
        };
        if x != y {
            asym += 1;
        }
        pairs.insert((a, b), (clip(x, &mut clipped), clip(y, &mut clipped)));
    }
    let mut t = Topo {
        dataset: "rocketfuel",
        name: format!("AS{asn}"),
        file: file.into(),
        sha256: sha.into(),
        member: None,
        labels,
        links: vec![],
        cost_rule: COST_RF,
        nodes_total: n,
        notes: Map::new(),
    };
    t.notes.insert("directed_edges".into(), json!(m));
    t.notes.insert("parallel_edges_merged".into(), json!(parallel));
    t.notes.insert("self_loops_dropped".into(), json!(loops));
    t.notes.insert("pairs_listed_one_way_only".into(), json!(one_way));
    t.notes.insert("pairs_with_asymmetric_weights".into(), json!(asym));
    t.notes.insert("weights_clipped".into(), json!(clipped));
    finish(&mut t, (0..n).collect(), pairs);
    Ok(t)
}

fn haversine_km(a: (f64, f64), b: (f64, f64)) -> f64 {
    let (la1, lo1, la2, lo2) = (a.0.to_radians(), a.1.to_radians(), b.0.to_radians(), b.1.to_radians());
    let h = ((la2 - la1) / 2.0).sin().powi(2) + la1.cos() * la2.cos() * ((lo2 - lo1) / 2.0).sin().powi(2);
    2.0 * 6371.0 * h.sqrt().asin()
}

/// Topology Zoo GraphML (one network from graphml.tar.gz).
pub fn parse_zoo(name: &str, member: &str, xml: &str, file: &str, sha: &str) -> Result<Topo, String> {
    let doc = roxmltree::Document::parse(xml).map_err(|e| format!("{member}: {e}"))?;
    let mut key: BTreeMap<String, String> = BTreeMap::new(); // key id -> attr.name (node keys)
    for k in doc.descendants().filter(|n| n.has_tag_name("key")) {
        if k.attribute("for") == Some("node") {
            key.insert(k.attribute("id").unwrap_or("").into(), k.attribute("attr.name").unwrap_or("").into());
        }
    }
    let graph = doc.descendants().find(|n| n.has_tag_name("graph")).ok_or("no graph element")?;
    let mut ids: BTreeMap<String, usize> = BTreeMap::new();
    let mut labels = BTreeMap::new();
    let mut coords: BTreeMap<usize, (f64, f64)> = BTreeMap::new();
    for nd in graph.children().filter(|n| n.has_tag_name("node")) {
        let sid = nd.attribute("id").ok_or("node without id")?;
        let i: usize = sid.parse().map_err(|_| format!("{member}: non-numeric node id {sid}"))?;
        ids.insert(sid.to_string(), i);
        let mut d: BTreeMap<&str, &str> = BTreeMap::new();
        for x in nd.children().filter(|n| n.has_tag_name("data")) {
            if let Some(k) = x.attribute("key").and_then(|k| key.get(k)) {
                d.insert(k.as_str(), x.text().unwrap_or(""));
            }
        }
        labels.insert(i, d.get("label").copied().unwrap_or("").to_string());
        if let (Some(la), Some(lo)) = (d.get("Latitude").and_then(|x| x.parse().ok()), d.get("Longitude").and_then(|x| x.parse().ok())) {
            coords.insert(i, (la, lo));
        }
    }
    let mut und: BTreeSet<(usize, usize)> = BTreeSet::new();
    let (mut parallel, mut loops, mut edges) = (0, 0, 0);
    for e in graph.children().filter(|n| n.has_tag_name("edge")) {
        edges += 1;
        let s = ids[e.attribute("source").ok_or("edge without source")?];
        let t = ids[e.attribute("target").ok_or("edge without target")?];
        if s == t {
            loops += 1;
            continue;
        }
        if !und.insert((s.min(t), s.max(t))) {
            parallel += 1;
        }
    }
    let nodes: BTreeSet<usize> = ids.values().copied().collect();
    let keep = largest_component(&nodes, &und.iter().map(|&p| (p, (0, 0))).collect());
    // distance costs; median for links with a node without coordinates
    let mut clipped = 0;
    let mut known: Vec<i64> = Vec::new();
    for &(a, b) in und.iter().filter(|(a, _)| keep.contains(a)) {
        if let (Some(&x), Some(&y)) = (coords.get(&a), coords.get(&b)) {
            known.push(clip(haversine_km(x, y).max(1.0), &mut clipped));
        }
    }
    if known.is_empty() {
        return Err(format!("{name}: no link has coordinates at both ends"));
    }
    let mut sorted = known.clone();
    sorted.sort();
    let median = sorted[sorted.len() / 2];
    let mut imputed = 0;
    let mut pairs = BTreeMap::new();
    for &(a, b) in &und {
        let c = match (coords.get(&a), coords.get(&b)) {
            (Some(&x), Some(&y)) => clip(haversine_km(x, y).max(1.0), &mut 0),
            _ => {
                if keep.contains(&a) {
                    imputed += 1;
                }
                median
            }
        };
        pairs.insert((a, b), (c, c));
    }
    let no_coord = keep.iter().filter(|n| !coords.contains_key(n)).count();
    let mut t = Topo {
        dataset: "zoo",
        name: name.into(),
        file: file.into(),
        sha256: sha.into(),
        member: Some(member.into()),
        labels,
        links: vec![],
        cost_rule: COST_ZOO,
        nodes_total: nodes.len(),
        notes: Map::new(),
    };
    t.notes.insert("edges_in_file".into(), json!(edges));
    t.notes.insert("parallel_edges_merged".into(), json!(parallel));
    t.notes.insert("self_loops_dropped".into(), json!(loops));
    t.notes.insert("nodes_without_coordinates".into(), json!(no_coord));
    t.notes.insert("links_with_median_cost".into(), json!(imputed));
    t.notes.insert("median_cost".into(), json!(median));
    t.notes.insert("costs_clipped".into(), json!(clipped));
    finish(&mut t, nodes, pairs);
    Ok(t)
}

pub fn load_zoo(root: &Path, man: &Manifest) -> Result<Vec<Topo>, String> {
    let (p, e) = man.need(root, "zoo/graphml")?;
    let f = std::fs::File::open(&p).map_err(|x| format!("{}: {x}", p.display()))?;
    let mut ar = tar::Archive::new(GzDecoder::new(f));
    let mut found: BTreeMap<String, (String, String)> = BTreeMap::new();
    for ent in ar.entries().map_err(|x| x.to_string())? {
        let mut ent = ent.map_err(|x| x.to_string())?;
        let path = ent.path().map_err(|x| x.to_string())?.to_string_lossy().replace('\\', "/");
        let base = path.rsplit('/').next().unwrap_or("").to_string();
        let Some(stem) = base.strip_suffix(".graphml") else { continue };
        if base.starts_with("._") || !ZOO.contains(&stem) {
            continue;
        }
        let mut s = String::new();
        ent.read_to_string(&mut s).map_err(|x| format!("{path}: {x}"))?;
        found.insert(stem.to_string(), (path, s));
    }
    let mut out = Vec::new();
    for name in ZOO {
        let (member, xml) = found.get(name).ok_or_else(|| format!("{name}.graphml not in {}", e.file))?;
        out.push(parse_zoo(name, member, xml, &e.file, &e.sha256)?);
    }
    Ok(out)
}

pub fn load_rocketfuel(root: &Path, man: &Manifest) -> Result<Vec<Topo>, String> {
    let mut out = Vec::new();
    for asn in crate::fetch::RF_ASES {
        let (p, e) = man.need(root, &format!("repetita/rf{asn}"))?;
        out.push(parse_repetita(asn, &p, &e.file, &e.sha256)?);
    }
    Ok(out)
}

// ------------------------------------------------------------------ enterprise parts

struct Catalog {
    sha256: String,
    by_service: BTreeMap<String, Vec<(String, f64)>>, // (CVE id, p under the chosen rule)
}

fn load_catalog(root: &Path, rule: &str) -> Result<Catalog, String> {
    let p = root.join("data").join("vuln_catalog.json");
    let t = std::fs::read_to_string(&p).map_err(|e| format!("{}: {e} (run `ospfag-ingest vulns` first)", p.display()))?;
    let v: Value = serde_json::from_str(&t).map_err(|e| format!("{}: {e}", p.display()))?;
    let mut by_service = BTreeMap::new();
    for (svc, list) in v["services"].as_object().ok_or("vuln_catalog.json: no services")? {
        let mut l = Vec::new();
        for c in list.as_array().unwrap_or(&vec![]) {
            let pr = c["p"][rule].as_f64().ok_or_else(|| format!("vuln_catalog.json: {} has no p.{rule}", c["id"]))?;
            l.push((c["id"].as_str().unwrap_or("").to_string(), pr));
        }
        by_service.insert(svc.clone(), l);
    }
    Ok(Catalog { sha256: sha256_file(&p)?, by_service })
}

fn rid(i: usize) -> String {
    format!("R{i}")
}

fn round3(x: f64) -> f64 {
    (x * 1000.0).round() / 1000.0
}

fn build(t: &Topo, cat: &Catalog, seed: u64, mode: &str, rule: &str) -> Result<Value, String> {
    let mut rng = Rng::new(fnv1a(&format!("{}/{}/{seed}", t.dataset, t.name)));
    // random filter placement has its own stream, so the three placements of one seed differ only in filters
    let mut rng_acl = Rng::new(fnv1a(&format!("acl/{}/{}/{seed}", t.dataset, t.name)));
    let nodes: Vec<usize> = t.labels.keys().copied().collect();
    let mut deg: BTreeMap<usize, usize> = nodes.iter().map(|&n| (n, 0)).collect();
    let mut adj: BTreeMap<usize, Vec<usize>> = nodes.iter().map(|&n| (n, Vec::new())).collect();
    for &(a, b, _, _) in &t.links {
        *deg.get_mut(&a).unwrap() += 1;
        *deg.get_mut(&b).unwrap() += 1;
        adj.get_mut(&a).unwrap().push(b);
        adj.get_mut(&b).unwrap().push(a);
    }
    // edge router: one of the top tenth by degree (at least 3 candidates)
    let mut by_deg = nodes.clone();
    by_deg.sort_by(|a, b| deg[b].cmp(&deg[a]).then(a.cmp(b)));
    let k = 3.max(nodes.len().div_ceil(10)).min(nodes.len());
    let edge = *rng.choice(&by_deg[..k]);
    // data centres: in the far half of the network from the edge (by hop count)
    let mut hops: BTreeMap<usize, usize> = BTreeMap::from([(edge, 0)]);
    let mut q = VecDeque::from([edge]);
    while let Some(u) = q.pop_front() {
        for &v in &adj[&u] {
            if !hops.contains_key(&v) {
                hops.insert(v, hops[&u] + 1);
                q.push_back(v);
            }
        }
    }
    let others: Vec<usize> = nodes.iter().copied().filter(|&n| n != edge).collect();
    let mut hs: Vec<usize> = others.iter().map(|n| hops[n]).collect();
    hs.sort();
    let median = hs[hs.len() / 2];
    let far: Vec<usize> = others.iter().copied().filter(|n| hops[n] >= median).collect();
    let mut dcs = rng.sample(if far.len() >= N_DC { &far } else { &others }, N_DC);
    dcs.sort();
    // offices: a tenth of the routers (4 to 16), anywhere else
    let rest: Vec<usize> = others.iter().copied().filter(|n| !dcs.contains(n)).collect();
    let n_off = ((nodes.len() as f64 / 10.0).round() as usize).clamp(4, 16).min(rest.len());
    let mut offices = rng.sample(&rest, n_off);
    offices.sort();

    let mut subnets: Vec<Value> = Vec::new();
    let mut hosts: Vec<Value> = Vec::new();
    let mut kk = 1usize;
    let mut subnet = |subnets: &mut Vec<Value>, sid: &str, zone: &str, r: usize| {
        subnets.push(json!({"id": sid, "zone": zone, "router": rid(r), "prefix": format!("10.{}.{}.0/24", kk / 250, kk % 250)}));
        kk += 1;
    };
    let vuln = |rng: &mut Rng, svc: &str, force: bool| -> Value {
        let list = &cat.by_service[svc];
        if rng.random() < VULN_FRAC || force {
            let (id, p) = rng.choice(list);
            json!({"id": id, "p": p})
        } else {
            Value::Null
        }
    };
    subnets.push(json!({"id": "inet", "zone": "INET", "router": rid(edge), "prefix": "198.51.100.0/24"}));
    hosts.push(json!({"id": "X", "subnet": "inet", "services": []}));
    subnet(&mut subnets, "dmz", "DMZ", edge);
    for j in 0..HOSTS_PER_SUBNET {
        let mut v = vuln(&mut rng, "http", false);
        if v.is_null() && j == 0 {
            v = vuln(&mut rng, "http", true); // the first web server is always vulnerable, as in the Python maker
        }
        hosts.push(json!({"id": format!("web{}", j + 1), "subnet": "dmz", "services": [{"name": "http", "vuln": v}]}));
    }
    let mut admins = Vec::new();
    for (i, &r) in offices.iter().enumerate() {
        let sid = format!("office{}", i + 1);
        subnet(&mut subnets, &sid, "OFFICE", r);
        for j in 0..HOSTS_PER_SUBNET {
            let hid = format!("ws{}_{}", i + 1, j + 1);
            let v = vuln(&mut rng, "smb", false);
            hosts.push(json!({"id": hid, "subnet": sid, "services": [{"name": "smb", "vuln": v}]}));
            admins.push(hid);
        }
    }
    let mut servers = Vec::new();
    for (i, &r) in dcs.iter().enumerate() {
        let sid = format!("dc{}", i + 1);
        subnet(&mut subnets, &sid, "DC", r);
        for j in 0..HOSTS_PER_SUBNET {
            let hid = format!("srv{}_{}", i + 1, j + 1);
            let vdb = vuln(&mut rng, "db", false);
            let vssh = vuln(&mut rng, "ssh", false);
            hosts.push(json!({"id": hid, "subnet": sid, "services": [
                {"name": "db", "vuln": vdb}, {"name": "login", "vuln": null}, {"name": "ssh", "vuln": vssh}]}));
            servers.push(hid);
        }
    }
    // zone filters
    let acl = |r: usize, s: &str, d: &str, v: &str| json!({"router": rid(r), "src_zone": s, "dst_zone": d, "service": v});
    let edge_rules = |acls: &mut Vec<Value>| {
        for (s, d, v) in POLICY.iter().filter(|(s, d, _)| *s == "INET" || (*s, *d) == ("DMZ", "OFFICE")) {
            acls.push(acl(edge, s, d, v));
        }
    };
    let mut acls: Vec<Value> = Vec::new();
    let mut guard: Option<usize> = None;
    match mode {
        "policy" => {
            for &x in &dcs {
                for (s, d, v) in POLICY.iter().filter(|(_, d, _)| *d == "DC") {
                    acls.push(acl(x, s, d, v));
                }
            }
            edge_rules(&mut acls);
        }
        "planted" => {
            // The DMZ-to-DC filter sits only on the edge router's cheapest neighbour, so traffic that
            // leaves the edge another way is not filtered.
            let g = t
                .links
                .iter()
                .filter(|l| l.0 == edge || l.1 == edge)
                .map(|&(a, b, cab, cba)| if a == edge { (cab, b) } else { (cba, a) })
                .min()
                .map(|(_, n)| n)
                .ok_or("edge router has no links")?;
            guard = Some(g);
            for &x in &dcs {
                for (s, d, v) in POLICY.iter().filter(|(s, d, _)| *d == "DC" && *s != "DMZ") {
                    acls.push(acl(x, s, d, v));
                }
            }
            for v in ["login", "ssh", "smb"] {
                acls.push(acl(g, "DMZ", "DC", v));
            }
            edge_rules(&mut acls);
        }
        "random" => {
            for (s, d, v) in POLICY {
                acls.push(acl(*rng_acl.choice(&nodes), s, d, v));
            }
        }
        _ => return Err(format!("unknown filter placement {mode}")),
    }
    // routers: management weaknesses for a share of them, always for the edge router
    let zones = ["DMZ", "OFFICE", ospfag::model::INFRA];
    let mut routers = Vec::new();
    for &r in &nodes {
        let mut e = Map::new();
        e.insert("id".into(), json!(rid(r)));
        e.insert("label".into(), json!(t.labels[&r]));
        if rng.random() < WEAK_FRAC || r == edge {
            e.insert("weakness".into(), json!({"id": format!("weak-mgmt-{}", rid(r)), "p": round3(rng.uniform(0.2, 0.6))}));
            let n = rng.randint(1, 2);
            let mut mf: BTreeSet<&str> = rng.sample(&zones, n).into_iter().collect();
            if r == edge {
                mf.insert("DMZ");
            }
            e.insert("mgmt_from".into(), json!(mf.into_iter().collect::<Vec<_>>()));
        }
        routers.push(Value::Object(e));
    }
    // cleartext admin logins from office workstations to data-centre servers
    let mut sess: BTreeSet<(String, String)> = BTreeSet::new();
    for _ in 0..N_SESSIONS {
        let c = rng.choice(&admins).clone();
        let s = rng.choice(&servers).clone();
        sess.insert((c, s));
    }
    let sessions: Vec<Value> =
        sess.into_iter().map(|(c, s)| json!({"client": c, "server": s, "service": "login", "cleartext": true})).collect();
    let links: Vec<Value> = t
        .links
        .iter()
        .enumerate()
        .map(|(n, &(a, b, cab, cba))| {
            json!({"a": rid(a), "b": rid(b), "cost_ab": cab, "cost_ba": cba, "prefix": format!("10.255.{}.{}/29", n / 32, (n % 32) * 8)})
        })
        .collect();
    if t.links.len() > 8192 {
        return Err(format!("{}: more than 8192 links do not fit 10.255.0.0/16 in /29 blocks", t.name));
    }
    let label = if t.dataset == "rocketfuel" { "Rocketfuel" } else { "Topology Zoo" };
    let mut src = Map::new();
    src.insert("dataset".into(), json!(t.dataset));
    src.insert("network".into(), json!(t.name));
    src.insert("file".into(), json!(t.file));
    src.insert("sha256".into(), json!(t.sha256));
    if let Some(m) = &t.member {
        src.insert("member".into(), json!(m));
    }
    src.insert("cost_rule".into(), json!(t.cost_rule));
    src.insert("routers_in_map".into(), json!(t.nodes_total));
    src.insert("map_notes".into(), Value::Object(t.notes.clone()));
    src.insert("seed".into(), json!(seed));
    src.insert("acl_mode".into(), json!(mode));
    src.insert("p_rule".into(), json!(rule));
    src.insert("vuln_catalog_sha256".into(), json!(cat.sha256));
    src.insert("edge_router".into(), json!(rid(edge)));
    if let Some(g) = guard {
        src.insert("planted_guard_router".into(), json!(rid(g)));
    }
    src.insert("generator".into(), json!("ospfag-ingest topology (rules of src/ospfag/generate.py)"));
    Ok(json!({
        "name": format!("{label} {} seed={seed} acl={mode} p={rule}", t.name),
        "source": src,
        "routers": routers,
        "links": links,
        "subnets": subnets,
        "hosts": hosts,
        "acls": acls,
        "sessions": sessions,
        "attacker": "X",
        "goals": servers,
        "params": {"lie_p": 0.95, "reroute_p": 0.99, "sniff_p": 0.7, "login_p": 0.95},
    }))
}

/// One network on a router graph, with the enterprise parts (used by `synthetic`).
pub fn build_net(root: &Path, t: &Topo, seed: u64, mode: &str, rule: &str) -> Result<Value, String> {
    let cat = load_catalog(root, rule)?;
    build(t, &cat, seed, mode, rule)
}

pub fn file_name(t: &Topo, mode: &str, seed: u64, rule: &str) -> String {
    let net = if t.dataset == "rocketfuel" { format!("rf-{}", t.name) } else { format!("zoo-{}", t.name) };
    let suffix = if rule == "epss" { String::new() } else { format!("_{rule}") };
    format!("{net}_{mode}_s{seed}{suffix}.json")
}

pub fn run(args: &[String]) -> Result<(), String> {
    let root = root(args)?;
    let seeds: Vec<u64> = arg(args, "--seeds")
        .unwrap_or_else(|| "1,2".into())
        .split(',')
        .map(|s| s.trim().parse().map_err(|_| format!("bad seed {s}")))
        .collect::<Result<_, _>>()?;
    let rule = arg(args, "--p-rule").unwrap_or_else(|| "epss".into());
    if rule != "epss" && rule != "cvss" {
        return Err("--p-rule must be epss or cvss".into());
    }
    let out_dir = root.join(arg(args, "--out").unwrap_or_else(|| "inputs/real".into()));
    let man = Manifest::load(&root)?;
    let cat = load_catalog(&root, &rule)?;
    let mut topos = load_rocketfuel(&root, &man)?;
    topos.extend(load_zoo(&root, &man)?);
    let mut idx_nets = String::new();
    let mut idx_files = String::new();
    let mut count = 0;
    for t in &topos {
        let nl = t.links.len();
        let notes: Vec<String> = t.notes.iter().filter(|(_, v)| v.as_u64() != Some(0)).map(|(k, v)| format!("{k}={v}")).collect();
        idx_nets.push_str(&format!("| {} | {} | {} | {} | {} | `{}`{} | {} |\n",
            t.name, t.dataset, t.labels.len(), t.nodes_total, nl, t.file,
            t.member.as_ref().map(|m| format!(" (`{m}`)")).unwrap_or_default(),
            if notes.is_empty() { "-".into() } else { notes.join(", ") }));
        for mode in ["policy", "planted", "random"] {
            for &seed in &seeds {
                let v = build(t, &cat, seed, mode, &rule)?;
                let bytes = json_bytes(&v);
                let back: Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
                let name = file_name(t, mode, seed, &rule);
                let s = check_value(&back).map_err(|e| format!("{name}: generated file is invalid: {e}"))?;
                write_file(&out_dir.join(&name), &bytes)?;
                println!("{}", line(&format!("inputs/real/{name}"), &s));
                idx_files.push_str(&format!("| `{name}` | {} | {mode} | {seed} | {} | {} | {} | {} | {} | {} | {} |\n",
                    t.name, s.routers, s.links, s.hosts, s.vulns, s.controllable, s.acls, s.sessions));
                count += 1;
            }
        }
    }
    let mut md = String::new();
    md.push_str("# Real-topology networks\n\n");
    md.push_str(&format!("Built by `ospfag-ingest topology --seeds {} --p-rule {rule}` from the raw files in `data/raw/` \
        (see `data/MANIFEST.md`) and `data/vuln_catalog.json` (SHA-256 `{}`). Same inputs and seed give the same bytes. \
        Every file passed `ospfag-ingest check` (`ospfag::model::from_value` plus the Python reference checks, a connected \
        router graph and unique prefixes).\n\n",
        seeds.iter().map(|s| s.to_string()).collect::<Vec<_>>().join(","), cat.sha256));
    md.push_str("## Networks\n\n| Network | Dataset | Routers used | Routers in map | Links | Source | Map notes |\n|---|---|---|---|---|---|---|\n");
    md.push_str(&idx_nets);
    md.push_str(&format!("\nRouters used = largest connected component. Router ids are `R<node index in the source file>`; \
        each router keeps the map's label.\n\n## Cost rules\n\n- **Rocketfuel:** {COST_RF}\n- **Topology Zoo:** {COST_ZOO}\n\n\
        Link prefixes: the n-th link (in order of router index) gets `10.255.<n/32>.<(n%32)*8>/29`.\n\n"));
    md.push_str(&format!("## Enterprise parts (same rules as `src/ospfag/generate.py`)\n\n\
        - **Edge:** the Internet subnet `inet` (zone INET, attacker host `X`) and the `dmz` subnet sit on one router drawn \
        from the top tenth by degree (at least 3 candidates). It always has a management weakness reachable from the DMZ.\n\
        - **Data centres:** {N_DC} DC subnets on routers drawn from the far half of the network (hop count from the edge \
        at least the median), {HOSTS_PER_SUBNET} servers each with `db`, `login` (no CVE; it is reached with sniffed \
        passwords) and `ssh`. The servers are the goals.\n\
        - **Offices:** round(routers/10), clamped to 4..16, office subnets on other routers, {HOSTS_PER_SUBNET} \
        workstations each with `smb`.\n\
        - **DMZ:** {HOSTS_PER_SUBNET} web servers with `http`; the first is always vulnerable.\n\
        - **Vulnerabilities:** each service has a CVE with probability {VULN_FRAC}, drawn uniformly from that service's list \
        in `data/vuln_catalog.json`; p is the catalogue's `p.{rule}` value.\n\
        - **Router weaknesses:** each router with probability {WEAK_FRAC} (and the edge router always): \
        `weak-mgmt-<router>` with p uniform in [0.2, 0.6], management reachable from 1 or 2 of DMZ, OFFICE, INFRA.\n\
        - **Sessions:** {N_SESSIONS} draws of a cleartext `login` session from an office workstation to a DC server \
        (duplicates removed).\n\
        - **Filters**, three placements of the same 8 policy rules: `policy` (DC-bound rules on the DC routers, \
        Internet and DMZ-to-office rules on the edge router), `planted` (as policy, but the DMZ-to-DC rules sit only on \
        the edge router's cheapest neighbour, so a backup path skips them), `random` (each rule on one random router). \
        The three placements of one seed differ only in their filters (random placement uses its own random stream).\n\
        - The random stream is SplitMix64 seeded with FNV-1a of `<dataset>/<network>/<seed>`, so the files are not \
        byte-compatible with the Python maker, but follow the same rules.\n\n"));
    md.push_str(&format!("## Files ({count})\n\n| File | Network | Filters | Seed | Routers | Links | Hosts | CVEs | \
        Controllable routers | Filter rules | Sessions |\n|---|---|---|---|---|---|---|---|---|---|---|\n"));
    md.push_str(&idx_files);
    write_file(&out_dir.join("INDEX.md"), md.as_bytes())?;
    println!("wrote {count} files and INDEX.md to {}", out_dir.display());
    Ok(())
}
