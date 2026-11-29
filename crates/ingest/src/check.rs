//! `check`: validate network files, independently of the core CLI's `validate`. It loads each
//! file with `ospfag::model::from_value` and then applies the remaining checks of the retired Python
//! reference's `from_dict`, plus two of our own: the router graph is connected
//! and no prefix is used twice.

use ospfag::model::{from_value, weight, INFRA, SERVICES};
use serde_json::Value;
use std::collections::{BTreeSet, HashSet, VecDeque};

pub struct Summary {
    pub routers: usize,
    pub links: usize,
    pub subnets: usize,
    pub hosts: usize,
    pub acls: usize,
    pub sessions: usize,
    pub goals: usize,
    pub controllable: usize,
    pub vulns: usize,
}

fn strs<'a>(v: &'a Value, k: &str) -> Vec<&'a str> {
    v.get(k).and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|x| x.as_str()).collect()).unwrap_or_default()
}

pub fn check_value(d: &Value) -> Result<Summary, String> {
    let net = from_value(d)?;
    for k in ["routers", "links", "subnets", "hosts", "attacker", "goals"] {
        if d.get(k).is_none() {
            return Err(format!("network: missing field '{k}'"));
        }
    }
    let arr = |k: &str| d.get(k).and_then(|x| x.as_array()).cloned().unwrap_or_default();
    // links: one per pair of routers, unique prefixes
    let mut pairs = HashSet::new();
    let mut prefixes = HashSet::new();
    for l in &net.links {
        let key = if l.a < l.b { (l.a.clone(), l.b.clone()) } else { (l.b.clone(), l.a.clone()) };
        if !pairs.insert(key) {
            return Err(format!("two links join {} and {}", l.a, l.b));
        }
    }
    for l in arr("links") {
        if let Some(p) = l.get("prefix").and_then(|x| x.as_str()) {
            if !prefixes.insert(p.to_string()) {
                return Err(format!("prefix {p} used twice"));
            }
        }
    }
    // subnets: unique ids, INFRA reserved, unique prefixes
    let mut sids = HashSet::new();
    for s in arr("subnets") {
        let id = s["id"].as_str().unwrap_or("");
        if !sids.insert(id.to_string()) {
            return Err(format!("duplicate subnet id {id}"));
        }
        if s["zone"].as_str() == Some(INFRA) {
            return Err(format!("subnet {id}: zone {INFRA} is reserved for router addresses"));
        }
        if let Some(p) = s.get("prefix").and_then(|x| x.as_str()) {
            if !p.is_empty() && !prefixes.insert(p.to_string()) {
                return Err(format!("prefix {p} used twice"));
            }
        }
    }
    // hosts: unique ids (also against routers), each service once
    let mut hids = HashSet::new();
    for h in arr("hosts") {
        let id = h["id"].as_str().unwrap_or("");
        if !hids.insert(id.to_string()) || net.routers.contains_key(id) {
            return Err(format!("duplicate id {id}"));
        }
        let names = h.get("services").and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|s| s["name"].as_str()).collect::<Vec<_>>()).unwrap_or_default();
        if names.iter().collect::<HashSet<_>>().len() != names.len() {
            return Err(format!("host {id}: a service is listed twice"));
        }
    }
    let mut zones: BTreeSet<String> = net.subnets.values().map(|s| s.zone.clone()).collect();
    zones.insert(INFRA.to_string());
    for a in &net.acls {
        if !net.routers.contains_key(&a.router) {
            return Err(format!("acl: unknown router {}", a.router));
        }
        if !zones.contains(&a.src_zone) || !zones.contains(&a.dst_zone) {
            return Err(format!("acl on {}: unknown zone in {}->{}", a.router, a.src_zone, a.dst_zone));
        }
        if a.service != "*" && !SERVICES.iter().any(|(n, _)| *n == a.service) {
            return Err(format!("acl on {}: unknown service {}", a.router, a.service));
        }
    }
    for r in net.routers.values() {
        for z in &r.mgmt_from {
            if !zones.contains(z) {
                return Err(format!("router {}: unknown zone {z} in mgmt_from", r.id));
            }
        }
    }
    for s in &net.sessions {
        if !net.hosts.contains_key(&s.client) || !net.hosts.contains_key(&s.server) {
            return Err(format!("session {}->{}: unknown host", s.client, s.server));
        }
        if !net.hosts[&s.server].services.iter().any(|x| x.name == s.service) {
            return Err(format!("session {}->{}: server does not offer {}", s.client, s.server, s.service));
        }
    }
    for g in strs(d, "goals") {
        if !net.hosts.contains_key(g) {
            return Err(format!("goal {g} is not a host"));
        }
    }
    for k in ["lie_p", "reroute_p", "sniff_p", "login_p"] {
        weight(net.param(k)).map_err(|e| format!("param {k}: {e}"))?;
    }
    // the router graph must be connected
    let ids: Vec<&String> = net.routers.keys().collect();
    let idx = |r: &str| ids.binary_search_by(|x| x.as_str().cmp(r)).unwrap();
    let mut adj = vec![Vec::new(); ids.len()];
    for l in net.links.iter().filter(|l| l.up) {
        adj[idx(&l.a)].push(idx(&l.b));
        adj[idx(&l.b)].push(idx(&l.a));
    }
    let mut seen = vec![false; ids.len()];
    let mut q = VecDeque::from([0usize]);
    seen[0] = true;
    while let Some(u) = q.pop_front() {
        for &v in &adj[u] {
            if !seen[v] {
                seen[v] = true;
                q.push_back(v);
            }
        }
    }
    if let Some(i) = seen.iter().position(|s| !s) {
        return Err(format!("router {} is not connected to {}", ids[i], ids[0]));
    }
    Ok(Summary {
        routers: net.routers.len(),
        links: net.links.len(),
        subnets: net.subnets.len(),
        hosts: net.hosts.len(),
        acls: net.acls.len(),
        sessions: net.sessions.len(),
        goals: net.goals.len(),
        controllable: net.routers.values().filter(|r| r.weakness.is_some()).count(),
        vulns: net.hosts.values().flat_map(|h| &h.services).filter(|s| s.vuln.is_some()).count(),
    })
}

pub fn check_file(path: &str) -> Result<Summary, String> {
    let t = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let v: Value = serde_json::from_str(&t).map_err(|e| format!("{path}: {e}"))?;
    check_value(&v)
}

pub fn line(path: &str, s: &Summary) -> String {
    format!("ok  {path}: {} routers, {} links, {} subnets, {} hosts, {} vulns, {} filters, {} sessions, {} goals, {} controllable routers",
            s.routers, s.links, s.subnets, s.hosts, s.vulns, s.acls, s.sessions, s.goals, s.controllable)
}

pub fn run(args: &[String]) -> Result<(), String> {
    let files: Vec<&String> = args.iter().filter(|a| !a.starts_with("--")).collect();
    if files.is_empty() {
        return Err("usage: ospfag-ingest check FILE...".into());
    }
    let mut bad = 0;
    for f in &files {
        match check_file(f) {
            Ok(s) => println!("{}", line(f, &s)),
            Err(e) => {
                println!("BAD {f}: {e}");
                bad += 1;
            }
        }
    }
    println!("{} files checked, {} valid, {} invalid", files.len(), files.len() - bad, bad);
    if bad > 0 { Err(format!("{bad} invalid files")) } else { Ok(()) }
}
