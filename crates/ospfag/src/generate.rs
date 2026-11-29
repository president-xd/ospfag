//! Network maker (Part A): company-style networks from a seed.
//!
//! Layout: a core ring, distribution routers dual-homed to the core, access routers dual-homed to
//! distribution routers, an edge router (Internet and DMZ) and data-centre routers. Zone filters
//! follow one of three placements:
//!   policy   filters at the data-centre routers and the edge router (path independent)
//!   planted  the DMZ-to-DC filter sits only on the edge router's main core neighbour, so traffic
//!            that leaves over the backup uplink is not filtered (as R2 in the worked example)
//!   random   each policy rule is placed on one random router
//! Stateful firewalls (connection tracking) can be switched on for the edge router ("edge"), the
//! edge and data-centre routers ("edge+dc"), or the core routers ("core", transit firewalls that
//! can see one direction of a connection only); the default "none" keeps every router stateless.
//! With `areas`, the network uses several OSPF areas: the core, the edge and the data centres are
//! the backbone (area 0); distribution router Di heads area i, and an access router's links (and so
//! its subnet) are in the area of its main distribution router. A distribution router that is an
//! access router's second uplink is then in that area too (an area border router of both).
//! The same seed and settings always give the same bytes.

use serde_json::{json, Value};

/// SplitMix64: small, fast, deterministic; enough for generating test networks.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed ^ 0x9E37_79B9_7F4A_7C15)
    }
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    /// Uniform in [0, 1).
    pub fn random(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }
    /// Uniform whole number in [a, b].
    pub fn randint(&mut self, a: i64, b: i64) -> i64 {
        a + (self.next_u64() % ((b - a + 1) as u64)) as i64
    }
    pub fn uniform(&mut self, a: f64, b: f64) -> f64 {
        a + (b - a) * self.random()
    }
    pub fn choice<'a, T>(&mut self, v: &'a [T]) -> &'a T {
        &v[(self.next_u64() % v.len() as u64) as usize]
    }
    /// k distinct elements (partial Fisher-Yates on a copy).
    pub fn sample<T: Clone>(&mut self, v: &[T], k: usize) -> Vec<T> {
        let mut c: Vec<T> = v.to_vec();
        let k = k.min(c.len());
        for i in 0..k {
            let j = i + (self.next_u64() % (c.len() - i) as u64) as usize;
            c.swap(i, j);
        }
        c.truncate(k);
        c
    }
}

pub const POLICY: [(&str, &str, &str); 8] = [
    ("INET", "DC", "*"),
    ("INFRA", "DC", "*"),
    ("INET", "OFFICE", "*"),
    ("DMZ", "DC", "login"),
    ("DMZ", "DC", "ssh"),
    ("DMZ", "DC", "smb"),
    ("DMZ", "OFFICE", "*"),
    ("OFFICE", "DC", "smb"),
];

#[derive(Clone, Debug)]
pub struct Opts {
    pub seed: u64,
    pub n_access: usize,
    pub hosts_per_subnet: usize,
    pub n_dc: usize,
    pub acl_mode: String,
    pub weak_frac: f64,
    pub vuln_frac: f64,
    pub n_sessions: usize,
    pub asym_frac: f64,
    /// Share of admin sessions that are cleartext (readable on the path, stealable by a prefix lie);
    /// the rest are authenticated (SSH or TLS), whose passwords cannot be stolen. 1.0 (the default)
    /// draws no random number, so default networks are byte-identical to earlier versions.
    pub cleartext_frac: f64,
    /// Success probabilities of the model's own steps (written into the file's "params").
    pub lie_p: f64,
    pub reroute_p: f64,
    pub sniff_p: f64,
    pub login_p: f64,
    /// Which routers are stateful firewalls: "none", "edge", "edge+dc" or "core" (draws no random number).
    pub stateful: String,
    /// Several OSPF areas (one per distribution router); draws no random number.
    pub areas: bool,
}

impl Default for Opts {
    fn default() -> Self {
        Opts {
            seed: 0,
            n_access: 8,
            hosts_per_subnet: 3,
            n_dc: 2,
            acl_mode: "policy".into(),
            weak_frac: 0.3,
            vuln_frac: 0.4,
            n_sessions: 4,
            asym_frac: 0.15,
            cleartext_frac: 1.0,
            lie_p: 0.95,
            reroute_p: 0.99,
            sniff_p: 0.7,
            login_p: 0.95,
            stateful: "none".into(),
            areas: false,
        }
    }
}

fn r3(x: f64) -> f64 {
    (x * 1000.0).round() / 1000.0
}

pub fn enterprise(o: &Opts) -> Result<Value, String> {
    if !["policy", "planted", "random"].contains(&o.acl_mode.as_str()) {
        return Err("acl_mode must be policy, planted or random".into());
    }
    if !["none", "edge", "edge+dc", "core"].contains(&o.stateful.as_str()) {
        return Err("stateful must be none, edge, edge+dc or core".into());
    }
    let mut rng = Rng::new(o.seed.wrapping_mul(1_000_003).wrapping_add(o.n_access as u64));
    let n_core = if o.n_access <= 4 { 2 } else { 4 };
    let n_dist = (o.n_access / 4).max(2);
    let core: Vec<String> = (1..=n_core).map(|i| format!("C{i}")).collect();
    let dist: Vec<String> = (1..=n_dist).map(|i| format!("D{i}")).collect();
    let acc: Vec<String> = (1..=o.n_access).map(|i| format!("A{i}")).collect();
    let dcs: Vec<String> = (1..=o.n_dc).map(|i| format!("DC{i}")).collect();
    let edge = "E1".to_string();
    let mut routers: Vec<String> = Vec::new();
    routers.extend(core.iter().cloned());
    routers.extend(dist.iter().cloned());
    routers.extend(acc.iter().cloned());
    routers.extend(dcs.iter().cloned());
    routers.push(edge.clone());
    let mut links: Vec<Value> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut link = |rng: &mut Rng, a: &str, b: &str, cost: i64, area: u32, links: &mut Vec<Value>| {
        let key = if a < b { (a.to_string(), b.to_string()) } else { (b.to_string(), a.to_string()) };
        if a == b || !seen.insert(key) {
            return;
        }
        let back = if rng.random() >= o.asym_frac { cost } else { cost + *rng.choice(&[5, 10, 20]) };
        let n = links.len();
        let mut l = json!({"a": a, "b": b, "cost_ab": cost, "cost_ba": back,
                           "prefix": format!("10.255.{}.{}/29", n / 32, (n % 32) * 8)});
        if o.areas {
            l["area"] = json!(area);
        }
        links.push(l);
    };
    // area of distribution router Di (i from 1)
    let dist_area = |d: &str| -> u32 { d[1..].parse().unwrap() };
    for i in 0..n_core {
        link(&mut rng, &core[i], &core[(i + 1) % n_core], 10, 0, &mut links);
    }
    if n_core == 4 {
        link(&mut rng, &core[0], &core[2], 20, 0, &mut links);
    }
    for d in &dist {
        let ab = rng.sample(&core, 2);
        let c1 = *rng.choice(&[10, 20]);
        link(&mut rng, d, &ab[0], c1, 0, &mut links);
        let c2 = rng.randint(25, 50);
        link(&mut rng, d, &ab[1], c2, 0, &mut links);
    }
    for x in &acc {
        let ab = rng.sample(&dist, 2);
        let area = dist_area(&ab[0]);
        link(&mut rng, x, &ab[0], 10, area, &mut links);
        let c2 = rng.randint(20, 60);
        link(&mut rng, x, &ab[1], c2, area, &mut links);
    }
    for x in dcs.iter().chain(std::iter::once(&edge)) {
        let ab = rng.sample(&core, 2);
        link(&mut rng, x, &ab[0], 10, 0, &mut links);
        let c2 = rng.randint(25, 40);
        link(&mut rng, x, &ab[1], c2, 0, &mut links);
    }
    let mut subnets: Vec<Value> = Vec::new();
    let mut hosts: Vec<Value> = Vec::new();
    let mut k = 1usize;
    let prefix = |k: usize| format!("10.{}.{}.0/24", k / 250, k % 250);
    let vuln = |rng: &mut Rng, name: &str, hid: &str| -> Value {
        if rng.random() < o.vuln_frac {
            json!({"id": format!("CVE-{name}-{hid}"), "p": r3(rng.uniform(0.05, 0.9))})
        } else {
            Value::Null
        }
    };
    subnets.push(json!({"id": "inet", "zone": "INET", "router": edge, "prefix": "198.51.100.0/24"}));
    hosts.push(json!({"id": "X", "subnet": "inet", "services": []}));
    subnets.push(json!({"id": "dmz", "zone": "DMZ", "router": edge, "prefix": prefix(k)}));
    k += 1;
    for j in 0..o.hosts_per_subnet.max(1) {
        let hid = format!("web{}", j + 1);
        let mut v = vuln(&mut rng, "http", &hid);
        if v.is_null() && j == 0 {
            v = json!({"id": format!("CVE-http-{hid}"), "p": 0.5});
        }
        hosts.push(json!({"id": hid, "subnet": "dmz", "services": [{"name": "http", "vuln": v}]}));
    }
    let mut admins: Vec<String> = Vec::new();
    for (i, x) in acc.iter().enumerate() {
        let sid = format!("office{}", i + 1);
        subnets.push(json!({"id": sid, "zone": "OFFICE", "router": x, "prefix": prefix(k)}));
        k += 1;
        for j in 0..o.hosts_per_subnet {
            let hid = format!("ws{}_{}", i + 1, j + 1);
            let v = vuln(&mut rng, "smb", &hid);
            hosts.push(json!({"id": hid, "subnet": sid, "services": [{"name": "smb", "vuln": v}]}));
            admins.push(hid);
        }
    }
    let mut servers: Vec<String> = Vec::new();
    for (i, x) in dcs.iter().enumerate() {
        let sid = format!("dc{}", i + 1);
        subnets.push(json!({"id": sid, "zone": "DC", "router": x, "prefix": prefix(k)}));
        k += 1;
        for j in 0..o.hosts_per_subnet {
            let hid = format!("srv{}_{}", i + 1, j + 1);
            let vd = vuln(&mut rng, "db", &hid);
            let vs = vuln(&mut rng, "ssh", &hid);
            hosts.push(json!({"id": hid, "subnet": sid, "services": [
                {"name": "db", "vuln": vd}, {"name": "login", "vuln": null}, {"name": "ssh", "vuln": vs}]}));
            servers.push(hid);
        }
    }
    let rule = |r: &str, s: &str, d: &str, v: &str| json!({"router": r, "src_zone": s, "dst_zone": d, "service": v});
    let mut acls: Vec<Value> = Vec::new();
    let edge_rules = |acls: &mut Vec<Value>| {
        for (s, d, v) in POLICY {
            if s == "INET" || (s, d) == ("DMZ", "OFFICE") {
                acls.push(rule(&edge, s, d, v));
            }
        }
    };
    match o.acl_mode.as_str() {
        "policy" => {
            for x in &dcs {
                for (s, d, v) in POLICY {
                    if d == "DC" {
                        acls.push(rule(x, s, d, v));
                    }
                }
            }
            edge_rules(&mut acls);
        }
        "planted" => {
            let mut best: Option<(i64, String)> = None;
            for l in &links {
                let (a, b) = (l["a"].as_str().unwrap(), l["b"].as_str().unwrap());
                if a == edge || b == edge {
                    let c = if a == edge { l["cost_ab"].as_i64().unwrap() } else { l["cost_ba"].as_i64().unwrap() };
                    let other = if a == edge { b } else { a };
                    if best.as_ref().is_none_or(|x| c < x.0) {
                        best = Some((c, other.to_string()));
                    }
                }
            }
            let guard = best.unwrap().1;
            for x in &dcs {
                for (s, d, v) in POLICY {
                    if d == "DC" && s != "DMZ" {
                        acls.push(rule(x, s, d, v));
                    }
                }
            }
            for v in ["login", "ssh", "smb"] {
                acls.push(rule(&guard, "DMZ", "DC", v));
            }
            edge_rules(&mut acls);
        }
        _ => {
            for (s, d, v) in POLICY {
                let r = rng.choice(&routers).clone();
                acls.push(rule(&r, s, d, v));
            }
        }
    }
    let zones = ["DMZ", "OFFICE", "INFRA"];
    let mut rlist: Vec<Value> = Vec::new();
    for r in &routers {
        let mut entry = json!({"id": r});
        if rng.random() < o.weak_frac || *r == edge {
            let p = r3(rng.uniform(0.2, 0.6));
            entry["weakness"] = json!({"id": format!("weak-mgmt-{r}"), "p": p});
            let n = rng.randint(1, 2) as usize;
            let mut mf: Vec<String> = rng.sample(&zones, n).iter().map(|z| z.to_string()).collect();
            if *r == edge {
                mf.push("DMZ".into());
            }
            mf.sort();
            mf.dedup();
            entry["mgmt_from"] = json!(mf);
        }
        if (["edge", "edge+dc"].contains(&o.stateful.as_str()) && *r == edge) || (o.stateful == "edge+dc" && dcs.contains(r))
            || (o.stateful == "core" && core.contains(r))
        {
            entry["stateful"] = json!(true);
        }
        rlist.push(entry);
    }
    let mut sessions: Vec<(String, String)> = Vec::new();
    for _ in 0..o.n_sessions {
        if !admins.is_empty() && !servers.is_empty() {
            let c = rng.choice(&admins).clone();
            let s = rng.choice(&servers).clone();
            if !sessions.contains(&(c.clone(), s.clone())) {
                sessions.push((c, s));
            }
        }
    }
    sessions.sort();
    let sessions: Vec<Value> = sessions
        .into_iter()
        .map(|(c, s)| {
            let clear = o.cleartext_frac >= 1.0 || rng.random() < o.cleartext_frac;
            json!({"client": c, "server": s, "service": "login", "cleartext": clear})
        })
        .collect();
    let d = json!({
        "name": format!("enterprise seed={} access={} acl={}{}", o.seed, o.n_access, o.acl_mode, if o.areas { " areas" } else { "" }),
        "routers": rlist, "links": links, "subnets": subnets, "hosts": hosts, "acls": acls, "sessions": sessions,
        "attacker": "X", "goals": servers,
        "params": {"lie_p": o.lie_p, "reroute_p": o.reroute_p, "sniff_p": o.sniff_p, "login_p": o.login_p}});
    crate::model::from_value(&d)?;
    Ok(d)
}
