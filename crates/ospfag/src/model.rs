//! Network model (Part A): the JSON format, every file check, the cost rule, and change events.

use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};

pub const SCALE: f64 = 1_000_000.0;
/// A bookkeeping step (a foothold, using a reachable service, a reach or carries fact): cost 0, one step.
pub const EPS: i64 = 1;
pub const INF: i64 = i64::MAX;
pub const INFRA: &str = "INFRA";
/// A cost bracket narrower than this (0.001, in whole cost units) counts as exact.
pub const TIGHT: i64 = 1000;
/// Values are lexicographic pairs (cost, steps) packed into one integer, cost * STEP + steps: costs
/// compare first and the number of steps breaks ties, so every rule weight is strictly positive while
/// the order of attacks by cost is exact (docs/proofs/theory.md, Section 5). Exact while one
/// derivation (counted with repeats under the sum rule) has fewer than STEP steps.
pub const STEP: i64 = 1 << 20;
static LEGACY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The cost rule of the retired Python version: bookkeeping steps cost 1 unit (1e-6) and no step count
/// is kept. Only for replaying its saved answers (tests/golden.rs); set it before building analyzers.
pub fn set_legacy_costs(on: bool) {
    LEGACY.store(on, std::sync::atomic::Ordering::Relaxed);
}

pub fn legacy_costs() -> bool {
    LEGACY.load(std::sync::atomic::Ordering::Relaxed)
}

/// The size of one cost unit in packed values (1 under the legacy rule).
pub fn step_unit() -> i64 {
    if legacy_costs() { 1 } else { STEP }
}

/// The cost of a packed value in whole units (1e-6), without its step count.
pub fn cost_part(v: i64) -> i64 {
    if v == INF { INF } else { v / step_unit() }
}

/// The number of steps of a packed value (0 under the legacy rule).
pub fn steps_part(v: i64) -> i64 {
    if v == INF || legacy_costs() { 0 } else { v % STEP }
}

/// a + b for packed values; INF absorbs; an overflow (assumption A0) stops the program instead of wrapping.
#[inline]
pub fn add_cost(a: i64, b: i64) -> i64 {
    if a == INF || b == INF {
        return INF;
    }
    match a.checked_add(b) {
        Some(s) if s != INF => s,
        _ => panic!("cost overflow: a value reached 2^63 (assumption A0, docs/proofs/theory.md)"),
    }
}

/// Service catalogue: name and TCP port. "mgmt" is the router management service.
pub const SERVICES: [(&str, u16); 6] =
    [("http", 80), ("db", 5432), ("login", 23), ("ssh", 22), ("smb", 445), ("mgmt", 2222)];

pub fn port_of(svc: &str) -> u16 {
    SERVICES.iter().find(|(n, _)| *n == svc).map(|x| x.1).unwrap_or(0)
}

/// Weight of a step that succeeds with probability p: cost round(-ln(p) * 1e6) whole units and one step,
/// packed as cost * STEP + 1. Halves round to even (the same as Python's round(), which produced the
/// golden files). Under the legacy rule: the cost alone, at least 1.
pub fn weight(p: f64) -> Result<i64, String> {
    if !(p > 0.0 && p <= 1.0) {
        return Err(format!("probability must be in (0, 1], got {p}"));
    }
    let w = ((-p.ln()) * SCALE).round_ties_even() as i64;
    if legacy_costs() {
        return Ok(w.max(1));
    }
    w.checked_mul(STEP).and_then(|x| x.checked_add(1)).ok_or_else(|| format!("probability {p} is too small"))
}

/// Cost of a packed value in the unit of -ln p (the step count is dropped).
pub fn to_cost(w: i64) -> f64 {
    cost_part(w) as f64 / SCALE
}

#[derive(Clone, Debug)]
pub struct Vuln {
    pub id: String,
    pub p: f64,
}

#[derive(Clone, Debug)]
pub struct Service {
    pub name: String,
    pub vuln: Option<Vuln>,
    /// The software offering the service, as an NVD CPE "vendor:product" (for example
    /// "openbsd:openssh"), and its version: optional, used by `ospfag-ingest versions` to pick the
    /// CVEs whose NVD version ranges include that version. The analysis itself reads only `vuln`.
    pub product: Option<String>,
    pub version: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Host {
    pub id: String,
    pub subnet: String,
    pub services: Vec<Service>,
}

#[derive(Clone, Debug)]
pub struct Subnet {
    pub id: String,
    pub zone: String,
    pub router: String,
    pub prefix: String,
    /// OSPF area of the subnet's interface (default: the home area of its router).
    pub area: u32,
}

#[derive(Clone, Debug)]
pub struct Router {
    pub id: String,
    pub mgmt_from: Vec<String>,
    pub weakness: Option<Vuln>,
    pub stateful: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Link {
    pub a: String,
    pub b: String,
    pub cost_ab: i64,
    pub cost_ba: i64,
    pub up: bool,
    pub withdrawn: Vec<String>, // sorted
    pub prefix: String,
    /// OSPF area of the link (default 0, the backbone).
    pub area: u32,
}

impl Link {
    /// SPF uses a link only if it is up and both ends advertise it (RFC 2328 section 16.1).
    pub fn usable(&self) -> bool {
        self.up && self.withdrawn.is_empty()
    }
    pub fn other<'a>(&'a self, r: &str) -> &'a str {
        if r == self.a { &self.b } else { &self.a }
    }
    pub fn cost_from(&self, r: &str) -> i64 {
        if r == self.a { self.cost_ab } else { self.cost_ba }
    }
}

/// Deny rule on traffic the router forwards; service "*" matches every service and replies.
#[derive(Clone, Debug)]
pub struct Acl {
    pub router: String,
    pub src_zone: String,
    pub dst_zone: String,
    pub service: String,
}

/// A login a client makes to a server; if cleartext, a router that sees it can read the password.
#[derive(Clone, Debug)]
pub struct Session {
    pub client: String,
    pub server: String,
    pub service: String,
    pub cleartext: bool,
}

#[derive(Clone, Debug)]
pub struct Network {
    pub name: String,
    pub routers: BTreeMap<String, Router>,
    pub links: Vec<Link>,
    pub subnets: BTreeMap<String, Subnet>,
    pub hosts: BTreeMap<String, Host>,
    pub acls: Vec<Acl>,
    pub sessions: Vec<Session>,
    pub attacker: String,
    pub goals: Vec<String>,
    pub params: HashMap<String, f64>,
}

/// A link change: the new state of one attribute.
#[derive(Clone, Debug)]
pub enum Attr {
    CostAb(i64),
    CostBa(i64),
    Up(bool),
    Withdrawn(Vec<String>),
}

pub type Change = (usize, Attr);

/// A change event: link changes, or a more-specific prefix lie (router, victim subnet).
#[derive(Clone, Debug)]
pub enum Event {
    Links(Vec<Change>),
    Prefix(String, String),
}

/// A configuration change the what-if engine applies in place, besides routing events.
#[derive(Clone, Debug)]
pub enum ConfigChange {
    /// Set (Some) or clear (None) the vulnerability of a service on a host.
    Vuln { host: String, service: String, vuln: Option<Vuln> },
    /// Add or remove one deny rule.
    Acl { add: bool, acl: Acl },
    /// Allow (true) or stop allowing (false) management logins to a router from a zone.
    Mgmt { router: String, zone: String, allow: bool },
    /// New success probability of a router's existing weakness.
    Weakness { router: String, p: f64 },
    /// Give a router a weakness (Some; replaces any it had) or take it away (None). In place only in
    /// an analyzer built with every router prepared (`Analyzer::new_all`).
    Takeover { router: String, weakness: Option<Vuln> },
}

pub const DEFAULT_PARAMS: [(&str, f64); 4] = [("lie_p", 0.95), ("reroute_p", 0.99), ("sniff_p", 0.7), ("login_p", 0.95)];

impl Network {
    pub fn param(&self, k: &str) -> f64 {
        if let Some(v) = self.params.get(k) {
            return *v;
        }
        DEFAULT_PARAMS.iter().find(|(n, _)| *n == k).map(|x| x.1).unwrap_or(0.95)
    }

    pub fn hosts_in(&self, sn: &str) -> Vec<String> {
        self.hosts.values().filter(|h| h.subnet == sn).map(|h| h.id.clone()).collect()
    }

    /// Zones of the addresses a router can send from: INFRA plus the subnets it serves.
    pub fn router_zones(&self, r: &str) -> Vec<String> {
        let mut z: Vec<String> = vec![INFRA.to_string()];
        for s in self.subnets.values() {
            if s.router == r {
                z.push(s.zone.clone());
            }
        }
        z.sort();
        z.dedup();
        z
    }

    /// True when some link or subnet is outside the backbone (area 0).
    pub fn multi_area(&self) -> bool {
        self.links.iter().any(|l| l.area != 0) || self.subnets.values().any(|s| s.area != 0)
    }

    /// Areas a router has an interface in (its links, up or not, and its subnets), sorted; a router
    /// with neither is in the backbone.
    pub fn router_areas(&self, r: &str) -> Vec<u32> {
        let mut a: Vec<u32> = self.links.iter().filter(|l| l.a == r || l.b == r).map(|l| l.area).collect();
        a.extend(self.subnets.values().filter(|s| s.router == r).map(|s| s.area));
        if a.is_empty() {
            a.push(0);
        }
        a.sort_unstable();
        a.dedup();
        a
    }

    /// The area of a router's own addresses (its management address and the prefixes of its prefix
    /// lies): the lowest area it is in, so the backbone for an area border router.
    pub fn home_area(&self, r: &str) -> u32 {
        self.router_areas(r)[0]
    }

    pub fn controllable(&self) -> Vec<String> {
        self.routers.values().filter(|r| r.weakness.is_some()).map(|r| r.id.clone()).collect()
    }

    pub fn link_between(&self, u: &str, v: &str) -> Result<usize, String> {
        self.links
            .iter()
            .position(|l| (l.a == u && l.b == v) || (l.a == v && l.b == u))
            .ok_or_else(|| format!("no link {u}-{v}"))
    }

    /// Apply a configuration change; returns the change that undoes it. A removed deny rule comes
    /// back at the end of the list (the order of deny rules has no meaning).
    pub fn apply_config(&mut self, c: &ConfigChange) -> Result<ConfigChange, String> {
        match c {
            ConfigChange::Vuln { host, service, vuln } => {
                if let Some(v) = vuln {
                    weight(v.p).map_err(|e| format!("vulnerability {}: {e}", v.id))?;
                }
                let h = self.hosts.get_mut(host).ok_or_else(|| format!("no host {host}"))?;
                let sv = h.services.iter_mut().find(|x| x.name == *service).ok_or_else(|| format!("{host} has no service {service}"))?;
                let old = std::mem::replace(&mut sv.vuln, vuln.clone());
                Ok(ConfigChange::Vuln { host: host.clone(), service: service.clone(), vuln: old })
            }
            ConfigChange::Acl { add, acl } => {
                if !self.routers.contains_key(&acl.router) {
                    return Err(format!("no router {}", acl.router));
                }
                if acl.service != "*" && !SERVICES.iter().any(|(n, _)| *n == acl.service) {
                    return Err(format!("unknown service {}", acl.service));
                }
                let same = |a: &Acl| a.router == acl.router && a.src_zone == acl.src_zone && a.dst_zone == acl.dst_zone && a.service == acl.service;
                if *add {
                    self.acls.push(acl.clone());
                } else {
                    let i = self.acls.iter().position(same).ok_or("no such deny rule")?;
                    self.acls.remove(i);
                }
                Ok(ConfigChange::Acl { add: !add, acl: acl.clone() })
            }
            ConfigChange::Mgmt { router, zone, allow } => {
                let r = self.routers.get_mut(router).ok_or_else(|| format!("no router {router}"))?;
                let had = r.mgmt_from.contains(zone);
                if *allow && !had {
                    r.mgmt_from.push(zone.clone());
                    r.mgmt_from.sort();
                } else if !*allow {
                    r.mgmt_from.retain(|z| z != zone);
                }
                Ok(ConfigChange::Mgmt { router: router.clone(), zone: zone.clone(), allow: had })
            }
            ConfigChange::Weakness { router, p } => {
                weight(*p)?;
                let r = self.routers.get_mut(router).ok_or_else(|| format!("no router {router}"))?;
                let w = r.weakness.as_mut().ok_or_else(|| format!("{router} has no weakness (to add one, use \"weak {router} ID P\" on an analyzer built with every router prepared)"))?;
                let old = std::mem::replace(&mut w.p, *p);
                Ok(ConfigChange::Weakness { router: router.clone(), p: old })
            }
            ConfigChange::Takeover { router, weakness } => {
                if let Some(v) = weakness {
                    weight(v.p).map_err(|e| format!("weakness {}: {e}", v.id))?;
                }
                let r = self.routers.get_mut(router).ok_or_else(|| format!("no router {router}"))?;
                let old = std::mem::replace(&mut r.weakness, weakness.clone());
                Ok(ConfigChange::Takeover { router: router.clone(), weakness: old })
            }
        }
    }

    /// Apply one link change; returns the old value (for undo).
    pub fn apply(&mut self, ch: &Change) -> Attr {
        let l = &mut self.links[ch.0];
        match &ch.1 {
            Attr::CostAb(c) => Attr::CostAb(std::mem::replace(&mut l.cost_ab, *c)),
            Attr::CostBa(c) => Attr::CostBa(std::mem::replace(&mut l.cost_ba, *c)),
            Attr::Up(u) => Attr::Up(std::mem::replace(&mut l.up, *u)),
            Attr::Withdrawn(w) => Attr::Withdrawn(std::mem::replace(&mut l.withdrawn, w.clone())),
        }
    }
}

fn s(v: &Value, k: &str, where_: &str) -> Result<String, String> {
    v.get(k).and_then(|x| x.as_str()).map(|x| x.to_string()).ok_or_else(|| format!("{where_}: missing field '{k}'"))
}

fn vuln(v: Option<&Value>) -> Result<Option<Vuln>, String> {
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(d) => {
            let id = s(d, "id", "vulnerability")?;
            let p = d.get("p").and_then(|x| x.as_f64()).ok_or_else(|| format!("vulnerability {id}: missing 'p'"))?;
            weight(p).map_err(|e| format!("vulnerability {id}: {e}"))?;
            Ok(Some(Vuln { id, p }))
        }
    }
}

/// The optional "area" field: a whole number from 0 to 4294967295 (OSPF area ids are 32 bits).
fn area_of(v: &Value, where_: &str) -> Result<Option<u32>, String> {
    match v.get("area") {
        None | Some(Value::Null) => Ok(None),
        Some(a) => a.as_u64().and_then(|x| u32::try_from(x).ok()).map(Some)
            .ok_or_else(|| format!("{where_}: area must be a whole number from 0 to 4294967295")),
    }
}

fn strs(v: Option<&Value>) -> Vec<String> {
    v.and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|z| z.as_str().map(String::from)).collect()).unwrap_or_default()
}

/// Load and check a network. Every check of the Python reference is here, with the same messages.
pub fn from_value(d: &Value) -> Result<Network, String> {
    let empty = vec![];
    let opt = |k: &str| -> &Vec<Value> { d.get(k).and_then(|x| x.as_array()).unwrap_or(&empty) };
    let need = |k: &str| -> Result<&Vec<Value>, String> {
        d.get(k).and_then(|x| x.as_array()).ok_or_else(|| format!("network: missing field '{k}'"))
    };
    let mut routers = BTreeMap::new();
    for r in need("routers")? {
        let id = s(r, "id", "router")?;
        let stateful = r.get("stateful").and_then(|x| x.as_bool()).unwrap_or(false);
        let router = Router { id: id.clone(), mgmt_from: strs(r.get("mgmt_from")), weakness: vuln(r.get("weakness"))?, stateful };
        if routers.insert(id.clone(), router).is_some() {
            return Err(format!("duplicate router id {id}"));
        }
    }
    let mut links = Vec::new();
    let mut pairs = HashSet::new();
    for l in need("links")? {
        let a = s(l, "a", "link")?;
        let b = s(l, "b", "link")?;
        if !routers.contains_key(&a) || !routers.contains_key(&b) {
            return Err(format!("link {a}-{b}: unknown router"));
        }
        if a == b {
            return Err(format!("link {a}-{b}: a link needs two different routers"));
        }
        let base = l.get("cost").and_then(|x| x.as_i64()).unwrap_or(0);
        let cab = l.get("cost_ab").and_then(|x| x.as_i64()).unwrap_or(base);
        let cba = l.get("cost_ba").and_then(|x| x.as_i64()).unwrap_or(base);
        if !(1..=65535).contains(&cab) || !(1..=65535).contains(&cba) {
            return Err(format!("link {a}-{b}: OSPF costs must be whole numbers from 1 to 65535"));
        }
        let key = if a < b { (a.clone(), b.clone()) } else { (b.clone(), a.clone()) };
        if !pairs.insert(key) {
            return Err("two links join the same pair of routers".into());
        }
        let mut withdrawn = strs(l.get("withdrawn"));
        withdrawn.sort();
        let up = l.get("up").and_then(|x| x.as_bool()).unwrap_or(true);
        let prefix = l.get("prefix").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let area = area_of(l, &format!("link {a}-{b}"))?.unwrap_or(0);
        links.push(Link { a, b, cost_ab: cab, cost_ba: cba, up, withdrawn, prefix, area });
    }
    // a subnet without an area is in its router's lowest link area (the backbone if it has no link)
    let link_home = |r: &str| links.iter().filter(|l| l.a == r || l.b == r).map(|l| l.area).min().unwrap_or(0);
    let mut subnets = BTreeMap::new();
    for x in need("subnets")? {
        let id = s(x, "id", "subnet")?;
        if subnets.contains_key(&id) {
            return Err(format!("duplicate subnet id {id}"));
        }
        let router = x.get("router").and_then(|r| r.as_str()).unwrap_or("").to_string();
        if !routers.contains_key(&router) {
            return Err(format!("subnet {id}: unknown router {router}"));
        }
        let zone = s(x, "zone", &format!("subnet {id}"))?;
        if zone == INFRA {
            return Err(format!("subnet {id}: zone {INFRA} is reserved for router addresses"));
        }
        let prefix = x.get("prefix").and_then(|p| p.as_str()).unwrap_or("").to_string();
        let area = area_of(x, &format!("subnet {id}"))?.unwrap_or_else(|| link_home(&router));
        subnets.insert(id.clone(), Subnet { id, zone, router, prefix, area });
    }
    // no virtual links: a router in several areas must be in the backbone (an area border router)
    for r in routers.keys() {
        let mut a: Vec<u32> = links.iter().filter(|l| l.a == *r || l.b == *r).map(|l| l.area).collect();
        a.extend(subnets.values().filter(|s| s.router == *r).map(|s| s.area));
        a.sort_unstable();
        a.dedup();
        if a.len() > 1 && a[0] != 0 {
            return Err(format!("router {r} is in areas {a:?} but not in area 0; that needs a virtual link, which is not modelled"));
        }
    }
    let mut hosts = BTreeMap::new();
    for h in need("hosts")? {
        let id = s(h, "id", "host")?;
        if hosts.contains_key(&id) || routers.contains_key(&id) {
            return Err(format!("duplicate id {id}"));
        }
        let subnet = h.get("subnet").and_then(|x| x.as_str()).unwrap_or("").to_string();
        if !subnets.contains_key(&subnet) {
            return Err(format!("host {id}: unknown subnet {subnet}"));
        }
        let mut services: Vec<Service> = Vec::new();
        for sv in h.get("services").and_then(|x| x.as_array()).unwrap_or(&empty) {
            let name = s(sv, "name", &format!("host {id} service"))?;
            if !SERVICES.iter().any(|(n, _)| *n == name) || name == "mgmt" {
                return Err(format!("host {id}: unknown service {name}"));
            }
            if services.iter().any(|x| x.name == name) {
                return Err(format!("host {id}: a service is listed twice"));
            }
            let text = |k: &str| sv.get(k).and_then(|x| x.as_str()).map(String::from);
            services.push(Service { name, vuln: vuln(sv.get("vuln"))?, product: text("product"), version: text("version") });
        }
        hosts.insert(id.clone(), Host { id, subnet, services });
    }
    let mut zones: HashSet<String> = subnets.values().map(|s| s.zone.clone()).collect();
    zones.insert(INFRA.to_string());
    let mut acls = Vec::new();
    for a in opt("acls") {
        let acl = Acl {
            router: s(a, "router", "acl")?,
            src_zone: s(a, "src_zone", "acl")?,
            dst_zone: s(a, "dst_zone", "acl")?,
            service: a.get("service").and_then(|x| x.as_str()).unwrap_or("*").to_string(),
        };
        if !routers.contains_key(&acl.router) {
            return Err(format!("acl: unknown router {}", acl.router));
        }
        if !zones.contains(&acl.src_zone) || !zones.contains(&acl.dst_zone) {
            return Err(format!("acl on {}: unknown zone in {}->{}", acl.router, acl.src_zone, acl.dst_zone));
        }
        if acl.service != "*" && !SERVICES.iter().any(|(n, _)| *n == acl.service) {
            return Err(format!("acl on {}: unknown service {}", acl.router, acl.service));
        }
        acls.push(acl);
    }
    for r in routers.values() {
        for z in &r.mgmt_from {
            if !zones.contains(z) {
                return Err(format!("router {}: unknown zone {z} in mgmt_from", r.id));
            }
        }
    }
    let mut sessions = Vec::new();
    for x in opt("sessions") {
        let sess = Session {
            client: s(x, "client", "session")?,
            server: s(x, "server", "session")?,
            service: s(x, "service", "session")?,
            cleartext: x.get("cleartext").and_then(|c| c.as_bool()).unwrap_or(true),
        };
        if !hosts.contains_key(&sess.client) || !hosts.contains_key(&sess.server) {
            return Err(format!("session {}->{}: unknown host", sess.client, sess.server));
        }
        if !hosts[&sess.server].services.iter().any(|v| v.name == sess.service) {
            return Err(format!("session {}->{}: server does not offer {}", sess.client, sess.server, sess.service));
        }
        sessions.push(sess);
    }
    let attacker = s(d, "attacker", "network")?;
    if !hosts.contains_key(&attacker) {
        return Err(format!("attacker start {attacker} is not a host"));
    }
    let goals: Vec<String> = need("goals")?.iter().filter_map(|g| g.as_str().map(String::from)).collect();
    for g in &goals {
        if !hosts.contains_key(g) {
            return Err(format!("goal {g} is not a host"));
        }
    }
    let mut params = HashMap::new();
    if let Some(p) = d.get("params").and_then(|x| x.as_object()) {
        for (k, v) in p {
            let f = v.as_f64().ok_or_else(|| format!("parameter {k} must be a number"))?;
            weight(f).map_err(|e| format!("parameter {k}: {e}"))?;
            params.insert(k.clone(), f);
        }
    }
    Ok(Network {
        name: d.get("name").and_then(|x| x.as_str()).unwrap_or("network").to_string(),
        routers,
        links,
        subnets,
        hosts,
        acls,
        sessions,
        attacker,
        goals,
        params,
    })
}

/// The network as JSON, in the layout the loader reads.
pub fn to_value(n: &Network) -> Value {
    let v = |x: &Option<Vuln>| x.as_ref().map_or(Value::Null, |x| json!({"id": x.id, "p": x.p}));
    let mut params: Vec<(&String, &f64)> = n.params.iter().collect();
    params.sort_by(|a, b| a.0.cmp(b.0));
    let params: serde_json::Map<String, Value> = params.into_iter().map(|(k, v)| (k.clone(), json!(v))).collect();
    json!({
        "name": n.name,
        "routers": n.routers.values().map(|r| json!({"id": r.id, "mgmt_from": r.mgmt_from, "weakness": v(&r.weakness), "stateful": r.stateful})).collect::<Vec<_>>(),
        "links": n.links.iter().map(|l| {
            let mut x = json!({"a": l.a, "b": l.b, "cost_ab": l.cost_ab, "cost_ba": l.cost_ba, "up": l.up, "withdrawn": l.withdrawn, "prefix": l.prefix});
            if l.area != 0 {
                x["area"] = json!(l.area);
            }
            x
        }).collect::<Vec<_>>(),
        "subnets": n.subnets.values().map(|s| {
            let mut x = json!({"id": s.id, "zone": s.zone, "router": s.router, "prefix": s.prefix});
            if s.area != 0 {
                x["area"] = json!(s.area);
            }
            x
        }).collect::<Vec<_>>(),
        "hosts": n.hosts.values().map(|h| json!({"id": h.id, "subnet": h.subnet, "services": h.services.iter().map(|s| {
            let mut x = json!({"name": s.name, "vuln": v(&s.vuln)});
            if let Some(p) = &s.product {
                x["product"] = json!(p);
            }
            if let Some(ver) = &s.version {
                x["version"] = json!(ver);
            }
            x
        }).collect::<Vec<_>>()})).collect::<Vec<_>>(),
        "acls": n.acls.iter().map(|a| json!({"router": a.router, "src_zone": a.src_zone, "dst_zone": a.dst_zone, "service": a.service})).collect::<Vec<_>>(),
        "sessions": n.sessions.iter().map(|s| json!({"client": s.client, "server": s.server, "service": s.service, "cleartext": s.cleartext})).collect::<Vec<_>>(),
        "attacker": n.attacker,
        "goals": n.goals,
        "params": params,
    })
}

pub fn load(path: &str) -> Result<Network, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let v: Value = serde_json::from_str(&text).map_err(|e| format!("{path}: {e}"))?;
    from_value(&v)
}

/// Parse a change given as JSON [link index, attribute, value] (the format of trace files).
pub fn change_from_json(v: &Value) -> Result<Change, String> {
    let a = v.as_array().ok_or("change must be a list")?;
    let i = a[0].as_u64().ok_or("bad link index")? as usize;
    let attr = match a[1].as_str().unwrap_or("") {
        "cost_ab" => Attr::CostAb(a[2].as_i64().ok_or("bad cost")?),
        "cost_ba" => Attr::CostBa(a[2].as_i64().ok_or("bad cost")?),
        "up" => Attr::Up(a[2].as_bool().ok_or("bad up")?),
        "withdrawn" => {
            let mut w: Vec<String> =
                a[2].as_array().ok_or("bad withdrawn")?.iter().filter_map(|x| x.as_str().map(String::from)).collect();
            w.sort();
            Attr::Withdrawn(w)
        }
        other => return Err(format!("unknown attribute {other}")),
    };
    Ok((i, attr))
}

pub fn change_to_json(c: &Change) -> Value {
    match &c.1 {
        Attr::CostAb(x) => json!([c.0, "cost_ab", x]),
        Attr::CostBa(x) => json!([c.0, "cost_ba", x]),
        Attr::Up(x) => json!([c.0, "up", x]),
        Attr::Withdrawn(w) => json!([c.0, "withdrawn", w]),
    }
}

/// "fail A B" | "cost A B N" (A's own cost towards B) | "withdraw A B" | "prefix R S".
pub fn parse_event(net: &Network, spec: &str) -> Result<Event, String> {
    let p: Vec<&str> = spec.split_whitespace().collect();
    match p.as_slice() {
        ["fail", a, b] => Ok(Event::Links(vec![(net.link_between(a, b)?, Attr::Up(false))])),
        ["cost", a, b, n] => {
            let i = net.link_between(a, b)?;
            let c: i64 = n.parse().map_err(|_| "bad cost")?;
            if !(1..=65535).contains(&c) {
                return Err("OSPF costs must be whole numbers from 1 to 65535".into());
            }
            Ok(Event::Links(vec![(i, if net.links[i].a == *a { Attr::CostAb(c) } else { Attr::CostBa(c) })]))
        }
        ["withdraw", a, b] => {
            let i = net.link_between(a, b)?;
            let mut w = net.links[i].withdrawn.clone();
            w.push(a.to_string());
            w.sort();
            w.dedup();
            Ok(Event::Links(vec![(i, Attr::Withdrawn(w))]))
        }
        ["prefix", r, sn] => {
            if !net.routers.contains_key(*r) {
                return Err(format!("unknown router {r}"));
            }
            let sub = net.subnets.get(*sn).ok_or_else(|| format!("unknown subnet {sn}"))?;
            if sub.router == *r {
                return Err(format!("{r} already serves {sn}; a prefix lie needs another subnet"));
            }
            Ok(Event::Prefix(r.to_string(), sn.to_string()))
        }
        _ => Err(format!("bad change: {spec:?}")),
    }
}

/// A configuration change in text form:
///   "vuln HOST SERVICE ID P"          the service gets vulnerability ID with success probability P
///   "patch HOST SERVICE"              the service's vulnerability is fixed
///   "deny R SRC_ZONE DST_ZONE SVC"    a new deny rule at router R (SVC may be "*")
///   "undeny R SRC_ZONE DST_ZONE SVC"  that deny rule is removed
///   "mgmt R ZONE allow|block"         management logins to R from ZONE allowed or blocked
///   "weakness R P"                    R's weakness gets success probability P
///   "weak R ID P"                     R gets weakness ID with success probability P (any old one goes)
///   "unweak R"                        R's weakness is fixed
pub fn parse_config(spec: &str) -> Result<ConfigChange, String> {
    let p: Vec<&str> = spec.split_whitespace().collect();
    let prob = |x: &str| -> Result<f64, String> { x.parse::<f64>().map_err(|_| format!("bad probability {x}")) };
    let acl = |r: &str, a: &str, b: &str, s: &str| Acl { router: r.into(), src_zone: a.into(), dst_zone: b.into(), service: s.into() };
    match p.as_slice() {
        ["vuln", h, s, id, pr] => Ok(ConfigChange::Vuln { host: h.to_string(), service: s.to_string(), vuln: Some(Vuln { id: id.to_string(), p: prob(pr)? }) }),
        ["patch", h, s] => Ok(ConfigChange::Vuln { host: h.to_string(), service: s.to_string(), vuln: None }),
        ["deny", r, a, b, s] => Ok(ConfigChange::Acl { add: true, acl: acl(r, a, b, s) }),
        ["undeny", r, a, b, s] => Ok(ConfigChange::Acl { add: false, acl: acl(r, a, b, s) }),
        ["mgmt", r, z, m] if *m == "allow" || *m == "block" => Ok(ConfigChange::Mgmt { router: r.to_string(), zone: z.to_string(), allow: *m == "allow" }),
        ["weakness", r, pr] => Ok(ConfigChange::Weakness { router: r.to_string(), p: prob(pr)? }),
        ["weak", r, id, pr] => Ok(ConfigChange::Takeover { router: r.to_string(), weakness: Some(Vuln { id: id.to_string(), p: prob(pr)? }) }),
        ["unweak", r] => Ok(ConfigChange::Takeover { router: r.to_string(), weakness: None }),
        _ => Err(format!("bad configuration change: {spec:?}")),
    }
}

/// Link changes only (kept for callers that do not handle prefix lies).
pub fn parse_change(net: &Network, spec: &str) -> Result<Vec<Change>, String> {
    match parse_event(net, spec)? {
        Event::Links(c) => Ok(c),
        Event::Prefix(..) => Err("a prefix lie is not a link change".into()),
    }
}
