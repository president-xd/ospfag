//! Random small networks for property tests and the stress run: connected, with small costs (so
//! equal-cost paths are common), random filters, weak and stateful routers, and sessions.

use crate::generate::Rng;
use serde_json::{json, Value};

const ZONES: [&str; 4] = ["Z1", "Z2", "Z3", "DMZ"];
const SVCS: [&str; 4] = ["http", "db", "login", "ssh"];

pub fn random_network(seed: u64, max_routers: usize, ties: bool) -> Value {
    let mut rng = Rng::new(seed.wrapping_mul(7919).wrapping_add(17));
    let n = rng.randint(2, max_routers as i64) as usize;
    let routers: Vec<String> = (0..n).map(|i| format!("R{i}")).collect();
    let mut links: Vec<(String, String)> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for i in 1..n {
        let j = rng.randint(0, i as i64 - 1) as usize;
        seen.insert((j, i));
        links.push((routers[i].clone(), routers[j].clone()));
    }
    for _ in 0..rng.randint(0, n as i64) {
        let ab = rng.sample(&(0..n).collect::<Vec<_>>(), 2);
        let (a, b) = (ab[0].min(ab[1]), ab[0].max(ab[1]));
        if seen.insert((a, b)) {
            links.push((routers[ab[0]].clone(), routers[ab[1]].clone()));
        }
    }
    let hi = if ties { 3 } else { 50 };
    let link_d: Vec<Value> = links
        .iter()
        .enumerate()
        .map(|(k, (a, b))| {
            json!({"a": a, "b": b, "cost_ab": rng.randint(1, hi), "cost_ba": rng.randint(1, hi),
                   "prefix": format!("10.255.{}.{}/29", k / 32, (k % 32) * 8)})
        })
        .collect();
    let mut subnets: Vec<Value> = Vec::new();
    for i in 0..rng.randint(2, 5) {
        let z = *rng.choice(&ZONES);
        let r = rng.choice(&routers).clone();
        subnets.push(json!({"id": format!("s{i}"), "zone": z, "router": r, "prefix": format!("10.{}.0.0/24", i + 1)}));
    }
    let mut hosts: Vec<Value> = Vec::new();
    for (i, s) in subnets.iter().enumerate() {
        for j in 0..rng.randint(1, 2) {
            let mut svcs: Vec<Value> = Vec::new();
            let k = rng.randint(0, 2) as usize;
            for name in rng.sample(&SVCS, k) {
                let v = if rng.random() < 0.6 {
                    json!({"id": format!("V{i}{j}{name}"), "p": ((rng.uniform(0.1, 0.95) * 100.0).round() / 100.0)})
                } else {
                    Value::Null
                };
                svcs.push(json!({"name": name, "vuln": v}));
            }
            hosts.push(json!({"id": format!("h{i}_{j}"), "subnet": s["id"], "services": svcs}));
        }
    }
    let mut zones: Vec<String> = subnets.iter().map(|s| s["zone"].as_str().unwrap().to_string()).collect();
    zones.push("INFRA".into());
    zones.sort();
    zones.dedup();
    let mut acls: Vec<Value> = Vec::new();
    for _ in 0..rng.randint(0, 5) {
        let svc = *rng.choice(&["*", "*", "http", "db", "login", "ssh"]);
        acls.push(json!({"router": rng.choice(&routers), "src_zone": rng.choice(&zones), "dst_zone": rng.choice(&zones),
                         "service": svc}));
    }
    let mut rlist: Vec<Value> = Vec::new();
    for r in &routers {
        let mut d = json!({"id": r});
        if rng.random() < 0.5 {
            d["weakness"] = json!({"id": format!("weak-{r}"), "p": ((rng.uniform(0.2, 0.9) * 100.0).round() / 100.0)});
            let k = rng.randint(1, zones.len() as i64) as usize;
            d["mgmt_from"] = json!(rng.sample(&zones, k));
        }
        if rng.random() < 0.15 {
            d["stateful"] = json!(true);
        }
        rlist.push(d);
    }
    let with_login: Vec<&Value> =
        hosts.iter().filter(|h| h["services"].as_array().unwrap().iter().any(|s| s["name"] == "login")).collect();
    let mut sessions: Vec<Value> = Vec::new();
    for _ in 0..rng.randint(0, 2) {
        if !with_login.is_empty() {
            let srv = (*rng.choice(&with_login))["id"].as_str().unwrap().to_string();
            let cli = rng.choice(&hosts)["id"].as_str().unwrap().to_string();
            if cli != srv {
                sessions.push(json!({"client": cli, "server": srv, "service": "login", "cleartext": true}));
            }
        }
    }
    let attacker = rng.choice(&hosts)["id"].as_str().unwrap().to_string();
    let goals: Vec<String> =
        hosts.iter().map(|h| h["id"].as_str().unwrap().to_string()).filter(|h| *h != attacker).collect();
    json!({"name": format!("random-{seed}"), "routers": rlist, "links": link_d, "subnets": subnets, "hosts": hosts,
           "acls": acls, "sessions": sessions, "attacker": attacker, "goals": goals})
}

/// One random configuration change: a vulnerability set or cleared on a host's service (40%), a
/// deny rule added (30%) or removed (15%), a management source allowed or blocked (10%), or a new
/// success probability of a router weakness (5%). Used by the tests, the stress run and the
/// scaling experiment.
pub fn random_config(rng: &mut Rng, net: &crate::model::Network) -> crate::model::ConfigChange {
    use crate::model::{Acl, ConfigChange, Vuln, INFRA, SERVICES};
    fn pick<'a, T>(rng: &mut Rng, v: &'a [T]) -> &'a T {
        &v[rng.randint(0, v.len() as i64 - 1) as usize]
    }
    let routers: Vec<String> = net.routers.keys().cloned().collect();
    let mut zones: Vec<String> = net.subnets.values().map(|s| s.zone.clone()).collect();
    zones.push(INFRA.to_string());
    zones.sort();
    zones.dedup();
    let hosts: Vec<String> = net.hosts.values().filter(|h| !h.services.is_empty()).map(|h| h.id.clone()).collect();
    let k = rng.random();
    if k < 0.4 && !hosts.is_empty() {
        let h = pick(rng, &hosts).clone();
        let svcs: Vec<String> = net.hosts[&h].services.iter().map(|s| s.name.clone()).collect();
        let service = pick(rng, &svcs).clone();
        let vuln = if rng.random() < 0.6 {
            Some(Vuln { id: format!("CVE-TEST-{}", rng.randint(0, 999)), p: 0.05 + 0.9 * rng.random() })
        } else {
            None
        };
        return ConfigChange::Vuln { host: h, service, vuln };
    }
    if k < 0.85 && (k < 0.7 || net.acls.is_empty()) {
        let mut svcs: Vec<String> = SERVICES.iter().map(|(n, _)| n.to_string()).collect();
        svcs.push("*".into());
        let acl = Acl { router: pick(rng, &routers).clone(), src_zone: pick(rng, &zones).clone(), dst_zone: pick(rng, &zones).clone(),
                        service: pick(rng, &svcs).clone() };
        return ConfigChange::Acl { add: true, acl };
    }
    if k < 0.85 {
        return ConfigChange::Acl { add: false, acl: pick(rng, &net.acls).clone() };
    }
    let weak = net.controllable();
    if k < 0.95 || weak.is_empty() {
        return ConfigChange::Mgmt { router: pick(rng, &routers).clone(), zone: pick(rng, &zones).clone(), allow: rng.random() < 0.5 };
    }
    ConfigChange::Weakness { router: pick(rng, &weak).clone(), p: 0.05 + 0.9 * rng.random() }
}

/// One random routing event on a link: a cost change (1 to 4), a failure or repair, or a one-sided
/// withdrawal or its end. Used by the stress run and the experiments.
pub fn random_change(rng: &mut Rng, net: &crate::model::Network) -> crate::model::Change {
    use crate::model::Attr;
    let i = rng.randint(0, net.links.len() as i64 - 1) as usize;
    let l = &net.links[i];
    let k = rng.random();
    if k < 0.5 {
        let c = rng.randint(1, 4);
        if rng.random() < 0.5 { (i, Attr::CostAb(c)) } else { (i, Attr::CostBa(c)) }
    } else if k < 0.8 {
        (i, Attr::Up(!l.up))
    } else if l.withdrawn.is_empty() {
        (i, Attr::Withdrawn(vec![if rng.random() < 0.5 { l.a.clone() } else { l.b.clone() }]))
    } else {
        (i, Attr::Withdrawn(vec![]))
    }
}

/// The same network in several OSPF areas: every router gets a main area (0 to k, k from 1 to 3,
/// router R0 in the backbone); a link between two routers of one area is in that area, a link from
/// the backbone to area i is in area i (the backbone end becomes an area border router), and a link
/// between two different non-backbone areas is in the backbone (both ends become border routers).
/// Subnets keep the default area (their router's lowest link area), except that a border router's
/// subnet is sometimes put in one of its other areas. Always a valid layout (no virtual links).
pub fn with_areas(v: &Value, seed: u64) -> Value {
    let mut rng = Rng::new(seed.wrapping_mul(104_729).wrapping_add(3));
    let mut v = v.clone();
    let routers: Vec<String> = v["routers"].as_array().unwrap().iter().map(|r| r["id"].as_str().unwrap().to_string()).collect();
    let k = rng.randint(1, 3);
    let main: std::collections::HashMap<String, i64> =
        routers.iter().enumerate().map(|(i, r)| (r.clone(), if i == 0 { 0 } else { rng.randint(0, k) })).collect();
    for l in v["links"].as_array_mut().unwrap() {
        let (x, y) = (main[l["a"].as_str().unwrap()], main[l["b"].as_str().unwrap()]);
        l["area"] = json!(if x == y { x } else if x == 0 { y } else if y == 0 { x } else { 0 });
    }
    // a router left in two areas without the backbone gets its first link moved into the backbone
    // (that only adds area 0 to both ends, so it never breaks another router)
    let link_areas = |v: &Value| {
        let mut m: std::collections::HashMap<String, Vec<i64>> = std::collections::HashMap::new();
        for l in v["links"].as_array().unwrap() {
            for e in ["a", "b"] {
                m.entry(l[e].as_str().unwrap().to_string()).or_default().push(l["area"].as_i64().unwrap());
            }
        }
        for x in m.values_mut() {
            x.sort_unstable();
            x.dedup();
        }
        m
    };
    loop {
        let m = link_areas(&v);
        let Some(bad) = routers.iter().find(|r| m.get(*r).is_some_and(|x| x.len() > 1 && x[0] != 0)) else { break };
        let l = v["links"].as_array_mut().unwrap().iter_mut().find(|l| l["a"] == *bad || l["b"] == *bad).unwrap();
        l["area"] = json!(0);
    }
    let areas = link_areas(&v);
    for s in v["subnets"].as_array_mut().unwrap() {
        let r = s["router"].as_str().unwrap().to_string();
        if let Some(a) = areas.get(&r) {
            if rng.random() < 0.3 {
                s["area"] = json!(*rng.choice(a));
            }
        } else if main[&r] != 0 && rng.random() < 0.5 {
            s["area"] = json!(main[&r]); // a router with no link, alone in its area
        }
    }
    v["name"] = json!(format!("{} areas", v["name"].as_str().unwrap_or("network")));
    v
}
