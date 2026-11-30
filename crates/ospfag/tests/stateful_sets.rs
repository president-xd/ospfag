//! Stateful routers judged from sets of stateful routers (the default) against listing every
//! forwarding path (the reference): dense random meshes with many equal-cost paths, many stateful
//! routers and every router controllable (so re-routes that send traffic back are covered), and a
//! grid; then a grid far too large for listing paths, which the set method handles at once.
//! One test function, because the method switch is global to analyzers built while it is set.

use ospfag::engine::{Analyzer, Dst, Ep};
use ospfag::generate::Rng;
use ospfag::model::{from_value, Network};
use ospfag::reach::set_stateful_enumeration;
use ospfag::testgen::random_network;
use serde_json::{json, Value};
use std::time::Instant;

/// A random network made dense and stateful: extra equal-cost links, about half the routers
/// stateful, every router weak (a possible re-route point).
fn dense(seed: u64) -> Network {
    let mut v = random_network(seed, 8, true);
    let mut rng = Rng::new(seed * 7 + 1);
    let names: Vec<String> = v["routers"].as_array().unwrap().iter().map(|r| r["id"].as_str().unwrap().to_string()).collect();
    let mut have: std::collections::HashSet<(String, String)> = v["links"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| {
            let (a, b) = (l["a"].as_str().unwrap().to_string(), l["b"].as_str().unwrap().to_string());
            if a < b { (a, b) } else { (b, a) }
        })
        .collect();
    let k = v["links"].as_array().unwrap().len();
    for i in 0..names.len() {
        for j in i + 1..names.len() {
            if rng.random() < 0.45 && have.insert((names[i].clone(), names[j].clone())) {
                let c = rng.randint(1, 2);
                let m = v["links"].as_array().unwrap().len() + k;
                v["links"].as_array_mut().unwrap().push(json!({"a": names[i], "b": names[j], "cost": c,
                    "prefix": format!("10.254.{}.{}/29", m / 32, (m % 32) * 8)}));
            }
        }
    }
    for r in v["routers"].as_array_mut().unwrap() {
        r["stateful"] = json!(rng.random() < 0.5);
        if r["weakness"].is_null() {
            r["weakness"] = json!({"id": "w", "p": 0.5});
        }
    }
    from_value(&v).unwrap()
}

/// Every (source subnet, destination, service) group of a network, with every router as a possible
/// re-route point: (fwd, ret, ok, must, onpath, free_ok) under the current method.
fn answers(net: &Network) -> Vec<(bool, bool, bool, bool, Vec<usize>, Vec<usize>)> {
    let mut a = Analyzer::new(net, "C2");
    let subnets: Vec<String> = net.subnets.keys().cloned().collect();
    let mut out = Vec::new();
    for s1 in &subnets {
        let ep = Ep::Sn(a.syms.get(s1));
        let mut dsts: Vec<(Dst, &str)> = Vec::new();
        for s2 in subnets.iter().filter(|s| *s != s1) {
            for svc in ["http", "db", "login"] {
                dsts.push((Dst::Sn(a.syms.get(s2)), svc));
            }
        }
        for r in 0..a.routers.len() {
            dsts.push((Dst::Mgmt(r as u32), "mgmt"));
        }
        for (d, svc) in dsts {
            let g = a.query_group(ep, d, svc);
            let x = a.evaluate_full(&g, true);
            out.push((x.fwd, x.ret, x.ok, x.must, x.onpath, x.free_ok));
        }
    }
    out
}

fn grid(k: usize, stateful_row: usize) -> Value {
    let id = |i: usize, j: usize| format!("G{i}_{j}");
    let mut routers = Vec::new();
    let mut links = Vec::new();
    for i in 0..k {
        for j in 0..k {
            routers.push(json!({"id": id(i, j), "stateful": i == stateful_row, "weakness": {"id": "w", "p": 0.5}}));
            for (di, dj) in [(0, 1), (1, 0)] {
                if i + di < k && j + dj < k {
                    let m = links.len();
                    links.push(json!({"a": id(i, j), "b": id(i + di, j + dj), "cost": 1,
                                      "prefix": format!("10.{}.{}.{}/29", 200 + m / 8192, (m / 32) % 256, (m % 32) * 8)}));
                }
            }
        }
    }
    json!({"name": format!("grid {k}x{k}"), "routers": routers, "links": links,
           "subnets": [{"id": "a", "zone": "Z1", "router": id(0, 0)}, {"id": "b", "zone": "Z2", "router": id(k - 1, k - 1)}],
           "hosts": [{"id": "x", "subnet": "a"}, {"id": "y", "subnet": "b", "services": [{"name": "http", "vuln": {"id": "v", "p": 0.5}}]}],
           "acls": [{"router": id(k / 2, 0), "src_zone": "Z2", "dst_zone": "Z1", "service": "*"}],
           "attacker": "x", "goals": ["y"]})
}

#[test]
fn signature_sets_equal_path_listing() {
    let mut groups = 0;
    let mut nets: Vec<Network> = (0..400).map(dense).collect();
    nets.push(from_value(&grid(6, 2)).unwrap());
    nets.push(from_value(&ospfag::testgen::with_areas(&random_network(5, 8, true), 5)).unwrap());
    for net in &nets {
        set_stateful_enumeration(true);
        let want = answers(net);
        set_stateful_enumeration(false);
        let got = answers(net);
        assert_eq!(got, want, "{}", net.name);
        groups += got.len();
    }
    assert!(groups > 15_000, "only {groups} groups compared");
    // a grid with about 3.5e10 shortest paths between its corners in each direction
    let big = from_value(&grid(20, 9)).unwrap();
    let t = Instant::now();
    let mut a = Analyzer::new(&big, "C0");
    let (sa, sb) = (a.syms.get("a"), a.syms.get("b"));
    let g = a.query_group(Ep::Sn(sa), Dst::Sn(sb), "http");
    let x = a.evaluate_full(&g, false);
    let secs = t.elapsed().as_secs_f64();
    eprintln!("20x20 grid, build and one stateful connection: {secs:.3} s");
    assert!(x.ok, "the grid connection works: forward and return paths can cross the same stateful router");
    assert!(secs < 60.0, "set method too slow: {secs:.1} s");
}
