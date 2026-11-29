//! Part A: every bad file is rejected with a clear message; files round-trip; the network maker
//! is deterministic and makes connected networks.

use ospfag::generate::{enterprise, Opts};
use ospfag::model::{from_value, to_value};
use ospfag::testgen::random_network;
use serde_json::{json, Value};
use std::collections::{HashSet, VecDeque};
use std::path::PathBuf;

fn base() -> Value {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../inputs/worked_example_ii.json");
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

#[test]
fn bad_files_are_rejected() {
    type Edit = fn(&mut Value);
    let cases: Vec<(&str, Edit)> = vec![
        ("unknown router in link", |d| d["links"].as_array_mut().unwrap().push(json!({"a": "R1", "b": "R9", "cost": 5}))),
        ("zero cost", |d| d["links"][0]["cost_ab"] = json!(0)),
        ("cost too large", |d| d["links"][0]["cost_ba"] = json!(70000)),
        ("duplicate link", |d| d["links"].as_array_mut().unwrap().push(json!({"a": "R2", "b": "R1", "cost": 5}))),
        ("subnet on unknown router", |d| d["subnets"].as_array_mut().unwrap().push(json!({"id": "x", "zone": "Z", "router": "R7"}))),
        ("INFRA used as subnet zone", |d| d["subnets"].as_array_mut().unwrap().push(json!({"id": "x", "zone": "INFRA", "router": "R1"}))),
        ("host in unknown subnet", |d| d["hosts"].as_array_mut().unwrap().push(json!({"id": "Q", "subnet": "nowhere"}))),
        ("unknown service", |d| d["hosts"][1]["services"].as_array_mut().unwrap().push(json!({"name": "gopher"}))),
        ("probability above 1", |d| d["hosts"][1]["services"][0]["vuln"]["p"] = json!(1.5)),
        ("acl with unknown zone", |d| d["acls"].as_array_mut().unwrap().push(json!({"router": "R1", "src_zone": "MARS", "dst_zone": "DC"}))),
        ("session to a service the server lacks", |d| d["sessions"].as_array_mut().unwrap().push(json!({"client": "A", "server": "W", "service": "login"}))),
        ("attacker is not a host", |d| d["attacker"] = json!("R1")),
        ("goal is not a host", |d| d["goals"] = json!(["nobody"])),
    ];
    assert!(from_value(&base()).is_ok());
    for (name, edit) in cases {
        let mut d = base();
        edit(&mut d);
        assert!(from_value(&d).is_err(), "{name} was accepted");
    }
}

#[test]
fn round_trip() {
    for seed in 0..50 {
        let n1 = from_value(&random_network(seed, 6, true)).unwrap();
        let v1 = to_value(&n1);
        let n2 = from_value(&v1).unwrap();
        assert_eq!(v1, to_value(&n2));
    }
    let n = from_value(&base()).unwrap();
    assert_eq!(to_value(&n), to_value(&from_value(&to_value(&n)).unwrap()));
}

#[test]
fn generator_same_seed_same_bytes_and_connected() {
    for mode in ["policy", "planted", "random"] {
        for seed in 0..5 {
            let o = Opts { seed, n_access: 6, acl_mode: mode.into(), ..Default::default() };
            let a = serde_json::to_string(&enterprise(&o).unwrap()).unwrap();
            let b = serde_json::to_string(&enterprise(&o).unwrap()).unwrap();
            assert_eq!(a, b);
            let net = from_value(&serde_json::from_str(&a).unwrap()).unwrap();
            let mut adj: std::collections::HashMap<&str, Vec<&str>> = Default::default();
            for l in &net.links {
                adj.entry(&l.a).or_default().push(&l.b);
                adj.entry(&l.b).or_default().push(&l.a);
            }
            let start = net.routers.keys().next().unwrap().as_str();
            let mut seen: HashSet<&str> = [start].into();
            let mut q: VecDeque<&str> = [start].into();
            while let Some(u) = q.pop_front() {
                for v in adj.get(u).cloned().unwrap_or_default() {
                    if seen.insert(v) {
                        q.push_back(v);
                    }
                }
            }
            assert_eq!(seen.len(), net.routers.len(), "{mode} {seed} not connected");
        }
    }
}

#[test]
fn planted_filter_sits_on_a_real_path() {
    // the DMZ-to-DC filter must be on the edge router's main uplink neighbour
    for seed in 0..5 {
        let o = Opts { seed, n_access: 8, acl_mode: "planted".into(), ..Default::default() };
        let net = from_value(&enterprise(&o).unwrap()).unwrap();
        let guard = net.acls.iter().find(|a| a.src_zone == "DMZ" && a.dst_zone == "DC").unwrap().router.clone();
        let main = net
            .links
            .iter()
            .filter(|l| l.a == "E1" || l.b == "E1")
            .min_by_key(|l| l.cost_from("E1"))
            .map(|l| l.other("E1").to_string())
            .unwrap();
        assert_eq!(guard, main);
    }
}
