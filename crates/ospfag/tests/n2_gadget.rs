//! N2 (docs/proofs/n2_gadget.md): the Set Cover gadget. The least number of routing lies that
//! reaches the goal equals the set-cover number tau. Checked four ways: the single-lie ladder
//! (T-N2-1), the final-state cover property for every subset of sets (T-N2-2), random instances
//! (T-N2-3), and an exhaustive search over multi-lie plans (T-N2-4).

use ospfag::engine::{ladder, Analyzer, Fact};
use ospfag::generate::Rng;
use ospfag::model::{cost_part, from_value, steps_part, Network, INF};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};

const HUB: i64 = 1000;
const DIRECT: i64 = 10;
const LOW: i64 = 1;
const HIGH: i64 = 65535;

/// The gadget of Section 2; `lied` are 1-based set indices whose router has applied "all own costs = 1".
fn gadget(m: usize, sets: &[Vec<usize>], lied: &[usize]) -> Value {
    let mut routers = vec![json!({"id": "A"}), json!({"id": "B"})];
    routers.extend((1..=m).map(|e| json!({"id": format!("P{e}")})));
    routers.extend((1..=m).map(|e| json!({"id": format!("Q{e}")})));
    routers.extend((1..=sets.len()).map(|j| json!({"id": format!("T{j}"), "mgmt_from": ["INET"],
                                                    "weakness": {"id": format!("weak-T{j}"), "p": 0.5}})));
    let mut links: Vec<Value> = Vec::new();
    let mut link = |a: String, b: String, ab: i64, ba: i64| {
        let n = links.len();
        links.push(json!({"a": a, "b": b, "cost_ab": ab, "cost_ba": ba, "prefix": format!("10.255.{}.{}/29", n / 32, (n % 32) * 8)}));
    };
    link("A".into(), "B".into(), HUB, HUB);
    for e in 1..=m {
        link("B".into(), format!("P{e}"), HUB, HUB);
        link("B".into(), format!("Q{e}"), HUB, HUB);
        link(format!("P{e}"), format!("Q{e}"), DIRECT, DIRECT);
    }
    for (j0, s) in sets.iter().enumerate() {
        let j = j0 + 1;
        let t_out = if lied.contains(&j) { LOW } else { HIGH };
        link("A".into(), format!("T{j}"), LOW, t_out);
        let mut s = s.clone();
        s.sort();
        for e in s {
            link(format!("P{e}"), format!("T{j}"), LOW, t_out);
            link(format!("T{j}"), format!("Q{e}"), t_out, HIGH);
        }
    }
    let mut subnets = vec![json!({"id": "inet", "zone": "INET", "router": "A", "prefix": "198.51.100.0/24"})];
    let mut hosts = vec![json!({"id": "X", "subnet": "inet"})];
    for e in 1..=m {
        subnets.push(json!({"id": format!("c{e}"), "zone": format!("CZ{e}"), "router": format!("P{e}"), "prefix": format!("10.{e}.1.0/24")}));
        subnets.push(json!({"id": format!("h{e}"), "zone": format!("Z{e}"), "router": format!("Q{e}"), "prefix": format!("10.{e}.2.0/24")}));
        hosts.push(json!({"id": format!("a{e}"), "subnet": format!("c{e}")}));
        hosts.push(json!({"id": format!("s{e}"), "subnet": format!("h{e}"), "services": [{"name": "login"}]}));
    }
    let mut zones = vec!["INET".to_string(), "INFRA".to_string()];
    zones.extend((1..=m).map(|e| format!("CZ{e}")));
    zones.extend((1..=m).map(|e| format!("Z{e}")));
    let mut acls = Vec::new();
    for e in 1..=m {
        let allowed = [if e == 1 { "INET".to_string() } else { format!("Z{}", e - 1) }, format!("CZ{e}")];
        for z in zones.iter().filter(|z| !allowed.contains(z)) {
            acls.push(json!({"router": format!("Q{e}"), "src_zone": z, "dst_zone": format!("Z{e}"), "service": "login"}));
        }
    }
    let sessions: Vec<Value> =
        (1..=m).map(|e| json!({"client": format!("a{e}"), "server": format!("s{e}"), "service": "login", "cleartext": true})).collect();
    json!({"name": format!("n2 gadget m={m}"), "routers": routers, "links": links, "subnets": subnets, "hosts": hosts,
           "acls": acls, "sessions": sessions, "attacker": "X", "goals": [format!("s{m}")]})
}

/// Least number of sets covering 1..=m (None if no cover), by brute force.
fn tau(m: usize, sets: &[Vec<usize>]) -> Option<usize> {
    (0u32..1 << sets.len())
        .filter(|mask| covers(m, sets, &subset(*mask, sets.len())))
        .map(|mask| mask.count_ones() as usize)
        .min()
}

fn subset(mask: u32, s: usize) -> Vec<usize> {
    (1..=s).filter(|j| mask >> (j - 1) & 1 == 1).collect()
}

fn covers(m: usize, sets: &[Vec<usize>], j: &[usize]) -> bool {
    (1..=m).all(|e| j.iter().any(|&j| sets[j - 1].contains(&e)))
}

fn instances() -> Vec<(&'static str, usize, Vec<Vec<usize>>)> {
    vec![
        ("I1", 3, vec![vec![1, 2], vec![2, 3], vec![3]]),
        ("I2", 2, vec![vec![1, 2]]),
        ("I3", 4, vec![vec![1, 2], vec![3, 4], vec![1, 3], vec![2, 4]]),
        ("I4", 2, vec![vec![1]]),
        ("I5", 1, vec![vec![1]]),
        ("I6", 5, vec![vec![1, 2], vec![3, 4], vec![5], vec![1, 3, 5]]),
    ]
}

fn goal_reached_c1(net: &Network) -> bool {
    Analyzer::new(net, "C1").goal_results()[0].1.is_some()
}

#[test]
fn t_n2_1_single_lie_ladder() {
    for (name, m, sets) in instances() {
        let net = from_value(&gadget(m, &sets, &[])).unwrap();
        let out = ladder(&net, true);
        let t = tau(m, &sets);
        for lv in ["C0", "C1", "C2", "F1"] {
            assert!(out.levels[lv][0].1.is_none(), "{name}: {lv}");
        }
        let want = if t == Some(1) { Some("C3") } else { None };
        assert_eq!(out.first[0].1.as_deref(), want, "{name}: first level");
        let (c3, c4) = (&out.levels["C3"][0].1, &out.levels["C4"][0].1);
        assert_eq!(c3.is_some(), c4.is_some(), "{name}: C4 equals C3");
        if let (Some(a), Some(b)) = (c3, c4) {
            assert_eq!((a.lb, a.ub), (b.lb, b.ub), "{name}: C4 equals C3");
        }
        let sum: usize = sets.iter().map(|s| s.len()).sum();
        assert_eq!(out.lies, 3 * sets.len() + 4 * sum, "{name}: lies");
        assert_eq!(out.prefix_lies, sets.len() * (1 + 2 * m), "{name}: prefix lies");
        assert_eq!(out.failures, 1 + 3 * m + sets.len() + 2 * sum, "{name}: failures");
        // Section 5.1 regression values, as (cost in whole units, number of steps). The doc's UB is the
        // union bound; the per-stage bound (UB_sep) may pay a few more steps that only establish network
        // facts, which cost nothing, so its cost equals the union cost.
        if let Some(r) = c3 {
            let (lb, ub_union, tree) = match name {
                "I5" => ((1152408, 7), 1152408, (1845555, 15)),
                "I2" => ((1203701, 10), 1560376, (3691110, 30)),
                _ => unreachable!(),
            };
            assert_eq!(((cost_part(r.lb), steps_part(r.lb)), (cost_part(r.tree), steps_part(r.tree))), (lb, tree), "{name}");
            assert_eq!(cost_part(r.ub), ub_union, "{name}: UB {} against union {ub_union}", r.ub);
            assert!(r.lb <= r.ub && r.ub <= r.tree);
        }
    }
}

#[test]
fn t_n2_2_cover_property_every_subset() {
    for (name, m, sets) in instances() {
        for mask in 0u32..1 << sets.len() {
            let j = subset(mask, sets.len());
            let net = from_value(&gadget(m, &sets, &j)).unwrap();
            assert_eq!(goal_reached_c1(&net), covers(m, &sets, &j), "{name}: lies by {j:?}");
        }
    }
}

#[test]
fn t_n2_3_random_instances() {
    let mut checked = 0;
    for seed in 0..60 {
        let mut rng = Rng::new(seed + 4242);
        let m = rng.randint(1, 4) as usize;
        let s = rng.randint(1, 4) as usize;
        let sets: Vec<Vec<usize>> = (0..s)
            .map(|_| {
                let k = rng.randint(1, m as i64) as usize;
                let mut v = rng.sample(&(1..=m).collect::<Vec<_>>(), k);
                v.sort();
                v
            })
            .collect();
        for mask in 0u32..1 << s {
            let j = subset(mask, s);
            let net = from_value(&gadget(m, &sets, &j)).unwrap();
            assert_eq!(goal_reached_c1(&net), covers(m, &sets, &j), "seed {seed}: {sets:?} lies by {j:?}");
            checked += 1;
        }
        let net = from_value(&gadget(m, &sets, &[])).unwrap();
        let out = ladder(&net, false);
        let one = sets.iter().any(|st| st.len() == m);
        assert_eq!(out.levels["C3"][0].1.is_some(), one, "seed {seed}: {sets:?}");
    }
    assert!(checked > 200);
}

// ------------------------------------------------------------------ T-N2-4: multi-lie plans
/// One stage: the network in its current state, with privileges carried in as initial values.
fn stage(net: &Network, carried: &BTreeMap<String, i64>) -> Analyzer {
    let mut a = Analyzer::new(net, "C2");
    let ids: HashMap<String, u32> = a.facts.iter().enumerate().map(|(i, &f)| (a.canon(f), i as u32)).collect();
    for (name, &v) in carried {
        if let Some(&id) = ids.get(name) {
            for s in a.solvers.iter_mut() {
                let cur = s.init[id as usize];
                s.set_init(id, cur.min(v));
            }
        }
    }
    a.commit();
    a
}

fn privileges(a: &Analyzer) -> BTreeMap<String, i64> {
    a.facts
        .iter()
        .enumerate()
        .filter(|(i, f)| f.is_privilege() && a.solvers[0].val[*i] != INF)
        .map(|(i, &f)| (a.canon(f), a.solvers[0].val[i]))
        .collect()
}

/// Is the goal reachable with at most k lies (own-link menu, recomputed in every state)?
fn reachable(net: &Network, goal: &str, carried: &BTreeMap<String, i64>, k: usize, plans: &mut usize) -> bool {
    *plans += 1;
    let a = stage(net, carried);
    if a.value(Fact::Exec(a.syms.get(goal)), 0) != INF {
        return true;
    }
    if k == 0 {
        return false;
    }
    let carry = privileges(&a);
    for r in a.ctrl.clone() {
        if a.value(Fact::Ctrl(r as u32), 0) == INF {
            continue;
        }
        for (_, changes) in a.lie_menu(r) {
            let mut next = net.clone();
            for ch in &changes {
                next.apply(ch);
            }
            if reachable(&next, goal, &carry, k - 1, plans) {
                return true;
            }
        }
    }
    false
}

#[test]
fn t_n2_4_exhaustive_multi_lie_plans() {
    for (name, m, sets) in instances() {
        let net = from_value(&gadget(m, &sets, &[])).unwrap();
        let goal = format!("s{m}");
        match tau(m, &sets) {
            Some(t) => {
                let mut plans = 0;
                assert!(!reachable(&net, &goal, &BTreeMap::new(), t - 1, &mut plans), "{name}: fewer than tau = {t} lies suffice");
                let mut p2 = 0;
                assert!(reachable(&net, &goal, &BTreeMap::new(), t, &mut p2), "{name}: tau = {t} lies do not suffice");
                println!("{name}: tau = {t}; {plans} states searched with {} lies, goal found with {t}", t - 1);
            }
            None => {
                let mut plans = 0;
                assert!(!reachable(&net, &goal, &BTreeMap::new(), sets.len(), &mut plans), "{name}: no cover, yet reached");
            }
        }
    }
}
