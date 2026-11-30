//! N3, the minimum lie (src/minlie.rs, docs/proofs/theory.md Proposition 7.15), against brute force:
//! every assignment of new costs to r's own links (in a range wide enough to reach every threshold),
//! the target judged on r by shortest-path distances, and each protected flow's set of shortest paths
//! compared as the set of links on some shortest path. The fewest changed links must be 0, 1 or none,
//! as the algorithm says, and every interval it gives must be exactly the working new costs.

use ospfag::generate::Rng;
use ospfag::minlie::{min_lie, MinLie};
use ospfag::model::{from_value, Network, INF};
use ospfag::testgen::random_network;
use serde_json::json;
use std::collections::BTreeSet;

fn dist(n: usize, arcs: &[(usize, usize, i64)], s: usize, avoid: Option<usize>) -> Vec<i64> {
    // Bellman-Ford relaxation (independent of the Dijkstra in the code)
    let mut d = vec![INF; n];
    if Some(s) == avoid {
        return d;
    }
    d[s] = 0;
    for _ in 0..n {
        for &(u, v, c) in arcs {
            if d[u] != INF && Some(v) != avoid && Some(u) != avoid && d[u] + c < d[v] {
                d[v] = d[u] + c;
            }
        }
    }
    d
}

/// Links (as arc indices) on some shortest path from a to b; None if b is unreachable.
fn sp_arcs(n: usize, arcs: &[(usize, usize, i64)], a: usize, b: usize) -> Option<BTreeSet<usize>> {
    let da = dist(n, arcs, a, None);
    if da[b] == INF {
        return None;
    }
    let rev: Vec<(usize, usize, i64)> = arcs.iter().map(|&(u, v, c)| (v, u, c)).collect();
    let db = dist(n, &rev, b, None);
    Some((0..arcs.len()).filter(|&i| {
        let (u, v, c) = arcs[i];
        da[u] != INF && db[v] != INF && da[u] + c + db[v] == da[b]
    }).collect())
}

fn arcs_of(net: &Network, names: &[String], r: usize, new_cost: &[(usize, i64)]) -> Vec<(usize, usize, i64)> {
    let id = |x: &str| names.iter().position(|n| n == x).unwrap();
    let mut out = Vec::new();
    for (li, l) in net.links.iter().enumerate() {
        if !l.usable() {
            continue;
        }
        let (a, b) = (id(&l.a), id(&l.b));
        let (mut ab, mut ba) = (l.cost_ab, l.cost_ba);
        for &(k, c) in new_cost {
            if k == li {
                if a == r { ab = c } else { ba = c }
            }
        }
        out.push((a, b, ab));
        out.push((b, a, ba));
    }
    out
}

/// The algorithm's answer, checked against brute force (panics on any difference).
fn check(net: &Network, r: usize, s: usize, t: usize, protected: &[(usize, usize)], exclusive: bool, what: &str) -> MinLie {
    let names: Vec<String> = net.routers.keys().cloned().collect();
    let n = names.len();
    let pnames: Vec<(String, String)> = protected.iter().map(|&(a, b)| (names[a].clone(), names[b].clone())).collect();
    let got = min_lie(net, &names[r], &names[s], &names[t], &pnames, exclusive).unwrap();
    let own: Vec<usize> = net.links.iter().enumerate().filter(|(_, l)| l.usable() && (l.a == names[r] || l.b == names[r])).map(|(i, _)| i).collect();
    let total: i64 = net.links.iter().map(|l| l.cost_ab + l.cost_ba).sum();
    let big = total + 2;
    let base = arcs_of(net, &names, r, &[]);
    let base_sets: Vec<Option<BTreeSet<usize>>> = protected.iter().map(|&(a, b)| sp_arcs(n, &base, a, b)).collect();
    let ok = |arcs: &[(usize, usize, i64)]| -> bool {
        let ds = dist(n, arcs, s, None);
        if ds[t] == INF {
            return false;
        }
        let rev: Vec<(usize, usize, i64)> = arcs.iter().map(|&(u, v, c)| (v, u, c)).collect();
        let dtr = dist(n, &rev, t, None);
        let on = ds[r] != INF && dtr[r] != INF && ds[r] + dtr[r] == ds[t];
        let avoid = dist(n, arcs, s, Some(r))[t];
        let target = if exclusive { on && avoid > ds[t] } else { on };
        target && protected.iter().zip(&base_sets).all(|(&(a, b), want)| sp_arcs(n, arcs, a, b) == *want)
    };
    let old: Vec<i64> = own.iter().map(|&li| net.links[li].cost_from(&names[r])).collect();
    let mut best = usize::MAX;
    let mut single: Vec<Vec<i64>> = vec![Vec::new(); own.len()];
    let mut assign = vec![1i64; own.len()];
    loop {
        let changes: Vec<(usize, i64)> = own.iter().zip(&assign).map(|(&li, &c)| (li, c)).collect();
        if ok(&arcs_of(net, &names, r, &changes)) {
            let changed: Vec<usize> = (0..own.len()).filter(|&k| assign[k] != old[k]).collect();
            best = best.min(changed.len());
            if changed.len() == 1 {
                single[changed[0]].push(assign[changed[0]]);
            }
        }
        let mut k = 0;
        while k < own.len() {
            assign[k] += 1;
            if assign[k] <= big {
                break;
            }
            assign[k] = 1;
            k += 1;
        }
        if k == own.len() {
            break;
        }
    }
    match &got {
        MinLie::Already => assert_eq!(best, 0, "{what}: already on r"),
        MinLie::Impossible { .. } => assert_eq!(best, usize::MAX, "{what}: impossible, but brute force found {best} changes"),
        MinLie::Change { count, options, .. } => {
            assert_eq!(*count, best, "{what}: fewest changed links");
            for o in options {
                let changes: Vec<(usize, i64)> = o.links.iter().map(|x| (x.1, x.3)).collect();
                assert!(ok(&arcs_of(net, &names, r, &changes)), "{what}: a proposed change does not work: {o:?}");
            }
            if *count == 1 {
                for (k, &li) in own.iter().enumerate() {
                    let mine: Vec<i64> = options.iter().filter(|o| o.links[0].1 == li)
                        .flat_map(|o| { let (lo, hi) = o.interval.unwrap(); (lo..=hi.min(big)).collect::<Vec<_>>() })
                        .filter(|&c| c != old[k]).collect();
                    let mut want = single[k].clone();
                    want.sort();
                    want.dedup();
                    assert_eq!(mine, want, "{what}: working new costs of link {li}");
                }
            }
        }
    }
    got
}

#[test]
fn min_lie_matches_brute_force() {
    let mut rng = Rng::new(31337);
    let (mut cases, mut kinds) = (0, [0usize; 3]);
    for seed in 0..1500u64 {
        let mut v = random_network(seed, 6, true);
        for l in v["links"].as_array_mut().unwrap() {
            l["cost_ab"] = json!(rng.randint(1, 3));
            l["cost_ba"] = json!(rng.randint(1, 3));
            l.as_object_mut().unwrap().remove("cost");
        }
        let Ok(net) = from_value(&v) else { continue };
        if net.multi_area() {
            continue;
        }
        let names: Vec<String> = net.routers.keys().cloned().collect();
        let n = names.len();
        if n < 3 {
            continue;
        }
        let r = rng.randint(0, n as i64 - 1) as usize;
        let deg = net.links.iter().filter(|l| l.usable() && (l.a == names[r] || l.b == names[r])).count();
        if deg == 0 || deg > 3 {
            continue;
        }
        let pick = |rng: &mut Rng| loop {
            let x = rng.randint(0, n as i64 - 1) as usize;
            if x != r {
                break x;
            }
        };
        let (s, t) = (pick(&mut rng), pick(&mut rng));
        if s == t {
            continue;
        }
        let protected: Vec<(usize, usize)> =
            (0..rng.randint(0, 6)).map(|_| (pick(&mut rng), pick(&mut rng))).filter(|(a, b)| a != b && (*a, *b) != (s, t)).collect();
        let exclusive = rng.random() < 0.3;
        match check(&net, r, s, t, &protected, exclusive, &format!("seed {seed}")) {
            MinLie::Already => kinds[0] += 1,
            MinLie::Change { .. } => kinds[1] += 1,
            MinLie::Impossible { .. } => kinds[2] += 1,
        }
        cases += 1;
    }
    assert!(cases > 300 && kinds.iter().all(|&k| k > 10), "cases {cases}, kinds {kinds:?}");
}

/// A protected flow whose only shortest path uses the target's link r -> v keeps its path when that
/// link gets cheaper; one whose shortest paths also avoid the link freezes it.
#[test]
fn min_lie_protected_flow_on_the_target_link() {
    let net_of = |extra: bool| {
        let mut links = vec![
            json!({"a": "S", "b": "T", "cost_ab": 6, "cost_ba": 6, "prefix": "10.255.0.0/29"}),
            json!({"a": "S", "b": "R", "cost_ab": 1, "cost_ba": 1, "prefix": "10.255.0.8/29"}),
            json!({"a": "R", "b": "V", "cost_ab": 5, "cost_ba": 5, "prefix": "10.255.0.16/29"}),
            json!({"a": "V", "b": "T", "cost_ab": 1, "cost_ba": 1, "prefix": "10.255.0.24/29"}),
            json!({"a": "A", "b": "R", "cost_ab": 1, "cost_ba": 1, "prefix": "10.255.0.32/29"}),
            json!({"a": "V", "b": "B", "cost_ab": 1, "cost_ba": 1, "prefix": "10.255.0.40/29"}),
        ];
        if extra {
            // a second shortest path from A to B that avoids R -> V (cost 7, like A R V B)
            links.push(json!({"a": "A", "b": "B", "cost_ab": 7, "cost_ba": 7, "prefix": "10.255.0.48/29"}));
        }
        let routers: Vec<_> = ["A", "B", "R", "S", "T", "V"].iter().map(|r| json!({"id": r})).collect();
        from_value(&json!({"name": "minlie", "routers": routers, "links": links,
            "subnets": [{"id": "x", "zone": "Z1", "router": "S"}, {"id": "y", "zone": "Z2", "router": "T"}],
            "hosts": [{"id": "h", "subnet": "x"}, {"id": "g", "subnet": "y"}], "attacker": "h", "goals": ["g"]})).unwrap()
    };
    // router order is by id: A 0, B 1, R 2, S 3, T 4, V 5
    let (a, b, r, s, t) = (0, 1, 2, 3, 4);
    match check(&net_of(false), r, s, t, &[(a, b)], false, "all paths of A->B use R->V") {
        MinLie::Change { count: 1, options, .. } => {
            assert_eq!(options.len(), 1);
            assert_eq!((options[0].links[0].0.as_str(), options[0].interval), ("V", Some((1, 4))));
        }
        x => panic!("expected one change, got {x:?}"),
    }
    assert_eq!(check(&net_of(true), r, s, t, &[(a, b)], false, "A->B also avoids R->V"), MinLie::Impossible { exhaustive: true });
}

/// Two changed links are needed when a protected flow has equal shortest paths over two links of r:
/// both must move together, and neither can move alone.
#[test]
fn min_lie_needs_two_links() {
    let links = vec![
        json!({"a": "S", "b": "T", "cost_ab": 6, "cost_ba": 6, "prefix": "10.255.0.0/29"}),
        json!({"a": "S", "b": "R", "cost_ab": 1, "cost_ba": 1, "prefix": "10.255.0.8/29"}),
        json!({"a": "R", "b": "V", "cost_ab": 5, "cost_ba": 5, "prefix": "10.255.0.16/29"}),
        json!({"a": "V", "b": "T", "cost_ab": 1, "cost_ba": 1, "prefix": "10.255.0.24/29"}),
        json!({"a": "A", "b": "R", "cost_ab": 1, "cost_ba": 1, "prefix": "10.255.0.32/29"}),
        json!({"a": "V", "b": "B", "cost_ab": 1, "cost_ba": 1, "prefix": "10.255.0.40/29"}),
        json!({"a": "R", "b": "W", "cost_ab": 5, "cost_ba": 5, "prefix": "10.255.0.48/29"}),
        json!({"a": "W", "b": "B", "cost_ab": 1, "cost_ba": 1, "prefix": "10.255.0.56/29"}),
    ];
    let routers: Vec<_> = ["A", "B", "R", "S", "T", "V", "W"].iter().map(|r| json!({"id": r})).collect();
    let net = from_value(&json!({"name": "minlie2", "routers": routers, "links": links,
        "subnets": [{"id": "x", "zone": "Z1", "router": "S"}, {"id": "y", "zone": "Z2", "router": "T"}],
        "hosts": [{"id": "h", "subnet": "x"}, {"id": "g", "subnet": "y"}], "attacker": "h", "goals": ["g"]})).unwrap();
    // A 0, B 1, R 2, S 3, T 4: A->B has two shortest paths, A R V B and A R W B (cost 7 each)
    match check(&net, 2, 3, 4, &[(0, 1)], false, "two links") {
        MinLie::Change { count: 2, .. } => {}
        x => panic!("expected two changed links, got {x:?}"),
    }
}
