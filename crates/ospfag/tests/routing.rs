//! Part B: SPF distances and equal-cost next-hop sets against Floyd-Warshall, and the incremental
//! SPF update against a full recomputation after every change.

use ospfag::generate::Rng;
use ospfag::model::{from_value, Attr, Network, INF};
use ospfag::routing::{compute, diff, undo, update, update_in_place, Routing};
use ospfag::testgen::random_network;
use serde_json::json;
use std::collections::HashMap;

fn index(net: &Network) -> HashMap<String, usize> {
    net.routers.keys().enumerate().map(|(i, r)| (r.clone(), i)).collect()
}

fn spf(net: &Network) -> (Routing, Vec<String>) {
    let ix = index(net);
    let names: Vec<String> = net.routers.keys().cloned().collect();
    (compute(net, &|s: &str| ix[s]), names)
}

fn floyd(net: &Network, names: &[String]) -> Vec<Vec<i64>> {
    let n = names.len();
    let ix = index(net);
    let mut d = vec![vec![INF; n]; n];
    for (i, row) in d.iter_mut().enumerate() {
        row[i] = 0;
    }
    for l in net.links.iter().filter(|l| l.usable()) {
        let (a, b) = (ix[&l.a], ix[&l.b]);
        d[a][b] = d[a][b].min(l.cost_ab);
        d[b][a] = d[b][a].min(l.cost_ba);
    }
    for k in 0..n {
        for i in 0..n {
            for j in 0..n {
                if d[i][k] != INF && d[k][j] != INF && d[i][k] + d[k][j] < d[i][j] {
                    d[i][j] = d[i][k] + d[k][j];
                }
            }
        }
    }
    d
}

fn check_against_floyd(net: &Network) {
    let (r, names) = spf(net);
    let fw = floyd(net, &names);
    let ix = index(net);
    for u in 0..names.len() {
        for t in 0..names.len() {
            assert_eq!(r.d(u, t), fw[u][t], "{}: dist {} -> {}", net.name, names[u], names[t]);
            if u != t && fw[u][t] != INF {
                let mut want: Vec<u32> = net
                    .links
                    .iter()
                    .filter(|l| l.usable() && (l.a == names[u] || l.b == names[u]))
                    .filter_map(|l| {
                        let v = ix[l.other(&names[u])];
                        (fw[v][t] != INF && l.cost_from(&names[u]) + fw[v][t] == fw[u][t]).then_some(v as u32)
                    })
                    .collect();
                want.sort();
                assert_eq!(r.nh(u, t), &want[..], "{}: next hops {} -> {}", net.name, names[u], names[t]);
            } else if u != t {
                assert!(r.nh(u, t).is_empty());
            }
        }
    }
}

#[test]
fn spf_matches_floyd_warshall() {
    for seed in 0..1000 {
        let mut net = from_value(&random_network(seed, 8, true)).unwrap();
        let mut rng = Rng::new(seed);
        for l in net.links.iter_mut() {
            // also exercise failures and one-sided withdrawals
            if rng.random() < 0.15 {
                l.up = false;
            }
            if rng.random() < 0.1 {
                l.withdrawn = vec![l.a.clone()];
            }
        }
        check_against_floyd(&net);
    }
}

fn random_change(rng: &mut Rng, net: &Network) -> (usize, Attr) {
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

#[test]
fn incremental_spf_equals_full_after_every_change() {
    let mut checked = 0;
    for seed in 0..400 {
        let mut net = from_value(&random_network(seed, 9, seed % 2 == 0)).unwrap();
        let ix = index(&net);
        let idx = |s: &str| ix[s];
        let mut r = compute(&net, &idx);
        let mut rng = Rng::new(seed + 99);
        for _ in 0..25 {
            let k = rng.randint(1, 3);
            for _ in 0..k {
                let ch = random_change(&mut rng, &net);
                net.apply(&ch);
            }
            let inc = update(&r, &net, &idx);
            let full = compute(&net, &idx);
            assert_eq!(inc, full, "seed {seed}");
            // in place: the reported keys are exactly the full diff, and undo restores the old state
            let mut inplace = r.clone();
            let delta = update_in_place(&mut inplace, &net, &idx);
            assert_eq!(inplace, full, "seed {seed}: in place");
            assert_eq!(delta.keys, diff(&r, &full), "seed {seed}: keys");
            undo(&mut inplace, delta);
            assert_eq!(inplace, r, "seed {seed}: undo");
            r = inc;
            checked += 1;
        }
    }
    assert_eq!(checked, 400 * 25);
}

#[test]
fn equal_cost_paths_give_two_next_hops() {
    let d = json!({"routers": [{"id": "A"}, {"id": "B"}, {"id": "C"}, {"id": "D"}], "links": [
        {"a": "A", "b": "B", "cost": 1}, {"a": "A", "b": "C", "cost": 1},
        {"a": "B", "b": "D", "cost": 1}, {"a": "C", "b": "D", "cost": 1}],
        "subnets": [{"id": "s", "zone": "Z", "router": "A"}], "hosts": [{"id": "h", "subnet": "s"}],
        "attacker": "h", "goals": []});
    let (r, _) = spf(&from_value(&d).unwrap());
    assert_eq!(r.nh(0, 3), &[1, 2]);
}

#[test]
fn one_sided_link_is_not_used() {
    let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../inputs/worked_example_ii.json");
    let mut net = ospfag::model::load(p.to_str().unwrap()).unwrap();
    let i = net.link_between("R2", "R3").unwrap();
    net.links[i].withdrawn = vec!["R2".into()]; // only R2 stops advertising
    let (r, _) = spf(&net);
    let (r1, r2, r3) = (0, 1, 2);
    assert!(!r.adj[r2].iter().any(|x| x.0 == r3) && !r.adj[r3].iter().any(|x| x.0 == r2));
    assert_eq!(r.nh(r2, r3), &[r1 as u32]);
}

/// Larger batches of changes (both directions of a link, cost decreases next to removals): the
/// dynamic shortest-path update of every affected source equals a fresh computation.
#[test]
fn incremental_spf_batches_of_changes() {
    let mut checked = 0;
    for seed in 0..2000 {
        let mut net = from_value(&random_network(seed + 5000, 9, true)).unwrap();
        let ix = index(&net);
        let idx = |s: &str| ix[s];
        let mut r = compute(&net, &idx);
        let mut rng = Rng::new(seed * 3 + 7);
        for _ in 0..30 {
            let k = rng.randint(1, 6);
            for _ in 0..k {
                let ch = random_change(&mut rng, &net);
                net.apply(&ch);
            }
            update_in_place(&mut r, &net, &idx);
            assert!(r == compute(&net, &idx), "seed {seed}");
            checked += 1;
        }
    }
    assert_eq!(checked, 2000 * 30);
}
