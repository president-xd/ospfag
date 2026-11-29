//! Several OSPF areas: the route computation against an independent reference written the way
//! RFC 2328 states it (link-state databases per area, summary-LSAs originated by area border
//! routers, then the routing-table rules of sections 16.1 and 16.2, with Floyd-Warshall instead of
//! Dijkstra); the incremental update against a full computation after every change; the joined
//! engine update, staged lies, prefix lies and retreat against full rebuilds; and a few hand-made
//! cases (intra-area routes win over cheaper inter-area ones; equal costs over two border routers).

use ospfag::engine::{retreat_full_values, staged_full_prefix, staged_full_values, Action, Analyzer, Fact};
use ospfag::generate::{enterprise, Opts, Rng};
use ospfag::model::{from_value, Attr, Change, Network, INF};
use ospfag::routing::{compute, undo, update_in_place, Routing};
use ospfag::testgen::{random_network, with_areas};
use serde_json::json;
use std::collections::{BTreeSet, HashMap};

fn index(net: &Network) -> HashMap<String, usize> {
    net.routers.keys().enumerate().map(|(i, r)| (r.clone(), i)).collect()
}

fn spf(net: &Network) -> Routing {
    let ix = index(net);
    compute(net, &|s: &str| ix[s])
}

/// Reference routing tables: for every router u and target (router d, area x), the cost and the
/// sorted next hops, following RFC 2328 step by step.
fn reference(net: &Network) -> HashMap<(usize, usize, u32), (i64, Vec<usize>)> {
    let names: Vec<String> = net.routers.keys().cloned().collect();
    let ix = index(net);
    let n = names.len();
    let ra: Vec<Vec<u32>> = names.iter().map(|r| net.router_areas(r)).collect();
    let all: BTreeSet<u32> = ra.iter().flatten().copied().collect();
    // per area: usable directed links and all-pairs shortest paths (Floyd-Warshall)
    let mut cost: HashMap<u32, Vec<Vec<i64>>> = HashMap::new();
    let mut fw: HashMap<u32, Vec<Vec<i64>>> = HashMap::new();
    for &a in &all {
        let mut c = vec![vec![INF; n]; n];
        for l in &net.links {
            if l.usable() && l.area == a {
                let (x, y) = (ix[&l.a], ix[&l.b]);
                c[x][y] = l.cost_ab;
                c[y][x] = l.cost_ba;
            }
        }
        let mut d = c.clone();
        for (u, row) in d.iter_mut().enumerate() {
            if ra[u].contains(&a) {
                row[u] = 0;
            }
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
        cost.insert(a, c);
        fw.insert(a, d);
    }
    let abr: Vec<bool> = ra.iter().map(|x| x.len() > 1).collect();
    let targets: Vec<(usize, u32)> = (0..n).flat_map(|u| ra[u].iter().map(move |&a| (u, a))).collect();
    let intra = |u: usize, d: usize, x: u32| -> i64 { if ra[u].contains(&x) { fw[&x][u][d] } else { INF } };
    // summary-LSAs: (originating ABR, area it is flooded into, target) -> advertised cost
    let mut lsa: HashMap<(usize, u32, usize), i64> = HashMap::new();
    for b in (0..n).filter(|&b| abr[b]) {
        for (t, &(d, x)) in targets.iter().enumerate() {
            let c = intra(b, d, x);
            if c != INF {
                for &a in ra[b].iter().filter(|&&a| a != x) {
                    lsa.insert((b, a, t), c);
                }
            }
        }
    }
    // routing tables: intra-area first; ABRs then read backbone summaries; then ABRs advertise
    // their inter-area routes into their non-backbone areas; then the other routers read theirs
    let mut table: HashMap<(usize, usize), (i64, Vec<(u32, usize)>)> = HashMap::new(); // (u, t) -> cost, [(area, via)]
    let pick = |lsas: Vec<(u32, usize, i64)>, u: usize| -> (i64, Vec<(u32, usize)>) {
        let mut best = INF;
        let mut via = Vec::new();
        for (a, b, c) in lsas {
            if b == u || fw[&a][u][b] == INF {
                continue;
            }
            let total = fw[&a][u][b] + c;
            if total < best {
                best = total;
                via.clear();
            }
            if total == best {
                via.push((a, b));
            }
        }
        (best, via)
    };
    for (t, &(d, x)) in targets.iter().enumerate() {
        for u in (0..n).filter(|&u| abr[u]) {
            if u == d || intra(u, d, x) != INF {
                continue;
            }
            let ls = lsa.iter().filter(|(k, _)| k.1 == 0 && k.2 == t).map(|(k, &c)| (0u32, k.0, c)).collect();
            table.insert((u, t), pick(ls, u));
        }
    }
    for (t, _) in targets.iter().enumerate() {
        for b in (0..n).filter(|&b| abr[b]) {
            if let Some(&(c, _)) = table.get(&(b, t)) {
                if c != INF {
                    for &a in ra[b].iter().filter(|&&a| a != 0) {
                        lsa.insert((b, a, t), c);
                    }
                }
            }
        }
    }
    for (t, &(d, x)) in targets.iter().enumerate() {
        for u in (0..n).filter(|&u| !abr[u]) {
            if u == d || intra(u, d, x) != INF {
                continue;
            }
            let a = ra[u][0];
            let ls = lsa.iter().filter(|(k, _)| k.1 == a && k.2 == t).map(|(k, &c)| (a, k.0, c)).collect();
            table.insert((u, t), pick(ls, u));
        }
    }
    let hops = |a: u32, u: usize, b: usize, out: &mut BTreeSet<usize>| {
        for v in 0..n {
            let c = cost[&a][u][v];
            if c != INF && fw[&a][v][b] != INF && c + fw[&a][v][b] == fw[&a][u][b] {
                out.insert(v);
            }
        }
    };
    let mut out = HashMap::new();
    for (t, &(d, x)) in targets.iter().enumerate() {
        for u in 0..n {
            let mut nh = BTreeSet::new();
            let c = if u == d {
                0
            } else if intra(u, d, x) != INF {
                hops(x, u, d, &mut nh);
                intra(u, d, x)
            } else {
                let (c, via) = table[&(u, t)].clone();
                for (a, b) in via {
                    hops(a, u, b, &mut nh);
                }
                c
            };
            out.insert((u, d, x), (c, nh.into_iter().collect()));
        }
    }
    out
}

fn check_against_reference(net: &Network) {
    let r = spf(net);
    let want = reference(net);
    assert_eq!(r.nt, want.len() / r.n, "{}: targets", net.name);
    for u in 0..r.n {
        for t in 0..r.nt {
            let (d, x) = r.tgt[t];
            let (c, nh) = &want[&(u, d, x)];
            assert_eq!(r.d(u, t), *c, "{}: cost {u} -> ({d}, area {x})", net.name);
            let got: Vec<usize> = r.nh(u, t).iter().map(|&v| v as usize).collect();
            assert_eq!(&got, nh, "{}: next hops {u} -> ({d}, area {x})", net.name);
        }
    }
}

fn area_net(seed: u64, max_routers: usize) -> Network {
    from_value(&with_areas(&random_network(seed, max_routers, true), seed)).unwrap()
}

fn random_change(rng: &mut Rng, net: &Network) -> Change {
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
fn area_routing_matches_reference() {
    let mut multi = 0;
    for seed in 0..400 {
        let net = area_net(seed, 9);
        multi += net.multi_area() as usize;
        check_against_reference(&net);
    }
    for seed in 0..6 {
        let o = Opts { seed, n_access: 8, acl_mode: "planted".into(), areas: true, ..Default::default() };
        check_against_reference(&from_value(&enterprise(&o).unwrap()).unwrap());
    }
    assert!(multi > 300, "only {multi} networks with several areas");
}

#[test]
fn single_area_reference_is_plain_spf() {
    // the reference, run on single-area networks, agrees with the single-area code path too
    for seed in 0..100 {
        check_against_reference(&from_value(&random_network(seed, 8, true)).unwrap());
    }
}

#[test]
fn incremental_area_update_equals_full_after_every_change() {
    for seed in 0..150 {
        let mut net = area_net(seed, 9);
        let ix = index(&net);
        let mut rng = Rng::new(seed + 99);
        let mut r = spf(&net);
        for step in 0..25 {
            let before = r.clone();
            let ch = random_change(&mut rng, &net);
            let old = net.apply(&ch);
            let d = update_in_place(&mut r, &net, &|s: &str| ix[s]);
            assert!(r == spf(&net), "{} seed {seed} step {step}: update differs from full", net.name);
            if rng.random() < 0.3 {
                undo(&mut r, d);
                net.apply(&(ch.0, old));
                assert!(r == before, "seed {seed} step {step}: undo");
            }
        }
    }
}

fn full(net: &Network, level: &str) -> [std::collections::BTreeMap<String, i64>; 2] {
    let b = Analyzer::new(net, level);
    [b.canon_values(0), b.canon_values(1)]
}

#[test]
fn joined_update_with_areas_equals_full_recomputation() {
    for level in ["C1", "C2"] {
        for seed in 0..80 {
            let mut rng = Rng::new(seed * 31 + 5);
            let mut a = Analyzer::new(&area_net(seed, 7), level);
            for _ in 0..8 {
                let k = rng.randint(1, 3);
                let ch: Vec<Change> = (0..k).map(|_| random_change(&mut rng, &a.net)).collect();
                let w = a.whatif_links(&ch, true, true);
                let mut n2 = a.net.clone();
                for c in &ch {
                    n2.apply(c);
                }
                assert_eq!(w.values.unwrap(), full(&n2, level), "seed {seed} {level}: what-if");
                let ch = random_change(&mut rng, &a.net);
                a.apply_permanent(&[ch]);
                assert_eq!([a.canon_values(0), a.canon_values(1)], full(&a.net, level), "seed {seed} {level}: permanent");
                a.groups_fresh().unwrap_or_else(|e| panic!("seed {seed} {level}: {e}"));
            }
        }
    }
}

#[test]
fn lies_with_areas_equal_batch_recomputation() {
    let (mut n_lie, mut n_prefix) = (0, 0);
    let mut nets: Vec<Network> = (0..60).map(|s| area_net(s, 6)).collect();
    for seed in 0..3 {
        let o = Opts { seed, n_access: 4, acl_mode: "planted".into(), areas: true, ..Default::default() };
        nets.push(from_value(&enterprise(&o).unwrap()).unwrap());
    }
    for net in &nets {
        let mut a = Analyzer::new(net, "C2");
        let sigma0 = [a.canon_values(0), a.canon_values(1)];
        for &r in &a.ctrl.clone() {
            if a.value(Fact::Ctrl(r as u32), 0) == INF {
                continue;
            }
            for (name, ch) in a.lie_menu(r).into_iter().take(6) {
                let sc = a.run_scenario(r, &name, Action::Links(&ch), true, true, true).unwrap();
                let s1 = sc.values.unwrap();
                assert_eq!(s1, staged_full_values(&a, r, &name, &ch).unwrap(), "{}: {name}", net.name);
                match sc.values_retreat {
                    Some(v) => assert_eq!(v, retreat_full_values(&a, &s1), "{}: {name}, retreat", net.name),
                    None => assert_eq!(retreat_full_values(&a, &s1), sigma0, "{}: {name}", net.name),
                }
                n_lie += 1;
            }
            for (name, s) in a.prefix_menu(r).into_iter().take(6) {
                let subnet = a.syms.name(s).to_string();
                let sc = a.run_scenario(r, &name, Action::Prefix(s), true, true, true).unwrap();
                let s1 = sc.values.unwrap();
                assert_eq!(s1, staged_full_prefix(&a, r, &subnet, &name).unwrap(), "{}: {name}", net.name);
                n_prefix += 1;
            }
        }
    }
    assert!(n_lie > 50 && n_prefix > 50, "only {n_lie} lies and {n_prefix} prefix lies checked");
}

fn net_of(v: serde_json::Value) -> Network {
    from_value(&v).unwrap()
}

#[test]
fn router_in_two_areas_needs_the_backbone() {
    let v = json!({
        "routers": [{"id": "A"}, {"id": "B"}, {"id": "X"}],
        "links": [{"a": "A", "b": "X", "cost": 1, "area": 1}, {"a": "B", "b": "X", "cost": 1, "area": 2}],
        "subnets": [{"id": "s", "zone": "Z", "router": "A"}],
        "hosts": [{"id": "h", "subnet": "s"}], "attacker": "h", "goals": []
    });
    let e = from_value(&v).unwrap_err();
    assert!(e.contains("virtual link"), "{e}");
}

#[test]
fn intra_area_preferred_and_ecmp_over_two_border_routers() {
    // area 1: A - B1 (1), A - B2 (1), A - Y (50), Y in area 1 with a subnet.
    // backbone: B1 - C (1), B2 - C (1), C - Y0 ... Y's subnet is in area 1: A uses the intra path (50)
    // although A - B1 - C - B2 ... would be cheaper; C (backbone) has two summaries of cost 51 and 51
    // (through B1 and through B2), so equal-cost next hops B1 and B2.
    let net = net_of(json!({
        "routers": [{"id": "A"}, {"id": "B1"}, {"id": "B2"}, {"id": "C"}, {"id": "Y"}],
        "links": [
            {"a": "A", "b": "B1", "cost": 1, "area": 1},
            {"a": "A", "b": "B2", "cost": 1, "area": 1},
            {"a": "A", "b": "Y", "cost": 50, "area": 1},
            {"a": "B1", "b": "C", "cost": 1, "area": 0},
            {"a": "B2", "b": "C", "cost": 1, "area": 0},
            {"a": "B1", "b": "Y", "cost": 60, "area": 1}
        ],
        "subnets": [{"id": "sy", "zone": "Z", "router": "Y"}, {"id": "sc", "zone": "Z", "router": "C"}],
        "hosts": [{"id": "h", "subnet": "sc"}], "attacker": "h", "goals": []
    }));
    check_against_reference(&net);
    let r = spf(&net);
    let ix = index(&net);
    let (a, b1, b2, c, y) = (ix["A"], ix["B1"], ix["B2"], ix["C"], ix["Y"]);
    let ty = r.target(y, 1).unwrap();
    assert_eq!((r.d(a, ty), r.nh(a, ty).to_vec()), (50, vec![y as u32]), "A uses the intra-area link");
    // B1: intra-area 51 via A (1 + 50) beats its direct 60 link; B2: intra-area 51 via A
    assert_eq!((r.d(b1, ty), r.nh(b1, ty).to_vec()), (51, vec![a as u32]));
    assert_eq!((r.d(b2, ty), r.nh(b2, ty).to_vec()), (51, vec![a as u32]));
    // C: summaries from B1 (1 + 51) and B2 (1 + 51): equal-cost over both border routers
    assert_eq!((r.d(c, ty), r.nh(c, ty).to_vec()), (52, vec![b1 as u32, b2 as u32]));
    // A to C's subnet (backbone): summaries from B1 and B2, each 1 + 1
    let tc = r.target(c, 0).unwrap();
    assert_eq!((r.d(a, tc), r.nh(a, tc).to_vec()), (2, vec![b1 as u32, b2 as u32]));
}
