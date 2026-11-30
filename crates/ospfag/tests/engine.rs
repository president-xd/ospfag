//! Parts H, I, J and level C4: the joined incremental update against full rebuilds, what-ifs with
//! exact undo, staged lies (own-link and prefix) against staged batch recomputation, the retreat
//! stage against a batch recomputation, and the order of the capability ladder.

use ospfag::engine::{ladder, retreat_full_values, staged_full_prefix, staged_full_values, Action, Analyzer, Fact};
use ospfag::generate::{enterprise, Opts, Rng};
use ospfag::model::{from_value, Attr, Change, Network, INF};
use ospfag::testgen::random_network;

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

fn full(net: &Network, level: &str) -> [std::collections::BTreeMap<String, i64>; 2] {
    let b = Analyzer::new(net, level);
    [b.canon_values(0), b.canon_values(1)]
}

#[test]
fn joined_update_equals_full_recomputation() {
    for level in ["C1", "C2"] {
        for seed in 0..120 {
            let mut rng = Rng::new(seed * 31 + 5);
            let net = from_value(&random_network(seed, 6, true)).unwrap();
            let mut a = Analyzer::new(&net, level);
            for _ in 0..12 {
                // a what-if of up to three changes: exact values, then exact undo (hash checked)
                let k = rng.randint(1, 3);
                let ch: Vec<Change> = (0..k).map(|_| random_change(&mut rng, &a.net)).collect();
                let w = a.whatif_links(&ch, true, true);
                let mut n2 = a.net.clone();
                for c in &ch {
                    n2.apply(c);
                }
                assert_eq!(w.values.unwrap(), full(&n2, level), "seed {seed} {level}: what-if");
                assert!(a.routing == Analyzer::new(&a.net, level).routing, "seed {seed} {level}: routing after undo");
                // a permanent change: exact values and no stale group in the index
                let ch = random_change(&mut rng, &a.net);
                a.apply_permanent(&[ch]);
                assert_eq!([a.canon_values(0), a.canon_values(1)], full(&a.net, level), "seed {seed} {level}: permanent");
                a.groups_fresh().unwrap_or_else(|e| panic!("seed {seed} {level}: {e}"));
            }
        }
    }
}

fn lies_of(a: &Analyzer) -> Vec<(usize, String, Vec<Change>)> {
    let mut out = Vec::new();
    for &r in &a.ctrl {
        if a.value(Fact::Ctrl(r as u32), 0) != INF {
            for (name, ch) in a.lie_menu(r) {
                out.push((r, name, ch));
            }
        }
    }
    out
}

fn check_lies(net: &Network, limit: usize) -> usize {
    let mut a = Analyzer::new(net, "C2");
    let mut n = 0;
    for (r, name, ch) in lies_of(&a).into_iter().take(limit) {
        let res = a.whatif_lie(r, &name, &ch, true, true).unwrap();
        let want = staged_full_values(&a, r, &name, &ch).unwrap();
        assert_eq!(res.values.unwrap(), want, "{}: {name}", net.name);
        n += 1;
    }
    n
}

#[test]
fn staged_lie_equals_staged_full_recomputation() {
    let mut n = 0;
    for seed in 0..80 {
        n += check_lies(&from_value(&random_network(seed, 5, true)).unwrap(), usize::MAX);
    }
    assert!(n > 100, "only {n} lies checked");
}

#[test]
fn staged_lie_on_generated_network() {
    let o = Opts { seed: 4, n_access: 4, acl_mode: "planted".into(), ..Default::default() };
    let net = from_value(&enterprise(&o).unwrap()).unwrap();
    assert!(check_lies(&net, 12) > 0);
}

/// Prefix lies (C4): the incremental sigma1 equals a fresh build with the lie active (staged batch),
/// and the retreat stage sigma0' equals a batch recomputation from the sigma1 privileges.
fn check_prefix_and_retreat(net: &Network) -> (usize, usize) {
    let mut a = Analyzer::new(net, "C2");
    let sigma0 = [a.canon_values(0), a.canon_values(1)];
    let (mut n_prefix, mut n_retreat) = (0, 0);
    for &r in &a.ctrl.clone() {
        if a.value(Fact::Ctrl(r as u32), 0) == INF {
            continue;
        }
        for (name, s) in a.prefix_menu(r) {
            let subnet = a.syms.name(s).to_string();
            let sc = a.run_scenario(r, &name, Action::Prefix(s), true, true, true).unwrap();
            let s1 = sc.values.unwrap();
            assert_eq!(s1, staged_full_prefix(&a, r, &subnet, &name).unwrap(), "{}: {name}", net.name);
            let want = retreat_full_values(&a, &s1);
            match sc.values_retreat {
                Some(v) => {
                    assert_eq!(v, want, "{}: {name}, retreat", net.name);
                    n_retreat += 1;
                }
                None => assert_eq!(want, sigma0, "{}: {name}, nothing improved", net.name),
            }
            n_prefix += 1;
        }
        for (name, ch) in a.lie_menu(r) {
            let sc = a.run_scenario(r, &name, Action::Links(&ch), true, true, true).unwrap();
            let s1 = sc.values.unwrap();
            let want = retreat_full_values(&a, &s1);
            match sc.values_retreat {
                Some(v) => {
                    assert_eq!(v, want, "{}: {name}, retreat", net.name);
                    n_retreat += 1;
                }
                None => assert_eq!(want, sigma0, "{}: {name}, nothing improved", net.name),
            }
        }
    }
    (n_prefix, n_retreat)
}

#[test]
fn prefix_lie_and_retreat_equal_batch_recomputation() {
    let (mut p, mut r) = (0, 0);
    for seed in 0..120 {
        let (a, b) = check_prefix_and_retreat(&from_value(&random_network(seed, 5, true)).unwrap());
        p += a;
        r += b;
    }
    for seed in 0..3 {
        let o = Opts { seed, n_access: 4, acl_mode: "planted".into(), ..Default::default() };
        let (a, b) = check_prefix_and_retreat(&from_value(&enterprise(&o).unwrap()).unwrap());
        p += a;
        r += b;
    }
    assert!(p > 200 && r > 20, "only {p} prefix lies and {r} retreat stages checked");
}

#[test]
fn ladder_order() {
    let order = ["C0", "C1", "C2", "C3", "C4"];
    for seed in 0..80 {
        let net = from_value(&random_network(seed, 5, true)).unwrap();
        let out = ladder(&net, true);
        for (gi, g) in net.goals.iter().enumerate() {
            let mut prev: Option<&ospfag::engine::GoalRes> = None;
            for lv in order {
                let cur = out.levels[lv][gi].1.as_ref();
                if let Some(p) = prev {
                    let c = cur.unwrap_or_else(|| panic!("seed {seed}: {g} lost at {lv}"));
                    if lv == "C4" {
                        // C4 keeps the best (ub, lb) over C3 and the new scenarios
                        assert!(c.ub <= p.ub, "seed {seed}: {g} at {lv}");
                    } else {
                        assert!(c.lb <= p.lb && c.tree <= p.tree, "seed {seed}: {g} at {lv}");
                    }
                }
                if let Some(c) = cur {
                    assert!(c.lb <= c.ub && c.ub <= c.tree, "seed {seed}: {g} bracket at {lv}");
                    prev = Some(c);
                }
            }
            let first = out.first[gi].1.as_deref();
            if let Some(f) = first {
                let k = order.iter().position(|x| *x == f).unwrap();
                assert!(out.levels[f][gi].1.is_some());
                assert!(order[..k].iter().all(|lv| out.levels[*lv][gi].1.is_none()));
            } else {
                assert!(order.iter().all(|lv| out.levels[*lv][gi].1.is_none()));
            }
        }
    }
}

#[test]
fn whatif_failure_matches_full_build() {
    let o = Opts { seed: 2, n_access: 4, ..Default::default() };
    let net = from_value(&enterprise(&o).unwrap()).unwrap();
    let mut a = Analyzer::new(&net, "C1");
    let fails = a.failures();
    assert!(fails.len() >= 10);
    for (_, ch) in fails.iter().take(10) {
        let res = a.whatif_links(ch, false, true);
        let mut n2 = net.clone();
        for c in ch {
            n2.apply(c);
        }
        let want = Analyzer::new(&n2, "C1").goal_results();
        for ((g, v), (_, w)) in res.goals.iter().zip(&want) {
            assert_eq!(v.is_none(), w.is_none(), "{g}");
            if let (Some(v), Some(w)) = (v, w) {
                assert_eq!((v.lb, v.tree), (w.lb, w.tree), "{g}");
            }
        }
    }
}

/// Visibility of a lie: the engine's outage count equals the difference between two independent
/// predictions (normal routing, and routing during the lie) over every subnet pair and service.
#[test]
fn outage_matches_predictions() {
    use ospfag::predict::predict;
    let ok_set = |p: &serde_json::Value| -> std::collections::BTreeSet<(String, String, String)> {
        p["reach"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["ok"] == true && e["service"] != "mgmt")
            .map(|e| (e["src"].as_str().unwrap().into(), e["dst"].as_str().unwrap().into(), e["service"].as_str().unwrap().into()))
            .collect()
    };
    let mut checked = 0;
    for seed in 0..60 {
        let net = from_value(&random_network(seed, 5, true)).unwrap();
        let mut a = Analyzer::new(&net, "C2");
        let base = ok_set(&predict(&net, &[]).unwrap());
        for r in 0..a.routers.len() {
            for (name, ch) in a.lie_menu(r) {
                let mut n2 = net.clone();
                for c in &ch {
                    n2.apply(c);
                }
                let during = ok_set(&predict(&n2, &[]).unwrap());
                let want = base.iter().filter(|x| !during.contains(x)).count();
                assert_eq!(a.outage(Action::Links(&ch)), (want, base.len()), "seed {seed}: {name}");
                checked += 1;
            }
            for (name, s) in a.prefix_menu(r) {
                let spec = format!("prefix {} {}", a.routers[r], a.syms.name(s));
                let during = ok_set(&predict(&net, &[spec]).unwrap());
                let want = base.iter().filter(|x| !during.contains(x)).count();
                assert_eq!(a.outage(Action::Prefix(s)), (want, base.len()), "seed {seed}: {name}");
                checked += 1;
            }
        }
        // the analyzer is unchanged afterwards
        assert!(a.routing == Analyzer::new(&net, "C2").routing);
    }
    assert!(checked > 500, "only {checked} lies checked");
}

/// The batch fallback (Proposition 4.11 of docs/proofs/theory.md): with any threshold, what-ifs,
/// permanent link changes, configuration changes and lies give exactly the values of a fresh build,
/// and undo restores the state exactly (hash checked), whether or not a change took the fallback.
#[test]
fn batch_fallback_equals_full_recomputation() {
    let mut took = 0u64;
    for theta in [0.0, 0.05, 0.3, 2.0] {
        for level in ["C1", "C2"] {
            for seed in 0..40 {
                let mut rng = Rng::new(seed * 97 + 13);
                let net = from_value(&random_network(seed, 6, true)).unwrap();
                let mut a = Analyzer::new(&net, level);
                a.set_fallback(Some(theta));
                for step in 0..10 {
                    let k = rng.randint(1, 4);
                    let ch: Vec<Change> = (0..k).map(|_| random_change(&mut rng, &a.net)).collect();
                    let w = a.whatif_links(&ch, true, true);
                    let mut n2 = a.net.clone();
                    for c in &ch {
                        n2.apply(c);
                    }
                    assert_eq!(w.values.unwrap(), full(&n2, level), "theta {theta} seed {seed} {level}: what-if");
                    let ch: Vec<Change> = (0..rng.randint(1, 3)).map(|_| random_change(&mut rng, &a.net)).collect();
                    let s = a.apply_permanent(&ch);
                    took += s.fallback as u64;
                    assert_eq!([a.canon_values(0), a.canon_values(1)], full(&a.net, level), "theta {theta} seed {seed} {level}: permanent");
                    a.groups_fresh().unwrap_or_else(|e| panic!("theta {theta} seed {seed} {level}: {e}"));
                    if step % 3 == 0 {
                        let c = ospfag::testgen::random_config(&mut rng, &a.net);
                        if a.apply_config(&c).is_ok() {
                            assert_eq!([a.canon_values(0), a.canon_values(1)], full(&a.net, level), "theta {theta} seed {seed}: config");
                        }
                    }
                }
                // lies still work on an analyzer that was rebuilt by the fallback
                if level == "C2" {
                    for (r, name, ch) in lies_of(&a).into_iter().take(3) {
                        let want = staged_full_values(&a, r, &name, &ch).unwrap();
                        let sc = a.run_scenario(r, &name, Action::Links(&ch), false, true, true).unwrap();
                        assert_eq!(sc.values.unwrap(), want, "theta {theta} seed {seed}: lie {name}");
                    }
                }
            }
        }
    }
    assert!(took > 100, "the fallback was taken only {took} times");
}

/// F2 (C1 plus two accidental link failures): the best result over every pair of failures equals,
/// goal by goal, the best over fresh C1 builds of the doubly failed networks.
#[test]
fn f2_equals_fresh_builds_of_every_failure_pair() {
    let mut pairs = 0;
    for seed in 0..100 {
        let net = from_value(&random_network(seed, 6, true)).unwrap();
        let out = ladder(&net, false);
        let fails = Analyzer::new(&net, "C1").failures();
        let mut best: Vec<Option<(i64, i64)>> = vec![None; net.goals.len()];
        for i in 0..fails.len() {
            for j in i + 1..fails.len() {
                let mut n2 = net.clone();
                for c in fails[i].1.iter().chain(fails[j].1.iter()) {
                    n2.apply(c);
                }
                for (gi, (_, r)) in Analyzer::new(&n2, "C1").goal_results().into_iter().enumerate() {
                    if let Some(r) = r {
                        if best[gi].is_none_or(|b| (r.ub, r.lb) < b) {
                            best[gi] = Some((r.ub, r.lb));
                        }
                    }
                }
                pairs += 1;
            }
        }
        if fails.len() <= ospfag::engine::F2_MAX_LINKS {
            let got: Vec<Option<(i64, i64)>> = out.levels["F2"].iter().map(|(_, r)| r.as_ref().map(|r| (r.ub, r.lb))).collect();
            assert_eq!(got, best, "seed {seed}");
            assert_eq!(out.failure_pairs, fails.len() * (fails.len() - 1) / 2);
        }
    }
    assert!(pairs > 500, "only {pairs} pairs");
}

/// Top plans: the first plan costs the goal's plain sum (TREE), plans come in order of plain sum with
/// different attack steps, and every plan's pay-once cost lies between LB and its plain sum.
#[test]
fn top_plans_are_ordered_and_bracketed() {
    let mut plans = 0;
    for seed in 0..60 {
        let net = from_value(&random_network(seed, 6, true)).unwrap();
        let a = Analyzer::new(&net, "C2");
        for (g, r) in a.goal_results() {
            let ps = a.top_plans(&g, 5);
            match r {
                None => assert!(ps.is_empty()),
                Some(r) => {
                    assert_eq!(ps[0].tree, r.tree, "seed {seed} {g}: first plan");
                    for w in ps.windows(2) {
                        assert!(w[0].tree <= w[1].tree, "seed {seed} {g}: order");
                    }
                    let mut seen = std::collections::HashSet::new();
                    for p in &ps {
                        assert!(r.lb <= p.pay_once && p.pay_once <= p.tree, "seed {seed} {g}: bracket");
                        let mut s: Vec<&str> = p.steps.iter().map(|x| x.0.as_str()).collect();
                        s.sort();
                        assert!(seen.insert(s.join("|")), "seed {seed} {g}: repeated steps");
                    }
                    plans += ps.len();
                }
            }
        }
    }
    assert!(plans > 100, "only {plans} plans");
}
