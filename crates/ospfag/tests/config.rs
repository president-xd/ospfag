//! Configuration changes in place (vulnerabilities, deny rules, management sources, router
//! weaknesses): every what-if and every permanent change equals a fresh build of the changed
//! network, undo restores the exact start state, routing changes and lies stay exact afterwards.

use ospfag::engine::{staged_full_values, Analyzer, Fact};
use ospfag::generate::{enterprise, Opts, Rng};
use ospfag::model::{from_value, Acl, ConfigChange, Network, INF};
use ospfag::testgen::{random_change, random_config, random_network};
use std::collections::BTreeMap;

fn full(net: &Network, level: &str) -> [BTreeMap<String, i64>; 2] {
    let b = Analyzer::new(net, level);
    [b.canon_values(0), b.canon_values(1)]
}

#[test]
fn config_changes_equal_full_recomputation() {
    let (mut whatifs, mut permanent) = (0, 0);
    for level in ["C0", "C1", "C2"] {
        for seed in 0..80 {
            let mut rng = Rng::new(seed * 17 + 3);
            let net = from_value(&random_network(seed, 6, true)).unwrap();
            let mut a = Analyzer::new(&net, level);
            for step in 0..10 {
                let c = random_config(&mut rng, &a.net);
                let w = a.whatif_config(&c, true, true).unwrap();
                let mut n2 = a.net.clone();
                n2.apply_config(&c).unwrap();
                assert_eq!(w.values.unwrap(), full(&n2, level), "seed {seed} {level}: what-if {c:?}");
                whatifs += 1;
                let c = random_config(&mut rng, &a.net);
                a.apply_config(&c).unwrap();
                assert_eq!([a.canon_values(0), a.canon_values(1)], full(&a.net, level), "seed {seed} {level}: permanent {c:?}");
                a.groups_fresh().unwrap_or_else(|e| panic!("seed {seed} {level}: {e}"));
                permanent += 1;
                if step % 3 == 2 {
                    let ch = random_change(&mut rng, &a.net);
                    a.apply_permanent(&[ch]);
                    assert_eq!([a.canon_values(0), a.canon_values(1)], full(&a.net, level), "seed {seed} {level}: routing after config");
                    a.groups_fresh().unwrap_or_else(|e| panic!("seed {seed} {level}: {e}"));
                }
            }
        }
    }
    assert!(whatifs >= 2400 && permanent >= 2400);
}

#[test]
fn bad_config_change_leaves_state_unchanged() {
    let net = from_value(&random_network(3, 6, true)).unwrap();
    let mut a = Analyzer::new(&net, "C2");
    let h = a.state_hash();
    let bad = ConfigChange::Acl { add: false, acl: Acl { router: a.routers[0].clone(), src_zone: "nowhere".into(), dst_zone: "x".into(),
                                                         service: "*".into() } };
    assert!(a.apply_config(&bad).is_err());
    assert!(a.whatif_config(&ConfigChange::Vuln { host: "no-such-host".into(), service: "http".into(), vuln: None }, false, true).is_err());
    assert_eq!(a.state_hash(), h);
}

#[test]
fn lies_after_config_changes() {
    let mut lies = 0;
    for seed in 0..6 {
        let o = Opts { seed, n_access: 4, acl_mode: "planted".into(), vuln_frac: 0.15, n_sessions: 6, weak_frac: 0.4, ..Default::default() };
        let net = from_value(&enterprise(&o).unwrap()).unwrap();
        let mut a = Analyzer::new(&net, "C2");
        let mut rng = Rng::new(seed + 100);
        for _ in 0..8 {
            let c = random_config(&mut rng, &a.net);
            a.apply_config(&c).unwrap();
        }
        let mut b = Analyzer::new(&a.net, "C2");
        assert_eq!([a.canon_values(0), a.canon_values(1)], [b.canon_values(0), b.canon_values(1)], "seed {seed}");
        let menu: Vec<(usize, String, Vec<ospfag::model::Change>)> = a
            .ctrl
            .clone()
            .into_iter()
            .filter(|&r| a.value(Fact::Ctrl(r as u32), 0) != INF)
            .flat_map(|r| a.lie_menu(r).into_iter().map(move |(n, c)| (r, n, c)))
            .take(10)
            .collect();
        for (r, name, ch) in menu {
            let wa = a.whatif_lie(r, &name, &ch, true, true);
            let wb = b.whatif_lie(r, &name, &ch, true, false);
            match (wa, wb) {
                (None, None) => {}
                (Some(x), Some(y)) => {
                    assert_eq!(x.values, y.values, "seed {seed} {name}");
                    assert_eq!(x.values, staged_full_values(&a, r, &name, &ch), "seed {seed} {name}: staged batch");
                    let k = |g: &[(String, Option<ospfag::engine::GoalRes>)]| -> Vec<(String, Option<(i64, i64, i64)>)> {
                        g.iter().map(|(n, r)| (n.clone(), r.as_ref().map(|r| (r.lb, r.ub, r.tree)))).collect()
                    };
                    assert_eq!(k(&x.goals), k(&y.goals), "seed {seed} {name}");
                    lies += 1;
                }
                _ => panic!("seed {seed} {name}: one analyzer has the lie, the other not"),
            }
        }
    }
    assert!(lies > 0);
}

fn attacker(a: &Analyzer) -> [BTreeMap<String, i64>; 2] {
    [ospfag::engine::attacker_values(&a.canon_values(0)), ospfag::engine::attacker_values(&a.canon_values(1))]
}

fn goals(a: &Analyzer) -> Vec<(String, Option<(i64, i64, i64)>)> {
    a.goal_results().into_iter().map(|(n, r)| (n, r.map(|r| (r.lb, r.ub, r.tree)))).collect()
}

fn random_takeover(rng: &mut Rng, net: &Network) -> ConfigChange {
    let r = rng.choice(&net.routers.keys().cloned().collect::<Vec<_>>()).clone();
    if rng.random() < 0.5 {
        let p = (rng.randint(5, 95) as f64) / 100.0;
        ConfigChange::Takeover { router: r.clone(), weakness: Some(ospfag::model::Vuln { id: format!("added-{r}"), p }) }
    } else {
        ConfigChange::Takeover { router: r, weakness: None }
    }
}

/// A build with every router prepared gives the same attacker values and goal results as a normal
/// build, and a router weakness added or removed in place equals a normal build of the changed
/// network (what-if with exact undo, and permanent changes mixed with other changes).
#[test]
fn weakness_added_or_removed_in_place() {
    let mut n = 0;
    for level in ["C0", "C1", "C2"] {
        for seed in 0..60 {
            let mut rng = Rng::new(seed * 13 + 1);
            let net = from_value(&random_network(seed, 6, true)).unwrap();
            let mut a = Analyzer::new_all(&net, level);
            let b = Analyzer::new(&net, level);
            assert_eq!(attacker(&a), attacker(&b), "seed {seed} {level}: prepared build");
            assert_eq!(goals(&a), goals(&b), "seed {seed} {level}: prepared build goals");
            for step in 0..10 {
                let c = random_takeover(&mut rng, &a.net);
                let w = a.whatif_config(&c, true, true).unwrap();
                let mut n2 = a.net.clone();
                n2.apply_config(&c).unwrap();
                let fresh = Analyzer::new(&n2, level);
                let v = w.values.unwrap();
                assert_eq!([ospfag::engine::attacker_values(&v[0]), ospfag::engine::attacker_values(&v[1])], attacker(&fresh),
                           "seed {seed} {level}: what-if {c:?}");
                let c = if step % 2 == 0 { random_takeover(&mut rng, &a.net) } else { random_config(&mut rng, &a.net) };
                a.apply_config(&c).unwrap();
                let fresh = Analyzer::new(&a.net, level);
                assert_eq!(attacker(&a), attacker(&fresh), "seed {seed} {level}: permanent {c:?}");
                assert_eq!(goals(&a), goals(&fresh), "seed {seed} {level}: goals after {c:?}");
                a.groups_fresh().unwrap_or_else(|e| panic!("seed {seed} {level}: {e}"));
                if step % 3 == 2 {
                    let ch = random_change(&mut rng, &a.net);
                    a.apply_permanent(&[ch]);
                    assert_eq!(attacker(&a), attacker(&Analyzer::new(&a.net, level)), "seed {seed} {level}: routing after");
                }
                n += 1;
            }
        }
    }
    assert!(n >= 1800);
}

#[test]
fn weakness_change_needs_a_prepared_build() {
    let net = from_value(&random_network(5, 6, true)).unwrap();
    let mut a = Analyzer::new(&net, "C2");
    let h = a.state_hash();
    let c = ConfigChange::Takeover { router: a.routers[0].clone(), weakness: None };
    assert!(a.apply_config(&c).unwrap_err().contains("every router prepared"));
    assert_eq!(a.state_hash(), h);
}
