//! Part F (batch costs, bracket) and Part G (incremental solver, stage floors).

use ospfag::generate::Rng;
use ospfag::model::INF;
use ospfag::solver::{knuth, tree_rules, tree_sum, witness, DynamicSolver, Rule, Sem};
use std::collections::{BTreeMap, HashSet};

fn random_rule(rng: &mut Rng, n: usize, wmax: i64) -> Rule {
    let head = rng.randint(1, n as i64 - 1) as u32;
    let k = rng.randint(0, 3.min(n) as i64) as usize;
    let mut body: Vec<u32> = rng.sample(&(0..n as u32).collect::<Vec<_>>(), k);
    body.dedup();
    if body.is_empty() && rng.random() < 0.7 {
        body.push(rng.randint(0, n as i64 - 1) as u32);
    }
    Rule { head, body, w: rng.randint(1, wmax) }
}

fn solver(sem: Sem, n: usize, priv_: &[bool], rules: &BTreeMap<u32, Rule>) -> DynamicSolver {
    let mut s = DynamicSolver::new(sem);
    for &p in priv_.iter().take(n) {
        s.add_fact(p);
    }
    for (rid, r) in rules {
        s.add_rule(*rid, r.head, &r.body, r.w);
    }
    s
}

fn knuth_of(n: usize, rules: &BTreeMap<u32, Rule>, init: &BTreeMap<u32, i64>, sem: Sem) -> Vec<i64> {
    let rs: Vec<Rule> = rules.values().cloned().collect();
    let iv: Vec<(u32, i64)> = init.iter().map(|(k, v)| (*k, *v)).collect();
    knuth(n, &rs, &iv, sem)
}

/// Facts derivable from fact 0 with only the chosen rules.
fn closure(rules: &[&Rule], n: usize) -> Vec<bool> {
    let mut have = vec![false; n];
    have[0] = true;
    loop {
        let mut grew = false;
        for r in rules {
            if !have[r.head as usize] && r.body.iter().all(|&b| have[b as usize]) {
                have[r.head as usize] = true;
                grew = true;
            }
        }
        if !grew {
            return have;
        }
    }
}

/// Exact pay-each-step-once minimum over all rule subsets (tiny graphs only).
fn brute_force_opt(rules: &BTreeMap<u32, Rule>, n: usize, goal: u32) -> i64 {
    let rs: Vec<&Rule> = rules.values().collect();
    let mut best = INF;
    for mask in 0u32..(1 << rs.len()) {
        let sub: Vec<&Rule> = (0..rs.len()).filter(|i| mask >> i & 1 == 1).map(|i| rs[i]).collect();
        let c: i64 = sub.iter().map(|r| r.w).sum();
        if c < best && closure(&sub, n)[goal as usize] {
            best = c;
        }
    }
    best
}

#[test]
fn bracket_contains_exact_pay_once_optimum() {
    let mut reachable = 0;
    for seed in 0..3000 {
        let mut rng = Rng::new(seed);
        let n = rng.randint(3, 7) as usize;
        let rules: BTreeMap<u32, Rule> = (0..rng.randint(2, 11) as u32).map(|i| (i, random_rule(&mut rng, n, 10))).collect();
        let goal = rng.randint(1, n as i64 - 1) as u32;
        let pr = vec![false; n];
        let mut ss = solver(Sem::Sum, n, &pr, &rules);
        let mut sm = solver(Sem::Max, n, &pr, &rules);
        for s in [&mut ss, &mut sm] {
            s.set_init(0, 0);
            s.commit();
        }
        let opt = brute_force_opt(&rules, n, goal);
        let (vs, vm) = (ss.val[goal as usize], sm.val[goal as usize]);
        if vs == INF {
            assert!(opt == INF && vm == INF, "seed {seed}");
            continue;
        }
        reachable += 1;
        let ts = witness(&ss, goal);
        let tm = witness(&sm, goal);
        assert_eq!(tree_sum(&ts, &ss), vs);
        let pay_once = |t: &ospfag::solver::Tree, s: &DynamicSolver| {
            let (mut rids, mut c) = (Vec::new(), Vec::new());
            tree_rules(t, &mut rids, &mut c);
            let set: HashSet<u32> = rids.into_iter().collect();
            set.iter().map(|r| s.rules[*r as usize].as_ref().unwrap().w).sum::<i64>()
        };
        let ub = pay_once(&ts, &ss).min(pay_once(&tm, &sm));
        assert!(vm <= opt && opt <= ub && ub <= vs, "seed {seed}: {vm} <= {opt} <= {ub} <= {vs}");
    }
    assert!(reachable > 1000);
}

#[test]
fn incremental_equals_batch_after_every_change() {
    for sem in [Sem::Sum, Sem::Max] {
        for seed in 0..600 {
            let mut rng = Rng::new(seed);
            let n = rng.randint(3, 9) as usize;
            let mut rules: BTreeMap<u32, Rule> = (0..rng.randint(3, 14) as u32).map(|i| (i, random_rule(&mut rng, n, 7))).collect();
            let mut init: BTreeMap<u32, i64> = [(0, 0)].into();
            let mut s = solver(sem, n, &vec![false; n], &rules);
            s.set_init(0, 0);
            s.commit();
            assert_eq!(s.val, knuth_of(n, &rules, &init, sem));
            let mut next = 1000u32;
            for _ in 0..40 {
                let op = rng.random();
                if op < 0.4 || rules.is_empty() {
                    let r = random_rule(&mut rng, n, 7);
                    s.add_rule(next, r.head, &r.body, r.w);
                    rules.insert(next, r);
                    next += 1;
                } else if op < 0.8 {
                    let keys: Vec<u32> = rules.keys().copied().collect();
                    let rid = *rng.choice(&keys);
                    rules.remove(&rid);
                    s.remove_rule(rid);
                } else {
                    let f = rng.randint(1, n as i64 - 1) as u32;
                    if init.contains_key(&f) && rng.random() < 0.5 {
                        init.remove(&f);
                        s.set_init(f, INF);
                    } else {
                        let v = rng.randint(0, 12);
                        init.insert(f, v);
                        s.set_init(f, v);
                    }
                }
                s.commit();
                assert_eq!(s.val, knuth_of(n, &rules, &init, sem), "seed {seed}");
            }
        }
    }
}

#[test]
fn stage_floors_and_return() {
    // In a stage, privilege facts keep at most their stage-start value; leaving the stage and
    // undoing the edits returns exactly to the start.
    for sem in [Sem::Sum, Sem::Max] {
        for seed in 0..500 {
            let mut rng = Rng::new(seed + 7);
            let n = rng.randint(3, 8) as usize;
            let mut rules: BTreeMap<u32, Rule> = (0..rng.randint(4, 12) as u32).map(|i| (i, random_rule(&mut rng, n, 7))).collect();
            let pr: Vec<bool> = (0..n).map(|_| rng.random() < 0.5).collect();
            let mut s = solver(sem, n, &pr, &rules);
            s.set_init(0, 0);
            s.commit();
            let v0 = s.val.clone();
            let rules0 = s.rules.clone();
            s.begin_stage();
            let keys: Vec<u32> = rules.keys().copied().collect();
            let k = rng.randint(0, keys.len() as i64) as usize;
            let mut removed = Vec::new();
            for rid in rng.sample(&keys, k) {
                removed.push((rid, rules.remove(&rid).unwrap()));
                s.remove_rule(rid);
            }
            let mut added = Vec::new();
            for j in 0..rng.randint(0, 4) as u32 {
                let r = random_rule(&mut rng, n, 7);
                s.add_rule(2000 + j, r.head, &r.body, r.w);
                rules.insert(2000 + j, r);
                added.push(2000 + j);
            }
            s.commit();
            let mut staged: BTreeMap<u32, i64> = [(0, 0)].into();
            for f in 0..n {
                if pr[f] && v0[f] != INF {
                    let e = staged.entry(f as u32).or_insert(INF);
                    *e = (*e).min(v0[f]);
                }
            }
            assert_eq!(s.val, knuth_of(n, &rules, &staged, sem), "seed {seed} in stage");
            // the floors are never broken: privileges can only get cheaper in a stage
            for f in 0..n {
                if pr[f] {
                    assert!(s.val[f] <= v0[f]);
                }
            }
            s.end_stage();
            for rid in added {
                rules.remove(&rid);
                s.remove_rule(rid);
            }
            for (rid, r) in removed {
                s.add_rule(rid, r.head, &r.body, r.w);
                rules.insert(rid, r);
            }
            s.commit();
            assert_eq!(s.val, v0, "seed {seed} after return");
            let live = |v: &Vec<Option<Rule>>| v.iter().enumerate().filter_map(|(i, r)| r.clone().map(|r| (i, r))).collect::<Vec<_>>();
            assert_eq!(live(&s.rules), live(&rules0));
        }
    }
}
