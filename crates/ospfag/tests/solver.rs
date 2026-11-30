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

/// Costs are (cost, steps) pairs packed as cost * STEP + steps (model::STEP): the solvers must give
/// exactly the lexicographically least pair, so a cheaper attack always wins however many free
/// bookkeeping steps it takes, and the step count only breaks ties.
#[test]
fn lexicographic_costs_are_exact() {
    use ospfag::model::{cost_part, steps_part, STEP};
    let pack = |c: i64, s: i64| c * STEP + s;
    // a cheaper derivation behind 500 free steps beats a dearer one-step derivation
    // (with 1 unit per free step, as in the retired Python version, the one-step one would win)
    let n = 503;
    let g = 502u32;
    let mut rules = vec![Rule { head: g, body: vec![0], w: pack(1000, 1) }];
    for f in 1..=500u32 {
        rules.push(Rule { head: f, body: vec![f - 1], w: pack(0, 1) });
    }
    rules.push(Rule { head: g, body: vec![500], w: pack(999, 1) });
    for sem in [Sem::Sum, Sem::Max] {
        let v = knuth(n, &rules, &[(0, 0)], sem)[g as usize];
        assert_eq!((cost_part(v), steps_part(v)), (999, 501));
    }
    // random acyclic systems with many cost ties: the least pair by an independent recursion over tuples
    let mut rng = Rng::new(77);
    let mut checked = 0;
    for _ in 0..2000 {
        let n = rng.randint(3, 12) as usize;
        let mut rs: Vec<Rule> = Vec::new();
        for _ in 0..rng.randint(1, 30) {
            let head = rng.randint(1, n as i64 - 1) as u32;
            let k = rng.randint(0, 3.min(head as i64)) as usize;
            let mut body: Vec<u32> = rng.sample(&(0..head).collect::<Vec<_>>(), k);
            body.sort();
            body.dedup();
            let (c, s) = (if rng.random() < 0.4 { 0 } else { rng.randint(1, 4) }, 1);
            rs.push(Rule { head, body, w: pack(c, s) });
        }
        for sem in [Sem::Sum, Sem::Max] {
            // reference: facts in id order (every body id is below its head), values as (cost, steps) tuples
            let mut want: Vec<Option<(i64, i64)>> = vec![None; n];
            want[0] = Some((0, 0));
            for f in 1..n as u32 {
                for r in rs.iter().filter(|r| r.head == f) {
                    let mut acc = Some((0i64, 0i64));
                    for &b in &r.body {
                        acc = match (acc, want[b as usize]) {
                            (Some(a), Some(x)) => Some(match sem {
                                Sem::Sum => (a.0 + x.0, a.1 + x.1),
                                Sem::Max => a.max(x),
                            }),
                            _ => None,
                        };
                    }
                    if let Some(a) = acc {
                        let v = (a.0 + cost_part(r.w), a.1 + steps_part(r.w));
                        if want[f as usize].is_none_or(|w| v < w) {
                            want[f as usize] = Some(v);
                        }
                    }
                }
            }
            let got = knuth(n, &rs, &[(0, 0)], sem);
            let mut s = DynamicSolver::new(sem);
            for _ in 0..n {
                s.add_fact(false);
            }
            s.set_init(0, 0);
            for (i, r) in rs.iter().enumerate() {
                s.add_rule(i as u32, r.head, &r.body, r.w);
            }
            s.commit();
            for f in 0..n {
                let dec = |v: i64| if v == INF { None } else { Some((cost_part(v), steps_part(v))) };
                assert_eq!(dec(got[f]), want[f], "batch, fact {f}");
                assert_eq!(dec(s.val[f]), want[f], "incremental, fact {f}");
                checked += 1;
            }
        }
    }
    assert!(checked > 20_000, "only {checked} values checked");
}


/// Every hyperpath to the goal by brute force: one rule for every needed fact (fact 0 is the source),
/// no cycle; (cost with repeats, choice).
fn all_hyperpaths(rules: &[Rule], goal: u32) -> Vec<(i64, BTreeMap<u32, usize>)> {
    fn cost(f: u32, rules: &[Rule], choice: &BTreeMap<u32, usize>, on: &mut Vec<u32>) -> Option<i64> {
        if f == 0 {
            return Some(0);
        }
        if on.contains(&f) {
            return None; // a cycle
        }
        on.push(f);
        let r = &rules[choice[&f]];
        let mut c = r.w;
        for &b in &r.body {
            c += cost(b, rules, choice, on)?;
        }
        on.pop();
        Some(c)
    }
    fn go(rules: &[Rule], goal: u32, todo: &mut Vec<u32>, choice: &mut BTreeMap<u32, usize>, out: &mut Vec<(i64, BTreeMap<u32, usize>)>) {
        let Some(f) = todo.pop() else {
            if let Some(c) = cost(goal, rules, choice, &mut Vec::new()) {
                out.push((c, choice.clone()));
            }
            return;
        };
        if f == 0 || choice.contains_key(&f) {
            go(rules, goal, todo, choice, out);
        } else {
            for (i, r) in rules.iter().enumerate().filter(|(_, r)| r.head == f) {
                choice.insert(f, i);
                let before = todo.len();
                todo.extend(r.body.iter().copied());
                go(rules, goal, todo, choice, out);
                todo.truncate(before);
                choice.remove(&f);
            }
        }
        todo.push(f);
    }
    let mut out = Vec::new();
    go(rules, goal, &mut vec![goal], &mut BTreeMap::new(), &mut out);
    out
}

/// K cheapest hyperpaths (Nielsen, Andersen and Pretolani 2005, by Lawler's partitioning): the costs
/// are exactly the K smallest over all hyperpaths found by brute force, every plan is a different
/// hyperpath, and its cost is the cost of its own choice of rules.
#[test]
fn k_best_hyperpaths_match_brute_force() {
    use ospfag::solver::k_best_hyperpaths;
    let mut rng = Rng::new(4242);
    let (mut cases, mut plans) = (0, 0);
    for _ in 0..8000 {
        let n = rng.randint(3, 7) as usize;
        let rules: Vec<Rule> = (0..rng.randint(2, 10)).map(|_| random_rule(&mut rng, n, 20)).collect();
        let goal = (n - 1) as u32;
        let all = all_hyperpaths(&rules, goal);
        let mut costs: Vec<i64> = all.iter().map(|x| x.0).collect();
        costs.sort();
        for k in [1usize, 3, 8] {
            let got = k_best_hyperpaths(n, &rules, &[(0, 0)], goal, k);
            assert_eq!(got.iter().map(|p| p.cost).collect::<Vec<_>>(), costs.iter().copied().take(k).collect::<Vec<_>>(),
                       "rules {rules:?} k {k}");
            let mut seen = HashSet::new();
            for p in &got {
                let choice: BTreeMap<u32, usize> = p.choice.iter().copied().collect();
                assert!(seen.insert(format!("{choice:?}")), "a plan came twice");
                assert!(all.iter().any(|(c, ch)| *c == p.cost && *ch == choice), "not a hyperpath of that cost");
            }
            plans += got.len();
        }
        cases += 1;
    }
    assert!(plans > 5000, "only {plans} plans in {cases} cases");
}

/// T7: the Even-Shiloach levels after every deletion equal a breadth-first search from scratch.
#[test]
fn even_shiloach_equals_bfs_after_every_deletion() {
    use ospfag::solver::EsTree;
    let mut rng = Rng::new(99);
    let mut checks = 0;
    for _ in 0..400 {
        let n = rng.randint(2, 25) as usize;
        let m = rng.randint(1, 80) as usize;
        let mut edges: Vec<(usize, usize)> = (0..m).map(|_| (rng.randint(0, n as i64 - 1) as usize, rng.randint(0, n as i64 - 1) as usize))
            .filter(|(a, b)| a != b).collect();
        let mut es = EsTree::new(n, &edges, 0);
        while !edges.is_empty() {
            let i = rng.randint(0, edges.len() as i64 - 1) as usize;
            let (u, v) = edges.swap_remove(i);
            es.delete(u, v);
            // BFS on the edges left
            let mut lv = vec![EsTree::UNREACHED; n];
            lv[0] = 0;
            let mut q = std::collections::VecDeque::from([0usize]);
            while let Some(x) = q.pop_front() {
                for &(a, b) in &edges {
                    if a == x && lv[b] == EsTree::UNREACHED {
                        lv[b] = lv[x] + 1;
                        q.push_back(b);
                    }
                }
            }
            for x in 0..n {
                assert_eq!(es.level(x), lv[x], "vertex {x}");
                checks += 1;
            }
        }
    }
    assert!(checks > 50_000, "only {checks} checks");
}
