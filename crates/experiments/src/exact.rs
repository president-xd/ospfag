//! How tight is the cost bracket LB <= OPT <= UB <= TREE? For single-stage results (level C2,
//! normal routing) we compute the true pay-once optimum OPT exactly: the cheapest set of rules
//! (each paid once) that derives the goal from the attacker's start. Where LB = UB the bracket
//! already certifies OPT. Elsewhere OPT is the optimum of an integer program:
//!   minimise   sum_r w_r x_r
//!   subject to y_goal = 1;  y_f <= sum of x_r over rules r with head f (f not the start);
//!              x_r <= y_b for every body fact b of r;
//!              t_head(r) >= t_b + 1 - N (1 - x_r) (an order on chosen facts, so no fact supports itself);
//!              x, y binary; 0 <= t <= N.
//! Solved exactly with good_lp and the pure-Rust microlp branch and bound, on the backward cone of
//! the goal (rules whose body facts are all derivable), and confirmed by an independent branch and
//! bound over the choice of one supporting rule per needed fact. Every OPT must fall inside the bracket.

use crate::util::{median, num, results, sorted, write_csv, write_meta, Row};
use good_lp::{constraint, microlp, variable, variables, Expression, Solution, SolverModel, Variable};
use ospfag::engine::{Analyzer, Fact};
use ospfag::generate::{enterprise, Opts};
use ospfag::model::{from_value, INF};
use ospfag::testgen::random_network;
use serde_json::json;
use std::collections::{BTreeSet, HashMap};
use std::time::Instant;

/// Exact pay-once optimum of the goal fact `g` in the analyzer's current (single-stage) state, and
/// whether an independent branch and bound (one supporting rule per needed fact, pruned by the
/// known feasible cost `ub`) confirmed it within its node limit.
pub fn opt(a: &Analyzer, g: u32, ub: i64) -> Result<(i64, bool), String> {
    let val = &a.solvers[0].val;
    let rules: Vec<(u32, u32, Vec<u32>, i64)> =
        a.live_rules().into_iter().filter(|(_, _, b, _)| b.iter().all(|&x| val[x as usize] != INF)).collect();
    let mut by_head: HashMap<u32, Vec<usize>> = HashMap::new();
    for (i, r) in rules.iter().enumerate() {
        by_head.entry(r.1).or_default().push(i);
    }
    let start = a.attacker_fact();
    // backward cone of the goal
    let (mut facts, mut stack, mut cone) = (BTreeSet::from([g]), vec![g], BTreeSet::new());
    while let Some(f) = stack.pop() {
        for &i in by_head.get(&f).into_iter().flatten() {
            cone.insert(i);
            for &b in &rules[i].2 {
                if facts.insert(b) {
                    stack.push(b);
                }
            }
        }
    }
    let facts: Vec<u32> = facts.into_iter().collect();
    let fi: HashMap<u32, usize> = facts.iter().enumerate().map(|(i, f)| (*f, i)).collect();
    let cone: Vec<usize> = cone.into_iter().collect();
    let big = facts.len() as f64 + 1.0;
    let mut vars = variables!();
    let x: Vec<Variable> = cone.iter().map(|_| vars.add(variable().binary())).collect();
    let y: Vec<Variable> = facts.iter().map(|_| vars.add(variable().binary())).collect();
    let t: Vec<Variable> = facts.iter().map(|_| vars.add(variable().min(0.0).max(big))).collect();
    let objective: Expression = cone.iter().zip(&x).map(|(&i, &xv)| rules[i].3 as f64 * xv).sum();
    let mut m = vars.minimise(objective).using(microlp);
    m = m.with(constraint!(y[fi[&g]] == 1.0));
    m = m.with(constraint!(t[fi[&start]] == 0.0));
    for (k, f) in facts.iter().enumerate() {
        if *f == start {
            continue;
        }
        let prod: Expression = cone.iter().zip(&x).filter(|(i, _)| rules[**i].1 == *f).map(|(_, &xv)| Expression::from(xv)).sum();
        m = m.with(constraint!(y[k] <= prod));
    }
    for (ci, &i) in cone.iter().enumerate() {
        let h = fi[&rules[i].1];
        for b in &rules[i].2 {
            let bk = fi[b];
            m = m.with(constraint!(x[ci] <= y[bk]));
            m = m.with(constraint!(t[h] - t[bk] + big * (1.0 - x[ci]) >= 1.0));
        }
    }
    let sol = m.solve().map_err(|e| format!("ILP: {e}"))?;
    let v: f64 = cone.iter().zip(&x).map(|(&i, &xv)| rules[i].3 as f64 * sol.value(xv).round()).sum();
    let v = v.round() as i64;
    // Independent check: branch and bound over the choice of one supporting rule per needed fact.
    let cr: Vec<&(u32, u32, Vec<u32>, i64)> = cone.iter().map(|&i| &rules[i]).collect();
    let mut heads: HashMap<u32, Vec<usize>> = HashMap::new();
    for (k, r) in cr.iter().enumerate() {
        heads.entry(r.1).or_default().push(k);
    }
    let mut st = Bnb { cr: &cr, heads: &heads, start, g, best: ub, nodes: 0, chosen: vec![], support: HashMap::new() };
    let mut todo = vec![g];
    if !st.go(&mut todo, 0) {
        return Ok((v, false));
    }
    if st.best != v {
        return Err(format!("ILP gives {v} but branch and bound gives {}", st.best));
    }
    Ok((v, true))
}

/// Markdown summary per network family: how often the bracket already gives OPT, how often UB is
/// the optimum, and how far UB and LB are from OPT.
pub fn summary(rows: &[Row]) -> String {
    let fam = |r: &Row| -> String {
        let n = r.get("network");
        if n.starts_with("random") { "random small networks".into() } else { n.rsplitn(2, "-s").last().unwrap_or(n).to_string() }
    };
    let mut fams: Vec<String> = rows.iter().map(fam).collect();
    fams.sort();
    fams.dedup();
    fams.push("all".into());
    let mut l = vec![
        "OPT = the true pay-once optimum (exact integer program, each confirmed by an independent branch and bound). \
         Gaps are relative to OPT in cost units (-ln probability). \"=\" allows a relative difference below 0.1% (the free \
         steps of a plan each cost one millionth, so exact equality is rare).\n"
            .to_string(),
        "| Networks | Goals | LB = UB | LB = OPT | UB = OPT | (UB - OPT) / OPT median / max | (OPT - LB) / OPT median / max | Confirmed by branch and bound | ILP time median / max (s) |".into(),
        "|---|---|---|---|---|---|---|---|---|".into(),
    ];
    for f in fams {
        let sub: Vec<&Row> = rows.iter().filter(|r| f == "all" || fam(r) == f).collect();
        let ilp: Vec<&&Row> = sub.iter().filter(|r| r.get("method") == "ilp").collect();
        let eq = |r: &Row, a: &str, b: &str| (r.f(a) - r.f(b)).abs() <= 1e-3 * r.f(b).abs().max(1.0);
        let ub_opt = sub.iter().filter(|r| eq(r, "ub", "opt")).count();
        let lb_opt = sub.iter().filter(|r| eq(r, "lb", "opt")).count();
        let lb_ub = sub.iter().filter(|r| eq(r, "lb", "ub")).count();
        let rel = |a: &str, b: &str| -> Vec<f64> {
            sorted(sub.iter().filter(|r| r.f("opt") > 0.0).map(|r| (r.f(a) - r.f(b)) / r.f("opt")).collect())
        };
        let (ru, rl) = (rel("ub", "opt"), rel("opt", "lb"));
        let t = sorted(ilp.iter().map(|r| r.f("solve_s")).collect());
        let conf = ilp.iter().filter(|r| r.get("bnb_checked") == "true").count();
        l.push(format!(
            "| {f} | {} | {lb_ub} | {lb_opt} | {ub_opt} | {:.3} / {:.3} | {:.3} / {:.3} | {conf} of {} | {:.3} / {:.3} |",
            sub.len(),
            median(ru.clone()),
            ru.last().copied().unwrap_or(0.0),
            median(rl.clone()),
            rl.last().copied().unwrap_or(0.0),
            ilp.len(),
            median(t.clone()),
            t.last().copied().unwrap_or(0.0)
        ));
    }
    l.join("\n") + "\n"
}

const NODE_LIMIT: usize = 3_000_000;

struct Bnb<'a> {
    cr: &'a [&'a (u32, u32, Vec<u32>, i64)],
    heads: &'a HashMap<u32, Vec<usize>>,
    start: u32,
    g: u32,
    best: i64,
    nodes: usize,
    chosen: Vec<usize>,
    support: HashMap<u32, usize>,
}

impl Bnb<'_> {
    /// Returns false if the node limit was hit (then `best` is not proven optimal).
    fn go(&mut self, todo: &mut Vec<u32>, cost: i64) -> bool {
        self.nodes += 1;
        if self.nodes > NODE_LIMIT {
            return false;
        }
        if cost >= self.best {
            return true;
        }
        let mut popped = Vec::new();
        let f = loop {
            match todo.pop() {
                None => break None,
                Some(f) if f == self.start || self.support.contains_key(&f) => popped.push(f),
                Some(f) => break Some(f),
            }
        };
        let ok = match f {
            None => {
                if self.closes() {
                    self.best = cost;
                }
                true
            }
            Some(f) => {
                let mut ok = true;
                for &k in self.heads.get(&f).into_iter().flatten() {
                    let n = todo.len();
                    self.support.insert(f, k);
                    self.chosen.push(k);
                    todo.extend(self.cr[k].2.iter().copied());
                    ok = self.go(todo, cost + self.cr[k].3);
                    todo.truncate(n);
                    self.chosen.pop();
                    self.support.remove(&f);
                    if !ok {
                        break;
                    }
                }
                todo.push(f);
                ok
            }
        };
        todo.extend(popped.into_iter().rev());
        ok
    }

    /// Do the chosen rules derive the goal from the start (no rule supporting itself)?
    fn closes(&self) -> bool {
        let mut have = BTreeSet::from([self.start]);
        loop {
            let n = have.len();
            for &k in &self.chosen {
                let r = self.cr[k];
                if r.2.iter().all(|b| have.contains(b)) {
                    have.insert(r.1);
                }
            }
            if have.len() == n {
                return have.contains(&self.g);
            }
        }
    }
}

pub fn run(args: &[String]) -> Result<(), String> {
    let random: u64 = num(args, "--random", 200)?;
    let company: u64 = num(args, "--company", 10)?;
    let out = results().join("exact");
    write_meta(&out, json!({"random_networks": random, "company_seeds": company, "company_sizes": [4, 8], "level": "C2",
                            "solver": "good_lp + microlp (exact branch and bound)"}))?;
    let mut nets = Vec::new();
    for s in 0..random {
        nets.push((format!("random-{s}"), from_value(&random_network(s, 6, true))?));
    }
    for size in [4usize, 8] {
        for mode in ["policy", "planted", "random"] {
            for seed in 0..company {
                let o = Opts { seed, n_access: size, acl_mode: mode.into(), vuln_frac: 0.15, n_sessions: 8, weak_frac: 0.4,
                               ..Default::default() };
                nets.push((format!("company-a{size}-{mode}-s{seed}"), from_value(&enterprise(&o)?)?));
            }
        }
    }
    let t0 = Instant::now();
    let mut rows = Vec::new();
    for (name, net) in &nets {
        let a = Analyzer::new(net, "C2");
        for (g, r) in a.goal_results() {
            let Some(r) = r else { continue };
            let gf = a.fact_id[&Fact::Exec(a.syms.get(&g))];
            let (o, how, secs, brute) = if r.lb == r.ub {
                (r.ub, "bracket", 0.0, false)
            } else {
                let t = Instant::now();
                let (o, b) = opt(&a, gf, r.ub).map_err(|e| format!("{name} {g}: {e}"))?;
                (o, "ilp", t.elapsed().as_secs_f64(), b)
            };
            if !(r.lb <= o && o <= r.ub) {
                return Err(format!("{name} {g}: OPT {o} outside the bracket [{}, {}]", r.lb, r.ub));
            }
            let mut row = Row::new();
            row.set("network", name).set("goal", &g).set("lb", r.lb).set("opt", o).set("ub", r.ub).set("tree", r.tree);
            row.set("method", how).set("bnb_checked", brute).set("solve_s", secs);
            rows.push(row);
        }
        println!("{name}: done ({:.0}s)", t0.elapsed().as_secs_f64());
    }
    write_csv(&out.join("goals.csv"), &rows)?;
    let md = summary(&rows);
    std::fs::write(out.join("summary.md"), &md).map_err(|e| e.to_string())?;
    println!("{md}");
    let gap: Vec<&Row> = rows.iter().filter(|r| r.get("method") == "ilp").collect();
    let ub_exact = gap.iter().filter(|r| r.i("ub") == r.i("opt")).count();
    let rel = sorted(gap.iter().map(|r| (r.f("ub") - r.f("opt")) / r.f("opt")).collect());
    let brute = rows.iter().filter(|r| r.get("bnb_checked") == "true").count();
    println!(
        "{} goals; bracket exact for {}; of the {} with a gap, UB = OPT for {} ({} of all ILP answers confirmed by branch and bound); median (UB - OPT) / OPT {:.4}, max {:.4}",
        rows.len(),
        rows.len() - gap.len(),
        gap.len(),
        ub_exact,
        brute,
        median(rel.clone()),
        rel.last().copied().unwrap_or(0.0)
    );
    Ok(())
}
