//! How tight is the cost bracket LB <= OPT <= UB <= TREE? For single-stage results (level C2,
//! normal routing) we compute the true pay-once optimum OPT exactly: the cheapest set of rules
//! (each paid once) that derives the goal from the attacker's start, on the backward cone of the
//! goal (rules whose body facts are all derivable). Where LB = UB the bracket already certifies OPT.
//! Elsewhere two independent exact methods are run:
//!   * a branch and bound over the choice of one supporting rule per needed fact, pruned by the
//!     known feasible cost UB (exact when it finishes within its node limit);
//!   * an integer program, solved with good_lp and the pure-Rust microlp solver in a child process
//!     that is stopped after ILP_LIMIT:
//!       minimise   sum_r w_r x_r
//!       subject to y_goal = 1;  y_f <= sum of x_r over rules r with head f (f not the start);
//!                  x_r <= y_b for every body fact b of r;
//!                  t_head(r) >= t_b + 1 - N (1 - x_r) (an order on chosen facts, so no fact supports itself);
//!                  x, y binary; 0 <= t <= N.
//! When both finish they must agree; a goal neither settles is reported as unsolved. Every OPT must
//! fall inside the bracket.

use crate::util::{median, num, results, sorted, write_csv, write_meta, Row};
use good_lp::{constraint, microlp, variable, variables, Expression, Solution, SolverModel, Variable};
use ospfag::engine::{Analyzer, Fact};
use ospfag::generate::{enterprise, Opts};
use ospfag::model::{cost_part, from_value, INF};
use ospfag::testgen::random_network;
use serde_json::json;
use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, Instant};

/// Wall-clock limit of one integer program.
const ILP_LIMIT: Duration = Duration::from_secs(120);

type R = (u32, u32, Vec<u32>, i64);

/// The backward cone of a goal: the rules that can take part in deriving it.
pub struct Cone {
    pub rules: Vec<R>,
    pub start: u32,
    pub g: u32,
}

pub fn cone(a: &Analyzer, g: u32) -> Cone {
    let val = &a.solvers[0].val;
    let rules: Vec<R> = a.live_rules().into_iter().filter(|(_, _, b, _)| b.iter().all(|&x| val[x as usize] != INF)).collect();
    let mut by_head: HashMap<u32, Vec<usize>> = HashMap::new();
    for (i, r) in rules.iter().enumerate() {
        by_head.entry(r.1).or_default().push(i);
    }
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
    Cone { rules: cone.into_iter().map(|i| rules[i].clone()).collect(), start: a.attacker_fact(), g }
}

/// The integer program of a cone (exact; may take long).
pub fn ilp(c: &Cone) -> Result<i64, String> {
    let mut facts: BTreeSet<u32> = BTreeSet::from([c.g, c.start]);
    for r in &c.rules {
        facts.insert(r.1);
        facts.extend(r.2.iter().copied());
    }
    let facts: Vec<u32> = facts.into_iter().collect();
    let fi: HashMap<u32, usize> = facts.iter().enumerate().map(|(i, f)| (*f, i)).collect();
    let big = facts.len() as f64 + 1.0;
    let mut vars = variables!();
    let x: Vec<Variable> = c.rules.iter().map(|_| vars.add(variable().binary())).collect();
    let y: Vec<Variable> = facts.iter().map(|_| vars.add(variable().binary())).collect();
    let t: Vec<Variable> = facts.iter().map(|_| vars.add(variable().min(0.0).max(big))).collect();
    // the cost of a rule without its step count (packed weights are too large for a float solver to
    // separate steps); the lexicographically least set has the least cost, so the costs agree
    let objective: Expression = c.rules.iter().zip(&x).map(|(r, &xv)| cost_part(r.3) as f64 * xv).sum();
    let mut m = vars.minimise(objective).using(microlp);
    m = m.with(constraint!(y[fi[&c.g]] == 1.0));
    m = m.with(constraint!(t[fi[&c.start]] == 0.0));
    for (k, f) in facts.iter().enumerate() {
        if *f == c.start {
            continue;
        }
        let prod: Expression = c.rules.iter().zip(&x).filter(|(r, _)| r.1 == *f).map(|(_, &xv)| Expression::from(xv)).sum();
        m = m.with(constraint!(y[k] <= prod));
    }
    for (r, &xv) in c.rules.iter().zip(&x) {
        let h = fi[&r.1];
        for b in &r.2 {
            let bk = fi[b];
            m = m.with(constraint!(xv <= y[bk]));
            m = m.with(constraint!(t[h] - t[bk] + big * (1.0 - xv) >= 1.0));
        }
    }
    let sol = m.solve().map_err(|e| format!("ILP: {e}"))?;
    let v: f64 = c.rules.iter().zip(&x).map(|(r, &xv)| cost_part(r.3) as f64 * sol.value(xv).round()).sum();
    Ok(v.round() as i64)
}

/// The integer program in a child process (`ospfag-exp exact-ilp FILE`), stopped after `limit`.
/// None if it did not finish in time.
fn ilp_limited(c: &Cone, limit: Duration) -> Result<Option<i64>, String> {
    let path = std::env::temp_dir().join(format!("ospfag-exact-{}.json", std::process::id()));
    let v = json!({"start": c.start, "g": c.g, "rules": c.rules});
    std::fs::write(&path, v.to_string()).map_err(|e| e.to_string())?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut child = std::process::Command::new(exe)
        .args(["exact-ilp", &path.to_string_lossy()])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    let t = Instant::now();
    loop {
        if let Some(st) = child.try_wait().map_err(|e| e.to_string())? {
            let out = child.wait_with_output().map_err(|e| e.to_string())?;
            if !st.success() {
                return Err(format!("ILP process: {}", String::from_utf8_lossy(&out.stderr)));
            }
            let txt = String::from_utf8_lossy(&out.stdout);
            return txt.trim().parse::<i64>().map(Some).map_err(|_| format!("ILP process printed {txt:?}"));
        }
        if t.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// `ospfag-exp exact-ilp FILE`: solve the cone in FILE and print the optimum (used by ilp_limited).
pub fn ilp_main(args: &[String]) -> Result<(), String> {
    let t = std::fs::read_to_string(args.first().ok_or("exact-ilp FILE")?).map_err(|e| e.to_string())?;
    let v: serde_json::Value = serde_json::from_str(&t).map_err(|e| e.to_string())?;
    let rules: Vec<R> = serde_json::from_value(v["rules"].clone()).map_err(|e| e.to_string())?;
    let c = Cone { rules, start: v["start"].as_u64().ok_or("start")? as u32, g: v["g"].as_u64().ok_or("g")? as u32 };
    println!("{}", ilp(&c)?);
    Ok(())
}

/// The branch and bound of a cone, pruned by the feasible cost `ub`; None if the node limit was hit.
pub fn bnb(c: &Cone, ub: i64) -> Option<i64> {
    let cr: Vec<&R> = c.rules.iter().collect();
    let mut heads: HashMap<u32, Vec<usize>> = HashMap::new();
    for (k, r) in cr.iter().enumerate() {
        heads.entry(r.1).or_default().push(k);
    }
    let mut st = Bnb { cr: &cr, heads: &heads, start: c.start, g: c.g, best: ub, nodes: 0, chosen: vec![], support: HashMap::new() };
    let mut todo = vec![c.g];
    if st.go(&mut todo, 0) { Some(st.best) } else { None }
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
        format!("OPT = the true pay-once optimum. Where LB = UB exactly the bracket gives it; otherwise two independent exact methods \
         run: a branch and bound (node limit {NODE_LIMIT}) and an integer program (stopped after {} s); when both finish they agree. \
         Gaps are relative to OPT in cost units (-ln probability). \"=\" allows a relative difference below 0.1% (the free steps of a \
         plan each cost one millionth, so exact equality is rare). Gap columns are over the solved goals.\n", ILP_LIMIT.as_secs()),
        "| Networks | Goals | Solved (bracket / both / B&B only / ILP only) | Unsolved | LB = UB | LB = OPT | UB = OPT | (UB - OPT) / OPT median / max | (OPT - LB) / OPT median / max | B&B time median / max (s) |".into(),
        "|---|---|---|---|---|---|---|---|---|---|".into(),
    ];
    for f in fams {
        let all: Vec<&Row> = rows.iter().filter(|r| f == "all" || fam(r) == f).collect();
        let sub: Vec<&Row> = all.iter().copied().filter(|r| r.has("opt")).collect();
        let m = |x: &str| all.iter().filter(|r| r.get("method") == x).count();
        let eq = |r: &Row, a: &str, b: &str| (r.f(a) - r.f(b)).abs() <= 1e-3 * r.f(b).abs().max(1.0);
        let ub_opt = sub.iter().filter(|r| eq(r, "ub", "opt")).count();
        let lb_opt = sub.iter().filter(|r| eq(r, "lb", "opt")).count();
        let lb_ub = all.iter().filter(|r| eq(r, "lb", "ub")).count();
        let rel = |a: &str, b: &str| -> Vec<f64> {
            sorted(sub.iter().filter(|r| r.f("opt") > 0.0).map(|r| (r.f(a) - r.f(b)) / r.f("opt")).collect())
        };
        let (ru, rl) = (rel("ub", "opt"), rel("opt", "lb"));
        let t = sorted(all.iter().filter(|r| r.get("method") != "bracket").map(|r| r.f("bnb_s")).collect());
        l.push(format!(
            "| {f} | {} | {} / {} / {} / {} | {} | {lb_ub} | {lb_opt} of {} | {ub_opt} of {} | {:.3} / {:.3} | {:.3} / {:.3} | {:.3} / {:.3} |",
            all.len(),
            m("bracket"),
            m("both"),
            m("bnb"),
            m("ilp"),
            m("unsolved"),
            sub.len(),
            sub.len(),
            median(ru.clone()),
            ru.last().copied().unwrap_or(0.0),
            median(rl.clone()),
            rl.last().copied().unwrap_or(0.0),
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
                            "solver": "good_lp + microlp (child process, 120 s limit) and an independent branch and bound"}))?;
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
            // all costs below are whole cost units (the step counts of packed values are dropped)
            let (lb, ub, tree) = (cost_part(r.lb), cost_part(r.ub), cost_part(r.tree));
            let (o, how, bnb_s, ilp_s): (Option<i64>, &str, f64, String) = if lb == ub {
                (Some(ub), "bracket", 0.0, String::new())
            } else {
                let c = cone(&a, gf);
                let t = Instant::now();
                let b = bnb(&c, r.ub).map(cost_part);
                let bnb_s = t.elapsed().as_secs_f64();
                let t = Instant::now();
                let i = ilp_limited(&c, ILP_LIMIT).map_err(|e| format!("{name} {g}: {e}"))?;
                let ilp_s = if i.is_some() { format!("{:.4}", t.elapsed().as_secs_f64()) } else { "timeout".to_string() };
                match (b, i) {
                    (Some(x), Some(y)) if x == y => (Some(x), "both", bnb_s, ilp_s),
                    (Some(x), Some(y)) => return Err(format!("{name} {g}: ILP gives {y} but branch and bound gives {x}")),
                    (Some(x), None) => (Some(x), "bnb", bnb_s, ilp_s),
                    (None, Some(y)) => (Some(y), "ilp", bnb_s, ilp_s),
                    (None, None) => (None, "unsolved", bnb_s, ilp_s),
                }
            };
            if let Some(o) = o {
                if !(lb <= o && o <= ub) {
                    return Err(format!("{name} {g}: OPT {o} outside the bracket [{lb}, {ub}]"));
                }
            }
            let mut row = Row::new();
            row.set("network", name).set("goal", &g).set("lb", lb).set("opt", o.map_or(String::new(), |v| v.to_string()));
            row.set("ub", ub).set("tree", tree).set("method", how).set("bnb_s", bnb_s).set("ilp_s", ilp_s);
            rows.push(row);
        }
        println!("{name}: done ({:.0}s)", t0.elapsed().as_secs_f64());
    }
    write_csv(&out.join("goals.csv"), &rows)?;
    let md = summary(&rows);
    std::fs::write(out.join("summary.md"), &md).map_err(|e| e.to_string())?;
    println!("{md}");
    let count = |m: &str| rows.iter().filter(|r| r.get("method") == m).count();
    println!("{} goals: bracket exact {}, both methods {}, branch and bound only {}, integer program only {}, unsolved {}", rows.len(),
             count("bracket"), count("both"), count("bnb"), count("ilp"), count("unsolved"));
    Ok(())
}
