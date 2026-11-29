//! Long random check (testing rule: the fast update must equal a full recomputation after EVERY
//! change). seeds x networks x changes random events on random small networks: 70% routing events
//! (cost, failure, withdrawal) and 30% configuration changes (vulnerability, deny rule, management
//! source, router weakness); after every event the incremental values must equal a fresh full
//! build exactly. Every 25th change, one random
//! lie scenario (own-link or prefix, with retreat) is also checked against its batch recomputation.
//! Default: 10 x 10 x 1,000 = 100,000 changes.
//! `--areas`: the networks are spread over several OSPF areas (results/stress_areas).
//! `--all-routers`: analyzers built with every router prepared; a third of the configuration
//! changes give a router a weakness or take it away; the attacker's values and the goal results are
//! compared with a normal fresh build (results/stress_all_routers, or stress_areas_all_routers).

use crate::util::{num, results, write_meta};
use ospfag::engine::{attacker_values, retreat_full_values, staged_full_prefix, staged_full_values, Action, Analyzer, Fact};
use ospfag::generate::Rng;
use ospfag::model::{from_value, INF};
use ospfag::model::{ConfigChange, Network, Vuln};
use ospfag::testgen::{random_change, random_config, random_network, with_areas};
use std::collections::BTreeMap;
use serde_json::json;
use std::time::Instant;

pub fn run(args: &[String]) -> Result<(), String> {
    let seeds: u64 = num(args, "--seeds", 10)?;
    let nets: u64 = num(args, "--networks", 10)?;
    let changes: u64 = num(args, "--changes", 1000)?;
    let areas = args.iter().any(|x| x == "--areas");
    let all = args.iter().any(|x| x == "--all-routers");
    let out = results().join(format!("stress{}{}", if areas { "_areas" } else { "" }, if all { "_all_routers" } else { "" }));
    let mut meta = json!({"seeds": seeds, "networks": nets, "changes": changes, "level": "C2", "max_routers": 6,
                          "scenario_every": 25, "config_share": CONFIG_SHARE});
    if areas || all {
        meta["areas"] = json!(areas);
        meta["all_routers"] = json!(all);
    }
    write_meta(&out, meta)?;
    // values compared with a fresh normal build: everything, or (prepared build) the attacker's
    let vals = |a: &Analyzer| -> [BTreeMap<String, i64>; 2] {
        if all { [attacker_values(&a.canon_values(0)), attacker_values(&a.canon_values(1))] } else { [a.canon_values(0), a.canon_values(1)] }
    };
    let goals = |a: &Analyzer| -> Vec<Option<(i64, i64)>> { a.goal_results().into_iter().map(|(_, r)| r.map(|r| (r.lb, r.ub))).collect() };
    let t = Instant::now();
    let (mut n, mut diffs, mut scen, mut sdiffs, mut ncfg) = (0u64, 0u64, 0u64, 0u64, 0u64);
    for seed in 0..seeds {
        for k in 0..nets {
            let id = seed * 1000 + k;
            let mut rng = Rng::new(id);
            let v = random_network(id, 6, true);
            let net = from_value(&if areas { with_areas(&v, id) } else { v })?;
            let mut a = if all { Analyzer::new_all(&net, "C2") } else { Analyzer::new(&net, "C2") };
            for step in 0..changes {
                if rng.random() < CONFIG_SHARE {
                    let c = if all && rng.random() < 1.0 / 3.0 { random_takeover(&mut rng, &a.net) } else { random_config(&mut rng, &a.net) };
                    a.apply_config(&c)?;
                    ncfg += 1;
                } else {
                    let ch = random_change(&mut rng, &a.net);
                    a.apply_permanent(&[ch]);
                }
                let b = Analyzer::new(&a.net, "C2");
                n += 1;
                if vals(&a) != vals(&b) || (all && goals(&a) != goals(&b)) {
                    diffs += 1;
                    println!("DIFFERENCE seed={seed} net={k} change={step}");
                }
                if step % 25 == 24 {
                    if let Some(ok) = random_scenario(&mut a, &mut rng, all) {
                        scen += 1;
                        if !ok {
                            sdiffs += 1;
                            println!("SCENARIO DIFFERENCE seed={seed} net={k} change={step}");
                        }
                    }
                }
            }
        }
        println!("seed {seed}: {n} changes checked, {diffs} differences; {scen} lie scenarios, {sdiffs} differences ({:.0}s)",
                 t.elapsed().as_secs_f64());
    }
    let line = format!(
        "{n} random changes ({} routing, {ncfg} configuration) checked against full recomputation: {diffs} differences. \
         {scen} random lie scenarios (own-link or prefix, with retreat) checked against batch recomputation: {sdiffs} differences.",
        n - ncfg
    );
    std::fs::write(out.join("summary.txt"), line.clone() + "\n").map_err(|e| e.to_string())?;
    println!("{line}");
    if diffs + sdiffs > 0 { Err("differences found".into()) } else { Ok(()) }
}

/// Share of configuration changes among the random events.
const CONFIG_SHARE: f64 = 0.3;

/// A router weakness added (with a random probability) or taken away.
fn random_takeover(rng: &mut Rng, net: &Network) -> ConfigChange {
    let r = rng.choice(&net.routers.keys().cloned().collect::<Vec<_>>()).clone();
    if rng.random() < 0.5 {
        let p = rng.randint(5, 95) as f64 / 100.0;
        ConfigChange::Takeover { router: r.clone(), weakness: Some(Vuln { id: format!("added-{r}"), p }) }
    } else {
        ConfigChange::Takeover { router: r, weakness: None }
    }
}

/// One random lie by a router the attacker can take over in the current state; None if none can.
/// With `all` (a prepared analyzer), only the attacker's values are compared with the batch.
fn random_scenario(a: &mut Analyzer, rng: &mut Rng, all: bool) -> Option<bool> {
    let pick = |v: [BTreeMap<String, i64>; 2]| if all { [attacker_values(&v[0]), attacker_values(&v[1])] } else { v };
    let ctrl: Vec<usize> = a.ctrl.iter().copied().filter(|&r| a.value(Fact::Ctrl(r as u32), 0) != INF).collect();
    if ctrl.is_empty() {
        return None;
    }
    let r = *rng.choice(&ctrl);
    let (lies, prefixes) = (a.lie_menu(r), a.prefix_menu(r));
    if rng.random() < 0.5 && !prefixes.is_empty() {
        let (name, s) = rng.choice(&prefixes).clone();
        let subnet = a.syms.name(s).to_string();
        let sc = a.run_scenario(r, &name, Action::Prefix(s), true, true, true)?;
        let s1 = sc.values.unwrap();
        let ok = pick(s1.clone()) == pick(staged_full_prefix(a, r, &subnet, &name)?)
            && sc.values_retreat.is_none_or(|v| pick(v) == pick(retreat_full_values(a, &s1)));
        Some(ok)
    } else if !lies.is_empty() {
        let (name, ch) = rng.choice(&lies).clone();
        let sc = a.run_scenario(r, &name, Action::Links(&ch), true, true, true)?;
        let s1 = sc.values.unwrap();
        let ok = pick(s1.clone()) == pick(staged_full_values(a, r, &name, &ch)?)
            && sc.values_retreat.is_none_or(|v| pick(v) == pick(retreat_full_values(a, &s1)));
        Some(ok)
    } else {
        None
    }
}
