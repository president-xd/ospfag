//! Long random check (testing rule: the fast update must equal a full recomputation after EVERY
//! change). seeds x networks x changes random events on random small networks: 70% routing events
//! (cost, failure, withdrawal) and 30% configuration changes (vulnerability, deny rule, management
//! source, router weakness); after every event the incremental values must equal a fresh full
//! build exactly. Every 25th change, one random
//! lie scenario (own-link or prefix, with retreat) is also checked against its batch recomputation.
//! Default: 10 x 10 x 1,000 = 100,000 changes.

use crate::util::{num, results, write_meta};
use ospfag::engine::{retreat_full_values, staged_full_prefix, staged_full_values, Action, Analyzer, Fact};
use ospfag::generate::Rng;
use ospfag::model::{from_value, INF};
use ospfag::testgen::{random_change, random_config, random_network};
use serde_json::json;
use std::time::Instant;

pub fn run(args: &[String]) -> Result<(), String> {
    let seeds: u64 = num(args, "--seeds", 10)?;
    let nets: u64 = num(args, "--networks", 10)?;
    let changes: u64 = num(args, "--changes", 1000)?;
    let out = results().join("stress");
    write_meta(&out, json!({"seeds": seeds, "networks": nets, "changes": changes, "level": "C2", "max_routers": 6,
                            "scenario_every": 25, "config_share": CONFIG_SHARE}))?;
    let t = Instant::now();
    let (mut n, mut diffs, mut scen, mut sdiffs, mut ncfg) = (0u64, 0u64, 0u64, 0u64, 0u64);
    for seed in 0..seeds {
        for k in 0..nets {
            let id = seed * 1000 + k;
            let mut rng = Rng::new(id);
            let net = from_value(&random_network(id, 6, true))?;
            let mut a = Analyzer::new(&net, "C2");
            for step in 0..changes {
                if rng.random() < CONFIG_SHARE {
                    let c = random_config(&mut rng, &a.net);
                    a.apply_config(&c)?;
                    ncfg += 1;
                } else {
                    let ch = random_change(&mut rng, &a.net);
                    a.apply_permanent(&[ch]);
                }
                let b = Analyzer::new(&a.net, "C2");
                n += 1;
                if [a.canon_values(0), a.canon_values(1)] != [b.canon_values(0), b.canon_values(1)] {
                    diffs += 1;
                    println!("DIFFERENCE seed={seed} net={k} change={step}");
                }
                if step % 25 == 24 {
                    if let Some(ok) = random_scenario(&mut a, &mut rng) {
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

/// One random lie by a router the attacker can take over in the current state; None if none can.
fn random_scenario(a: &mut Analyzer, rng: &mut Rng) -> Option<bool> {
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
        let ok = s1 == staged_full_prefix(a, r, &subnet, &name)?
            && sc.values_retreat.is_none_or(|v| v == retreat_full_values(a, &s1));
        Some(ok)
    } else if !lies.is_empty() {
        let (name, ch) = rng.choice(&lies).clone();
        let sc = a.run_scenario(r, &name, Action::Links(&ch), true, true, true)?;
        let s1 = sc.values.unwrap();
        let ok = s1 == staged_full_values(a, r, &name, &ch)? && sc.values_retreat.is_none_or(|v| v == retreat_full_values(a, &s1));
        Some(ok)
    } else {
        None
    }
}
