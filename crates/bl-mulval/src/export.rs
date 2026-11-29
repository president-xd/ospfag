//! Our network -> MulVAL input facts, at capability level C0 (hosts only, routers not attackable,
//! routing fixed).
//!
//! Reachability is not re-modelled in MulVAL. It is taken from our own model, so routing and
//! filters are applied identically and the comparison isolates the attack logic:
//!   * different subnets: `ospfag::predict::predict` (`reach[*].ok`, forward and return both pass);
//!   * same subnet: `predict` leaves these pairs out, so the same check is asked directly with
//!     `Analyzer::predict_group(s, Dst::Sn(s), svc)` (the function `predict` itself calls).
//!
//! Mapping (see baselines/mulval/README.md):
//!   attacker start host A          attackerLocated('A').
//!   goal host G                    attackGoal(execCode('G', _)).
//!   service s on host H            networkServiceInfo('H', 's', tcp, PORT(s), root).
//!   vulnerability V on (H, s)      vulExists('H', 'V', 's').  vulProperty('V', remoteExploit, privEscalation).
//!   reach(sub(H1), sub(H2), s) ok  hacl('H1', 'H2', tcp, PORT(s))   for every H1 != H2 and every s that H2 runs.

use ospfag::engine::{Analyzer, Dst};
use ospfag::model::{Network, SERVICES};
use ospfag::predict::predict;
use std::collections::{BTreeSet, HashSet};
use std::fmt::Write;

pub struct Export {
    pub text: String,
    pub hacl: usize,
    pub facts: usize,
}

/// Prolog quoted atom.
pub fn q(s: &str) -> String {
    format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'"))
}

fn port(svc: &str) -> u16 {
    SERVICES.iter().find(|(n, _)| *n == svc).map(|x| x.1).expect("unknown service")
}

/// Subnet pairs and services with two-direction reach, from our model.
pub fn reach_set(net: &Network) -> Result<HashSet<(String, String, String)>, String> {
    let mut ok = HashSet::new();
    let p = predict(net, &[])?;
    for r in p["reach"].as_array().ok_or("predict: no reach list")? {
        if r["ok"].as_bool() == Some(true) {
            let f = |k: &str| r[k].as_str().unwrap_or_default().to_string();
            ok.insert((f("src"), f("dst"), f("service")));
        }
    }
    let mut a = Analyzer::new(net, "C0");
    for s in net.subnets.keys() {
        for (svc, _) in SERVICES {
            if svc == "mgmt" {
                continue;
            }
            let d = Dst::Sn(a.syms.get(s));
            if a.predict_group(s, d, svc).ok {
                ok.insert((s.clone(), s.clone(), svc.to_string()));
            }
        }
    }
    Ok(ok)
}

/// `goals`: the hosts to put in attackGoal facts (normally the network's goals).
pub fn export(net: &Network, goals: &[String]) -> Result<Export, String> {
    let owned = reach_set(net)?;
    let reach: HashSet<(&str, &str, &str)> = owned.iter().map(|(a, b, c)| (a.as_str(), b.as_str(), c.as_str())).collect();
    let mut t = String::new();
    let mut facts = 0usize;
    let _ = writeln!(t, "/* MulVAL input exported by bl-mulval at level C0 from: {} */", net.name.replace("*/", "* /"));
    let _ = writeln!(t, "attackerLocated({}).", q(&net.attacker));
    facts += 1;
    for g in goals {
        let _ = writeln!(t, "attackGoal(execCode({}, _)).", q(g));
        facts += 1;
    }
    let mut props: BTreeSet<String> = BTreeSet::new();
    let mut vulns: BTreeSet<(String, String, String)> = BTreeSet::new();
    for h in net.hosts.values() {
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for s in &h.services {
            if seen.insert(&s.name) {
                let _ = writeln!(t, "networkServiceInfo({}, {}, tcp, {}, root).", q(&h.id), q(&s.name), port(&s.name));
                facts += 1;
            }
            if let Some(v) = &s.vuln {
                vulns.insert((h.id.clone(), v.id.clone(), s.name.clone()));
                props.insert(v.id.clone());
            }
        }
    }
    for (h, v, s) in &vulns {
        let _ = writeln!(t, "vulExists({}, {}, {}).", q(h), q(v), q(s));
        facts += 1;
    }
    for v in &props {
        let _ = writeln!(t, "vulProperty({}, remoteExploit, privEscalation).", q(v));
        facts += 1;
    }
    let mut hacl = 0usize;
    for h1 in net.hosts.values() {
        for h2 in net.hosts.values() {
            if h1.id == h2.id {
                continue;
            }
            let mut seen: BTreeSet<&str> = BTreeSet::new();
            for s in &h2.services {
                if !seen.insert(&s.name) {
                    continue;
                }
                if reach.contains(&(h1.subnet.as_str(), h2.subnet.as_str(), s.name.as_str())) {
                    let _ = writeln!(t, "hacl({}, {}, tcp, {}).", q(&h1.id), q(&h2.id), port(&s.name));
                    hacl += 1;
                }
            }
        }
    }
    facts += hacl;
    Ok(Export { text: t, hacl, facts })
}
