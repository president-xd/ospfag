//! The worked example of report Section 2.9, reproduced exactly, plus the prefix lie (level C4).

use ospfag::engine::{ladder, Analyzer, GoalRes};
use ospfag::model::{self, to_cost, Attr};
use ospfag::predict::predict;
use std::path::PathBuf;

fn load(v: &str) -> model::Network {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("../../inputs/worked_example_{v}.json"));
    model::load(p.to_str().unwrap()).unwrap()
}

fn c(w: i64) -> f64 {
    (to_cost(w) * 1000.0).round() / 1000.0
}

fn goal<'a>(out: &'a ospfag::engine::LadderOut, lv: &str) -> &'a Option<GoalRes> {
    &out.levels[lv][0].1
}

#[test]
fn spf_tables() {
    let mut net = load("ii");
    let a = Analyzer::new(&net, "C0");
    let (r1, r2, r3) = (a.router_index("R1"), a.router_index("R2"), a.router_index("R3"));
    assert_eq!((a.routing.d(r1, r3), a.routing.nh(r1, r3).to_vec()), (20, vec![r2 as u32]));
    assert_eq!((a.routing.d(r2, r3), a.routing.nh(r2, r3).to_vec()), (15, vec![r3 as u32]));
    assert_eq!((a.routing.d(r3, r1), a.routing.nh(r3, r1).to_vec()), (20, vec![r2 as u32]));
    let i = net.link_between("R1", "R3").unwrap();
    net.apply(&(i, Attr::CostAb(1)));
    let a = Analyzer::new(&net, "C0");
    assert_eq!((a.routing.d(r1, r3), a.routing.nh(r1, r3).to_vec()), (1, vec![r3 as u32]));
    assert_eq!((a.routing.d(r2, r3), a.routing.nh(r2, r3).to_vec()), (6, vec![r1 as u32]));
    assert_eq!(a.routing.nh(r3, r1).to_vec(), vec![r2 as u32]); // replies still R3 -> R2
}

#[test]
fn reach_both_directions() {
    let net = load("ii");
    let p = predict(&net, &[]).unwrap();
    let find = |s: &str, d: &str, svc: &str| {
        p["reach"].as_array().unwrap().iter().find(|e| e["src"] == s && e["dst"] == d && e["service"] == svc).unwrap()["ok"]
            .as_bool()
            .unwrap()
    };
    assert!(!find("dmz", "dc", "login"));
    assert!(find("office", "dc", "login"));
    assert!(!p["sessions"][0]["onpath"].as_array().unwrap().iter().any(|x| x == "R1"));
    let p = predict(&net, &["cost R1 R3 1".to_string()]).unwrap();
    assert!(p["sessions"][0]["onpath"].as_array().unwrap().iter().any(|x| x == "R1"));
    let ok = p["reach"].as_array().unwrap().iter().find(|e| e["src"] == "dmz" && e["dst"] == "dc" && e["service"] == "login").unwrap();
    assert!(ok["ok"].as_bool().unwrap());
}

#[test]
fn variant_i() {
    let out = ladder(&load("i"), true);
    assert_eq!(out.first[0].1.as_deref(), Some("C2"));
    assert!(goal(&out, "C0").is_none() && goal(&out, "C1").is_none());
    let r = goal(&out, "C2").as_ref().unwrap();
    assert_eq!((c(r.tree), c(r.lb), c(r.ub)), (1.137, 1.032, 1.032));
    assert_eq!(goal(&out, "C3").as_ref().unwrap().scenario, "sigma0");
    let f = goal(&out, "F1").as_ref().unwrap();
    assert_eq!((c(f.ub), f.scenario.as_str()), (0.329, "fail R1-R2"));
}

#[test]
fn variant_ii() {
    let out = ladder(&load("ii"), true);
    assert_eq!(out.first[0].1.as_deref(), Some("C3"));
    assert!(goal(&out, "C2").is_none());
    let r = goal(&out, "C3").as_ref().unwrap();
    assert_eq!((c(r.tree), c(r.lb), c(r.ub)), (3.011, 1.258, 1.258));
    assert!(r.scenario.contains("cost R1->R3 = 1"));
    let labels: String = r.steps.iter().map(|s| s.0.clone()).collect::<Vec<_>>().join(" | ");
    for part in ["CVE-W", "take over R1", "routing lie", "read the login password of A->D at R1", "log in to D"] {
        assert!(labels.contains(part), "{part} missing in {labels}");
    }
    let f = goal(&out, "F1").as_ref().unwrap();
    assert_eq!((c(f.tree), c(f.ub), f.scenario.as_str()), (1.312, 1.206, "fail R2-R3"));
    // C4 can only be as good or better than C3
    let c4 = goal(&out, "C4").as_ref().unwrap();
    assert!(c4.ub <= r.ub);
}

#[test]
fn double_counting_factor() {
    // "almost 6 times too low": the plain sum against the pay-once cost of the same attack
    let out = ladder(&load("ii"), true);
    let r = goal(&out, "C3").as_ref().unwrap();
    let ratio = (-to_cost(r.ub)).exp() / (-to_cost(r.tree)).exp();
    assert!(5.5 < ratio && ratio < 6.0, "{ratio}");
}

#[test]
fn prefix_lie_alone_reaches_d() {
    // The prefix-lie scenario of R1 on variant (ii), checked directly.
    let net = load("ii");
    let mut a = Analyzer::new(&net, "C2");
    let r1 = a.router_index("R1");
    let menu = a.prefix_menu(r1);
    let (name, s) = menu.iter().find(|(n, _)| n.ends_with("of dc")).unwrap().clone();
    let sc = a.run_scenario(r1, &name, ospfag::engine::Action::Prefix(s), true, true, true).unwrap();
    // during the lie D itself is cut off ...
    assert!(sc.sigma1[0].1.is_none());
    // ... but the password is read, and after stopping the lie D is reached (R1 re-routes W -> D)
    let best = sc.best[0].1.as_ref().unwrap();
    assert!(best.scenario.ends_with("then stop lying"));
    let labels: String = best.steps.iter().map(|s| s.0.clone()).collect::<Vec<_>>().join(" | ");
    for part in ["advertise more-specific prefix of dc", "read the login password of A->D at R1", "R1 re-routes", "log in to D"] {
        assert!(labels.contains(part), "{part} missing in {labels}");
    }
    // CVE-W 0.105 + password 0.693 + lie 0.051 + read 0.357 + re-route 0.010 + login 0.051 = 1.268
    assert_eq!(c(best.ub), 1.268);
    assert!(best.lb <= best.ub && best.ub <= best.tree);
}

#[test]
fn prefix_predictions() {
    let net = load("ii");
    let p = predict(&net, &["prefix R1 dc".to_string()]).unwrap();
    let reach = p["reach"].as_array().unwrap();
    let e = reach.iter().find(|e| e["src"] == "office" && e["dst"] == "dc" && e["service"] == "login").unwrap();
    assert_eq!((e["ok"].as_bool(), e["hijacked_by"].as_str(), e["hijack_ok"].as_bool()), (Some(false), Some("R1"), Some(true)));
    let e = reach.iter().find(|e| e["src"] == "dc" && e["dst"] == "office" && e["service"] == "login").unwrap();
    assert_eq!((e["ok"].as_bool(), e["hijacked_by"].as_str()), (Some(false), Some("R1")));
    let s = &p["sessions"][0];
    assert_eq!(s["hijack_ok"].as_bool(), Some(true));
    assert_eq!(s["hijack_onpath"], serde_json::json!(["R1", "R2"]));
    assert!(predict(&net, &["prefix R1 dmz".to_string()]).is_err()); // R1 serves dmz itself
}

/// ATT&CK labels of the worked example's attack steps (data/attack_labels.md).
#[test]
fn attack_techniques_of_the_steps() {
    let net = load("ii");
    let a = Analyzer::new(&net, "C0");
    let t = |l: &str| a.technique(l).map(|x| x.0);
    assert_eq!(t("exploit CVE-W on W (http)"), Some("T1190")); // W is in the DMZ
    assert_eq!(t("take over R1 (weak-password)"), Some("T1078"));
    assert_eq!(t("log in to D (login) with the stolen password"), Some("T1078"));
    assert_eq!(t("read the login password of A->D at R1"), Some("T1040"));
    assert_eq!(t("routing lie: R1: cost R1->R3 = 1"), Some("T1557"));
    assert_eq!(t("R1 re-routes dmz->dc login"), Some("T1599"));
    assert_eq!(t("foothold in dmz via W"), None);
}
