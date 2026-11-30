//! The answers of the retired Python reference, saved in tests/golden/ before it was deleted.
//! Levels C0 to C3 and F1 must match exactly: every bound, cost, scenario and attack step,
//! every fact value after every traced event, and every lab prediction.
//!
//! One documented difference: inside a staged lie scenario, the Rust upper bound pays a step that
//! only establishes a network fact once per stage that uses it (UB_sep, Theorem 6.5 of
//! docs/proofs/theory.md), where Python paid it once overall. That makes LB <= UB a theorem. Such
//! steps weigh EPS = 1 unit (1e-6), so the UB of a traced lie may be higher by a few units only.
//!
//! Costs: Python gave bookkeeping steps a cost of 1 unit; the engine now compares (cost, steps) pairs
//! exactly (model::STEP). These tests switch the old cost rule back on (`set_legacy_costs`).
//!
//! Stateful routers: Python used the old rule (a stateful router passes replies if it is on any
//! permitted forward path). The real-router lab showed that rule is wrong, and the engine now
//! judges stateful routers per connection (tests/stateful.rs, tests/reach.rs). These tests switch
//! the old rule back on (`set_legacy_stateful`), so the rest of the engine is still compared
//! exactly on all saved networks, including the 49 with stateful routers.

use ospfag::{engine, model, predict, trace};
use serde_json::Value;
use std::path::PathBuf;

fn golden() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/golden")
}

fn read(p: PathBuf) -> Value {
    serde_json::from_str(&std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))).unwrap()
}

fn index(kind: &str) -> Vec<String> {
    read(golden().join("index.json"))[kind].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect()
}

fn net(name: &str) -> model::Network {
    ospfag::reach::set_legacy_stateful(true);
    model::set_legacy_costs(true);
    model::load(golden().join("nets").join(format!("{name}.json")).to_str().unwrap()).unwrap()
}

#[test]
fn ladders_match_python() {
    let names = index("ladder");
    assert!(names.len() >= 50);
    for name in names {
        let py = read(golden().join(format!("ladder_{name}.json")));
        let n = net(&name);
        let out = engine::ladder(&n, true);
        for (g, lv) in &out.first {
            let rs = match lv.as_deref() {
                Some("C4") | None => Value::Null,
                Some(x) => Value::String(x.to_string()),
            };
            assert_eq!(rs, py["first_level"][g], "{name}: first level of {g}");
        }
        for lv in ["C0", "C1", "C2", "C3", "F1"] {
            for (g, r) in &out.levels[lv] {
                let p = &py["levels"][lv][g];
                match r {
                    None => assert!(p.is_null(), "{name} {lv} {g}: Rust unreachable, Python reachable"),
                    Some(r) => {
                        assert_eq!(p["lb"].as_i64(), Some(r.lb), "{name} {lv} {g} lb");
                        assert_eq!(p["ub"].as_i64(), Some(r.ub), "{name} {lv} {g} ub");
                        assert_eq!(p["tree"].as_i64(), Some(r.tree), "{name} {lv} {g} tree");
                        assert_eq!(p["scenario"].as_str(), Some(r.scenario.as_str()), "{name} {lv} {g} scenario");
                        let steps: Vec<(String, i64)> = p["steps"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|s| (s[0].as_str().unwrap().to_string(), s[1].as_i64().unwrap()))
                            .collect();
                        assert_eq!(steps, r.steps, "{name} {lv} {g} steps");
                    }
                }
            }
        }
    }
}

#[test]
fn traces_match_python() {
    let names = index("trace");
    assert!(names.len() >= 40);
    let (mut compared, mut goals, mut ub_sep) = (0usize, 0usize, 0usize);
    for name in names {
        let g = read(golden().join(format!("{name}.json")));
        let events = g["events"].as_array().unwrap().clone();
        let (rs, _) = trace::replay(&net(&name), g["level"].as_str().unwrap(), &events).unwrap();
        let py = g["outputs"].as_array().unwrap();
        assert_eq!(rs.len(), py.len(), "{name}");
        for (i, (a, b)) in rs.iter().zip(py).enumerate() {
            assert_eq!(a.get("skipped"), b.get("skipped"), "{name} event {i}");
            if b.get("skipped").is_none() {
                assert_eq!(a["values"], b["values"], "{name} event {i} ({})", b["op"]);
                for (g, p) in b["goals"].as_object().unwrap() {
                    let r = &a["goals"][g];
                    goals += 1;
                    if p.is_null() || r.is_null() || b["op"] != "lie" {
                        assert_eq!(r, p, "{name} event {i} goal {g}");
                        continue;
                    }
                    assert_eq!((&r[0], &r[2]), (&p[0], &p[2]), "{name} event {i} goal {g}: LB and TREE");
                    let d = r[1].as_i64().unwrap() - p[1].as_i64().unwrap();
                    assert!((0..=10).contains(&d), "{name} event {i} goal {g}: UB differs by {d} units");
                    ub_sep += (d > 0) as usize;
                }
                compared += b["values"]["sum"].as_object().unwrap().len() + b["values"]["max"].as_object().unwrap().len();
            }
        }
    }
    assert!(compared > 100_000, "only {compared} values compared");
    assert!(ub_sep * 100 <= goals, "{ub_sep} of {goals} goal results changed by per-stage accounting");
}

#[test]
fn predictions_match_python() {
    for name in index("predict") {
        let g = read(golden().join(format!("{name}.json")));
        let specs: Vec<String> = g["changes"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect();
        let rs = predict::predict(&net(&name), &specs).unwrap();
        for k in ["routes", "reach", "mgmt", "sessions"] {
            assert_eq!(rs[k], g["out"][k], "{name}: {k}");
        }
    }
}
