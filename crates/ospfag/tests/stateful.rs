//! Stateful routers, judged per connection. The two cases are the ones where the real-router lab
//! (FRRouting with Linux conntrack, `--conntrack strict`) showed the earlier rule was wrong
//! (results/lab/model_bugs.md). Network: inputs/lab/stateful_example.json (R2 stateful, costs make
//! paths asymmetric).

use ospfag::model::load;
use ospfag::predict::predict;
use serde_json::Value;
use std::path::PathBuf;

fn pred(change: &[&str]) -> Value {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../inputs/lab/stateful_example.json");
    let net = load(p.to_str().unwrap()).unwrap();
    predict(&net, &change.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap()
}

fn reach<'a>(p: &'a Value, s: &str, d: &str, svc: &str) -> &'a Value {
    p["reach"].as_array().unwrap().iter().find(|e| e["src"] == s && e["dst"] == d && e["service"] == svc).unwrap()
}

fn session<'a>(p: &'a Value, c: &str, s: &str) -> &'a Value {
    p["sessions"].as_array().unwrap().iter().find(|e| e["client"] == c && e["server"] == s).unwrap()
}

#[test]
fn stateful_router_on_one_direction_only_drops_the_connection() {
    // b -> a goes R3 -> R2 -> R1 (through the stateful R2); replies go R1 -> R4 -> R3 (not through
    // it). R2 sees the SYN but not the SYN-ACK, so the client's ACK is INVALID and dropped.
    let p = pred(&[]);
    for svc in ["http", "login"] {
        let e = reach(&p, "b", "a", svc);
        assert_eq!((e["fwd"].as_bool(), e["ok"].as_bool(), e["must"].as_bool()), (Some(true), Some(false), Some(false)), "{svc}");
    }
    let s = session(&p, "Hb", "Ha");
    assert_eq!(s["ok"].as_bool(), Some(false));
    assert!(s["onpath"].as_array().unwrap().is_empty());
}

#[test]
fn stateful_router_with_equal_cost_paths_is_judged_per_connection() {
    // After "cost R1 R2 1", R1 reaches R3 over two equal-cost paths (via R2 and via R4); replies
    // come back via R2 only. Connections hashed via R2 work, those via R4 do not: may, not must,
    // and R4 is on the forward path of no working connection.
    let p = pred(&["cost R1 R2 1"]);
    for svc in ["http", "db", "login", "ssh"] {
        let e = reach(&p, "a", "b", svc);
        assert_eq!((e["ok"].as_bool(), e["must"].as_bool()), (Some(true), Some(false)), "{svc}");
    }
    let s = session(&p, "Ha", "Hb");
    assert_eq!(s["ok"].as_bool(), Some(true));
    assert_eq!(s["onpath"], serde_json::json!(["R1", "R2", "R3"]));
}
