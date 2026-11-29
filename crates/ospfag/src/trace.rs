//! Replay a list of events and record every fact value and goal result after each one.
//! Used by the `trace` command and by the golden tests (the events and expected outputs were
//! recorded by the Python reference before it was retired).

use crate::engine::{Analyzer, GoalRes};
use crate::model::{change_from_json, Change, Network};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

fn values_json(v: &[BTreeMap<String, i64>; 2]) -> Value {
    json!({"sum": v[0], "max": v[1]})
}

fn goals_json(g: &[(String, Option<GoalRes>)]) -> Value {
    let m: Map<String, Value> = g
        .iter()
        .map(|(k, r)| (k.clone(), r.as_ref().map_or(Value::Null, |r| json!([r.lb, r.ub, r.tree]))))
        .collect();
    Value::Object(m)
}

pub fn changes_of(ev: &Value) -> Result<Vec<Change>, String> {
    ev["changes"].as_array().ok_or("event without changes")?.iter().map(change_from_json).collect()
}

/// Events: {"op": "links"|"fail"|"lie", "changes": [[i, attr, value]...], "router": R, "name": N}.
/// Returns one output per event, after a first "build" output.
pub fn replay(net: &Network, level: &str, events: &[Value]) -> Result<(Vec<Value>, u64), String> {
    let mut a = Analyzer::new(net, level);
    let mut out = vec![json!({"op": "build", "values": values_json(&[a.canon_values(0), a.canon_values(1)]),
                              "goals": goals_json(&a.goal_results())})];
    for ev in events {
        let ch = changes_of(ev)?;
        let op = ev["op"].as_str().unwrap_or("");
        match op {
            "links" => {
                a.apply_permanent(&ch);
                out.push(json!({"op": op, "values": values_json(&[a.canon_values(0), a.canon_values(1)]),
                                "goals": goals_json(&a.goal_results())}));
            }
            "fail" => {
                let w = a.whatif_links(&ch, true, true);
                out.push(json!({"op": op, "values": values_json(w.values.as_ref().unwrap()), "goals": goals_json(&w.goals)}));
            }
            "lie" => {
                let r = a.router_index(ev["router"].as_str().ok_or("lie without router")?);
                let name = ev["name"].as_str().unwrap_or("");
                match a.whatif_lie(r, name, &ch, true, true) {
                    None => out.push(json!({"op": op, "skipped": true})),
                    Some(w) => out.push(json!({"op": op, "values": values_json(w.values.as_ref().unwrap()),
                                               "goals": goals_json(&w.goals)})),
                }
            }
            other => return Err(format!("unknown op {other}")),
        }
    }
    Ok((out, a.spf_checks))
}
