//! Comparison of predictions and observations, categories of differences, summaries.

use crate::lab::session_key;
use crate::plan::{host_name, router_name, Plan};
use crate::util::csv_field;
use serde_json::{json, Map, Value};

pub const CATEGORIES: [&str; 3] = ["model bug", "lab problem", "timing"];

pub struct Row {
    pub kind: &'static str,
    pub key: String,
    pub field: &'static str,
    pub predicted: Value,
    pub observed: Value,
    pub agree: bool,
    pub category: String,
    pub note: String,
}

fn join(v: &Value) -> String {
    let mut x: Vec<String> = v.as_array().into_iter().flatten().filter_map(|s| s.as_str().map(String::from)).collect();
    x.sort();
    x.join(" ")
}

pub fn cell(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        x => x.to_string(),
    }
}

/// Who must answer a reach or session check: the liar if the prediction says the hijack works,
/// nobody if it is hijacked otherwise, else the intended destination if "ok".
fn expected_answer(e: &Value, intended: &str) -> String {
    if let Some(r) = e["hijacked_by"].as_str() {
        return if e["hijack_ok"] == true { router_name(r) } else { String::new() };
    }
    if e["ok"] == true { intended.to_string() } else { String::new() }
}

pub fn compare(plan: &Plan, pred: &Value, obs: &Value) -> Vec<Row> {
    let mut rows = Vec::new();
    let mut add = |kind: &'static str, key: String, field: &'static str, p: Value, o: Value| {
        let agree = p == o;
        rows.push(Row { kind, key, field, predicted: p, observed: o, agree, category: String::new(), note: String::new() });
    };
    for u in &plan.routers {
        for (s, nh) in obs["routes"][u].as_object().into_iter().flatten() {
            let t = plan.subnet_router(s);
            // with several areas the prediction is per subnet (a router's subnets can be in different areas)
            let p = if pred.get("subnet_routes").is_some() { &pred["subnet_routes"][u][s] } else { &pred["routes"][u][t] };
            add("route", format!("{u}->{s}({t})"), "next_hops", json!(join(p)), json!(join(nh)));
        }
    }
    if let (Some(lr), Some((liar, _))) = (obs["lie_routes"].as_object(), &plan.lie) {
        for (u, row) in lr {
            for (h, nh) in row.as_object().into_iter().flatten() {
                add("route", format!("{u}->{h}(lie {liar})"), "lie_next_hops", json!(join(&pred["routes"][u][liar])), json!(join(nh)));
            }
        }
    }
    for r in pred["reach"].as_array().into_iter().flatten() {
        let dst = r["dst"].as_str().unwrap();
        let key = format!("{}>{}:{}", r["src"].as_str().unwrap(), dst, r["service"].as_str().unwrap());
        let o = &obs["reach"][&key];
        add("reach", key.clone(), "ok", r["ok"].clone(), o["may"].clone());
        add("reach", key.clone(), "must", r["must"].clone(), o["must"].clone());
        add("reach", key.clone(), "answered_by", json!(expected_answer(r, &host_name(dst))), json!(join(&o["answered_by"])));
        if !r["hijack_ok"].is_null() {
            add("reach", key, "hijack_ok", r["hijack_ok"].clone(), o["hijack_ok"].clone());
        }
    }
    for m in pred["mgmt"].as_array().into_iter().flatten() {
        let rt = m["router"].as_str().unwrap();
        let key = format!("{}>{}:mgmt", m["src"].as_str().unwrap(), rt);
        let o = &obs["mgmt"][&key];
        add("mgmt", key.clone(), "ok", m["ok"].clone(), o["may"].clone());
        add("mgmt", key, "answered_by", json!(if m["ok"] == true { router_name(rt) } else { String::new() }),
            json!(join(&o["answered_by"])));
    }
    for s in pred["sessions"].as_array().into_iter().flatten() {
        let key = session_key(s);
        let o = &obs["sessions"][&key];
        let server_subnet = &plan.host_subnet[s["server"].as_str().unwrap()];
        add("session", key.clone(), "ok", s["ok"].clone(), o["may"].clone());
        add("session", key.clone(), "onpath", json!(join(&s["onpath"])), json!(join(&o["onpath"])));
        add("session", key.clone(), "answered_by", json!(expected_answer(s, &host_name(server_subnet))),
            json!(join(&o["answered_by"])));
        if !s["hijack_ok"].is_null() {
            add("session", key.clone(), "hijack_ok", s["hijack_ok"].clone(), o["hijack_ok"].clone());
            add("session", key, "hijack_onpath", json!(join(&s["hijack_onpath"])), json!(join(&o["hijack_onpath"])));
        }
    }
    rows
}

pub fn csv_line(r: &Row) -> String {
    let f = [r.kind.to_string(), r.key.clone(), r.field.to_string(), cell(&r.predicted), cell(&r.observed), r.category.clone(),
             r.note.clone()];
    f.iter().map(|x| csv_field(x)).collect::<Vec<_>>().join(",") + "\n"
}

/// The re-check's value for a row's field, in the row's form.
fn recheck_value(rc: &Value, field: &str) -> Value {
    match field {
        "ok" => rc["may"].clone(),
        "must" => rc["must"].clone(),
        "hijack_ok" => rc["hijack_ok"].clone(),
        "answered_by" | "onpath" | "hijack_onpath" => json!(join(&rc[field])),
        _ => Value::Null,
    }
}

/// Give every difference one of CATEGORIES with the evidence that decided it.
pub fn categorize(rows: &mut [Row], obs: &Value) {
    let san = &obs["sanity"];
    let self_check_failed = san["filter_mismatch"] == true
        || san["listener_missing"] == true
        || san["conntrack_mismatch"] == true
        || san["lie_mismatch"] == true
        || san["hash_mismatch"] == true
        || san["probes"].as_object().is_some_and(|m| !m.is_empty());
    // replies-only conntrack on a network with stateful routers deliberately differs from the model
    let relaxed = obs["params"]["conntrack"] == "replies-only"
        && obs["stateful_routers"].as_array().is_some_and(|v| !v.is_empty());
    let mut first_route: Option<String> = None; // category of the first route difference
    for r in rows.iter_mut() {
        if r.agree {
            continue;
        }
        let rc = &obs["rechecks"][&r.key];
        let rv = if rc.is_null() { Value::Null } else { recheck_value(rc, r.field) };
        let (cat, note) = if obs["converged"] != true {
            let mut waiting: Vec<String> = obs["convergence"]
                .as_array()
                .into_iter()
                .flatten()
                .flat_map(|c| c["waiting"].as_array().cloned().unwrap_or_default())
                .filter_map(|x| x.as_str().map(String::from))
                .collect();
            waiting.sort();
            waiting.dedup();
            if waiting.is_empty() {
                ("timing", "routes still changing at the convergence limit".to_string())
            } else {
                ("lab problem", format!("OSPF adjacencies still missing after the limit on {waiting:?}"))
            }
        } else if obs["routes_stable"] != true {
            ("timing", "routes changed while observing".into())
        } else if r.kind == "route" {
            if san["cost_mismatch"] == true {
                ("lab problem", "configured OSPF cost differs from the network file".into())
            } else if r.field == "lie_next_hops" && san["lie_mismatch"] == true {
                ("lab problem", "prefix lie not set up as intended".into())
            } else {
                ("model bug", "converged FRR next hops differ from the predicted SPF next hops".into())
            }
        } else if relaxed {
            ("lab problem", "lab ran --conntrack replies-only on stateful routers, which is not the model's rule".into())
        } else if !rc.is_null() && rv == r.predicted {
            ("timing", format!("re-check gave {}, as predicted", cell(&rv)))
        } else if self_check_failed {
            ("lab problem", format!("lab self-check failed: {san}"))
        } else if let Some(c) = &first_route {
            (if c == "model bug" { "model bug" } else { "lab problem" }, format!("follows from the route differences ({c})"))
        } else {
            ("model bug", format!("persistent (re-check gave {}); lab converged and self-checks passed",
                                  if rc.is_null() { "n/a".into() } else { cell(&rv) }))
        };
        if r.kind == "route" && first_route.is_none() {
            first_route = Some(cat.to_string());
        }
        r.category = cat.into();
        r.note = note;
    }
}

pub fn check_summary(rows: &[Row]) -> Value {
    let sel: [(&str, fn(&Row) -> bool); 8] = [
        ("routes", |r| r.kind == "route"),
        ("reach_ok", |r| r.kind == "reach" && r.field == "ok"),
        ("reach_must", |r| r.kind == "reach" && r.field == "must"),
        ("answers", |r| r.field == "answered_by"),
        ("mgmt_ok", |r| r.kind == "mgmt" && r.field == "ok"),
        ("session_ok", |r| r.kind == "session" && r.field == "ok"),
        ("onpath", |r| r.kind == "session" && r.field == "onpath"),
        ("hijack", |r| r.field == "hijack_ok" || r.field == "hijack_onpath"),
    ];
    let mut out = Map::new();
    for (name, f) in sel {
        let rs: Vec<&Row> = rows.iter().filter(|r| f(r)).collect();
        out.insert(name.into(), json!({"checks": rs.len(), "agree": rs.iter().filter(|r| r.agree).count()}));
    }
    Value::Object(out)
}

/// The part of an observation that must be identical across repeats.
pub fn comparable(obs: &Value) -> Value {
    let pick = |m: &Value, f: &[&str]| -> Value {
        let mut out = Map::new();
        for (k, v) in m.as_object().into_iter().flatten() {
            out.insert(k.clone(), Value::Array(f.iter().map(|x| v[*x].clone()).collect()));
        }
        Value::Object(out)
    };
    json!({"routes": obs["routes"], "lie_routes": obs["lie_routes"],
           "reach": pick(&obs["reach"], &["may", "must", "answered_by", "hijack_ok"]),
           "mgmt": pick(&obs["mgmt"], &["may", "must", "address", "answered_by"]),
           "sessions": pick(&obs["sessions"], &["may", "must", "onpath", "answered_by", "hijack_onpath"])})
}
