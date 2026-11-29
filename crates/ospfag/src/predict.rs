//! Lab predictions: routes, two-direction reach, must-reach, management access and on-path routers,
//! after optional changes. The JSON format is the one the lab driver compares against.
//!
//! Changes: "fail A B", "cost A B N", "withdraw A B" (link changes, applied first), and
//! "prefix R S" (router R advertises S's two /25 halves; by longest-prefix match every router sends
//! traffic for S to R, and R answers for every address in S). Under a prefix lie:
//!   * entries towards S have "ok": false (the real hosts are cut off), "hijacked_by": R, and
//!     "hijack_ok": whether a session with R works in both directions (R terminates the traffic, so
//!     no filter applies at R);
//!   * entries from S have "ok": false (replies to S go to R) and "hijacked_by": R;
//!   * sessions to S report "hijack_ok" and "hijack_onpath" (routers that see the client's traffic,
//!     R included); sessions from S have "ok": false.
//! Sources that cannot reach R keep normal routing (R's /25 routes are not in their tables).

use crate::engine::{Analyzer, Dst};
use crate::model::{self, parse_event, Event, Network, SERVICES};
use crate::reach::Group;
use serde_json::{json, Map, Value};

pub fn predict(net: &Network, specs: &[String]) -> Result<Value, String> {
    let mut net = net.clone();
    let mut hijack: Option<(String, String)> = None;
    for s in specs {
        match parse_event(&net, s)? {
            Event::Links(chs) => {
                for ch in chs {
                    net.apply(&ch);
                }
            }
            Event::Prefix(r, sn) => {
                if hijack.is_some() {
                    return Err("only one prefix lie at a time".into());
                }
                hijack = Some((r, sn));
            }
        }
    }
    let mut a = Analyzer::new(&net, "C0");
    let n = a.routers.len();
    let mut routes = Map::new();
    for u in 0..n {
        let mut row = Map::new();
        for t in 0..n {
            if t != u && a.routing.d(u, t) != model::INF {
                let mut v: Vec<&str> = a.routing.nh(u, t).iter().map(|&x| a.routers[x as usize].as_str()).collect();
                v.sort();
                row.insert(a.routers[t].clone(), json!(v));
            }
        }
        routes.insert(a.routers[u].clone(), Value::Object(row));
    }
    let hj = hijack.as_ref().map(|(r, s)| (a.router_index(r), s.clone()));
    let router_of = |net: &Network, a: &Analyzer, s: &str| a.router_index(&net.subnets[s].router);
    // a session from a client subnet to the liar, answered as an address in subnet s
    let hijack_eval = |a: &mut Analyzer, net: &Network, src: &str, r: usize, s: &str, svc: &str| {
        let sz = a.syms.get(&net.subnets[src].zone);
        let dz = a.syms.get(&net.subnets[s].zone);
        let sv = a.syms.get(svc);
        a.evaluate_group_direct(Group {
            src_router: false,
            sr: router_of(net, a, src),
            sz,
            dst_mgmt: false,
            dst_local: true,
            dr: r,
            dz,
            svc: sv,
        })
    };
    let subnets: Vec<String> = net.subnets.keys().cloned().collect();
    let mut reach = Vec::new();
    for s1 in &subnets {
        for s2 in &subnets {
            if s1 == s2 {
                continue;
            }
            let d = Dst::Sn(a.syms.get(s2));
            for (svc, port) in SERVICES {
                if svc == "mgmt" {
                    continue;
                }
                let r = a.predict_group(s1, d, svc);
                let mut e = json!({"src": s1, "dst": s2, "service": svc, "port": port, "fwd": r.fwd,
                                   "ret": r.ret, "ok": r.ok, "must": r.must});
                if let Some((hr, hs)) = &hj {
                    let (sr, dr) = (router_of(&net, &a, s1), router_of(&net, &a, s2));
                    if s2 == hs && a.routing.d(sr, *hr) != model::INF {
                        let h = hijack_eval(&mut a, &net, s1, *hr, hs, svc);
                        e = json!({"src": s1, "dst": s2, "service": svc, "port": port, "fwd": false, "ret": false,
                                   "ok": false, "must": false, "hijacked_by": a.routers[*hr], "hijack_ok": h.ok});
                    } else if s1 == hs && a.routing.d(dr, *hr) != model::INF {
                        e = json!({"src": s1, "dst": s2, "service": svc, "port": port, "fwd": r.fwd, "ret": false,
                                   "ok": false, "must": false, "hijacked_by": a.routers[*hr]});
                    }
                }
                reach.push(e);
            }
        }
    }
    let mut mgmt = Vec::new();
    for s1 in &subnets {
        for (rn, x) in &net.routers {
            if !x.mgmt_from.is_empty() {
                let ri = a.router_index(rn) as u32;
                let r = a.predict_group(s1, Dst::Mgmt(ri), "mgmt");
                let mut ok = r.ok;
                if let Some((hr, hs)) = &hj {
                    if s1 == hs && a.routing.d(ri as usize, *hr) != model::INF {
                        ok = false;
                    }
                }
                mgmt.push(json!({"src": s1, "router": rn, "port": 2222, "ok": ok}));
            }
        }
    }
    let mut sessions = Vec::new();
    for (i, s) in net.sessions.iter().enumerate() {
        let csn = net.hosts[&s.client].subnet.clone();
        let ssn = net.hosts[&s.server].subnet.clone();
        let d = Dst::Sn(a.syms.get(&ssn));
        let r = a.predict_group(&csn, d, &s.service);
        let mut on: Vec<&str> = r.onpath.iter().map(|&x| a.routers[x].as_str()).collect();
        on.sort();
        let port = SERVICES.iter().find(|(nm, _)| *nm == s.service).map(|x| x.1).unwrap_or(0);
        let mut e = json!({"index": i, "client": s.client, "server": s.server, "service": s.service,
                           "port": port, "ok": r.ok, "onpath": on});
        if let Some((hr, hs)) = &hj {
            if ssn == *hs && a.routing.d(router_of(&net, &a, &csn), *hr) != model::INF {
                let h = hijack_eval(&mut a, &net, &csn, *hr, hs, &s.service);
                let mut hon: Vec<&str> = h.onpath.iter().map(|&x| a.routers[x].as_str()).collect();
                hon.sort();
                e = json!({"index": i, "client": s.client, "server": s.server, "service": s.service, "port": port,
                           "ok": false, "onpath": [], "hijacked_by": a.routers[*hr], "hijack_ok": h.ok,
                           "hijack_onpath": hon});
            } else if csn == *hs && a.routing.d(router_of(&net, &a, &ssn), *hr) != model::INF {
                e = json!({"index": i, "client": s.client, "server": s.server, "service": s.service, "port": port,
                           "ok": false, "onpath": [], "hijacked_by": a.routers[*hr]});
            }
        }
        sessions.push(e);
    }
    Ok(json!({"network": net.name, "changes": specs, "routes": routes, "reach": reach, "mgmt": mgmt,
              "sessions": sessions}))
}
