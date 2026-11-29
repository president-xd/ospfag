//! Compare Batfish's answers with ospfag::predict, write compare.csv, summary.md and timing.csv.
//!
//! Checks per snapshot (base network and each change):
//!   route: for router u and every prefix owned by another router t (t's loopback and t's subnets),
//!          Batfish's OSPF next-hop routers at u == predict's routes[u][t] (both "none" if unreachable);
//!   reach: for every (source subnet, destination subnet, service), Batfish ok == predict ok, where
//!          Batfish ok = some forward trace ACCEPTED and some reverse trace ACCEPTED; fwd and ret are
//!          compared too (ret only where Batfish computed reverse traces, i.e. forward succeeded);
//!   mgmt:  the same for management (TCP 2222 to the router's loopback) from every subnet.
//! A trace counts as ACCEPTED only where it should end: a forward trace at the destination host
//! (or managed router), a reverse trace at the source host. Without lies every ACCEPTED trace ends
//! there; under a prefix lie a trace that the liar accepts is hijacked, not delivered. `ret` is
//! judged on the replies of delivered flows only.
//! Under a prefix lie "prefix R S" there are two more checks:
//!   hijack: for every source whose traffic for S goes to R, predict's hijack_ok (a session with R
//!           works both ways) == Batfish: some forward trace ACCEPTED at R and its reply ACCEPTED at
//!           the source;
//!   route:  for every router u other than R, Batfish's next hops for the lie half that holds S's
//!           host == predict's routes[u][R].

use crate::export::{ip, Layout};
use crate::Case;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::path::Path;
use std::time::Instant;

pub struct Row {
    pub change: String,
    pub check: &'static str,
    pub from: String,
    pub to: String,
    pub service: String,
    pub ours: String,
    pub batfish: String,
    pub agree: bool,
    pub fwd_agree: Option<bool>,
    pub ret_agree: Option<bool>,
    pub detail: String,
    pub cause: String,
}

#[derive(Default, Clone, Copy)]
pub struct Count {
    pub agree: usize,
    pub total: usize,
}

impl Count {
    fn add(&mut self, ok: bool) {
        self.total += 1;
        if ok {
            self.agree += 1;
        }
    }
    fn s(&self) -> String {
        format!("{}/{}", self.agree, self.total)
    }
}

pub struct SnapRes {
    pub change: String,
    pub route: Count,
    pub reach: Count,
    pub fwd: Count,
    pub ret: Count,
    pub mgmt: Count,
    pub hijack: Count,
    pub init_s: f64,
    pub routes_s: f64,
    pub reach_s: f64,
    pub questions: u64,
    pub flows: usize,
    pub traces: u64,
    pub splits: u64,
    pub capped: usize, // flows whose single-source answer reached maxTraces (must be 0)
    pub ours_s: f64,
    pub diag: String,
}

pub struct CaseRes {
    pub name: String,
    pub source: String,
    pub routers: usize,
    pub links: usize,
    pub subnets: usize,
    pub wall_s: f64,
    pub snaps: Vec<SnapRes>,
    pub rows: Vec<Row>,
}

impl CaseRes {
    pub fn line(&self) -> String {
        let mut t = [Count::default(); 4];
        for s in &self.snaps {
            for (i, c) in [s.route, s.reach, s.mgmt, s.fwd].iter().enumerate() {
                t[i].agree += c.agree;
                t[i].total += c.total;
            }
        }
        let bf: f64 = self.snaps.iter().map(|s| s.init_s + s.routes_s + s.reach_s).sum();
        format!("snapshots {}  routes {}  reach {}  mgmt {}  fwd {}  batfish {:.1} s (wall {:.1} s)",
                self.snaps.len(), t[0].s(), t[1].s(), t[2].s(), t[3].s(), bf, self.wall_s)
    }
}

fn disp_summary(d: &Value) -> String {
    match d.as_array() {
        None => "-".into(),
        Some(a) => {
            let mut m: BTreeMap<&str, usize> = BTreeMap::new();
            for x in a {
                *m.entry(x.as_str().unwrap_or("?")).or_insert(0) += 1;
            }
            m.iter().map(|(k, v)| if *v > 1 { format!("{k}x{v}") } else { k.to_string() }).collect::<Vec<_>>().join("+")
        }
    }
}

/// Some trace ACCEPTED at `node` (its last hop); None if Batfish computed no traces (it traces
/// replies only for forward traces that succeed).
fn accepted_at(d: &Value, hops: &Value, node: &str) -> Option<bool> {
    let d = d.as_array().filter(|a| !a.is_empty())?;
    let h = hops.as_array().map(|a| a.as_slice()).unwrap_or(&[]);
    Some(d.iter().enumerate().any(|(i, x)| {
        x.as_str() == Some("ACCEPTED") && h.get(i).and_then(|t| t.as_array()).and_then(|t| t.last()).and_then(|n| n.as_str()) == Some(node)
    }))
}

fn b(x: bool) -> &'static str {
    if x { "1" } else { "0" }
}

fn diag_of(snap: &Value) -> String {
    let Some(ps) = snap.get("parse_status").and_then(|x| x.as_array()) else { return String::new() };
    let passed = ps.iter().filter(|r| r["Status"].as_str() == Some("PASSED")).count();
    let mut sess: BTreeMap<String, usize> = BTreeMap::new();
    for r in snap["ospf_sessions"].as_array().into_iter().flatten() {
        *sess.entry(r["Session_Status"].as_str().unwrap_or("?").to_string()).or_insert(0) += 1;
    }
    let sess = sess.iter().map(|(k, v)| format!("{k} {v}")).collect::<Vec<_>>().join(", ");
    // "maximum-paths 32" is not supported by Batfish (ignored; see the README), so it is counted apart
    let count = |k: &str, text: &str| -> (usize, usize) {
        let a = snap[k].as_array().map(|a| a.as_slice()).unwrap_or(&[]);
        let mp = a.iter().filter(|r| r[text].as_str().is_some_and(|t| t.trim() == "maximum-paths 32")).count();
        (a.len() - mp, mp)
    };
    let (pw, pw_mp) = count("parse_warnings", "Text");
    let (ii, ii_mp) = count("init_issues", "Line_Text");
    format!("files parsed {passed}/{}; parse warnings {pw} (+{pw_mp} maximum-paths); init issues {ii} (+{ii_mp} maximum-paths); OSPF sessions: {sess}",
            ps.len())
}

pub fn compare_case(case: &Case, lay: &Layout, raw: &Value, wall: f64) -> Result<CaseRes, String> {
    let net = &case.net;
    let snaps_raw = raw["snapshots"].as_array().ok_or("raw: no snapshots")?;
    let mut specs: Vec<Option<&String>> = vec![None];
    specs.extend(case.changes.iter().map(Some));
    if snaps_raw.len() != specs.len() {
        return Err(format!("{}: {} snapshots answered, {} expected", case.name, snaps_raw.len(), specs.len()));
    }
    let mut rows = Vec::new();
    let mut snaps = Vec::new();
    for (spec, snap) in specs.iter().zip(snaps_raw) {
        let change = spec.map_or("base".to_string(), |s| s.clone());
        let spec_list: Vec<String> = spec.map(|s| vec![s.clone()]).unwrap_or_default();
        let t = Instant::now();
        let pred = ospfag::predict::predict(net, &spec_list)?;
        let ours_s = t.elapsed().as_secs_f64();
        let mut sr = SnapRes {
            change: change.clone(),
            route: Count::default(),
            reach: Count::default(),
            fwd: Count::default(),
            ret: Count::default(),
            mgmt: Count::default(),
            hijack: Count::default(),
            init_s: snap["init_s"].as_f64().unwrap_or(0.0),
            routes_s: snap["routes_s"].as_f64().unwrap_or(0.0),
            reach_s: snap["reach_s"].as_f64().unwrap_or(0.0),
            questions: snap["questions"].as_u64().unwrap_or(0),
            flows: 0,
            traces: snap["traces"].as_u64().unwrap_or(0),
            splits: snap["splits"].as_u64().unwrap_or(0),
            capped: snap["capped"].as_array().map_or(0, |a| a.len()),
            ours_s,
            diag: diag_of(snap),
        };
        // ---- routes
        let mut bf_nh: HashMap<(String, String), BTreeSet<String>> = HashMap::new();
        for r in snap["routes"].as_array().ok_or("raw: no routes")? {
            let node = r[0].as_str().unwrap_or("");
            let pfx = r[1].as_str().unwrap_or("").to_string();
            let proto = r[4].as_str().unwrap_or("");
            if !proto.starts_with("ospf") {
                continue;
            }
            let nhip = r[2].as_str().unwrap_or("");
            let nh = nhip.parse::<std::net::Ipv4Addr>().ok().and_then(|a| lay.ip_owner.get(&u32::from(a)));
            let nh = nh.cloned().unwrap_or_else(|| format!("?{nhip}"));
            bf_nh.entry((node.to_string(), pfx)).or_default().insert(nh);
        }
        let hops_of = |x: Option<&Value>| -> Option<Vec<String>> {
            x.and_then(|v| v.as_array()).map(|a| {
                let mut v: Vec<String> = a.iter().filter_map(|x| x.as_str().map(String::from)).collect();
                v.sort();
                v
            })
        };
        for u in net.routers.keys() {
            for t in net.routers.keys().filter(|t| *t != u) {
                // the loopback is in t's home area (routes[u][t]); with several areas a subnet's
                // route is predicted per subnet (subnet_routes), since it can be in another area
                let mut prefixes = vec![(format!("lo {t}"), format!("{}/32", ip(lay.loopback[t])), hops_of(pred["routes"][u].get(t)))];
                for s in net.subnets.values().filter(|s| &s.router == t) {
                    let ours = match pred.get("subnet_routes") {
                        Some(sr) => hops_of(sr[u].get(&s.id)),
                        None => hops_of(pred["routes"][u].get(t)),
                    };
                    prefixes.push((format!("subnet {}", s.id), lay.subnet_pfx[&s.id].text(), ours));
                }
                for (label, pfx, ours) in prefixes {
                    let bf: Option<Vec<String>> =
                        bf_nh.get(&(lay.node[u].clone(), pfx.clone())).map(|s| s.iter().cloned().collect());
                    let show = |x: &Option<Vec<String>>| x.as_ref().map_or("none".to_string(), |v| v.join(" "));
                    let agree = ours == bf;
                    sr.route.add(agree);
                    rows.push(Row { change: change.clone(), check: "route", from: u.clone(), to: format!("{label} {pfx}"),
                                    service: String::new(), ours: show(&ours), batfish: show(&bf), agree,
                                    fwd_agree: None, ret_agree: None, detail: String::new(), cause: String::new() });
                }
            }
        }
        let lie = spec.and_then(|s| crate::prefix_lie(s));
        if let Some((lr, ls)) = &lie {
            // routes for the lie half that holds the victim's host: towards the liar
            let (half, _) = crate::export::lie_halves(lay, ls)?.into_iter().find(|(h, _)| lay.host[ls].1 & h.mask() == h.net).unwrap();
            for u in net.routers.keys().filter(|u| *u != lr) {
                let ours: Option<Vec<String>> = pred["routes"][u].get(lr).and_then(|v| v.as_array()).map(|a| {
                    let mut v: Vec<String> = a.iter().filter_map(|x| x.as_str().map(String::from)).collect();
                    v.sort();
                    v
                });
                let bf: Option<Vec<String>> = bf_nh.get(&(lay.node[u].clone(), half.text())).map(|s| s.iter().cloned().collect());
                let show = |x: &Option<Vec<String>>| x.as_ref().map_or("none".to_string(), |v| v.join(" "));
                let agree = ours == bf;
                sr.route.add(agree);
                rows.push(Row { change: change.clone(), check: "route", from: u.clone(), to: format!("lie half {} at {lr}", half.text()),
                                service: String::new(), ours: show(&ours), batfish: show(&bf), agree,
                                fwd_agree: None, ret_agree: None, detail: String::new(), cause: String::new() });
            }
        }
        // ---- reach and mgmt
        let answers = &snap["answers"];
        // all answer rows of one source (Batfish may split one flow's traces over several rows)
        let find = |qid: &str, src: &str| -> Option<Vec<&Value>> {
            let want = ip(lay.host[src].1);
            let v: Vec<&Value> =
                answers[qid].as_array()?.iter().filter(|r| r["src_ip"].as_str() == Some(want.as_str())).collect();
            if v.is_empty() { None } else { Some(v) }
        };
        for (kind, list) in [("reach", &pred["reach"]), ("mgmt", &pred["mgmt"])] {
            for e in list.as_array().ok_or("predict: no reach")? {
                let src = e["src"].as_str().unwrap_or("");
                let (qid, to, svc) = if kind == "reach" {
                    let d = e["dst"].as_str().unwrap_or("");
                    let s = e["service"].as_str().unwrap_or("");
                    (format!("{d}|{s}"), d.to_string(), s.to_string())
                } else {
                    let r = e["router"].as_str().unwrap_or("");
                    (format!("mgmt|{r}"), r.to_string(), "mgmt".to_string())
                };
                let ok = e["ok"].as_bool().unwrap_or(false);
                let src_node = lay.host[src].0.clone();
                let dst_node = if kind == "reach" { lay.host[&to].0.clone() } else { lay.node[&to].clone() };
                let ours = if kind == "reach" {
                    format!("ok={} fwd={} ret={}", b(ok), b(e["fwd"].as_bool().unwrap_or(false)), b(e["ret"].as_bool().unwrap_or(false)))
                } else {
                    format!("ok={}", b(ok))
                };
                let (batfish, agree, fwd_agree, ret_agree, detail) = match find(&qid, src) {
                    None => ("no answer".to_string(), false, None, None, String::new()),
                    Some(rs) => {
                        sr.flows += 1;
                        let merged = |k: &str| -> Value {
                            Value::Array(rs.iter().flat_map(|r| r[k].as_array().cloned().unwrap_or_default()).collect())
                        };
                        let r = serde_json::json!({"fwd": merged("fwd"), "fwd_hops": merged("fwd_hops"), "ret": merged("ret"),
                                                   "ret_hops": merged("ret_hops")});
                        let bf_fwd = accepted_at(&r["fwd"], &r["fwd_hops"], &dst_node).unwrap_or(false);
                        // replies of the flows that reached the destination (under a prefix lie, a flow the
                        // liar accepted has replies too, but they are not replies of a delivered flow)
                        let delivered: Vec<&&Value> =
                            rs.iter().filter(|x| accepted_at(&x["fwd"], &x["fwd_hops"], &dst_node) == Some(true)).collect();
                        let bf_ret = if delivered.is_empty() {
                            None
                        } else {
                            Some(delivered.iter().any(|x| accepted_at(&x["ret"], &x["ret_hops"], &src_node) == Some(true)))
                        };
                        // ok: one row (forward traces and their reverse traces) succeeds both ways
                        let bf_ok = rs.iter().any(|x| {
                            accepted_at(&x["fwd"], &x["fwd_hops"], &dst_node) == Some(true)
                                && accepted_at(&x["ret"], &x["ret_hops"], &src_node) == Some(true)
                        });
                        if let (Some((lr, _)), Some(h_ok)) = (&lie, e["hijack_ok"].as_bool()) {
                            // the liar answers: forward accepted at the liar, its reply back at the source
                            let liar = &lay.node[lr];
                            let bf_h = rs.iter().any(|x| {
                                accepted_at(&x["fwd"], &x["fwd_hops"], liar) == Some(true)
                                    && accepted_at(&x["ret"], &x["ret_hops"], &src_node) == Some(true)
                            });
                            sr.hijack.add(h_ok == bf_h);
                            rows.push(Row { change: change.clone(), check: "hijack", from: src.to_string(), to: to.clone(),
                                            service: svc.clone(), ours: format!("hijack_ok={}", b(h_ok)),
                                            batfish: format!("hijack_ok={}", b(bf_h)), agree: h_ok == bf_h, fwd_agree: None,
                                            ret_agree: None, detail: String::new(), cause: String::new() });
                        }
                        let shown = if kind == "reach" {
                            format!("ok={} fwd={} ret={}", b(bf_ok), b(bf_fwd), bf_ret.map_or("-", b))
                        } else {
                            format!("ok={}", b(bf_ok))
                        };
                        let (fa, ra) = if kind == "reach" {
                            (Some(e["fwd"].as_bool() == Some(bf_fwd)), bf_ret.map(|x| e["ret"].as_bool() == Some(x)))
                        } else {
                            (None, None)
                        };
                        let detail = format!("fwd:{} ret:{}", disp_summary(&r["fwd"]), disp_summary(&r["ret"]));
                        (shown, ok == bf_ok, fa, ra, detail)
                    }
                };
                if kind == "reach" {
                    sr.reach.add(agree);
                    if let Some(x) = fwd_agree {
                        sr.fwd.add(x);
                    }
                    if let Some(x) = ret_agree {
                        sr.ret.add(x);
                    }
                } else {
                    sr.mgmt.add(agree);
                }
                rows.push(Row { change: change.clone(), check: if kind == "reach" { "reach" } else { "mgmt" },
                                from: src.to_string(), to, service: svc, ours, batfish, agree, fwd_agree, ret_agree,
                                detail, cause: String::new() });
            }
        }
        snaps.push(sr);
    }
    // A difference is flagged here; its cause is found by hand and recorded in the README.
    for r in rows.iter_mut() {
        if !(r.agree && r.fwd_agree != Some(false) && r.ret_agree != Some(false)) {
            r.cause = "UNEXPLAINED".into();
        }
    }
    Ok(CaseRes {
        name: case.name.clone(),
        source: case.source.clone(),
        routers: net.routers.len(),
        links: net.links.len(),
        subnets: net.subnets.len(),
        wall_s: wall,
        snaps,
        rows,
    })
}

fn csv(s: &str) -> String {
    if s.contains([',', '"', '\n']) { format!("\"{}\"", s.replace('"', "\"\"")) } else { s.to_string() }
}

fn opt(x: Option<bool>) -> &'static str {
    match x {
        None => "",
        Some(true) => "1",
        Some(false) => "0",
    }
}

pub fn write_reports(results: &[CaseRes], out: &Path, log: &str) -> Result<(), String> {
    let w = |name: &str, text: &str| std::fs::write(out.join(name), text).map_err(|e| format!("{name}: {e}"));
    // compare.csv: every check
    let mut c = String::from("network,change,check,from,to,service,ours,batfish,agree,fwd_agree,ret_agree,batfish_dispositions,cause\n");
    for r in results {
        for x in &r.rows {
            let _ = writeln!(c, "{},{},{},{},{},{},{},{},{},{},{},{},{}", csv(&r.name), csv(&x.change), x.check, csv(&x.from),
                             csv(&x.to), csv(&x.service), csv(&x.ours), csv(&x.batfish), b(x.agree), opt(x.fwd_agree),
                             opt(x.ret_agree), csv(&x.detail), csv(&x.cause));
        }
    }
    w("compare.csv", &c)?;
    // timing.csv
    let mut t = String::from("network,routers,links,subnets,change,batfish_init_s,batfish_routes_dataplane_s,batfish_reach_s,batfish_total_s,questions,splits,capped,flows,traces,ours_predict_s\n");
    for r in results {
        for s in &r.snaps {
            let _ = writeln!(t, "{},{},{},{},{},{:.3},{:.3},{:.3},{:.3},{},{},{},{},{},{:.6}", csv(&r.name), r.routers, r.links,
                             r.subnets, csv(&s.change), s.init_s, s.routes_s, s.reach_s, s.init_s + s.routes_s + s.reach_s,
                             s.questions, s.splits, s.capped, s.flows, s.traces, s.ours_s);
        }
    }
    w("timing.csv", &t)?;
    // summary.md
    let mut m = String::new();
    let _ = writeln!(m, "# BL5 (Batfish) comparison summary\n");
    let _ = writeln!(m, "Image `{}` (tag {}). Generated by `bl-batfish run`; every check is a row of `compare.csv`.\n",
                     crate::IMAGE, crate::IMAGE_TAG);
    let mut tot = [Count::default(); 6];
    let (mut nsnap, mut bf_s, mut ours_s) = (0usize, 0.0f64, 0.0f64);
    let _ = writeln!(m, "Columns: agreeing/total checks. `changed` = checks whose predicted value differs from the base");
    let _ = writeln!(m, "snapshot (and how many of those Batfish agrees with), which shows the comparison is not vacuous.\n");
    let _ = writeln!(m, "| network | routers/links/subnets | change | routes | reach ok | fwd | ret | mgmt | hijack | changed | Batfish s (init+dp/routes+reach) | questions | ours s |");
    let _ = writeln!(m, "|---|---|---|---|---|---|---|---|---|---|---|---|---|");
    let (mut ch_tot, mut ch_agree) = (0usize, 0usize);
    for r in results {
        let key = |x: &Row| (x.check, x.from.clone(), x.to.clone(), x.service.clone());
        let base: HashMap<(&str, String, String, String), &str> =
            r.rows.iter().filter(|x| x.change == "base").map(|x| (key(x), x.ours.as_str())).collect();
        for s in &r.snaps {
            let changed: Vec<&Row> = if s.change == "base" {
                Vec::new()
            } else {
                r.rows.iter().filter(|x| x.change == s.change && base.get(&key(x)).is_some_and(|o| *o != x.ours)).collect()
            };
            let changed_agree = changed.iter().filter(|x| x.cause.is_empty()).count();
            ch_tot += changed.len();
            ch_agree += changed_agree;
            let changed = if s.change == "base" { "-".to_string() } else { format!("{} ({})", changed.len(), changed_agree) };
            for (i, x) in [s.route, s.reach, s.fwd, s.ret, s.mgmt, s.hijack].iter().enumerate() {
                tot[i].agree += x.agree;
                tot[i].total += x.total;
            }
            nsnap += 1;
            bf_s += s.init_s + s.routes_s + s.reach_s;
            ours_s += s.ours_s;
            let hj = if s.hijack.total == 0 { "-".to_string() } else { s.hijack.s() };
            let _ = writeln!(m, "| {} | {}/{}/{} | {} | {} | {} | {} | {} | {} | {hj} | {} | {:.2}+{:.2}+{:.2} | {} | {:.4} |", r.name, r.routers,
                             r.links, r.subnets, s.change, s.route.s(), s.reach.s(), s.fwd.s(), s.ret.s(), s.mgmt.s(), changed,
                             s.init_s, s.routes_s, s.reach_s, s.questions, s.ours_s);
        }
    }
    let _ = writeln!(m, "| **all** ({} networks, {} snapshots) | | | **{}** | **{}** | **{}** | **{}** | **{}** | **{}** | **{} ({})** | {:.1} | | {:.3} |\n",
                     results.len(), nsnap, tot[0].s(), tot[1].s(), tot[2].s(), tot[3].s(), tot[4].s(), tot[5].s(), ch_tot, ch_agree, bf_s, ours_s);
    let (q, sp, cap): (u64, u64, usize) = results.iter().flat_map(|r| &r.snaps)
        .fold((0, 0, 0), |a, s| (a.0 + s.questions, a.1 + s.splits, a.2 + s.capped));
    let _ = writeln!(m, "Batfish questions asked: {q} bidirectionalTraceroute, each with maxTraces=100000 (+1 routes per snapshot);");
    let _ = writeln!(m, "{sp} chunks split because an answer reached maxTraces; flows possibly cut after splitting: {cap}.\n");
    let _ = writeln!(m, "## Batfish conversion checks (base snapshots)\n");
    for r in results {
        if let Some(s) = r.snaps.first() {
            let _ = writeln!(m, "- {} (`{}`): {}", r.name, r.source, s.diag);
        }
    }
    let _ = writeln!(m, "\n## Differences\n");
    let _ = writeln!(m, "An earlier run had 20 differences (gen_a64_random_s2, dc1 to inet), caused by Batfish's default maxTraces;");
    let _ = writeln!(m, "see `run1_differences_default_maxtraces.csv` and baselines/batfish/README.md. This run:\n");
    let mut by_cause: BTreeMap<&str, usize> = BTreeMap::new();
    let mut lines = String::new();
    for r in results {
        for x in r.rows.iter().filter(|x| !x.cause.is_empty()) {
            *by_cause.entry(x.cause.as_str()).or_insert(0) += 1;
            let _ = writeln!(lines, "| {} | {} | {} | {} | {} | {} | {} | {} | {} |", r.name, x.change, x.check, x.from, x.to,
                             x.service, x.ours, x.batfish, x.cause);
        }
    }
    if by_cause.is_empty() {
        let _ = writeln!(m, "None: every check agrees (routes, reach ok, fwd, ret where computed, mgmt, hijack).");
    } else {
        for (k, v) in &by_cause {
            let _ = writeln!(m, "- {v} rows: {k}");
        }
        let _ = writeln!(m, "\n| network | change | check | from | to | service | ours | batfish | cause |\n|---|---|---|---|---|---|---|---|---|");
        m.push_str(&lines);
    }
    let _ = writeln!(m, "\n## Corpus notes\n\n```\n{log}```");
    w("summary.md", &m)
}
