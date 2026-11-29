//! Parts C and D: grouped reach must equal a brute-force walk over every forwarding path, written
//! here independently from the rules in reach.rs. Covers normal groups, management groups, local
//! re-route (free routers), groups answered by a prefix-lying router (C4), and stateful routers
//! judged per connection (one forward and one return path; a stateful router must be on both or
//! on neither), as the real-router lab showed they behave.

use ospfag::engine::{Analyzer, Dst, Ep};
use ospfag::model::{from_value, Network, INFRA};
use ospfag::reach::Group;
use ospfag::routing::Routing;
use ospfag::testgen::random_network;
use serde_json::json;

struct Ctx<'a> {
    net: &'a Network,
    names: Vec<String>,
    zone: Vec<String>, // symbol names, by id
}

impl Ctx<'_> {
    fn z(&self, s: u32) -> &str {
        &self.zone[s as usize]
    }
    fn fwd_allowed(&self, g: &Group, u: usize) -> bool {
        if g.src_router && u == g.sr {
            return true;
        }
        if g.dst_local && u == g.dr {
            return true;
        }
        if g.dst_mgmt && u == g.dr {
            return self.net.routers[&self.names[u]].mgmt_from.iter().any(|z| z == self.z(g.sz));
        }
        let svc = self.z(g.svc);
        !self.net.acls.iter().any(|a| {
            a.router == self.names[u] && a.src_zone == self.z(g.sz) && a.dst_zone == self.z(g.dz) && (a.service == "*" || a.service == svc)
        })
    }
    /// Replies: no filter at the answering endpoint or a sending router, no filter at a stateful
    /// router (it passes replies of connections it saw; that is checked per connection below),
    /// otherwise the "*" rules of the reverse direction.
    fn ret_allowed(&self, g: &Group, u: usize) -> bool {
        if (g.dst_mgmt || g.dst_local) && u == g.dr {
            return true;
        }
        if g.src_router && u == g.sr {
            return true;
        }
        if self.net.routers[&self.names[u]].stateful {
            return true;
        }
        !self.net.acls.iter().any(|a| {
            a.router == self.names[u] && a.src_zone == self.z(g.dz) && a.dst_zone == self.z(g.sz) && a.service == "*"
        })
    }
    /// A router that keeps connection state for this traffic (not when it is the endpoint itself).
    fn stateful(&self, g: &Group, u: usize) -> bool {
        self.net.routers[&self.names[u]].stateful
            && !((g.dst_mgmt || g.dst_local) && u == g.dr)
            && !(g.src_router && u == g.sr)
    }
}

/// Every loop-free forwarding path from src to router dst (routing target dt), and whether some
/// branch dead-ends.
fn all_paths(r: &Routing, src: usize, dst: usize, dt: usize, free: Option<usize>) -> (Vec<Vec<usize>>, bool) {
    #[allow(clippy::too_many_arguments)]
    fn dfs(r: &Routing, u: usize, dst: usize, dt: usize, free: Option<usize>, path: &mut Vec<usize>, out: &mut Vec<Vec<usize>>,
           dead: &mut bool) {
        if u == dst {
            out.push(path.clone());
            return;
        }
        let hops: Vec<usize> =
            if Some(u) == free { r.adj[u].iter().map(|x| x.0).collect() } else { r.nh(u, dt).iter().map(|&x| x as usize).collect() };
        if hops.is_empty() && Some(u) != free {
            *dead = true;
        }
        for v in hops {
            if !path.contains(&v) {
                path.push(v);
                dfs(r, v, dst, dt, free, path, out, dead);
                path.pop();
            }
        }
    }
    let (mut out, mut dead) = (Vec::new(), false);
    dfs(r, src, dst, dt, free, &mut vec![src], &mut out, &mut dead);
    (out, dead)
}

/// (fwd, ret, ok, must, onpath), per connection: one forward path f and one return path r; the
/// connection works if f passes the filters for new traffic, r passes the reply filters, and the
/// stateful routers on f and on r are the same.
fn brute(c: &Ctx, r: &Routing, g: &Group, free: Option<usize>) -> (bool, bool, bool, bool, Vec<usize>) {
    let n = c.names.len();
    let sig = |p: &Vec<usize>| -> Vec<usize> {
        let mut v: Vec<usize> = p.iter().copied().filter(|&u| c.stateful(g, u)).collect();
        v.sort();
        v
    };
    let (fpaths, fdead) = all_paths(r, g.sr, g.dr, g.dt, free);
    let (rpaths, rdead) = all_paths(r, g.dr, g.sr, g.st, free);
    let good_f: Vec<&Vec<usize>> = fpaths.iter().filter(|p| p.iter().all(|&u| c.fwd_allowed(g, u))).collect();
    let good_r: Vec<&Vec<usize>> = rpaths.iter().filter(|p| p.iter().all(|&u| c.ret_allowed(g, u))).collect();
    let rsigs: Vec<Vec<usize>> = good_r.iter().map(|p| sig(p)).collect();
    let mut onpath_nodes = vec![false; n];
    let mut ok = false;
    for p in &good_f {
        if rsigs.contains(&sig(p)) {
            ok = true;
            for &u in p.iter() {
                onpath_nodes[u] = true;
            }
        }
    }
    let mut must = ok && !fdead && !rdead && good_f.len() == fpaths.len() && good_r.len() == rpaths.len();
    if must {
        let s0 = sig(&fpaths[0]);
        must = fpaths.iter().chain(rpaths.iter()).all(|p| sig(p) == s0);
    }
    let onpath = if ok { (0..n).filter(|&u| onpath_nodes[u]).collect() } else { Vec::new() };
    (!good_f.is_empty(), ok, ok, must, onpath)
}

fn check_network(net: &Network) -> usize {
    let mut a = Analyzer::new(net, "C2");
    let names = a.routers.clone();
    let mut groups = Vec::new();
    let subnets: Vec<String> = net.subnets.keys().cloned().collect();
    let mut eps: Vec<Ep> = subnets.iter().map(|s| Ep::Sn(a.syms.get(s))).collect();
    for (i, r) in names.iter().enumerate() {
        for z in net.router_zones(r) {
            eps.push(Ep::Rt(i as u32, a.syms.get(&z)));
        }
    }
    let mut dsts: Vec<Dst> = subnets.iter().map(|s| Dst::Sn(a.syms.get(s))).collect();
    dsts.extend((0..names.len()).map(|i| Dst::Mgmt(i as u32)));
    for &ep in &eps {
        for &d in &dsts {
            if let (Dst::Mgmt(r), Ep::Rt(s, _)) = (d, ep) {
                if r == s {
                    continue;
                }
            }
            let svcs: &[&str] = if matches!(d, Dst::Mgmt(_)) { &["mgmt"] } else { &["http", "db", "login", "ssh"] };
            for svc in svcs {
                let g = a.query_group(ep, d, svc);
                groups.push(g);
                if matches!(d, Dst::Sn(_)) {
                    // the same traffic, answered by a router that advertises a more-specific prefix
                    for liar in 0..names.len() {
                        if liar != g.dr {
                            groups.push(Group { dst_local: true, dr: liar, dt: a.routing.home(liar), ..g });
                        }
                    }
                }
            }
        }
    }
    groups.sort_by_key(|g| format!("{g:?}"));
    groups.dedup();
    let c = Ctx { net, names: names.clone(), zone: a.syms.names.clone() };
    let ctrl = a.ctrl.clone();
    let routing = a.routing.clone();
    for g in &groups {
        let res = a.evaluate_full(g, true);
        let (f, rt, ok, must, onpath) = brute(&c, &routing, g, None);
        assert_eq!((res.fwd, res.ok, res.must, &res.onpath), (f, ok, must, &onpath), "{}: {g:?}", net.name);
        if f {
            assert_eq!(res.ret, rt, "{}: {g:?}", net.name);
        }
        if !ok {
            let want: Vec<usize> = ctrl.iter().copied().filter(|&x| brute(&c, &routing, g, Some(x)).2).collect();
            let mut want = want;
            want.sort();
            assert_eq!(res.free_ok, want, "{}: free routers of {g:?}", net.name);
        }
    }
    groups.len()
}

#[test]
fn bfs_equals_brute_force() {
    let mut total = 0;
    for seed in 0..300 {
        total += check_network(&from_value(&random_network(seed, 6, true)).unwrap());
    }
    assert!(total > 90_000, "only {total} groups checked");
}

#[test]
fn bfs_equals_brute_force_with_areas() {
    let mut total = 0;
    for seed in 0..150 {
        let v = ospfag::testgen::with_areas(&random_network(seed, 6, true), seed);
        total += check_network(&from_value(&v).unwrap());
    }
    assert!(total > 40_000, "only {total} groups checked");
}

fn two_routers(acl: serde_json::Value) -> Network {
    from_value(&json!({"routers": [{"id": "R1"}, {"id": "R2"}], "links": [{"a": "R1", "b": "R2", "cost": 3}],
        "subnets": [{"id": "a", "zone": "A", "router": "R1"}, {"id": "b", "zone": "B", "router": "R2"}],
        "hosts": [{"id": "x", "subnet": "a"}, {"id": "y", "subnet": "b", "services": [{"name": "http"}]}],
        "acls": [acl], "attacker": "x", "goals": ["y"]}))
    .unwrap()
}

#[test]
fn reply_dropped_means_no_session() {
    // forward traffic allowed, replies dropped by a "*" rule in the other direction: no session
    for r in ["R1", "R2"] {
        let net = two_routers(json!({"router": r, "src_zone": "B", "dst_zone": "A", "service": "*"}));
        let mut a = Analyzer::new(&net, "C0");
        let g = a.query_group(Ep::Sn(a.syms.get("a")), Dst::Sn(a.syms.get("b")), "http");
        let res = a.evaluate_full(&g, false);
        assert!(res.fwd && !res.ret && !res.ok);
    }
}

#[test]
fn service_rule_does_not_drop_replies() {
    let net = two_routers(json!({"router": "R1", "src_zone": "B", "dst_zone": "A", "service": "http"}));
    let mut a = Analyzer::new(&net, "C0");
    let g = a.query_group(Ep::Sn(a.syms.get("a")), Dst::Sn(a.syms.get("b")), "http");
    assert!(a.evaluate_full(&g, false).ok);
}

#[test]
fn infra_zone_is_router_addresses() {
    let net = from_value(&random_network(5, 6, true)).unwrap();
    for r in net.routers.keys() {
        assert!(net.router_zones(r).iter().any(|z| z == INFRA));
    }
}
