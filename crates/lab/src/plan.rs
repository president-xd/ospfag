//! Address plan: names, addresses, zones, filters and link state taken from the network file.
//! No routing knowledge: next hops are only ever read from the real routers.

use crate::util::{in_net, ipstr, netstr, parse_ip, parse_net, safe, Res};
use ospfag::model::{Network, INFRA, SERVICES};
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub const PREFIX: &str = "ospfag-lab-";
pub const LABEL: &str = "ospfag.lab=1";
pub const MGMT_PORT: u16 = 2222;

/// Ports the probe hosts (and a lying router) listen on: every service except mgmt.
pub fn probe_ports() -> Vec<u16> {
    SERVICES.iter().filter(|(s, _)| *s != "mgmt").map(|x| x.1).collect()
}

/// Every service port, sorted (the "reply direction" test of a stateful router).
pub fn service_ports_sorted() -> Vec<u16> {
    let mut v: Vec<u16> = SERVICES.iter().map(|x| x.1).collect();
    v.sort();
    v
}

pub fn port_of(svc: &str) -> u16 {
    ospfag::model::port_of(svc)
}

pub fn n_router(r: &str) -> String {
    format!("{PREFIX}r-{}", safe(r))
}
pub fn n_side(r: &str) -> String {
    format!("{PREFIX}s-{}", safe(r))
}
pub fn n_probe(s: &str) -> String {
    format!("{PREFIX}h-{}", safe(s))
}
pub fn n_subnet(s: &str) -> String {
    format!("{PREFIX}n-{}", safe(s))
}
fn n_linknet(a: &str, b: &str) -> String {
    format!("{PREFIX}l-{}-{}", safe(a), safe(b))
}

/// The name a listener answers with.
pub fn host_name(subnet: &str) -> String {
    format!("host:{subnet}")
}
pub fn router_name(r: &str) -> String {
    format!("router:{r}")
}

/// How a stateful router treats packets conntrack calls INVALID (see lab/README.md).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Conntrack {
    /// Default, a real stateful firewall and the model's rule: accept ESTABLISHED/RELATED, drop
    /// INVALID in both directions.
    Strict,
    /// Not the model's rule: only replies (TCP source port = a service port) need state; forward
    /// packets the router cannot track pass (the model's retired rule before 2026-11-29).
    RepliesOnly,
}

impl Conntrack {
    pub fn name(self) -> &'static str {
        match self {
            Conntrack::Strict => "strict",
            Conntrack::RepliesOnly => "replies-only",
        }
    }
}

#[derive(Clone)]
pub struct LinkP {
    pub a: String,
    pub b: String,
    pub prefix: String,
    pub net: u32,
    pub len: u8,
    pub ip_a: String,
    pub ip_b: String,
    pub cost_a: i64,
    pub cost_b: i64,
    pub up: bool,
    pub withdrawn: BTreeSet<String>,
    pub dnet: String,
    /// OSPF area of the link.
    pub area: u32,
}

impl LinkP {
    pub fn has(&self, r: &str) -> bool {
        self.a == r || self.b == r
    }
    pub fn ip(&self, r: &str) -> &str {
        if r == self.a { &self.ip_a } else { &self.ip_b }
    }
    pub fn cost(&self, r: &str) -> i64 {
        if r == self.a { self.cost_a } else { self.cost_b }
    }
    pub fn other(&self, r: &str) -> &str {
        if r == self.a { &self.b } else { &self.a }
    }
    pub fn usable(&self) -> bool {
        self.up && self.withdrawn.is_empty()
    }
}

#[derive(Clone)]
pub enum IfKind {
    Link,
    Subnet,
}

#[derive(Clone)]
pub struct Iface {
    pub dnet: String,
    pub ip: String,
    pub kind: IfKind,
}

pub struct Plan {
    pub net: Network,
    pub routers: Vec<String>,
    pub rid: HashMap<String, String>,
    pub links: Vec<LinkP>,
    /// interface address -> router
    pub owner: HashMap<String, String>,
    pub ifaces: HashMap<String, Vec<Iface>>,
    pub gw: BTreeMap<String, String>,
    pub probe_ip: BTreeMap<String, String>,
    pub zone_pfx: HashMap<String, Vec<String>>,
    pub host_subnet: HashMap<String, String>,
    pub conntrack: Conntrack,
    /// Active prefix lie (router, subnet), set when the event is applied.
    pub lie: Option<(String, String)>,
    /// Several OSPF areas: each router then has a management address (its router id, /32) on a
    /// dummy interface in its home area, advertised in OSPF, as the model routes management traffic
    /// to a router's own addresses in its home area.
    pub multi_area: bool,
    /// Home area of each router (its lowest area).
    pub home: HashMap<String, u32>,
}

impl Plan {
    pub fn new(net: &Network, conntrack: Conntrack) -> Res<Plan> {
        let routers: Vec<String> = net.routers.keys().cloned().collect();
        let rid: HashMap<String, String> =
            routers.iter().enumerate().map(|(k, r)| (r.clone(), format!("1.0.{}.{}", (k + 1) / 256, (k + 1) % 256))).collect();
        let mut links = Vec::new();
        let mut owner = HashMap::new();
        let mut ifaces: HashMap<String, Vec<Iface>> = routers.iter().map(|r| (r.clone(), Vec::new())).collect();
        for l in &net.links {
            let (p, len) = parse_net(&l.prefix).map_err(|e| format!("link {}-{}: {e}", l.a, l.b))?;
            if len > 29 {
                return Err(format!("link {}-{}: prefix {} is too small (need /29 or larger)", l.a, l.b, l.prefix));
            }
            let (ia, ib) = (ipstr(p + 2), ipstr(p + 3));
            let dnet = n_linknet(&l.a, &l.b);
            owner.insert(ia.clone(), l.a.clone());
            owner.insert(ib.clone(), l.b.clone());
            ifaces.get_mut(&l.a).unwrap().push(Iface { dnet: dnet.clone(), ip: ia.clone(), kind: IfKind::Link });
            ifaces.get_mut(&l.b).unwrap().push(Iface { dnet: dnet.clone(), ip: ib.clone(), kind: IfKind::Link });
            links.push(LinkP {
                a: l.a.clone(),
                b: l.b.clone(),
                prefix: netstr(p, len),
                net: p,
                len,
                ip_a: ia,
                ip_b: ib,
                cost_a: l.cost_ab,
                cost_b: l.cost_ba,
                up: l.up,
                withdrawn: l.withdrawn.iter().cloned().collect(),
                dnet,
                area: l.area,
            });
        }
        let mut gw = BTreeMap::new();
        let mut probe_ip = BTreeMap::new();
        let mut zone_pfx: HashMap<String, Vec<String>> = HashMap::new();
        for (s, x) in &net.subnets {
            let (p, len) = parse_net(&x.prefix).map_err(|e| format!("subnet {s}: {e}"))?;
            if len > 24 {
                return Err(format!("subnet {s}: prefix {} must be /24 or larger (router .254, probe .10)", x.prefix));
            }
            let g = ipstr(p + 254);
            gw.insert(s.clone(), g.clone());
            probe_ip.insert(s.clone(), ipstr(p + 10));
            owner.insert(g.clone(), x.router.clone());
            ifaces.get_mut(&x.router).unwrap().push(Iface { dnet: n_subnet(s), ip: g, kind: IfKind::Subnet });
            zone_pfx.entry(x.zone.clone()).or_default().push(netstr(p, len));
        }
        let multi_area = net.multi_area();
        let mut infra: Vec<String> = links.iter().map(|l| l.prefix.clone()).collect();
        if multi_area {
            for (r, id) in &rid {
                owner.insert(id.clone(), r.clone());
                infra.push(format!("{id}/32"));
            }
            infra.sort();
        }
        zone_pfx.insert(INFRA.to_string(), infra);
        let home = routers.iter().map(|r| (r.clone(), net.home_area(r))).collect();
        let host_subnet = net.hosts.values().map(|h| (h.id.clone(), h.subnet.clone())).collect();
        Ok(Plan {
            net: net.clone(),
            routers,
            rid,
            links,
            owner,
            ifaces,
            gw,
            probe_ip,
            zone_pfx,
            host_subnet,
            conntrack,
            lie: None,
            multi_area,
            home,
        })
    }

    pub fn stateful(&self, r: &str) -> bool {
        self.net.routers[r].stateful
    }

    pub fn subnet_router(&self, s: &str) -> &str {
        &self.net.subnets[s].router
    }

    pub fn subnet_pfx(&self, s: &str) -> String {
        let (p, len) = parse_net(&self.net.subnets[s].prefix).unwrap();
        netstr(p, len)
    }

    pub fn link_between(&self, u: &str, v: &str) -> Res<usize> {
        self.links.iter().position(|l| l.has(u) && l.has(v) && u != v).ok_or_else(|| format!("no link {u}-{v}"))
    }

    /// Router ids of the OSPF neighbours r must have: usable links (up and not withdrawn).
    pub fn expected_neighbors(&self, r: &str) -> BTreeSet<String> {
        self.links.iter().filter(|l| l.has(r) && l.usable()).map(|l| self.rid[l.other(r)].clone()).collect()
    }

    /// The link of router r that contains address ip, if any.
    pub fn link_of_addr(&self, r: &str, ip: &str) -> Option<&LinkP> {
        let v = parse_ip(ip).ok()?;
        self.links.iter().find(|l| l.has(r) && in_net(v, l.net, l.len))
    }

    /// The two halves of subnet s that a prefix lie advertises: (prefix, address of the liar).
    pub fn lie_halves(&self, s: &str) -> [(String, String); 2] {
        let (p, len) = parse_net(&self.net.subnets[s].prefix).unwrap();
        let half = 1u32 << (32 - (len as u32 + 1));
        [
            (netstr(p, len + 1), format!("{}/{}", ipstr(p + 1), len + 1)),
            (netstr(p + half, len + 1), format!("{}/{}", ipstr(p + half + 1), len + 1)),
        ]
    }

    /// Filter rules of router r, in the exact form and order `iptables -S` prints them
    /// (INPUT chain before FORWARD).
    pub fn iptables_rules(&self, r: &str) -> Vec<String> {
        let mut rules = Vec::new();
        let x = &self.net.routers[r];
        if !x.mgmt_from.is_empty() {
            for z in &x.mgmt_from {
                for p in self.zone_pfx.get(z).map(|v| v.as_slice()).unwrap_or(&[]) {
                    rules.push(format!("-A INPUT -s {p} -p tcp -m tcp --dport {MGMT_PORT} -j ACCEPT"));
                }
            }
            rules.push(format!("-A INPUT -p tcp -m tcp --dport {MGMT_PORT} -j DROP"));
        }
        if x.stateful {
            rules.push("-A FORWARD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT".into());
            match self.conntrack {
                Conntrack::RepliesOnly => {
                    let ports: Vec<String> = service_ports_sorted().iter().map(|p| p.to_string()).collect();
                    rules.push(format!(
                        "-A FORWARD -p tcp -m conntrack --ctstate INVALID -m multiport --sports {} -j DROP",
                        ports.join(",")
                    ));
                }
                Conntrack::Strict => rules.push("-A FORWARD -m conntrack --ctstate INVALID -j DROP".into()),
            }
        }
        for a in &self.net.acls {
            if a.router != r {
                continue;
            }
            let m = if a.service == "*" { String::new() } else { format!(" -p tcp -m tcp --dport {}", port_of(&a.service)) };
            let none = Vec::new();
            for sp in self.zone_pfx.get(&a.src_zone).unwrap_or(&none) {
                for dp in self.zone_pfx.get(&a.dst_zone).unwrap_or(&none) {
                    rules.push(format!("-A FORWARD -s {sp} -d {dp}{m} -j DROP"));
                }
            }
        }
        rules
    }
}
