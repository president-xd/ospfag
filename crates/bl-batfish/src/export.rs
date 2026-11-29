//! Our network model -> Cisco IOS configs (one per router) and Batfish host files (one host per
//! subnet). See baselines/batfish/README.md for every mapping decision.
//!
//! Addressing (fixed per network, so a changed network keeps the same addresses):
//!   link prefix (/29 or larger): link.a gets network+1, link.b gets network+2;
//!   subnet prefix: the router gets the last usable address (.254 in a /24), the subnet's
//!   representative host gets network+10 (network+1 if the prefix is smaller than /28);
//!   router loopback0: a /32 from the first 172.16-31.0.0/16 block that overlaps nothing;
//!   a missing prefix ("" in the file) is allocated: links get the first free /29 from 10.255.0.0,
//!   subnets the first free /24 from 10.0.0.0 (in file order; given prefixes are never moved).
//! Zones -> prefixes: a subnet zone is the prefixes of its subnets; INFRA is every link prefix and
//! every loopback (the addresses routers send from and are managed on).
//! Events: a withdrawal ("withdraw A B") makes A's interface on the link passive, so no adjacency
//! forms and neither end lists the link (the model's two-way check). A prefix lie ("prefix R S")
//! gives R two loopbacks, one per half of S's prefix, the one of the half with S's host using the
//! host's own address; OSPF advertises both halves (point-to-point loopbacks keep their mask), so
//! by longest-prefix match the traffic for S's host goes to R, which accepts it (R's filter lets
//! every packet for S's prefix in: the liar terminates the traffic, as in the model).

use ospfag::model::{port_of, Network, INFRA};
use serde_json::json;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::Ipv4Addr;

pub const ACL: &str = "OSPFAG-IN";
pub const MGMT_PORT: u16 = 2222;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Pfx {
    pub net: u32,
    pub len: u8,
}

pub fn ip(x: u32) -> String {
    Ipv4Addr::from(x).to_string()
}

impl Pfx {
    pub fn parse(s: &str) -> Result<Pfx, String> {
        let (a, l) = s.split_once('/').ok_or_else(|| format!("bad prefix {s:?}"))?;
        let a: Ipv4Addr = a.parse().map_err(|_| format!("bad prefix {s:?}"))?;
        let len: u8 = l.parse().map_err(|_| format!("bad prefix {s:?}"))?;
        if len > 32 {
            return Err(format!("bad prefix {s:?}"));
        }
        let p = Pfx { net: u32::from(a), len };
        if p.net & !p.mask() != 0 {
            return Err(format!("prefix {s} has host bits set"));
        }
        Ok(p)
    }
    pub fn mask(&self) -> u32 {
        if self.len == 0 { 0 } else { u32::MAX << (32 - self.len) }
    }
    pub fn bcast(&self) -> u32 {
        self.net | !self.mask()
    }
    pub fn overlaps(&self, o: &Pfx) -> bool {
        let m = if self.len < o.len { self.mask() } else { o.mask() };
        self.net & m == o.net & m
    }
    /// IOS ACL operand: "host A" or "A WILDCARD".
    pub fn acl(&self) -> String {
        if self.len == 32 { format!("host {}", ip(self.net)) } else { format!("{} {}", ip(self.net), ip(!self.mask())) }
    }
    pub fn text(&self) -> String {
        format!("{}/{}", ip(self.net), self.len)
    }
}

/// Names and addresses of one network; changes (costs, failures) keep them.
pub struct Layout {
    pub node: BTreeMap<String, String>, // router id -> Batfish node name (lower case)
    pub loopback: BTreeMap<String, u32>,
    pub link_if: Vec<[(String, u32); 2]>, // per link: (interface, address) on a and on b
    pub lan_if: BTreeMap<String, (String, u32)>, // subnet -> (router interface, router address)
    pub host: BTreeMap<String, (String, u32)>, // subnet -> (host name, host address)
    pub subnet_pfx: BTreeMap<String, Pfx>,
    pub link_pfx: Vec<Pfx>,
    pub zone_pfx: BTreeMap<String, Vec<Pfx>>,
    pub ip_owner: HashMap<u32, String>, // link interface address -> router id (next-hop mapping)
}

fn node_name(id: &str) -> Result<String, String> {
    if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err(format!("router id {id:?} is not a valid IOS hostname"));
    }
    Ok(id.to_ascii_lowercase())
}

impl Layout {
    pub fn new(net: &Network) -> Result<Layout, String> {
        let mut node = BTreeMap::new();
        let mut used: HashSet<String> = HashSet::new();
        for r in net.routers.keys() {
            let n = node_name(r)?;
            if n.starts_with("host-") || !used.insert(n.clone()) {
                return Err(format!("router id {r}: node name {n} is taken"));
            }
            node.insert(r.clone(), n);
        }
        // given prefixes first; missing ones ("" in the file) are allocated afterwards
        let mut all: Vec<(String, Pfx)> = Vec::new();
        for l in &net.links {
            if !l.prefix.is_empty() {
                let p = Pfx::parse(&l.prefix)?;
                if p.len > 30 {
                    return Err(format!("link {}-{}: prefix {} is too small for two addresses", l.a, l.b, l.prefix));
                }
                all.push((format!("link {}-{}", l.a, l.b), p));
            }
        }
        for s in net.subnets.values().filter(|s| !s.prefix.is_empty()) {
            let p = Pfx::parse(&s.prefix)?;
            if p.len > 30 {
                return Err(format!("subnet {}: prefix {} is too small for a router and a host", s.id, s.prefix));
            }
            all.push((format!("subnet {}", s.id), p));
        }
        for i in 0..all.len() {
            for j in i + 1..all.len() {
                if all[i].1.overlaps(&all[j].1) {
                    return Err(format!("{} and {} overlap", all[i].0, all[j].0));
                }
            }
        }
        // first free block of the given length at or after `start`
        let alloc = |all: &mut Vec<(String, Pfx)>, what: String, start: u32, len: u8| -> Pfx {
            let step = 1u32 << (32 - len);
            let mut p = Pfx { net: start, len };
            while all.iter().any(|(_, q)| q.overlaps(&p)) {
                p.net += step;
            }
            all.push((what, p));
            p
        };
        let mut link_pfx = Vec::new();
        for l in &net.links {
            link_pfx.push(if l.prefix.is_empty() {
                alloc(&mut all, format!("link {}-{}", l.a, l.b), u32::from(Ipv4Addr::new(10, 255, 0, 0)), 29)
            } else {
                Pfx::parse(&l.prefix)?
            });
        }
        let mut subnet_pfx = BTreeMap::new();
        for s in net.subnets.values() {
            let p = if s.prefix.is_empty() {
                alloc(&mut all, format!("subnet {}", s.id), u32::from(Ipv4Addr::new(10, 0, 0, 0)), 24)
            } else {
                Pfx::parse(&s.prefix)?
            };
            subnet_pfx.insert(s.id.clone(), p);
        }
        let base = (16..32u32)
            .map(|b| Pfx { net: (172 << 24) | (b << 16), len: 16 })
            .find(|c| all.iter().all(|(_, p)| !p.overlaps(c)))
            .ok_or("no free 172.16-31.0.0/16 block for loopbacks")?;
        if net.routers.len() > 65000 {
            return Err("too many routers for one loopback block".into());
        }
        let loopback: BTreeMap<String, u32> =
            net.routers.keys().enumerate().map(|(i, r)| (r.clone(), base.net + i as u32 + 1)).collect();

        let mut count: HashMap<String, usize> = HashMap::new();
        let mut link_if = Vec::new();
        let mut ip_owner = HashMap::new();
        for (l, p) in net.links.iter().zip(&link_pfx) {
            let mut side = |r: &str, addr: u32| {
                let k = count.entry(r.to_string()).or_insert(0);
                let name = format!("GigabitEthernet0/{}", *k);
                *k += 1;
                ip_owner.insert(addr, r.to_string());
                (name, addr)
            };
            let a = side(&l.a, p.net + 1);
            let b = side(&l.b, p.net + 2);
            link_if.push([a, b]);
        }
        let mut lan_count: HashMap<&str, usize> = HashMap::new();
        let mut lan_if = BTreeMap::new();
        let mut host = BTreeMap::new();
        for s in net.subnets.values() {
            let p = subnet_pfx[&s.id];
            let k = lan_count.entry(&s.router).or_insert(0);
            lan_if.insert(s.id.clone(), (format!("GigabitEthernet1/{}", *k), p.bcast() - 1));
            *k += 1;
            let hn: String = s.id.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' }).collect();
            let hn = format!("host-{hn}");
            if !used.insert(hn.clone()) {
                return Err(format!("subnet {}: host name {hn} is taken", s.id));
            }
            let h = if p.len <= 28 { p.net + 10 } else { p.net + 1 };
            host.insert(s.id.clone(), (hn, h));
        }
        let mut zone_pfx: BTreeMap<String, Vec<Pfx>> = BTreeMap::new();
        for s in net.subnets.values() {
            zone_pfx.entry(s.zone.clone()).or_default().push(subnet_pfx[&s.id]);
        }
        let mut infra = link_pfx.clone();
        infra.extend(loopback.values().map(|&a| Pfx { net: a, len: 32 }));
        zone_pfx.insert(INFRA.to_string(), infra);
        Ok(Layout { node, loopback, link_if, lan_if, host, subnet_pfx, link_pfx, zone_pfx, ip_owner })
    }

    /// The two (node, interface) ends of link i, for Batfish's deactivate_interfaces.
    pub fn link_ends(&self, net: &Network, i: usize) -> [(String, String); 2] {
        let l = &net.links[i];
        [(self.node[&l.a].clone(), self.link_if[i][0].0.clone()), (self.node[&l.b].clone(), self.link_if[i][1].0.clone())]
    }
}

fn dotted_mask(len: u8) -> String {
    ip(Pfx { net: 0, len }.mask())
}

/// The two halves of a subnet's prefix and their loopback addresses on a lying router: the half
/// with the subnet's host gets the host's address, the other half its first address.
pub fn lie_halves(lay: &Layout, subnet: &str) -> Result<[(Pfx, u32); 2], String> {
    let p = lay.subnet_pfx[subnet];
    if p.len >= 31 {
        return Err(format!("subnet {subnet}: prefix {} has no halves to advertise", p.text()));
    }
    let lo = Pfx { net: p.net, len: p.len + 1 };
    let hi = Pfx { net: p.net | (1 << (31 - p.len)), len: p.len + 1 };
    let host = lay.host[subnet].1;
    let addr = |h: &Pfx| if host & h.mask() == h.net { host } else { h.net + 1 };
    Ok([(lo, addr(&lo)), (hi, addr(&hi))])
}

/// IOS config of every router and the Batfish host file of every subnet, for the network as it is
/// (costs, up/down and withdrawals taken from `net`; names and addresses from `lay`), with an
/// optional prefix lie (lying router, victim subnet).
pub fn render(net: &Network, lay: &Layout, lie: Option<(&str, &str)>) -> Result<(Vec<(String, String)>, Vec<(String, String)>), String> {
    let mut configs = Vec::new();
    for (r, router) in &net.routers {
        let lo = lay.loopback[r];
        let lying = lie.filter(|(lr, _)| *lr == r.as_str()).map(|(_, s)| s);
        let mut c = String::new();
        c += "!\n";
        c += &format!("hostname {}\n!\n", lay.node[r]);
        // inbound filter, applied on every interface; see the README for why this order is exact
        c += &format!("ip access-list extended {ACL}\n");
        c += " permit ospf any any\n";
        if let Some(s) = lying {
            c += &format!(" permit ip any {}\n", lay.subnet_pfx[s].acl());
        }
        for z in &router.mgmt_from {
            for p in lay.zone_pfx.get(z).map(|v| v.as_slice()).unwrap_or(&[]) {
                c += &format!(" permit tcp {} host {} eq {MGMT_PORT}\n", p.acl(), ip(lo));
            }
        }
        c += &format!(" deny tcp any host {} eq {MGMT_PORT}\n", ip(lo));
        for a in net.acls.iter().filter(|a| &a.router == r) {
            let srcs = &lay.zone_pfx[&a.src_zone];
            let dsts = &lay.zone_pfx[&a.dst_zone];
            for sp in srcs {
                for dp in dsts {
                    if a.service == "*" {
                        c += &format!(" deny ip {} {}\n", sp.acl(), dp.acl());
                    } else {
                        c += &format!(" deny tcp {} {} eq {}\n", sp.acl(), dp.acl(), port_of(&a.service));
                    }
                }
            }
        }
        c += " permit ip any any\n!\n";
        c += &format!("interface Loopback0\n ip address {} 255.255.255.255\n ip ospf cost 1\n!\n", ip(lo));
        // (address, OSPF area): the loopback and the lie's halves are in the router's home area
        let home = net.home_area(r);
        let mut ospf_net = vec![(lo, home)];
        let mut passive = vec!["Loopback0".to_string()];
        if let Some(s) = lying {
            for (k, (h, a)) in lie_halves(lay, s)?.iter().enumerate() {
                let ifn = format!("Loopback{}", k + 1);
                c += &format!("interface {ifn}\n description prefix lie: half {} of subnet {s}\n", h.text());
                c += &format!(" ip address {} {}\n ip ospf network point-to-point\n ip ospf cost 1\n!\n", ip(*a), dotted_mask(h.len));
                ospf_net.push((*a, home));
                passive.push(ifn);
            }
        }
        for (i, l) in net.links.iter().enumerate() {
            let side = if &l.a == r { 0 } else if &l.b == r { 1 } else { continue };
            let (ifn, addr) = (&lay.link_if[i][side].0, lay.link_if[i][side].1);
            let cost = if side == 0 { l.cost_ab } else { l.cost_ba };
            c += &format!("interface {ifn}\n");
            c += &format!(" description link {}-{} to {}\n", l.a, l.b, l.other(r));
            c += &format!(" ip address {} {}\n", ip(addr), dotted_mask(lay.link_pfx[i].len));
            c += &format!(" ip access-group {ACL} in\n");
            c += " ip ospf network point-to-point\n";
            c += &format!(" ip ospf cost {cost}\n");
            c += if l.up { " no shutdown\n!\n" } else { " shutdown\n!\n" };
            ospf_net.push((addr, l.area));
            if l.withdrawn.iter().any(|w| w == r) {
                passive.push(ifn.clone()); // this router stops advertising the link
            }
        }
        for s in net.subnets.values().filter(|s| &s.router == r) {
            let (ifn, addr) = &lay.lan_if[&s.id];
            c += &format!("interface {ifn}\n");
            c += &format!(" description subnet {} zone {}\n", s.id, s.zone);
            c += &format!(" ip address {} {}\n", ip(*addr), dotted_mask(lay.subnet_pfx[&s.id].len));
            c += &format!(" ip access-group {ACL} in\n");
            c += " ip ospf cost 1\n no shutdown\n!\n";
            ospf_net.push((*addr, s.area));
            passive.push(ifn.clone());
        }
        c += &format!("router ospf 1\n router-id {}\n maximum-paths 32\n", ip(lo));
        for p in &passive {
            c += &format!(" passive-interface {p}\n");
        }
        for (a, area) in &ospf_net {
            c += &format!(" network {} 0.0.0.0 area {area}\n", ip(*a));
        }
        c += "!\nend\n";
        configs.push((format!("{}.cfg", lay.node[r]), c));
    }
    let mut hosts = Vec::new();
    for s in net.subnets.values() {
        let (hn, h) = &lay.host[&s.id];
        let p = lay.subnet_pfx[&s.id];
        let v = json!({"hostname": hn, "hostInterfaces": {"eth0": {"name": "eth0",
            "prefix": format!("{}/{}", ip(*h), p.len), "gateway": ip(lay.lan_if[&s.id].1)}}});
        hosts.push((format!("{hn}.json"), serde_json::to_string_pretty(&v).unwrap()));
    }
    Ok((configs, hosts))
}

/// Write a snapshot directory: configs/*.cfg and hosts/*.json.
pub fn write_snapshot(dir: &std::path::Path, net: &Network, lay: &Layout, lie: Option<(&str, &str)>) -> Result<(), String> {
    let (configs, hosts) = render(net, lay, lie)?;
    let _ = std::fs::remove_dir_all(dir);
    for (sub, files) in [("configs", &configs), ("hosts", &hosts)] {
        let d = dir.join(sub);
        std::fs::create_dir_all(&d).map_err(|e| format!("{}: {e}", d.display()))?;
        for (f, text) in files {
            std::fs::write(d.join(f), text).map_err(|e| format!("{f}: {e}"))?;
        }
    }
    Ok(())
}
