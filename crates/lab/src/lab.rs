//! The lab itself: build, configure, events, convergence, probes, captures and self-checks.

use crate::bird::{self, BirdIf, BIRD_CTL, BIRD_IMAGE};
use crate::plan::*;
use crate::util::*;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

pub const FRR_IMAGE: &str = "quay.io/frrouting/frr:10.4.1";
pub const NETSHOOT_IMAGE: &str = "nicolaka/netshoot:v0.14";
/// The probe agent (crates/lab/agent), a static musl binary built by build.rs.
const AGENT: &[u8] = include_bytes!(env!("OSPFAG_LAB_AGENT"));
const AGENT_PATH: &str = "/ospfag-agent";
const POLL: Duration = Duration::from_secs(2);
const CONVERGE_LIMIT: f64 = 120.0;
const STABLE_POLLS: u32 = 3;
/// Source-port blocks (per source probe): main checks, re-checks, on-path captures, re-captures.
pub const BASE_MAIN: u16 = 20000;
pub const BASE_RECHECK: u16 = 24000;
pub const BASE_CAPTURE: u16 = 28000;
pub const BASE_RECAPTURE: u16 = 30000;
pub const BLOCK: usize = 2000;
/// On-path captures always use 16 source ports x 3 tries (ECMP coverage needs many ports).
pub const CAPTURE_PORTS: usize = 16;
pub const CAPTURE_TRIES: u32 = 3;
/// Plain bridges without NAT and without a host address (see lab/README.md on --internal).
const NET_OPTS: [&str; 4] =
    ["-o", "com.docker.network.bridge.enable_ip_masquerade=false", "-o", "com.docker.network.bridge.inhibit_ipv4=true"];
const DAEMONS: &str = "ospfd=yes
vtysh_enable=yes
zebra_options=\"  -A 127.0.0.1 -s 90000000\"
mgmtd_options=\"  -A 127.0.0.1\"
ospfd_options=\"  -A 127.0.0.1\"
staticd_options=\"-A 127.0.0.1\"
";
/// ECMP hash: policy 3 (custom fields), fields = source and destination address, protocol,
/// source and destination port: 0x01 | 0x02 | 0x04 | 0x10 | 0x20 = 0x37 = 55 (/proc prints it in decimal).
const HASH_POLICY: &str = "3";
const HASH_FIELDS: &str = "55";
/// Dummy interface that carries a prefix lie.
pub const LIE_IF: &str = "lie0";
/// Dummy interface with a router's management address (networks with several areas only).
pub const MGMT_IF: &str = "mgmt0";

fn strs(v: &[String]) -> Vec<&str> {
    v.iter().map(|s| s.as_str()).collect()
}

fn jparse(s: &str) -> Option<Value> {
    serde_json::from_str(s).ok()
}

#[derive(Clone, Copy)]
pub struct Params {
    pub ports: usize,
    pub tries: u32,
    pub timeout_s: f64,
}

/// One router's state in a convergence poll.
pub struct RSnap {
    pub full: BTreeSet<String>,
    pub other: BTreeSet<String>,
    pub routes: Option<Value>,
}

pub type Snap = BTreeMap<String, RSnap>;

/// Answers of one probe check: for every source port, the name that answered (None: no answer).
pub struct ProbeRes {
    pub sports: Vec<u16>,
    pub answers: Vec<Option<String>>,
    pub errors: BTreeMap<String, usize>,
}

/// Which OSPF implementation runs on a router.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Impl {
    Frr,
    Bird,
}

impl Impl {
    pub fn name(self) -> &'static str {
        match self {
            Impl::Frr => "frr",
            Impl::Bird => "bird",
        }
    }
}

/// Implementation per router for a mode: "frr", "bird", or "mixed" (alternating by router order,
/// FRR first), an interoperability test.
pub fn impls_for(routers: &[String], mode: &str) -> Res<HashMap<String, Impl>> {
    let pick = |i: usize| match mode {
        "frr" => Ok(Impl::Frr),
        "bird" => Ok(Impl::Bird),
        "mixed" => Ok(if i % 2 == 0 { Impl::Frr } else { Impl::Bird }),
        x => Err(format!("--router-impl must be frr, bird or mixed, not {x}")),
    };
    routers.iter().enumerate().map(|(i, r)| pick(i).map(|m| (r.clone(), m))).collect()
}

pub struct Lab {
    pub p: Plan,
    cfg_dir: PathBuf,
    internal: bool,
    ifname: HashMap<String, String>,
    capture_no: AtomicUsize,
    pub last_snap: Option<Snap>,
    pub impls: HashMap<String, Impl>,
    /// Events applied so far, with the link state before each (for "retreat").
    undo: Vec<(String, Option<LinkP>)>,
}

impl Lab {
    pub fn new(p: Plan, cfg_dir: PathBuf, internal: bool, impls: HashMap<String, Impl>) -> Lab {
        Lab { p, cfg_dir, internal, ifname: HashMap::new(), capture_no: AtomicUsize::new(0), last_snap: None, impls,
              undo: Vec::new() }
    }

    fn imp(&self, r: &str) -> Impl {
        self.impls[r]
    }

    // ------------------------------------------------------------ BIRD helpers
    fn birdc(&self, r: &str, args: &[&str]) -> Res<String> {
        let name = n_router(r);
        let mut a = vec!["exec", name.as_str(), "birdc", "-s", BIRD_CTL];
        a.extend(args);
        docker(&a).map(|o| o.stdout)
    }

    /// BIRD configuration of router r from the current state of the plan (links, withdrawals, lie).
    pub fn bird_conf(&self, r: &str) -> String {
        let p = &self.p;
        let mut ifs = Vec::new();
        for l in p.links.iter().filter(|l| l.has(r) && !l.withdrawn.contains(r)) {
            ifs.push(BirdIf { name: self.ifn(l.ip(r)).to_string(), cost: Some(l.cost(r)), area: l.area });
        }
        for (s, x) in &p.net.subnets {
            if x.router == r {
                ifs.push(BirdIf { name: self.ifn(&p.gw[s]).to_string(), cost: None, area: x.area });
            }
        }
        if p.multi_area {
            ifs.push(BirdIf { name: MGMT_IF.to_string(), cost: None, area: p.home[r] });
        }
        if matches!(&p.lie, Some((lr, _)) if lr == r) {
            ifs.push(BirdIf { name: LIE_IF.to_string(), cost: None, area: p.home[r] });
        }
        bird::conf(&p.rid[r], &ifs)
    }

    /// Write the current BIRD configuration of r and make BIRD reload it.
    fn bird_reload(&self, r: &str) -> Res<String> {
        let conf = self.bird_conf(r);
        std::fs::write(self.cfg_dir.join(format!("{}.bird.conf", safe(r))), &conf).map_err(|e| e.to_string())?;
        put_files(&n_router(r), "/etc/bird", &[("bird.conf", conf.as_bytes(), 0o644)])?;
        let out = self.birdc(r, &["configure"])?;
        if !(out.contains("Reconfigured") || out.contains("Reconfiguration in progress") || out.contains("unchanged")) {
            return Err(format!("{r}: birdc configure: {}", out.trim()));
        }
        Ok(format!("{r}: wrote /etc/bird/bird.conf; birdc configure"))
    }

    fn ifn(&self, ip: &str) -> &str {
        &self.ifname[ip]
    }

    // ------------------------------------------------------------ build
    pub fn build(&mut self) -> Res<()> {
        teardown(true)?;
        std::fs::create_dir_all(&self.cfg_dir).map_err(|e| e.to_string())?;
        let mut nets: Vec<(String, String)> = self.p.links.iter().map(|l| (l.dnet.clone(), l.prefix.clone())).collect();
        for s in self.p.net.subnets.keys() {
            nets.push((n_subnet(s), self.p.subnet_pfx(s)));
        }
        let internal = self.internal;
        try_pmap(&nets, 6, |(n, p)| {
            let mut a = vec!["network", "create", "--driver", "bridge"];
            if internal {
                a.push("--internal");
            } else {
                a.extend(NET_OPTS);
            }
            a.extend(["--subnet", p, "--label", LABEL, n]);
            docker(&a).map(|_| ())
        })?;
        log(&format!(
            "created {} networks ({})",
            nets.len(),
            if internal { "internal" } else { "plain bridge, no NAT, no host address" }
        ));
        let routers = self.p.routers.clone();
        try_pmap(&routers, 8, |r| self.make_router(r))?;
        log(&format!("started {} routers and sidecars", routers.len()));
        let subnets: Vec<String> = self.p.net.subnets.keys().cloned().collect();
        try_pmap(&subnets, 8, |s| self.make_probe(s))?;
        log(&format!("started {} probe hosts", subnets.len()));
        let found = try_pmap(&routers, 8, |r| self.discover(r))?;
        for f in found {
            self.ifname.extend(f);
        }
        try_pmap(&routers, 8, |r| self.configure(r))?;
        log("routers configured, filters installed");
        Ok(())
    }

    fn make_router(&self, r: &str) -> Res<()> {
        let ifs = &self.p.ifaces[r];
        if ifs.is_empty() {
            return Err(format!("router {r} has no links and no subnets"));
        }
        let name = n_router(r);
        // ECMP: hash policy 3 with the 5-tuple fields hashes the packet's own addresses and ports.
        // Policy 1 would reuse the L4 hash the sender's socket put in the skb (kept across veth),
        // which Linux TCP re-randomizes on every SYN retransmission: one connection could then
        // change branch between retransmissions (seen in the lab, see lab/README.md).
        let mut a: Vec<String> = [
            "create", "--name", &name, "--hostname", &safe(r), "--privileged", "--label", LABEL,
            "--sysctl", "net.ipv4.ip_forward=1", "--sysctl", &format!("net.ipv4.fib_multipath_hash_policy={HASH_POLICY}"),
            "--sysctl", &format!("net.ipv4.fib_multipath_hash_fields={HASH_FIELDS}"),
            "--sysctl", "net.ipv4.conf.all.rp_filter=0", "--sysctl", "net.ipv4.conf.default.rp_filter=0",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        if self.p.stateful(r) {
            // a reply that arrives without the router having seen the forward packet is INVALID
            a.extend(["--sysctl".into(), "net.netfilter.nf_conntrack_tcp_loose=0".into()]);
        }
        let image = match self.imp(r) {
            Impl::Frr => FRR_IMAGE,
            Impl::Bird => BIRD_IMAGE,
        };
        a.extend(["--network".into(), ifs[0].dnet.clone(), "--ip".into(), ifs[0].ip.clone(), image.into()]);
        docker(&strs(&a))?;
        for f in &ifs[1..] {
            docker(&["network", "connect", "--ip", &f.ip, &f.dnet, &name])?;
        }
        match self.imp(r) {
            Impl::Frr => {
                let base = self.frr_conf(r, true);
                put_files(
                    &name,
                    "/etc/frr",
                    &[
                        ("daemons", DAEMONS.as_bytes(), 0o644),
                        ("vtysh.conf", b"service integrated-vtysh-config\n", 0o644),
                        ("frr.conf", base.as_bytes(), 0o644),
                    ],
                )?;
            }
            Impl::Bird => {
                put_files(&name, "/etc/bird", &[("bird.conf", bird::base_conf(&self.p.rid[r]).as_bytes(), 0o644)])?;
            }
        }
        docker(&["start", &name])?;
        let side = n_side(r);
        let rn = router_name(r);
        let mut a: Vec<String> = [
            "create", "--name", &side, "--label", LABEL, "--net", &format!("container:{name}"), "--cap-add", "NET_ADMIN",
            "--cap-add", "NET_RAW", NETSHOOT_IMAGE, AGENT_PATH, "serve", &rn,
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        if !self.p.net.routers[r].mgmt_from.is_empty() {
            a.push(MGMT_PORT.to_string());
        }
        docker(&strs(&a))?;
        put_files(&side, "/", &[("ospfag-agent", AGENT, 0o755)])?;
        docker(&["start", &side])?;
        Ok(())
    }

    fn make_probe(&self, s: &str) -> Res<()> {
        let name = n_probe(s);
        let ports: Vec<String> = probe_ports().iter().map(|p| p.to_string()).collect();
        let hn = host_name(s);
        let mut a: Vec<&str> = vec![
            "create", "--name", &name, "--hostname", "probe", "--label", LABEL, "--cap-add", "NET_ADMIN", "--network",
        ];
        let net = n_subnet(s);
        a.extend([net.as_str(), "--ip", &self.p.probe_ip[s], NETSHOOT_IMAGE, AGENT_PATH, "serve", &hn]);
        a.extend(strs(&ports));
        docker(&a)?;
        put_files(&name, "/", &[("ospfag-agent", AGENT, 0o755)])?;
        docker(&["start", &name])?;
        docker(&["exec", &name, "ip", "route", "replace", "default", "via", &self.p.gw[s]])?;
        Ok(())
    }

    /// Interface names by address (never assume eth order); drop Docker's default route; rp_filter off.
    fn discover(&self, r: &str) -> Res<Vec<(String, String)>> {
        let name = n_router(r);
        let out = docker(&["exec", &name, "ip", "-j", "addr", "show"])?.stdout;
        let v = jparse(&out).ok_or_else(|| format!("{r}: cannot parse ip -j addr"))?;
        let mut found = HashMap::new();
        for e in v.as_array().into_iter().flatten() {
            for a in e["addr_info"].as_array().into_iter().flatten() {
                if a["family"] == "inet" {
                    found.insert(a["local"].as_str().unwrap_or("").to_string(), e["ifname"].as_str().unwrap_or("").to_string());
                }
            }
        }
        let mut out = Vec::new();
        for f in &self.p.ifaces[r] {
            let n = found.get(&f.ip).ok_or_else(|| format!("{r}: address {} not found inside the container ({found:?})", f.ip))?;
            out.push((f.ip.clone(), n.clone()));
        }
        docker(&[
            "exec", &name, "sh", "-c",
            "ip route del default 2>/dev/null; for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 > $f; done",
        ])?;
        if self.p.multi_area {
            let sh = format!("ip link add {MGMT_IF} type dummy && ip addr add {}/32 dev {MGMT_IF} && ip link set {MGMT_IF} up",
                             self.p.rid[r]);
            docker(&["exec", &name, "sh", "-c", &sh])?;
        }
        Ok(out)
    }

    pub fn frr_conf(&self, r: &str, base: bool) -> String {
        let p = &self.p;
        let mut out: Vec<String> =
            vec!["frr defaults traditional".into(), format!("hostname {r}"), "log stdout informational".into(),
                 "service integrated-vtysh-config".into(), "!".into()];
        if !base {
            for l in p.links.iter().filter(|l| l.has(r)) {
                out.push(format!("interface {}", self.ifn(l.ip(r))));
                out.push(format!(" description link {}-{}", l.a, l.b));
                if !l.withdrawn.contains(r) {
                    out.push(format!(" ip ospf area {}", l.area));
                }
                out.push(" ip ospf network point-to-point".into());
                out.push(format!(" ip ospf cost {}", l.cost(r)));
                out.push("exit".into());
                out.push("!".into());
            }
            for (s, x) in &p.net.subnets {
                if x.router == r {
                    out.extend([format!("interface {}", self.ifn(&p.gw[s])), format!(" description subnet {s}"),
                                format!(" ip ospf area {}", x.area), " ip ospf passive".into(), "exit".into(), "!".into()]);
                }
            }
            if p.multi_area {
                out.extend([format!("interface {MGMT_IF}"), " description management address".into(),
                            format!(" ip ospf area {}", p.home[r]), " ip ospf passive".into(), "exit".into(), "!".into()]);
            }
        }
        out.extend(["router ospf".into(), format!(" ospf router-id {}", p.rid[r]), "exit".into(), "!".into(), "".into()]);
        out.join("\n")
    }

    fn ospf_interfaces(&self, r: &str) -> Value {
        match self.imp(r) {
            Impl::Frr => {
                let got = docker_nc(&["exec", &n_router(r), "vtysh", "-c", "show ip ospf interface json"])
                    .map(|o| o.stdout)
                    .unwrap_or_default();
                jparse(&got).map(|v| v["interfaces"].clone()).unwrap_or(Value::Null)
            }
            Impl::Bird => {
                let got = docker_nc(&["exec", &n_router(r), "birdc", "-s", BIRD_CTL, "show", "ospf", "interface"])
                    .map(|o| o.stdout)
                    .unwrap_or_default();
                bird::interfaces(&got)
            }
        }
    }

    fn configure(&self, r: &str) -> Res<()> {
        let p = &self.p;
        let name = n_router(r);
        let rules = p.iptables_rules(r);
        std::fs::write(self.cfg_dir.join(format!("{}.iptables", safe(r))), rules.join("\n") + "\n").map_err(|e| e.to_string())?;
        if self.imp(r) == Impl::Frr {
            let conf = self.frr_conf(r, false);
            std::fs::write(self.cfg_dir.join(format!("{}.frr.conf", safe(r))), &conf).map_err(|e| e.to_string())?;
            put_files(&name, "/etc/frr", &[("frr.conf", conf.as_bytes(), 0o644)])?;
        }
        let mut want: BTreeSet<String> =
            p.links.iter().filter(|l| l.has(r) && !l.withdrawn.contains(r)).map(|l| self.ifn(l.ip(r)).to_string()).collect();
        for (s, x) in &p.net.subnets {
            if x.router == r {
                want.insert(self.ifn(&p.gw[s]).to_string());
            }
        }
        let t0 = Instant::now();
        loop {
            // poll until the daemons took the configuration
            match self.imp(r) {
                Impl::Frr => {
                    docker_nc(&["exec", &name, "vtysh", "-f", "/etc/frr/frr.conf"])?;
                }
                Impl::Bird => {
                    self.bird_reload(r)?;
                }
            }
            let have: BTreeSet<String> = self.ospf_interfaces(r).as_object().map(|m| m.keys().cloned().collect()).unwrap_or_default();
            if want.is_subset(&have) {
                break;
            }
            if t0.elapsed().as_secs_f64() > 60.0 {
                return Err(format!("{r}: {} did not take the configuration (want {want:?}, have {have:?})", self.imp(r).name()));
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        for l in p.links.iter().filter(|l| l.has(r) && !l.up) {
            docker(&["exec", &name, "ip", "link", "set", self.ifn(l.ip(r)), "down"])?;
        }
        let mut restore = String::from("*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n");
        for x in &rules {
            restore.push_str(x);
            restore.push('\n');
        }
        restore.push_str("COMMIT\n");
        docker_in(&["exec", "-i", &n_side(r), "iptables-restore"], restore.as_bytes())?;
        Ok(())
    }

    // ------------------------------------------------------------ events
    fn vtysh_if(&self, r: &str, ifname: &str, cmd: &str) -> Res<()> {
        docker(&["exec", &n_router(r), "vtysh", "-c", "configure terminal", "-c", &format!("interface {ifname}"), "-c", cmd])
            .map(|_| ())
    }

    /// Apply one change at runtime ("cost A B N" | "fail A B" | "withdraw A B" | "prefix R S"),
    /// already validated by the model's parser. Returns the commands run, for the record.
    pub fn apply(&mut self, spec: &str) -> Res<Vec<String>> {
        let w: Vec<&str> = spec.split_whitespace().collect();
        let mut done = Vec::new();
        match w.as_slice() {
            ["cost", a, b, n] => {
                let i = self.p.link_between(a, b)?;
                self.undo.push((spec.to_string(), Some(self.p.links[i].clone())));
                let c: i64 = n.parse().map_err(|_| "bad cost")?;
                let l = &mut self.p.links[i];
                if l.a == *a { l.cost_a = c } else { l.cost_b = c }
                let ifn = self.ifn(self.p.links[i].ip(a)).to_string();
                match self.imp(a) {
                    Impl::Frr => {
                        self.vtysh_if(a, &ifn, &format!("ip ospf cost {c}"))?;
                        done.push(format!("{a}: interface {ifn}: ip ospf cost {c}"));
                    }
                    Impl::Bird => done.push(self.bird_reload(a)?),
                }
            }
            ["fail", a, b] => {
                let i = self.p.link_between(a, b)?;
                self.undo.push((spec.to_string(), Some(self.p.links[i].clone())));
                self.p.links[i].up = false;
                for r in [*a, *b] {
                    let ifn = self.ifn(self.p.links[i].ip(r)).to_string();
                    docker(&["exec", &n_router(r), "ip", "link", "set", &ifn, "down"])?;
                    done.push(format!("{r}: ip link set {ifn} down"));
                }
            }
            ["withdraw", a, b] => {
                let i = self.p.link_between(a, b)?;
                self.undo.push((spec.to_string(), Some(self.p.links[i].clone())));
                self.p.links[i].withdrawn.insert(a.to_string());
                let ifn = self.ifn(self.p.links[i].ip(a)).to_string();
                match self.imp(a) {
                    Impl::Frr => {
                        let cmd = format!("no ip ospf area {}", self.p.links[i].area);
                        self.vtysh_if(a, &ifn, &cmd)?;
                        done.push(format!("{a}: interface {ifn}: {cmd}"));
                    }
                    Impl::Bird => done.push(self.bird_reload(a)?),
                }
            }
            ["prefix", r, s] => {
                self.undo.push((spec.to_string(), None));
                done = self.apply_lie(r, s)?
            }
            _ => return Err(format!("bad change: {spec:?}")),
        }
        log(&format!("applied event: {spec}"));
        std::fs::write(self.cfg_dir.join("event.txt"), done.join("\n") + "\n").map_err(|e| e.to_string())?;
        Ok(done)
    }

    /// Prefix lie: R advertises S's two halves as OSPF stubs (a passive dummy interface) and
    /// answers for every address of S (AnyIP local routes); its sidecar answers on every service port.
    /// The kernel keeps the local and main tables in one trie (no custom ip rules), so a local
    /// route only wins against main routes of the same or a shorter prefix: besides the local S
    /// route, the two halves get local routes too, or the dummy's own /25 routes would win.
    fn apply_lie(&mut self, r: &str, s: &str) -> Res<Vec<String>> {
        let [(h0, a0), (h1, a1)] = self.p.lie_halves(s);
        let sp = self.p.subnet_pfx(s);
        let sh = format!(
            "ip link add {LIE_IF} type dummy && ip addr add {a0} dev {LIE_IF} && ip addr add {a1} dev {LIE_IF} && \
             ip link set {LIE_IF} up && ip route add local {sp} dev lo && ip route add local {h0} dev lo && \
             ip route add local {h1} dev lo"
        );
        docker(&["exec", &n_router(r), "sh", "-c", &sh])?;
        self.p.lie = Some((r.to_string(), s.to_string()));
        let ospf_cmd = match self.imp(r) {
            Impl::Frr => {
                // the lie's prefixes are in the liar's home area (as in the model)
                let cmd = format!("ip ospf area {}", self.p.home[r]);
                self.vtysh_if(r, LIE_IF, &cmd)?;
                self.vtysh_if(r, LIE_IF, "ip ospf passive")?;
                format!("{r}: interface {LIE_IF}: {cmd}; ip ospf passive")
            }
            Impl::Bird => self.bird_reload(r)?,
        };
        let side = n_side(r);
        let rn = router_name(r);
        let ports: Vec<String> = probe_ports().iter().map(|p| p.to_string()).collect();
        let mut a = vec!["exec", "-d", side.as_str(), AGENT_PATH, "serve", rn.as_str()];
        a.extend(strs(&ports));
        docker(&a)?;
        let t0 = Instant::now();
        while !self.missing_listeners(&side, &probe_ports())?.is_empty() {
            if t0.elapsed().as_secs_f64() > 20.0 {
                return Err(format!("{r}: lie listeners did not start"));
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        Ok(vec![format!("{r}: {sh}"), ospf_cmd, format!("{r} (sidecar): {AGENT_PATH} serve {rn} {}", ports.join(" "))])
    }

    /// Undo the last applied event exactly ("retreat": the attacker stops lying, or a failed link
    /// comes back). The plan returns to the state before that event.
    pub fn retreat(&mut self) -> Res<(String, Vec<String>)> {
        let (spec, old) = self.undo.pop().ok_or("retreat without an earlier event")?;
        let w: Vec<&str> = spec.split_whitespace().collect();
        let mut done = Vec::new();
        match w.as_slice() {
            ["cost", a, b, _] => {
                let i = self.p.link_between(a, b)?;
                self.p.links[i] = old.unwrap();
                let c = self.p.links[i].cost(a);
                let ifn = self.ifn(self.p.links[i].ip(a)).to_string();
                match self.imp(a) {
                    Impl::Frr => {
                        self.vtysh_if(a, &ifn, &format!("ip ospf cost {c}"))?;
                        done.push(format!("{a}: interface {ifn}: ip ospf cost {c}"));
                    }
                    Impl::Bird => done.push(self.bird_reload(a)?),
                }
            }
            ["fail", a, b] => {
                let i = self.p.link_between(a, b)?;
                self.p.links[i] = old.unwrap();
                for r in [*a, *b] {
                    let ifn = self.ifn(self.p.links[i].ip(r)).to_string();
                    docker(&["exec", &n_router(r), "ip", "link", "set", &ifn, "up"])?;
                    done.push(format!("{r}: ip link set {ifn} up"));
                }
            }
            ["withdraw", a, b] => {
                let i = self.p.link_between(a, b)?;
                self.p.links[i] = old.unwrap();
                let ifn = self.ifn(self.p.links[i].ip(a)).to_string();
                match self.imp(a) {
                    Impl::Frr => {
                        let cmd = format!("ip ospf area {}", self.p.links[i].area);
                        self.vtysh_if(a, &ifn, &cmd)?;
                        done.push(format!("{a}: interface {ifn}: {cmd}"));
                    }
                    Impl::Bird => done.push(self.bird_reload(a)?),
                }
            }
            ["prefix", r, s] => {
                let [(h0, _), (h1, _)] = self.p.lie_halves(s);
                let sp = self.p.subnet_pfx(s);
                self.p.lie = None;
                if self.imp(r) == Impl::Bird {
                    done.push(self.bird_reload(r)?);
                }
                let sh = format!(
                    "ip route del local {sp} dev lo && ip route del local {h0} dev lo && ip route del local {h1} dev lo && ip link del {LIE_IF}"
                );
                docker(&["exec", &n_router(r), "sh", "-c", &sh])?;
                done.push(format!("{r}: {sh}"));
            }
            _ => return Err(format!("cannot retreat from {spec:?}")),
        }
        log(&format!("retreat from: {spec}"));
        std::fs::write(self.cfg_dir.join("retreat.txt"), done.join("\n") + "\n").map_err(|e| e.to_string())?;
        Ok((spec, done))
    }

    fn missing_listeners(&self, container: &str, ports: &[u16]) -> Res<Vec<u16>> {
        let ss = docker(&["exec", container, "ss", "-ltnH"])?.stdout;
        Ok(ports.iter().copied().filter(|pt| !ss.contains(&format!(":{pt} "))).collect())
    }

    // ------------------------------------------------------------ convergence
    fn snap_router(&self, r: &str) -> RSnap {
        let nb_cmd = match self.imp(r) {
            Impl::Frr => "vtysh -c \"show ip ospf neighbor json\"".to_string(),
            Impl::Bird => format!("birdc -s {BIRD_CTL} show ospf neighbors"),
        };
        let out = docker_full(
            &["exec", &n_router(r), "sh", "-c", &format!("{nb_cmd}; echo @@@; ip -j route show")],
            None,
            false,
            Duration::from_secs(60),
        )
        .map(|o| o.stdout)
        .unwrap_or_default();
        let (a, b) = out.split_once("@@@").unwrap_or(("", ""));
        if self.imp(r) == Impl::Bird {
            let (full, other) = bird::neighbors(a);
            let other = other.difference(&full).cloned().collect();
            return RSnap { full, other, routes: jparse(b.trim()) };
        }
        let nb = jparse(a).map(|v| v["neighbors"].clone()).unwrap_or(Value::Null);
        let routes = jparse(b.trim());
        let (mut full, mut other) = (BTreeSet::new(), BTreeSet::new());
        if let Some(m) = nb.as_object() {
            for (rid, entries) in m {
                let list: Vec<&Value> = match entries {
                    Value::Array(x) => x.iter().collect(),
                    x => vec![x],
                };
                for e in list {
                    let st = e["nbrState"].as_str().or(e["state"].as_str()).unwrap_or("");
                    if st.starts_with("Full") || e["converged"] == "Full" {
                        full.insert(rid.clone());
                    } else {
                        other.insert(rid.clone());
                    }
                }
            }
        }
        let other = other.difference(&full).cloned().collect();
        RSnap { full, other, routes }
    }

    pub fn snapshot(&self) -> Snap {
        let rs = pmap(&self.p.routers, 12, |r| self.snap_router(r));
        self.p.routers.iter().cloned().zip(rs).collect()
    }

    /// Routers whose kernel table still lacks a route to some subnet that is reachable through the
    /// OSPF adjacencies observed in this snapshot (and to the lie halves while a lie is active).
    /// It uses only what the routers report and the subnet attachments of the file, never the
    /// model's prediction. Needed because BIRD installs its routes some seconds after its
    /// neighbours reach Full, so "routes unchanged for a few polls" alone can hold on an empty table.
    fn routes_incomplete(&self, snap: &Snap) -> BTreeSet<String> {
        let p = &self.p;
        let by_rid: HashMap<&str, &str> = p.rid.iter().map(|(r, id)| (id.as_str(), r.as_str())).collect();
        let mut adj: HashMap<&str, Vec<&str>> = HashMap::new();
        for r in &p.routers {
            for id in &snap[r].full {
                if let Some(o) = by_rid.get(id.as_str()) {
                    adj.entry(r.as_str()).or_default().push(o);
                    adj.entry(o).or_default().push(r.as_str());
                }
            }
        }
        let mut out = BTreeSet::new();
        for r in &p.routers {
            let mut seen: BTreeSet<&str> = [r.as_str()].into();
            let mut stack = vec![r.as_str()];
            while let Some(u) = stack.pop() {
                for v in adj.get(u).into_iter().flatten() {
                    if seen.insert(v) {
                        stack.push(v);
                    }
                }
            }
            let have: BTreeSet<String> = snap[r]
                .routes
                .as_ref()
                .and_then(|v| v.as_array())
                .into_iter()
                .flatten()
                .filter_map(|e| e["dst"].as_str().map(String::from))
                .collect();
            let mut want: Vec<String> =
                p.net.subnets.iter().filter(|(_, x)| seen.contains(x.router.as_str())).map(|(s, _)| p.subnet_pfx(s)).collect();
            if let Some((lr, ls)) = &p.lie {
                if seen.contains(lr.as_str()) && lr != r {
                    want.extend(p.lie_halves(ls).into_iter().map(|(h, _)| h));
                }
            }
            if want.iter().any(|w| !have.contains(w)) {
                out.insert(r.clone());
            }
        }
        out
    }

    pub fn converge(&mut self, phase: &str) -> Value {
        let t0 = Instant::now();
        let mut prev: Option<Vec<Option<Value>>> = None;
        let (mut stable, mut polls) = (0u32, 0u32);
        loop {
            let tp = Instant::now();
            let snap = self.snapshot();
            polls += 1;
            let incomplete = self.routes_incomplete(&snap);
            let bad: Vec<String> = self
                .p
                .routers
                .iter()
                .filter(|r| {
                    let s = &snap[*r];
                    s.full != self.p.expected_neighbors(r) || !s.other.is_empty() || s.routes.is_none() || incomplete.contains(*r)
                })
                .cloned()
                .collect();
            let routes: Vec<Option<Value>> = self.p.routers.iter().map(|r| snap[r].routes.clone()).collect();
            stable = if bad.is_empty() && prev.as_ref() == Some(&routes) { stable + 1 } else { 0 };
            prev = Some(routes);
            let el = t0.elapsed().as_secs_f64();
            if polls == 1 || stable > 0 || polls % 5 == 0 {
                log(&format!("  [{phase}] poll {polls} t={el:.1}s routers not Full/expected: {} stable polls: {stable}", bad.len()));
            }
            if bad.is_empty() && stable >= STABLE_POLLS {
                log(&format!("converged ({phase}) after {el:.1} s, {polls} polls"));
                self.last_snap = Some(snap);
                return json!({"phase": phase, "converged": true, "seconds": (el * 10.0).round() / 10.0, "polls": polls});
            }
            if el > CONVERGE_LIMIT {
                log(&format!("NOT converged ({phase}) after {el:.1} s; routers still waiting: {bad:?}"));
                self.last_snap = Some(snap);
                return json!({"phase": phase, "converged": false, "seconds": (el * 10.0).round() / 10.0, "polls": polls,
                              "waiting": bad});
            }
            std::thread::sleep(POLL.saturating_sub(tp.elapsed()));
        }
    }

    // ------------------------------------------------------------ observation helpers
    fn gateways(entry: Option<&Value>) -> Vec<String> {
        let Some(e) = entry else { return Vec::new() };
        if let Some(g) = e["gateway"].as_str() {
            return vec![g.to_string()];
        }
        e["nexthops"].as_array().into_iter().flatten().filter_map(|h| h["gateway"].as_str().map(String::from)).collect()
    }

    fn route_entry<'a>(snap: &'a Snap, r: &str, prefix: &str) -> Option<&'a Value> {
        snap[r].routes.as_ref()?.as_array()?.iter().find(|e| e["dst"] == prefix)
    }

    fn hops_names(&self, snap: &Snap, u: &str, prefix: &str) -> Vec<String> {
        let gws = Self::gateways(Self::route_entry(snap, u, prefix));
        let set: BTreeSet<String> = gws.iter().map(|g| self.p.owner.get(g).cloned().unwrap_or(format!("?{g}"))).collect();
        set.into_iter().collect()
    }

    pub fn observed_routes(&self, snap: &Snap) -> Value {
        let mut out = Map::new();
        for u in &self.p.routers {
            let mut row = Map::new();
            for (s, x) in &self.p.net.subnets {
                if x.router != *u {
                    row.insert(s.clone(), json!(self.hops_names(snap, u, &self.p.subnet_pfx(s))));
                }
            }
            out.insert(u.clone(), Value::Object(row));
        }
        Value::Object(out)
    }

    /// Under a prefix lie: next hops of the two halves on every router except the liar.
    pub fn observed_lie_routes(&self, snap: &Snap) -> Option<Value> {
        let (r, s) = self.p.lie.as_ref()?;
        let halves = self.p.lie_halves(s);
        let mut out = Map::new();
        for u in self.p.routers.iter().filter(|u| *u != r) {
            let mut row = Map::new();
            for (h, _) in &halves {
                row.insert(h.clone(), json!(self.hops_names(snap, u, h)));
            }
            out.insert(u.clone(), Value::Object(row));
        }
        Some(Value::Object(out))
    }

    /// Router address facing the source: its .254 if the source subnet is its own, else the address
    /// on the interface of r's (lowest) real next hop towards the source subnet.
    pub fn mgmt_address(&self, r: &str, src: &str, snap: &Snap) -> (String, String) {
        if self.p.multi_area {
            return (self.p.rid[r].clone(), format!("management address on {MGMT_IF} (home area {})", self.p.home[r]));
        }
        if self.p.subnet_router(src) == r {
            return (self.p.gw[src].clone(), format!("subnet {src}"));
        }
        let mut hops: Vec<u32> = Self::gateways(Self::route_entry(snap, r, &self.p.subnet_pfx(src)))
            .iter()
            .filter_map(|g| parse_ip(g).ok())
            .collect();
        hops.sort();
        if let Some(h) = hops.first() {
            if let Some(l) = self.p.link_of_addr(r, &ipstr(*h)) {
                return (l.ip(r).to_string(), format!("link {}-{}", l.a, l.b));
            }
        }
        let first = self.p.ifaces[r].iter().find(|f| matches!(f.kind, IfKind::Link));
        match first {
            Some(f) => (f.ip.clone(), "no route to source: first link address".into()),
            None => (self.p.gw.values().next().cloned().unwrap_or_default(), "router without links".into()),
        }
    }

    /// items: (key, src subnet, dst address, port). Every source probe runs its checks at the same
    /// time; probes run one after another.
    pub fn run_probes(&self, items: &[(String, String, String, u16)], base: u16, nports: usize, tries: u32, timeout_s: f64)
        -> Res<HashMap<String, ProbeRes>> {
        let mut by_src: BTreeMap<&str, Vec<(usize, Vec<u16>)>> = BTreeMap::new();
        for (i, (_, src, _, _)) in items.iter().enumerate() {
            let lst = by_src.entry(src.as_str()).or_default();
            if (lst.len() + 1) * nports > BLOCK {
                return Err(format!("too many probe tasks for one source port block (source {src})"));
            }
            let first = base as usize + lst.len() * nports;
            lst.push((i, (0..nports).map(|j| (first + j) as u16).collect()));
        }
        let ms = (timeout_s * 1000.0).round() as u64;
        let mut out = HashMap::new();
        for (src, tasks) in &by_src {
            let mut input = String::new();
            for (i, sports) in tasks {
                let (_, _, dst, port) = &items[*i];
                let sp: Vec<String> = sports.iter().map(|p| p.to_string()).collect();
                input.push_str(&format!("{i} {dst} {port} {tries} {ms} {}\n", sp.join(",")));
            }
            let limit = Duration::from_secs_f64(tries as f64 * timeout_s * 2.0 * 2.0 + 120.0);
            let res = docker_full(&["exec", "-i", &n_probe(src), AGENT_PATH, "connect"], Some(input.as_bytes()), true, limit)?;
            let mut got: HashMap<(usize, u16), String> = HashMap::new();
            for line in res.stdout.lines() {
                let f: Vec<&str> = line.split_whitespace().collect();
                if f.len() == 3 {
                    if let (Ok(i), Ok(sp)) = (f[0].parse::<usize>(), f[1].parse::<u16>()) {
                        got.insert((i, sp), f[2].to_string());
                    }
                }
            }
            for (i, sports) in tasks {
                let mut answers = Vec::new();
                let mut errors = BTreeMap::new();
                for sp in sports {
                    match got.get(&(*i, *sp)) {
                        Some(a) if !a.starts_with('-') => answers.push(Some(a.clone())),
                        Some(a) => {
                            answers.push(None);
                            *errors.entry(a[1..].to_string()).or_insert(0) += 1;
                        }
                        None => {
                            answers.push(None);
                            *errors.entry("agent-no-result".into()).or_insert(0) += 1;
                        }
                    }
                }
                out.insert(items[*i].0.clone(), ProbeRes { sports: sports.clone(), answers, errors });
            }
        }
        Ok(out)
    }

    /// tcpdump on every router (sidecar) while the client probe connects to the server probe.
    /// Returns the probe result, and for every name that answered, the routers that saw a forward
    /// packet of a source port that this name answered.
    pub fn capture(&self, csub: &str, ssub: &str, port: u16, base: u16, nports: usize, tries: u32, timeout_s: f64)
        -> Res<(ProbeRes, BTreeMap<String, Vec<String>>, Vec<String>)> {
        let k = self.capture_no.fetch_add(1, Ordering::SeqCst) + 1;
        let c = self.p.probe_ip[csub].clone();
        let s = self.p.probe_ip[ssub].clone();
        let filt = format!("tcp and src host {c} and dst host {s} and dst port {port}");
        let cmd = format!("exec tcpdump -i any -nn -l -U --immediate-mode '{filt}' > /tmp/cap{k}.out 2> /tmp/cap{k}.err");
        try_pmap(&self.p.routers, 12, |r| docker(&["exec", "-d", &n_side(r), "sh", "-c", &cmd]).map(|_| ()))?;
        let t0 = Instant::now();
        loop {
            // poll until every tcpdump is listening
            let ready = pmap(&self.p.routers, 12, |r| {
                docker_nc(&["exec", &n_side(r), "grep", "-q", "listening on", &format!("/tmp/cap{k}.err")])
                    .map(|o| o.code == 0)
                    .unwrap_or(false)
            });
            if ready.iter().all(|x| *x) {
                break;
            }
            if t0.elapsed().as_secs_f64() > 30.0 {
                return Err("tcpdump did not start on every router".into());
            }
            std::thread::sleep(Duration::from_millis(300));
        }
        let item = vec![("session".to_string(), csub.to_string(), s.clone(), port)];
        let res = self.run_probes(&item, base, nports, tries, timeout_s)?.remove("session").unwrap();
        let stop = format!("pkill -INT -x tcpdump; while pgrep -x tcpdump >/dev/null; do sleep 0.1; done; cat /tmp/cap{k}.out");
        let texts = try_pmap(&self.p.routers, 12, |r| docker(&["exec", &n_side(r), "sh", "-c", &stop]).map(|o| o.stdout))?;
        let head = format!("IP {c}.");
        let tail = format!(" > {s}.{port}:");
        let mut seen: BTreeMap<String, BTreeSet<u16>> = BTreeMap::new();
        for (r, t) in self.p.routers.iter().zip(&texts) {
            let set = seen.entry(r.clone()).or_default();
            for line in t.lines() {
                let mut rest = line;
                while let Some(i) = rest.find(&head) {
                    rest = &rest[i + head.len()..];
                    let digits: String = rest.chars().take_while(|ch| ch.is_ascii_digit()).collect();
                    if rest[digits.len()..].starts_with(&tail) {
                        if let Ok(sp) = digits.parse::<u16>() {
                            set.insert(sp);
                        }
                    }
                }
            }
        }
        let mut by: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (sp, a) in res.sports.iter().zip(&res.answers) {
            if let Some(name) = a {
                let e = by.entry(name.clone()).or_default();
                for (r, set) in &seen {
                    if set.contains(sp) && !e.contains(r) {
                        e.push(r.clone());
                    }
                }
            }
        }
        for v in by.values_mut() {
            v.sort();
        }
        let saw_any = seen.iter().filter(|(_, s)| !s.is_empty()).map(|(r, _)| r.clone()).collect();
        Ok((res, by, saw_any))
    }

    // ------------------------------------------------------------ self-checks
    pub fn sanity(&self) -> Value {
        let p = &self.p;
        let check_router = |r: &String| -> Vec<String> {
            let mut issues = Vec::new();
            let side = n_side(r);
            let rules: Vec<String> = docker_nc(&["exec", &side, "iptables", "-S"])
                .map(|o| o.stdout)
                .unwrap_or_default()
                .lines()
                .filter(|x| x.starts_with("-A"))
                .map(String::from)
                .collect();
            if rules != p.iptables_rules(r) {
                issues.push("filters differ from the generated rules".to_string());
            }
            let ifs = self.ospf_interfaces(r);
            for l in p.links.iter().filter(|l| l.has(r) && !l.withdrawn.contains(r.as_str()) && l.up) {
                let got = ifs[self.ifn(l.ip(r))]["cost"].as_i64();
                if got != Some(l.cost(r)) {
                    issues.push(format!("cost on {}-{} is {got:?}, want {}", l.a, l.b, l.cost(r)));
                }
            }
            if !p.net.routers[r].mgmt_from.is_empty() {
                match self.missing_listeners(&side, &[MGMT_PORT]) {
                    Ok(m) if m.is_empty() => {}
                    _ => issues.push("management listener missing".into()),
                }
            }
            let hp = docker_nc(&["exec", &n_router(r), "cat", "/proc/sys/net/ipv4/fib_multipath_hash_policy",
                                 "/proc/sys/net/ipv4/fib_multipath_hash_fields"])
                .map(|o| o.stdout.split_whitespace().collect::<Vec<_>>().join(" "))
                .unwrap_or_default();
            if hp != format!("{HASH_POLICY} {HASH_FIELDS}") {
                issues.push(format!("hash: ECMP hash policy/fields are {hp:?}, want {HASH_POLICY} {HASH_FIELDS}"));
            }
            if p.stateful(r) {
                let v = docker_nc(&["exec", &n_router(r), "cat", "/proc/sys/net/netfilter/nf_conntrack_tcp_loose"])
                    .map(|o| o.stdout.trim().to_string())
                    .unwrap_or_default();
                if v != "0" {
                    issues.push(format!("conntrack: nf_conntrack_tcp_loose is {v:?}, want 0"));
                }
            }
            if let Some((lr, ls)) = &p.lie {
                if lr == r {
                    let addrs = docker_nc(&["exec", &n_router(r), "ip", "-4", "-o", "addr", "show", "dev", LIE_IF])
                        .map(|o| o.stdout)
                        .unwrap_or_default();
                    for (_, a) in p.lie_halves(ls) {
                        if !addrs.contains(&format!("inet {a} ")) {
                            issues.push(format!("lie: address {a} missing on {LIE_IF}"));
                        }
                    }
                    let local = docker_nc(&["exec", &n_router(r), "ip", "route", "show", "table", "local"])
                        .map(|o| o.stdout)
                        .unwrap_or_default();
                    let mut want = vec![p.subnet_pfx(ls)];
                    want.extend(p.lie_halves(ls).into_iter().map(|(h, _)| h));
                    for w in want {
                        if !local.lines().any(|x| x.starts_with(&format!("local {w} dev lo"))) {
                            issues.push(format!("lie: local route {w} missing"));
                        }
                    }
                    if ifs[LIE_IF].is_null() {
                        issues.push(format!("lie: {LIE_IF} not in OSPF"));
                    }
                    match self.missing_listeners(&side, &probe_ports()) {
                        Ok(m) if m.is_empty() => {}
                        Ok(m) => issues.push(format!("lie: listener missing on {m:?}")),
                        Err(e) => issues.push(format!("lie: {e}")),
                    }
                }
            }
            issues
        };
        let check_probe = |s: &String| -> Vec<String> {
            match self.missing_listeners(&n_probe(s), &probe_ports()) {
                Ok(m) => m.iter().map(|pt| format!("listener {pt} missing")).collect(),
                Err(e) => vec![e],
            }
        };
        let rs = pmap(&p.routers, 12, check_router);
        let subnets: Vec<String> = p.net.subnets.keys().cloned().collect();
        let ps = pmap(&subnets, 12, check_probe);
        let all: Vec<&String> = rs.iter().flatten().collect();
        let has = |w: &str| all.iter().any(|x| x.contains(w));
        let mut routers = Map::new();
        for (r, v) in p.routers.iter().zip(&rs) {
            if !v.is_empty() {
                routers.insert(r.clone(), json!(v));
            }
        }
        let mut probes = Map::new();
        for (s, v) in subnets.iter().zip(&ps) {
            if !v.is_empty() {
                probes.insert(s.clone(), json!(v));
            }
        }
        json!({"routers": routers, "probes": probes, "cost_mismatch": has("cost on"), "filter_mismatch": has("filters"),
               "listener_missing": has("listener"), "conntrack_mismatch": has("conntrack:"), "lie_mismatch": has("lie:"),
               "hash_mismatch": has("hash:")})
    }

    // ------------------------------------------------------------ observe
    pub fn liar_name(&self) -> Option<String> {
        self.p.lie.as_ref().map(|(r, _)| router_name(r))
    }

    /// Reach, management and session items of a prediction: (kind, key, src subnet, dst address,
    /// port, intended answer name).
    fn items(&self, pred: &Value, snap: &Snap) -> Vec<(String, String, String, String, u16, String, String)> {
        let mut out = Vec::new();
        for r in pred["reach"].as_array().into_iter().flatten() {
            let (src, dst, svc) = (r["src"].as_str().unwrap(), r["dst"].as_str().unwrap(), r["service"].as_str().unwrap());
            out.push(("reach".into(), format!("{src}>{dst}:{svc}"), src.into(), self.p.probe_ip[dst].clone(),
                      r["port"].as_u64().unwrap() as u16, host_name(dst), String::new()));
        }
        for m in pred["mgmt"].as_array().into_iter().flatten() {
            let (src, rt) = (m["src"].as_str().unwrap(), m["router"].as_str().unwrap());
            let (addr, why) = self.mgmt_address(rt, src, snap);
            out.push(("mgmt".into(), format!("{src}>{rt}:mgmt"), src.into(), addr, MGMT_PORT, router_name(rt), why));
        }
        out
    }

    pub fn summarize(&self, res: &ProbeRes, intended: &str) -> Value {
        let ok: Vec<bool> = res.answers.iter().map(|a| a.as_deref() == Some(intended)).collect();
        let mut names: BTreeMap<String, usize> = BTreeMap::new();
        for a in res.answers.iter().flatten() {
            *names.entry(a.clone()).or_insert(0) += 1;
        }
        let mut v = json!({"may": ok.iter().any(|x| *x), "must": ok.iter().all(|x| *x), "ports_ok": ok.iter().filter(|x| **x).count(),
                           "ports": ok.len(), "answered_by": names.keys().collect::<Vec<_>>(), "answers": names,
                           "errors": res.errors});
        if let Some(l) = self.liar_name() {
            v["hijack_ok"] = json!(res.answers.iter().any(|a| a.as_deref() == Some(l.as_str())));
        }
        v
    }

    fn session_value(&self, res: &ProbeRes, by: &BTreeMap<String, Vec<String>>, saw: &[String], intended: &str) -> Value {
        let mut v = self.summarize(res, intended);
        v["onpath"] = json!(by.get(intended).cloned().unwrap_or_default());
        v["onpath_by"] = json!(by);
        v["saw_any"] = json!(saw);
        if let Some(l) = self.liar_name() {
            v["hijack_onpath"] = json!(by.get(&l).cloned().unwrap_or_default());
        }
        v
    }

    fn session_ends(&self, s: &Value) -> (String, String, u16) {
        let c = self.p.host_subnet[s["client"].as_str().unwrap()].clone();
        let sv = self.p.host_subnet[s["server"].as_str().unwrap()].clone();
        (c, sv, s["port"].as_u64().unwrap() as u16)
    }

    pub fn observe(&self, pred: &Value, pr: Params) -> Res<Value> {
        let snap = self.last_snap.as_ref().ok_or("no convergence snapshot")?;
        let mut obs = json!({"routes": self.observed_routes(snap), "reach": {}, "mgmt": {}, "sessions": {}});
        if let Some(lr) = self.observed_lie_routes(snap) {
            obs["lie_routes"] = lr;
        }
        let items = self.items(pred, snap);
        let probe_items: Vec<(String, String, String, u16)> =
            items.iter().map(|(_, k, s, d, p, _, _)| (k.clone(), s.clone(), d.clone(), *p)).collect();
        let t0 = Instant::now();
        let res = self.run_probes(&probe_items, BASE_MAIN, pr.ports, pr.tries, pr.timeout_s)?;
        log(&format!("probed {} (src, dst, port) checks x {} source ports in {:.1} s", items.len(), pr.ports, t0.elapsed().as_secs_f64()));
        for (kind, key, _, addr, _, intended, why) in &items {
            let mut v = self.summarize(&res[key], intended);
            if kind == "mgmt" {
                v["address"] = json!(addr);
                v["address_choice"] = json!(why);
            }
            obs[kind.as_str()][key] = v;
        }
        let t0 = Instant::now();
        let sessions = pred["sessions"].as_array().cloned().unwrap_or_default();
        for s in &sessions {
            let key = session_key(s);
            let (c, sv, port) = self.session_ends(s);
            let (r, by, saw) = self.capture(&c, &sv, port, BASE_CAPTURE, CAPTURE_PORTS, CAPTURE_TRIES, pr.timeout_s)?;
            obs["sessions"][key] = self.session_value(&r, &by, &saw, &host_name(&sv));
        }
        log(&format!("captured {} sessions on {} routers in {:.1} s", sessions.len(), self.p.routers.len(), t0.elapsed().as_secs_f64()));
        obs["sanity"] = self.sanity();
        let after = self.snapshot();
        obs["routes_stable"] = json!(self.p.routers.iter().all(|r| after[r].routes == snap[r].routes));
        Ok(obs)
    }

    /// Run the differing checks once more (fresh source ports) to tell timing from persistent.
    pub fn recheck(&self, keys: &BTreeSet<(String, String)>, pred: &Value, obs: &Value, pr: Params) -> Res<Value> {
        let snap = self.last_snap.as_ref().ok_or("no convergence snapshot")?;
        let mut out = Map::new();
        let items: Vec<_> = self
            .items(pred, snap)
            .into_iter()
            .filter(|(kind, key, ..)| keys.contains(&(kind.clone(), key.clone())))
            .map(|(kind, key, src, addr, port, intended, _)| {
                // management: the same address as in the main check
                let addr = if kind == "mgmt" { obs["mgmt"][&key]["address"].as_str().unwrap_or(&addr).to_string() } else { addr };
                (key, src, addr, port, intended)
            })
            .collect();
        if !items.is_empty() {
            let pi: Vec<(String, String, String, u16)> = items.iter().map(|(k, s, d, p, _)| (k.clone(), s.clone(), d.clone(), *p)).collect();
            let res = self.run_probes(&pi, BASE_RECHECK, pr.ports, pr.tries, pr.timeout_s)?;
            for (k, _, _, _, intended) in &items {
                out.insert(k.clone(), self.summarize(&res[k], intended));
            }
        }
        for s in pred["sessions"].as_array().into_iter().flatten() {
            let key = session_key(s);
            if keys.contains(&("session".to_string(), key.clone())) {
                let (c, sv, port) = self.session_ends(s);
                let (r, by, saw) = self.capture(&c, &sv, port, BASE_RECAPTURE, CAPTURE_PORTS, CAPTURE_TRIES, pr.timeout_s)?;
                out.insert(key, self.session_value(&r, &by, &saw, &host_name(&sv)));
            }
        }
        if !keys.is_empty() {
            log(&format!("re-checked {} differing checks", keys.len()));
        }
        Ok(Value::Object(out))
    }
}

pub fn session_key(s: &Value) -> String {
    format!("{}:{}>{}:{}", s["index"], s["client"].as_str().unwrap_or(""), s["server"].as_str().unwrap_or(""),
            s["service"].as_str().unwrap_or(""))
}

// ====================================================================== stats and teardown
fn bytes(s: &str) -> f64 {
    let s = s.trim();
    let i = s.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(s.len());
    let v: f64 = s[..i].parse().unwrap_or(0.0);
    let unit = match s[i..].trim() {
        "KiB" => 1024f64,
        "MiB" => 1024f64.powi(2),
        "GiB" => 1024f64.powi(3),
        "TiB" => 1024f64.powi(4),
        "kB" | "KB" => 1e3,
        "MB" => 1e6,
        "GB" => 1e9,
        _ => 1.0,
    };
    v * unit
}

/// docker stats of every running lab container, by kind, plus the Docker VM's memory.
pub fn stats() -> Res<Value> {
    let out = docker_full(&["stats", "--no-stream", "--format", "{{json .}}"], None, true, Duration::from_secs(300))?.stdout;
    let mut rows = Vec::new();
    for l in out.lines().filter(|l| !l.trim().is_empty()) {
        let Some(r) = jparse(l) else { continue };
        let name = r["Name"].as_str().unwrap_or("").to_string();
        if !name.starts_with(PREFIX) {
            continue;
        }
        let mem = r["MemUsage"].as_str().unwrap_or("").to_string();
        rows.push(json!({"name": name, "mem_bytes": bytes(mem.split('/').next().unwrap_or("")), "mem": mem,
                         "cpu": r["CPUPerc"]}));
    }
    let mut summary = Map::new();
    for (kind, tag) in [("router", "r-"), ("sidecar", "s-"), ("probe", "h-")] {
        let v: Vec<f64> = rows
            .iter()
            .filter(|r| r["name"].as_str().unwrap().starts_with(&format!("{PREFIX}{tag}")))
            .map(|r| r["mem_bytes"].as_f64().unwrap())
            .collect();
        if !v.is_empty() {
            let mib = |x: f64| (x / 1048576.0 * 100.0).round() / 100.0;
            let sum: f64 = v.iter().sum();
            summary.insert(kind.into(), json!({"count": v.len(), "mean_mib": mib(sum / v.len() as f64),
                "max_mib": mib(v.iter().cloned().fold(0.0, f64::max)), "total_mib": (sum / 1048576.0 * 10.0).round() / 10.0}));
        }
    }
    Ok(json!({"containers": rows, "summary": summary, "vm_meminfo_mib": vm_meminfo()?}))
}

/// MemTotal / MemAvailable of the Docker VM (/proc/meminfo is not namespaced), in MiB.
fn vm_meminfo() -> Res<Value> {
    let name = format!("{PREFIX}meminfo");
    let out = docker(&["run", "--rm", "--name", &name, "--label", LABEL, "--network", "none", NETSHOOT_IMAGE, "cat", "/proc/meminfo"])?;
    let mut m = Map::new();
    for l in out.stdout.lines() {
        let mut it = l.split_whitespace();
        if let (Some(k), Some(v)) = (it.next(), it.next()) {
            let k = k.trim_end_matches(':');
            if k == "MemTotal" || k == "MemAvailable" {
                m.insert(k.into(), json!((v.parse::<f64>().unwrap_or(0.0) / 1024.0).round()));
            }
        }
    }
    Ok(Value::Object(m))
}

/// Remove every container and network whose name starts with "ospfag-lab-" (sidecars first).
/// Other ospfag- objects (other tools of the project) are left alone.
pub fn teardown(quiet: bool) -> Res<()> {
    let names: Vec<String> = docker(&["ps", "-a", "--format", "{{.Names}}"])?
        .stdout
        .split_whitespace()
        .filter(|n| n.starts_with(PREFIX))
        .map(String::from)
        .collect();
    let side = format!("{PREFIX}s-");
    let sides: Vec<String> = names.iter().filter(|n| n.starts_with(&side)).cloned().collect();
    let rest: Vec<String> = names.iter().filter(|n| !n.starts_with(&side)).cloned().collect();
    for group in [sides, rest] {
        if !group.is_empty() {
            let mut a = vec!["rm", "-f"];
            a.extend(strs(&group));
            docker_full(&a, None, true, Duration::from_secs(300))?;
        }
    }
    let nets: Vec<String> = docker(&["network", "ls", "--format", "{{.Name}}"])?
        .stdout
        .split_whitespace()
        .filter(|n| n.starts_with(PREFIX))
        .map(String::from)
        .collect();
    if !nets.is_empty() {
        // Docker Desktop sometimes keeps a removed container's endpoint on a network for a while
        // ("has active endpoints"); disconnect such endpoints by force and try again before failing.
        let mut left = nets.clone();
        for attempt in 0..6 {
            let mut a = vec!["network", "rm"];
            a.extend(strs(&left));
            let out = docker_full(&a, None, false, Duration::from_secs(300))?;
            left = docker(&["network", "ls", "--format", "{{.Name}}"])?
                .stdout
                .split_whitespace()
                .filter(|n| n.starts_with(PREFIX))
                .map(String::from)
                .collect();
            if left.is_empty() {
                break;
            }
            if attempt == 5 {
                return Err(format!("docker network rm left {} network(s): {}", left.len(), out.stderr.trim()));
            }
            for n in &left {
                for name in out.stderr.split("name:\"").skip(1).filter_map(|x| x.split('"').next()) {
                    let _ = docker_nc(&["network", "disconnect", "-f", n, name]);
                }
            }
            log(&format!("teardown: {} network(s) still in use, retrying", left.len()));
            std::thread::sleep(Duration::from_secs(3));
        }
    }
    if !names.is_empty() || !nets.is_empty() || !quiet {
        log(&format!("teardown: removed {} containers, {} networks", names.len(), nets.len()));
    }
    Ok(())
}
