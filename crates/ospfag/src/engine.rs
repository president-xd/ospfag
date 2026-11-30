//! Analyzer (Parts E, H, I, J): a faithful port of the retired Python engine. Rules are created in exactly the
//! same order as it did, so rule ids, witnesses and cost brackets match the golden files one for one.

use crate::model::{cost_part, weight, Attr, Change, ConfigChange, Network, EPS, INF, INFRA};
use crate::reach::{Group, GroupResult, ReachCalc};
use crate::routing::{self, Routing};
use crate::solver::{knuth, tree_rules, tree_sum, witness, CommitStats, DynamicSolver, Rule, Sem, Tree};
use crate::fx::{FxMap, FxSet};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Instant;

// ------------------------------------------------------------------ symbols and facts
#[derive(Clone, Default)]
pub struct Syms {
    pub names: Vec<String>,
    map: FxMap<String, u32>,
}

impl Syms {
    pub fn id(&mut self, s: &str) -> u32 {
        if let Some(&i) = self.map.get(s) {
            return i;
        }
        let i = self.names.len() as u32;
        self.names.push(s.to_string());
        self.map.insert(s.to_string(), i);
        i
    }
    pub fn get(&self, s: &str) -> u32 {
        self.map[s]
    }
    pub fn name(&self, i: u32) -> &str {
        &self.names[i as usize]
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Ep {
    Sn(u32),
    Rt(u32, u32),
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Dst {
    Sn(u32),
    Mgmt(u32),
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Fact {
    Exec(u32),
    Foot(u32),
    Hit(u32, u32),
    Ctrl(u32),
    Rhit(u32),
    Cred(u32, u32),
    Reach(Ep, Dst, u32),
    Onpath(u32, u32),
    Lie(u32, u32),
}

impl Fact {
    pub fn is_privilege(&self) -> bool {
        matches!(self, Fact::Exec(_) | Fact::Ctrl(_) | Fact::Cred(..))
    }
}

/// The attacker's facts among canonical values (exec, foot, hit, ctrl, cred, lie): what an analyzer
/// built with every router prepared (`Analyzer::new_all`) shares with a normal build of the same
/// network. The rest are network facts (reach, onpath) and opened management (rhit), which the
/// prepared build also holds for routers without a weakness.
pub fn attacker_values(v: &BTreeMap<String, i64>) -> BTreeMap<String, i64> {
    v.iter()
        .filter(|(k, _)| ["exec|", "foot|", "hit|", "ctrl|", "cred|", "lie|"].iter().any(|p| k.starts_with(p)))
        .map(|(k, x)| (k.clone(), *x))
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Flow {
    Svc(Ep, u32, u32),
    Sess(u32),
    Mgmt(Ep, u32),
}

#[derive(Clone, Copy, Debug)]
enum Lab {
    Onpath(usize, u32),
    Reach,
    Reroute(usize),
}

#[derive(Clone, PartialEq, Debug)]
struct Base {
    head: u32,
    body: Vec<u32>,
    w: i64,
}

#[derive(Clone, Debug)]
pub struct Meta {
    pub head: u32,
    pub body: Vec<u32>,
    pub w: i64,
    pub label: String,
}

enum Log {
    Add(u32),
    Del(u32, Meta),
    Map(u32, u32),
    Unmap(u32, u32, Base),
    Group(u32, Option<GroupResult>),
    Routing(routing::Delta),
    Link(usize, Attr),
    /// The network change that undoes a configuration change.
    Config(ConfigChange),
    /// Recompute the filter tables from the network.
    Filters,
    Active(u32, bool),
    UseRid(u32, Option<u32>),
    VulnRid((u32, u32), Option<u32>),
    WeakRid(usize, Option<u32>),
    /// A flow moved to another group: (flow, old group).
    Regroup(u32, u32),
    /// Batch fallback: the whole analyzer before it was rebuilt from scratch.
    Replaced(Box<Analyzer>),
}

#[derive(Clone, Debug, Default)]
pub struct Stats {
    pub sum: CommitStats,
    pub max: CommitStats,
    pub changed_nh: usize,
    pub groups_rewalked: usize,
    pub flows_refreshed: usize,
    pub seconds_network: f64,
    pub seconds: f64,
    /// The batch fallback rebuilt the analyzer instead of steps J4 to J6.
    pub fallback: bool,
}

pub struct Bracket {
    pub lb: i64,
    pub tree: i64,
    pub trees: [Tree; 2],
}

#[derive(Clone, Debug)]
pub struct GoalRes {
    pub lb: i64,
    pub ub: i64,
    pub tree: i64,
    pub steps: Vec<(String, i64)>,
    pub scenario: String,
}

type Sub = HashMap<u32, (BTreeMap<u32, i64>, BTreeMap<u32, String>)>;
/// Rules of sigma1 trees that are removed when the stage ends: rule id -> (weight, label, privileged head).
type Extra = HashMap<u32, (i64, String, bool)>;
/// The distinct rules one stage of an expanded witness uses: rule id -> (weight, label, privileged head).
type StageRules = BTreeMap<u32, (i64, String, bool)>;

/// Upper bound of a staged witness (UB_sep of Theorem 6.5 in docs/proofs/theory.md): a step that gains
/// a privilege is paid once over all stages, because privileges carry over; a step that only
/// establishes a network fact is paid again in every stage that uses it, because network facts do
/// not carry over (assumption A5). With one stage this is the plain pay-once cost. This makes
/// LB <= OPT_sep <= UB <= TREE a theorem for staged scenarios. Steps are listed by rule id, a
/// network step once per stage that uses it.
fn staged_pay_once(stages: &[StageRules]) -> (i64, Vec<(String, i64)>) {
    let mut all: BTreeMap<u32, (i64, &str, bool, i64)> = BTreeMap::new();
    for st in stages {
        for (rid, (w, l, p)) in st {
            all.entry(*rid).or_insert((*w, l.as_str(), *p, 0)).3 += 1;
        }
    }
    let (mut cost, mut steps) = (0i64, Vec::new());
    for (w, l, p, n) in all.into_values() {
        let times = if p { 1 } else { n };
        cost += w * times;
        if w > EPS {
            steps.extend((0..times).map(|_| (l.to_string(), w)));
        }
    }
    (cost, steps)
}

/// One attack plan of `Analyzer::top_plans` (packed costs, as everywhere).
#[derive(Clone, Debug)]
pub struct Plan {
    pub tree: i64,
    pub pay_once: i64,
    pub steps: Vec<(String, i64)>,
}

pub struct WhatIf {
    pub stats: Stats,
    pub goals: Vec<(String, Option<GoalRes>)>,
    pub values: Option<[BTreeMap<String, i64>; 2]>,
}

/// What a lying router does: change its own link advertisements, or advertise a more-specific
/// prefix of a victim subnet (symbol id).
#[derive(Clone, Copy)]
pub enum Action<'a> {
    Links(&'a [Change]),
    Prefix(u32),
}

/// Result of one lie scenario: the sigma1 results (level C3 semantics) and the best results when
/// the attacker may also stop lying afterwards (level C4 semantics).
pub struct Scenario {
    pub stats: Stats,
    pub sigma1: Vec<(String, Option<GoalRes>)>,
    pub best: Vec<(String, Option<GoalRes>)>,
    pub values: Option<[BTreeMap<String, i64>; 2]>,
    /// Values in the retreat stage sigma0' (when captured and when the lie improved something).
    pub values_retreat: Option<[BTreeMap<String, i64>; 2]>,
}

pub fn level_num(l: &str) -> u8 {
    match l {
        "C0" => 0,
        "C1" => 1,
        _ => 2,
    }
}

// ------------------------------------------------------------------ analyzer
pub struct Analyzer {
    pub net: Network,
    pub lv: u8,
    pub syms: Syms,
    pub routers: Vec<String>,
    ridx: HashMap<String, usize>,
    calc: ReachCalc,
    pub routing: Routing,
    pub metas: Vec<Option<Meta>>,
    next_rid: u32,
    pub solvers: [DynamicSolver; 2],
    pub facts: Vec<Fact>,
    pub fact_id: FxMap<Fact, u32>,
    flows: Vec<Flow>,
    flow_group: Vec<u32>,
    group_flows: Vec<Vec<u32>>,
    groups: Vec<Group>,
    group_id: FxMap<Group, u32>,
    group_rank: Vec<u32>,
    group_res: Vec<Option<GroupResult>>,
    session_group: Vec<bool>,
    index: FxMap<u64, FxSet<u32>>,
    flow_rules: Vec<Vec<(u32, Base)>>,
    pub ctrl: Vec<usize>,
    is_ctrl: Vec<bool>,
    w_lie: i64,
    w_reroute: i64,
    w_sniff: i64,
    w_login: i64,
    pub build_seconds: f64,
    /// cumulative seconds: routing, diff+index lookup, group re-checks, rule refresh, solver, read goals, undo
    pub prof: [f64; 7],
    check_spf: bool,
    pub spf_checks: u64,
    /// Active prefix lie during a scenario: (victim subnet symbol, lying router).
    hijack: Option<(u32, usize)>,
    /// Flows that carry rules. A service flow is switched off when its subnet stops needing the
    /// service (no vulnerable host and no cleartext login server of that service left).
    flow_active: Vec<bool>,
    /// The "use the service" rule of each active service flow.
    use_rid: Vec<Option<u32>>,
    /// Service flows of each (subnet, service).
    svc_flows: FxMap<(u32, u32), Vec<u32>>,
    /// Exploit rule of each (host, service) with a vulnerability.
    vuln_rid: FxMap<(u32, u32), u32>,
    /// Take-over rule of each controlled router.
    weak_rid: Vec<Option<u32>>,
    /// Traffic sources: subnets with hosts, and the zones of controlled routers.
    srcs: Vec<Ep>,
    /// Every router's rules are built as if it could be taken over; only the take-over rule needs
    /// a weakness. Giving a router a weakness, or taking it away, is then one rule (`Takeover`).
    pub all_routers: bool,
    /// Batch fallback threshold: a link change that must re-check more than this share of all
    /// traffic groups rebuilds the analyzer instead (None: never).
    fallback: Option<f64>,
    /// How many link changes took the batch fallback.
    pub fallbacks: u64,
}

impl Analyzer {
    pub fn new(net: &Network, level: &str) -> Analyzer {
        Self::new_opts(net, level, None)
    }

    /// Build with a prefix lie already active: (victim subnet, lying router). Used to check the
    /// incremental prefix-lie scenario against a fresh build.
    pub fn new_opts(net: &Network, level: &str, hijack: Option<(&str, &str)>) -> Analyzer {
        Self::build_new(net, level, hijack, false)
    }

    /// Build with every router prepared as a possible take-over (a larger build): adding or removing
    /// a router weakness (`ConfigChange::Takeover`) is then an in-place change of one rule. The values
    /// of the attacker's privileges and the goal results are the same as with `new`.
    pub fn new_all(net: &Network, level: &str) -> Analyzer {
        Self::build_new(net, level, None, true)
    }

    fn build_new(net: &Network, level: &str, hijack: Option<(&str, &str)>, all_routers: bool) -> Analyzer {
        let t0 = Instant::now();
        let net = net.clone();
        let lv = level_num(level);
        let routers: Vec<String> = net.routers.keys().cloned().collect();
        let ridx: HashMap<String, usize> = routers.iter().enumerate().map(|(i, r)| (r.clone(), i)).collect();
        let n = routers.len();
        // symbols: deterministic order, so two analyzers of the same network agree
        let mut syms = Syms::default();
        for x in ["*", "mgmt", INFRA] {
            syms.id(x);
        }
        for (s, _) in crate::model::SERVICES {
            syms.id(s);
        }
        for h in net.hosts.keys() {
            syms.id(h);
        }
        for s in net.subnets.values() {
            syms.id(&s.id);
            syms.id(&s.zone);
        }
        for a in &net.acls {
            syms.id(&a.src_zone);
            syms.id(&a.dst_zone);
            syms.id(&a.service);
        }
        for r in net.routers.values() {
            for z in &r.mgmt_from {
                syms.id(z);
            }
        }
        let deny: FxSet<(usize, u32, u32, u32)> = net
            .acls
            .iter()
            .map(|a| (ridx[&a.router], syms.get(&a.src_zone), syms.get(&a.dst_zone), syms.get(&a.service)))
            .collect();
        let acl_services: FxSet<u32> =
            net.acls.iter().filter(|a| a.service != "*").map(|a| syms.get(&a.service)).collect();
        let stateful: Vec<bool> = routers.iter().map(|r| net.routers[r].stateful).collect();
        let controllable: Vec<bool> = routers.iter().map(|r| all_routers || net.routers[r].weakness.is_some()).collect();
        let mgmt_from: Vec<FxSet<u32>> =
            routers.iter().map(|r| net.routers[r].mgmt_from.iter().map(|z| syms.get(z)).collect()).collect();
        let routing = {
            let ri = &ridx;
            routing::compute(&net, &|s: &str| ri[s])
        };
        let calc = ReachCalc::new(n, routing.nt, deny, acl_services, stateful, controllable.clone(), mgmt_from, syms.get("*"),
                                  syms.get("mgmt"));
        let ctrl: Vec<usize> = if lv >= 1 { (0..n).filter(|&i| controllable[i]).collect() } else { Vec::new() };
        let mut is_ctrl = vec![false; n];
        for &c in &ctrl {
            is_ctrl[c] = true;
        }
        let w = |k: &str| weight(net.param(k)).expect("bad parameter");
        let (w_lie, w_reroute, w_sniff, w_login) = (w("lie_p"), w("reroute_p"), w("sniff_p"), w("login_p"));
        let mut a = Analyzer {
            net,
            lv,
            syms,
            routers,
            ridx,
            calc,
            routing,
            metas: Vec::new(),
            next_rid: 0,
            solvers: [DynamicSolver::new(Sem::Sum), DynamicSolver::new(Sem::Max)],
            facts: Vec::new(),
            fact_id: FxMap::default(),
            flows: Vec::new(),
            flow_group: Vec::new(),
            group_flows: Vec::new(),
            groups: Vec::new(),
            group_id: FxMap::default(),
            group_rank: Vec::new(),
            group_res: Vec::new(),
            session_group: Vec::new(),
            index: FxMap::default(),
            flow_rules: Vec::new(),
            ctrl,
            is_ctrl,
            w_lie,
            w_reroute,
            w_sniff,
            w_login,
            build_seconds: 0.0,
            prof: [0.0; 7],
            check_spf: std::env::var("OSPFAG_CHECK_SPF").is_ok(),
            spf_checks: 0,
            hijack: None,
            flow_active: Vec::new(),
            use_rid: Vec::new(),
            svc_flows: FxMap::default(),
            vuln_rid: FxMap::default(),
            weak_rid: vec![None; n],
            srcs: Vec::new(),
            all_routers,
            fallback: None,
            fallbacks: 0,
        };
        if let Some((sn, rn)) = hijack {
            a.hijack = Some((a.syms.get(sn), a.ridx[rn]));
        }
        a.build();
        a.hijack = None;
        a.commit();
        a.build_seconds = t0.elapsed().as_secs_f64();
        a
    }

    // ------------------------------------------------------------ facts and rules
    pub fn fact(&mut self, f: Fact) -> u32 {
        if let Some(&i) = self.fact_id.get(&f) {
            return i;
        }
        let i = self.facts.len() as u32;
        self.facts.push(f);
        self.fact_id.insert(f, i);
        for s in self.solvers.iter_mut() {
            s.add_fact(f.is_privilege());
        }
        i
    }

    fn add(&mut self, head: u32, body: Vec<u32>, w: i64, label: String, log: Option<&mut Vec<Log>>, rid: Option<u32>) -> u32 {
        let mut b: Vec<u32> = Vec::with_capacity(body.len());
        for x in body {
            if !b.contains(&x) {
                b.push(x);
            }
        }
        let rid = rid.unwrap_or_else(|| {
            let r = self.next_rid;
            self.next_rid += 1;
            r
        });
        for s in self.solvers.iter_mut() {
            s.add_rule(rid, head, &b, w);
        }
        if self.metas.len() <= rid as usize {
            self.metas.resize(rid as usize + 1, None);
        }
        self.metas[rid as usize] = Some(Meta { head, body: b, w, label });
        if let Some(l) = log {
            l.push(Log::Add(rid));
        }
        rid
    }

    fn remove(&mut self, rid: u32, log: Option<&mut Vec<Log>>) {
        let m = self.metas[rid as usize].take().expect("no such rule");
        for s in self.solvers.iter_mut() {
            s.remove_rule(rid);
        }
        if let Some(l) = log {
            l.push(Log::Del(rid, m));
        }
    }

    pub fn commit(&mut self) -> (CommitStats, CommitStats) {
        let a = self.solvers[0].commit();
        let b = self.solvers[1].commit();
        (a, b)
    }

    /// The live ground rules (rule id, head fact, body facts, cost), for baselines such as the
    /// incremental Datalog engine. Fact ids index `facts`; `canon` gives their stable names.
    pub fn live_rules(&self) -> Vec<(u32, u32, Vec<u32>, i64)> {
        self.metas
            .iter()
            .enumerate()
            .filter_map(|(i, m)| m.as_ref().map(|m| (i as u32, m.head, m.body.clone(), m.w)))
            .collect()
    }

    /// The k cheapest attack plans for a goal in the current stage (K shortest hyperpaths under the
    /// sum rule, `solver::k_best_hyperpaths`): each with its plain-sum cost (TREE of that plan), its
    /// pay-once cost (every rule of the plan once) and its real steps (bookkeeping steps left out).
    /// Ranked by the sum rule: ranking by the pay-once cost is NP-hard (it would give OPT). Hyperpaths
    /// that differ only in bookkeeping steps (for example which reachable source is used) have the
    /// same attack steps; only the cheapest of them is kept, so the plans have different steps (fewer
    /// than k when the 16 k cheapest hyperpaths hold fewer different attacks).
    pub fn top_plans(&self, goal: &str, k: usize) -> Vec<Plan> {
        let Some(&g) = self.fact_id.get(&Fact::Exec(self.syms.get(goal))) else { return Vec::new() };
        let live = self.live_rules();
        let rules: Vec<Rule> = live.iter().map(|(_, h, b, w)| Rule { head: *h, body: b.clone(), w: *w }).collect();
        let mut want = k.max(1) * 4;
        let paths = loop {
            let ps = crate::solver::k_best_hyperpaths(self.facts.len(), &rules, &[(self.attacker_fact(), 0)], g, want);
            let mut seen = std::collections::HashSet::new();
            let distinct = ps.iter().filter(|p| seen.insert(self.plan_steps(&live, p))).count();
            if distinct >= k || ps.len() < want || want >= 16 * k.max(1) {
                break ps;
            }
            want *= 2;
        };
        let mut seen = std::collections::HashSet::new();
        paths
            .into_iter()
            .filter(|p| seen.insert(self.plan_steps(&live, p)))
            .take(k)
            .map(|p| {
                let mut ids: Vec<u32> = p.choice.iter().map(|&(_, i)| live[i].0).collect();
                ids.sort_unstable();
                let pay_once = ids.iter().fold(0i64, |a, &r| crate::model::add_cost(a, self.metas[r as usize].as_ref().unwrap().w));
                let steps = ids
                    .iter()
                    .map(|&r| self.metas[r as usize].as_ref().unwrap())
                    .filter(|m| m.w > EPS)
                    .map(|m| (m.label.clone(), m.w))
                    .collect();
                Plan { tree: p.cost, pay_once, steps }
            })
            .collect()
    }

    /// The MITRE ATT&CK (Enterprise) technique of an attack step, from its label: (id, name). ATT&CK has
    /// no technique for lying in a routing protocol, so routing lies get the nearest one, Adversary-in-the-
    /// Middle (traffic is drawn through the liar), and re-routes get Network Boundary Bridging (traffic
    /// is moved around a filtering router). Exploits of a host in the DMZ (or the Internet zone) count as
    /// public-facing; a router take-over is a login with the router's weak management credentials.
    /// IDs and names checked against attack.mitre.org (crates/ospfag/README.md, "ATT&CK labels").
    pub fn technique(&self, label: &str) -> Option<(&'static str, &'static str)> {
        if let Some(rest) = label.strip_prefix("exploit ") {
            // "exploit <vuln> on <host> (<service>)"
            let host = rest.split(" on ").nth(1).and_then(|x| x.split(" (").next()).unwrap_or("");
            let zone = self.net.hosts.get(host).and_then(|h| self.net.subnets.get(&h.subnet)).map_or("", |s| s.zone.as_str());
            return Some(if zone == "DMZ" || zone == "INET" {
                ("T1190", "Exploit Public-Facing Application")
            } else {
                ("T1210", "Exploitation of Remote Services")
            });
        }
        if label.starts_with("take over ") || label.starts_with("log in to ") {
            return Some(("T1078", "Valid Accounts"));
        }
        if label.starts_with("read the ") {
            return Some(("T1040", "Network Sniffing"));
        }
        if label.starts_with("routing lie") || label.contains("more-specific prefix") || label.starts_with("lie ") {
            return Some(("T1557", "Adversary-in-the-Middle"));
        }
        if label.contains(" re-routes ") {
            return Some(("T1599", "Network Boundary Bridging"));
        }
        None
    }

    /// The attack steps (labels of the real steps, sorted) of a hyperpath over `live` rules. Two rules
    /// can share a label (for example two identical sessions); such plans count as the same attack.
    fn plan_steps(&self, live: &[(u32, u32, Vec<u32>, i64)], p: &crate::solver::Hyperpath) -> Vec<String> {
        let mut v: Vec<String> = p
            .choice
            .iter()
            .map(|&(_, i)| self.metas[live[i].0 as usize].as_ref().unwrap())
            .filter(|m| m.w > EPS)
            .map(|m| m.label.clone())
            .collect();
        v.sort_unstable();
        v
    }

    /// The fact that starts the attack (value 0).
    pub fn attacker_fact(&self) -> u32 {
        self.fact_id[&Fact::Exec(self.syms.get(&self.net.attacker))]
    }

    pub fn rule_count(&self) -> usize {
        self.metas.iter().filter(|m| m.is_some()).count()
    }

    pub fn group_count(&self) -> usize {
        self.groups.len()
    }

    pub fn flow_count(&self) -> usize {
        self.flows.len()
    }

    fn rname(&self, r: u32) -> &str {
        &self.routers[r as usize]
    }

    fn ep_name(&self, ep: Ep) -> String {
        match ep {
            Ep::Sn(s) => self.syms.name(s).to_string(),
            Ep::Rt(r, z) => format!("{}[{}]", self.rname(r), self.syms.name(z)),
        }
    }

    pub fn canon(&self, f: Fact) -> String {
        let s = |i: u32| self.syms.name(i).to_string();
        let r = |i: u32| self.routers[i as usize].clone();
        let ep = |e: Ep| match e {
            Ep::Sn(x) => format!("sn:{}", s(x)),
            Ep::Rt(x, z) => format!("rt:{}:{}", r(x), s(z)),
        };
        match f {
            Fact::Exec(h) => format!("exec|{}", s(h)),
            Fact::Foot(x) => format!("foot|{}", s(x)),
            Fact::Hit(x, v) => format!("hit|{}|{}", s(x), s(v)),
            Fact::Ctrl(x) => format!("ctrl|{}", r(x)),
            Fact::Rhit(x) => format!("rhit|{}", r(x)),
            Fact::Cred(h, v) => format!("cred|{}|{}", s(h), s(v)),
            Fact::Reach(e, d, v) => {
                let dd = match d {
                    Dst::Sn(x) => format!("sn:{}", s(x)),
                    Dst::Mgmt(x) => format!("mgmt:{}", r(x)),
                };
                format!("reach|{}|{}|{}", ep(e), dd, s(v))
            }
            Fact::Onpath(x, i) => format!("onpath|{}|{}", r(x), i),
            Fact::Lie(x, n) => format!("lie|{}|{}", r(x), s(n)),
        }
    }

    pub fn canon_values(&self, sem: usize) -> BTreeMap<String, i64> {
        let s = &self.solvers[sem];
        let mut out = BTreeMap::new();
        for (i, &f) in self.facts.iter().enumerate() {
            let v = s.val[i];
            if v != INF {
                out.insert(self.canon(f), v);
            }
        }
        out
    }

    // ------------------------------------------------------------ build
    /// Routing target of a subnet's addresses: its router, in the subnet's area.
    fn subnet_target(&self, s: u32) -> usize {
        let sn = &self.net.subnets[self.syms.name(s)];
        self.routing.target(self.ridx[&sn.router], sn.area).expect("a subnet's router is in the subnet's area")
    }

    /// Routing target of a router address in zone z: INFRA is the router's own addresses (its home
    /// area); a subnet zone is its interface in such a subnet (the lowest area if there are several).
    fn router_target(&self, r: usize, z: u32) -> usize {
        let zn = self.syms.name(z);
        let rn = &self.routers[r];
        let a = self.net.subnets.values().filter(|s| s.router == *rn && s.zone == zn).map(|s| s.area).min();
        match a {
            Some(a) if zn != INFRA => self.routing.target(r, a).expect("a router is in its subnets' areas"),
            _ => self.routing.home(r),
        }
    }

    fn group_for(&mut self, ep: Ep, dst: Dst, svc: u32) -> u32 {
        let (src_router, sr, st, sz) = match ep {
            Ep::Sn(s) => {
                let sn = &self.net.subnets[self.syms.name(s)];
                (false, self.ridx[&sn.router], self.subnet_target(s), self.syms.get(&sn.zone))
            }
            Ep::Rt(r, z) => (true, r as usize, self.router_target(r as usize, z), z),
        };
        let (dst_mgmt, dr, dt, dz, sv) = match dst {
            Dst::Sn(s) => {
                let sn = &self.net.subnets[self.syms.name(s)];
                (false, self.ridx[&sn.router], self.subnet_target(s), self.syms.get(&sn.zone), self.calc.svc_key(svc))
            }
            Dst::Mgmt(r) => (true, r as usize, self.routing.home(r as usize), self.syms.get(INFRA), self.syms.get("mgmt")),
        };
        let g = Group { src_router, sr, st, sz, dst_mgmt, dst_local: false, dr, dt, dz, svc: sv };
        if let Some(&i) = self.group_id.get(&g) {
            return i;
        }
        let i = self.groups.len() as u32;
        self.groups.push(g);
        self.group_id.insert(g, i);
        self.group_flows.push(Vec::new());
        self.group_res.push(None);
        self.session_group.push(false);
        self.group_rank.push(i);
        i
    }

    fn register_flow(&mut self, flow: Flow, g: u32) {
        let fi = self.flows.len() as u32;
        self.flows.push(flow);
        self.flow_group.push(g);
        self.group_flows[g as usize].push(fi);
        self.flow_rules.push(Vec::new());
        self.flow_active.push(true);
        self.use_rid.push(None);
    }

    /// The rule "the attacker can use the service of a flow's destination subnet when it holds the
    /// source privilege and the network carries the flow".
    fn add_use_rule(&mut self, fi: u32, log: Option<&mut Vec<Log>>) -> u32 {
        let Flow::Svc(ep, s2, sv) = self.flows[fi as usize] else { unreachable!() };
        let hit = self.fact(Fact::Hit(s2, sv));
        let p = self.priv_of(ep);
        let rf = self.fact(Fact::Reach(ep, Dst::Sn(s2), sv));
        let label = format!("use {} in {} from {}", self.syms.name(sv), self.syms.name(s2), self.ep_name(ep));
        self.add(hit, vec![p, rf], EPS, label, log, None)
    }

    fn priv_of(&mut self, ep: Ep) -> u32 {
        match ep {
            Ep::Sn(s) => self.fact(Fact::Foot(s)),
            Ep::Rt(r, _) => self.fact(Fact::Ctrl(r)),
        }
    }

    fn build(&mut self) {
        let net = self.net.clone();
        for h in net.hosts.values() {
            let hs = self.syms.get(&h.id);
            let sn = self.syms.get(&h.subnet);
            let foot = self.fact(Fact::Foot(sn));
            let ex = self.fact(Fact::Exec(hs));
            self.add(foot, vec![ex], EPS, format!("foothold in {} via {}", h.subnet, h.id), None, None);
            for s in &h.services {
                if let Some(v) = &s.vuln {
                    let sv = self.syms.get(&s.name);
                    let hit = self.fact(Fact::Hit(sn, sv));
                    let rid = self.add(ex, vec![hit], weight(v.p).unwrap(), format!("exploit {} on {} ({})", v.id, h.id, s.name), None, None);
                    self.vuln_rid.insert((hs, sv), rid);
                }
            }
        }
        let att = self.fact(Fact::Exec(self.syms.get(&net.attacker)));
        for s in self.solvers.iter_mut() {
            s.set_init(att, 0);
        }
        let mut srcs: Vec<Ep> = Vec::new();
        for s in net.subnets.keys() {
            if !net.hosts_in(s).is_empty() {
                srcs.push(Ep::Sn(self.syms.get(s)));
            }
        }
        for &r in &self.ctrl.clone() {
            for z in net.router_zones(&self.routers[r]) {
                let zi = self.syms.get(&z);
                srcs.push(Ep::Rt(r as u32, zi));
            }
        }
        self.srcs = srcs.clone();
        for sn2 in net.subnets.keys() {
            let mut need: Vec<String> = Vec::new();
            for h in net.hosts_in(sn2) {
                for s in &net.hosts[&h].services {
                    if s.vuln.is_some() {
                        need.push(s.name.clone());
                    }
                }
            }
            for sess in &net.sessions {
                if sess.cleartext && net.hosts[&sess.server].subnet == *sn2 {
                    need.push(sess.service.clone());
                }
            }
            need.sort();
            need.dedup();
            let s2 = self.syms.get(sn2);
            for svc in need {
                let sv = self.syms.get(&svc);
                for &ep in &srcs {
                    let g = self.group_for(ep, Dst::Sn(s2), sv);
                    self.register_flow(Flow::Svc(ep, s2, sv), g);
                    let fi = self.flows.len() as u32 - 1;
                    let rid = self.add_use_rule(fi, None);
                    self.use_rid[fi as usize] = Some(rid);
                    self.svc_flows.entry((s2, sv)).or_default().push(fi);
                }
            }
        }
        let mut logins: HashSet<(String, String)> = HashSet::new();
        for (i, sess) in net.sessions.iter().enumerate() {
            if !sess.cleartext {
                continue;
            }
            let ssn = net.hosts[&sess.server].subnet.clone();
            let (srv, sv, ss) = (self.syms.get(&sess.server), self.syms.get(&sess.service), self.syms.get(&ssn));
            if logins.insert((sess.server.clone(), sess.service.clone())) {
                let ex = self.fact(Fact::Exec(srv));
                let cred = self.fact(Fact::Cred(srv, sv));
                let hit = self.fact(Fact::Hit(ss, sv));
                self.add(ex, vec![cred, hit], self.w_login,
                         format!("log in to {} ({}) with the stolen password", sess.server, sess.service), None, None);
            }
            if self.lv >= 1 {
                let csn = self.syms.get(&net.hosts[&sess.client].subnet);
                let g = self.group_for(Ep::Sn(csn), Dst::Sn(ss), sv);
                self.register_flow(Flow::Sess(i as u32), g);
                for &r in &self.ctrl.clone() {
                    let cred = self.fact(Fact::Cred(srv, sv));
                    let c = self.fact(Fact::Ctrl(r as u32));
                    let op = self.fact(Fact::Onpath(r as u32, i as u32));
                    let label = format!("read the {} password of {}->{} at {}", sess.service, sess.client, sess.server, self.routers[r]);
                    self.add(cred, vec![c, op], self.w_sniff, label, None, None);
                }
            }
        }
        if self.lv >= 1 {
            for &r in &self.ctrl.clone() {
                let rr = r as u32;
                let c = self.fact(Fact::Ctrl(rr));
                let rh = self.fact(Fact::Rhit(rr));
                if let Some(wk) = net.routers[&self.routers[r]].weakness.clone() {
                    let rid = self.add(c, vec![rh], weight(wk.p).unwrap(), format!("take over {} ({})", self.routers[r], wk.id), None, None);
                    self.weak_rid[r] = Some(rid);
                }
                for &ep in &srcs {
                    if let Ep::Rt(x, _) = ep {
                        if x == rr {
                            continue;
                        }
                    }
                    let g = self.group_for(ep, Dst::Mgmt(rr), self.syms.get("mgmt"));
                    self.register_flow(Flow::Mgmt(ep, rr), g);
                    let p = self.priv_of(ep);
                    let mg = self.syms.get("mgmt");
                    let rf = self.fact(Fact::Reach(ep, Dst::Mgmt(rr), mg));
                    let label = format!("open {} management from {}", self.routers[r], self.ep_name(ep));
                    self.add(rh, vec![p, rf], EPS, label, None, None);
                }
            }
        }
        // group order used when sorting affected groups (same as Python's tuple sort)
        let key = |g: &Group, a: &Analyzer| {
            (
                if g.src_router { "r" } else { "h" }.to_string(),
                a.routers[g.sr].clone(),
                a.syms.name(g.sz).to_string(),
                if g.dst_mgmt { "m" } else { "h" }.to_string(),
                a.routers[g.dr].clone(),
                a.syms.name(g.dz).to_string(),
                a.syms.name(g.svc).to_string(),
            )
        };
        let mut order: Vec<u32> = (0..self.groups.len() as u32).collect();
        order.sort_by_key(|&g| key(&self.groups[g as usize], self));
        self.group_rank = vec![0; self.groups.len()];
        for (rank, &g) in order.iter().enumerate() {
            self.group_rank[g as usize] = rank as u32;
        }
        for (fi, f) in self.flows.iter().enumerate() {
            if let Flow::Sess(_) = f {
                self.session_group[self.flow_group[fi] as usize] = true;
            }
        }
        for g in 0..self.groups.len() as u32 {
            self.eval_group(g, None);
        }
        for fi in 0..self.flows.len() as u32 {
            self.refresh_flow(fi, None, None);
        }
    }

    // ------------------------------------------------------------ network facts
    pub fn evaluate_group(&mut self, g: u32) -> GroupResult {
        let grp = self.groups[g as usize];
        let need_onpath = self.session_group[g as usize];
        self.calc.evaluate(&grp, &self.routing, self.lv >= 2, need_onpath, false)
    }

    fn eval_group(&mut self, g: u32, log: Option<&mut Vec<Log>>) -> (Option<GroupResult>, GroupResult) {
        let res = self.evaluate_group(g);
        let old = self.group_res[g as usize].take();
        // the index changes only if the group now depends on a different set of routing keys
        // (compared with a marker table, not by sorting; theory.md, Corollary 4.9)
        let same = match &old {
            Some(o) => self.calc.same_key_set(&o.keys, &res.keys),
            None => false,
        };
        if !same {
            if let Some(o) = &old {
                for k in &o.keys {
                    if let Some(s) = self.index.get_mut(k) {
                        s.remove(&g);
                    }
                }
            }
            for &k in &res.keys {
                self.index.entry(k).or_default().insert(g);
            }
        }
        self.group_res[g as usize] = Some(res.clone());
        if let Some(l) = log {
            l.push(Log::Group(g, old.clone()));
        }
        (old, res)
    }

    fn label(&self, fi: u32, lab: Lab) -> String {
        let name = |a: &Analyzer| match a.flows[fi as usize] {
            Flow::Svc(ep, sn2, svc) => format!("{}->{} {}", a.ep_name(ep), a.syms.name(sn2), a.syms.name(svc)),
            Flow::Mgmt(ep, r) => format!("{}->{} mgmt", a.ep_name(ep), a.routers[r as usize]),
            Flow::Sess(_) => String::new(),
        };
        match lab {
            Lab::Onpath(r, i) => format!("{} carries session {}", self.routers[r], i),
            Lab::Reach => format!("reach {}", name(self)),
            Lab::Reroute(r) => format!("{} re-routes {}", self.routers[r], name(self)),
        }
    }

    fn desired(&mut self, fi: u32) -> Vec<(Base, Lab)> {
        if !self.flow_active[fi as usize] {
            return Vec::new();
        }
        if let Some((s, r)) = self.hijack {
            if let Some(v) = self.desired_hijack(fi, s, r) {
                return v;
            }
        }
        let flow = self.flows[fi as usize];
        let res = self.group_res[self.flow_group[fi as usize] as usize].clone().unwrap();
        let mut out = Vec::new();
        match flow {
            Flow::Sess(i) => {
                if res.ok {
                    for &r in &res.onpath {
                        if self.is_ctrl[r] {
                            let f = self.fact(Fact::Onpath(r as u32, i));
                            out.push((Base { head: f, body: vec![], w: EPS }, Lab::Onpath(r, i)));
                        }
                    }
                }
                out
            }
            Flow::Svc(..) | Flow::Mgmt(..) => {
                let fact = match flow {
                    Flow::Svc(ep, sn2, svc) => Fact::Reach(ep, Dst::Sn(sn2), svc),
                    Flow::Mgmt(ep, r) => Fact::Reach(ep, Dst::Mgmt(r), self.syms.get("mgmt")),
                    Flow::Sess(_) => unreachable!(),
                };
                let f = self.fact(fact);
                if res.ok {
                    out.push((Base { head: f, body: vec![], w: EPS }, Lab::Reach));
                } else if self.lv >= 2 {
                    for &r in &res.free_ok {
                        let c = self.fact(Fact::Ctrl(r as u32));
                        out.push((Base { head: f, body: vec![c], w: self.w_reroute }, Lab::Reroute(r)));
                    }
                }
                out
            }
        }
    }

    fn refresh_flow(&mut self, fi: u32, lie: Option<u32>, mut log: Option<&mut Vec<Log>>) {
        let want = self.desired(fi);
        let have = std::mem::take(&mut self.flow_rules[fi as usize]);
        let mut keep: Vec<(u32, Base)> = Vec::with_capacity(have.len());
        for (rid, base) in have {
            if want.iter().any(|(b, _)| *b == base) {
                keep.push((rid, base));
            } else {
                self.remove(rid, log.as_deref_mut());
                if let Some(l) = log.as_deref_mut() {
                    l.push(Log::Unmap(fi, rid, base));
                }
            }
        }
        for (base, lab) in want {
            if keep.iter().any(|(_, b)| *b == base) {
                continue;
            }
            let (mut body, mut label) = (base.body.clone(), self.label(fi, lab));
            if let Some(lf) = lie {
                body.push(lf);
                if let Fact::Lie(_, n) = self.facts[lf as usize] {
                    label = format!("{} (after {})", label, self.syms.name(n));
                }
            }
            let rid = self.add(base.head, body, base.w, label, log.as_deref_mut(), None);
            keep.push((rid, base));
            if let Some(l) = log.as_deref_mut() {
                l.push(Log::Map(fi, rid));
            }
        }
        self.flow_rules[fi as usize] = keep;
    }

    // ------------------------------------------------------------ events
    fn apply_link_changes(&mut self, changes: &[Change], lie: Option<u32>, log: &mut Vec<Log>) -> Stats {
        let t0 = Instant::now();
        for ch in changes {
            let old = self.net.apply(ch);
            log.push(Log::Link(ch.0, old));
        }
        let tp = Instant::now();
        let mut delta = {
            let ri = &self.ridx;
            routing::update_in_place(&mut self.routing, &self.net, &|s: &str| ri[s])
        };
        if self.check_spf {
            let ri = &self.ridx;
            let full = routing::compute(&self.net, &|s: &str| ri[s]);
            assert!(full == self.routing, "incremental SPF differs from full SPF");
            self.spf_checks += 1;
        }
        self.prof[0] += tp.elapsed().as_secs_f64();
        let tp = Instant::now();
        let keys = std::mem::take(&mut delta.keys);
        log.push(Log::Routing(delta));
        let mut affected: FxSet<u32> = FxSet::default();
        for k in &keys {
            if let Some(s) = self.index.get(k) {
                affected.extend(s.iter().copied());
            }
        }
        let mut aff: Vec<u32> = affected.into_iter().collect();
        aff.sort_by_key(|&g| self.group_rank[g as usize]);
        self.prof[1] += tp.elapsed().as_secs_f64();
        if lie.is_none()
            && self.hijack.is_none()
            && !self.solvers[0].in_stage()
            && self.fallback.is_some_and(|th| aff.len() as f64 > th * self.groups.len() as f64)
        {
            // Batch fallback (theory.md, Proposition 4.11): the change must re-check more than a share
            // theta of all traffic groups, so the changed network is built from scratch instead of
            // steps J4 to J6. The old analyzer is logged whole, so undo restores it exactly.
            let level = format!("C{}", self.lv);
            let mut fresh = Analyzer::build_new(&self.net, &level, None, self.all_routers);
            fresh.check_spf = self.check_spf;
            fresh.spf_checks = self.spf_checks;
            fresh.fallback = self.fallback;
            fresh.fallbacks = self.fallbacks + 1;
            fresh.prof = self.prof;
            let rewalk = aff.len();
            let old = std::mem::replace(self, fresh);
            log.push(Log::Replaced(Box::new(old)));
            let t1 = t0.elapsed().as_secs_f64();
            return Stats { changed_nh: keys.len(), groups_rewalked: rewalk, seconds_network: t1, seconds: t1, fallback: true,
                           ..Default::default() };
        }
        let tp = Instant::now();
        let mut flows: Vec<u32> = Vec::new();
        for &g in &aff {
            let (old, new) = self.eval_group(g, Some(log));
            let changed = match &old {
                None => true,
                Some(o) => {
                    let on = |r: &GroupResult| -> Vec<usize> { r.onpath.iter().copied().filter(|&x| self.is_ctrl[x]).collect() };
                    o.ok != new.ok || o.free_ok != new.free_ok || on(o) != on(&new)
                }
            };
            if changed {
                flows.extend(self.group_flows[g as usize].iter().copied());
            }
        }
        self.prof[2] += tp.elapsed().as_secs_f64();
        let tp = Instant::now();
        for &fi in &flows {
            self.refresh_flow(fi, lie, Some(log));
        }
        self.prof[3] += tp.elapsed().as_secs_f64();
        let t1 = t0.elapsed().as_secs_f64();
        let tp = Instant::now();
        let (s, m) = self.commit();
        self.prof[4] += tp.elapsed().as_secs_f64();
        Stats {
            sum: s,
            max: m,
            changed_nh: keys.len(),
            groups_rewalked: aff.len(),
            flows_refreshed: flows.len(),
            seconds_network: t1,
            seconds: t0.elapsed().as_secs_f64(),
            fallback: false,
        }
    }

    /// Batch fallback threshold (None: off, the default). With Some(theta), a link change outside a
    /// lie stage that must re-check more than theta times the number of traffic groups rebuilds the
    /// analyzer from scratch instead of updating it (Proposition 4.11 of docs/proofs/theory.md).
    /// A rebuild renumbers facts and rules, so callers that keep fact or rule ids across changes
    /// (the Differential Dataflow baseline) must leave it off.
    pub fn set_fallback(&mut self, theta: Option<f64>) {
        self.fallback = theta;
    }

    /// Apply a change permanently (used by the trace command and the joined-update checks).
    pub fn apply_permanent(&mut self, changes: &[Change]) -> Stats {
        let mut log = Vec::new();
        self.apply_link_changes(changes, None, &mut log)
    }

    fn undo(&mut self, log: Vec<Log>) {
        for e in log.into_iter().rev() {
            match e {
                Log::Add(rid) => self.remove(rid, None),
                Log::Del(rid, m) => {
                    self.add(m.head, m.body, m.w, m.label, None, Some(rid));
                }
                Log::Map(fi, rid) => self.flow_rules[fi as usize].retain(|(r, _)| *r != rid),
                Log::Unmap(fi, rid, base) => self.flow_rules[fi as usize].push((rid, base)),
                Log::Group(g, old) => {
                    let cur = self.group_res[g as usize].take();
                    if cur.as_ref().map(|c| &c.keys) != old.as_ref().map(|o| &o.keys) {
                        if let Some(c) = &cur {
                            for k in &c.keys {
                                if let Some(s) = self.index.get_mut(k) {
                                    s.remove(&g);
                                }
                            }
                        }
                        if let Some(o) = &old {
                            for &k in &o.keys {
                                self.index.entry(k).or_default().insert(g);
                            }
                        }
                    }
                    self.group_res[g as usize] = old;
                }
                Log::Routing(d) => routing::undo(&mut self.routing, d),
                Log::Link(i, a) => {
                    self.net.apply(&(i, a));
                }
                Log::Config(inv) => {
                    self.net.apply_config(&inv).expect("undo of a configuration change");
                }
                Log::Filters => self.sync_filters(),
                Log::Active(fi, old) => self.flow_active[fi as usize] = old,
                Log::UseRid(fi, old) => self.use_rid[fi as usize] = old,
                Log::VulnRid(k, old) => {
                    match old {
                        Some(r) => self.vuln_rid.insert(k, r),
                        None => self.vuln_rid.remove(&k),
                    };
                }
                Log::WeakRid(r, old) => self.weak_rid[r] = old,
                Log::Regroup(fi, old) => {
                    let cur = self.flow_group[fi as usize];
                    self.group_flows[cur as usize].retain(|&x| x != fi);
                    let v = &mut self.group_flows[old as usize];
                    let pos = v.binary_search(&fi).unwrap_or_else(|e| e);
                    v.insert(pos, fi);
                    self.flow_group[fi as usize] = old;
                }
                Log::Replaced(old) => *self = *old,
            }
        }
        self.commit();
    }

    // ------------------------------------------------------------ configuration changes
    /// Filter tables from the network's deny rules and management sources.
    fn sync_filters(&mut self) {
        let mut deny = FxSet::default();
        let mut acl_services = FxSet::default();
        for a in &self.net.acls {
            let k = (self.ridx[&a.router], self.syms.get(&a.src_zone), self.syms.get(&a.dst_zone), self.syms.get(&a.service));
            deny.insert(k);
            if a.service != "*" {
                acl_services.insert(k.3);
            }
        }
        let mgmt_from: Vec<FxSet<u32>> =
            self.routers.iter().map(|r| self.net.routers[r].mgmt_from.iter().map(|z| self.syms.get(z)).collect()).collect();
        self.calc.set_filters(deny, acl_services, mgmt_from);
    }

    /// Does subnet s2 need flows for service sv (a vulnerable host, or a cleartext login server)?
    fn needs_service(&self, s2: u32, sv: u32) -> bool {
        let (sn, svc) = (self.syms.name(s2), self.syms.name(sv));
        self.net.hosts.values().any(|h| h.subnet == sn && h.services.iter().any(|x| x.name == svc && x.vuln.is_some()))
            || self.net.sessions.iter().any(|x| x.cleartext && x.service == svc && self.net.hosts[&x.server].subnet == sn)
    }

    fn set_active(&mut self, fi: u32, on: bool, log: &mut Vec<Log>) {
        log.push(Log::Active(fi, self.flow_active[fi as usize]));
        self.flow_active[fi as usize] = on;
        let old = self.use_rid[fi as usize];
        if let Some(r) = old {
            self.remove(r, Some(log));
        }
        self.use_rid[fi as usize] = if on { Some(self.add_use_rule(fi, Some(log))) } else { None };
        log.push(Log::UseRid(fi, old));
    }

    /// Switch the service flows of (s2, sv) on or off to match the network; returns the flows to refresh.
    fn sync_service_flows(&mut self, s2: u32, sv: u32, log: &mut Vec<Log>) -> Vec<u32> {
        let need = self.needs_service(s2, sv);
        let mut out = Vec::new();
        if need && !self.svc_flows.contains_key(&(s2, sv)) {
            let mut fs = Vec::new();
            for ep in self.srcs.clone() {
                let g = self.group_for(ep, Dst::Sn(s2), sv);
                if self.group_res[g as usize].is_none() {
                    self.eval_group(g, Some(log));
                }
                self.register_flow(Flow::Svc(ep, s2, sv), g);
                let fi = self.flows.len() as u32 - 1;
                self.flow_active[fi as usize] = false;
                fs.push(fi);
            }
            self.svc_flows.insert((s2, sv), fs);
        }
        for fi in self.svc_flows.get(&(s2, sv)).cloned().unwrap_or_default() {
            if self.flow_active[fi as usize] != need {
                if need && self.group_res[self.flow_group[fi as usize] as usize].is_none() {
                    self.eval_group(self.flow_group[fi as usize], Some(log));
                }
                self.set_active(fi, need, log);
                out.push(fi);
            }
        }
        out
    }

    /// Move the flows of service sv into the groups its current service key gives (needed when sv
    /// gets its first deny rule: its flows can no longer share the groups of unfiltered services).
    /// Returns (moved flows, groups that received flows).
    fn regroup_service(&mut self, sv: u32, log: &mut Vec<Log>) -> (Vec<u32>, Vec<u32>) {
        let (mut moved, mut into) = (Vec::new(), Vec::new());
        for fi in 0..self.flows.len() as u32 {
            let target = match self.flows[fi as usize] {
                Flow::Svc(ep, s2, x) if x == sv => self.group_for(ep, Dst::Sn(s2), sv),
                Flow::Sess(i) if self.syms.get(&self.net.sessions[i as usize].service) == sv => {
                    let sess = &self.net.sessions[i as usize];
                    let csn = self.syms.get(&self.net.hosts[&sess.client].subnet);
                    let ssn = self.syms.get(&self.net.hosts[&sess.server].subnet);
                    let g = self.group_for(Ep::Sn(csn), Dst::Sn(ssn), sv);
                    self.session_group[g as usize] = true;
                    g
                }
                _ => continue,
            };
            let old = self.flow_group[fi as usize];
            if target != old {
                self.group_flows[old as usize].retain(|&x| x != fi);
                self.group_flows[target as usize].push(fi);
                self.flow_group[fi as usize] = target;
                log.push(Log::Regroup(fi, old));
                moved.push(fi);
                into.push(target);
            }
        }
        (moved, into)
    }

    fn config_logged(&mut self, c: &ConfigChange, log: &mut Vec<Log>) -> Result<Stats, String> {
        let t0 = Instant::now();
        let filters = matches!(c, ConfigChange::Acl { .. } | ConfigChange::Mgmt { .. });
        match c {
            ConfigChange::Acl { acl, .. } => {
                for x in [&acl.src_zone, &acl.dst_zone, &acl.service] {
                    self.syms.id(x);
                }
            }
            ConfigChange::Mgmt { zone, .. } => {
                self.syms.id(zone);
            }
            _ => {}
        }
        if filters {
            log.push(Log::Filters);
        }
        let inv = self.net.apply_config(c)?;
        log.push(Log::Config(inv));
        let mut flows: Vec<u32> = Vec::new();
        let mut aff: Vec<u32> = Vec::new();
        match c {
            ConfigChange::Vuln { host, service, vuln } => {
                let (hs, sv) = (self.syms.get(host), self.syms.get(service));
                let s2 = self.syms.get(&self.net.hosts[host].subnet);
                if let Some(old) = self.vuln_rid.get(&(hs, sv)).copied() {
                    self.remove(old, Some(log));
                }
                let new = match vuln {
                    Some(v) => {
                        let ex = self.fact(Fact::Exec(hs));
                        let hit = self.fact(Fact::Hit(s2, sv));
                        Some(self.add(ex, vec![hit], weight(v.p)?, format!("exploit {} on {} ({})", v.id, host, service), Some(log), None))
                    }
                    None => None,
                };
                let old = match new {
                    Some(r) => self.vuln_rid.insert((hs, sv), r),
                    None => self.vuln_rid.remove(&(hs, sv)),
                };
                log.push(Log::VulnRid((hs, sv), old));
                flows.extend(self.sync_service_flows(s2, sv, log));
            }
            ConfigChange::Weakness { router, p } => {
                let r = self.ridx[router];
                if let Some(old) = self.weak_rid[r] {
                    let m = self.metas[old as usize].clone().expect("take-over rule");
                    self.remove(old, Some(log));
                    let id = self.net.routers[router].weakness.as_ref().expect("weakness").id.clone();
                    let rid = self.add(m.head, m.body, weight(*p)?, format!("take over {router} ({id})"), Some(log), None);
                    self.weak_rid[r] = Some(rid);
                    log.push(Log::WeakRid(r, Some(old)));
                }
            }
            ConfigChange::Takeover { router, weakness } => {
                if !self.all_routers {
                    return Err(format!("{router}: adding or removing a router weakness in place needs an analyzer built with every router prepared (Analyzer::new_all, whatif --all-routers); otherwise rebuild"));
                }
                let r = self.ridx[router];
                let old = self.weak_rid[r];
                if let Some(o) = old {
                    self.remove(o, Some(log));
                }
                self.weak_rid[r] = match weakness {
                    Some(v) if self.lv >= 1 => {
                        let c = self.fact(Fact::Ctrl(r as u32));
                        let rh = self.fact(Fact::Rhit(r as u32));
                        Some(self.add(c, vec![rh], weight(v.p)?, format!("take over {router} ({})", v.id), Some(log), None))
                    }
                    _ => None,
                };
                log.push(Log::WeakRid(r, old));
            }
            ConfigChange::Acl { acl, .. } => {
                let before = self.calc.acl_services.clone();
                self.sync_filters();
                let sv = self.syms.get(&acl.service);
                if !before.contains(&sv) && self.calc.acl_services.contains(&sv) {
                    let (moved, into) = self.regroup_service(sv, log);
                    flows.extend(moved);
                    aff.extend(into);
                }
                let (z1, z2) = (self.syms.get(&acl.src_zone), self.syms.get(&acl.dst_zone));
                for (g, gr) in self.groups.iter().enumerate() {
                    if (gr.sz == z1 && gr.dz == z2) || (gr.sz == z2 && gr.dz == z1) {
                        aff.push(g as u32);
                    }
                }
            }
            ConfigChange::Mgmt { router, zone, .. } => {
                self.sync_filters();
                let (r, z) = (self.ridx[router], self.syms.get(zone));
                for (g, gr) in self.groups.iter().enumerate() {
                    if gr.dst_mgmt && gr.dr == r && gr.sz == z {
                        aff.push(g as u32);
                    }
                }
            }
        }
        aff.sort_by_key(|&g| (self.group_rank[g as usize], g));
        aff.dedup();
        let mut n_aff = 0;
        for &g in &aff {
            if self.group_res[g as usize].is_none() && self.group_flows[g as usize].is_empty() {
                continue; // a group no flow uses and nobody evaluated: nothing to keep fresh
            }
            n_aff += 1;
            let (old, new) = self.eval_group(g, Some(log));
            let changed = match &old {
                None => true,
                Some(o) => {
                    let on = |r: &GroupResult| -> Vec<usize> { r.onpath.iter().copied().filter(|&x| self.is_ctrl[x]).collect() };
                    o.ok != new.ok || o.free_ok != new.free_ok || on(o) != on(&new)
                }
            };
            if changed {
                flows.extend(self.group_flows[g as usize].iter().copied());
            }
        }
        flows.sort_unstable();
        flows.dedup();
        for &fi in &flows {
            self.refresh_flow(fi, None, Some(log));
        }
        let t1 = t0.elapsed().as_secs_f64();
        let (s, m) = self.commit();
        Ok(Stats {
            sum: s,
            max: m,
            changed_nh: 0,
            groups_rewalked: n_aff,
            flows_refreshed: flows.len(),
            seconds_network: t1,
            seconds: t0.elapsed().as_secs_f64(),
            fallback: false,
        })
    }

    /// Apply a configuration change (a vulnerability, deny rule, management source or router
    /// weakness) for good, in place.
    pub fn apply_config(&mut self, c: &ConfigChange) -> Result<Stats, String> {
        let mut log = Vec::new();
        let r = self.config_logged(c, &mut log);
        if r.is_err() {
            self.undo(log);
        }
        r
    }

    /// What-if of a configuration change: apply it in place, read every goal, undo exactly.
    pub fn whatif_config(&mut self, c: &ConfigChange, capture: bool, check_undo: bool) -> Result<WhatIf, String> {
        let h0 = if check_undo { Some(self.state_hash()) } else { None };
        let mut log = Vec::new();
        let stats = match self.config_logged(c, &mut log) {
            Ok(s) => s,
            Err(e) => {
                self.undo(log);
                return Err(e);
            }
        };
        let goals = self.goal_results();
        let values = if capture { Some([self.canon_values(0), self.canon_values(1)]) } else { None };
        self.undo(log);
        if let Some(h) = h0 {
            assert_eq!(self.state_hash(), h, "undo did not restore the start state");
        }
        Ok(WhatIf { stats, goals, values })
    }

    pub fn state_hash(&self) -> u64 {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};
        let mut h = DefaultHasher::new();
        // Same content as the Python hash: finite values, live rules and set initial values.
        // (Facts created during a what-if keep an empty slot afterwards; they are not state.)
        for s in &self.solvers {
            for (i, &v) in s.val.iter().enumerate() {
                if v != INF {
                    (i, v).hash(&mut h);
                }
            }
            for (i, r) in s.rules.iter().enumerate() {
                if let Some(r) = r {
                    (i, r).hash(&mut h);
                }
            }
            for (i, &v) in s.init.iter().enumerate() {
                if v != INF {
                    (i, v).hash(&mut h);
                }
            }
        }
        h.finish()
    }

    // ------------------------------------------------------------ results
    pub fn value(&self, f: Fact, sem: usize) -> i64 {
        match self.fact_id.get(&f) {
            Some(&i) => self.solvers[sem].val[i as usize],
            None => INF,
        }
    }

    pub fn bracket(&self, goal: &str) -> Option<Bracket> {
        let f = *self.fact_id.get(&Fact::Exec(self.syms.get(goal)))?;
        let tree_v = self.solvers[0].val[f as usize];
        if tree_v == INF {
            return None;
        }
        let lb = self.solvers[1].val[f as usize];
        let ts = witness(&self.solvers[0], f);
        let tm = witness(&self.solvers[1], f);
        assert_eq!(tree_sum(&ts, &self.solvers[0]), tree_v, "witness does not add up");
        Some(Bracket { lb, tree: tree_v, trees: [ts, tm] })
    }

    /// Weight, label and whether the head is a privilege, for a live rule or one removed after a stage.
    fn meta_of(&self, rid: u32, extra: &Extra) -> (i64, String, bool) {
        if let Some(m) = &self.metas.get(rid as usize).and_then(|m| m.as_ref()) {
            return (m.w, m.label.clone(), self.facts[m.head as usize].is_privilege());
        }
        extra[&rid].clone()
    }

    /// The rules of a stage-sigma0 subtree, with the privilege flag of each head (sigma0 rules are live).
    fn sub_rules(&self, s: &(BTreeMap<u32, i64>, BTreeMap<u32, String>), into: &mut StageRules) {
        for (k, w) in &s.0 {
            let m = self.metas[*k as usize].as_ref().expect("sigma0 rule not live");
            into.insert(*k, (*w, s.1[k].clone(), self.facts[m.head as usize].is_privilege()));
        }
    }

    fn finish(&self, br: &Bracket, sub: Option<&[Sub; 2]>, extra: &Extra) -> GoalRes {
        let mut best: Option<(i64, Vec<(String, i64)>)> = None;
        for sem in 0..2 {
            let (mut rids, mut carried) = (Vec::new(), Vec::new());
            tree_rules(&br.trees[sem], &mut rids, &mut carried);
            // packed (cost, steps) values are exact while a derivation has fewer than STEP steps
            // (counted with repeats); the sum witness is the largest derivation that is reported
            assert!(crate::model::legacy_costs() || (rids.len() as i64) < crate::model::STEP,
                    "a derivation with 2^20 or more steps: packed costs would no longer be exact");
            let mut s1 = StageRules::new();
            for r in rids {
                s1.insert(r, self.meta_of(r, extra));
            }
            let mut s0 = StageRules::new();
            for c in carried {
                let s = sub.and_then(|s| s[sem].get(&c)).expect("carried fact without a stage-sigma0 derivation");
                self.sub_rules(s, &mut s0);
            }
            let (cost, steps) = staged_pay_once(&[s0, s1]);
            if best.as_ref().is_none_or(|b| cost < b.0) {
                best = Some((cost, steps));
            }
        }
        let (ub, steps) = best.unwrap();
        assert!(br.lb <= ub && ub <= br.tree, "bracket order broken");
        GoalRes { lb: br.lb, ub, tree: br.tree, steps, scenario: String::new() }
    }

    fn sigma0_subtrees(&self, carried: &[Vec<u32>; 2]) -> [Sub; 2] {
        let mut out: [Sub; 2] = [HashMap::new(), HashMap::new()];
        for sem in 0..2 {
            for &f in &carried[sem] {
                let t = witness(&self.solvers[sem], f);
                let (mut rids, mut c) = (Vec::new(), Vec::new());
                tree_rules(&t, &mut rids, &mut c);
                assert!(c.is_empty());
                let mut w = BTreeMap::new();
                let mut lab = BTreeMap::new();
                for r in rids {
                    let m = self.metas[r as usize].as_ref().unwrap();
                    w.insert(r, m.w);
                    lab.insert(r, m.label.clone());
                }
                out[sem].insert(f, (w, lab));
            }
        }
        out
    }

    pub fn goal_results(&self) -> Vec<(String, Option<GoalRes>)> {
        let none = HashMap::new();
        self.net.goals.iter().map(|g| (g.clone(), self.bracket(g).map(|b| self.finish(&b, None, &none)))).collect()
    }

    // ------------------------------------------------------------ what-if
    pub fn lie_menu(&self, r: usize) -> Vec<(String, Vec<Change>)> {
        let rn = &self.routers[r];
        let mut items = Vec::new();
        let mut allmin = Vec::new();
        for (i, l) in self.net.links.iter().enumerate() {
            if !(l.a == *rn || l.b == *rn) || !l.usable() {
                continue;
            }
            let is_a = l.a == *rn;
            let cur = if is_a { l.cost_ab } else { l.cost_ba };
            let mk = |c: i64| if is_a { Attr::CostAb(c) } else { Attr::CostBa(c) };
            let other = l.other(rn);
            if cur != 1 {
                items.push((format!("{rn}: cost {rn}->{other} = 1"), vec![(i, mk(1))]));
                allmin.push((i, mk(1)));
            }
            if cur != 65535 {
                items.push((format!("{rn}: cost {rn}->{other} = 65535"), vec![(i, mk(65535))]));
            }
            let mut w = l.withdrawn.clone();
            w.push(rn.clone());
            w.sort();
            w.dedup();
            items.push((format!("{rn}: withdraw {rn}-{other}"), vec![(i, Attr::Withdrawn(w))]));
        }
        if allmin.len() > 1 {
            items.push((format!("{rn}: all own costs = 1"), allmin));
        }
        items
    }

    pub fn failures(&self) -> Vec<(String, Vec<Change>)> {
        self.net
            .links
            .iter()
            .enumerate()
            .filter(|(_, l)| l.usable())
            .map(|(i, l)| (format!("fail {}-{}", l.a, l.b), vec![(i, Attr::Up(false))]))
            .collect()
    }

    // ------------------------------------------------------------ prefix lie (level C4)
    fn subnet_router(&self, s: u32) -> usize {
        self.ridx[&self.net.subnets[self.syms.name(s)].router]
    }

    /// Network facts of a flow while router r lies with a more-specific prefix for subnet s.
    /// None means the flow is not affected (normal routing applies).
    fn desired_hijack(&mut self, fi: u32, s: u32, r: usize) -> Option<Vec<(Base, Lab)>> {
        let flow = self.flows[fi as usize];
        // the more-specific prefix is advertised in the liar's home area (summarised into the others)
        let reaches_r = |a: &Analyzer, from: usize| a.routing.d(from, a.routing.home(r)) != INF;
        let s_router = self.subnet_router(s);
        let s_zone = self.syms.get(&self.net.subnets[self.syms.name(s)].zone);
        // a router source whose reply address lies in s: s's own router, in s's zone, with no other
        // subnet of that zone on that router
        let rt_in_s = |a: &Analyzer, x: u32, z: u32| -> bool {
            x as usize == s_router
                && z == s_zone
                && a.net.subnets.values().filter(|sn| a.ridx[&sn.router] == s_router && sn.zone == *a.syms.name(z)).count() == 1
        };
        let src_in_s = |a: &Analyzer, ep: Ep| match ep {
            Ep::Sn(x) => x == s,
            Ep::Rt(x, z) => rt_in_s(a, x, z),
        };
        match flow {
            Flow::Svc(ep, sn2, _) => {
                let sr = match ep {
                    Ep::Sn(x) => self.subnet_router(x),
                    Ep::Rt(x, _) => x as usize,
                };
                if sn2 == s && reaches_r(self, sr) {
                    return Some(Vec::new()); // the real hosts of s are cut off
                }
                if src_in_s(self, ep) && reaches_r(self, self.subnet_router(sn2)) {
                    return Some(Vec::new()); // replies to s go to the liar
                }
                None
            }
            Flow::Mgmt(ep, rr) => {
                if src_in_s(self, ep) && reaches_r(self, rr as usize) {
                    return Some(Vec::new());
                }
                None
            }
            Flow::Sess(i) => {
                let sess = self.net.sessions[i as usize].clone();
                let csn = self.syms.get(&self.net.hosts[&sess.client].subnet);
                let ssn = self.syms.get(&self.net.hosts[&sess.server].subnet);
                if csn == s && reaches_r(self, self.subnet_router(ssn)) {
                    return Some(Vec::new()); // the client's replies are hijacked: no session
                }
                if ssn != s {
                    return None;
                }
                let sr = self.subnet_router(csn);
                if !reaches_r(self, sr) {
                    return None;
                }
                // the client's session is answered by the liar r: two-direction check towards r
                let sv = self.syms.get(&sess.service);
                let g = Group {
                    src_router: false,
                    sr,
                    st: self.subnet_target(csn),
                    sz: self.syms.get(&self.net.subnets[self.syms.name(csn)].zone),
                    dst_mgmt: false,
                    dst_local: true,
                    dr: r,
                    dt: self.routing.home(r),
                    dz: s_zone,
                    svc: self.calc.svc_key(sv),
                };
                let res = self.calc.evaluate(&g, &self.routing, false, true, false);
                let mut out = Vec::new();
                if res.ok {
                    for &x in &res.onpath {
                        if self.is_ctrl[x] {
                            let f = self.fact(Fact::Onpath(x as u32, i));
                            out.push((Base { head: f, body: vec![], w: EPS }, Lab::Onpath(x, i)));
                        }
                    }
                }
                Some(out)
            }
        }
    }

    /// Re-derive the network facts touched by a prefix lie (the routing itself does not change).
    fn apply_hijack(&mut self, s: u32, r: usize, lie: u32, log: &mut Vec<Log>) -> Stats {
        let t0 = Instant::now();
        self.hijack = Some((s, r));
        let mut touched = 0;
        for fi in 0..self.flows.len() as u32 {
            if self.desired_hijack(fi, s, r).is_some() {
                touched += 1;
                self.refresh_flow(fi, Some(lie), Some(log));
            }
        }
        let t1 = t0.elapsed().as_secs_f64();
        let (a, b) = self.commit();
        Stats { sum: a, max: b, flows_refreshed: touched, seconds_network: t1, seconds: t0.elapsed().as_secs_f64(), ..Default::default() }
    }

    /// Working user connections in the current routing state: every (source subnet, destination
    /// subnet, service) of the five services whose two-direction reach is ok. Under a prefix lie,
    /// traffic to the victim subnet ends at the liar and its replies go to the liar, so every
    /// connection to or from the victim subnet fails.
    pub fn user_reach(&mut self) -> FxSet<(u32, u32, u32)> {
        let subnets: Vec<u32> = self.net.subnets.keys().map(|s| self.syms.get(s)).collect();
        let svcs: Vec<u32> = crate::model::SERVICES.iter().filter(|(n, _)| *n != "mgmt").map(|(n, _)| self.syms.id(n)).collect();
        let mut out = FxSet::default();
        for &s1 in &subnets {
            for &s2 in &subnets {
                if s1 == s2 || matches!(self.hijack, Some((v, _)) if v == s1 || v == s2) {
                    continue;
                }
                for &sv in &svcs {
                    let g = self.group_for_query(Ep::Sn(s1), Dst::Sn(s2), sv);
                    if self.calc.evaluate(&g, &self.routing, false, false, false).ok {
                        out.insert((s1, s2, sv));
                    }
                }
            }
        }
        out
    }

    /// How visible a lie is: (user connections that work in normal routing but fail during the
    /// lie, user connections that work in normal routing). Only the lie's routing effect is
    /// applied (no attack rules change), and it is undone exactly before returning.
    pub fn outage(&mut self, action: Action) -> (usize, usize) {
        let before = self.user_reach();
        let mut undo_links = Vec::new();
        let mut delta = None;
        match action {
            Action::Links(ch) => {
                for c in ch {
                    undo_links.push((c.0, self.net.apply(c)));
                }
                let ri = &self.ridx;
                delta = Some(routing::update_in_place(&mut self.routing, &self.net, &|s: &str| ri[s]));
            }
            Action::Prefix(s) => {
                // the victim subnet's router never lies about its own subnet (prefix_menu)
                self.hijack = Some((s, usize::MAX));
            }
        }
        let during = self.user_reach();
        if let Some(d) = delta {
            routing::undo(&mut self.routing, d);
        }
        for (i, a) in undo_links.into_iter().rev() {
            self.net.apply(&(i, a));
        }
        self.hijack = None;
        (before.iter().filter(|x| !during.contains(x)).count(), before.len())
    }

    /// Prefix lies a controlled router can make: every subnet it does not serve.
    pub fn prefix_menu(&self, r: usize) -> Vec<(String, u32)> {
        let rn = &self.routers[r];
        self.net
            .subnets
            .values()
            .filter(|sn| sn.router != *rn)
            .map(|sn| (format!("{rn}: advertise more-specific prefix of {}", sn.id), self.syms.get(&sn.id)))
            .collect()
    }

    /// One routing-lie scenario. Without `retreat` this is exactly the staged sigma0 -> sigma1
    /// computation of level C3. With `retreat`, privileges won in sigma1 also carry back into
    /// normal routing (sigma0'), and the better result per goal is kept (level C4).
    pub fn run_scenario(&mut self, r: usize, name: &str, action: Action, retreat: bool, capture: bool, check_undo: bool) -> Option<Scenario> {
        if self.value(Fact::Ctrl(r as u32), 0) == INF {
            return None;
        }
        let h0 = if check_undo { Some(self.state_hash()) } else { None };
        let mut log = Vec::new();
        let nm = self.syms.id(name);
        let lie = self.fact(Fact::Lie(r as u32, nm));
        for s in self.solvers.iter_mut() {
            s.begin_stage();
        }
        let c = self.fact(Fact::Ctrl(r as u32));
        self.add(lie, vec![c], self.w_lie, format!("routing lie: {name}"), Some(&mut log), None);
        let stats = match action {
            Action::Links(ch) => self.apply_link_changes(ch, Some(lie), &mut log),
            Action::Prefix(s) => self.apply_hijack(s, r, lie, &mut log),
        };
        let goals = self.net.goals.clone();
        let found: Vec<(String, Option<Bracket>)> = goals.iter().map(|g| (g.clone(), self.bracket(g))).collect();
        let mut carried: [Vec<u32>; 2] = [Vec::new(), Vec::new()];
        let mut extra: Extra = HashMap::new();
        for (_, b) in &found {
            if let Some(b) = b {
                for sem in 0..2 {
                    let (mut rids, mut c) = (Vec::new(), Vec::new());
                    tree_rules(&b.trees[sem], &mut rids, &mut c);
                    for rid in rids {
                        let m = self.metas[rid as usize].as_ref().unwrap();
                        extra.insert(rid, (m.w, m.label.clone(), self.facts[m.head as usize].is_privilege()));
                    }
                    carried[sem].extend(c);
                }
            }
        }
        // privileges this lie improved, for the retreat stage, with their sigma1 derivations
        let mut improved: [Vec<(u32, i64)>; 2] = [Vec::new(), Vec::new()];
        let mut sub1: [HashMap<u32, (Vec<u32>, Vec<u32>)>; 2] = [HashMap::new(), HashMap::new()];
        if retreat {
            for sem in 0..2 {
                let ups = self.solvers[sem].stage_improvements();
                for (f, v1) in ups {
                    let t = witness(&self.solvers[sem], f);
                    let (mut rids, mut c) = (Vec::new(), Vec::new());
                    tree_rules(&t, &mut rids, &mut c);
                    for &rid in &rids {
                        let m = self.metas[rid as usize].as_ref().unwrap();
                        extra.insert(rid, (m.w, m.label.clone(), self.facts[m.head as usize].is_privilege()));
                    }
                    carried[sem].extend(c.iter().copied());
                    sub1[sem].insert(f, (rids, c));
                    improved[sem].push((f, v1));
                }
            }
        }
        for v in carried.iter_mut() {
            v.sort_unstable();
            v.dedup();
        }
        let values = if capture { Some([self.canon_values(0), self.canon_values(1)]) } else { None };
        for s in self.solvers.iter_mut() {
            s.end_stage();
        }
        self.hijack = None;
        self.undo(log);
        if let Some(h) = h0 {
            assert_eq!(self.state_hash(), h, "undo did not restore stage sigma0");
        }
        let sub = self.sigma0_subtrees(&carried);
        let sigma1: Vec<(String, Option<GoalRes>)> =
            found.into_iter().map(|(g, b)| (g, b.map(|b| self.finish(&b, Some(&sub), &extra)))).collect();
        let mut best = sigma1.clone();
        let mut values_retreat = None;
        if retreat && (!improved[0].is_empty() || !improved[1].is_empty()) {
            // sigma0': normal routing, privileges from sigma1 carried in as initial values
            for sem in 0..2 {
                for &(f, v) in &improved[sem] {
                    self.solvers[sem].set_init(f, v);
                }
            }
            self.commit();
            if capture {
                values_retreat = Some([self.canon_values(0), self.canon_values(1)]);
            }
            let att = self.attacker_fact();
            for (i, g) in goals.iter().enumerate() {
                if let Some(b) = self.bracket(g) {
                    let mut res = self.finish_retreat(&b, att, &sub1, &sub, &extra);
                    res.scenario = format!("{name}, then stop lying");
                    best[i].1 = better(res, best[i].1.take());
                }
            }
            for sem in 0..2 {
                for &(f, _) in &improved[sem] {
                    self.solvers[sem].set_init(f, INF);
                }
            }
            self.commit();
            if let Some(h) = h0 {
                assert_eq!(self.state_hash(), h, "retreat stage did not restore sigma0");
            }
        }
        Some(Scenario { stats, sigma1, best, values, values_retreat })
    }

    /// Pay-once bound for a sigma0' tree: Init leaves (other than the attacker's start) are
    /// privileges carried from sigma1; they expand through sigma1 trees, whose carried leaves
    /// expand through sigma0 trees. Three stages: sigma0, sigma1, sigma0'.
    fn finish_retreat(&self, br: &Bracket, att: u32, sub1: &[HashMap<u32, (Vec<u32>, Vec<u32>)>; 2], sub0: &[Sub; 2],
                      extra: &Extra) -> GoalRes {
        let mut best: Option<(i64, Vec<(String, i64)>)> = None;
        for sem in 0..2 {
            let (mut s0, mut s1, mut s2) = (StageRules::new(), StageRules::new(), StageRules::new());
            let mut stack = vec![&br.trees[sem]];
            while let Some(t) = stack.pop() {
                match t {
                    Tree::Rule(rid, kids) => {
                        s2.insert(*rid, self.meta_of(*rid, extra));
                        stack.extend(kids.iter());
                    }
                    Tree::Init(f, _) if *f != att => {
                        let (rids, c) = sub1[sem].get(f).expect("carried privilege without a sigma1 derivation");
                        for &rid in rids {
                            s1.insert(rid, self.meta_of(rid, extra));
                        }
                        for cf in c {
                            let s = sub0[sem].get(cf).expect("sigma1 leaf without a sigma0 derivation");
                            self.sub_rules(s, &mut s0);
                        }
                    }
                    _ => {}
                }
            }
            let (cost, steps) = staged_pay_once(&[s0, s1, s2]);
            if best.as_ref().is_none_or(|b| cost < b.0) {
                best = Some((cost, steps));
            }
        }
        let (ub, steps) = best.unwrap();
        assert!(br.lb <= ub && ub <= br.tree, "bracket order broken (retreat)");
        GoalRes { lb: br.lb, ub, tree: br.tree, steps, scenario: String::new() }
    }

    pub fn whatif_lie(&mut self, r: usize, name: &str, changes: &[Change], capture: bool, check_undo: bool) -> Option<WhatIf> {
        self.run_scenario(r, name, Action::Links(changes), false, capture, check_undo)
            .map(|s| WhatIf { stats: s.stats, goals: s.sigma1, values: s.values })
    }

    pub fn whatif_links(&mut self, changes: &[Change], capture: bool, check_undo: bool) -> WhatIf {
        let h0 = if check_undo { Some(self.state_hash()) } else { None };
        let mut log = Vec::new();
        let stats = self.apply_link_changes(changes, None, &mut log);
        let tp = Instant::now();
        let goals = self.goal_results();
        self.prof[5] += tp.elapsed().as_secs_f64();
        let values = if capture { Some([self.canon_values(0), self.canon_values(1)]) } else { None };
        let tp = Instant::now();
        self.undo(log);
        self.prof[6] += tp.elapsed().as_secs_f64();
        if let Some(h) = h0 {
            assert_eq!(self.state_hash(), h, "undo did not restore the start state");
        }
        WhatIf { stats, goals, values }
    }

    /// Every stored group result equals a fresh evaluation (index completeness check for tests).
    pub fn groups_fresh(&mut self) -> Result<(), String> {
        for g in 0..self.groups.len() as u32 {
            if self.group_res[g as usize].is_none() {
                continue; // made by a configuration change that was undone; no flow uses it
            }
            let fresh = self.evaluate_group(g);
            let st = self.group_res[g as usize].as_ref().unwrap();
            if (st.fwd, st.ret, st.ok, &st.onpath, &st.free_ok) != (fresh.fwd, fresh.ret, fresh.ok, &fresh.onpath, &fresh.free_ok) {
                return Err(format!("group {:?} is stale", self.groups[g as usize]));
            }
        }
        Ok(())
    }

    pub fn router_index(&self, r: &str) -> usize {
        self.ridx[r]
    }

    /// Evaluate a group that is not part of the analyzer's state (on-path and must-reach included).
    pub fn evaluate_group_direct(&mut self, g: Group) -> GroupResult {
        self.calc.evaluate(&g, &self.routing, false, true, true)
    }

    /// The traffic group of (source, destination, service), without adding it to the analyzer state.
    pub fn query_group(&mut self, ep: Ep, dst: Dst, svc: &str) -> Group {
        let sv = self.syms.id(svc);
        self.group_for_query(ep, dst, sv)
    }

    /// Evaluate any group, local re-route included when `with_free` (the tests compare this with a
    /// brute-force walk over every forwarding path).
    pub fn evaluate_full(&mut self, g: &Group, with_free: bool) -> GroupResult {
        self.calc.evaluate(g, &self.routing, with_free, true, true)
    }

    /// Full reach result for the lab predictions (on-path and must-reach included, no re-route).
    pub fn predict_group(&mut self, src_subnet: &str, dst: Dst, svc: &str) -> GroupResult {
        let ep = Ep::Sn(self.syms.get(src_subnet));
        let sv = self.syms.get(svc);
        let gid = self.group_for_query(ep, dst, sv);
        self.calc.evaluate(&gid, &self.routing, false, true, true)
    }

    fn group_for_query(&mut self, ep: Ep, dst: Dst, svc: u32) -> Group {
        let n_before = self.groups.len();
        let g = self.group_for(ep, dst, svc);
        let grp = self.groups[g as usize];
        if self.groups.len() > n_before {
            // a query-only group: forget it again so the analyzer state is unchanged
            self.groups.pop();
            self.group_id.remove(&grp);
            self.group_flows.pop();
            self.group_res.pop();
            self.session_group.pop();
            self.group_rank.pop();
        }
        grp
    }
}

// ------------------------------------------------------------------ full recomputation (BL1)
/// Stage sigma1 from scratch with Knuth's batch method, reusing a0 (sigma0, base state).
pub fn staged_full_values(a0: &Analyzer, r: usize, name: &str, changes: &[Change]) -> Option<[BTreeMap<String, i64>; 2]> {
    if a0.value(Fact::Ctrl(r as u32), 0) == INF {
        return None;
    }
    let mut net1 = a0.net.clone();
    for ch in changes {
        net1.apply(ch);
    }
    let level = match a0.lv {
        0 => "C0",
        1 => "C1",
        _ => "C2",
    };
    let mut a1 = Analyzer::new(&net1, level);
    staged_batch(a0, &mut a1, r, name)
}

// ------------------------------------------------------------------ capability ladder
fn better(new: GoalRes, old: Option<GoalRes>) -> Option<GoalRes> {
    match old {
        None => Some(new),
        Some(o) => {
            if (new.ub, new.lb) < (o.ub, o.lb) {
                Some(new)
            } else {
                Some(o)
            }
        }
    }
}

pub struct LadderOut {
    pub levels: BTreeMap<String, Vec<(String, Option<GoalRes>)>>,
    pub first: Vec<(String, Option<String>)>,
    pub lies: usize,
    pub prefix_lies: usize,
    pub failures: usize,
    /// Pairs of link failures tried for F2 (0 when the network has more than F2_MAX_LINKS links).
    pub failure_pairs: usize,
    pub seconds: f64,
}

/// F2 (every pair of accidental link failures) is tried only on networks with at most this many
/// usable links: the number of pairs grows with the square of the number of links.
pub const F2_MAX_LINKS: usize = 64;

/// The capability ladder: C0 (hosts only), C1 (+ routers can be taken over), C2 (+ local re-route),
/// C3 (+ one own-link lie, staged), C4 (+ more-specific prefix lies, and stopping a lie afterwards),
/// F1 (C1 plus one accidental link failure) and F2 (C1 plus two, on networks with at most
/// F2_MAX_LINKS links). Each goal is labelled with the lowest of C0..C4 that reaches it. C0 to C3 and
/// F1 are exactly the levels of the Python reference.
pub fn ladder(net: &Network, check_undo: bool) -> LadderOut {
    ladder_opts(net, check_undo, true)
}

pub fn ladder_opts(net: &Network, check_undo: bool, with_c4: bool) -> LadderOut {
    let t0 = Instant::now();
    let mut levels: BTreeMap<String, Vec<(String, Option<GoalRes>)>> = BTreeMap::new();
    let mut an: HashMap<&str, Analyzer> = HashMap::new();
    for lv in ["C0", "C1", "C2"] {
        let a = Analyzer::new(net, lv);
        let res = a
            .goal_results()
            .into_iter()
            .map(|(g, r)| (g, r.map(|mut x| {
                x.scenario = "sigma0".into();
                x
            })))
            .collect();
        levels.insert(lv.into(), res);
        an.insert(lv, a);
    }
    let mut c3: Vec<(String, Option<GoalRes>)> = levels["C2"].clone();
    let mut c4: Vec<(String, Option<GoalRes>)> = levels["C2"].clone();
    let (mut n_lies, mut n_prefix) = (0, 0);
    {
        let a2 = an.get_mut("C2").unwrap();
        for r in a2.ctrl.clone() {
            if a2.value(Fact::Ctrl(r as u32), 0) == INF {
                continue;
            }
            for (name, changes) in a2.lie_menu(r) {
                let sc = a2.run_scenario(r, &name, Action::Links(&changes), with_c4, false, check_undo).unwrap();
                n_lies += 1;
                for (i, (_, v)) in sc.sigma1.into_iter().enumerate() {
                    if let Some(mut v) = v {
                        v.scenario = name.clone();
                        c3[i].1 = better(v, c3[i].1.take());
                    }
                }
                if with_c4 {
                    for (i, (_, v)) in sc.best.into_iter().enumerate() {
                        if let Some(mut v) = v {
                            if v.scenario.is_empty() {
                                v.scenario = name.clone();
                            }
                            c4[i].1 = better(v, c4[i].1.take());
                        }
                    }
                }
            }
            if with_c4 {
                for (name, s) in a2.prefix_menu(r) {
                    let sc = a2.run_scenario(r, &name, Action::Prefix(s), true, false, check_undo).unwrap();
                    n_prefix += 1;
                    for (i, (_, v)) in sc.best.into_iter().enumerate() {
                        if let Some(mut v) = v {
                            if v.scenario.is_empty() {
                                v.scenario = name.clone();
                            }
                            c4[i].1 = better(v, c4[i].1.take());
                        }
                    }
                }
            }
        }
    }
    for i in 0..c4.len() {
        if let Some(v) = c3[i].1.clone() {
            c4[i].1 = better(v, c4[i].1.take());
        }
    }
    levels.insert("C3".into(), c3);
    if with_c4 {
        levels.insert("C4".into(), c4);
    }
    let mut f1: Vec<(String, Option<GoalRes>)> = net.goals.iter().map(|g| (g.clone(), None)).collect();
    let a1 = an.get_mut("C1").unwrap();
    let fails = a1.failures();
    for (name, changes) in &fails {
        let res = a1.whatif_links(changes, false, check_undo);
        for (i, (_, v)) in res.goals.into_iter().enumerate() {
            if let Some(mut v) = v {
                v.scenario = name.clone();
                f1[i].1 = better(v, f1[i].1.take());
            }
        }
    }
    levels.insert("F1".into(), f1);
    // F2: every pair of accidental link failures (C1), on small networks only
    let mut f2: Vec<(String, Option<GoalRes>)> = net.goals.iter().map(|g| (g.clone(), None)).collect();
    let mut failure_pairs = 0;
    if fails.len() <= F2_MAX_LINKS {
        for i in 0..fails.len() {
            for j in i + 1..fails.len() {
                let changes: Vec<Change> = fails[i].1.iter().chain(fails[j].1.iter()).cloned().collect();
                let res = a1.whatif_links(&changes, false, check_undo);
                failure_pairs += 1;
                for (gi, (_, v)) in res.goals.into_iter().enumerate() {
                    if let Some(mut v) = v {
                        v.scenario = format!("{} + {}", fails[i].0, fails[j].0);
                        f2[gi].1 = better(v, f2[gi].1.take());
                    }
                }
            }
        }
    }
    levels.insert("F2".into(), f2);
    let order: &[&str] = if with_c4 { &["C0", "C1", "C2", "C3", "C4"] } else { &["C0", "C1", "C2", "C3"] };
    let first = net
        .goals
        .iter()
        .enumerate()
        .map(|(i, g)| {
            let lv = order.iter().find(|lv| levels[**lv][i].1.is_some()).map(|s| s.to_string());
            (g.clone(), lv)
        })
        .collect();
    LadderOut { levels, first, lies: n_lies, prefix_lies: n_prefix, failures: fails.len(), failure_pairs, seconds: t0.elapsed().as_secs_f64() }
}

/// RQ4 row: what taking over one router (alone) gives the attacker, against the C0 baseline.
pub struct Criticality {
    pub router: String,
    pub c1_new: usize,
    pub c1_cheaper: usize,
    pub c3_new: usize,
    pub c3_cheaper: usize,
    pub c4_new: usize,
    pub c4_cheaper: usize,
}

/// For each router alone: make it the only router that can be taken over (management reachable
/// from every zone, weakness p = 0.5) and count the goals it makes reachable or cheaper, without
/// lies (C1), with own-link lies (C3) and with every lie (C4).
pub fn router_criticality(net: &Network) -> Vec<Criticality> {
    let mut base = net.clone();
    for r in base.routers.values_mut() {
        r.weakness = None;
        r.mgmt_from.clear();
    }
    let zones: Vec<String> = {
        let mut z: Vec<String> = base.subnets.values().map(|s| s.zone.clone()).collect();
        z.push(INFRA.to_string());
        z.sort();
        z.dedup();
        z
    };
    let b = ladder_opts(&base, false, false);
    let c0 = &b.levels["C0"];
    let gain = |res: &Vec<(String, Option<GoalRes>)>| -> (usize, usize) {
        let (mut new, mut cheaper) = (0, 0);
        for (i, (_, v)) in res.iter().enumerate() {
            match (&c0[i].1, v) {
                (None, Some(_)) => new += 1,
                (Some(o), Some(v)) if cost_part(v.ub) < cost_part(o.ub) => cheaper += 1,
                _ => {}
            }
        }
        (new, cheaper)
    };
    let mut rows = Vec::new();
    for rn in base.routers.keys().cloned().collect::<Vec<_>>() {
        let mut n = base.clone();
        let r = n.routers.get_mut(&rn).unwrap();
        r.weakness = Some(crate::model::Vuln { id: format!("weak-{rn}"), p: 0.5 });
        r.mgmt_from = zones.clone();
        let out = ladder(&n, false);
        let (c1_new, c1_cheaper) = gain(&out.levels["C1"]);
        let (c3_new, c3_cheaper) = gain(&out.levels["C3"]);
        let (c4_new, c4_cheaper) = gain(&out.levels["C4"]);
        rows.push(Criticality { router: rn, c1_new, c1_cheaper, c3_new, c3_cheaper, c4_new, c4_cheaper });
    }
    rows
}

/// Stage sigma1 of a prefix lie from scratch (Knuth batch), reusing a0 (sigma0, base state):
/// a fresh build with the lie active, network facts new in sigma1 depending on the lie, and
/// privileges floored at their sigma0 values.
pub fn staged_full_prefix(a0: &Analyzer, r: usize, subnet: &str, name: &str) -> Option<[BTreeMap<String, i64>; 2]> {
    if a0.value(Fact::Ctrl(r as u32), 0) == INF {
        return None;
    }
    let level = match a0.lv {
        0 => "C0",
        1 => "C1",
        _ => "C2",
    };
    let mut a1 = Analyzer::new_opts(&a0.net, level, Some((subnet, &a0.routers[r])));
    staged_batch(a0, &mut a1, r, name)
}

/// The stage-sigma1 batch: a1 is a fresh build of the network during the lie. A network fact of a1
/// that sigma0 (a0) does not have depends on the lie. Facts are matched by canonical name, so a0 may
/// be an analyzer whose flows and symbols were made in another order (after configuration changes).
/// The rule system of stage sigma1 of a lie, as the staged batch solves it: the canonical name of
/// every fact (by fact id), the rules, and the initial values (the attacker at 0 and every sigma0
/// privilege at its sigma0 value) under the sum rule and under the max rule.
pub struct StagedSystem {
    pub names: Vec<String>,
    pub rules: Vec<Rule>,
    pub init: [Vec<(u32, i64)>; 2],
}

/// The sigma1 system of the own-link lie `changes` by router r, from a fresh build of the network
/// during the lie (None if r cannot be controlled in sigma0). Used by baselines that solve it
/// themselves, such as the Differential Dataflow comparison.
pub fn staged_system(a0: &Analyzer, r: usize, name: &str, changes: &[Change]) -> Option<StagedSystem> {
    if a0.value(Fact::Ctrl(r as u32), 0) == INF {
        return None;
    }
    let mut net1 = a0.net.clone();
    for ch in changes {
        net1.apply(ch);
    }
    let level = match a0.lv {
        0 => "C0",
        1 => "C1",
        _ => "C2",
    };
    let mut a1 = Analyzer::new(&net1, level);
    Some(staged_build(a0, &mut a1, r, name))
}

fn staged_batch(a0: &Analyzer, a1: &mut Analyzer, r: usize, name: &str) -> Option<[BTreeMap<String, i64>; 2]> {
    let sys = staged_build(a0, a1, r, name);
    let mut out: [BTreeMap<String, i64>; 2] = [BTreeMap::new(), BTreeMap::new()];
    for sem in 0..2 {
        let vals = knuth(sys.names.len(), &sys.rules, &sys.init[sem], if sem == 0 { Sem::Sum } else { Sem::Max });
        for (i, n) in sys.names.iter().enumerate() {
            if vals[i] != INF {
                out[sem].insert(n.clone(), vals[i]);
            }
        }
    }
    Some(out)
}

/// The stage-sigma1 rules: a1 is a fresh build of the network during the lie. A network fact of a1
/// that sigma0 (a0) does not have depends on the lie. Facts are matched by canonical name, so a0 may
/// be an analyzer whose flows and symbols were made in another order (after configuration changes).
fn staged_build(a0: &Analyzer, a1: &mut Analyzer, r: usize, name: &str) -> StagedSystem {
    let nm = a1.syms.id(name);
    let lie = a1.fact(Fact::Lie(r as u32, nm));
    let key = |a: &Analyzer, b: &Base| {
        (a.canon(a.facts[b.head as usize]), b.body.iter().map(|&x| a.canon(a.facts[x as usize])).collect::<Vec<String>>(), b.w)
    };
    // a network fact's head names its flow (reach of one source, destination and service, or a
    // session's on-path router), so one set over all flows is the same as a per-flow comparison
    let base0: HashSet<(String, Vec<String>, i64)> = a0.flow_rules.iter().flatten().map(|(_, b)| key(a0, b)).collect();
    let mut rules: Vec<Rule> = Vec::new();
    let mut network: HashSet<u32> = HashSet::new();
    for fr in &a1.flow_rules {
        for (rid, _) in fr {
            network.insert(*rid);
        }
    }
    for (rid, m) in a1.metas.iter().enumerate() {
        if let Some(m) = m {
            if !network.contains(&(rid as u32)) {
                rules.push(Rule { head: m.head, body: m.body.clone(), w: m.w });
            }
        }
    }
    for fr in &a1.flow_rules {
        for (_, b) in fr {
            let mut body = b.body.clone();
            if !base0.contains(&key(a1, b)) {
                body.push(lie);
            }
            rules.push(Rule { head: b.head, body, w: b.w });
        }
    }
    let c = a1.fact(Fact::Ctrl(r as u32));
    rules.push(Rule { head: lie, body: vec![c], w: a1.w_lie });
    let att = a1.fact_id[&Fact::Exec(a1.syms.get(&a1.net.attacker))];
    let ids: HashMap<String, u32> = a1.facts.iter().enumerate().map(|(i, &f)| (a1.canon(f), i as u32)).collect();
    let mut init: [Vec<(u32, i64)>; 2] = [Vec::new(), Vec::new()];
    for (sem, out) in init.iter_mut().enumerate() {
        let mut m: HashMap<u32, i64> = HashMap::new();
        m.insert(att, 0);
        for (i, &f) in a0.facts.iter().enumerate() {
            let v = a0.solvers[sem].val[i];
            if f.is_privilege() && v != INF {
                if let Some(&j) = ids.get(&a0.canon(f)) {
                    let e = m.entry(j).or_insert(INF);
                    *e = (*e).min(v);
                }
            }
        }
        let mut v: Vec<(u32, i64)> = m.into_iter().collect();
        v.sort_unstable();
        *out = v;
    }
    let names = a1.facts.iter().map(|&f| a1.canon(f)).collect();
    StagedSystem { names, rules, init }
}

/// The retreat stage sigma0' from scratch: sigma0's rules, with every privilege that has a value in
/// sigma1 carried in as an initial value (Knuth batch). `sigma1` are canonical sigma1 values.
pub fn retreat_full_values(a0: &Analyzer, sigma1: &[BTreeMap<String, i64>; 2]) -> [BTreeMap<String, i64>; 2] {
    let rules: Vec<Rule> = a0
        .metas
        .iter()
        .filter_map(|m| m.as_ref().map(|m| Rule { head: m.head, body: m.body.clone(), w: m.w }))
        .collect();
    let mut out: [BTreeMap<String, i64>; 2] = [BTreeMap::new(), BTreeMap::new()];
    let names: HashMap<String, u32> = a0.facts.iter().enumerate().map(|(i, &f)| (a0.canon(f), i as u32)).collect();
    for sem in 0..2 {
        let mut init: HashMap<u32, i64> = HashMap::new();
        init.insert(a0.attacker_fact(), 0);
        for (name, &v) in &sigma1[sem] {
            if let Some(&j) = names.get(name) {
                if a0.facts[j as usize].is_privilege() {
                    let e = init.entry(j).or_insert(INF);
                    *e = (*e).min(v);
                }
            }
        }
        let init_v: Vec<(u32, i64)> = init.into_iter().collect();
        let vals = knuth(a0.facts.len(), &rules, &init_v, if sem == 0 { Sem::Sum } else { Sem::Max });
        for (i, &f) in a0.facts.iter().enumerate() {
            if vals[i] != INF {
                out[sem].insert(a0.canon(f), vals[i]);
            }
        }
    }
    out
}
