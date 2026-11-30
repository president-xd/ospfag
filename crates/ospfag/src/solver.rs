//! Solvers (Parts F and G): incremental DynamicSWSF-FP (Ramalingam & Reps) with stage floors,
//! Knuth's batch method, and witnesses. Facts and rules are dense integer ids; costs are i64.

use crate::model::{add_cost, INF};
use std::cmp::Reverse;
use crate::fx::FxMap;
use std::collections::{BTreeMap, BinaryHeap};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Sem {
    Sum,
    Max,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Rule {
    pub head: u32,
    pub body: Vec<u32>,
    pub w: i64,
}

#[derive(Default, Clone, Debug)]
pub struct CommitStats {
    pub pops: u64,
    pub rhs: u64,
    pub changed_facts: u64,
    pub delta: u64,
}

pub struct DynamicSolver {
    pub sem: Sem,
    pub rules: Vec<Option<Rule>>,
    pub by_head: Vec<Vec<u32>>,
    pub by_body: Vec<Vec<u32>>,
    pub init: Vec<i64>,
    pub val: Vec<i64>,
    is_priv: Vec<bool>,
    pending: Vec<u32>,
    in_pending: Vec<bool>,
    stage: bool,
    snap: FxMap<u32, i64>,
    changed: FxMap<u32, i64>,
    key: Vec<i64>,
    pub total_pops: u64,
    pub total_rhs: u64,
}

const NO_KEY: i64 = i64::MIN;

fn remove_from(v: &mut Vec<u32>, x: u32) {
    let i = v.iter().position(|&y| y == x).expect("rule not indexed");
    v.swap_remove(i);
}

impl DynamicSolver {
    pub fn new(sem: Sem) -> Self {
        DynamicSolver {
            sem,
            rules: Vec::new(),
            by_head: Vec::new(),
            by_body: Vec::new(),
            init: Vec::new(),
            val: Vec::new(),
            is_priv: Vec::new(),
            pending: Vec::new(),
            in_pending: Vec::new(),
            stage: false,
            snap: FxMap::default(),
            changed: FxMap::default(),
            key: Vec::new(),
            total_pops: 0,
            total_rhs: 0,
        }
    }

    /// Facts are created by the engine in order; this keeps every per-fact array the right size.
    pub fn add_fact(&mut self, is_priv: bool) {
        self.by_head.push(Vec::new());
        self.by_body.push(Vec::new());
        self.init.push(INF);
        self.val.push(INF);
        self.is_priv.push(is_priv);
        self.in_pending.push(false);
        self.key.push(NO_KEY);
    }

    fn mark(&mut self, f: u32) {
        if !self.in_pending[f as usize] {
            self.in_pending[f as usize] = true;
            self.pending.push(f);
        }
    }

    pub fn add_rule(&mut self, rid: u32, head: u32, body: &[u32], w: i64) {
        assert!(w > 0, "every step must have a strictly positive cost (A1)");
        let r = rid as usize;
        if self.rules.len() <= r {
            self.rules.resize(r + 1, None);
        }
        assert!(self.rules[r].is_none());
        self.by_head[head as usize].push(rid);
        for &x in body {
            self.by_body[x as usize].push(rid);
        }
        self.rules[r] = Some(Rule { head, body: body.to_vec(), w });
        self.mark(head);
    }

    pub fn remove_rule(&mut self, rid: u32) {
        let rule = self.rules[rid as usize].take().expect("no such rule");
        remove_from(&mut self.by_head[rule.head as usize], rid);
        for &x in &rule.body {
            remove_from(&mut self.by_body[x as usize], rid);
        }
        self.mark(rule.head);
    }

    pub fn set_init(&mut self, f: u32, v: i64) {
        self.init[f as usize] = v;
        self.mark(f);
    }

    pub fn in_stage(&self) -> bool {
        self.stage
    }

    pub fn begin_stage(&mut self) {
        assert!(!self.stage);
        self.stage = true;
        self.snap.clear();
    }

    pub fn end_stage(&mut self) {
        let keys: Vec<u32> = self.snap.keys().copied().collect();
        for f in keys {
            self.mark(f);
        }
        self.stage = false;
        self.snap.clear();
    }

    /// Privilege facts whose value is now below their value at stage start: (fact, new value).
    pub fn stage_improvements(&self) -> Vec<(u32, i64)> {
        let mut out: Vec<(u32, i64)> =
            self.snap.iter().filter(|(f, old)| self.val[**f as usize] < **old).map(|(f, _)| (*f, self.val[*f as usize])).collect();
        out.sort_unstable();
        out
    }

    pub fn floor(&self, f: u32) -> Option<i64> {
        if !self.stage || !self.is_priv[f as usize] {
            return None;
        }
        Some(*self.snap.get(&f).unwrap_or(&self.val[f as usize]))
    }

    #[inline]
    pub fn eval_rule(&self, rule: &Rule) -> i64 {
        let mut acc: i64 = 0;
        for &x in &rule.body {
            let v = self.val[x as usize];
            if v == INF {
                return INF;
            }
            match self.sem {
                Sem::Sum => acc = add_cost(acc, v),
                Sem::Max => {
                    if v > acc {
                        acc = v
                    }
                }
            }
        }
        add_cost(rule.w, acc)
    }

    fn rhs(&mut self, f: u32) -> i64 {
        self.total_rhs += 1;
        let mut r = self.init[f as usize];
        for &rid in &self.by_head[f as usize] {
            let e = self.eval_rule(self.rules[rid as usize].as_ref().unwrap());
            if e < r {
                r = e;
            }
        }
        if let Some(fl) = self.floor(f) {
            if fl < r {
                r = fl;
            }
        }
        r
    }

    fn set(&mut self, f: u32, v: i64) {
        let old = self.val[f as usize];
        if self.stage && self.is_priv[f as usize] {
            self.snap.entry(f).or_insert(old);
        }
        self.changed.entry(f).or_insert(old);
        self.val[f as usize] = v;
    }

    pub fn commit(&mut self) -> CommitStats {
        let (pops0, rhs0) = (self.total_pops, self.total_rhs);
        self.changed.clear();
        let mut heap: BinaryHeap<Reverse<(i64, u64, u32)>> = BinaryHeap::new();
        let mut tie: u64 = 0;
        let pending = std::mem::take(&mut self.pending);
        for &f in &pending {
            self.in_pending[f as usize] = false;
        }
        let mut touched_keys: Vec<u32> = Vec::new();
        macro_rules! consider {
            ($f:expr) => {{
                let f: u32 = $f;
                let r = self.rhs(f);
                let v = self.val[f as usize];
                if r != v {
                    let k = if r < v { r } else { v };
                    if self.key[f as usize] != k {
                        if self.key[f as usize] == NO_KEY {
                            touched_keys.push(f);
                        }
                        self.key[f as usize] = k;
                        tie += 1;
                        heap.push(Reverse((k, tie, f)));
                    }
                } else {
                    self.key[f as usize] = NO_KEY;
                }
            }};
        }
        for &f in &pending {
            consider!(f);
        }
        while let Some(Reverse((k, _, f))) = heap.pop() {
            if self.key[f as usize] != k {
                continue;
            }
            self.key[f as usize] = NO_KEY;
            let r = self.rhs(f);
            let v = self.val[f as usize];
            if r == v {
                continue;
            }
            self.total_pops += 1;
            if r < v {
                self.set(f, r);
            } else {
                self.set(f, INF);
                consider!(f);
            }
            let users = self.by_body[f as usize].clone();
            for rid in users {
                let h = self.rules[rid as usize].as_ref().unwrap().head;
                consider!(h);
            }
        }
        for f in touched_keys {
            self.key[f as usize] = NO_KEY;
        }
        let mut changed_facts = 0u64;
        let mut delta = 0u64;
        for (&f, &old) in &self.changed {
            if self.val[f as usize] != old {
                changed_facts += 1;
                delta += 1 + (self.by_head[f as usize].len() + self.by_body[f as usize].len()) as u64;
            }
        }
        CommitStats { pops: self.total_pops - pops0, rhs: self.total_rhs - rhs0, changed_facts, delta }
    }
}

/// Knuth's batch method: least values for all facts. `n_facts` facts, `init` as (fact, value).
pub fn knuth(n_facts: usize, rules: &[Rule], init: &[(u32, i64)], sem: Sem) -> Vec<i64> {
    let mut users: Vec<Vec<usize>> = vec![Vec::new(); n_facts];
    let mut waiting: Vec<usize> = Vec::with_capacity(rules.len());
    let mut heap: BinaryHeap<Reverse<(i64, u64, u32)>> = BinaryHeap::new();
    let mut tie = 0u64;
    for &(f, v) in init {
        tie += 1;
        heap.push(Reverse((v, tie, f)));
    }
    for (i, r) in rules.iter().enumerate() {
        waiting.push(r.body.len());
        if r.body.is_empty() {
            tie += 1;
            heap.push(Reverse((r.w, tie, r.head)));
        }
        for &x in &r.body {
            users[x as usize].push(i);
        }
    }
    let mut fin = vec![INF; n_facts];
    let mut done = vec![false; n_facts];
    while let Some(Reverse((v, _, f))) = heap.pop() {
        if done[f as usize] {
            continue;
        }
        done[f as usize] = true;
        fin[f as usize] = v;
        for &i in &users[f as usize] {
            waiting[i] -= 1;
            if waiting[i] == 0 {
                let r = &rules[i];
                if !done[r.head as usize] {
                    let mut acc = 0i64;
                    for &x in &r.body {
                        match sem {
                            Sem::Sum => acc = add_cost(acc, fin[x as usize]),
                            Sem::Max => acc = acc.max(fin[x as usize]),
                        }
                    }
                    tie += 1;
                    heap.push(Reverse((add_cost(r.w, acc), tie, r.head)));
                }
            }
        }
    }
    fin
}

/// Derivation tree achieving val[f]: Rule(rid, children) | Init(f, v) | Carried(f, v).
#[derive(Clone, Debug)]
#[allow(dead_code)] // the fact id of an Init leaf is kept for debugging output
pub enum Tree {
    Rule(u32, Vec<Tree>),
    Init(u32, i64),
    Carried(u32, i64),
}

pub fn witness(s: &DynamicSolver, f: u32) -> Tree {
    let v = s.val[f as usize];
    if s.init[f as usize] == v {
        return Tree::Init(f, v);
    }
    // the smallest rule id that achieves the value (the same choice as the Python reference)
    let mut best: Option<u32> = None;
    for &rid in &s.by_head[f as usize] {
        if best.is_none_or(|b| rid < b) && s.eval_rule(s.rules[rid as usize].as_ref().unwrap()) == v {
            best = Some(rid);
        }
    }
    if let Some(rid) = best {
        let rule = s.rules[rid as usize].as_ref().unwrap();
        let kids = rule.body.iter().map(|&x| witness(s, x)).collect();
        return Tree::Rule(rid, kids);
    }
    if s.floor(f) == Some(v) {
        return Tree::Carried(f, v);
    }
    panic!("no derivation achieves the value of fact {f}");
}

/// Rule ids in the tree (with repeats) and carried leaves.
pub fn tree_rules(t: &Tree, rids: &mut Vec<u32>, carried: &mut Vec<u32>) {
    match t {
        Tree::Rule(rid, kids) => {
            rids.push(*rid);
            for k in kids {
                tree_rules(k, rids, carried);
            }
        }
        Tree::Carried(f, _) => carried.push(*f),
        Tree::Init(..) => {}
    }
}

pub fn tree_sum(t: &Tree, s: &DynamicSolver) -> i64 {
    match t {
        Tree::Rule(rid, kids) => kids.iter().fold(s.rules[*rid as usize].as_ref().unwrap().w, |a, k| add_cost(a, tree_sum(k, s))),
        Tree::Init(_, v) | Tree::Carried(_, v) => *v,
    }
}

/// One attack plan of `k_best_hyperpaths`: its cost under the sum rule (the derivation tree with
/// repeats, as TREE), the chosen rule (index into the rule list) of every derived fact it uses, in
/// back-order (each fact after a rule that needs it; the goal first).
#[derive(Clone, Debug)]
pub struct Hyperpath {
    pub cost: i64,
    pub choice: Vec<(u32, usize)>,
}

/// The k cheapest hyperpaths to `goal` under the sum rule, in order of cost: the K shortest
/// hyperpaths of Nielsen, Andersen and Pretolani (2005) by Lawler's partitioning. A hyperpath picks one
/// rule for every derived fact it needs (facts with an initial value are its sources); its cost is the
/// sum rule's value of that choice. Each subproblem fixes the rules of the first i-1 facts of the
/// parent plan in back-order and forbids the rule of the i-th; Knuth's method solves it on the rules
/// left. Ties in cost are broken by the order in which plans were found.
pub fn k_best_hyperpaths(n_facts: usize, rules: &[Rule], init: &[(u32, i64)], goal: u32, k: usize) -> Vec<Hyperpath> {
    let mut ini = vec![INF; n_facts];
    for &(f, v) in init {
        ini[f as usize] = ini[f as usize].min(v);
    }
    // the best plan under constraints: fixed[f] = the only rule allowed for f; forbidden (f, rule)
    let solve = |fixed: &BTreeMap<u32, usize>, forbidden: &[(u32, usize)]| -> Option<Hyperpath> {
        let keep: Vec<usize> = (0..rules.len())
            .filter(|&i| {
                let h = rules[i].head;
                fixed.get(&h).is_none_or(|&r| r == i) && !forbidden.contains(&(h, i))
            })
            .collect();
        let sub: Vec<Rule> = keep.iter().map(|&i| rules[i].clone()).collect();
        let val = knuth(n_facts, &sub, init, Sem::Sum);
        if val[goal as usize] == INF {
            return None;
        }
        // read the plan back from the goal: a fact at its initial value is a source; otherwise the
        // first kept rule that attains its value (every body value is then smaller, so no cycle)
        let mut choice = Vec::new();
        let mut seen = vec![false; n_facts];
        let mut queue = std::collections::VecDeque::from([goal]);
        seen[goal as usize] = true;
        while let Some(f) = queue.pop_front() {
            if ini[f as usize] == val[f as usize] {
                continue;
            }
            let (j, r) = sub
                .iter()
                .enumerate()
                .find(|(_, r)| r.head == f && r.body.iter().all(|&b| val[b as usize] != INF)
                    && r.body.iter().fold(r.w, |a, &b| crate::model::add_cost(a, val[b as usize])) == val[f as usize])
                .expect("a derived fact has a rule that attains its value");
            choice.push((f, keep[j]));
            for &b in &r.body {
                if !seen[b as usize] {
                    seen[b as usize] = true;
                    queue.push_back(b);
                }
            }
        }
        Some(Hyperpath { cost: val[goal as usize], choice })
    };
    type Cand = (Hyperpath, BTreeMap<u32, usize>, Vec<(u32, usize)>);
    let mut heap: BinaryHeap<Reverse<(i64, u64)>> = BinaryHeap::new();
    let mut cands: Vec<Option<Cand>> = Vec::new();
    let mut out = Vec::new();
    if let Some(p) = solve(&BTreeMap::new(), &[]) {
        heap.push(Reverse((p.cost, 0)));
        cands.push(Some((p, BTreeMap::new(), Vec::new())));
    }
    while out.len() < k {
        let Some(Reverse((_, id))) = heap.pop() else { break };
        let (p, fixed, forbidden) = cands[id as usize].take().unwrap();
        let mut fx = fixed.clone();
        for &(f, r) in &p.choice {
            if !fixed.contains_key(&f) {
                let mut fb = forbidden.clone();
                fb.push((f, r));
                if let Some(q) = solve(&fx, &fb) {
                    heap.push(Reverse((q.cost, cands.len() as u64)));
                    cands.push(Some((q, fx.clone(), fb)));
                }
            }
            fx.insert(f, r);
        }
        out.push(p);
    }
    out
}

/// T7, the decremental special case (Shiloach and Even 1981; theory.md, O4): distances in steps from a
/// source in a directed graph without AND nodes (an OR-only attack graph with every step counted as 1)
/// under edge deletions only (a campaign that only patches). Every vertex keeps its level and a
/// pointer into its in-edges; a level only grows, each growth rescans the in-edges once, and a level
/// above n means unreachable, so all deletions together cost O(m n).
pub struct EsTree {
    inn: Vec<Vec<(usize, bool)>>,
    out: Vec<Vec<usize>>,
    level: Vec<usize>,
    ptr: Vec<usize>,
    src: usize,
}

impl EsTree {
    pub const UNREACHED: usize = usize::MAX;

    pub fn new(n: usize, edges: &[(usize, usize)], src: usize) -> EsTree {
        let mut inn = vec![Vec::new(); n];
        let mut out = vec![Vec::new(); n];
        for &(u, v) in edges {
            inn[v].push((u, true));
            out[u].push(v);
        }
        let mut level = vec![Self::UNREACHED; n];
        level[src] = 0;
        let mut q = std::collections::VecDeque::from([src]);
        while let Some(u) = q.pop_front() {
            for &v in &out[u] {
                if level[v] == Self::UNREACHED {
                    level[v] = level[u] + 1;
                    q.push_back(v);
                }
            }
        }
        EsTree { inn, out, level, ptr: vec![0; n], src }
    }

    pub fn level(&self, v: usize) -> usize {
        self.level[v]
    }

    /// Delete one copy of the edge u -> v (if present) and repair the levels.
    pub fn delete(&mut self, u: usize, v: usize) {
        let Some(e) = self.inn[v].iter_mut().find(|(w, alive)| *w == u && *alive) else { return };
        e.1 = false;
        if let Some(i) = self.out[u].iter().position(|&x| x == v) {
            self.out[u].swap_remove(i);
        }
        let n = self.level.len();
        // vertices whose support may be gone, by level (a bucket queue)
        let mut buckets: Vec<Vec<usize>> = vec![Vec::new(); n + 2];
        if self.level[v] != Self::UNREACHED && v != self.src {
            buckets[self.level[v]].push(v);
        }
        let mut b = 0;
        while b < buckets.len() {
            let Some(x) = buckets[b].pop() else {
                b += 1;
                continue;
            };
            if self.level[x] != b {
                continue; // already moved on
            }
            loop {
                let lx = self.level[x];
                // look for an in-neighbour one level below, from the pointer on
                let mut found = false;
                while self.ptr[x] < self.inn[x].len() {
                    let (w, alive) = self.inn[x][self.ptr[x]];
                    if alive && self.level[w] != Self::UNREACHED && self.level[w] + 1 == lx {
                        found = true;
                        break;
                    }
                    self.ptr[x] += 1;
                }
                if found {
                    break;
                }
                // no support at this level: x goes one level down the tree, its children may lose theirs
                self.ptr[x] = 0;
                if lx + 1 > n {
                    self.level[x] = Self::UNREACHED;
                } else {
                    self.level[x] = lx + 1;
                }
                for &y in &self.out[x] {
                    if self.level[y] != Self::UNREACHED && self.level[y] == lx + 1 && y != self.src {
                        buckets[lx + 1].push(y);
                    }
                }
                if self.level[x] == Self::UNREACHED {
                    break;
                }
            }
        }
    }
}
