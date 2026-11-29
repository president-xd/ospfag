//! Solvers (Parts F and G): incremental DynamicSWSF-FP (Ramalingam & Reps) with stage floors,
//! Knuth's batch method, and witnesses. Facts and rules are dense integer ids; costs are i64.

use crate::model::INF;
use std::cmp::Reverse;
use crate::fx::FxMap;
use std::collections::BinaryHeap;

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
                Sem::Sum => acc += v,
                Sem::Max => {
                    if v > acc {
                        acc = v
                    }
                }
            }
        }
        rule.w + acc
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
                            Sem::Sum => acc += fin[x as usize],
                            Sem::Max => acc = acc.max(fin[x as usize]),
                        }
                    }
                    tie += 1;
                    heap.push(Reverse((r.w + acc, tie, r.head)));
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
        Tree::Rule(rid, kids) => s.rules[*rid as usize].as_ref().unwrap().w + kids.iter().map(|k| tree_sum(k, s)).sum::<i64>(),
        Tree::Init(_, v) | Tree::Carried(_, v) => *v,
    }
}
