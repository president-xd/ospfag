//! The ground rules as a Differential Dataflow program.
//!
//! Input: rules (rid, head, body, w) and initial values (fact, v). Output: (fact, v(f)) with
//!   v(f) = min( init(f), min over rules r with head f of w(r) + sum over b in body(r) of v(b) ),
//! defined only when every body fact has a value (the "sum" semantics of our solver), or with the
//! sum over the body replaced by the maximum (the "max" semantics, which gives the lower bound LB).
//! The recursion is a DD `iterate`: v_0 = seeds (initial values and empty-body rules, min per fact),
//! v_{k+1} = min(seeds, rules evaluated on v_k). With strictly positive weights this reaches the
//! least fixpoint (v_k is the cheapest derivation tree of height <= k). Changes to the rule set,
//! including retractions, are handled by DD itself: it maintains every iteration's collection as
//! differences over (epoch, iteration) and corrects all iterations the change reaches.

use differential_dataflow::input::{Input, InputSession};
use differential_dataflow::operators::Iterate;
use differential_dataflow::VecCollection;
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use timely::dataflow::operators::probe::Handle;
use timely::worker::Worker;

/// (rule id, head fact, body facts, cost)
pub type RuleRec = (u32, u32, Vec<u32>, i64);

fn least_values<'s>(
    rules: VecCollection<'s, u32, RuleRec>,
    init: VecCollection<'s, u32, (u32, i64)>,
    max: bool,
) -> VecCollection<'s, u32, (u32, i64)> {
    // rid -> (head, w, |body|), and body fact -> rid; both arranged once, outside the loop
    let info = rules.clone().map(|(rid, head, body, w)| (rid, (head, w, body.len() as u32))).arrange_by_key();
    let by_body = rules.clone().flat_map(|(rid, _h, body, _w)| body.into_iter().map(move |b| (b, rid))).arrange_by_key();
    // v_0: initial values and empty-body rules, min per fact (so every fact has at most one value)
    let seeds = rules
        .filter(|r| r.2.is_empty())
        .map(|(_rid, head, _b, w)| (head, w))
        .concat(init)
        .reduce(|_f, vs, out| out.push((*vs[0].0, 1isize)));
    seeds.clone().iterate(|scope, vals| {
        let info = info.enter(scope);
        let by_body = by_body.enter(scope);
        let seeds = seeds.enter(scope);
        // (rid, v(b)) for each body fact b that has a value
        vals.join_core(by_body, |_b, v, rid| Some((*rid, *v)))
            // per rule: how many body facts have a value, and the sum (or the maximum) of their values
            .reduce(move |_rid, vs, out| {
                let (mut n, mut s) = (0u32, 0i64);
                for (v, r) in vs {
                    n += *r as u32;
                    if max {
                        s = s.max(**v);
                    } else {
                        s += **v * (*r as i64);
                    }
                }
                out.push(((n, s), 1isize));
            })
            // the rule fires only when every body fact has a value
            .join_core(info, |_rid, ns, hwl| {
                let (n, s) = *ns;
                let (head, w, len) = *hwl;
                if n == len { Some((head, w + s)) } else { None }
            })
            .concat(seeds)
            .reduce(|_f, vs, out| out.push((*vs[0].0, 1isize)))
    })
}

type Buf = Rc<RefCell<Vec<((u32, i64), u32, isize)>>>;

pub struct Dd {
    pub rules: InputSession<u32, RuleRec, isize>,
    pub init: InputSession<u32, (u32, i64), isize>,
    probe: Handle<u32>,
    buf: Buf,
    acc: HashMap<(u32, i64), isize>,
    epoch: u32,
}

impl Dd {
    pub fn new(worker: &mut Worker, max: bool) -> Dd {
        let buf: Buf = Rc::new(RefCell::new(Vec::new()));
        let probe = Handle::new();
        let (b2, p2) = (buf.clone(), probe.clone());
        let (rules, init) = worker.dataflow::<u32, _, _>(move |scope| {
            let (rules_in, rules) = scope.new_collection::<RuleRec, isize>();
            let (init_in, init) = scope.new_collection::<(u32, i64), isize>();
            least_values(rules, init, max).inspect(move |x| b2.borrow_mut().push(x.clone())).probe_with(&p2);
            (rules_in, init_in)
        });
        Dd { rules, init, probe, buf, acc: HashMap::new(), epoch: 0 }
    }

    /// Close the current epoch and run until its output is complete (this is what we time).
    pub fn step(&mut self, worker: &mut Worker) {
        self.epoch += 1;
        self.rules.advance_to(self.epoch);
        self.init.advance_to(self.epoch);
        self.rules.flush();
        self.init.flush();
        let (probe, t) = (&self.probe, self.epoch);
        worker.step_while(|| probe.less_than(&t));
    }

    /// Fold the output updates seen so far into the accumulated collection; returns their number.
    pub fn absorb(&mut self) -> usize {
        let ups = std::mem::take(&mut *self.buf.borrow_mut());
        let n = ups.len();
        for (d, _t, r) in ups {
            let e = self.acc.entry(d).or_insert(0);
            *e += r;
            if *e == 0 {
                self.acc.remove(&d);
            }
        }
        n
    }

    /// The current output as fact -> value. Err if the output is not a function with unit counts.
    pub fn values(&self) -> Result<HashMap<u32, i64>, String> {
        let mut m = HashMap::with_capacity(self.acc.len());
        for (&(f, v), &r) in &self.acc {
            if r != 1 {
                return Err(format!("fact {f} value {v} has count {r}"));
            }
            if m.insert(f, v).is_some() {
                return Err(format!("fact {f} has two values"));
            }
        }
        Ok(m)
    }
}
