# bl-ddflow: baseline BL7 (a general incremental Datalog engine)

The reviewer question: *why not just run the rules in an incremental Datalog engine?*
This crate runs exactly the analyzer's ground rules in **Differential Dataflow** (DD), keeps the
values up to date under the same link changes, and compares values and update times with our
solver.

Versions: `differential-dataflow = 0.26.1`, `timely = 0.32.0` (crates.io, pinned with `=`),
Rust 1.98.0, one timely worker thread (our solver is single-threaded too).

## What is computed

Input, from `ospfag` only through its public API:

- the ground rules `Analyzer::live_rules()`: `(rule id, head fact, body facts, cost w)`, w > 0;
- the attacker fact `Analyzer::attacker_fact()` with initial value 0.

Output: for every fact f the least value

    v(f) = min( init(f), min over rules r with head f of  w(r) + SUM over b in body(r) of v(b) )

defined only when every body fact of r has a value (rules with an empty body give w). This is the
`sum` semantics of our solver (`DynamicSolver` with `Sem::Sum`, and `knuth(.., Sem::Sum)`).

## The dataflow (`src/dd.rs`)

```
rules  : (rid, head, body, w)          init : (fact, v)
info    = rules -> (rid, (head, w, |body|))                arranged by rid       (outside the loop)
by_body = rules -> (b, rid) for each b in body             arranged by fact      (outside the loop)
seeds   = (init  ++  (head, w) for empty-body rules)  -> reduce: min per fact

values = seeds.iterate(|v_k|
    v_k  join by_body          -> (rid, v(b))              one record per body fact that has a value
         reduce per rid        -> (rid, (n, s))             n = body facts with a value, s = sum
         join info, n == |body| -> (head, w + s)            the rule fires
         ++ seeds
         reduce: min per fact)                               = v_{k+1}
```

`v_0 = seeds`, `v_{k+1} = min(seeds, rules on v_k)`. With strictly positive costs `v_k(f)` is the
cheapest derivation tree of height at most k, so the loop stops at the least fixpoint (Knuth's
values). Seeds are reduced to one value per fact before the loop so the per-rule count `n` is
exact from the first iteration.

**Retractions.** A removed rule is a `-1` on the `rules` input. DD keeps every iteration's
collection as differences over (epoch, iteration) and corrects every iteration the removal reaches;
there is no deletion problem as in semi-naive evaluation. Its work is counted in differences per
(fact, iteration), so it is not bounded by the set of facts whose values change; a value that
rises is re-derived iteration by iteration. This is the case our solver (Ramalingam-Reps with a
heap) is designed to bound.

**Events.** Each event is `Analyzer::apply_permanent(changes)` on our engine. The input change for
DD is the rule-set difference `live_rules()` before vs after (rule ids are never reused, so a rule
whose content changes appears as one removal and one insertion). Events are a seeded walk: fail a
link (at most two down at once), restore a failed link, set one direction's OSPF cost (to 1, to
65535, or to a random value in 1..=100), or restore a changed cost. Two walks per network:

- *random*: every choice is random. In these redundant enterprise networks most such changes do
  not change any rule (the attack graph is unchanged), which is realistic but light work;
- *targeted*: each failure and cost change is the one of 40 random candidates that changes the
  most values (then: refreshes the most flows), judged by `whatif_links` on a separate screening
  analyzer, so the timed analyzer never sees the screening; restorations then undo them. This is
  the heavier case, with more rule removals.

## What is compared

Per run (network, level) and after the initial load and after every event:

1. DD values vs our engine's sum values `a.solvers[0].val`, for **every fact id** (a fact with no
   value must be absent from the DD output; DD must output exactly one value per fact);
2. cross-checks: a stand-alone `DynamicSolver` (Sum) fed the same rule difference, and a
   from-scratch `knuth` on the new rule set, must also equal the engine.

Timing per event (all wall-clock, `Instant`):

| column | what it measures |
|---|---|
| `dd_s` | feed the rule difference to DD, close the epoch, step until the probe passes |
| `ours_sum_solver_s` | the same rule difference into a stand-alone `DynamicSolver` (Sum): `remove_rule`/`add_rule` + `commit` |
| `engine_solvers_s` | `Stats.seconds - Stats.seconds_network`: commit of **both** our solvers (sum and max) inside `apply_permanent` |
| `engine_total_s` | `Stats.seconds`: everything in `apply_permanent` (routing, reach re-checks, rule refresh, both solvers) |
| `knuth_scratch_s` | Knuth's batch method from scratch on the new rule set |

`dd_s` and `ours_sum_solver_s` are the like-for-like pair (same input, same output). Neither
includes producing the rule difference, which is the engine's network part (`engine_network_s`) and
which any Datalog deployment would also need. From scratch: engine build (`Analyzer::new`), our
incremental solver given all rules, Knuth, and DD loading all rules to the fixpoint.

## What is NOT compared

- **Staged lie scenarios** (`whatif_lie`, levels C3/C4): stage floors and privileges carried from
  sigma0 into sigma1 / sigma0' are not encoded in DD. Only permanent link changes at C0..C2 are.
- **The max rule** (`Sem::Max`, the lower bound of the cost bracket) is not computed in DD; only
  the sum values are. (`engine_solvers_s` includes our max solver, which is why it is reported
  separately from the stand-alone sum solver.)
- **What-if with undo** (`whatif_links`) is not timed; events are permanent changes.
- **Witnesses / goal brackets** (derivation trees) are not produced by DD.
- **The network part** (routing, two-direction reach, rule generation) is not in DD. Both systems
  get the rule difference from our engine; `engine_network_s` is reported, not attributed to either.
- DD runs one worker thread; multi-worker scaling and alternative encodings (e.g. a min-monoid
  difference type) are not tried. The encoding above is the direct Datalog one.

## How to run

```
CARGO_TARGET_DIR=target/bl-ddflow cargo build --release -p bl-ddflow

# exact agreement on one or more networks (files or directories), levels C0..C2,
# 20 events each (targeted walk by default; --walk random for the random walk)
target/bl-ddflow/release/bl-ddflow check tests/golden/nets/ent0_policy.json
target/bl-ddflow/release/bl-ddflow check tests/golden/nets --events 20
# negative control: DD is never told about removed rules, so differences must be reported
target/bl-ddflow/release/bl-ddflow check tests/golden/nets/ent0_policy.json --no-retract

# golden networks (C0..C2, both walks, correctness) + generated networks (C2, both walks,
# correctness and timing; each run repeated 3 times, every time is the minimum over the repeats)
target/bl-ddflow/release/bl-ddflow bench --sizes 4,8,16,32,64,128 --seeds 5 --events 40 --repeat 3 --golden tests/golden/nets --golden-events 12 --out results/bl_ddflow
```

Adding this crate to the workspace (`crates/*`) also added its dependencies to the workspace
`Cargo.lock`; nothing else outside this crate and `results/bl_ddflow/` was changed.

`bench` generates the networks with `ospfag::generate::enterprise` (seed s, access N, ACL mode
policy/planted/random by seed), saves them in `results/bl_ddflow/nets/`, and writes
`events.csv` (one row per event), `runs.csv` (one row per network and level, with from-scratch
times), `summary.md` and `summary.json`.

## Results (2026-11-29, `results/bl_ddflow/`)

Full tables: `summary.md` (also `summary.json`); rows: `events.csv` (10,896 events), `runs.csv`
(768 runs); logs: `bench_log.txt`, `check_golden_*.txt`. The machine was shared with other jobs;
times are minima over 3 repeats of identical runs.

**Correctness: exact everywhere.** 0 differing facts in 768 bench runs / 10,896 events
(118 golden networks x C0..C2 x 2 walks x 12 events; 30 generated networks with 11 to 167 routers
x 2 walks x 40 events), plus `check` on all golden networks with 20 events per walk (354 runs,
7,080 events each walk). Every event also matched the stand-alone solver and Knuth. 2,806 events
removed rules. Negative control (`--no-retract`): 329 of 354 runs then differ, so the check does
see retractions.

**Update time, events that change at least one rule** (both walks, medians, ms):

| routers | events | DD | ours (sum solver) | DD / ours | engine total (`Stats.seconds`) | network + DD |
|---:|---:|---:|---:|---:|---:|---:|
| 11 | 224 | 1.09 | 0.0053 | 191x | 0.14 | 1.20 |
| 27 | 195 | 0.97 | 0.0054 | 169x | 0.47 | 1.38 |
| 47 | 180 | 0.95 | 0.0067 | 120x | 0.75 | 2.14 |
| 87 | 173 | 0.80 | 0.0079 | 100x | 1.93 | 3.60 |
| 167 | 92 | 0.86 | 0.0116 | 64x | 16.3 | 19.2 |

**From scratch** (medians, ms): at 87 routers DD 24.5, Knuth 1.14, our incremental solver given all
rules 6.3, full engine build 139; at 167 routers DD 109, Knuth 4.4, ours 36.5, engine 610.

How to read it:

- DD gives exactly our values, so "just use a Datalog engine" is possible for the sum values of
  permanent changes. Per update it is 64x to 191x slower than our solver (median); loading from
  scratch it is 22x to 73x slower than Knuth.
- DD needs about 0.6 ms even for a change of 1 to 3 values (0.06 to 0.14 ms for an epoch with no
  input change), and the gap shrinks as changes grow: 171x for 1-3 changed values, 44x for 31-300,
  13x above 300 (`summary.md`). For the largest events (about 670 rules
  removed, 679 values changed, 167 routers) DD took about 14 ms, our solver 1.1 ms and Knuth from
  scratch 4.6 ms, so DD's update was slower than recomputing from scratch.
- Retractions were not a pathology for DD on these networks (derivations are shallow): events with
  removals cost it about the same as insertion-only events relative to our solver (135x vs 152x).
  So the measured gap is constant overhead plus a per-value factor, not unbounded retraction work.
- Inside our engine the solvers are a small part of an update (median 0.01 to 0.02 ms of 0.1 to
  16 ms); the network part (routing, reach re-checks, rule refresh) dominates. Putting DD in place of
  our solvers would have made the median update 1.9x slower at 87 routers (3.6 vs 1.9 ms) and 1.2x
  slower at 167 routers (19.2 vs 16.3 ms), for the sum values only.
