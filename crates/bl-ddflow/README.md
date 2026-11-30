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

- **Prefix lies and the retreat stage** are not fed to DD. Own-link lies are (`lies`, below).
- **What-if with undo** (`whatif_links`) is not timed; events are permanent changes.
- **Witnesses / goal brackets** (derivation trees) are not produced by DD.
- **The network part** (routing, two-direction reach, rule generation) is not in DD. Both systems
  get the rule difference from our engine; `engine_network_s` is reported, not attributed to either.
- DD runs one worker thread; multi-worker scaling and alternative encodings (e.g. a min-monoid
  difference type) are not tried. The encoding above is the direct Datalog one.

## The max rule and staged lies

- `--sem max` (any command) makes DD compute the max rule (the body's maximum instead of its sum:
  the lower bound LB of the cost bracket) and compares it with our max solver. `bench --sem max
  ... --out results/bl_ddflow/max` is the final run: the same 10,896 events in 768 runs, 0 differing
  facts, and DD per update 59x to 278x slower than our max solver (median, events that change a
  rule; `results/bl_ddflow/max/summary.md`), about as under the sum rule.
- `lies` feeds own-link lies to DD. For each lie, `ospfag::engine::staged_system` gives the sigma1
  rule system that the staged batch solves (a fresh build during the lie, network rules new in the
  lie gated by the lie fact, the lie rule, and the sigma0 privileges as initial values). Facts are
  matched to DD's ids by canonical name; DD gets the multiset difference of the rules and the new
  initial values, and must give the staged batch values (`staged_full_values`). Then the
  difference is taken back and DD must give the sigma0 values again. The golden networks and three
  generated networks (8, 16 and 32 access routers), up to 5 lies each, are checked under both rules;
  results in `results/bl_ddflow/lies/` and `results/bl_ddflow/max/lies/`.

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
(768 runs); logs: `bench_log.txt`, `check_golden_*.txt`. The bench ran alone on the machine, on
mains power; times are minima over 3 repeats of identical runs.

**Correctness: exact everywhere.** 0 differing facts in 768 bench runs / 10,896 events
(118 golden networks x C0..C2 x 2 walks x 12 events; 30 generated networks with 11 to 167 routers
x 2 walks x 40 events), plus `check` on all golden networks with 20 events per walk (354 runs,
7,080 events each walk). Every event also matched the stand-alone solver and Knuth. 2,808 events
removed rules. Negative control (`--no-retract`): 329 of 354 runs then differ, so the check does
see retractions.

**Update time, events that change at least one rule** (both walks, medians, ms):

| routers | events | DD | ours (sum solver) | DD / ours | engine total (`Stats.seconds`) | network + DD |
|---:|---:|---:|---:|---:|---:|---:|
| 11 | 224 | 0.60 | 0.0022 | 269x | 0.08 | 0.67 |
| 27 | 195 | 0.53 | 0.0025 | 208x | 0.27 | 0.78 |
| 47 | 180 | 0.59 | 0.0048 | 123x | 0.49 | 1.31 |
| 87 | 173 | 0.57 | 0.0058 | 91x | 1.22 | 2.21 |
| 167 | 92 | 0.62 | 0.0091 | 59x | 11.2 | 11.9 |

**From scratch** (medians, ms): at 87 routers DD 16.3, Knuth 0.80, our incremental solver given all
rules 4.5, full engine build 87; at 167 routers DD 63.5, Knuth 3.1, ours 25.2, engine 383.

How to read it:

- DD gives exactly our values, so "just use a Datalog engine" is possible for the sum values of
  permanent changes. Per update it is 59x to 269x slower than our solver (median); loading from
  scratch it is 20x to 71x slower than Knuth.
- DD needs about 0.4 ms even for a change of 1 to 3 values (0.03 to 0.11 ms for an epoch with no
  input change), and the gap shrinks as changes grow: 186x for 1-3 changed values, 42x for 31-300,
  11x above 300 (`summary.md`). For the largest events (about 670 rules
  removed, 679 values changed, 167 routers) DD took 8 to 9 ms, our solver 0.8 ms and Knuth from
  scratch 3.2 ms, so DD's update was slower than recomputing from scratch.
- Retractions were not a pathology for DD on these networks (derivations are shallow): events with
  removals cost it about the same as insertion-only events relative to our solver (154x vs 154x).
  So the measured gap is constant overhead plus a per-value factor, not unbounded retraction work.
- Inside our engine the solvers are a small part of an update (median 0.004 to 0.014 ms of 0.08 to
  11 ms); the network part (routing, reach re-checks, rule refresh) dominates. Putting DD in place of
  our solvers would have made the median update 1.8x slower at 87 routers (2.2 vs 1.2 ms) and 1.06x
  slower at 167 routers (11.9 vs 11.2 ms), for the sum values only.


**Staged own-link lies** (`results/bl_ddflow/lies/`, `results/bl_ddflow/max/lies/`): 102 networks
with lies (the golden networks and the three generated ones), 476 lies. Under the sum rule and under
the max rule, DD gives the staged batch values for all 476 lies and returns to the sigma0 values
exactly for all 476 when the difference is taken back. A lie is a small difference (median 0 rules
removed, 1 added, plus the carried-in privileges as new initial values). DD needs a median 0.8 ms
per lie on the golden networks and 4.8 ms on the generated ones, under either rule, while our whole
what-if of the same lie (routing, reach, rules, both solvers, every goal, undo) takes 0.06 ms and
0.27 to 0.29 ms: about 14 and 17 times less. These are the medians of three runs per rule, each alone
on the machine and on mains power: the final runs in `results/bl_ddflow/lies/` and
`results/bl_ddflow/max/lies/`, and two repeats of each in `results/bl_ddflow/lies_repeats/`. The
final sum-rule run started 35 s after the machine went back to mains power and was slower on the
generated networks (DD 13.4 ms, ours 0.60 ms); its two repeats gave 4.8 ms and 0.27 to 0.29 ms, as
the max-rule runs did.