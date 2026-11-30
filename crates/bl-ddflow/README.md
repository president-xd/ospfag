# bl-ddflow: baseline BL7 (a general incremental Datalog engine)

The reviewer question: *why not just run the rules in an incremental Datalog engine?*
This crate runs exactly the analyzer's ground rules in **Differential Dataflow** (DD), keeps the
values up to date under the same link changes, and compares values and update times with our
solver.

Versions: `differential-dataflow = 0.26.1`, `timely = 0.32.0` (crates.io, pinned with `=`), one
timely worker thread (our solver is single-threaded too). The final results were made with rustc
1.100.1.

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

## Results

Final run on 2026-11-30, alone on the machine, on mains power, with the CPU at full speed; every
time is the minimum over 3 identical runs. Full tables: `results/bl_ddflow/summary.md` (sum rule),
`results/bl_ddflow/max/summary.md` (max rule), and `lies/summary.md` and `max/lies/summary.md` in the
same folders for the staged lies.

**Same values everywhere.** 768 runs and 10,896 events (118 saved test networks at levels C0 to C2,
and 30 generated networks with 11 to 167 routers, both walks): 0 differing facts, under the sum rule
and under the max rule. Every event also matched our stand-alone solver and Knuth's method. A
negative control (`--no-retract`, DD is never told about removed rules) makes 329 of 354 runs
differ, so the comparison does see removed rules (check run of 2026-11-29).

**Update time** for events that change at least one rule (medians, ms):

| Routers | Events | DD | Our solver | DD / ours | Our whole engine update | Engine with DD instead |
|---:|---:|---:|---:|---:|---:|---:|
| 11 | 224 | 0.60 | 0.0021 | 269x | 0.08 | 0.67 |
| 17 | 225 | 0.51 | 0.0017 | 260x | 0.14 | 0.66 |
| 27 | 195 | 0.52 | 0.0021 | 255x | 0.23 | 0.71 |
| 47 | 180 | 0.56 | 0.0035 | 143x | 0.39 | 1.17 |
| 87 | 173 | 0.56 | 0.0056 | 96x | 1.01 | 2.03 |
| 167 | 92 | 0.63 | 0.0091 | 58x | 9.95 | 10.98 |

**From scratch** (medians, ms): at 87 routers DD 16.5, Knuth 0.78, our incremental solver given all
rules 4.7, the full engine build 85; at 167 routers DD 62.7, Knuth 3.1, ours 26.7, the engine 380.

What this means:

- DD gives exactly our values, so running the rules in an incremental Datalog engine is possible.
  But per update it is a median 58 to 269 times slower than our solver, and 20 to 72 times slower
  than Knuth's method when loading from scratch.
- DD has a fixed cost of about 0.4 ms even when only 1 to 3 values change, so the gap shrinks as
  changes grow: 224 times for 1 to 3 changed values, 41 times for 31 to 300, 10 times above 300. For
  the largest events (about 670 rules changed at 167 routers) DD took 8.4 ms, our solver 0.9 ms,
  and Knuth from scratch 3.2 ms, so DD was slower than starting again.
- Removed rules are not a special problem for DD here: events with removals cost it about the same,
  compared with our solver, as events that only add rules (172 times against 184 times).
- Inside our engine the solvers are a small part of an update; routing and reach re-checks take
  most of the time. With DD in place of our solvers the median update would be 2.0 times slower at
  87 routers (2.03 against 1.01 ms) and 1.1 times slower at 167 routers.

**Staged lies.** 102 networks with lies, 476 lies. Under the sum rule and under the max rule, DD gives
the staged batch values for all 476 lies, and gets back to the values before the lie exactly when the
change is taken back. A lie is a small change (a median of 0 rules removed and 1 added). DD needs a
median 0.8 ms per lie on the saved test networks and 4.7 ms on the generated ones, while our whole
what-if of the same lie (routing, reach, rules, both solvers, every goal, undo) takes 0.05 ms and
0.23 to 0.25 ms: about 15 and 19 to 20 times less.
