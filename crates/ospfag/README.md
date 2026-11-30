# ospfag: the core library and command-line program

Everything the analysis needs: the network file and its checks, the network maker, per-router SPF, two-direction reach, the attack graph, the batch and incremental solvers, the what-if engine, the capability ladder C0 to C4 and F1, and the lab predictions.

## Build

Rust 1.80 or newer. The only dependencies are `serde` and `serde_json`.

```powershell
cargo build --release -p ospfag
```

The program is `target\release\ospfag.exe`.

## Commands

| Command | What it does |
|---|---|
| `analyze NET [--json OUT] [--check-undo] [--top K]` | Capability ladder C0 to C4, F1 and F2 for every goal: lowest level that reaches it, cost bracket, attack steps with their MITRE ATT&CK technique, scenario; with `--top K`, the K cheapest attack plans per goal at C2 |
| `predict NET [--change SPEC]... --out OUT` | Routes, two-direction reach, must-reach, management access and on-path routers, as the lab checks them |
| `generate [--seed N] [--access N] [--hosts N] [--dc N] [--acl-mode policy\|planted\|random] [--weak-frac F] [--vuln-frac F] [--sessions N] [--asym-frac F] [--cleartext-frac F] [--lie-p P] [--reroute-p P] [--sniff-p P] [--login-p P] [--stateful none\|edge\|edge+dc\|core] [--areas] -o OUT` | Company-style network maker (same seed, same bytes); `--areas` puts each distribution block in its own OSPF area |
| `validate FILE...` | Runs every file check and prints the sizes |
| `routers NET` | For each router alone: the goals its takeover makes reachable or cheaper, with no lies (C1), own-link lies (C3) and all lies (C4) |
| `trace NET --level L --events EV --out OUT` | Applies a list of events and dumps every fact value after each one |
| `bench NET --events EV [--full K] --out OUT` | Times what-if scenarios and checks the first K of each kind against a full rebuild |
| `whatif NET --config SPEC... [--level L] [--all-routers]` | Configuration what-ifs: the goals whose cost changes, the time, and a check against a rebuild; `--all-routers` builds with every router prepared, so a router weakness can be added or removed in place |
| `minlie NET R SRC DST [--protect A B]... [--protect-all] [--exclusive]` | The minimum lie (N3): the fewest of router R's own links to re-cost so that the traffic SRC -> DST (routers or subnets) passes R, with the exact range of working costs for one link, optionally keeping the protected flows' shortest paths |

Change specs: `fail A B`, `cost A B N` (A's own cost towards B), `withdraw A B` (A stops advertising the A-B link), and for `predict` also `prefix R S` (router R advertises a more-specific prefix of subnet S).

Configuration specs (`whatif --config`; `model::parse_config`): `vuln HOST SERVICE ID P`, `patch HOST SERVICE`, `deny R SRC_ZONE DST_ZONE SVC`, `undeny R SRC_ZONE DST_ZONE SVC`, `mgmt R ZONE allow|block`, `weakness R P` (new probability of an existing weakness), and with `--all-routers` also `weak R ID P` (R gets weakness ID with probability P) and `unweak R` (R's weakness is fixed).

## OSPF areas

A link may carry `"area": N` (default 0, the backbone) and a subnet `"area": N` (default: the lowest area of its router's links). A router in several areas is an area border router and must be in area 0 (no virtual links; the loader rejects anything else). Routing follows RFC 2328: a router in the destination's area that reaches it inside the area uses the area's shortest paths, whatever any other route costs; otherwise it uses the summaries of the area border routers (an area border router only those of the backbone), and equal costs over several border routers give equal-cost next hops. A router's own addresses (management, router-sourced traffic, and the prefixes of its prefix lies) are in its lowest area. Every reach search, index key and incremental update works per (router, area) target; a single-area network has one target per router and behaves exactly as before. The real-router lab and Batfish compare the routes with FRRouting, BIRD and Batfish (see their READMEs); `docs/proofs/theory.md` Section 1.10 has the definitions and the proof that forwarding stays loop-free.

## Configuration changes in place

`Analyzer::apply_config` (for good) and `Analyzer::whatif_config` (apply, read the goals, undo) change a vulnerability, a deny rule, a management source or the probability of a router weakness without a rebuild:

- a vulnerability replaces the host's exploit rule; when a subnet starts or stops needing flows for a service (a vulnerable host or a cleartext login server of it), those flows are switched on or off, with their rules;
- a deny rule or management source resets the filter tables and re-checks every group with that zone pair (in either direction) or that management target; when a service gets its first deny rule, its flows move out of the groups it shared with unfiltered services;
- a weakness probability replaces the router's take-over rule.

Everything is logged, so undo restores the exact state (the state hash is checked).

Adding or removing a router weakness changes which routers the attacker may control: the router's zones become traffic sources, it can read passwords on its paths, and it becomes a re-route point of every traffic group. `Analyzer::new_all` (and `whatif --all-routers`) builds these rules for every router in advance; only the take-over rule needs a weakness, so adding or removing one is a one-rule change (`ConfigChange::Takeover`). The prepared build is about twice as large; the attacker's values and the goal results are the same as with a normal build (`engine::attacker_values`; the prepared build also holds network facts of routers without a weakness). `ospfag-exp prepared` measures both.

## Capability levels

| Level | The attacker can also |
|---|---|
| C0 | use hosts only |
| C1 | take over weak routers, read cleartext passwords on paths through them |
| C2 | make a taken-over router send traffic out of any of its links (local re-route) |
| C3 | make one routing lie about its own links (cost to 1, cost to 65535, withdraw a link, all own costs to 1), in two stages: before the lie, then with it |
| C4 | also advertise a more-specific prefix of another subnet (all its traffic comes to the liar, which answers for it), and stop lying afterwards: privileges won during the lie carry back into normal routing |
| F1 | C1 plus one accidental link failure |
| F2 | C1 plus two accidental link failures (every pair; networks with at most 64 links) |

## Stateful routers

A stateful router (`"stateful": true`) behaves like a real stateful firewall. Each connection takes one forward path and one return path (per-flow hashing). The connection works when the forward path passes the filters for new traffic, the return path passes the reply filters, and every stateful router is on both paths or on neither: a stateful firewall that sees only one direction drops the connection. Must-reach means every such pair works; on-path routers are those on forward paths of working connections. This is exact. The code does not list the paths: each router keeps the sets of stateful routers on the good paths from it to the destination, a dynamic program over the (acyclic) next-hop graph, so the cost grows with the number of stateful routers a connection can meet (at most 2^k sets), not with the number of equal-cost paths; a controlled router that sends traffic back towards the source is handled exactly as well (`docs/proofs/theory.md`, "Stateful sets"). Listing every path is kept as the reference (`reach::set_stateful_enumeration`, or the environment variable `OSPFAG_STATEFUL_ENUM`).

## Costs and bounds

Every step costs `round(-ln(p) x 1,000,000)` whole units and counts as one step; bookkeeping steps (a foothold, using a reachable service) cost 0 and count as one step. Values are compared as (cost, steps) pairs, cost first, packed into one integer as cost x 2^20 + steps (`model::STEP`): a cheaper attack always wins, the number of steps only breaks ties, and every rule weight is still a positive integer, which the solvers need (`docs/proofs/theory.md`, Remark 5.6). An overflow stops the program instead of wrapping (`model::add_cost`). `model::set_legacy_costs` restores the retired Python version's rule (1 unit per bookkeeping step) only to replay its saved answers. Each goal gets a bracket: LB (max rule) <= UB (each step paid once) <= TREE (plain sum). In a staged scenario, UB pays a step that gains a privilege once over all stages, and a step that only sets up a network fact once per stage that uses it. With that rule, LB <= UB <= TREE is proved (`docs/proofs/theory.md`, Theorem 6.5).

## Batch fallback

`Analyzer::set_fallback(Some(theta))` makes a link change that must re-check more than a share theta of all traffic groups rebuild the analyzer from scratch instead of updating it (outside lie stages); the old analyzer is logged whole, so undo is still exact. A rebuild renumbers facts and rules, so the fallback is off by default (the Differential Dataflow baseline keeps rule ids across changes). Proposition 4.11 of `docs/proofs/theory.md` proves it never costs more than a constant factor above a full rebuild; `ospfag-exp crossover` measures where a rebuild would win.

## Top plans and the minimum lie

`Analyzer::top_plans(goal, k)` gives the k cheapest attack plans of a goal in the current stage (K shortest hyperpaths under the sum rule, `solver::k_best_hyperpaths`, Nielsen, Andersen and Pretolani 2005, by Lawler's partitioning), each with its plain-sum and pay-once cost and its steps; plans that differ only in free bookkeeping steps count once. `minlie::min_lie` answers N3 (`docs/proofs/theory.md`, Section 7.6): without protected flows one changed link always suffices; with protected flows the conditions are difference constraints on the shifts of the router's link costs (Bellman-Ford), and the fewest changed links is found by trying sets of the router's links in order of size.

## How we know it is right (`cargo test --release -p ospfag`)

| Test file | What it checks |
|---|---|
| `golden.rs` | The answers of the retired Python reference (`tests/golden/`): the ladder on 51 networks (every bound, step and scenario), traces of 60 runs with more than 100,000 fact values after every event, and 25 lab predictions. Only documented difference: a few staged upper bounds are higher by a few units (see above). |
| `worked_example.rs` | The worked example of the report, number by number, and the prefix lie on it; the ATT&CK technique of each of its attack steps (`data/attack_labels.md`) |
| `model_checks.rs` | 13 kinds of bad files are rejected; files round-trip; the network maker is deterministic and connected; the planted filter is on a real path |
| `routing.rs` | SPF against Floyd-Warshall on 1,000 random networks with failures and one-sided withdrawals; incremental SPF (dynamic shortest paths per affected source) against full SPF after 10,000 random changes and after 60,000 batches of up to six changes |
| `areas.rs` | Several OSPF areas: routes against an independent implementation written from RFC 2328 (link-state databases, summary-LSAs, Floyd-Warshall) on 400 random multi-area networks and 6 generated ones; the incremental update against a full computation after every change, with undo; the joined update, own-link lies, prefix lies and retreat against full rebuilds; intra-area preference and equal costs over two border routers; the virtual-link check |
| `reach.rs` | The grouped reach search against a brute-force walk over every forwarding path, on 300 random networks and 150 multi-area ones (normal, management, re-route and prefix-lie groups; stateful routers judged per connection) |
| `stateful.rs` | The two cases where the real-router lab showed the earlier stateful rule was wrong: a stateful router on one direction only, and a stateful router with equal-cost paths |
| `stateful_sets.rs` | Stateful sets against listing every path on about 19,000 groups (400 dense random meshes with many stateful routers and every router a re-route point, a grid, a multi-area network); a 20 x 20 grid (about 3.5e10 shortest paths per direction) that must be evaluated in under a minute (0.012 s in the final run, `results/final_logs/grid_time.log`) |
| `solver.rs` | LB <= exact pay-once optimum <= UB <= TREE on 3,000 random graphs (exact value by brute force); incremental solver equal to batch after every change; stages undo exactly; the packed (cost, steps) values equal an independent recursion over tuples on 2,000 random systems, and a cheaper derivation behind 500 free steps wins; the K cheapest hyperpaths equal brute force on 8,000 random systems; the Even-Shiloach levels (T7) equal a fresh breadth-first search after every deletion |
| `engine.rs` | Joined update equal to a full rebuild after every change, with no stale group; what-ifs undo exactly; own-link and prefix lies equal a staged batch recomputation; the retreat stage equals a batch recomputation; ladder order C0 to C4; the outage of a lie equals independent predictions; the batch fallback at four thresholds (always, sometimes, never) equal to fresh builds with what-ifs, permanent and configuration changes and lies; F2 equal to the best fresh build over every pair of failures; top plans ordered, bracketed and with different steps |
| `minlie.rs` | The minimum lie against brute force over every cost assignment of the router's links on 1,500 random networks (fewest changed links, every proposed change, the exact interval of working costs), and two hand-made cases: one change works when a protected flow's only shortest path uses the target's link, and two changes are needed when a protected flow has equal shortest paths over two of the router's links |
| `config.rs` | Configuration changes at C0, C1 and C2 on 80 random networks: 2,400 what-ifs and 2,400 permanent changes, each equal to a fresh build, undo exact, no stale group, routing changes in between; lies after configuration changes equal a fresh analyzer and the staged batch; a bad change leaves the state unchanged; a router weakness added or removed in place (prepared build) equals a fresh normal build in 1,800 changes, and a normal build refuses it. Six deliberate bugs in the update were each caught by these tests. |
| `n2_gadget.rs` | The Set Cover gadget of the N2 hardness proof: the fewest lies equals the set-cover number (ladder, every subset of sets, random instances, exhaustive multi-lie search) |

The experiment runner (`crates/experiments`) adds a 100,000-change stress check (routing and configuration changes mixed; again with several areas, with router weaknesses added and removed in place, and with both) and exactness checks inside every timing experiment.

## Inside

| Part | File |
|---|---|
| Network file, checks, change specs | `model.rs` |
| Network maker; random test networks | `generate.rs`, `testgen.rs` |
| SPF with equal-cost next-hop sets, OSPF areas; incremental update (dynamic shortest paths) | `routing.rs` |
| Traffic groups, blocked sets, two-direction reach, on-path, re-route search, stateful sets | `reach.rs` |
| Incremental solver (Ramalingam and Reps) with stage floors; Knuth batch; witnesses; K cheapest hyperpaths; Even-Shiloach (T7) | `solver.rs` |
| The minimum lie (N3) | `minlie.rs` |
| Attack graph, joined update, what-ifs with undo, lies, prefix lies, retreat, ladder, criticality | `engine.rs` |
| Lab predictions | `predict.rs` |
| Event replay | `trace.rs` |
