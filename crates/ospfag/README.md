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
| `analyze NET [--json OUT] [--check-undo]` | Capability ladder C0 to C4 and F1 for every goal: lowest level that reaches it, cost bracket, attack steps, scenario |
| `predict NET [--change SPEC]... --out OUT` | Routes, two-direction reach, must-reach, management access and on-path routers, as the lab checks them |
| `generate [--seed N] [--access N] [--hosts N] [--dc N] [--acl-mode policy\|planted\|random] [--weak-frac F] [--vuln-frac F] [--sessions N] [--asym-frac F] [--cleartext-frac F] [--lie-p P] [--reroute-p P] [--sniff-p P] [--login-p P] [--stateful none\|edge\|edge+dc\|core] -o OUT` | Company-style network maker (same seed, same bytes) |
| `validate FILE...` | Runs every file check and prints the sizes |
| `routers NET` | For each router alone: the goals its takeover makes reachable or cheaper, with no lies (C1), own-link lies (C3) and all lies (C4) |
| `trace NET --level L --events EV --out OUT` | Applies a list of events and dumps every fact value after each one |
| `bench NET --events EV [--full K] --out OUT` | Times what-if scenarios and checks the first K of each kind against a full rebuild |
| `whatif NET --config SPEC... [--level L]` | Configuration what-ifs: the goals whose cost changes, the time, and a check against a rebuild |

Change specs: `fail A B`, `cost A B N` (A's own cost towards B), `withdraw A B` (A stops advertising the A-B link), and for `predict` also `prefix R S` (router R advertises a more-specific prefix of subnet S).

Configuration specs (`whatif --config`; `model::parse_config`): `vuln HOST SERVICE ID P`, `patch HOST SERVICE`, `deny R SRC_ZONE DST_ZONE SVC`, `undeny R SRC_ZONE DST_ZONE SVC`, `mgmt R ZONE allow|block`, `weakness R P` (new probability of an existing weakness).

## Configuration changes in place

`Analyzer::apply_config` (for good) and `Analyzer::whatif_config` (apply, read the goals, undo) change a vulnerability, a deny rule, a management source or the probability of a router weakness without a rebuild:

- a vulnerability replaces the host's exploit rule; when a subnet starts or stops needing flows for a service (a vulnerable host or a cleartext login server of it), those flows are switched on or off, with their rules;
- a deny rule or management source resets the filter tables and re-checks every group with that zone pair (in either direction) or that management target; when a service gets its first deny rule, its flows move out of the groups it shared with unfiltered services;
- a weakness probability replaces the router's take-over rule.

Everything is logged, so undo restores the exact state (the state hash is checked). Adding or removing a router weakness changes which routers the attacker may control and still needs a rebuild.

## Capability levels

| Level | The attacker can also |
|---|---|
| C0 | use hosts only |
| C1 | take over weak routers, read cleartext passwords on paths through them |
| C2 | make a taken-over router send traffic out of any of its links (local re-route) |
| C3 | make one routing lie about its own links (cost to 1, cost to 65535, withdraw a link, all own costs to 1), in two stages: before the lie, then with it |
| C4 | also advertise a more-specific prefix of another subnet (all its traffic comes to the liar, which answers for it), and stop lying afterwards: privileges won during the lie carry back into normal routing |
| F1 | C1 plus one accidental link failure |

## Stateful routers

A stateful router (`"stateful": true`) behaves like a real stateful firewall. Each connection takes one forward path and one return path (per-flow hashing). The connection works when the forward path passes the filters for new traffic, the return path passes the reply filters, and every stateful router is on both paths or on neither: a stateful firewall that sees only one direction drops the connection. Must-reach means every such pair works; on-path routers are those on forward paths of working connections. This is exact (all paths are listed), and it is used only for networks that have stateful routers.

## Costs and bounds

Every step costs `round(-ln(p) x 1,000,000)` whole units, so comparisons are exact. Bookkeeping steps cost 1 unit each, so no step is free. Each goal gets a bracket: LB (max rule) <= UB (each step paid once) <= TREE (plain sum). In a staged scenario, UB pays a step that gains a privilege once over all stages, and a step that only sets up a network fact once per stage that uses it. With that rule, LB <= UB <= TREE is proved (`docs/proofs/theory.md`, Theorem 6.5).

## How we know it is right (`cargo test --release -p ospfag`)

| Test file | What it checks |
|---|---|
| `golden.rs` | The answers of the retired Python reference (`tests/golden/`): the ladder on 51 networks (every bound, step and scenario), traces of 60 runs with more than 100,000 fact values after every event, and 25 lab predictions. Only documented difference: a few staged upper bounds are higher by a few units (see above). |
| `worked_example.rs` | The worked example of the report, number by number, and the prefix lie on it |
| `model_checks.rs` | 13 kinds of bad files are rejected; files round-trip; the network maker is deterministic and connected; the planted filter is on a real path |
| `routing.rs` | SPF against Floyd-Warshall on 1,000 random networks with failures and one-sided withdrawals; incremental SPF against full SPF after 10,000 random changes |
| `reach.rs` | The grouped reach search against a brute-force walk over every forwarding path, on 300 random networks (normal, management, re-route and prefix-lie groups; stateful routers judged per connection) |
| `stateful.rs` | The two cases where the real-router lab showed the earlier stateful rule was wrong: a stateful router on one direction only, and a stateful router with equal-cost paths |
| `solver.rs` | LB <= exact pay-once optimum <= UB <= TREE on 3,000 random graphs (exact value by brute force); incremental solver equal to batch after every change; stages undo exactly |
| `engine.rs` | Joined update equal to a full rebuild after every change, with no stale group; what-ifs undo exactly; own-link and prefix lies equal a staged batch recomputation; the retreat stage equals a batch recomputation; ladder order C0 to C4; the outage of a lie equals independent predictions |
| `config.rs` | Configuration changes at C0, C1 and C2 on 80 random networks: 2,400 what-ifs and 2,400 permanent changes, each equal to a fresh build, undo exact, no stale group, routing changes in between; lies after configuration changes equal a fresh analyzer and the staged batch; a bad change leaves the state unchanged. Six deliberate bugs in the update were each caught by these tests. |
| `n2_gadget.rs` | The Set Cover gadget of the N2 hardness proof: the fewest lies equals the set-cover number (ladder, every subset of sets, random instances, exhaustive multi-lie search) |

The experiment runner (`crates/experiments`) adds a 100,000-change stress check (routing and configuration changes mixed) and exactness checks inside every timing experiment.

## Inside

| Part | File |
|---|---|
| Network file, checks, change specs | `model.rs` |
| Network maker; random test networks | `generate.rs`, `testgen.rs` |
| SPF with equal-cost next-hop sets; incremental update | `routing.rs` |
| Traffic groups, blocked sets, two-direction reach, on-path, re-route search | `reach.rs` |
| Incremental solver (Ramalingam and Reps) with stage floors; Knuth batch; witnesses | `solver.rs` |
| Attack graph, joined update, what-ifs with undo, lies, prefix lies, retreat, ladder, criticality | `engine.rs` |
| Lab predictions | `predict.rs` |
| Event replay | `trace.rs` |
