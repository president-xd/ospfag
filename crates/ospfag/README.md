# ospfag: the core library and program

This crate holds the whole analysis: the network file and its checks, routing, reach, the attack
graph, the solvers, the what-if engine, routing lies, and the predictions that the real-router lab
checks. Every other crate in the project uses this one, so there is one source of truth.

## Build

Rust 1.85 or newer. The only dependencies are `serde` and `serde_json`.

```powershell
cargo build --release -p ospfag
```

The program is `target\release\ospfag.exe`.

## The network file

A network is one JSON file. This is the worked example (`inputs/worked_example_ii.json`), shortened:

```json
{
  "routers":  [ {"id": "R1", "mgmt_from": ["DMZ"], "weakness": {"id": "weak-password", "p": 0.5}} ],
  "links":    [ {"a": "R1", "b": "R2", "cost_ab": 5, "cost_ba": 5, "prefix": "10.255.12.0/29"} ],
  "subnets":  [ {"id": "dmz", "zone": "DMZ", "router": "R1", "prefix": "10.1.0.0/24"} ],
  "hosts":    [ {"id": "W", "subnet": "dmz", "services": [{"name": "http", "vuln": {"id": "CVE-W", "p": 0.9}}]} ],
  "acls":     [ {"router": "R2", "src_zone": "DMZ", "dst_zone": "DC"} ],
  "sessions": [ {"client": "A", "server": "D", "service": "login", "cleartext": true} ],
  "attacker": "X",
  "goals":    ["D"],
  "params":   {"lie_p": 0.95, "reroute_p": 0.99, "sniff_p": 0.7, "login_p": 0.95}
}
```

- **routers**: a weakness makes a router a possible target; `mgmt_from` lists the zones allowed to
  reach its management login; `"stateful": true` makes it a stateful firewall.
- **links**: one OSPF cost per direction (1 to 65535); optional `"area": N` (default 0).
- **acls**: drop traffic from one zone to another at a router, for one service or (without
  `service`) for all.
- **sessions**: a client that logs in to a server; a cleartext session can be read by a router on
  its path.
- **params**: success probabilities of the router steps (lie, re-route, password read, login).

The loader checks the file and rejects 13 kinds of mistakes with a clear message (for example a
link to a missing router, a duplicate link, or a cost out of range). `ospfag validate FILE` runs
the checks only.

## Commands

| Command | What it does |
|---|---|
| `analyze NET [--json OUT] [--check-undo] [--top K]` | For every goal: the lowest attacker level that reaches it, the cost range, the attack steps with their ATT&CK technique, and the scenario. `--top K` adds the K cheapest plans at level C2. |
| `predict NET [--change SPEC]... --out OUT` | Routes, reach in both directions, management access and on-path routers, in the form the lab checks |
| `whatif NET --config SPEC... [--level L] [--all-routers]` | The goals whose cost changes after configuration changes, the time taken, and a check against a rebuild |
| `minlie NET R SRC DST [--protect A B]... [--protect-all] [--exclusive]` | The fewest of router R's own links to re-cost so that SRC to DST traffic passes R, with the range of working costs; optionally other traffic must keep its paths |
| `routers NET` | For each router alone: the goals its takeover makes reachable or cheaper, without lies (C1), with own-link lies (C3) and with all lies (C4) |
| `generate [options] -o OUT` | Makes a company-style network (see below); the same seed always gives the same file |
| `validate FILE...` | Checks files and prints their sizes |
| `trace NET --level L --events EV --out OUT` | Applies a list of events and writes every fact value after each one |
| `bench NET --events EV [--full K] --out OUT` | Times what-ifs and checks the first K of each kind against a rebuild |

**Routing changes** (`--change`, event files): `fail A B` (the link goes down), `cost A B N` (A's
cost towards B), `withdraw A B` (A stops announcing the link), and for `predict` also `prefix R S`
(router R claims a more specific address range of subnet S).

**Configuration changes** (`whatif --config`): `vuln HOST SERVICE ID P`, `patch HOST SERVICE`,
`deny R SRC_ZONE DST_ZONE SERVICE`, `undeny R SRC_ZONE DST_ZONE SERVICE`, `mgmt R ZONE allow|block`,
`weakness R P` (a new probability for an existing weakness). With `--all-routers` also
`weak R ID P` (router R gets a weakness) and `unweak R` (its weakness is fixed).

**Network maker options** (`generate`): `--seed N`, `--access N` (access routers, one office each),
`--hosts N`, `--dc N`, `--acl-mode policy|planted|random`, `--weak-frac F`, `--vuln-frac F`,
`--sessions N`, `--asym-frac F`, `--cleartext-frac F`, `--lie-p P`, `--reroute-p P`, `--sniff-p P`,
`--login-p P`, `--stateful none|edge|edge+dc|core`, `--areas` (each distribution block in its own
OSPF area).

## Attacker levels

| Level | What the attacker can also do |
|---|---|
| C0 | Use hosts only |
| C1 | Take over weak routers and read cleartext passwords that pass through them |
| C2 | Make a taken-over router send traffic out of any of its links |
| C3 | Tell one lie about the router's own links: set a cost to 1 or 65535, withdraw a link, or set all its costs to 1. The analysis runs in two stages, before the lie and during it. |
| C4 | Also claim a more specific address range of another subnet, so all its traffic comes to the liar, and stop lying afterwards. What the attacker won during the lie is kept. |
| F1 | C1 plus one accidental link failure |
| F2 | C1 plus two accidental link failures (every pair, on networks with at most 64 links) |

## How it works

### Routing and areas

Every router computes its cheapest paths with all equal-cost next hops. A link or subnet can be in
an OSPF area other than the backbone (area 0). Routing then follows RFC 2328: inside an area the
area's own paths win; other areas are reached through the summaries of the area border routers; a
border router must be in area 0 (virtual links are not supported). After a change, only the routers
whose paths can change are updated, with the dynamic shortest-path method of Ramalingam and Reps.

### Reach and stateful firewalls

Traffic that meets the same routers and filters is handled once, as a group. A connection works
when the forward path passes the filters for new traffic and the return path passes the filters
for replies. A stateful firewall must see both directions: it must be on both paths or on neither.
The code does not list paths. Each router keeps the sets of stateful firewalls on the good paths
from it, so the work grows with the number of firewalls a connection can meet, not with the number
of paths. Listing every path is kept as the reference in the tests.

Each group records which routing entries it read. After a routing change, only the groups that read
a changed entry are checked again.

### Costs and the cost range

A step that works with probability p costs `round(-ln(p) x 1,000,000)` units and counts as one
step. Bookkeeping steps (a foothold, using a reachable service) cost 0 and count as one step. Costs
are compared first by cost and then by number of steps. The code packs both into one whole number,
cost x 2^20 + steps (`model::STEP`), which keeps every comparison exact. If a sum would overflow,
the program stops instead of giving a wrong answer.

Each goal gets three values: **LB** (the max rule, never too high), **UB** (a real attack with each
step paid once) and **TREE** (the plain sum, which can count a shared step several times). The order
LB <= true cost <= UB <= TREE is proved, also for staged lies (`docs/proofs/theory.md`, Theorem 6.5).

### Updates, what-ifs and undo

`Analyzer::apply_link_changes` carries a change through all layers: routing, the groups that read a
changed route, the attack steps of those groups, and the costs. A what-if applies the change, reads
the goals and undoes it. Every layer logs what it replaced, so undo restores the exact state; the
tests compare a hash of the whole state before and after.

`Analyzer::set_fallback(Some(theta))` switches on the batch fallback: a change that must re-check
more than a share theta of all groups rebuilds the analyzer instead. It is off by default, because
a rebuild renumbers facts and rules. Proposition 4.11 of `docs/proofs/theory.md` proves that the
fallback is exact and never costs more than a constant factor above a rebuild.

### Configuration changes

`Analyzer::apply_config` and `Analyzer::whatif_config` change a vulnerability, a filter, a
management zone or a weakness probability without a rebuild. Adding or removing a router weakness
changes which routers the attacker can control, so it needs a "prepared" build
(`Analyzer::new_all`, `whatif --all-routers`), in which every router already has its rules. That
build has about 2.5 times the rules of a normal one.

### Top plans and the smallest lie

`Analyzer::top_plans(goal, k)` lists the k cheapest attack plans of a goal (K shortest hyperpaths,
Nielsen, Andersen and Pretolani 2005), each with its costs and steps. Plans that differ only in free
bookkeeping steps count once.

`minlie::min_lie` finds the smallest lie (N3). Without protected traffic one changed link is always
enough, or no change works. With protected traffic, every condition is a simple inequality between
two cost shifts, which the Bellman-Ford algorithm solves; the fewest changed links is found by trying
sets of the router's links from small to large (`docs/proofs/theory.md`, Section 7.6).

### ATT&CK labels

`Analyzer::technique` gives each attack step a MITRE ATT&CK technique: T1190 or T1210 for exploits,
T1078 for router take-over and login, T1040 for reading a password, T1557 for routing lies and T1599
for re-routing. The labels are checked against MITRE's own data (`data/attack_check.md`).

## Tests

Run all tests with `cargo test --release -p ospfag` (63 tests in 13 files, about 30 seconds). Most
tests run the fast code and a slow, independent reference on many random networks and require the
same answer.

| Test file | What it checks |
|---|---|
| `golden.rs` | The saved answers of an earlier, independent Python version: the ladder on 51 networks, more than 100,000 fact values after every event of 60 traces, and 25 lab predictions |
| `worked_example.rs` | Every number of the worked example by hand, the prefix lie, and the ATT&CK technique of each step |
| `model_checks.rs` | 13 kinds of bad files are rejected; files load and save unchanged; the network maker is repeatable and connected |
| `routing.rs` | Shortest paths against Floyd-Warshall on 1,000 random networks; the incremental update against a full computation after 10,000 changes and 60,000 batches of up to six changes |
| `areas.rs` | Several areas against an independent RFC 2328 implementation on 400 random networks; updates, lies and undo against full rebuilds |
| `reach.rs` | Reach against a brute-force walk over every path on 300 random and 150 multi-area networks |
| `stateful.rs` | The two cases where the real-router lab showed that an earlier stateful rule was wrong |
| `stateful_sets.rs` | Stateful sets against listing every path on about 19,000 groups; a 20 by 20 grid (about 3.5e10 paths per direction) in 0.012 s |
| `solver.rs` | LB <= true cost <= UB <= TREE on 3,000 random graphs; the incremental solver equals the batch solver after every change; packed costs equal pairs; the K cheapest plans equal brute force on 8,000 systems; the decremental special case (T7) equals a fresh search after every deletion |
| `engine.rs` | Every update equals a full rebuild; undo is exact; lies equal a staged recomputation; the batch fallback at four thresholds; F2 against every pair of failures; top plans in order |
| `minlie.rs` | The smallest lie against brute force on 1,500 random networks, and two hand-made cases (one link is enough; two links are needed) |
| `config.rs` | 2,400 configuration what-ifs and 2,400 permanent changes on 80 networks, each equal to a fresh build; 1,800 weakness changes in a prepared build. Six bugs planted on purpose were all caught. |
| `n2_gadget.rs` | The hardness proof's Set Cover gadget: the fewest lies equals the set-cover number |

The experiment runner (`crates/experiments`) adds four stress runs of 100,000 random changes each,
and exactness checks inside every timing experiment.

## Source files

| File | Contents |
|---|---|
| `model.rs` | The network file, its checks, change specs, step costs |
| `routing.rs` | Shortest paths with equal-cost next hops, OSPF areas, the incremental update |
| `reach.rs` | Traffic groups, two-direction reach, on-path routers, re-route search, stateful sets |
| `solver.rs` | Knuth's batch solver, the incremental solver with stages, witnesses, K cheapest plans, the Even-Shiloach tree |
| `engine.rs` | The attack graph, updates, what-ifs with undo, lies, the ladder, router criticality, ATT&CK labels |
| `minlie.rs` | The smallest lie (N3) |
| `predict.rs` | The predictions the lab checks |
| `generate.rs`, `testgen.rs` | The network maker and the random test networks |
| `trace.rs`, `fx.rs` | Event replay and a fast hash function |
| `main.rs` | The command-line program |
