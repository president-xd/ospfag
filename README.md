# ospfag: OSPF-aware attack graphs

ospfag finds how an attacker can move through a company network to reach a goal, such as a
database server. Unlike other attack graph tools, it also understands **routing**. It knows how
OSPF routers choose paths, so it can see attacks where the attacker takes over a router and lies
in OSPF to pull other people's traffic through it.

When the network changes (a link fails, a cost changes, a filter is added), ospfag does not start
again. It updates only the parts that changed, and the result is always the same as a full rebuild.

The project is written in Rust. Every claim in this README is backed by a test, an experiment or a
check against real routers, and the numbers come from the result files in `results/`.

## What it does

- **Computes routing inside the model.** Shortest paths for every router (OSPF), equal-cost paths,
  several OSPF areas, filters, and stateful firewalls. A connection only counts if it works in
  both directions.
- **Treats routers as targets.** An attacker can take over a weak router, read passwords that pass
  through it, send traffic out of another link, or lie in OSPF to move traffic. These steps are
  grouped into attacker levels (C0 to C4, plus accidental failures F1 and F2).
- **Gives honest costs.** Each goal gets a cost range (LB to UB) that is proved to contain the true
  cheapest attack, plus the next cheapest plans and the MITRE ATT&CK technique of each step.
- **Updates fast and exactly.** After a change it updates routing, reach and attack costs
  incrementally. Each update is checked against a full rebuild in the tests and experiments.
- **Finds the smallest lie.** For a taken-over router it finds the fewest link costs it must change
  to pull one connection through itself, also when other traffic must not notice.

## Main results

All numbers are from the final runs on the final code (`results/RESULTS.md`).

| Question | Result |
|---|---|
| Is every incremental update exact? | Yes. 400,000 random changes and 4,553 lie scenarios, each compared with a full rebuild: 0 differences. |
| How much faster than a rebuild? | On the largest networks (327 routers) a what-if takes 4 to 22 ms against 2.1 s for a rebuild: a median 96 to 542 times faster, depending on the kind of change. |
| Does a rebuild ever win? | No. Even with every link changed at once, the update took at most a third of the rebuild time. |
| How large can a network be? | 327 routers and about 100,000 hosts: build 3.7 s, what-if 6 ms, 1.4 GB of memory. |
| Does routing matter for attacks? | Yes. 57 of 2,160 goals (2.6%) can only be reached with a routing lie, so routing-blind tools miss them. Prefix lies make 825 goals cheaper or reachable. |
| Does the model match real routers? | Yes. 170 runs on real FRRouting and BIRD routers in Docker, 337,015 checks, 0 differences. |
| Does it match other tools? | Yes, where they overlap: MulVAL, NetworKit, Batfish, Differential Dataflow, the algorithm of Levner and Tsadikovich, and DNA (see Baselines). |

## How it works

1. **Read the network** from a JSON file: routers, links and OSPF costs, filters, subnets, hosts,
   services and their weaknesses, and the attacker's start point.
2. **Compute routing:** the cheapest paths from every router, with all equal-cost next hops.
3. **Compute reach:** for each kind of traffic, whether a connection can work in both directions
   through the filters and firewalls. Traffic that behaves the same way is handled once, as a group.
4. **Build the attack graph:** facts (such as "the attacker controls router R1") joined by attack
   steps (such as "take over R1"). Each step has a cost from its success probability.
5. **Solve it:** the cheapest way to reach every goal, with a cost range and the steps.
6. **Update on a change:** repair the routing, re-check only the traffic groups that used a changed
   route, change only the affected attack steps, and repair only the costs that moved.

The proofs (exactness of the update, its cost, and the hardness of planning lies) are in
`docs/proofs/theory.md`.

### Attacker levels

| Level | What the attacker can also do |
|---|---|
| C0 | Use hosts only (a classic attack graph) |
| C1 | Take over weak routers and read cleartext passwords that pass through them |
| C2 | Make a taken-over router send traffic out of any of its links |
| C3 | Tell one lie about the router's own links (a cost or a withdrawal) |
| C4 | Also claim a more specific address range of another subnet, and stop lying afterwards |
| F1 | C1 plus one accidental link failure |
| F2 | C1 plus two accidental link failures (networks with at most 64 links) |

Each goal is labelled with the lowest level that reaches it, so routing only gets credit when it is
really needed.

### Costs

A step that works with probability p costs `round(-ln(p) x 1,000,000)` whole units, so adding costs
means multiplying probabilities. Each step also counts as one step, and costs are compared first by
cost and then by number of steps. Bookkeeping steps cost nothing. Each goal gets three numbers:

- **LB** (lower bound): never above the true cheapest cost.
- **UB** (upper bound): the cost of a real attack, each step paid once.
- **TREE**: the plain sum that most tools report. It can count a shared step many times.

The order LB <= true cost <= UB <= TREE is proved in `docs/proofs/theory.md`.

## Folders

| Folder | Contents |
|---|---|
| `crates/ospfag` | The core library and the `ospfag` program ([README](crates/ospfag/README.md)) |
| `crates/experiments` | The experiments, figures and results report (`ospfag-exp`) |
| `crates/ingest` | Downloads of real maps and vulnerability data, synthetic networks ([README](crates/ingest/README.md)) |
| `crates/lab` | The real-router lab in Docker (`ospfag-lab`) ([README](lab/README.md)) |
| `crates/bl-*` | Programs that run the baseline tools |
| `baselines/` | Docker files and notes for MulVAL, NetworKit, Batfish and DNA |
| `inputs/` | Example networks, lab networks, 96 real-map networks, 24 synthetic networks |
| `data/` | Downloaded data with hashes (`MANIFEST.md`), tools (`TOOLS.md`), ATT&CK labels |
| `docs/` | Proofs (`proofs/theory.md`, `proofs/n2_gadget.md`) and the literature search (`novelty_search.md`) |
| `results/` | All results, figures, `RESULTS.md`, and the log of the final runs (`final_logs/`) |
| `tests/golden/` | Saved answers of an earlier, independent Python version, used by the tests |

## Requirements

- **Rust 1.85 or newer** (the crates use the 2024 edition). The results were made with rustc 1.100.1.
- **Docker** only for the real-router lab and the baselines.
- The project was built and measured on Windows 11, and the commands below use PowerShell.
  Other systems were not tested.

## Quick start

Build the program and the experiments, then run all tests (63 tests, about 30 seconds):

```powershell
cargo build --release -p ospfag -p ospfag-experiments
cargo test --release -p ospfag
```

Analyse the small worked example:

```powershell
.\target\release\ospfag.exe analyze inputs\worked_example_ii.json
```

```text
Network: worked example, variant (ii): CVE-D patched
Scenarios tried: 7 own-link lies, 2 prefix lies, 3 link failures, 3 pairs of link failures (0.002 s)
  D: first reached at C3; cost in [1.258, 1.258], plain sum 3.011
```

The goal D is first reached at level C3: only a routing lie by router R1 makes the attack possible.
Ask for the smallest lie that pulls the traffic from R2 to R3 through R1:

```powershell
.\target\release\ospfag.exe minlie inputs\worked_example_ii.json R1 R2 R3
```

```text
fewest changed links: 1 (0 protected flows kept)
  cost R1->R3 25 -> 10 (any new cost from 1 to 10)
```

## Commands

| Command | What it does |
|---|---|
| `ospfag analyze NET [--top K] [--json OUT]` | Lowest level, cost range, steps and ATT&CK techniques for every goal; with `--top K`, the K cheapest plans |
| `ospfag whatif NET --config SPEC...` | The effect of configuration changes, checked against a rebuild |
| `ospfag predict NET [--change SPEC]... --out OUT` | Routes and reach, as the real-router lab checks them |
| `ospfag minlie NET R SRC DST [--protect-all]` | The smallest lie by router R that pulls SRC to DST traffic through it |
| `ospfag routers NET` | How dangerous each router is when taken over |
| `ospfag generate --seed N --access N -o OUT` | Makes a company-style test network |

Routing changes: `fail A B` (link down), `cost A B N` (A's cost towards B), `withdraw A B`
(A stops announcing the link), `prefix R S` (R claims a more specific range of subnet S).

Configuration changes: `vuln HOST SERVICE ID P`, `patch HOST SERVICE`,
`deny R SRC_ZONE DST_ZONE SERVICE`, `undeny R SRC_ZONE DST_ZONE SERVICE`, `mgmt R ZONE allow|block`,
`weakness R P`.

All options are listed in [crates/ospfag/README.md](crates/ospfag/README.md).

## Experiments

Each experiment writes CSV files and a `meta.json` (date, machine, compiler, settings) into
`results/<name>/`. All experiments use one thread.

| Command (`ospfag-exp ...`) | Question |
|---|---|
| `stress` | Is every update exact over 100,000 random changes? |
| `scaling` | How fast is a what-if compared with a rebuild, as networks grow? |
| `ladder` | Which attacker level first reaches each goal? |
| `criticality` | Which routers are most dangerous? Does centrality predict it? |
| `realmaps` | Do the findings hold on real ISP maps with real vulnerabilities? |
| `realmaps --inputs inputs\synthetic --out synthetic` | Do they hold on synthetic router graphs? |
| `visibility` | Does a lie attack break normal user traffic, so that it gets noticed? |
| `sensitivity` | Do the findings hold when the chosen probabilities change? |
| `exact` | How close is the cost range to the true cheapest attack? |
| `multilie` | Do two or three lies reach more than one lie? |
| `stateful` | Do stateful firewalls change the outcome? |
| `minlie` | How small can a lie be, with and without being noticed? |
| `crossover` | From how many changed links on is a rebuild faster? |
| `scale` | How do time and memory grow, up to about 100,000 hosts? |
| `prepared` | What does adding or removing a router weakness in place cost? |
| `bl6` | Baseline BL6 (see below) |

`ospfag-exp all` runs them in order. `ospfag-exp plots` draws the figures and `ospfag-exp report`
writes `results/RESULTS.md` from the result files, so no number in it is typed by hand.

## Baselines

| ID | Tool | What is compared | Result |
|---|---|---|---|
| BL1 | A full rebuild with our own code | Speed and exactness of every update | Same values; updates much faster |
| BL2 | MulVAL, the classic attack graph tool | Goals reached, at level C0 | Same goals on all 62 networks |
| BL4 | NetworKit, a graph library | Shortest-path distances after each change | Same distances; NetworKit's DynDijkstra was wrong in 375 of 1,480 events |
| BL5 | Batfish, a network configuration checker | Routes and reach after failures, cost changes and lies | Every check agrees on 66 networks and 452 snapshots |
| BL6 | Levner and Tsadikovich (2024) | Attack costs under the max rule | 0 differing values; it has no incremental update |
| BL7 | Differential Dataflow, an incremental Datalog engine | Every attack cost after every change | Same values on 10,896 events; a median 58 to 269 times slower per update |
| BL8 | DNA (NSDI 2022), an incremental network checker | Forwarding tables after every link failure | Same on every single-area network (see Limitations for several areas) |

Each baseline has its own README: `baselines/mulval/`, `crates/bl-networkit/`, `baselines/batfish/`,
`crates/bl-ddflow/` and `baselines/dna/`.

## Real-router lab

`ospfag-lab` builds a network out of real routers in Docker (FRRouting, BIRD, or both mixed), applies
the same changes and lies, and compares every route and connection with the model. It also runs one
real exploit (CVE-2021-41773 against Apache 2.4.49) and a pivot from the hacked server. See
[lab/README.md](lab/README.md).

The lab runs were made before the last change to the cost rule. They only compare routes and
reach, which do not depend on costs, and the saved lab predictions are still replayed unchanged by
the tests, so they remain valid.

## Reproducing the results

```powershell
cargo build --release --workspace
sh results/final_runs.sh
```

`results/final_runs.sh` runs every experiment and baseline one after another. The lab has its own
script (`lab/run_all.sh`). The log of the final runs, with the start and end of every step, is
`results/final_logs/steps.txt`.

Timing runs were made one at a time, on mains power, with the CPU checked to be at full speed
before and during each run. A run that went on battery or ran at reduced speed was repeated.

## Limitations

- **OSPF features.** Several areas are supported, but not virtual links, stub or NSSA areas, route
  summaries, external routes or BGP.
- **Lies.** The main analysis tries one lie at a time. Plans of two and three lies are searched
  only on small networks, because planning lies is NP-hard (proved in `docs/proofs/theory.md`).
- **The smallest lie** works for one OSPF area. For routers with more than 14 links it tries only
  changes of up to three links, and it says so.
- **Stateful firewalls.** The cost grows with the number of stateful firewalls one connection can
  meet, and more than 128 on one connection is not supported.
- **Router weaknesses** can be added or removed in place only in a "prepared" build (`whatif
  --all-routers`), which has about 2.5 times the rules.
- **Probabilities are inputs.** They come from EPSS or CVSS scores. One real exploit in the lab
  cannot measure how likely exploits are to work.
- **Several areas in other tools.** Batfish's own OSPF computation does not finish on our three
  multi-area networks, and DNA gives different routes on them. On every such route the lab checked,
  real FRRouting and BIRD routers agree with ospfag.
- **No real company network** was available. The tests use generated company networks and real ISP
  maps with generated company parts. A real network in the same JSON format can be used as it is.
- **Literature search.** IEEE Xplore and OpenAlex were searched in full text. The ACM Digital
  Library blocked automated access and still needs a manual search (`docs/novelty_search.md`).

## More documentation

| Document | Contents |
|---|---|
| [crates/ospfag/README.md](crates/ospfag/README.md) | The core: input format, all commands, how it works, the tests |
| [crates/ingest/README.md](crates/ingest/README.md) | Real maps, vulnerability data, synthetic networks, ATT&CK check |
| [lab/README.md](lab/README.md) | The real-router lab and its results |
| [docs/proofs/theory.md](docs/proofs/theory.md) | Definitions and proofs |
| [docs/novelty_search.md](docs/novelty_search.md) | What related work exists |
| [results/RESULTS.md](results/RESULTS.md) | Every result table, generated from the result files |
| [BUILD_PLAN.md](BUILD_PLAN.md) | Design decisions and the history of changes |
