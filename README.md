# ospfag: OSPF-aware attack graphs with incremental updates

This is the implementation for the paper plan in `../Network Attack Path Analysis Research Gaps v2.pdf`, built by following `../Implementation and testing plan.md`. It is written in Rust. An earlier Python version served as the reference while this was built; its answers on a fixed set of networks are kept in `tests/golden/`, and the Rust tests replay them.

The program reads a network (routers, links and OSPF costs, filters, subnets, machines and their weak points) and finds how an attacker can reach each goal. It covers attacks where the attacker takes over a router and lies in OSPF, so that other routers send traffic through it. When something changes, it updates the answer incrementally instead of starting again, and it proves the update is exact by checking it against a full rebuild.

## What is here

| Part | What it does | Where |
|---|---|---|
| Core | Network file and checks, network maker, per-router SPF with equal-cost next hops, two-direction reach (stateful firewalls per connection), attack graph, batch and incremental solvers, what-if engine with undo for routing events, lies and configuration changes, capability ladder C0 to C4 and F1, lab predictions | `crates/ospfag` (see its README) |
| Experiments | Scaling and speed-up, capability ladder, router criticality, a 100,000-change stress check, real topologies with real vulnerability data, how visible lie attacks are, sensitivity to the hand-set parameters, the exact optimum against the cost bracket, plans with two and three lies, stateful firewalls, figures and the results report | `crates/experiments` (`ospfag-exp`) |
| Real data | Downloads (with hashes) of Rocketfuel and Topology Zoo maps, NVD, CISA KEV and EPSS; builds analyzable networks from them. Data files are listed in `data/MANIFEST.md`, tool images and packages in `data/TOOLS.md` | `crates/ingest`, `data/`, `inputs/real/` |
| Lab | Checks the predictions against real routers in Docker: FRRouting, BIRD 2, or both mixed in one network; stateful routers, the prefix lie, and lying then stopping (retreat) | `crates/lab`, `lab/` |
| Baselines | BL2 MulVAL (routing-blind attack graphs), BL4 NetworKit (dynamic shortest paths), BL5 Batfish (configuration-level reachability), BL7 Differential Dataflow (incremental Datalog) | `crates/bl-mulval`, `crates/bl-networkit`, `crates/bl-batfish`, `crates/bl-ddflow`, `baselines/` |
| Theory | Proofs of the update bound (N1), hardness of planning with lies (N2), lexicographic costs and the cost bracket | `docs/proofs/theory.md`, `docs/proofs/n2_gadget.md` |

## Build and test (Windows, from this folder)

Rust 1.80 or newer.

```powershell
cargo build --release -p ospfag -p ospfag-experiments
```

```powershell
cargo test --release -p ospfag
```

The tests are listed in `crates/ospfag/README.md`. They include the saved Python answers, the worked example, brute-force checks of SPF, reach and the cost bracket, exactness of every incremental update, and the N2 hardness gadget.

## Use

```powershell
.\target\release\ospfag.exe analyze inputs\worked_example_ii.json
```

```powershell
.\target\release\ospfag.exe generate --seed 1 --access 8 --acl-mode planted -o inputs\ent.json
```

```powershell
.\target\release\ospfag.exe predict inputs\worked_example_ii.json --change "prefix R1 dc" --out pred.json
```

```powershell
.\target\release\ospfag.exe routers inputs\ent.json
```

```powershell
.\target\release\ospfag.exe whatif inputs\worked_example_ii.json --config "vuln D db CVE-D 0.6" --config "deny R1 DMZ OFFICE *"
```

Change specs: `fail A B`, `cost A B N` (A's own cost towards B), `withdraw A B` (A stops advertising the A-B link), `prefix R S` (R advertises a more-specific prefix of subnet S).

Configuration changes (`whatif --config`, and `Analyzer::apply_config` / `whatif_config` in the library): `vuln HOST SERVICE ID P`, `patch HOST SERVICE`, `deny R SRC_ZONE DST_ZONE SVC`, `undeny R SRC_ZONE DST_ZONE SVC`, `mgmt R ZONE allow|block`, `weakness R P`. They are applied in place, like routing events, and every result is checked against a rebuild.

`generate --stateful none|edge|edge+dc|core` makes the edge router, the edge and data-centre routers, or the core routers stateful firewalls.

## Capability levels

| Level | The attacker can also |
|---|---|
| C0 | use hosts only |
| C1 | take over weak routers and read cleartext passwords on paths through them |
| C2 | make a taken-over router send traffic out of any of its links |
| C3 | make one lie about its own links (cost, withdrawal), in two stages: before and during the lie |
| C4 | also advertise a more-specific prefix of another subnet, and stop lying afterwards (privileges won during the lie carry back) |
| F1 | C1 plus one accidental link failure |

## Costs

Every step costs `round(-ln(p) x 1,000,000)` whole units, so all comparisons are exact. Bookkeeping steps cost 1 unit each, so no step is free. Each goal gets a bracket LB <= UB <= TREE: the max rule, each step paid once, and the plain sum. The bracket order is proved, also for staged lie scenarios (`docs/proofs/theory.md`, Theorem 6.5).

## Running the experiments

Each command writes CSV files and a `meta.json` (date, machine, compiler, parameters) into `results/<name>/`. Every experiment is single-threaded. Run the timing experiments (`scaling`, `realmaps`) on an otherwise idle machine.

```powershell
.\target\release\ospfag-exp.exe stress
```

```powershell
.\target\release\ospfag-exp.exe ladder
```

```powershell
.\target\release\ospfag-exp.exe criticality
```

```powershell
.\target\release\ospfag-exp.exe scaling
```

```powershell
.\target\release\ospfag-exp.exe realmaps
```

```powershell
.\target\release\ospfag-exp.exe visibility
```

```powershell
.\target\release\ospfag-exp.exe sensitivity
```

```powershell
.\target\release\ospfag-exp.exe exact
```

```powershell
.\target\release\ospfag-exp.exe multilie
```

```powershell
.\target\release\ospfag-exp.exe multilie --max-lies 3 --sizes 4
```

```powershell
.\target\release\ospfag-exp.exe stateful
```

```powershell
.\target\release\ospfag-exp.exe plots; .\target\release\ospfag-exp.exe report
```

| Experiment | Question |
|---|---|
| `visibility` | Does the cheapest lie attack break normal user traffic (and so get noticed)? Is there a quiet lie that still helps? |
| `sensitivity` | Do the main findings hold when the hand-set probabilities and shares change (a full grid, same seeds)? |
| `exact` | How far is the cost bracket from the true pay-once optimum (two independent exact methods: an integer program and a branch and bound)? |
| `multilie` | How often does a second lie (with `--max-lies 3`, a third) reach a goal that fewer lies cannot, or reach it more cheaply (exhaustive search)? With `--workers N --worker I` the networks are split over N processes. Each network's result is kept in `parts/`, so a stopped run resumes, and the run that finds every part merges them. |
| `stateful` | Do stateful firewalls at the edge, the data centres or the core change attack outcomes? |

`ospfag-exp all` runs everything in that order, and `results/final_runs.sh` runs every experiment and baseline one after another. The lab and the baselines have their own programs and READMEs.

## Results

`results/RESULTS.md` is generated from the raw files by `ospfag-exp report`; nothing in it is typed by hand. The figures are in `results/figures/` (SVG; hover a mark in a browser to see its exact value). Runs made with the retired Python version are kept in `results/archive_python_runs/`.

## Limits

What is still not covered, and why:

- **Single-area OSPF** (assumptions A2 and A3: every router sees the same link-state database). Several areas change what a route is keyed by: from "the destination router" to "the destination prefix and its area", with intra-area routes preferred and inter-area costs through the area border routers. That touches routing, the incremental update, reach, the lab configs and the Batfish export at once, and has not been built.
- **Plans with more than two lies.** The ladder tries one lie per scenario; `ospfag-exp multilie` searches every plan of up to two own-link lies on small networks. Planning with lies is NP-hard and W[2]-hard (N2), so longer plans are only covered by the gadget tests.
- **Stateful routers cost time.** They are judged exactly, per connection, by listing every forwarding path in both directions. That is exponential in the worst case (it stops with an error above a million paths). On the generated company networks it is fast (see `ospfag-exp stateful`), but large meshes with many equal-cost paths through a firewall could hit the limit.
- **Routing update.** After an event, every router whose shortest paths may change runs a full Dijkstra (others are left alone); there is no dynamic shortest-path tree. The time profile in `results/RESULTS.md` (scaling) shows routing is 13% of the what-if time at 87 routers and 28% at 327, while re-checking reach takes 60 to 75%, so a dynamic tree would gain at most about 1.4x at that size.
- **Router weakness added or removed.** Configuration what-ifs cover vulnerabilities, deny rules, management sources and the probability of an existing router weakness. Giving a router a weakness it did not have, or taking one away, changes which routers the attacker may control: that adds or removes traffic sources (the router's zones), password-reading steps for every session, and the re-route candidates of every traffic group, so an in-place update would redo nearly all of a build. It is left to a rebuild, which takes seconds even at 327 routers.
- **The lab does not run exploits.** It checks every routing-dependent step of an attack on real routers (routes, reach, management access, sessions on the path, the prefix lie, lying then stopping). Whether an exploit works is a probability taken from EPSS or CVSS, which a lab run cannot measure.
- **Batfish and stateful routers.** BL5 covers routing, filters, failures, cost changes, withdrawals and prefix lies. Batfish's bidirectional traceroute follows only the first packet of each direction, so it cannot show a firewall that sees one direction only and drops the rest of the connection; the stateful rule is checked against real routers in the lab instead.
- **Vulnerability data.** Probabilities come from EPSS (or CVSS exploitability) for CVEs matched to each service by NVD product (CPE) and description, from every NVD feed 2002 to 2026. There are no software versions in the network files, so a CVE stands for a typical remotely exploitable bug of that service. See `crates/ingest/README.md`.
- **The networks are not real company networks.** Generated company networks, and real backbone maps with generated company parts, stand in for them.

Removed in this version (each with its check): configuration changes in the what-if engine (tests/config.rs and the stress run), the true pay-once optimum next to the bracket (`exact`), plans with two lies (`multilie`), stateful firewalls in generated networks (`generate --stateful`, `ospfag-exp stateful`), a second router implementation in the lab (BIRD 2, alone and mixed with FRR; 126 runs, 0 differences), lie-then-retreat in the lab, the max rule and staged lies in the Differential Dataflow baseline, withdrawals and prefix lies in the Batfish baseline, and the NVD feeds before 2018.
