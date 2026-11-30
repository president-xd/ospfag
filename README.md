# ospfag: OSPF-aware attack graphs with incremental updates

This is the implementation for the paper plan in `../Network Attack Path Analysis Research Gaps v2.pdf`, built by following `../Implementation and testing plan.md`. It is written in Rust. An earlier Python version served as the reference while this was built; its answers on a fixed set of networks are kept in `tests/golden/`, and the Rust tests replay them.

The program reads a network (routers, links and OSPF costs, filters, subnets, machines and their weak points) and finds how an attacker can reach each goal. It covers attacks where the attacker takes over a router and lies in OSPF, so that other routers send traffic through it. When something changes, it updates the answer incrementally instead of starting again, and it proves the update is exact by checking it against a full rebuild.

## What is here

| Part | What it does | Where |
|---|---|---|
| Core | Network file and checks, network maker, per-router SPF with equal-cost next hops, two-direction reach (stateful firewalls per connection), attack graph with exact (cost, steps) costs, batch and incremental solvers, what-if engine with undo for routing events, lies and configuration changes, batch fallback, capability ladder C0 to C4, F1 and F2, the K cheapest attack plans, the minimum lie (N3), MITRE ATT&CK labels, lab predictions | `crates/ospfag` (see its README) |
| Experiments | Scaling and speed-up, capability ladder, router criticality, a 100,000-change stress check, real topologies with real vulnerability data, synthetic topologies, how visible lie attacks are, sensitivity to the hand-set parameters, the exact optimum against the cost bracket, plans with two and three lies, stateful firewalls, the minimum lie, where a rebuild wins, scale and memory up to about 100,000 hosts, baseline BL6, figures and the results report | `crates/experiments` (`ospfag-exp`) |
| Real data | Downloads (with hashes) of Rocketfuel and Topology Zoo maps, NVD, CISA KEV and EPSS; builds analyzable networks from them; synthetic router graphs (Barabasi-Albert, Holme-Kim, grid, Erdos-Renyi). Data files are listed in `data/MANIFEST.md`, tool images and packages in `data/TOOLS.md` | `crates/ingest`, `data/`, `inputs/real/`, `inputs/synthetic/` |
| Lab | Checks the predictions against real routers in Docker: FRRouting, BIRD 2, or both mixed in one network; stateful routers, the prefix lie, and lying then stopping (retreat) | `crates/lab`, `lab/` |
| Baselines | BL2 MulVAL (routing-blind attack graphs), BL4 NetworKit (dynamic shortest paths), BL5 Batfish (configuration-level reachability), BL6 Levner and Tsadikovich (AND/OR path algorithm), BL7 Differential Dataflow (incremental Datalog), BL8 DNA (incremental network verification, NSDI 2022) | `crates/bl-mulval`, `crates/bl-networkit`, `crates/bl-batfish` (BL5 and BL8), `crates/experiments/src/bl6.rs`, `crates/bl-ddflow`, `baselines/` |
| Theory | Proofs of the update bound (N1) and the batch fallback (N1c), hardness of planning with lies (N2), the minimum lie (N3), lexicographic costs and the cost bracket | `docs/proofs/theory.md`, `docs/proofs/n2_gadget.md` |
| Novelty search | Full-text searches of IEEE Xplore and OpenAlex for the gap claim, what was found and what could not be searched | `docs/novelty_search.md` |

## Build and test (Windows, from this folder)

Rust 1.80 or newer.

```powershell
cargo build --release -p ospfag -p ospfag-experiments
```

```powershell
cargo test --release -p ospfag
```

The tests are listed in `crates/ospfag/README.md`. They include the saved Python answers, the worked example, brute-force checks of SPF, reach, the cost bracket, the K cheapest plans and the minimum lie, exactness of every incremental update (also with the batch fallback and for F2), and the N2 hardness gadget.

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

```powershell
.\target\release\ospfag.exe analyze inputs\ent.json --top 3
```

```powershell
.\target\release\ospfag.exe minlie inputs\worked_example_ii.json R1 R2 R3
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
| F2 | C1 plus two accidental link failures (every pair; networks with at most 64 links) |

## Costs

Every step costs `round(-ln(p) x 1,000,000)` whole units and counts as one step; bookkeeping steps (a foothold, using a reachable service) cost 0 and count as one step. Values are compared as (cost, steps) pairs, cost first, packed exactly into one integer as cost x 2^20 + steps, so a cheaper attack always wins and every comparison is exact (`docs/proofs/theory.md`, Remark 5.6). Each step carries its MITRE ATT&CK technique (`data/attack_labels.md`). Each goal gets a bracket LB <= UB <= TREE: the max rule, each step paid once, and the plain sum. The bracket order is proved, also for staged lie scenarios (`docs/proofs/theory.md`, Theorem 6.5). Reported costs are the cost part.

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
.\target\release\ospfag-exp.exe minlie
```

```powershell
.\target\release\ospfag-exp.exe crossover
```

```powershell
.\target\release\ospfag-exp.exe scale
```

```powershell
.\target\release\ospfag-exp.exe realmaps --inputs inputs\synthetic --out synthetic
```

```powershell
.\target\release\ospfag-exp.exe bl6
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
| `minlie` | How few of its own links must a weak router re-cost to pull a cleartext session through it, freely and with every other flow kept on its shortest paths? |
| `crossover` | From how many changed links on is a fresh build faster than the incremental what-if, and what does the batch fallback do? |
| `scale` | How do build time, what-if time and peak memory grow, up to 327 routers and about 100,000 hosts (each configuration in its own process, mean and 95% interval over 10 seeds)? |
| `realmaps --inputs inputs\synthetic` | Do the findings hold on synthetic router graphs (Barabasi-Albert, Holme-Kim, grid, Erdos-Renyi)? |
| `bl6` | Does Levner and Tsadikovich's AND/OR algorithm give our max-rule values, and how fast is it? |

`ospfag-exp all` runs everything in that order, and `results/final_runs.sh` runs every experiment and baseline one after another. The lab and the baselines have their own programs and READMEs; BL8 (DNA) runs with `bl-batfish dna` after its image is built (`baselines/dna/README.md`).

## Results

`results/RESULTS.md` is generated from the raw files by `ospfag-exp report`; nothing in it is typed by hand. The figures are in `results/figures/` (SVG; hover a mark in a browser to see its exact value). Runs made with the retired Python version are kept in `results/archive_python_runs/`.

## Limits

What is still not covered, and why:

- **OSPF features outside the model.** Several areas are modelled (RFC 2328, Sections 16.1 and 16.2): routes inside an area come first, other areas are reached through the summaries of the area border routers (a border router uses only those of the backbone), and equal costs over several border routers give equal-cost next hops. Not modelled: virtual links (the loader rejects a border router outside area 0), stub and NSSA areas, route summarisation, external routes, BGP, and routers of one area that see different link-state databases (assumption A3). Areas are checked against an independent RFC 2328 implementation on 400 random networks (`tests/areas.rs`) and on real routers (44 lab runs, 163,981 checks, 0 differences).
- **Plans with more than three lies.** The ladder tries one lie per scenario. `ospfag-exp multilie` searches every plan of up to two lies on networks with 4 and 8 access routers, and of up to three lies on 4 access routers, where one network already needs a median 153,610 stages, 51 times as many as for two lies. On those 120 goals a third lie reached no new goal and lowered LB for 2. Planning with lies is NP-hard and W[2]-hard (N2), so longer plans are covered only by the gadget tests.
- **Stateful routers, many on one connection.** A connection through stateful routers is judged exactly from the sets of stateful routers on its working forward and return paths, a dynamic program over the loop-free next-hop graph (`docs/proofs/theory.md`, Section 1.10). The time grows with the number of stateful routers one connection can meet, not with the number of paths (a 20 by 20 grid, about 3.5e10 shortest paths per direction, is built and evaluated in 0.012 s; `tests/stateful_sets.rs`, `results/final_logs/grid_time.log`), but it can still be exponential in that number, and more than 128 stateful routers on the paths of one connection stops with an error.
- **A router weakness added or removed needs a prepared build.** `whatif --all-routers` builds with every router as a possible take-over, so giving a router a weakness (`weak R ID P`) or fixing it (`unweak R`) changes one rule. That build is larger: at 87 routers it has 2.5 times the rules and takes 3.7 times as long (0.32 s against 0.09 s). A weakness what-if then takes a median 16 ms against 86 ms for a rebuild, and all 534 checked what-ifs equal a rebuild (`ospfag-exp prepared`). A normal build still needs a rebuild for it.
- **One real exploit, no probabilities.** The lab checks every routing-dependent step of an attack on real routers, and `ospfag-lab exploit` runs one real attack end to end: CVE-2021-41773 against the official Apache httpd 2.4.49 image from every subnet, then a pivot from the compromised server to every other subnet and service (126 checks on FRRouting, BIRD and both mixed, all as predicted). It does not log in with stolen passwords, and it cannot measure how likely an exploit is to work: one run is one try of one exploit against one build, so p stays an input from EPSS or CVSS.
- **Batfish: stateful routers and several areas.** Batfish checks routes and two-direction reach on single-area networks: 66 networks and 452 snapshots (failures, cost changes, withdrawals, prefix lies), 0 differences. Two kinds of network stay outside it. Stateful routers: IOS access lists are stateless, so such networks are left out, and the lab checks them against real Linux conntrack instead. Several areas: Batfish's own OSPF computation does not converge on the three multi-area networks of the corpus (`BdpOscillationException`, "OSPF did not converge after 100000 iterations"; `results/bl_batfish/oscillation_check.txt`), and on a 4-access multi-area network it passes no route of one non-backbone area into another. Real FRRouting and BIRD routers converge on the 16-access one and agree with the model in all 14 runs, and route as the model does on the 4-access one, so for several areas the real-router lab is the outside check (44 runs, 0 differences). See `baselines/batfish/README.md`.
- **DNA (BL8): several areas.** DNA, the incremental verifier of NSDI 2022, runs on all 69 networks of the Batfish corpus with every single link failure. On every single-area network its forwarding tables equal our routes after init and after every failure. On the three multi-area networks they differ for some routes; in every case the lab observed (19 subnet routes, FRRouting and BIRD), the real routers agree with our model, not with DNA (`results/bl8/areas_vs_lab.csv`). We did not find what in DNA's model or its 2019 Batfish parser causes this. See `baselines/dna/README.md`.
- **The minimum lie (N3).** For one area and router-to-router traffic. The fewest changed links is found by trying sets of the router's links, every set up to 14 links and sets of at most three above that (the answer says which); whether that version is NP-hard for routers of any degree is open (`docs/proofs/theory.md`, Section 7.6).
- **Two failures, top plans, batch fallback, T7.** F2 tries every pair of failures only on networks with at most 64 links, and there is no F3. The K cheapest plans (`--top K`) are listed for the analyzer at C2, without lie stages, under the sum rule. The batch fallback is off by default, because a rebuild renumbers facts and rules (the Differential Dataflow baseline keeps rule ids); `ospfag-exp crossover` found no batch size, up to every link changed at once, where a rebuild was faster. The Even-Shiloach bound (T7) is implemented only for attack graphs without AND nodes.
- **Novelty search.** IEEE Xplore and OpenAlex full texts were searched; the ACM Digital Library refused the automated browser (a bot check, not bypassed), so it must be searched by hand. Two closest papers are closed access and were read as abstracts only. Two papers with an Internet-scale routing attacker (Speicher et al. 2018, Di Tizio et al. 2023) must be cited and contrasted (`docs/novelty_search.md`).
- **Timings come from one laptop.** Every timing run waited for mains power and, in the last round, for the CPU to sustain full speed; after a short battery episode the CPU had stayed capped on mains power for three hours (sustained work about 2.8 times slower), and every timing run of that time was made again (`results/final_logs/steps.txt`, part G2).
- **Vulnerability data.** A service may name its product and version; `ospfag-ingest versions` then gives it the CVE with the best p whose NVD version ranges include that version (`inputs/versions_example.json`: Apache 2.4.49 gets CVE-2021-41773, Samba 4.5.9 gets CVE-2017-7494, PostgreSQL 16.4 gets none). The generated networks and the real maps have no real software inventories, so there a CVE still stands for a typical remotely exploitable bug of the service. See `crates/ingest/README.md`.
- **The networks are not real company networks.** Generated company networks, and real backbone maps with generated company parts, stand in for them, because no real company network was available. A real network written in the same JSON format (examples in `inputs/`) can be used as it is, with areas and software versions.

Removed in this version (each with its check): configuration changes in the what-if engine (tests/config.rs and the stress run), the true pay-once optimum next to the bracket (`exact`), plans with two and three lies (`multilie`), stateful firewalls in generated networks (`generate --stateful`, `ospfag-exp stateful`), stateful routers judged by sets of stateful routers instead of listing every path (tests/stateful_sets.rs, about 19,000 groups against listing), several OSPF areas (tests/areas.rs, `generate --areas`, 44 lab runs), dynamic shortest paths (Ramalingam and Reps) instead of a full Dijkstra per affected router (tests/routing.rs; routing is now a median 5% of the what-if time at 327 routers and 12% at 87), a router weakness added or removed in place (`whatif --all-routers`, `ospfag-exp prepared`), one real exploit and pivot in the lab (`ospfag-lab exploit`), CVEs matched by software version (`ospfag-ingest versions`), a second router implementation in the lab (BIRD 2, alone and mixed with FRR; 170 runs in all, 0 differences), lie-then-retreat in the lab, the max rule and staged lies in the Differential Dataflow baseline, withdrawals and prefix lies in the Batfish baseline, the NVD feeds before 2018, exact (cost, steps) costs instead of 1 unit per bookkeeping step (tests/solver.rs), the batch fallback with its bound (Proposition 4.11, tests/engine.rs, `ospfag-exp crossover`), the three implementation changes of the clean N1 bound (Corollary 4.9, `reach.rs`), two link failures (F2), the K cheapest attack plans (`analyze --top K`), the minimum lie (N3: `ospfag minlie`, tests/minlie.rs, `ospfag-exp minlie`), MITRE ATT&CK labels checked against MITRE's STIX data (`ospfag-ingest attack`), the change of each goal's bracket per event (Q6, `scaling`), peak memory and scale to about 100,000 hosts (`ospfag-exp scale`), mean, standard deviation and 95% confidence intervals in the results report, synthetic router graphs (`ospfag-ingest synthetic`), baselines BL6 (Levner and Tsadikovich) and BL8 (DNA), the decremental special case T7 (`solver::EsTree`), and the full-text novelty searches (`docs/novelty_search.md`).

The lab runs were made before the exact (cost, steps) costs. They compare routes, reach, management access, on-path routers and who answers a prefix lie, none of which depends on attack costs (`predict.rs` uses no step cost), and the saved lab predictions are replayed unchanged by tests/golden.rs, so they stay valid.
