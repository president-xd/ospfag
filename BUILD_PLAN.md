# Complete Rust build: plan and decisions

This is the durable record of the "complete Rust version" build. Agents working on parts of it should read this file first.

## Decisions made by the user

1. **Scope.** Everything moves to Rust: network maker, file checks, every command, the experiment runner, plots, the report and the lab driver. All five missing items are built:
   - the prefix lie;
   - stateful routers in the lab;
   - the four baselines;
   - real maps and vulnerability data;
   - the N1 and N2 proofs, as a draft document.
2. **Python.** It is kept as the reference until the Rust build is done, then deleted. Before deletion, its answers on a fixed corpus are saved under `tests/golden/`, so the Rust tests keep an independent cross-check.
3. **Downloads.** All are approved: real topology maps, vulnerability data, and the baseline tools. Every download is recorded with its date, source URL and SHA-256 in `data/MANIFEST.md`.

## Workspace layout (Cargo workspace at the project root)

| Crate | Binary | Owner | Contents |
|---|---|---|---|
| `crates/ospfag` | `ospfag` | main session | Core library: model, checks, routing, reach, solvers, engine, ladder, predict, network maker, CLI |
| `crates/experiments` | `ospfag-exp` | main session | Experiments (scaling, ladder, criticality, stress, real maps), figures as plain SVG (own small writer, no font dependencies), RESULTS.md report |
| `crates/lab` | `ospfag-lab` | lab agent | Real-router lab driver (Docker + FRR), stateful routers, prefix-lie validation |
| `crates/ingest` | `ospfag-ingest` | data agent | Downloads and imports: Topology Zoo, Rocketfuel/REPETITA, KEV, EPSS, NVD; builds real-topology networks |
| `crates/bl-mulval` | `bl-mulval` | MulVAL agent | Exports our model to MulVAL facts, runs MulVAL (Docker), compares goal sets and times |
| `crates/bl-batfish` | `bl-batfish` | Batfish agent | Exports Cisco IOS configs, runs Batfish (Docker allinone), compares two-direction reach |
| `crates/bl-networkit` | `bl-networkit` | NetworKit agent | BL4: NetworKit dynamic shortest paths (in Docker) against our incremental SPF; distances must be equal after every event |
| `crates/bl-ddflow` | `bl-ddflow` | Datalog agent | The same ground rules in Differential Dataflow; compares values and update times |
| `baselines/` | | agents | Dockerfiles and adapter scripts for the external tools, which use the tools' own languages |
| `docs/proofs/` | | proofs agent | N1 and N2 drafts |

Rules for parallel work:

- Only the main session edits `crates/ospfag`. Its public API only grows; nothing is renamed.
- Every agent builds with its own target directory, `CARGO_TARGET_DIR=target/<crate>`, so builds do not block each other.
- Agents write only inside their own crate and folders.

## Core library API (stable)

- `ospfag::model`: `load(path)`, `from_value(&Value)`, `Network`, `Link`, `Attr`, `Change`, `parse_change(&net, "fail A B" | "cost A B N" | "withdraw A B" | "prefix R S")`, `SERVICES`, `weight(p)`, `INF`, `EPS`, `INFRA`.
- `ospfag::engine`: `Analyzer::new(&net, "C0".."C2")`, `ladder(&net, check_undo)`, `Analyzer::live_rules()` (ground rules: rid, head, body, w), `Analyzer::canon(fact)`, `Analyzer::apply_permanent(&changes)`, `Analyzer::whatif_links`, `Analyzer::whatif_lie`.
- `ospfag::predict::predict(&net, &[spec]) -> serde_json::Value`: the lab prediction JSON.
- CLI: `ospfag analyze | predict | generate | routers | trace | bench | validate`.

## Model extension: level C4 (prefix lie, lie then retreat)

C0 to C3 and F1 are unchanged; C3 must stay identical to the Python golden files. C4 adds two things.

**1. The prefix lie.** A controlled router R, not attached to subnet S, advertises S's two /25 halves as OSPF stub networks. By longest-prefix match:

- every router, including S's own router, sends traffic for S towards R along the normal next hops to R;
- R terminates that traffic itself, answering for every address in S (Linux AnyIP: `ip route add local <S>/24 dev lo`).

In the attack graph, in stage σ1:

- every `reach(*, S, *)` fact is false, because the real hosts are cut off;
- for each cleartext session i whose server is in S, `onpath(R, i)` is true when the client's traffic reaches R and R's replies reach the client. Both directions are checked with the normal filter rules, using S's zone as the destination zone. R terminates the traffic, so no filter applies at R in either direction.

**2. Lie then retreat.** After a lie (any lie, including the prefix lie), the attacker may stop lying. Privileges gained in σ1 (exec, ctrl, cred) carry into σ0', which uses the σ0 routing. A C4 result is the best of σ1 and σ0'. Pay-once witnesses expand across σ0', σ1 and σ0.

The lie name for a prefix lie is `"<R>: advertise more-specific prefix of <S>"`.

`predict` with `--change "prefix R S"` reports, for each destination S entry:

- `"ok": false` (the real hosts cannot be reached);
- `"hijacked_by": "R"`;
- `"hijack_ok": bool` (whether a session with R is established).

## Order of work

1. Main session: workspace and library; golden files from Python.
2. In parallel: lab, data, the three baselines and the proofs as agents; the main session works on the core (C4, file checks, network maker, commands, tests).
3. Main session: experiments, plots and report; final runs.
4. Verify every agent's work; delete Python; update the docs.

Status on 2026-11-29: all four steps done. Every agent's work was checked by the main session (data hashes and validation; proofs read and their open item O3 closed in code; MulVAL, Batfish, Differential Dataflow and NetworKit comparisons re-run or re-derived from their raw files; the lab's findings reproduced and fixed, then the lab re-run). The Python version was deleted after its answers were saved in `tests/golden/`. The final runs of every experiment and baseline are made by `results/final_runs.sh` (logs in `results/final_logs/`).

## Changes made during the build

- **Upper bound of staged scenarios (UB_sep).** The proofs (docs/proofs/theory.md, Theorem 6.5 and open item O3) showed that the union-based upper bound of a staged lie scenario does not always sit above the lower bound. The engine now reports UB_sep: a step that gains a privilege is paid once over all stages; a step that only sets up a network fact is paid again in each stage that uses it. This makes LB <= UB <= TREE a theorem. On the golden corpus no ladder result changed; 8 of 2,502 traced lie results rose by exactly 4 units (4 x 10^-6).
- **Figures.** Plain SVG from a small writer inside `crates/experiments` instead of plotters, so no font libraries are needed and every mark carries a hover title with its exact value.
- **BL4 added late.** The plan lists four baselines (BL2 MulVAL, BL4 NetworKit, BL5 Batfish, BL7 Differential Dataflow); BL4 had no agent at first and was started after the others.
- **Router criticality.** Reported for C1, C3 and C4. With prefix lies (C4), nearly every router that can be taken over becomes equally dangerous, so the C4 ranking has very few distinct scores; C3 is the informative ranking.
- **BL4 uses DynAPSP.** NetworKit 11.3's `DynDijkstra` gives wrong distances (reproduced by the agent and again independently by the main session: one node stays at 3600 when 3800 is right, and a source gets distance 20 to itself). BL4 therefore uses `DynAPSP`, rebuilt for link failures and cost increases, which it does not support. Its distances equal ours on every event.
- **Routing update in place.** `routing::update_in_place` replaces only the distance rows of affected sources and the next-hop rows of affected routers, and records them for undo (`routing::undo`). Before, every update copied and compared the whole n x n tables, so the routing layer was not bounded by the size of the change (noted in the proofs and by the BL4 agent). `routing::update` (copy, then in place) is kept for tests.
- **Stateful routers, per connection.** The real-router lab showed two errors in the old stateful rule (a router on only one direction of a connection; equal-cost paths judged as a union). The model now judges each connection (one forward and one return path): it works when both paths pass their filters and every stateful router is on both or neither; must-reach and on-path follow from the working connections. Used only when a network has stateful routers (the network maker adds them with `--stateful`). The old rule stays behind `set_legacy_stateful` / `OSPFAG_LEGACY_STATEFUL` for replaying the Python answers; on those 118 networks no ladder result and no saved prediction changes, while on 127 random networks with stateful routers the brute force confirms the new rule where the two differ. The lab default becomes strict conntrack.
- **Configuration changes in place.** Vulnerabilities, deny rules, management sources and weakness probabilities are what-if events like routing changes (`Analyzer::apply_config`, `whatif_config`, `ospfag whatif`), with exact undo. Tested against fresh builds (`tests/config.rs`, six deliberate bugs caught) and mixed into the stress run (30% of its events) and the scaling and real-map timings. The staged batch check behind the lie tests now matches facts by canonical name, because flows made by configuration changes come in a different order than in a fresh build.
- **New experiments.** `visibility` (does the cheapest lie break user traffic?), `sensitivity` (a full grid over the hand-set probabilities and shares), `exact` (the true pay-once optimum by an integer program with good_lp and the pure-Rust microlp solver, and by an independent branch and bound; they must agree, and the integer program is stopped after 2 minutes per goal because microlp has no time limit and one instance ran for over 30 minutes; the result: neither LB nor UB is always the optimum, see `docs/proofs/theory.md` G7), `multilie` (every plan of up to two own-link lies, and of up to three on the networks with 4 access routers) and `stateful` (stateful firewalls at the edge and data centres, or in the core).
- **Stateful firewalls in generated networks.** `generate --stateful edge|edge+dc|core`. A firewall on the router a subnet hangs off always sees both directions and so never changes an outcome; core firewalls do.
- **Second router implementation in the lab.** BIRD 2.0.12 (`ospfag-bird:1`, built from a pinned Debian image), alone or alternating with FRR in one network. Convergence is now judged from the observed adjacencies (routes to every reachable subnet must be installed), because BIRD reports stable tables before it has installed its routes. Lie-then-retreat sequences (`"prefix R1 dc; retreat"`) run in the lab on both implementations. The full lab set is now 126 runs (42 FRR, 42 BIRD, 42 mixed; 173,034 checks), with 0 differences.
- **Baselines extended.** BL7 (Differential Dataflow) also runs the max rule (`--sem max`) and staged own-link lies (`bl-ddflow lies`: the sigma1 system of the staged batch fed as a rule and initial-value difference, then taken back). BL5 (Batfish) also checks withdrawals (a passive interface on the withdrawing side) and prefix lies (two more-specific loopbacks on the liar); traces count as accepted only at the node where they should end, and a hijack check compares who answers.
- **Full NVD range.** The CVE catalogue reads every NVD 2.0 yearly feed from 2002 to 2026 (it was 2018 to 2026), and the real-map inputs were rebuilt from it.
- **Several OSPF areas.** Links and subnets carry an area; routes follow RFC 2328 (Sections 16.1 and 16.2, no virtual links): routes inside an area first, summaries through area border routers, a border router using only backbone summaries, equal costs over several border routers. Every reach search, index key and incremental update works per (router, area) target; a single-area network is unchanged. Checked against an independent RFC 2328 implementation (`tests/areas.rs`, 400 random networks, incremental updates with undo, lies and prefix lies) and on real routers (44 lab runs on FRR, BIRD and mixed, 163,981 checks, 0 differences). `generate --areas` makes multi-area company networks; `docs/proofs/theory.md` Section 1.10 proves forwarding stays loop-free.
- **Stateful routers by sets.** A connection through stateful routers is judged from the sets of stateful routers on its working forward and return paths, a dynamic program over the loop-free next-hop graph, instead of listing every path (kept as the reference behind `set_stateful_enumeration`). Checked against listing on about 19,000 groups (`tests/stateful_sets.rs`); a 20 by 20 grid with about 3.5e10 equal-cost paths is judged at once.
- **Dynamic shortest paths.** A source whose distances may change is updated by the Ramalingam and Reps method for positive costs (`routing::dynamic_sssp`) instead of a full Dijkstra. A batch test (`tests/routing.rs`, 60,000 batches of up to six changes) caught a first version that missed a cost decrease next to a removal.
- **Router weakness added or removed in place.** `Analyzer::new_all` (`whatif --all-routers`) prepares every router as a possible take-over, so `weak R ID P` and `unweak R` change one rule; `ospfag-exp prepared` measures the cost of that build and checks every such what-if against a rebuild.
- **One real exploit in the lab.** `ospfag-lab exploit` runs CVE-2021-41773 against the official httpd 2.4.49 image from every subnet and a pivot from the compromised server, through the real routers, and compares each outcome with the model's reach (42 checks per implementation, all equal on FRR, BIRD and mixed).
- **CVEs by software version.** `ospfag-ingest vulns` also keeps the NVD version ranges (`data/vuln_versions.json`), and `ospfag-ingest versions` gives a service that names its product and version the CVE with the best p whose ranges include it.
- **Exact lexicographic costs (T3).** Values are (cost, steps) pairs packed as cost x 2^20 + steps (`model::STEP`): bookkeeping steps cost 0 and only add a step, so a cheaper attack always wins and the order is exact, while every weight stays a positive integer for the solvers. Overflow stops the program (`model::add_cost`); every reported witness is checked to have fewer than 2^20 steps. `tests/solver.rs` compares both solvers with an independent recursion over tuples; the saved Python answers are replayed with the old rule (`set_legacy_costs`).
- **Batch fallback (N1c).** `Analyzer::set_fallback(theta)`: a link change that must re-check more than a share theta of the traffic groups rebuilds the analyzer, with exact undo (Proposition 4.11: never more than a constant factor above a rebuild). Tested at four thresholds against fresh builds; `ospfag-exp crossover` measures batches of up to every link changed.
- **The clean N1 bound in the code.** The three implementation changes of Corollary 4.9 are in `reach.rs`: stamped visited sets reused across evaluations, the on-path set by one memoized pass, and key sets compared with a marker table instead of sorting.
- **Two link failures (F2).** Every pair of accidental failures on networks with at most 64 links, as a level next to F1 in the ladder; tested against fresh builds of every doubly failed network.
- **Top plans.** `Analyzer::top_plans` and `analyze --top K`: the K cheapest attack plans per goal (K shortest hyperpaths, Nielsen, Andersen and Pretolani 2005, by Lawler partitioning), tested against brute force.
- **The minimum lie (N3).** `minlie::min_lie` and `ospfag minlie`: without protected flows 0, 1 or no changed link; with protected flows a system of difference constraints (Bellman-Ford), fewest changed links by trying sets of the router's links (Proposition 7.15); tested against brute force; `ospfag-exp minlie` over company networks.
- **ATT&CK labels.** Every attack step gets a MITRE ATT&CK technique (`Analyzer::technique`, `data/attack_labels.md`), checked against attack.mitre.org and against MITRE's ATT&CK v20.1 STIX data (`ospfag-ingest attack`, `data/attack_check.md`).
- **Change of the brackets per event (Q6), peak memory (Q7), statistics.** The scaling experiment records how each event moves the goals' brackets; `ospfag-exp scale` measures peak memory per configuration in its own process, up to 327 routers and about 100,000 hosts; the report gives mean, standard deviation and 95% confidence intervals over the networks next to the medians; `meta.json` records the power source and plan.
- **Synthetic topologies.** `ospfag-ingest synthetic`: Barabasi-Albert, Holme-Kim, grid-mesh and Erdos-Renyi router graphs with the enterprise parts (`inputs/synthetic/`), run through the real-map measurement.
- **Baseline BL6.** Levner and Tsadikovich's AND/OR path algorithm (Algorithms 2024, Algorithm 1) on our attack graphs (`ospfag-exp bl6`): every value equal to our max-rule solver, timed against Knuth's method and our what-if.
- **T7, the decremental special case.** `solver::EsTree` (Even-Shiloach, O(mn) for deletions in graphs without AND nodes), tested against a fresh BFS after every deletion.
- **Novelty search.** IEEE Xplore full text, OpenAlex full text; the ACM Digital Library refused the automated browser (bot check) and remains to be searched by hand (`docs/novelty_search.md`).
- **Baseline BL8 (DNA).** The authors' NSDI 2022 prototype, built in Docker and pinned (`baselines/dna`: FlatBuffers 2.0.0, Rust 1.65 with a lock file of crate versions that build with it, DDlog 1.2.3, OpenJFX's `Pair` class for OpenJDK), runs its own single link failure experiment on the 69 networks of the Batfish corpus (`bl-batfish dna`): its forwarding tables equal our routes on every single-area network after init and after every failure; on the three multi-area networks some differ, and wherever the lab observed those routes the real FRRouting and BIRD routers agree with our model.
- **Timing runs guarded against a capped CPU.** After a short battery episode the CPU stayed capped on mains power (sustained work about 2.8 times slower); every timing run waits for full CPU speed and is sampled while it runs, and the runs of the capped hours were made again (`results/final_logs/steps.txt`, part G2).
